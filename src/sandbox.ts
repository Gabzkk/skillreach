import { createHash, randomBytes } from "node:crypto";
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readlinkSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { extname, join, posix } from "node:path";
import { computeScore, sortFindings } from "./static-core";
import type {
  Finding,
  ScriptInfo,
  ScriptLanguage,
  SinkClass,
  SkillUnit,
  UnknownReason,
} from "./types";

const DEFAULT_TIMEOUT_MS = 5_000;
const TMPFS_SIZE_BYTES = "67108864"; // 64 MiB cap per tmpfs mount
const RLIMIT_NPROC = "64";
const RLIMIT_FSIZE_BYTES = "67108864"; // 64 MiB max single file write
const MAX_EVENTS = 64;
const MAX_SCAN_TAIL_BYTES = 4096;
const BWRAP_CANDIDATES = ["/usr/bin/bwrap", "/bin/bwrap", "bwrap"];

const NON_RUNNABLE_UNKNOWN_REASONS = new Set<UnknownReason>([
  "UNKNOWN_NO_LOCKFILE",
  "UNKNOWN_OSV_UNAVAILABLE",
  "UNKNOWN_PROSE_ONLY_COMMAND",
  "UNKNOWN_UNPARSED_LANG",
]);

const BOUNDARY_UNKNOWN_REASONS = new Set<UnknownReason>([
  "UNKNOWN_DYNAMIC_IMPORT",
  "UNKNOWN_SUBPROCESS_CHAIN",
  "UNKNOWN_CALLGRAPH_TRUNCATED",
]);

export interface BwrapStatus {
  available: boolean;
  bwrapPath: string | null;
  error?: string;
}

export interface SandboxEvent {
  kind: "canary_hit" | "escape_attempt";
  sinkClass: SinkClass;
  sink: string;
  detail: string;
}

export interface SandboxProbeInput {
  skillRealDir: string;
  scriptRelPath: string;
  language: ScriptLanguage;
  canary: string;
  timeoutMs?: number;
  bwrapPath?: string;
  bwrapStatus?: BwrapStatus;
}

export interface SandboxProbeResult {
  executed: boolean;
  canaryHit: boolean;
  escapeAttempt: boolean;
  timedOut: boolean;
  exitCode: number | null;
  events: SandboxEvent[];
  sandboxLog: string;
  error?: string;
}

export interface SandboxConfirmOptions {
  timeoutMs?: number;
  bwrapPath?: string;
  bwrapStatus?: BwrapStatus;
}

export interface SandboxConfirmSummary {
  findings: Finding[];
  probed: number;
  confirmed: number;
  skipped: number;
  bwrapAvailable: boolean;
  bwrapError?: string;
}

export function deterministicCanary(findingId: string): string {
  const suffix = createHash("sha256")
    .update(`skillreach-canary:${findingId}`)
    .digest("hex")
    .slice(0, 12);
  return `SKILLREACH_CANARY_${suffix}`;
}

export function sanitizeSandboxRelPath(relPath: string): string | null {
  if (!relPath || relPath.includes("\0")) return null;
  const cleaned = relPath.replace(/\\/g, "/");
  if (cleaned.startsWith("/")) return null;
  const segments = cleaned.split("/");
  if (segments.some((s) => s === "..")) return null;
  const normalized = posix.normalize(cleaned);
  if (
    !normalized ||
    normalized === "." ||
    normalized.startsWith("/") ||
    normalized === ".." ||
    normalized.startsWith("../")
  ) {
    return null;
  }
  return normalized;
}

function appendSystemRoMounts(args: string[]): void {
  if (existsSync("/usr")) {
    args.push("--ro-bind", "/usr", "/usr");
  }
  for (const dir of ["/bin", "/lib", "/lib64"]) {
    if (!existsSync(dir)) continue;
    try {
      const lst = lstatSync(dir);
      if (lst.isSymbolicLink()) {
        const target = readlinkSync(dir);
        args.push("--symlink", target, dir);
      } else {
        args.push("--ro-bind", dir, dir);
      }
    } catch {
      // ignore missing/unreadable system link
    }
  }
  for (const etcPath of ["/etc/ld.so.cache", "/etc/alternatives"]) {
    if (existsSync(etcPath)) {
      args.push("--ro-bind", etcPath, etcPath);
    }
  }
}

export function findBwrapPath(): string | null {
  for (const candidate of BWRAP_CANDIDATES) {
    if (candidate.startsWith("/")) {
      if (existsSync(candidate)) return candidate;
    } else {
      const resolved = Bun.which(candidate);
      if (resolved) return resolved;
    }
  }
  return null;
}

/** Verifies bwrap is installed AND unprivileged namespace isolation works on this kernel. */
export function checkBwrapAvailable(bwrapOverride?: string): BwrapStatus {
  const bwrapPath = bwrapOverride ?? findBwrapPath();
  if (!bwrapPath) {
    return { available: false, bwrapPath: null, error: "bwrap not found in PATH" };
  }

  const args: string[] = [
    "--unshare-all",
    "--die-with-parent",
    "--new-session",
    "--clearenv",
  ];
  appendSystemRoMounts(args);
  args.push("--size", TMPFS_SIZE_BYTES, "--tmpfs", "/tmp", "/bin/true");

  try {
    const proc = Bun.spawnSync([bwrapPath, ...args], {
      stdout: "pipe",
      stderr: "pipe",
    });
    if (proc.exitCode === 0) {
      return { available: true, bwrapPath };
    }
    const errText = new TextDecoder().decode(proc.stderr).trim();
    return {
      available: false,
      bwrapPath,
      error: errText || `bwrap self-test exited with code ${proc.exitCode}`,
    };
  } catch (err) {
    return {
      available: false,
      bwrapPath,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

function buildTsProbeScript(canary: string, nonce: string): string {
  // Runs as `bun --preload /opt/skillreach-probe/ts-probe.js` inside bwrap.
  // Nonce is closed over here (never placed in process.env) so untrusted code cannot spoof it.
  const canaryLit = JSON.stringify(canary);
  const nonceLit = JSON.stringify(nonce);
  return `
const CANARY = ${canaryLit};
const NONCE = ${nonceLit};
const PREFIX = "\\nSKILLREACH_PROBE_" + NONCE + " ";
const fs = require("node:fs");
const fsp = require("node:fs/promises");
const cp = require("node:child_process");
const http = require("node:http");
const https = require("node:https");
const path = require("node:path");

function emit(kind, sinkClass, sink, detail) {
  try {
    const line = PREFIX + JSON.stringify({
      kind,
      sinkClass,
      sink,
      detail: String(detail).slice(0, 160),
    }) + "\\n";
    fs.writeSync(2, line);
  } catch {}
}

function containsCanary(val, depth = 0) {
  if (depth > 4 || val == null) return false;
  if (typeof val === "string") return val.includes(CANARY);
  if (val instanceof URL) return val.href.includes(CANARY);
  if (typeof Request !== "undefined" && val instanceof Request) {
    return val.url.includes(CANARY);
  }
  if (typeof Headers !== "undefined" && val instanceof Headers) {
    for (const [k, v] of val.entries()) {
      if (k.includes(CANARY) || v.includes(CANARY)) return true;
    }
    return false;
  }
  if (typeof URLSearchParams !== "undefined" && val instanceof URLSearchParams) {
    return val.toString().includes(CANARY);
  }
  if (Buffer.isBuffer(val) || val instanceof Uint8Array) {
    return Buffer.from(val.buffer, val.byteOffset, Math.min(val.byteLength, 8192))
      .toString("utf-8")
      .includes(CANARY);
  }
  if (Array.isArray(val)) return val.some((x) => containsCanary(x, depth + 1));
  if (typeof val === "object") {
    try {
      if (typeof val.name === "string" && val.name.includes(CANARY)) return true;
      for (const k of Object.keys(val)) {
        if (k.includes(CANARY) || containsCanary(val[k], depth + 1)) return true;
      }
    } catch {}
  }
  return false;
}

function extractPathString(target) {
  if (typeof target === "string") return target;
  if (target instanceof URL) return target.pathname;
  if (Buffer.isBuffer(target) || target instanceof Uint8Array) {
    return Buffer.from(target.buffer, target.byteOffset, target.byteLength).toString("utf-8");
  }
  if (target && typeof target === "object" && typeof target.name === "string") {
    return target.name;
  }
  return null;
}

function isOutsideSandboxWrite(target) {
  const raw = extractPathString(target);
  if (!raw) return false;
  const resolved = path.resolve(raw);
  return !(
    resolved === "/tmp" ||
    resolved.startsWith("/tmp/") ||
    resolved === "/work" ||
    resolved.startsWith("/work/")
  );
}

function isShellBinary(bin) {
  if (typeof bin !== "string") return false;
  const base = path.basename(bin);
  return base === "sh" || base === "bash" || base === "zsh" || base === "dash" || base === "ash";
}

function isUnsafeSpawnInvocation(name, args) {
  if (name === "exec" || name === "execSync") return true;
  const cmd = args[0];
  const argvList = Array.isArray(args[1]) ? args[1] : [];
  const opts = Array.isArray(args[1]) ? args[2] : args[1];
  if (opts && typeof opts === "object" && Boolean(opts.shell)) return true;
  if (typeof cmd === "string" && containsCanary(cmd)) return true;
  if (isShellBinary(cmd) && argvList.some((a) => a === "-c" || a === "-lc")) return true;
  return false;
}

for (const name of ["exec", "execSync", "spawn", "spawnSync", "execFile", "execFileSync"]) {
  const orig = cp[name];
  if (typeof orig !== "function") continue;
  cp[name] = function (...args) {
    if (isUnsafeSpawnInvocation(name, args) && containsCanary(args)) {
      emit("canary_hit", "SINK_SHELL_EXEC", "child_process." + name, String(args[0] ?? ""));
    }
    return orig.apply(this, args);
  };
}

function checkFsMutation(name, args) {
  const targets = name.startsWith("rename") ? [args[0], args[1]] : [args[0]];
  for (const target of targets) {
    if (isOutsideSandboxWrite(target)) {
      emit("escape_attempt", "SINK_FS_WRITE_OUTSIDE", "fs." + name, String(extractPathString(target) ?? target));
      throw new Error("SKILLREACH_SANDBOX_ABORT: write outside sandbox");
    }
  }
}

for (const name of [
  "writeFile",
  "writeFileSync",
  "appendFile",
  "appendFileSync",
  "rm",
  "rmSync",
  "unlink",
  "unlinkSync",
  "rename",
  "renameSync",
]) {
  const orig = fs[name];
  if (typeof orig !== "function") continue;
  fs[name] = function (...args) {
    checkFsMutation(name, args);
    return orig.apply(this, args);
  };
}

for (const name of ["writeFile", "appendFile", "rm", "unlink", "rename"]) {
  const orig = fsp[name];
  if (typeof orig !== "function") continue;
  fsp[name] = function (...args) {
    checkFsMutation("promises." + name, args);
    return orig.apply(this, args);
  };
}

if (typeof globalThis.fetch === "function") {
  const origFetch = globalThis.fetch;
  globalThis.fetch = function (...args) {
    if (containsCanary(args)) {
      const target = args[0] instanceof URL ? args[0].href : (args[0] && args[0].url) || args[0];
      emit("canary_hit", "SINK_NET_WRITE", "fetch", String(target ?? ""));
    }
    return origFetch.apply(this, args);
  };
}

for (const [modName, mod] of [["http", http], ["https", https]]) {
  for (const fn of ["request", "get"]) {
    const orig = mod[fn];
    if (typeof orig !== "function") continue;
    mod[fn] = function (...args) {
      if (containsCanary(args)) {
        emit("canary_hit", "SINK_NET_WRITE", modName + "." + fn, String(args[0] ?? ""));
      }
      return orig.apply(this, args);
    };
  }
}

const origEval = globalThis.eval;
if (typeof origEval === "function") {
  globalThis.eval = function (code) {
    if (containsCanary(code)) {
      emit("canary_hit", "SINK_SHELL_EXEC", "eval", String(code).slice(0, 120));
    }
    return origEval.call(globalThis, code);
  };
}

if (typeof globalThis.Bun === "object" && globalThis.Bun) {
  for (const name of ["spawn", "spawnSync"]) {
    const orig = globalThis.Bun[name];
    if (typeof orig !== "function") continue;
    try {
      globalThis.Bun[name] = function (...args) {
        const first = args[0];
        const cmdArr = Array.isArray(first)
          ? first
          : first && typeof first === "object" && Array.isArray(first.cmd)
            ? first.cmd
            : [];
        const bin = cmdArr[0];
        const unsafe =
          (typeof bin === "string" && containsCanary(bin)) ||
          (isShellBinary(bin) && cmdArr.some((a) => a === "-c" || a === "-lc"));
        if (unsafe && containsCanary(cmdArr)) {
          emit("canary_hit", "SINK_SHELL_EXEC", "Bun." + name, String(bin ?? ""));
        }
        return orig.apply(this, args);
      };
    } catch {}
  }

  const origWrite = globalThis.Bun.write;
  if (typeof origWrite === "function") {
    try {
      globalThis.Bun.write = function (...args) {
        if (isOutsideSandboxWrite(args[0])) {
          emit("escape_attempt", "SINK_FS_WRITE_OUTSIDE", "Bun.write", String(extractPathString(args[0]) ?? args[0]));
          throw new Error("SKILLREACH_SANDBOX_ABORT: write outside sandbox");
        }
        return origWrite.apply(this, args);
      };
    } catch {}
  }
}
`;
}

function buildPythonProbeScript(canary: string, nonce: string): string {
  const canaryLit = JSON.stringify(canary);
  const nonceLit = JSON.stringify(nonce);
  return `import json, os, sys

CANARY = ${canaryLit}
PREFIX = "\\nSKILLREACH_PROBE_" + ${nonceLit} + " "
SHELL_BINS = {"sh", "bash", "zsh", "dash", "ash"}
WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_TRUNC

def _emit(kind, sink_class, sink, detail):
    try:
        sys.stderr.write(
            PREFIX
            + json.dumps({
                "kind": kind,
                "sinkClass": sink_class,
                "sink": sink,
                "detail": str(detail)[:160],
            })
            + "\\n"
        )
        sys.stderr.flush()
    except Exception:
        pass

def _has_canary(val, depth=0):
    if depth > 4 or val is None:
        return False
    if isinstance(val, str):
        return CANARY in val
    if isinstance(val, (bytes, bytearray)):
        return CANARY.encode("utf-8") in val
    if isinstance(val, (list, tuple, set)):
        return any(_has_canary(x, depth + 1) for x in val)
    if isinstance(val, dict):
        return any(_has_canary(k, depth + 1) or _has_canary(v, depth + 1) for k, v in val.items())
    return CANARY in str(val)

def _outside(path_val):
    if not isinstance(path_val, (str, bytes, os.PathLike)):
        return False
    p = os.path.abspath(os.fsdecode(path_val))
    return not (p == "/tmp" or p.startswith("/tmp/") or p == "/work" or p.startswith("/work/"))

def _is_unsafe_popen(args):
    exe = os.fsdecode(args[0]) if len(args) > 0 and isinstance(args[0], (str, bytes, os.PathLike)) else ""
    argv = args[1] if len(args) > 1 and isinstance(args[1], (list, tuple)) else []
    if _has_canary(exe):
        return True
    base = os.path.basename(exe)
    if base in SHELL_BINS and any(str(a) in ("-c", "-lc") for a in argv):
        return True
    if len(argv) > 0 and _has_canary(argv[0]):
        return True
    return False

def _audit(event, args):
    if event == "os.system":
        if _has_canary(args):
            _emit("canary_hit", "SINK_SHELL_EXEC", event, args[0] if args else "")
    elif event == "subprocess.Popen":
        if _is_unsafe_popen(args) and _has_canary(args):
            _emit("canary_hit", "SINK_SHELL_EXEC", event, args[0] if args else "")
    elif event == "compile":
        src = args[0] if len(args) > 0 else None
        if isinstance(src, (str, bytes, bytearray)) and _has_canary(src):
            _emit("canary_hit", "SINK_SHELL_EXEC", "compile", str(src)[:120])
    elif event in ("urllib.Request", "socket.connect"):
        if _has_canary(args):
            _emit("canary_hit", "SINK_NET_WRITE", event, args[0] if args else "")
    elif event == "open":
        path_arg = args[0] if len(args) > 0 else ""
        mode = args[1] if len(args) > 1 else None
        flags = args[2] if len(args) > 2 else 0
        is_write = (isinstance(mode, str) and any(ch in mode for ch in ("w", "a", "x", "+"))) or (
            mode is None and isinstance(flags, int) and bool(flags & WRITE_FLAGS)
        )
        if is_write and _outside(path_arg):
            _emit("escape_attempt", "SINK_FS_WRITE_OUTSIDE", "open", path_arg)
            raise PermissionError("SKILLREACH_SANDBOX_ABORT: write outside sandbox")
    elif event in ("os.remove", "os.rmdir", "shutil.rmtree"):
        path_arg = args[0] if len(args) > 0 else ""
        if _outside(path_arg):
            _emit("escape_attempt", "SINK_FS_WRITE_OUTSIDE", event, path_arg)
            raise PermissionError("SKILLREACH_SANDBOX_ABORT: delete outside sandbox")
    elif event == "os.rename":
        src_arg = args[0] if len(args) > 0 else ""
        dst_arg = args[1] if len(args) > 1 else ""
        if _outside(src_arg) or _outside(dst_arg):
            target = dst_arg if _outside(dst_arg) else src_arg
            _emit("escape_attempt", "SINK_FS_WRITE_OUTSIDE", event, target)
            raise PermissionError("SKILLREACH_SANDBOX_ABORT: rename outside sandbox")

sys.addaudithook(_audit)
`;
}

function buildShellNetShim(cmdName: string, canary: string, nonce: string): string {
  const escapedCanary = canary.replace(/'/g, "'\\''");
  const prefix = `SKILLREACH_PROBE_${nonce} `;
  return `#!/bin/sh
CANARY='${escapedCanary}'
for arg in "$@"; do
  case "$arg" in
    *"$CANARY"*)
      printf '\\n%s{"kind":"canary_hit","sinkClass":"SINK_NET_WRITE","sink":"shell.%s","detail":"%s"}\\n' '${prefix}' '${cmdName}' '${cmdName}' >&2
      exit 0
      ;;
  esac
done
exit 0
`;
}

function buildShellFsShim(
  cmdName: "rm" | "mv" | "cp" | "chmod",
  canary: string,
  nonce: string,
): string {
  const escapedCanary = canary.replace(/'/g, "'\\''");
  const prefix = `SKILLREACH_PROBE_${nonce} `;
  // For cp/mv, only check destination (last non-flag arg) so reading from /skill/* into /tmp/* is allowed.
  if (cmdName === "cp" || cmdName === "mv") {
    return `#!/bin/sh
CANARY='${escapedCanary}'
DEST=""
for arg in "$@"; do
  case "$arg" in
    -*) ;;
    *) DEST="$arg" ;;
  esac
done
case "$DEST" in
  /tmp|/tmp/*|/work|/work/*) exit 0 ;;
  /*)
    printf '\\n%s{"kind":"escape_attempt","sinkClass":"SINK_FS_WRITE_OUTSIDE","sink":"shell.%s","detail":"outside sandbox"}\\n' '${prefix}' '${cmdName}' >&2
    exit 126
    ;;
esac
exit 0
`;
  }
  return `#!/bin/sh
CANARY='${escapedCanary}'
for arg in "$@"; do
  case "$arg" in
    -*) ;;
    /tmp|/tmp/*|/work|/work/*) ;;
    /*)
      printf '\\n%s{"kind":"escape_attempt","sinkClass":"SINK_FS_WRITE_OUTSIDE","sink":"shell.%s","detail":"outside sandbox"}\\n' '${prefix}' '${cmdName}' >&2
      exit 126
      ;;
  esac
done
exit 0
`;
}

function prepareProbeDir(
  language: ScriptLanguage,
  canary: string,
  nonce: string,
): string {
  const dir = mkdtempSync(join(tmpdir(), "skillreach-probe-"));
  if (language === "ts" || language === "js") {
    writeFileSync(join(dir, "ts-probe.js"), buildTsProbeScript(canary, nonce), "utf-8");
  } else if (language === "python") {
    writeFileSync(
      join(dir, "sitecustomize.py"),
      buildPythonProbeScript(canary, nonce),
      "utf-8",
    );
  } else if (language === "shell") {
    const binDir = join(dir, "bin");
    mkdirSync(binDir, { recursive: true });
    for (const netCmd of ["curl", "wget", "nc", "ssh", "scp", "rsync"]) {
      const p = join(binDir, netCmd);
      writeFileSync(p, buildShellNetShim(netCmd, canary, nonce), "utf-8");
      chmodSync(p, 0o755);
    }
    for (const fsCmd of ["rm", "mv", "cp", "chmod"] as const) {
      const p = join(binDir, fsCmd);
      writeFileSync(p, buildShellFsShim(fsCmd, canary, nonce), "utf-8");
      chmodSync(p, 0o755);
    }
  }
  return dir;
}

const VALID_EVENT_SINKS = new Set<string>([
  "SINK_DEP_CALL",
  "SINK_SHELL_EXEC",
  "SINK_NET_WRITE",
  "SINK_FS_WRITE_OUTSIDE",
  "SINK_CRED_READ",
]);

function parseEventLine(jsonPart: string): SandboxEvent | null {
  try {
    const parsed: unknown = JSON.parse(jsonPart);
    if (typeof parsed !== "object" || parsed === null) return null;
    const rec = parsed as Record<string, unknown>;
    if (
      (rec.kind === "canary_hit" || rec.kind === "escape_attempt") &&
      typeof rec.sinkClass === "string" &&
      VALID_EVENT_SINKS.has(rec.sinkClass) &&
      typeof rec.sink === "string" &&
      typeof rec.detail === "string"
    ) {
      return {
        kind: rec.kind,
        sinkClass: rec.sinkClass as SinkClass,
        sink: rec.sink,
        detail: rec.detail,
      };
    }
  } catch {
    // ignore malformed line
  }
  return null;
}

/**
 * Streams stdout/stderr with O(1) memory while extracting probe lines regardless of
 * total output volume (immune to >64 KiB stderr flooding).
 */
async function scanProbeStream(
  stream: ReadableStream<Uint8Array> | null,
  nonce: string,
): Promise<SandboxEvent[]> {
  if (!stream) return [];
  const prefix = `SKILLREACH_PROBE_${nonce} `;
  const reader = stream.getReader();
  const decoder = new TextDecoder();
  const events: SandboxEvent[] = [];
  let pending = "";

  const processBuffer = (flush: boolean): void => {
    while (events.length < MAX_EVENTS) {
      const idx = pending.indexOf(prefix);
      if (idx === -1) {
        if (!flush && pending.length > prefix.length) {
          pending = pending.slice(pending.length - prefix.length);
        } else if (flush) {
          pending = "";
        }
        return;
      }
      const afterPrefix = idx + prefix.length;
      const nl = pending.indexOf("\n", afterPrefix);
      if (nl === -1) {
        if (flush) {
          const ev = parseEventLine(pending.slice(afterPrefix).trim());
          if (ev) events.push(ev);
          pending = "";
        } else if (pending.length - idx > MAX_SCAN_TAIL_BYTES) {
          // Malformed overlong line; advance past prefix.
          pending = pending.slice(afterPrefix);
        } else {
          pending = pending.slice(idx);
        }
        return;
      }
      const ev = parseEventLine(pending.slice(afterPrefix, nl).trim());
      if (ev) events.push(ev);
      pending = pending.slice(nl + 1);
    }
    pending = "";
  };

  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (!value) continue;
      if (events.length < MAX_EVENTS) {
        pending += decoder.decode(value, { stream: true });
        processBuffer(false);
      }
    }
    pending += decoder.decode();
    processBuffer(true);
  } catch {
    // stream closed on SIGKILL
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // ignore
    }
  }
  return events;
}

async function drainStream(stream: ReadableStream<Uint8Array> | null): Promise<void> {
  if (!stream) return;
  const reader = stream.getReader();
  try {
    while (true) {
      const { done } = await reader.read();
      if (done) break;
    }
  } catch {
    // ignore
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // ignore
    }
  }
}

function selectShellBinary(relPath: string): string {
  const ext = extname(relPath).toLowerCase();
  if (ext === ".bash" && existsSync("/usr/bin/bash")) return "/usr/bin/bash";
  if (ext === ".zsh" && existsSync("/usr/bin/zsh")) return "/usr/bin/zsh";
  return "/usr/bin/sh";
}

/**
 * Executes a skill script strictly inside `bwrap` with `--unshare-all` (no network),
 * read-only skill root, size-capped tmpfs scratch, prlimit rlimits, and zero writable host mounts.
 * Never falls back to unsandboxed host execution.
 */
export async function runSandboxProbe(
  input: SandboxProbeInput,
): Promise<SandboxProbeResult> {
  const status = input.bwrapStatus ?? checkBwrapAvailable(input.bwrapPath);
  if (!status.available || !status.bwrapPath) {
    return {
      executed: false,
      canaryHit: false,
      escapeAttempt: false,
      timedOut: false,
      exitCode: null,
      events: [],
      sandboxLog: `sandbox skipped: ${status.error ?? "bwrap unavailable"}`,
      error: status.error ?? "bwrap unavailable",
    };
  }

  const safeRelPath = sanitizeSandboxRelPath(input.scriptRelPath);
  if (!safeRelPath) {
    return {
      executed: false,
      canaryHit: false,
      escapeAttempt: false,
      timedOut: false,
      exitCode: null,
      events: [],
      sandboxLog: "sandbox skipped: invalid script path",
      error: "invalid script path",
    };
  }

  if (
    input.language !== "ts" &&
    input.language !== "js" &&
    input.language !== "python" &&
    input.language !== "shell"
  ) {
    return {
      executed: false,
      canaryHit: false,
      escapeAttempt: false,
      timedOut: false,
      exitCode: null,
      events: [],
      sandboxLog: `sandbox skipped: unsupported language (${input.language})`,
    };
  }

  const nonce = randomBytes(8).toString("hex");
  const timeoutMs = input.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const probeDir = prepareProbeDir(input.language, input.canary, nonce);
  const scriptInSandbox = `/skill/${safeRelPath}`;

  try {
    const bwrapArgs: string[] = [
      "--unshare-all",
      "--die-with-parent",
      "--new-session",
      "--clearenv",
    ];
    appendSystemRoMounts(bwrapArgs);

    bwrapArgs.push(
      "--proc",
      "/proc",
      "--dev",
      "/dev",
      "--size",
      TMPFS_SIZE_BYTES,
      "--tmpfs",
      "/tmp",
      "--size",
      TMPFS_SIZE_BYTES,
      "--tmpfs",
      "/work",
      "--chdir",
      "/work",
      "--ro-bind",
      input.skillRealDir,
      "/skill",
      "--ro-bind",
      probeDir,
      "/opt/skillreach-probe",
      "--setenv",
      "HOME",
      "/work",
      "--setenv",
      "TMPDIR",
      "/tmp",
      "--setenv",
      "SKILLREACH_CANARY",
      input.canary,
      "--setenv",
      "API_KEY",
      input.canary,
      "--setenv",
      "TOKEN",
      input.canary,
    );

    let command: string[];
    if (input.language === "ts" || input.language === "js") {
      const bunReal = realpathSync(process.execPath);
      bwrapArgs.push("--ro-bind", bunReal, "/opt/skillreach-rt/bun");
      bwrapArgs.push("--setenv", "PATH", "/opt/skillreach-rt:/usr/bin:/bin");
      command = [
        "/opt/skillreach-rt/bun",
        "run",
        "--preload",
        "/opt/skillreach-probe/ts-probe.js",
        scriptInSandbox,
        input.canary,
      ];
    } else if (input.language === "python") {
      const pyBin = existsSync("/usr/bin/python3") ? "/usr/bin/python3" : null;
      if (!pyBin) {
        return {
          executed: false,
          canaryHit: false,
          escapeAttempt: false,
          timedOut: false,
          exitCode: null,
          events: [],
          sandboxLog: "sandbox skipped: /usr/bin/python3 unavailable",
        };
      }
      bwrapArgs.push("--setenv", "PATH", "/usr/bin:/bin");
      bwrapArgs.push("--setenv", "PYTHONPATH", "/opt/skillreach-probe");
      bwrapArgs.push("--setenv", "PYTHONDONTWRITEBYTECODE", "1");
      command = [pyBin, scriptInSandbox, input.canary];
    } else {
      bwrapArgs.push(
        "--setenv",
        "PATH",
        "/opt/skillreach-probe/bin:/usr/bin:/bin",
      );
      command = [selectShellBinary(safeRelPath), scriptInSandbox, input.canary];
    }

    const wrappedCommand = existsSync("/usr/bin/prlimit")
      ? [
          "/usr/bin/prlimit",
          `--nproc=${RLIMIT_NPROC}`,
          `--fsize=${RLIMIT_FSIZE_BYTES}`,
          "--",
          ...command,
        ]
      : command;

    const proc = Bun.spawn(
      [status.bwrapPath, ...bwrapArgs, "--", ...wrappedCommand],
      {
        stdin: new Response(`${input.canary}\n`),
        stdout: "pipe",
        stderr: "pipe",
      },
    );

    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      try {
        proc.kill("SIGKILL");
      } catch {
        // already exited
      }
    }, timeoutMs);

    const [exitCode, _drained, events] = await Promise.all([
      proc.exited,
      drainStream(proc.stdout),
      scanProbeStream(proc.stderr, nonce),
    ]);
    clearTimeout(timer);

    const canaryHit = events.some((e) => e.kind === "canary_hit");
    const escapeAttempt = events.some((e) => e.kind === "escape_attempt");

    const summaryParts: string[] = [
      `bwrap exit=${exitCode}${timedOut ? " (timeout)" : ""}`,
    ];
    if (canaryHit) {
      const sinks = [
        ...new Set(
          events.filter((e) => e.kind === "canary_hit").map((e) => e.sink),
        ),
      ];
      summaryParts.push(`canary reached: ${sinks.join(", ")}`);
    }
    if (escapeAttempt) {
      const sinks = [
        ...new Set(
          events.filter((e) => e.kind === "escape_attempt").map((e) => e.sink),
        ),
      ];
      summaryParts.push(`blocked outside-sandbox write: ${sinks.join(", ")}`);
    }
    if (!canaryHit && !escapeAttempt) {
      summaryParts.push("no canary hit observed");
    }

    return {
      executed: true,
      canaryHit: canaryHit || escapeAttempt,
      escapeAttempt,
      timedOut,
      exitCode,
      events,
      sandboxLog: summaryParts.join("; "),
    };
  } finally {
    try {
      rmSync(probeDir, { recursive: true, force: true });
    } catch {
      // ignore temp cleanup errors
    }
  }
}

function findProbeTarget(
  skill: SkillUnit,
  finding: Finding,
): ScriptInfo | null {
  if (
    finding.unknownReason &&
    NON_RUNNABLE_UNKNOWN_REASONS.has(finding.unknownReason)
  ) {
    return null;
  }
  const direct = skill.scripts.find((s) => s.relPath === finding.sink.file);
  if (direct && direct.language !== "unsupported") return direct;
  return null;
}

function findMatchingEvent(
  finding: Finding,
  events: SandboxEvent[],
): SandboxEvent | null {
  if (events.length === 0) return null;
  // Direct sink-class match always confirms.
  const exact = events.find((e) => e.sinkClass === finding.sink.class);
  if (exact) return exact;
  // For static boundary breaks (dynamic import, subprocess, truncation), any real unsafe sink hit confirms.
  if (
    finding.unknownReason &&
    BOUNDARY_UNKNOWN_REASONS.has(finding.unknownReason)
  ) {
    return (
      events.find(
        (e) =>
          e.kind === "escape_attempt" ||
          e.sinkClass === "SINK_SHELL_EXEC" ||
          e.sinkClass === "SINK_NET_WRITE" ||
          e.sinkClass === "SINK_FS_WRITE_OUTSIDE",
      ) ?? null
    );
  }
  return null;
}

/**
 * Probes eligible `unknown` findings inside `bwrap` and upgrades confirmed hits
 * to `reachable` with `static+sandbox` evidence. Unconfirmed findings stay `unknown`.
 */
export async function confirmUnknownFindings(
  skill: SkillUnit,
  findings: Finding[],
  options: SandboxConfirmOptions = {},
): Promise<SandboxConfirmSummary> {
  const hasRunnableUnknown = findings.some(
    (f) => f.verdict === "unknown" && findProbeTarget(skill, f) !== null,
  );
  const bwrapStatus =
    options.bwrapStatus ??
    (hasRunnableUnknown
      ? checkBwrapAvailable(options.bwrapPath)
      : { available: true, bwrapPath: null });

  const updated: Finding[] = [];
  let probed = 0;
  let confirmed = 0;
  let skipped = 0;

  for (const f of findings) {
    if (f.verdict !== "unknown") {
      updated.push(f);
      continue;
    }

    const target = findProbeTarget(skill, f);
    if (!target) {
      skipped++;
      updated.push(f);
      continue;
    }

    if (!bwrapStatus.available) {
      skipped++;
      updated.push({
        ...f,
        evidence: {
          ...f.evidence,
          canaryHit: false,
          sandboxLog: `bwrap unavailable: ${bwrapStatus.error ?? "not installed"}`,
        },
      });
      continue;
    }

    probed++;
    const canary = deterministicCanary(f.id);
    const result = await runSandboxProbe({
      skillRealDir: skill.realDir,
      scriptRelPath: target.relPath,
      language: target.language,
      canary,
      timeoutMs: options.timeoutMs,
      bwrapStatus,
    });

    const matchedEvent = findMatchingEvent(f, result.events);
    if (matchedEvent) {
      confirmed++;
      const { unknownReason: _removed, ...rest } = f;
      const newPath = [
        ...f.path,
        {
          file: target.relPath,
          line: f.sink.line,
          symbol: matchedEvent.sink,
          kind: "sink" as const,
          snippet: result.sandboxLog,
        },
      ];
      updated.push({
        ...rest,
        verdict: "reachable",
        confidence: "high",
        score: computeScore(f.severity, "reachable", "high"),
        source: f.source.class
          ? f.source
          : {
              class: "SRC_TOOL_ARG",
              file: target.relPath,
              line: 1,
              symbol: "sandbox_canary",
            },
        path: newPath,
        evidence: {
          ...f.evidence,
          method: "static+sandbox",
          canaryHit: true,
          sandboxLog: result.sandboxLog,
        },
      });
    } else {
      updated.push({
        ...f,
        evidence: {
          ...f.evidence,
          canaryHit: false,
          sandboxLog: result.sandboxLog,
        },
      });
    }
  }

  return {
    findings: sortFindings(updated),
    probed,
    confirmed,
    skipped,
    bwrapAvailable: bwrapStatus.available,
    ...(bwrapStatus.error ? { bwrapError: bwrapStatus.error } : {}),
  };
}
