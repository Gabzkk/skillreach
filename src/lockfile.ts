import { readFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import type { DepResolutionResult, LockfileDep } from "./types";
import { isPlainRecord } from "./utils";

/** Single-pass JSONC -> strict JSON stripper (comments + trailing commas, string-aware). */
export function stripJsonc(input: string): string {
  let out = "";
  let inString = false;
  let escape = false;
  let i = 0;

  while (i < input.length) {
    const ch = input[i] ?? "";
    const next = input[i + 1] ?? "";

    if (inString) {
      out += ch;
      if (escape) {
        escape = false;
      } else if (ch === "\\") {
        escape = true;
      } else if (ch === '"') {
        inString = false;
      }
      i++;
      continue;
    }

    if (ch === '"') {
      inString = true;
      out += ch;
      i++;
      continue;
    }

    if (ch === "/" && next === "/") {
      i += 2;
      while (i < input.length && input[i] !== "\n") i++;
      continue;
    }

    if (ch === "/" && next === "*") {
      i += 2;
      while (i < input.length && !(input[i] === "*" && input[i + 1] === "/")) i++;
      i += 2;
      continue;
    }

    if (ch === ",") {
      // Look ahead past whitespace and comments outside strings for closing `}` or `]`.
      let j = i + 1;
      while (j < input.length) {
        const c = input[j] ?? "";
        const n = input[j + 1] ?? "";
        if (c === " " || c === "\t" || c === "\r" || c === "\n") {
          j++;
        } else if (c === "/" && n === "/") {
          j += 2;
          while (j < input.length && input[j] !== "\n") j++;
        } else if (c === "/" && n === "*") {
          j += 2;
          while (j < input.length && !(input[j] === "*" && input[j + 1] === "/")) j++;
          j += 2;
        } else {
          break;
        }
      }
      const closing = input[j];
      if (closing === "}" || closing === "]") {
        i++;
        continue;
      }
    }

    out += ch;
    i++;
  }

  return out;
}

function splitNpmSpec(spec: string): { name: string; version: string } | null {
  const trimmed = spec.trim();
  if (!trimmed) return null;
  const atIndex = trimmed.startsWith("@")
    ? trimmed.indexOf("@", 1)
    : trimmed.indexOf("@");
  if (atIndex <= 0) return null;
  const name = trimmed.slice(0, atIndex);
  const version = trimmed.slice(atIndex + 1);
  if (!name || !version) return null;
  return { name, version };
}

export interface LockParseOutcome {
  ok: boolean;
  deps: LockfileDep[];
}

export function parseBunLockChecked(
  content: string,
  sourceFile: string,
): LockParseOutcome {
  let parsed: unknown;
  try {
    parsed = JSON.parse(stripJsonc(content));
  } catch {
    return { ok: false, deps: [] };
  }
  if (!isPlainRecord(parsed) || !isPlainRecord(parsed.packages)) {
    return { ok: false, deps: [] };
  }

  const deps: LockfileDep[] = [];
  for (const entry of Object.values(parsed.packages)) {
    if (!Array.isArray(entry) || typeof entry[0] !== "string") continue;
    const parts = splitNpmSpec(entry[0]);
    if (!parts) continue;
    deps.push({
      ecosystem: "npm",
      name: parts.name,
      version: parts.version,
      sourceFile,
    });
  }
  return { ok: true, deps };
}

export function parseBunLock(content: string, sourceFile: string): LockfileDep[] {
  return parseBunLockChecked(content, sourceFile).deps;
}

export function parsePackageLockChecked(
  content: string,
  sourceFile: string,
): LockParseOutcome {
  let parsed: unknown;
  try {
    parsed = JSON.parse(content);
  } catch {
    return { ok: false, deps: [] };
  }
  if (!isPlainRecord(parsed)) return { ok: false, deps: [] };

  const deps: LockfileDep[] = [];
  const seen = new Set<string>();
  const add = (name: string, version: string) => {
    const key = `${name}@${version}`;
    if (seen.has(key)) return;
    seen.add(key);
    deps.push({ ecosystem: "npm", name, version, sourceFile });
  };

  if (isPlainRecord(parsed.packages)) {
    for (const [pkgPath, meta] of Object.entries(parsed.packages)) {
      if (!pkgPath || !isPlainRecord(meta) || typeof meta.version !== "string") continue;
      const idx = pkgPath.lastIndexOf("node_modules/");
      if (idx === -1) continue;
      const name = pkgPath.slice(idx + "node_modules/".length);
      if (name) add(name, meta.version);
    }
    return { ok: true, deps };
  }

  if (isPlainRecord(parsed.dependencies)) {
    const walkV1 = (tree: Record<string, unknown>) => {
      for (const [name, meta] of Object.entries(tree)) {
        if (!isPlainRecord(meta)) continue;
        if (typeof meta.version === "string") add(name, meta.version);
        if (isPlainRecord(meta.dependencies)) walkV1(meta.dependencies);
      }
    };
    walkV1(parsed.dependencies);
    return { ok: true, deps };
  }

  return { ok: false, deps: [] };
}

export function parsePackageLock(
  content: string,
  sourceFile: string,
): LockfileDep[] {
  return parsePackageLockChecked(content, sourceFile).deps;
}

export function parseUvLockChecked(
  content: string,
  sourceFile: string,
): LockParseOutcome {
  if (!/^\[\[package\]\]\s*$/m.test(content)) {
    return { ok: false, deps: [] };
  }
  const deps: LockfileDep[] = [];
  const blocks = content.split(/^\[\[package\]\]\s*$/m).slice(1);
  for (const block of blocks) {
    // Only scan top-level keys of this [[package]] entry before any nested [table] header.
    const head = block.split(/^\s*\[/m, 1)[0] ?? "";
    const nameMatch = head.match(/^\s*name\s*=\s*(?:"([^"]+)"|'([^']+)')/m);
    const verMatch = head.match(/^\s*version\s*=\s*(?:"([^"]+)"|'([^']+)')/m);
    const name = nameMatch?.[1] ?? nameMatch?.[2];
    const version = verMatch?.[1] ?? verMatch?.[2];
    if (name && version) {
      deps.push({ ecosystem: "PyPI", name, version, sourceFile });
    }
  }
  return { ok: true, deps };
}

export function parseUvLock(content: string, sourceFile: string): LockfileDep[] {
  return parseUvLockChecked(content, sourceFile).deps;
}

const PINNED_REQ_RE =
  /^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*===?\s*([A-Za-z0-9][A-Za-z0-9.\-+!]*)$/;

export function parseRequirementsTxt(
  content: string,
  sourceFile: string,
): { deps: LockfileDep[]; unpinnedLines: string[] } {
  const deps: LockfileDep[] = [];
  const unpinnedLines: string[] = [];

  // Rejoin backslash-continued lines (common with --hash=sha256:...)
  const joined = content.replace(/\\\r?\n/g, " ");

  for (const rawLine of joined.split("\n")) {
    const stripped = rawLine
      .split("#", 1)[0]
      ?.split(";", 1)[0]
      ?.replace(/\s+--[A-Za-z0-9_-]+(?:=[^\s]+|\s+[^\s-]+)?/g, "")
      .trim() ?? "";
    if (!stripped || stripped.startsWith("-")) continue;
    const match = stripped.match(PINNED_REQ_RE);
    if (match?.[1] && match[2]) {
      deps.push({
        ecosystem: "PyPI",
        name: match[1],
        version: match[2],
        sourceFile,
      });
    } else {
      unpinnedLines.push(stripped);
    }
  }
  return { deps, unpinnedLines };
}

function packageJsonHasDeps(absPath: string): boolean {
  try {
    const parsed: unknown = JSON.parse(readFileSync(absPath, "utf-8"));
    if (!isPlainRecord(parsed)) return true;
    const d = isPlainRecord(parsed.dependencies) ? Object.keys(parsed.dependencies).length : 0;
    const opt = isPlainRecord(parsed.optionalDependencies)
      ? Object.keys(parsed.optionalDependencies).length
      : 0;
    return d > 0 || opt > 0;
  } catch {
    return true;
  }
}

export function resolveSkillDependencies(
  skillRealDir: string,
  manifests: string[],
  lockfiles: string[],
): DepResolutionResult {
  const deps: LockfileDep[] = [];
  const seen = new Set<string>();
  const unknownReasons: DepResolutionResult["unknownReasons"] = [];
  // Scope coverage per directory: `${dir}:${ecosystem}`
  const coveredDirEco = new Set<string>();
  const pendingUnpinnedReqs: Array<{ dir: string; file: string; count: number }> = [];

  const pushDep = (dep: LockfileDep) => {
    const key = `${dep.ecosystem}:${dep.name}@${dep.version}`;
    if (seen.has(key)) return;
    seen.add(key);
    deps.push(dep);
  };

  for (const rel of lockfiles) {
    const fileName = basename(rel);
    const dir = dirname(rel);
    let content: string;
    try {
      content = readFileSync(join(skillRealDir, rel), "utf-8");
    } catch {
      continue;
    }

    if (fileName === "bun.lock") {
      const outcome = parseBunLockChecked(content, rel);
      if (outcome.ok) {
        coveredDirEco.add(`${dir}:npm`);
        for (const dep of outcome.deps) pushDep(dep);
      }
    } else if (fileName === "package-lock.json") {
      const outcome = parsePackageLockChecked(content, rel);
      if (outcome.ok) {
        coveredDirEco.add(`${dir}:npm`);
        for (const dep of outcome.deps) pushDep(dep);
      }
    } else if (fileName === "uv.lock") {
      const outcome = parseUvLockChecked(content, rel);
      if (outcome.ok) {
        coveredDirEco.add(`${dir}:PyPI`);
        for (const dep of outcome.deps) pushDep(dep);
      }
    } else if (fileName === "requirements.txt") {
      const parsed = parseRequirementsTxt(content, rel);
      for (const dep of parsed.deps) pushDep(dep);
      if (parsed.deps.length > 0 && parsed.unpinnedLines.length === 0) {
        coveredDirEco.add(`${dir}:PyPI`);
      }
      if (parsed.unpinnedLines.length > 0) {
        pendingUnpinnedReqs.push({ dir, file: rel, count: parsed.unpinnedLines.length });
      }
    }
  }

  for (const req of pendingUnpinnedReqs) {
    if (!coveredDirEco.has(`${req.dir}:PyPI`)) {
      unknownReasons.push({
        reason: "UNKNOWN_NO_LOCKFILE",
        file: req.file,
        detail: `${req.count} unpinned Python requirement(s) in ${req.file}`,
      });
    }
  }

  for (const rel of manifests) {
    const fileName = basename(rel);
    const dir = dirname(rel);
    if (fileName === "package.json" && !coveredDirEco.has(`${dir}:npm`)) {
      if (packageJsonHasDeps(join(skillRealDir, rel))) {
        unknownReasons.push({
          reason: "UNKNOWN_NO_LOCKFILE",
          file: rel,
          detail: `${rel} declares dependencies with no valid npm/bun lockfile in ${dir}`,
        });
      }
    } else if (
      (fileName === "pyproject.toml" ||
        fileName === "setup.py" ||
        fileName === "setup.cfg") &&
      !coveredDirEco.has(`${dir}:PyPI`)
    ) {
      unknownReasons.push({
        reason: "UNKNOWN_NO_LOCKFILE",
        file: rel,
        detail: `${rel} has no valid uv.lock or fully pinned requirements.txt in ${dir}`,
      });
    }
  }

  return { deps, unknownReasons };
}
