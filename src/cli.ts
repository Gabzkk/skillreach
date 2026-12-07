import { existsSync, readFileSync, statSync } from "node:fs";
import { basename, resolve } from "node:path";
import packageJson from "../package.json";
import {
  buildInventory,
  defaultHarnessTrees,
  formatInventoryHuman,
} from "./inventory";
import { resolveSkillDependencies } from "./lockfile";
import {
  defaultOsvCachePath,
  lookupOsvVulnerabilities,
  type FetchLike,
} from "./osv";
import {
  applyMinVerdictToReport,
  buildScanReport,
  formatHumanReport,
  formatSarifReport,
  isValidVerdict,
} from "./report";
import {
  checkBwrapAvailable,
  confirmUnknownFindings,
  type BwrapStatus,
} from "./sandbox";
import { discoverSkills, type SkillTreeInput } from "./skill-discovery";
import { analyzeSkillStatic } from "./static-core";
import type { Finding, LockfileDep, OsvLookupResult, Verdict } from "./types";

const MAX_TIMEOUT_MS = 2_147_483_647;

export const CLI_VERSION: string =
  typeof packageJson.version === "string" ? packageJson.version : "0.1.0";

export interface CliIo {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  fetchImpl?: FetchLike;
  homeDir?: string;
  bwrapPath?: string;
}

const DEFAULT_IO: CliIo = {
  stdout: (text) => process.stdout.write(text),
  stderr: (text) => process.stderr.write(text),
};

const HELP_TEXT = `SkillReach v${CLI_VERSION} — reachability-ranked audit for AI agent skills

Usage:
  skillreach scan [dir...] [options]
  skillreach deps <skill-dir> [--json]
  skillreach cache warm [dir...] [--cache <path>]
  skillreach doctor [--cache <path>] [--json]
  skillreach --version | --help

Scan options:
  --inventory             Print corpus inventory by harness tree and skill class
  --json                  Emit ScanReport JSON (or InventoryReport with --inventory)
  --sarif                 Emit SARIF 2.1.0 report
  --min-verdict <v>       Filter findings: reachable | unknown | unreachable | ignored
  --cache <path>          Path to OSV cache JSON (default: ~/.cache/skillreach/osv-cache.json)
  --offline               Read OSV cache only; emit UNKNOWN_OSV_UNAVAILABLE on cache miss
  --anonymize             Strip $HOME and replace skill names with deterministic hashes
  --confirm-sandbox       Run bwrap canary probe on eligible unknown findings
  --timeout-ms <ms>       Sandbox probe timeout in milliseconds (default: 5000)

Notes:
  - When no <dir> is given, scans the 4 default harness trees (hermes, claude, agy-plugins, lifeos-runtime).
  - Never executes skill code outside bwrap; --confirm-sandbox is strictly opt-in.
`;

function resolveTreeInputs(
  dirs: string[],
  homeDir?: string,
): { ok: true; trees: SkillTreeInput[]; label: string } | { ok: false; error: string } {
  if (dirs.length === 0) {
    return {
      ok: true,
      trees: defaultHarnessTrees(homeDir),
      label: "default-trees",
    };
  }

  const trees: SkillTreeInput[] = [];
  const usedIds = new Map<string, number>();

  for (const raw of dirs) {
    const abs = resolve(raw);
    if (!existsSync(abs)) {
      return { ok: false, error: `Target directory does not exist: ${raw}` };
    }
    try {
      if (!statSync(abs).isDirectory()) {
        return { ok: false, error: `Target path is not a directory: ${raw}` };
      }
    } catch {
      return { ok: false, error: `Cannot inspect target directory: ${raw}` };
    }
    const base = basename(abs) || "root";
    const count = (usedIds.get(base) ?? 0) + 1;
    usedIds.set(base, count);
    const id = count === 1 ? base : `${base}-${count}`;
    trees.push({ id, root: abs });
  }

  const label = dirs.length === 1 ? (dirs[0] ?? ".") : `${dirs.length} dirs`;
  return { ok: true, trees, label };
}

function parsePositiveTimeout(raw: string | undefined): number | null {
  if (!raw || !/^\d+$/.test(raw)) return null;
  const num = Number(raw);
  if (!Number.isSafeInteger(num) || num <= 0 || num > MAX_TIMEOUT_MS) return null;
  return num;
}

interface ParsedScanArgs {
  dirs: string[];
  inventory: boolean;
  json: boolean;
  sarif: boolean;
  minVerdict?: Verdict;
  cachePath?: string;
  offline: boolean;
  anonymize: boolean;
  confirmSandbox: boolean;
  timeoutMs?: number;
}

function parseScanArgs(
  args: string[],
): { ok: true; value: ParsedScanArgs } | { ok: false; error: string } {
  const out: ParsedScanArgs = {
    dirs: [],
    inventory: false,
    json: false,
    sarif: false,
    offline: false,
    anonymize: false,
    confirmSandbox: false,
  };

  for (let i = 0; i < args.length; i++) {
    const arg = args[i] ?? "";
    if (arg === "--inventory") {
      out.inventory = true;
    } else if (arg === "--json") {
      out.json = true;
    } else if (arg === "--sarif") {
      out.sarif = true;
    } else if (arg === "--offline") {
      out.offline = true;
    } else if (arg === "--anonymize") {
      out.anonymize = true;
    } else if (arg === "--confirm-sandbox") {
      out.confirmSandbox = true;
    } else if (arg === "--min-verdict") {
      const val = args[++i];
      if (!val || !isValidVerdict(val)) {
        return {
          ok: false,
          error: `Invalid --min-verdict value: ${val ?? "(missing)"}. Expected reachable | unknown | unreachable | ignored.`,
        };
      }
      out.minVerdict = val;
    } else if (arg.startsWith("--min-verdict=")) {
      const val = arg.slice("--min-verdict=".length);
      if (!isValidVerdict(val)) {
        return {
          ok: false,
          error: `Invalid --min-verdict value: ${val}. Expected reachable | unknown | unreachable | ignored.`,
        };
      }
      out.minVerdict = val;
    } else if (arg === "--cache") {
      const val = args[++i];
      if (!val) return { ok: false, error: "Missing value for --cache" };
      out.cachePath = resolve(val);
    } else if (arg.startsWith("--cache=")) {
      const val = arg.slice("--cache=".length);
      if (!val) return { ok: false, error: "Missing value for --cache" };
      out.cachePath = resolve(val);
    } else if (arg === "--timeout-ms") {
      const val = args[++i];
      const num = parsePositiveTimeout(val);
      if (num === null) {
        return {
          ok: false,
          error: `Invalid --timeout-ms value: ${val ?? "(missing)"}. Expected integer in 1..${MAX_TIMEOUT_MS}.`,
        };
      }
      out.timeoutMs = num;
    } else if (arg.startsWith("--timeout-ms=")) {
      const val = arg.slice("--timeout-ms=".length);
      const num = parsePositiveTimeout(val);
      if (num === null) {
        return {
          ok: false,
          error: `Invalid --timeout-ms value: ${val}. Expected integer in 1..${MAX_TIMEOUT_MS}.`,
        };
      }
      out.timeoutMs = num;
    } else if (arg.startsWith("-")) {
      return { ok: false, error: `Unknown option: ${arg}` };
    } else {
      out.dirs.push(arg);
    }
  }

  if (out.json && out.sarif) {
    return { ok: false, error: "Cannot combine --json and --sarif" };
  }
  if (out.inventory && out.sarif) {
    return { ok: false, error: "Cannot combine --inventory and --sarif" };
  }
  return { ok: true, value: out };
}

async function handleScan(args: string[], io: CliIo): Promise<number> {
  const parsed = parseScanArgs(args);
  if (!parsed.ok) {
    io.stderr(`Error: ${parsed.error}\n`);
    return 2;
  }
  const opts = parsed.value;
  const resolved = resolveTreeInputs(opts.dirs, io.homeDir);
  if (!resolved.ok) {
    io.stderr(`Error: ${resolved.error}\n`);
    return 2;
  }

  if (opts.inventory) {
    const inv = buildInventory(resolved.trees, {
      anonymize: opts.anonymize,
      homeDir: io.homeDir,
    });
    if (opts.json) {
      io.stdout(`${JSON.stringify(inv, null, 2)}\n`);
    } else {
      io.stdout(formatInventoryHuman(inv));
    }
    return 0;
  }

  const discovery = discoverSkills(resolved.trees);
  const cachePath = opts.cachePath ?? defaultOsvCachePath();

  // Batch OSV lookup ONCE for all discovered skills and reuse the result per skill.
  let preloadedOsv: OsvLookupResult | undefined;
  if (discovery.skills.length > 0) {
    const allDeps: LockfileDep[] = [];
    for (const skill of discovery.skills) {
      const res = resolveSkillDependencies(
        skill.realDir,
        skill.manifests,
        skill.lockfiles,
      );
      allDeps.push(...res.deps);
    }
    preloadedOsv = await lookupOsvVulnerabilities(allDeps, {
      cachePath,
      offline: opts.offline,
      fetchImpl: io.fetchImpl,
    });
    if (preloadedOsv.cacheWriteWarning) {
      io.stderr(`Warning: OSV cache write failed: ${preloadedOsv.cacheWriteWarning}\n`);
    }
  }

  let sharedBwrapStatus: BwrapStatus | undefined;
  if (opts.confirmSandbox) {
    sharedBwrapStatus = checkBwrapAvailable(io.bwrapPath);
    if (!sharedBwrapStatus.available) {
      io.stderr(
        `Warning: --confirm-sandbox requested but bwrap is unavailable (${sharedBwrapStatus.error ?? "unknown"}). Unknown findings will not be probed.\n`,
      );
    }
  }

  const allFindings: Finding[] = [];
  for (const skill of discovery.skills) {
    const analysis = await analyzeSkillStatic(skill, {
      cachePath,
      offline: opts.offline,
      fetchImpl: io.fetchImpl,
      preloadedOsv,
    });
    let skillFindings = analysis.findings;
    if (opts.confirmSandbox) {
      const confirmed = await confirmUnknownFindings(skill, skillFindings, {
        timeoutMs: opts.timeoutMs,
        bwrapStatus: sharedBwrapStatus,
      });
      skillFindings = confirmed.findings;
    }
    allFindings.push(...skillFindings);
  }

  const report = buildScanReport({
    corpusSha256: discovery.corpusSha256,
    skillsScanned: discovery.skills.length,
    findings: allFindings,
    anonymize: opts.anonymize,
    homeDir: io.homeDir,
  });

  if (opts.sarif) {
    const sarif = formatSarifReport(report, CLI_VERSION, {
      minVerdict: opts.minVerdict,
    });
    io.stdout(`${JSON.stringify(sarif, null, 2)}\n`);
    return 0;
  }

  if (opts.json) {
    const outputReport = applyMinVerdictToReport(report, opts.minVerdict);
    io.stdout(`${JSON.stringify(outputReport, null, 2)}\n`);
    return 0;
  }

  const rawSkills = resolved.trees.reduce(
    (sum, t) =>
      sum + discovery.skills.filter((s) => s.trees.includes(t.id)).length,
    0,
  );
  io.stdout(
    formatHumanReport(report, {
      targetLabel: opts.anonymize ? "<redacted>" : resolved.label,
      minVerdict: opts.minVerdict,
      rawSkills,
    }),
  );
  return 0;
}

function handleDeps(args: string[], io: CliIo): number {
  let json = false;
  let targetDir: string | undefined;

  for (const arg of args) {
    if (arg === "--json") {
      json = true;
    } else if (arg.startsWith("-")) {
      io.stderr(`Error: Unknown option for deps: ${arg}\n`);
      return 2;
    } else if (!targetDir) {
      targetDir = arg;
    } else {
      io.stderr(`Error: Unexpected extra argument: ${arg}\n`);
      return 2;
    }
  }

  if (!targetDir) {
    io.stderr("Error: Missing <skill-dir>. Usage: skillreach deps <skill-dir> [--json]\n");
    return 2;
  }

  const abs = resolve(targetDir);
  if (!existsSync(abs) || !statSync(abs).isDirectory()) {
    io.stderr(`Error: Target directory does not exist: ${targetDir}\n`);
    return 2;
  }

  const discovery = discoverSkills([{ id: basename(abs) || "target", root: abs }]);
  if (discovery.skills.length === 0) {
    io.stderr(`Error: No SKILL.md found under ${targetDir}\n`);
    return 2;
  }

  const results = discovery.skills.map((skill) => {
    const resolved = resolveSkillDependencies(
      skill.realDir,
      skill.manifests,
      skill.lockfiles,
    );
    const verdict =
      resolved.unknownReasons.length > 0 || resolved.deps.length === 0
        ? "unknown"
        : "resolved";
    return {
      skill: skill.name,
      skillHash: skill.skillHash,
      verdict,
      ...(verdict === "unknown"
        ? { unknownReason: "UNKNOWN_NO_LOCKFILE" as const }
        : {}),
      lockfiles: skill.lockfiles,
      manifests: skill.manifests,
      dependencies: resolved.deps,
      unknownReasons: resolved.unknownReasons,
    };
  });

  if (json) {
    io.stdout(`${JSON.stringify(results.length === 1 ? results[0] : results, null, 2)}\n`);
    return 0;
  }

  for (const item of results) {
    io.stdout(`skill: ${item.skill} (${item.verdict})\n`);
    if (item.verdict === "unknown") {
      io.stdout("  verdict: unknown (UNKNOWN_NO_LOCKFILE — no lockfile resolved)\n");
      for (const u of item.unknownReasons) {
        io.stdout(`  missing: ${u.file} — ${u.detail}\n`);
      }
    }
    for (const dep of item.dependencies) {
      io.stdout(
        `  ${dep.ecosystem}:${dep.name}@${dep.version}  (from ${dep.sourceFile})\n`,
      );
    }
  }
  return 0;
}

async function handleCache(args: string[], io: CliIo): Promise<number> {
  const sub = args[0];
  if (sub !== "warm") {
    io.stderr(`Error: Unknown cache subcommand: ${sub ?? "(missing)"}. Usage: skillreach cache warm [dir...] [--cache <path>]\n`);
    return 2;
  }

  let cachePath: string | undefined;
  const dirs: string[] = [];
  for (let i = 1; i < args.length; i++) {
    const arg = args[i] ?? "";
    if (arg === "--cache") {
      const val = args[++i];
      if (!val) {
        io.stderr("Error: Missing value for --cache\n");
        return 2;
      }
      cachePath = resolve(val);
    } else if (arg.startsWith("--cache=")) {
      const val = arg.slice("--cache=".length);
      if (!val) {
        io.stderr("Error: Missing value for --cache\n");
        return 2;
      }
      cachePath = resolve(val);
    } else if (arg.startsWith("-")) {
      io.stderr(`Error: Unknown option for cache warm: ${arg}\n`);
      return 2;
    } else {
      dirs.push(arg);
    }
  }

  const resolved = resolveTreeInputs(dirs, io.homeDir);
  if (!resolved.ok) {
    io.stderr(`Error: ${resolved.error}\n`);
    return 2;
  }

  const targetCache = cachePath ?? defaultOsvCachePath();
  const discovery = discoverSkills(resolved.trees);
  const deps: LockfileDep[] = [];
  for (const skill of discovery.skills) {
    const res = resolveSkillDependencies(
      skill.realDir,
      skill.manifests,
      skill.lockfiles,
    );
    deps.push(...res.deps);
  }

  const lookup = await lookupOsvVulnerabilities(deps, {
    cachePath: targetCache,
    offline: false,
    fetchImpl: io.fetchImpl,
  });

  io.stdout(
    `skillreach cache warm  (skills: ${discovery.skills.length} · deps: ${deps.length} · cacheHits: ${lookup.cacheHits} · networkQueries: ${lookup.networkQueries} · unavailable: ${lookup.unavailable.length})\n`,
  );
  io.stdout(`cache: ${targetCache}\n`);
  if (lookup.cacheWriteWarning) {
    io.stderr(`Warning: failed to write cache: ${lookup.cacheWriteWarning}\n`);
  }
  return 0;
}

function handleDoctor(args: string[], io: CliIo): number {
  let json = false;
  let cachePath: string | undefined;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i] ?? "";
    if (arg === "--json") {
      json = true;
    } else if (arg === "--cache") {
      const val = args[++i];
      if (!val) {
        io.stderr("Error: Missing value for --cache\n");
        return 2;
      }
      cachePath = resolve(val);
    } else if (arg.startsWith("--cache=")) {
      const val = arg.slice("--cache=".length);
      if (!val) {
        io.stderr("Error: Missing value for --cache\n");
        return 2;
      }
      cachePath = resolve(val);
    } else {
      io.stderr(`Error: Unknown option for doctor: ${arg}\n`);
      return 2;
    }
  }

  const resolvedCache = cachePath ?? defaultOsvCachePath();
  const cacheExists = existsSync(resolvedCache);
  let cacheEntries = 0;
  if (cacheExists) {
    try {
      const parsed: unknown = JSON.parse(readFileSync(resolvedCache, "utf-8"));
      if (
        typeof parsed === "object" &&
        parsed !== null &&
        "entries" in parsed &&
        typeof (parsed as Record<string, unknown>).entries === "object" &&
        (parsed as Record<string, unknown>).entries !== null
      ) {
        cacheEntries = Object.keys(
          (parsed as Record<string, Record<string, unknown>>).entries ?? {},
        ).length;
      }
    } catch {
      cacheEntries = 0;
    }
  }

  const bwrap = checkBwrapAvailable(io.bwrapPath);
  const trees = defaultHarnessTrees(io.homeDir).map((t) => ({
    id: t.id,
    root: t.root,
    exists: existsSync(t.root),
  }));

  const report = {
    version: CLI_VERSION,
    bun: Bun.version,
    bwrap,
    cache: {
      path: resolvedCache,
      exists: cacheExists,
      entries: cacheEntries,
    },
    trees,
  };

  if (json) {
    io.stdout(`${JSON.stringify(report, null, 2)}\n`);
    return 0;
  }

  io.stdout(`skillreach doctor  (v${CLI_VERSION} · bun ${Bun.version})\n`);
  io.stdout(
    `  bwrap:   ${bwrap.available ? `ok (${bwrap.bwrapPath})` : `unavailable (${bwrap.error ?? "unknown"})`}\n`,
  );
  io.stdout(
    `  cache:   ${cacheExists ? `present (${cacheEntries} entries)` : "not seeded"} (${resolvedCache})\n`,
  );
  io.stdout("  trees:\n");
  for (const t of trees) {
    io.stdout(`    ${t.id.padEnd(16)} ${t.exists ? "present" : "missing"}  (${t.root})\n`);
  }
  return 0;
}

export async function runCli(
  argv: string[],
  io: CliIo = DEFAULT_IO,
): Promise<number> {
  if (argv.length === 0 || argv[0] === "--help" || argv[0] === "-h" || argv[0] === "help") {
    io.stdout(HELP_TEXT);
    return 0;
  }
  if (argv[0] === "--version" || argv[0] === "-v") {
    io.stdout(`skillreach ${CLI_VERSION}\n`);
    return 0;
  }

  const [cmd, ...rest] = argv;
  switch (cmd) {
    case "scan":
      return handleScan(rest, io);
    case "deps":
      return handleDeps(rest, io);
    case "cache":
      return handleCache(rest, io);
    case "doctor":
      return handleDoctor(rest, io);
    default:
      io.stderr(`Error: Unknown command "${cmd}". Run "skillreach --help" for usage.\n`);
      return 2;
  }
}
