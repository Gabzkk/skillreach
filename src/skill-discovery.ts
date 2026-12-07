import { createHash } from "node:crypto";
import {
  existsSync,
  lstatSync,
  readdirSync,
  readFileSync,
  realpathSync,
  statSync,
} from "node:fs";
import { basename, extname, join, relative, sep } from "node:path";
import type { IgnoreRule, ScriptInfo, ScriptLanguage, SkillUnit } from "./types";
import { compareStrings, isPlainRecord, MAX_FILE_BYTES } from "./utils";

const MAX_WALK_DEPTH = 5;

const IGNORE_DIRS = new Set([
  ".git",
  "node_modules",
  ".venv",
  "venv",
  "__pycache__",
  ".mypy_cache",
  ".pytest_cache",
  "dist",
  "build",
  ".next",
]);

const EXT_TO_LANG = new Map<string, ScriptLanguage>([
  [".ts", "ts"],
  [".tsx", "ts"],
  [".mts", "ts"],
  [".cts", "ts"],
  [".js", "js"],
  [".jsx", "js"],
  [".mjs", "js"],
  [".cjs", "js"],
  [".py", "python"],
  [".sh", "shell"],
  [".bash", "shell"],
  [".zsh", "shell"],
  [".rb", "unsupported"],
  [".pl", "unsupported"],
  [".go", "unsupported"],
  [".rs", "unsupported"],
]);

const MANIFEST_NAMES = new Set([
  "package.json",
  "pyproject.toml",
  "requirements.txt",
  "setup.py",
  "setup.cfg",
]);

const LOCKFILE_NAMES = new Set([
  "bun.lock",
  "package-lock.json",
  "uv.lock",
  "requirements.txt",
]);

export interface SkillTreeInput {
  id: string;
  root: string;
}

export interface DiscoveryResult {
  skills: SkillUnit[];
  corpusSha256: string;
}

export function detectScriptLanguage(
  relPath: string,
  headText?: string,
): ScriptLanguage | null {
  const ext = extname(relPath).toLowerCase();
  const byExt = EXT_TO_LANG.get(ext);
  if (byExt) return byExt;

  if (headText && headText.startsWith("#!")) {
    const firstLine = headText.split("\n", 1)[0] ?? "";
    if (/\b(bun|ts-node|tsx)\b/.test(firstLine)) return "ts";
    if (/\bnode\b/.test(firstLine)) return "js";
    if (/\bpython3?\b/.test(firstLine)) return "python";
    if (/\b(ba|z|da|k)?sh\b/.test(firstLine)) return "shell";
    return "unsupported";
  }

  return null;
}

function isInsideRoot(realRoot: string, candidateReal: string): boolean {
  return (
    candidateReal === realRoot ||
    candidateReal.startsWith(`${realRoot}${sep}`)
  );
}

function hasRegularSkillMd(dir: string, realDir: string, entries: string[]): boolean {
  for (const entry of entries) {
    if (entry.toLowerCase() !== "skill.md") continue;
    try {
      const full = join(dir, entry);
      const realTarget = realpathSync(full);
      if (!isInsideRoot(realDir, realTarget)) continue;
      if (statSync(realTarget).isFile()) return true;
    } catch {
      // broken symlink or unreadable
    }
  }
  return false;
}

function findSkillDirs(root: string): string[] {
  const found: string[] = [];
  const visitedReal = new Set<string>();

  function walk(dir: string, depth: number): void {
    if (depth > MAX_WALK_DEPTH) return;
    let real: string;
    try {
      real = realpathSync(dir);
    } catch {
      return;
    }
    if (visitedReal.has(real)) return;
    visitedReal.add(real);

    let entries: string[];
    try {
      entries = readdirSync(dir).sort(compareStrings);
    } catch {
      return;
    }

    if (hasRegularSkillMd(dir, real, entries)) {
      found.push(dir);
      return;
    }

    for (const entry of entries) {
      if (IGNORE_DIRS.has(entry)) continue;
      const full = join(dir, entry);
      try {
        if (statSync(full).isDirectory()) walk(full, depth + 1);
      } catch {
        // skip broken symlink or unreadable directory
      }
    }
  }

  if (existsSync(root)) walk(root, 0);
  return found.sort(compareStrings);
}

function collectSkillFiles(realSkillRoot: string): string[] {
  const files: string[] = [];
  const visitedDirs = new Set<string>();
  const visitedFiles = new Set<string>();

  function walk(dir: string): void {
    let realDir: string;
    try {
      realDir = realpathSync(dir);
    } catch {
      return;
    }
    if (!isInsideRoot(realSkillRoot, realDir) || visitedDirs.has(realDir)) return;
    visitedDirs.add(realDir);

    let entries: string[];
    try {
      entries = readdirSync(dir).sort(compareStrings);
    } catch {
      return;
    }

    for (const entry of entries) {
      if (IGNORE_DIRS.has(entry)) continue;
      const full = join(dir, entry);
      try {
        const lst = lstatSync(full);
        const realTarget = realpathSync(full);
        if (!isInsideRoot(realSkillRoot, realTarget)) continue;
        const targetStat = lst.isSymbolicLink() ? statSync(realTarget) : lst;
        if (targetStat.isDirectory()) {
          walk(realTarget);
        } else if (targetStat.isFile() && !visitedFiles.has(realTarget)) {
          visitedFiles.add(realTarget);
          files.push(realTarget);
        }
      } catch {
        // skip broken symlink or unreadable file
      }
    }
  }

  walk(realSkillRoot);
  return files.sort(compareStrings);
}

function parseIgnoreRule(item: unknown): IgnoreRule | null {
  if (!isPlainRecord(item)) return null;
  if (typeof item.reason !== "string" || !item.reason.trim()) return null;
  if (typeof item.owner !== "string" || !item.owner.trim()) return null;

  const rule: IgnoreRule = {
    reason: item.reason.trim(),
    owner: item.owner.trim(),
  };
  if (typeof item.findingId === "string" && item.findingId.trim()) {
    rule.findingId = item.findingId.trim();
  }
  if (typeof item.skill === "string" && item.skill.trim()) {
    rule.skill = item.skill.trim();
  }
  if (typeof item.ruleId === "string" && item.ruleId.trim()) {
    rule.ruleId = item.ruleId.trim();
  }
  if (typeof item.sink === "string" && item.sink.trim()) {
    rule.sink = item.sink.trim();
  }
  return rule.findingId || rule.skill || rule.ruleId || rule.sink ? rule : null;
}

function loadIgnoreRules(skillRealDir: string): IgnoreRule[] {
  const ignorePath = join(skillRealDir, ".skillreach-ignore.json");
  if (!existsSync(ignorePath)) return [];
  try {
    const realIgnore = realpathSync(ignorePath);
    if (!isInsideRoot(skillRealDir, realIgnore)) return [];
    const raw: unknown = JSON.parse(readFileSync(realIgnore, "utf-8"));
    const list = Array.isArray(raw)
      ? raw
      : isPlainRecord(raw) && Array.isArray(raw.rules)
        ? raw.rules
        : [];
    return list.flatMap((item) => {
      const rule = parseIgnoreRule(item);
      return rule ? [rule] : [];
    });
  } catch {
    return [];
  }
}

function buildSkillUnit(
  dir: string,
  realDir: string,
  treeId: string,
): SkillUnit {
  const absFiles = collectSkillFiles(realDir);
  const relFiles: string[] = [];
  const scripts: ScriptInfo[] = [];
  const manifests: string[] = [];
  const lockfiles: string[] = [];
  let skillMdPath = join(realDir, "SKILL.md");

  const hasher = createHash("sha256");

  for (const absPath of absFiles) {
    const relPath = relative(realDir, absPath).split(sep).join("/");
    relFiles.push(relPath);

    const fileName = basename(absPath);
    if (relPath.toLowerCase() === "skill.md") {
      skillMdPath = absPath;
    }
    if (MANIFEST_NAMES.has(fileName)) manifests.push(relPath);
    if (LOCKFILE_NAMES.has(fileName)) lockfiles.push(relPath);

    let sizeBytes = 0;
    let executable = false;
    let headText: string | undefined;

    try {
      const st = statSync(absPath);
      sizeBytes = st.size;
      executable = (st.mode & 0o111) !== 0;
      if (sizeBytes <= MAX_FILE_BYTES) {
        const buf = readFileSync(absPath);
        const fh = createHash("sha256").update(buf).digest("hex");
        hasher.update(`${relPath}\0${fh}\n`);
        headText = buf.subarray(0, 128).toString("utf-8");
      } else {
        hasher.update(`${relPath}\0OVERSIZED:${sizeBytes}\n`);
      }
    } catch {
      hasher.update(`${relPath}\0UNREADABLE\n`);
    }

    const lang = detectScriptLanguage(relPath, headText);
    if (lang !== null) {
      scripts.push({
        relPath,
        absPath,
        language: lang,
        executable,
        sizeBytes,
      });
    }
  }

  const skillHash = hasher.digest("hex");
  const hasRealLockfile = lockfiles.some((f) => basename(f) !== "requirements.txt");
  const proseOnly =
    scripts.length === 0 && manifests.length === 0 && !hasRealLockfile;

  return {
    name: basename(dir),
    rootDir: dir,
    realDir,
    trees: [treeId],
    skillMdPath,
    skillHash,
    files: relFiles,
    scripts,
    manifests,
    lockfiles,
    ignoreRules: loadIgnoreRules(realDir),
    proseOnly,
  };
}

export function discoverSkills(trees: SkillTreeInput[]): DiscoveryResult {
  const byRealDir = new Map<string, SkillUnit>();

  for (const tree of trees) {
    const dirs = findSkillDirs(tree.root);
    for (const dir of dirs) {
      let realDir: string;
      try {
        realDir = realpathSync(dir);
      } catch {
        continue;
      }
      const existing = byRealDir.get(realDir);
      if (existing) {
        if (!existing.trees.includes(tree.id)) existing.trees.push(tree.id);
        continue;
      }
      byRealDir.set(realDir, buildSkillUnit(dir, realDir, tree.id));
    }
  }

  const skills = [...byRealDir.values()].sort((a, b) =>
    compareStrings(a.skillHash, b.skillHash),
  );
  for (const s of skills) s.trees.sort(compareStrings);

  const corpusHash = createHash("sha256");
  for (const s of skills) corpusHash.update(`${s.skillHash}\n`);

  return {
    skills,
    corpusSha256: corpusHash.digest("hex"),
  };
}
