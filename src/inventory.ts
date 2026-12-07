import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { basename, join } from "node:path";
import { resolveSkillDependencies } from "./lockfile";
import { discoverSkills, type SkillTreeInput } from "./skill-discovery";
import type { ScriptLanguage, SkillUnit } from "./types";
import { compareStrings } from "./utils";

export type SkillClass =
  | "scripted-with-lockfile"
  | "scripted-no-lockfile"
  | "prose-only";

export const CANONICAL_HARNESS_IDS = new Set([
  "hermes",
  "claude",
  "agy-plugins",
  "lifeos-runtime",
]);

export interface TreeInventorySummary {
  id: string;
  root: string;
  exists: boolean;
  totalSkills: number;
  byClass: Record<SkillClass, number>;
  scriptFiles: number;
  treeSha256: string;
}

export interface InventorySkillEntry {
  skill: string;
  skillHash: string;
  trees: string[];
  classification: SkillClass;
  scriptCount: number;
  languages: ScriptLanguage[];
  manifests: string[];
  lockfiles: string[];
}

export interface InventoryReport {
  schemaVersion: "0.1.0";
  generatedAt: string;
  anonymized: boolean;
  corpusSha256: string;
  rawTotal: number;
  uniqueTotal: number;
  byClass: Record<SkillClass, number>;
  trees: TreeInventorySummary[];
  skills: InventorySkillEntry[];
}

export function defaultHarnessTrees(home = homedir()): SkillTreeInput[] {
  return [
    { id: "hermes", root: join(home, ".hermes", "skills") },
    { id: "claude", root: join(home, ".claude", "skills") },
    { id: "agy-plugins", root: join(home, ".gemini", "config", "plugins") },
    {
      id: "lifeos-runtime",
      root: join(home, ".local", "share", "lifeos", "runtime", "skills"),
    },
  ];
}

export function anonymizeTreeId(treeId: string): string {
  if (CANONICAL_HARNESS_IDS.has(treeId)) return treeId;
  const hash = createHash("sha256").update(treeId).digest("hex").slice(0, 8);
  return `tree-${hash}`;
}

/**
 * Classifies a skill into the three canonical ISA categories:
 * - prose-only: no scripts, no manifests, no real lockfiles
 * - scripted-with-lockfile: has scripts/manifests AND resolved lockfile dependencies (not unpinned requirements.txt)
 * - scripted-no-lockfile: has scripts/manifests without a valid lockfile
 */
export function classifySkill(skill: SkillUnit): SkillClass {
  if (skill.proseOnly) return "prose-only";
  if (skill.lockfiles.length === 0) return "scripted-no-lockfile";

  const hasDedicatedLockfile = skill.lockfiles.some(
    (f) => basename(f) !== "requirements.txt",
  );
  if (hasDedicatedLockfile) {
    const resolved = resolveSkillDependencies(
      skill.realDir,
      skill.manifests,
      skill.lockfiles,
    );
    return resolved.deps.length > 0 && resolved.unknownReasons.length === 0
      ? "scripted-with-lockfile"
      : "scripted-no-lockfile";
  }

  // Only requirements.txt present: counts as a lockfile only when fully pinned with >=1 dep.
  const resolved = resolveSkillDependencies(
    skill.realDir,
    skill.manifests,
    skill.lockfiles,
  );
  return resolved.deps.length > 0 && resolved.unknownReasons.length === 0
    ? "scripted-with-lockfile"
    : "scripted-no-lockfile";
}

function emptyClassCounts(): Record<SkillClass, number> {
  return {
    "scripted-with-lockfile": 0,
    "scripted-no-lockfile": 0,
    "prose-only": 0,
  };
}

function sanitizeRoot(root: string, home: string, anonymize: boolean): string {
  if (anonymize) return "<redacted>";
  if (root === home) return "~";
  if (root.startsWith(`${home}/`)) return `~/${root.slice(home.length + 1)}`;
  return root;
}

export function buildInventory(
  trees: SkillTreeInput[],
  options: { anonymize?: boolean; homeDir?: string; generatedAt?: string } = {},
): InventoryReport {
  const anonymize = options.anonymize ?? false;
  const home = options.homeDir ?? homedir();
  const discovery = discoverSkills(trees);

  const uniqueByClass = emptyClassCounts();
  const skills: InventorySkillEntry[] = [];

  for (const unit of discovery.skills) {
    const classification = classifySkill(unit);
    uniqueByClass[classification]++;
    const languages = [...new Set(unit.scripts.map((s) => s.language))].sort(
      compareStrings,
    ) as ScriptLanguage[];
    skills.push({
      skill: anonymize ? `skill:${unit.skillHash.slice(0, 12)}` : unit.name,
      skillHash: unit.skillHash,
      trees: anonymize
        ? unit.trees.map(anonymizeTreeId).sort(compareStrings)
        : [...unit.trees],
      classification,
      scriptCount: unit.scripts.length,
      languages,
      manifests: anonymize
        ? unit.manifests.map((m) => basename(m))
        : [...unit.manifests],
      lockfiles: anonymize
        ? unit.lockfiles.map((l) => basename(l))
        : [...unit.lockfiles],
    });
  }

  let rawTotal = 0;
  const treeSummaries: TreeInventorySummary[] = [];

  for (const tree of trees) {
    const matching = discovery.skills.filter((s) => s.trees.includes(tree.id));
    const byClass = emptyClassCounts();
    let scriptFiles = 0;
    const hasher = createHash("sha256");

    for (const unit of matching) {
      byClass[classifySkill(unit)]++;
      scriptFiles += unit.scripts.length;
      hasher.update(`${unit.skillHash}\n`);
    }

    rawTotal += matching.length;
    treeSummaries.push({
      id: anonymize ? anonymizeTreeId(tree.id) : tree.id,
      root: sanitizeRoot(tree.root, home, anonymize),
      exists: existsSync(tree.root),
      totalSkills: matching.length,
      byClass,
      scriptFiles,
      treeSha256: hasher.digest("hex"),
    });
  }

  return {
    schemaVersion: "0.1.0",
    generatedAt: options.generatedAt ?? new Date().toISOString(),
    anonymized: anonymize,
    corpusSha256: discovery.corpusSha256,
    rawTotal,
    uniqueTotal: discovery.skills.length,
    byClass: uniqueByClass,
    trees: treeSummaries,
    skills,
  };
}

export function formatInventoryHuman(report: InventoryReport): string {
  const lines: string[] = [];
  lines.push(
    `skillreach scan --inventory  (raw: ${report.rawTotal} · unique: ${report.uniqueTotal} · corpus: ${report.corpusSha256.slice(0, 12)})`,
  );
  lines.push("");
  lines.push("By harness tree:");
  for (const tree of report.trees) {
    const status = tree.exists ? "" : " [missing]";
    lines.push(
      `  ${tree.id.padEnd(16)} ${String(tree.totalSkills).padStart(4)} skills` +
        `  (lockfile: ${tree.byClass["scripted-with-lockfile"]}, no-lockfile: ${tree.byClass["scripted-no-lockfile"]}, prose-only: ${tree.byClass["prose-only"]})` +
        `  [${tree.treeSha256.slice(0, 12)}]${status}`,
    );
  }
  lines.push("");
  lines.push("Unique skill classes:");
  lines.push(
    `  scripted-with-lockfile  ${String(report.byClass["scripted-with-lockfile"]).padStart(4)}`,
  );
  lines.push(
    `  scripted-no-lockfile    ${String(report.byClass["scripted-no-lockfile"]).padStart(4)}`,
  );
  lines.push(
    `  prose-only              ${String(report.byClass["prose-only"]).padStart(4)}`,
  );
  lines.push("");
  lines.push(`corpusSha256: ${report.corpusSha256}`);
  return `${lines.join("\n")}\n`;
}
