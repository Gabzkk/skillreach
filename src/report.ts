import { homedir } from "node:os";
import { anonymizeTreeId } from "./inventory";
import { sortFindings } from "./static-core";
import type {
  Confidence,
  Finding,
  PathHop,
  ScanReport,
  Severity,
  SinkClass,
  SourceClass,
  UnknownReason,
  Verdict,
} from "./types";
import { compareStrings, isPlainRecord } from "./utils";

const VERDICT_RANK: Record<Verdict, number> = {
  reachable: 0,
  unknown: 1,
  unreachable: 2,
  ignored: 3,
};

const VALID_VERDICTS = new Set<string>([
  "reachable",
  "unreachable",
  "unknown",
  "ignored",
]);

const VALID_SEVERITIES = new Set<string>([
  "critical",
  "high",
  "medium",
  "low",
  "info",
]);

const VALID_CONFIDENCES = new Set<string>(["high", "medium", "low"]);

const VALID_SOURCES = new Set<string>([
  "SRC_SKILL_MD",
  "SRC_TOOL_ARG",
  "SRC_FETCHED",
  "SRC_ENV",
]);

const VALID_SINKS = new Set<string>([
  "SINK_DEP_CALL",
  "SINK_SHELL_EXEC",
  "SINK_NET_WRITE",
  "SINK_FS_WRITE_OUTSIDE",
  "SINK_CRED_READ",
]);

const VALID_UNKNOWN_REASONS = new Set<string>([
  "UNKNOWN_PROSE_ONLY_COMMAND",
  "UNKNOWN_DYNAMIC_IMPORT",
  "UNKNOWN_SUBPROCESS_CHAIN",
  "UNKNOWN_NO_LOCKFILE",
  "UNKNOWN_UNPARSED_LANG",
  "UNKNOWN_CALLGRAPH_TRUNCATED",
  "UNKNOWN_OSV_UNAVAILABLE",
]);

const VALID_HOP_KINDS = new Set<string>([
  "source",
  "assign",
  "call",
  "import",
  "return",
  "sink",
  "break",
]);

const VALID_EVIDENCE_METHODS = new Set<string>([
  "static",
  "sandbox_canary",
  "static+sandbox",
]);

const UNKNOWN_SHORT_LABEL: Record<UnknownReason, string> = {
  UNKNOWN_PROSE_ONLY_COMMAND: "prose_only",
  UNKNOWN_DYNAMIC_IMPORT: "dynamic_import",
  UNKNOWN_SUBPROCESS_CHAIN: "subprocess",
  UNKNOWN_NO_LOCKFILE: "no_lockfile",
  UNKNOWN_UNPARSED_LANG: "unparsed_lang",
  UNKNOWN_CALLGRAPH_TRUNCATED: "callgraph_truncated",
  UNKNOWN_OSV_UNAVAILABLE: "osv_unavailable",
};

const RULE_DESCRIPTIONS: Record<string, { name: string; shortDescription: string }> = {
  "SR-DEP-001": {
    name: "VulnerableDependencyReachability",
    shortDescription: "Reachability of a lockfile-pinned dependency with an OSV advisory.",
  },
  "SR-DEP-LOCK": {
    name: "MissingLockfile",
    shortDescription: "Dependency manifest present without a lockfile; versions cannot be verified offline.",
  },
  "SR-DEP-OSV": {
    name: "OsvLookupUnavailable",
    shortDescription: "OSV advisory lookup was unavailable or missed cache in offline mode.",
  },
  "SR-SHELL-001": {
    name: "ShellExecutionReachability",
    shortDescription: "Untrusted input reaching shell execution or dynamic code evaluation.",
  },
  "SR-NET-001": {
    name: "NetworkWriteReachability",
    shortDescription: "Untrusted or sensitive data reaching an outbound network write or tainted URL.",
  },
  "SR-FS-001": {
    name: "FilesystemWriteOutsideRoot",
    shortDescription: "Filesystem mutation targeting a path tainted by input or outside the skill root.",
  },
  "SR-CRED-001": {
    name: "CredentialReadReachability",
    shortDescription: "Credential file or secret environment variable read reachable from skill execution.",
  },
  "SR-BREAK-001": {
    name: "StaticAnalysisBoundary",
    shortDescription: "Static reachability chain encountered an unresolved boundary (dynamic import, subprocess, unparsed script, or truncation).",
  },
  "SR-PROSE-001": {
    name: "ProseOnlyCommand",
    shortDescription: "SKILL.md names a command in prose without a statically resolvable bundled script.",
  },
};

export interface BuildReportInput {
  corpusSha256: string;
  skillsScanned: number;
  findings: Finding[];
  anonymize?: boolean;
  homeDir?: string;
  generatedAt?: string;
}

export interface MinVerdictFilterResult {
  visible: Finding[];
  suppressedCount: number;
}

export interface HumanReportOptions {
  targetLabel?: string;
  minVerdict?: Verdict;
  rawSkills?: number;
}

export interface SarifLocation {
  physicalLocation: {
    artifactLocation: { uri: string };
    region: { startLine: number; startColumn?: number };
  };
  message?: { text: string };
}

export interface SarifResult {
  ruleId: string;
  level: "error" | "warning" | "note";
  message: { text: string };
  locations: SarifLocation[];
  codeFlows?: Array<{
    threadFlows: Array<{
      locations: Array<{ location: SarifLocation }>;
    }>;
  }>;
  suppressions?: Array<{
    kind: "inSource";
    justification: string;
  }>;
  properties: {
    id: string;
    skill: string;
    verdict: Verdict;
    unknownReason?: UnknownReason;
    score: number;
    confidence: Confidence;
    severity: Severity;
    skillHash: string;
    osvId?: string;
    package?: string;
    canaryHit?: boolean;
  };
}

export interface SarifLog {
  $schema: string;
  version: "2.1.0";
  runs: Array<{
    tool: {
      driver: {
        name: "SkillReach";
        version: string;
        informationUri: string;
        rules: Array<{
          id: string;
          name: string;
          shortDescription: { text: string };
        }>;
      };
    };
    results: SarifResult[];
    properties: {
      corpusSha256: string;
      skillsScanned: number;
      anonymized: boolean;
      counts: ScanReport["counts"];
      minVerdict?: Verdict;
      suppressedCount?: number;
    };
  }>;
}

export function isValidVerdict(value: string): value is Verdict {
  return VALID_VERDICTS.has(value);
}

export function computeCounts(findings: Finding[]): ScanReport["counts"] {
  let reachable = 0;
  let unreachable = 0;
  let unknown = 0;
  let ignored = 0;
  const unknownByReason: Partial<Record<UnknownReason, number>> = {};

  for (const f of findings) {
    switch (f.verdict) {
      case "reachable":
        reachable++;
        break;
      case "unreachable":
        unreachable++;
        break;
      case "unknown":
        unknown++;
        if (f.unknownReason) {
          unknownByReason[f.unknownReason] =
            (unknownByReason[f.unknownReason] ?? 0) + 1;
        }
        break;
      case "ignored":
        ignored++;
        break;
    }
  }

  return { reachable, unreachable, unknown, ignored, unknownByReason };
}

function escapeRegExp(str: string): string {
  return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function scrubString(
  text: string | undefined,
  homeDir: string,
  skillName?: string,
  anonSkill?: string,
): string | undefined {
  if (text === undefined) return undefined;
  let out = text;
  if (homeDir) {
    out = out.split(homeDir).join("$HOME");
  }
  out = out.replace(/\/home\/[A-Za-z0-9._-]+/g, "$HOME");
  out = out.replace(/\/Users\/[A-Za-z0-9._-]+/g, "$HOME");
  out = out.replace(/(?:\$HOME|~)\/\.claude(?:\/[^\s"'`)]*)?/g, "$PRIVATE_TREE");
  out = out.replace(/\.claude\/skills\/[^\s"'`)]+/g, "$PRIVATE_TREE");
  if (skillName && anonSkill) {
    if (skillName.length >= 3) {
      out = out.split(skillName).join(anonSkill);
    } else {
      const segRe = new RegExp(`(^|[/\\\\:])${escapeRegExp(skillName)}(?=[/\\\\:]|$)`, "g");
      out = out.replace(segRe, `$1${anonSkill}`);
    }
  }
  return out;
}

function anonymizeFinding(finding: Finding, homeDir: string): Finding {
  const anonSkill = `skill:${finding.skillHash.slice(0, 12)}`;
  const scrub = (s: string | undefined) =>
    scrubString(s, homeDir, finding.skill, anonSkill);

  return {
    ...finding,
    skill: anonSkill,
    trees: [...new Set(finding.trees.map(anonymizeTreeId))].sort(compareStrings),
    sink: {
      ...finding.sink,
      file: scrub(finding.sink.file) ?? finding.sink.file,
      symbol: scrub(finding.sink.symbol) ?? finding.sink.symbol,
    },
    source: {
      ...finding.source,
      ...(finding.source.file ? { file: scrub(finding.source.file) } : {}),
      ...(finding.source.symbol ? { symbol: scrub(finding.source.symbol) } : {}),
    },
    path: finding.path.map((hop) => ({
      ...hop,
      file: scrub(hop.file) ?? hop.file,
      symbol: scrub(hop.symbol) ?? hop.symbol,
      ...(hop.snippet !== undefined ? { snippet: scrub(hop.snippet) } : {}),
    })),
    evidence: {
      ...finding.evidence,
      ...(finding.evidence.package !== undefined
        ? { package: scrub(finding.evidence.package) }
        : {}),
      ...(finding.evidence.notes !== undefined
        ? { notes: scrub(finding.evidence.notes) }
        : {}),
      ...(finding.evidence.sandboxLog !== undefined
        ? { sandboxLog: scrub(finding.evidence.sandboxLog) }
        : {}),
    },
  };
}

export function anonymizeReport(
  report: ScanReport,
  homeDir = homedir(),
): ScanReport {
  const findings = sortFindings(
    report.findings.map((f) => anonymizeFinding(f, homeDir)),
  );
  return {
    ...report,
    anonymized: true,
    counts: computeCounts(findings),
    findings,
  };
}

export function buildScanReport(input: BuildReportInput): ScanReport {
  const sorted = sortFindings(input.findings);
  const base: ScanReport = {
    schemaVersion: "0.1.0",
    generatedAt: input.generatedAt ?? new Date().toISOString(),
    anonymized: false,
    corpusSha256: input.corpusSha256,
    skillsScanned: input.skillsScanned,
    counts: computeCounts(sorted),
    findings: sorted,
  };
  return input.anonymize ? anonymizeReport(base, input.homeDir) : base;
}

export function filterByMinVerdict(
  findings: Finding[],
  minVerdict?: Verdict,
): MinVerdictFilterResult {
  if (!minVerdict) {
    return { visible: findings, suppressedCount: 0 };
  }
  const threshold = VERDICT_RANK[minVerdict];
  const visible: Finding[] = [];
  let suppressedCount = 0;

  for (const f of findings) {
    if (VERDICT_RANK[f.verdict] <= threshold) {
      visible.push(f);
    } else {
      suppressedCount++;
    }
  }
  return { visible, suppressedCount };
}

export function applyMinVerdictToReport(
  report: ScanReport,
  minVerdict?: Verdict,
): ScanReport {
  if (!minVerdict) return report;
  const { visible, suppressedCount } = filterByMinVerdict(
    report.findings,
    minVerdict,
  );
  return {
    ...report,
    minVerdict,
    suppressedCount,
    findings: visible,
  };
}

function formatSeverityBreakdown(findings: Finding[]): string {
  const counts: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  for (const f of findings) {
    if (f.verdict === "reachable") counts[f.severity]++;
  }
  const parts: string[] = [];
  for (const sev of ["critical", "high", "medium", "low", "info"] as const) {
    if (counts[sev] > 0) parts.push(`${counts[sev]} ${sev}`);
  }
  return parts.length > 0 ? `  [${parts.join(", ")}]` : "";
}

function formatUnknownBreakdown(
  unknownByReason: Partial<Record<UnknownReason, number>>,
): string {
  const entries = Object.entries(unknownByReason)
    .filter(([, count]) => typeof count === "number" && count > 0)
    .sort((a, b) => (b[1] ?? 0) - (a[1] ?? 0) || compareStrings(a[0], b[0]));
  if (entries.length === 0) return "";
  const formatted = entries.map(
    ([reason, count]) =>
      `${UNKNOWN_SHORT_LABEL[reason as UnknownReason] ?? reason}: ${count}`,
  );
  return `  (${formatted.join(", ")})`;
}

function formatHop(hop: PathHop): string {
  return `${hop.file}:${hop.line} (${hop.symbol})`;
}

export function formatHumanReport(
  report: ScanReport,
  options: HumanReportOptions = {},
): string {
  const label = options.targetLabel ?? ".";
  const rawSkills = options.rawSkills ?? report.skillsScanned;
  const { visible, suppressedCount } = filterByMinVerdict(
    report.findings,
    options.minVerdict,
  );

  const lines: string[] = [];
  lines.push(
    `skillreach scan ${label}  (skills: ${rawSkills} · unique: ${report.skillsScanned} · corpus: ${report.corpusSha256.slice(0, 12)})`,
  );
  lines.push(
    `reachable ${report.counts.reachable} · unreachable ${report.counts.unreachable} · unknown ${report.counts.unknown} · ignored ${report.counts.ignored}`,
  );
  lines.push("");
  lines.push(
    `  reachable    ${String(report.counts.reachable).padStart(4)}${formatSeverityBreakdown(report.findings)}`,
  );
  lines.push(
    `  unreachable  ${String(report.counts.unreachable).padStart(4)}`,
  );
  lines.push(
    `  unknown      ${String(report.counts.unknown).padStart(4)}${formatUnknownBreakdown(report.counts.unknownByReason)}`,
  );
  lines.push(
    `  ignored      ${String(report.counts.ignored).padStart(4)}`,
  );

  if (options.minVerdict || suppressedCount > 0) {
    lines.push(
      `  suppressed   ${String(suppressedCount).padStart(4)}  (--min-verdict ${options.minVerdict ?? "ignored"})`,
    );
  }

  if (visible.length === 0) {
    lines.push("");
    lines.push(
      suppressedCount > 0
        ? `No findings at or above --min-verdict ${options.minVerdict} (${suppressedCount} suppressed).`
        : "No findings.",
    );
    return `${lines.join("\n")}\n`;
  }

  for (let i = 0; i < visible.length; i++) {
    const f = visible[i];
    if (!f) continue;
    lines.push("");
    lines.push(
      `[${i + 1}] ${f.verdict.toUpperCase().padEnd(11)} ${f.severity.toUpperCase().padEnd(8)} (${f.score.toFixed(2)})  ${f.ruleId}  ${f.skill}`,
    );
    lines.push(
      `    sink:    ${f.sink.file}:${f.sink.line}  ${f.sink.symbol} [${f.sink.class}]`,
    );
    if (f.source.class) {
      const srcLoc = f.source.file
        ? `${f.source.file}:${f.source.line ?? 1}`
        : "(implicit)";
      const srcSym = f.source.symbol ? ` (${f.source.symbol})` : "";
      lines.push(`    source:  ${srcLoc}  ${f.source.class}${srcSym}`);
    } else if (!f.unknownReason) {
      lines.push("    source:  none (no untrusted source reached sink)");
    }

    if (f.unknownReason) {
      lines.push(`    reason:  ${f.unknownReason}`);
    }

    if (f.evidence.osvId || f.evidence.package) {
      const pkg = f.evidence.package ?? "";
      const osv = f.evidence.osvId ? ` [${f.evidence.osvId}]` : "";
      lines.push(`    dep:     ${pkg}${osv}`.trimEnd());
    }

    if (f.path.length > 0) {
      lines.push(`    path:    ${f.path.map(formatHop).join(" -> ")}`);
    }

    if (f.evidence.method !== "static" || f.evidence.sandboxLog !== undefined) {
      const parts = [`method=${f.evidence.method}`];
      if (f.evidence.canaryHit !== undefined) {
        parts.push(`canaryHit=${String(f.evidence.canaryHit)}`);
      }
      if (f.evidence.sandboxLog) {
        parts.push(f.evidence.sandboxLog);
      }
      lines.push(`    sandbox: ${parts.join(" · ")}`);
    }

    if (f.evidence.notes) {
      lines.push(`    notes:   ${f.evidence.notes}`);
    }
  }

  return `${lines.join("\n")}\n`;
}

function sarifLevel(finding: Finding): "error" | "warning" | "note" {
  if (
    finding.verdict === "reachable" &&
    (finding.severity === "critical" || finding.severity === "high")
  ) {
    return "error";
  }
  if (
    finding.verdict === "unknown" ||
    (finding.verdict === "reachable" &&
      (finding.severity === "medium" || finding.severity === "low"))
  ) {
    return "warning";
  }
  return "note";
}

/**
 * Produces an RFC 3986 relative-path URI by percent-encoding each path segment.
 * Prevents colons in anonymized skill IDs (`skill:<hex>`) or special chars from
 * violating RFC 3986 §4.2 relative URI syntax.
 */
export function sarifArtifactUri(skill: string, relFile: string): string {
  const skillSegments = skill
    .replace(/\\/g, "/")
    .split("/")
    .filter((s) => s.length > 0)
    .map((s) => encodeURIComponent(s));
  const fileSegments = relFile
    .replace(/\\/g, "/")
    .split("/")
    .filter((s) => s.length > 0)
    .map((s) => encodeURIComponent(s));
  const combined = [...skillSegments, ...fileSegments];
  return combined.length > 0 ? combined.join("/") : "unknown";
}

function formatSarifMessage(f: Finding): string {
  if (f.verdict === "reachable") {
    return `Reachable ${f.sink.class} (${f.sink.symbol}) from ${f.source.class ?? "untrusted input"} in ${f.skill} (score ${f.score}).`;
  }
  if (f.verdict === "unknown") {
    return `Unknown reachability for ${f.sink.class} (${f.sink.symbol}) in ${f.skill}: ${f.unknownReason ?? "unresolved boundary"}.`;
  }
  if (f.verdict === "ignored") {
    return `Ignored finding ${f.ruleId} at ${f.sink.file}:${f.sink.line} in ${f.skill}.`;
  }
  return `Unreachable ${f.sink.class} (${f.sink.symbol}) in ${f.skill}.`;
}

export function formatSarifReport(
  report: ScanReport,
  version: string,
  options: { minVerdict?: Verdict } = {},
): SarifLog {
  const { visible, suppressedCount } = filterByMinVerdict(
    report.findings,
    options.minVerdict,
  );

  const ruleIds = [...new Set(visible.map((f) => f.ruleId))].sort(compareStrings);
  const rules = ruleIds.map((id) => {
    const meta = RULE_DESCRIPTIONS[id] ?? {
      name: id.replace(/[^A-Za-z0-9]/g, ""),
      shortDescription: `SkillReach rule ${id}.`,
    };
    return {
      id,
      name: meta.name,
      shortDescription: { text: meta.shortDescription },
    };
  });

  const results: SarifResult[] = visible.map((f) => {
    const sinkLoc: SarifLocation = {
      physicalLocation: {
        artifactLocation: { uri: sarifArtifactUri(f.skill, f.sink.file) },
        region: {
          startLine: Math.max(1, f.sink.line),
          ...(f.sink.col && f.sink.col >= 1 ? { startColumn: f.sink.col } : {}),
        },
      },
    };

    const result: SarifResult = {
      ruleId: f.ruleId,
      level: sarifLevel(f),
      message: { text: formatSarifMessage(f) },
      locations: [sinkLoc],
      properties: {
        id: f.id,
        skill: f.skill,
        verdict: f.verdict,
        ...(f.unknownReason ? { unknownReason: f.unknownReason } : {}),
        score: f.score,
        confidence: f.confidence,
        severity: f.severity,
        skillHash: f.skillHash,
        ...(f.evidence.osvId ? { osvId: f.evidence.osvId } : {}),
        ...(f.evidence.package ? { package: f.evidence.package } : {}),
        ...(f.evidence.canaryHit !== undefined
          ? { canaryHit: f.evidence.canaryHit }
          : {}),
      },
    };

    if (f.path.length > 0) {
      result.codeFlows = [
        {
          threadFlows: [
            {
              locations: f.path.map((hop) => ({
                location: {
                  physicalLocation: {
                    artifactLocation: {
                      uri: sarifArtifactUri(f.skill, hop.file),
                    },
                    region: {
                      startLine: Math.max(1, hop.line),
                      ...(hop.col && hop.col >= 1
                        ? { startColumn: hop.col }
                        : {}),
                    },
                  },
                  message: {
                    text: `${hop.kind}: ${hop.symbol}${hop.snippet ? ` — ${hop.snippet}` : ""}`,
                  },
                },
              })),
            },
          ],
        },
      ];
    }

    if (f.verdict === "ignored") {
      result.suppressions = [
        {
          kind: "inSource",
          justification: f.evidence.notes ?? "Ignored via .skillreach-ignore.json",
        },
      ];
    }

    return result;
  });

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "SkillReach",
            version,
            informationUri: "https://github.com/Gabzkk/skillreach",
            rules,
          },
        },
        results,
        properties: {
          corpusSha256: report.corpusSha256,
          skillsScanned: report.skillsScanned,
          anonymized: report.anonymized,
          counts: report.counts,
          ...(options.minVerdict
            ? { minVerdict: options.minVerdict, suppressedCount }
            : {}),
        },
      },
    ],
  };
}

export interface ValidationResult {
  valid: boolean;
  errors: string[];
}

function isValidRfc3986RelativeUri(uri: string): boolean {
  if (!uri || uri.endsWith("/")) return false;
  if (/[\s<>"{}|\\^`]/.test(uri)) return false;
  // RFC 3986 §4.2: first segment of a relative-path reference cannot contain ":"
  const firstSegment = uri.split("/", 1)[0] ?? "";
  if (firstSegment.includes(":")) return false;
  // Every percent escape must be %XX hex
  if (/%(?![0-9A-Fa-f]{2})/.test(uri)) return false;
  return true;
}

export function validateScanReport(value: unknown): ValidationResult {
  const errors: string[] = [];
  if (!isPlainRecord(value)) {
    return { valid: false, errors: ["Report root must be an object"] };
  }
  if (value.schemaVersion !== "0.1.0") {
    errors.push(`schemaVersion must be "0.1.0", got ${String(value.schemaVersion)}`);
  }
  if (typeof value.generatedAt !== "string" || Number.isNaN(Date.parse(value.generatedAt))) {
    errors.push("generatedAt must be a valid ISO-8601 string");
  }
  if (typeof value.anonymized !== "boolean") {
    errors.push("anonymized must be a boolean");
  }
  if (typeof value.corpusSha256 !== "string" || !/^[0-9a-f]{64}$/.test(value.corpusSha256)) {
    errors.push("corpusSha256 must be a 64-char hex sha256");
  }
  if (typeof value.skillsScanned !== "number" || !Number.isInteger(value.skillsScanned) || value.skillsScanned < 0) {
    errors.push("skillsScanned must be a non-negative integer");
  }
  if (value.minVerdict !== undefined && (typeof value.minVerdict !== "string" || !VALID_VERDICTS.has(value.minVerdict))) {
    errors.push("minVerdict must be a valid verdict");
  }
  if (
    value.suppressedCount !== undefined &&
    (typeof value.suppressedCount !== "number" ||
      !Number.isInteger(value.suppressedCount) ||
      value.suppressedCount < 0)
  ) {
    errors.push("suppressedCount must be a non-negative integer");
  }

  let totalCounts = 0;
  let countsValid = true;
  if (!isPlainRecord(value.counts)) {
    errors.push("counts must be an object");
    countsValid = false;
  } else {
    for (const key of ["reachable", "unreachable", "unknown", "ignored"]) {
      const n = value.counts[key];
      if (typeof n !== "number" || !Number.isInteger(n) || n < 0) {
        errors.push(`counts.${key} must be a non-negative integer`);
        countsValid = false;
      } else {
        totalCounts += n;
      }
    }
    if (!isPlainRecord(value.counts.unknownByReason)) {
      errors.push("counts.unknownByReason must be an object");
    } else {
      for (const [k, v] of Object.entries(value.counts.unknownByReason)) {
        if (!VALID_UNKNOWN_REASONS.has(k)) {
          errors.push(`counts.unknownByReason has invalid reason: ${k}`);
        }
        if (typeof v !== "number" || !Number.isInteger(v) || v < 0) {
          errors.push(`counts.unknownByReason.${k} must be a non-negative integer`);
        }
      }
    }
  }

  if (!Array.isArray(value.findings)) {
    errors.push("findings must be an array");
  } else {
    if (countsValid) {
      const suppressed =
        typeof value.suppressedCount === "number" ? value.suppressedCount : 0;
      if (value.findings.length + suppressed !== totalCounts) {
        errors.push(
          `findings.length (${value.findings.length}) + suppressedCount (${suppressed}) !== total counts (${totalCounts})`,
        );
      }
    }
    for (let i = 0; i < value.findings.length; i++) {
      const f = value.findings[i];
      const prefix = `findings[${i}]`;
      if (!isPlainRecord(f)) {
        errors.push(`${prefix} must be an object`);
        continue;
      }
      if (typeof f.id !== "string" || f.id.length === 0) errors.push(`${prefix}.id invalid`);
      if (typeof f.ruleId !== "string" || f.ruleId.length === 0) errors.push(`${prefix}.ruleId invalid`);
      if (typeof f.skill !== "string" || f.skill.length === 0) errors.push(`${prefix}.skill invalid`);
      if (typeof f.skillHash !== "string" || !/^[0-9a-f]{64}$/.test(f.skillHash)) {
        errors.push(`${prefix}.skillHash must be 64-char hex`);
      }
      if (!Array.isArray(f.trees) || !f.trees.every((t) => typeof t === "string")) {
        errors.push(`${prefix}.trees must be string[]`);
      }
      if (!isPlainRecord(f.sink)) {
        errors.push(`${prefix}.sink must be an object`);
      } else {
        if (typeof f.sink.class !== "string" || !VALID_SINKS.has(f.sink.class)) {
          errors.push(`${prefix}.sink.class invalid`);
        }
        if (typeof f.sink.file !== "string" || !f.sink.file) errors.push(`${prefix}.sink.file invalid`);
        if (typeof f.sink.line !== "number" || f.sink.line < 1) errors.push(`${prefix}.sink.line invalid`);
        if (typeof f.sink.symbol !== "string") errors.push(`${prefix}.sink.symbol invalid`);
      }
      if (!isPlainRecord(f.source)) {
        errors.push(`${prefix}.source must be an object`);
      } else if (
        f.source.class !== null &&
        (typeof f.source.class !== "string" || !VALID_SOURCES.has(f.source.class))
      ) {
        errors.push(`${prefix}.source.class invalid`);
      }
      if (!Array.isArray(f.path)) {
        errors.push(`${prefix}.path must be an array`);
      } else {
        for (let j = 0; j < f.path.length; j++) {
          const hop = f.path[j];
          if (
            !isPlainRecord(hop) ||
            typeof hop.file !== "string" ||
            typeof hop.line !== "number" ||
            hop.line < 1 ||
            typeof hop.symbol !== "string" ||
            typeof hop.kind !== "string" ||
            !VALID_HOP_KINDS.has(hop.kind)
          ) {
            errors.push(`${prefix}.path[${j}] invalid`);
          }
        }
      }
      if (typeof f.verdict !== "string" || !VALID_VERDICTS.has(f.verdict)) {
        errors.push(`${prefix}.verdict invalid`);
      }
      if (f.verdict === "unknown") {
        if (
          typeof f.unknownReason !== "string" ||
          !VALID_UNKNOWN_REASONS.has(f.unknownReason)
        ) {
          errors.push(`${prefix} with verdict=unknown must have valid unknownReason`);
        }
      } else if (
        f.unknownReason !== undefined &&
        (typeof f.unknownReason !== "string" || !VALID_UNKNOWN_REASONS.has(f.unknownReason))
      ) {
        errors.push(`${prefix}.unknownReason invalid`);
      }
      if (typeof f.severity !== "string" || !VALID_SEVERITIES.has(f.severity)) {
        errors.push(`${prefix}.severity invalid`);
      }
      if (typeof f.confidence !== "string" || !VALID_CONFIDENCES.has(f.confidence)) {
        errors.push(`${prefix}.confidence invalid`);
      }
      if (typeof f.score !== "number" || !Number.isFinite(f.score) || f.score < 0) {
        errors.push(`${prefix}.score invalid`);
      }
      if (
        !isPlainRecord(f.evidence) ||
        typeof f.evidence.method !== "string" ||
        !VALID_EVIDENCE_METHODS.has(f.evidence.method)
      ) {
        errors.push(`${prefix}.evidence invalid`);
      }
    }
  }

  return { valid: errors.length === 0, errors };
}

function validateSarifPhysicalLocation(
  loc: unknown,
  prefix: string,
  errors: string[],
): void {
  if (
    !isPlainRecord(loc) ||
    !isPlainRecord(loc.physicalLocation) ||
    !isPlainRecord(loc.physicalLocation.artifactLocation) ||
    typeof loc.physicalLocation.artifactLocation.uri !== "string" ||
    !isPlainRecord(loc.physicalLocation.region) ||
    typeof loc.physicalLocation.region.startLine !== "number" ||
    !Number.isInteger(loc.physicalLocation.region.startLine) ||
    loc.physicalLocation.region.startLine < 1
  ) {
    errors.push(`${prefix} invalid physicalLocation`);
    return;
  }
  const uri = loc.physicalLocation.artifactLocation.uri;
  if (!isValidRfc3986RelativeUri(uri)) {
    errors.push(`${prefix}.artifactLocation.uri is not a valid RFC 3986 relative URI: ${uri}`);
  }
}

export function validateSarifReport(value: unknown): ValidationResult {
  const errors: string[] = [];
  if (!isPlainRecord(value)) {
    return { valid: false, errors: ["SARIF root must be an object"] };
  }
  if (value.version !== "2.1.0") {
    errors.push(`SARIF version must be "2.1.0", got ${String(value.version)}`);
  }
  if (!Array.isArray(value.runs) || value.runs.length === 0) {
    errors.push("SARIF runs must be a non-empty array");
    return { valid: false, errors };
  }
  for (let rIdx = 0; rIdx < value.runs.length; rIdx++) {
    const run = value.runs[rIdx];
    const rPrefix = `runs[${rIdx}]`;
    if (!isPlainRecord(run)) {
      errors.push(`${rPrefix} must be an object`);
      continue;
    }
    const registeredRules = new Set<string>();
    if (!isPlainRecord(run.tool) || !isPlainRecord(run.tool.driver)) {
      errors.push(`${rPrefix}.tool.driver missing`);
    } else {
      if (typeof run.tool.driver.name !== "string" || !run.tool.driver.name) {
        errors.push(`${rPrefix}.tool.driver.name missing`);
      }
      if (typeof run.tool.driver.version !== "string" || !run.tool.driver.version) {
        errors.push(`${rPrefix}.tool.driver.version missing`);
      }
      if (!Array.isArray(run.tool.driver.rules)) {
        errors.push(`${rPrefix}.tool.driver.rules must be an array`);
      } else {
        for (const rule of run.tool.driver.rules) {
          if (isPlainRecord(rule) && typeof rule.id === "string" && rule.id) {
            registeredRules.add(rule.id);
          } else {
            errors.push(`${rPrefix}.tool.driver.rules contains invalid rule`);
          }
        }
      }
    }
    if (!Array.isArray(run.results)) {
      errors.push(`${rPrefix}.results must be an array`);
    } else {
      const allowedLevels = new Set(["error", "warning", "note", "none"]);
      const allowedSuppressionKinds = new Set(["inSource", "external"]);
      for (let i = 0; i < run.results.length; i++) {
        const res = run.results[i];
        const p = `${rPrefix}.results[${i}]`;
        if (!isPlainRecord(res)) {
          errors.push(`${p} must be an object`);
          continue;
        }
        if (typeof res.ruleId !== "string" || !res.ruleId) {
          errors.push(`${p}.ruleId missing`);
        } else if (!registeredRules.has(res.ruleId)) {
          errors.push(`${p}.ruleId "${res.ruleId}" is not registered in tool.driver.rules`);
        }
        if (typeof res.level !== "string" || !allowedLevels.has(res.level)) {
          errors.push(`${p}.level invalid`);
        }
        if (!isPlainRecord(res.message) || typeof res.message.text !== "string") {
          errors.push(`${p}.message.text missing`);
        }
        if (!Array.isArray(res.locations) || res.locations.length === 0) {
          errors.push(`${p}.locations must be non-empty`);
        } else {
          validateSarifPhysicalLocation(res.locations[0], `${p}.locations[0]`, errors);
        }
        if (res.codeFlows !== undefined) {
          if (!Array.isArray(res.codeFlows)) {
            errors.push(`${p}.codeFlows must be an array`);
          } else {
            for (let cfIdx = 0; cfIdx < res.codeFlows.length; cfIdx++) {
              const cf = res.codeFlows[cfIdx];
              if (!isPlainRecord(cf) || !Array.isArray(cf.threadFlows)) {
                errors.push(`${p}.codeFlows[${cfIdx}].threadFlows missing`);
                continue;
              }
              for (let tfIdx = 0; tfIdx < cf.threadFlows.length; tfIdx++) {
                const tf = cf.threadFlows[tfIdx];
                if (!isPlainRecord(tf) || !Array.isArray(tf.locations)) {
                  errors.push(`${p}.codeFlows[${cfIdx}].threadFlows[${tfIdx}].locations missing`);
                  continue;
                }
                for (let locIdx = 0; locIdx < tf.locations.length; locIdx++) {
                  const tfl = tf.locations[locIdx];
                  if (!isPlainRecord(tfl)) {
                    errors.push(`${p}.codeFlows[${cfIdx}].threadFlows[${tfIdx}].locations[${locIdx}] invalid`);
                    continue;
                  }
                  validateSarifPhysicalLocation(
                    tfl.location,
                    `${p}.codeFlows[${cfIdx}].threadFlows[${tfIdx}].locations[${locIdx}].location`,
                    errors,
                  );
                }
              }
            }
          }
        }
        if (res.suppressions !== undefined) {
          if (!Array.isArray(res.suppressions)) {
            errors.push(`${p}.suppressions must be an array`);
          } else {
            for (let sIdx = 0; sIdx < res.suppressions.length; sIdx++) {
              const sup = res.suppressions[sIdx];
              if (
                !isPlainRecord(sup) ||
                typeof sup.kind !== "string" ||
                !allowedSuppressionKinds.has(sup.kind)
              ) {
                errors.push(`${p}.suppressions[${sIdx}] invalid`);
              }
            }
          }
        }
      }
    }
  }
  return { valid: errors.length === 0, errors };
}

export type { SourceClass, SinkClass };
