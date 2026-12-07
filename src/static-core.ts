import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import {
  buildSkillCallGraph,
  type ScriptSource,
  type SkillCallGraph,
} from "./call-graph";
import { resolveSkillDependencies } from "./lockfile";
import { depKey, lookupOsvVulnerabilities, type OsvLookupOptions } from "./osv";
import {
  type EvaluatedDepVuln,
  type EvaluatedSink,
  evaluateSkillReachability,
  type ReachabilityOutcome,
  type ReachabilityResult,
} from "./reachability";
import { parseSkillMd } from "./skill-md";
import type {
  Confidence,
  DepResolutionResult,
  DynamicBreakFact,
  Finding,
  IgnoreRule,
  OsvLookupResult,
  PathHop,
  ScriptLanguage,
  Severity,
  SinkClass,
  SkillMdAnalysis,
  SkillUnit,
  UnknownReason,
  Verdict,
} from "./types";
import { compareStrings, MAX_FILE_BYTES } from "./utils";

const SEVERITY_WEIGHT: Record<Severity, number> = {
  critical: 10,
  high: 7,
  medium: 4,
  low: 2,
  info: 1,
};

const VERDICT_MULTIPLIER: Record<Verdict, number> = {
  reachable: 1.0,
  unknown: 0.35,
  unreachable: 0.05,
  ignored: 0.0,
};

const CONFIDENCE_WEIGHT: Record<Confidence, number> = {
  high: 1.0,
  medium: 0.85,
  low: 0.6,
};

const VERDICT_PRECEDENCE: Record<Verdict, number> = {
  reachable: 0,
  unknown: 1,
  unreachable: 2,
  ignored: 3,
};

const SINK_RULE_ID: Record<SinkClass, string> = {
  SINK_DEP_CALL: "SR-DEP-001",
  SINK_SHELL_EXEC: "SR-SHELL-001",
  SINK_NET_WRITE: "SR-NET-001",
  SINK_FS_WRITE_OUTSIDE: "SR-FS-001",
  SINK_CRED_READ: "SR-CRED-001",
};

const DEFAULT_SINK_SEVERITY: Record<SinkClass, Severity> = {
  SINK_DEP_CALL: "medium",
  SINK_SHELL_EXEC: "high",
  SINK_NET_WRITE: "medium",
  SINK_FS_WRITE_OUTSIDE: "high",
  SINK_CRED_READ: "high",
};

const BREAK_SINK_CLASS: Record<DynamicBreakFact["reason"], SinkClass> = {
  UNKNOWN_DYNAMIC_IMPORT: "SINK_DEP_CALL",
  UNKNOWN_SUBPROCESS_CHAIN: "SINK_SHELL_EXEC",
  UNKNOWN_UNPARSED_LANG: "SINK_SHELL_EXEC",
};

export interface StaticSkillAnalysis {
  skill: SkillUnit;
  skillMd: SkillMdAnalysis;
  dependencies: DepResolutionResult;
  osv: OsvLookupResult;
  callGraph: SkillCallGraph;
  reachability: ReachabilityResult;
  findings: Finding[];
}

export interface AnalyzeSkillOptions extends OsvLookupOptions {
  maxGraphNodes?: number;
  maxCallDepth?: number;
  preloadedOsv?: OsvLookupResult;
}

export function computeScore(
  severity: Severity,
  verdict: Verdict,
  confidence: Confidence,
): number {
  const raw =
    SEVERITY_WEIGHT[severity] *
    VERDICT_MULTIPLIER[verdict] *
    CONFIDENCE_WEIGHT[confidence];
  return Math.round(raw * 100) / 100;
}

function makeFindingId(params: {
  skillHash: string;
  ruleId: string;
  sinkFile: string;
  sinkLine: number;
  sinkCol?: number;
  sinkSymbol: string;
  sourceLoc: string;
  osvId?: string;
}): string {
  const key = [
    params.skillHash,
    params.ruleId,
    `${params.sinkFile}:${params.sinkLine}:${params.sinkCol ?? 0}:${params.sinkSymbol}`,
    params.sourceLoc,
    params.osvId ?? "",
  ].join("\0");
  return createHash("sha256").update(key).digest("hex").slice(0, 12);
}

/** Compound AND semantics across all selector fields present on the ignore rule. */
function matchIgnoreRule(finding: Finding, rules: IgnoreRule[]): IgnoreRule | null {
  for (const rule of rules) {
    if (rule.findingId && rule.findingId !== finding.id) continue;
    if (rule.skill && rule.skill !== finding.skill) continue;
    if (rule.ruleId && rule.ruleId !== finding.ruleId) continue;
    if (
      rule.sink &&
      rule.sink !== finding.sink.symbol &&
      rule.sink !== finding.sink.class
    ) {
      continue;
    }
    return rule;
  }
  return null;
}

function applyIgnoreRules(findings: Finding[], rules: IgnoreRule[]): Finding[] {
  if (rules.length === 0) return findings;
  return findings.map((f) => {
    const matched = matchIgnoreRule(f, rules);
    if (!matched) return f;
    const { unknownReason: _dropped, ...rest } = f;
    const ignoreNote = `Ignored by ${matched.owner}: ${matched.reason}`;
    const notes = f.evidence.notes
      ? `${f.evidence.notes} | ${ignoreNote}`
      : ignoreNote;
    return {
      ...rest,
      verdict: "ignored",
      score: 0,
      evidence: { ...f.evidence, notes },
    };
  });
}

export function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort((a, b) => {
    if (b.score !== a.score) return b.score - a.score;
    const vp = VERDICT_PRECEDENCE[a.verdict] - VERDICT_PRECEDENCE[b.verdict];
    if (vp !== 0) return vp;
    if (a.verdict === "reachable" && b.verdict === "reachable") {
      if (a.path.length !== b.path.length) return a.path.length - b.path.length;
    }
    return (
      compareStrings(a.skill, b.skill) ||
      compareStrings(a.ruleId, b.ruleId) ||
      compareStrings(a.id, b.id)
    );
  });
}

function sourceFromOutcome(outcome: ReachabilityOutcome): Finding["source"] {
  if (outcome.verdict !== "reachable") return { class: null };
  const first = outcome.path[0];
  return {
    class: outcome.sourceClass,
    ...(first ? { file: first.file, line: first.line, symbol: first.symbol } : {}),
  };
}

function confidenceFor(lang: ScriptLanguage | undefined, path: PathHop[]): Confidence {
  const files = new Set(path.map((h) => h.file).filter((f) => f !== "SKILL.md"));
  if (lang === "shell") return "low";
  if (lang === "python" || files.size > 1) return "medium";
  return "high";
}

function buildFinding(params: {
  skill: SkillUnit;
  ruleId: string;
  sinkClass: SinkClass;
  sinkFile: string;
  sinkLine: number;
  sinkCol?: number;
  sinkSymbol: string;
  source: Finding["source"];
  path: PathHop[];
  verdict: Verdict;
  unknownReason?: UnknownReason;
  severity: Severity;
  confidence: Confidence;
  osvId?: string;
  pkg?: string;
  notes?: string;
}): Finding {
  const sourceLoc = params.source.class
    ? `${params.source.file ?? ""}:${params.source.line ?? 0}:${params.source.symbol ?? ""}`
    : "none";
  const id = makeFindingId({
    skillHash: params.skill.skillHash,
    ruleId: params.ruleId,
    sinkFile: params.sinkFile,
    sinkLine: params.sinkLine,
    sinkCol: params.sinkCol,
    sinkSymbol: params.sinkSymbol,
    sourceLoc,
    osvId: params.osvId,
  });
  return {
    id,
    ruleId: params.ruleId,
    skill: params.skill.name,
    skillHash: params.skill.skillHash,
    trees: [...params.skill.trees],
    sink: {
      class: params.sinkClass,
      file: params.sinkFile,
      line: params.sinkLine,
      ...(params.sinkCol !== undefined ? { col: params.sinkCol } : {}),
      symbol: params.sinkSymbol,
    },
    source: params.source,
    path: params.path,
    verdict: params.verdict,
    ...(params.unknownReason ? { unknownReason: params.unknownReason } : {}),
    severity: params.severity,
    confidence: params.confidence,
    score: computeScore(params.severity, params.verdict, params.confidence),
    evidence: {
      method: "static",
      ...(params.osvId ? { osvId: params.osvId } : {}),
      ...(params.pkg ? { package: params.pkg } : {}),
      ...(params.notes ? { notes: params.notes } : {}),
    },
  };
}

function buildLockfileUnknowns(
  skill: SkillUnit,
  dependencies: DepResolutionResult,
): Finding[] {
  return dependencies.unknownReasons.map((missing) =>
    buildFinding({
      skill,
      ruleId: "SR-DEP-LOCK",
      sinkClass: "SINK_DEP_CALL",
      sinkFile: missing.file,
      sinkLine: 1,
      sinkSymbol: missing.file,
      source: { class: null },
      path: [
        {
          file: missing.file,
          line: 1,
          symbol: missing.file,
          kind: "break",
          snippet: missing.detail,
        },
      ],
      verdict: "unknown",
      unknownReason: "UNKNOWN_NO_LOCKFILE",
      severity: "medium",
      confidence: "high",
      notes: missing.detail,
    }),
  );
}

function buildOsvUnavailableUnknowns(
  skill: SkillUnit,
  osv: OsvLookupResult,
): Finding[] {
  const reasonText = {
    offline: "OSV cache miss in offline mode",
    network_error: "OSV network request failed",
    detail_failed: "OSV advisory detail fetch failed",
    malformed_response: "OSV returned malformed batch response",
  } as const;

  return osv.unavailable.map((item) =>
    buildFinding({
      skill,
      ruleId: "SR-DEP-OSV",
      sinkClass: "SINK_DEP_CALL",
      sinkFile: item.dep.sourceFile,
      sinkLine: 1,
      sinkSymbol: item.key,
      source: { class: null },
      path: [
        {
          file: item.dep.sourceFile,
          line: 1,
          symbol: item.key,
          kind: "break",
          snippet: `${reasonText[item.reason]} for ${item.key}`,
        },
      ],
      verdict: "unknown",
      unknownReason: "UNKNOWN_OSV_UNAVAILABLE",
      severity: "medium",
      confidence: "high",
      pkg: item.key,
      notes: reasonText[item.reason],
    }),
  );
}

function mapEvaluatedDepVuln(skill: SkillUnit, item: EvaluatedDepVuln): Finding {
  return buildFinding({
    skill,
    ruleId: "SR-DEP-001",
    sinkClass: "SINK_DEP_CALL",
    sinkFile: item.sinkFile,
    sinkLine: item.sinkLine,
    sinkCol: item.sinkCol,
    sinkSymbol: item.sinkSymbol,
    source: sourceFromOutcome(item.outcome),
    path: item.outcome.path,
    verdict: item.outcome.verdict,
    ...(item.outcome.verdict === "unknown"
      ? { unknownReason: item.outcome.reason }
      : {}),
    severity: item.vuln.severity,
    confidence: confidenceFor(item.language, item.outcome.path),
    osvId: item.vuln.id,
    pkg: `${item.dep.name}@${item.dep.version}`,
    notes: item.vuln.summary,
  });
}

function mapEvaluatedSink(skill: SkillUnit, item: EvaluatedSink): Finding {
  const { fn, sink, outcome } = item;
  let severity: Severity = DEFAULT_SINK_SEVERITY[sink.sinkClass];
  if (sink.sinkClass === "SINK_SHELL_EXEC" && outcome.verdict === "reachable" && item.hasUntrustedArgOrFetch) {
    severity = "critical";
  } else if (sink.sinkClass === "SINK_NET_WRITE" && outcome.verdict === "reachable" && item.hasCredOrEnvContext) {
    severity = "high";
  }

  return buildFinding({
    skill,
    ruleId: SINK_RULE_ID[sink.sinkClass],
    sinkClass: sink.sinkClass,
    sinkFile: fn.file,
    sinkLine: sink.line,
    sinkCol: sink.col,
    sinkSymbol: sink.symbol,
    source: sourceFromOutcome(outcome),
    path: outcome.path,
    verdict: outcome.verdict,
    ...(outcome.verdict === "unknown" ? { unknownReason: outcome.reason } : {}),
    severity,
    confidence: confidenceFor(fn.language, outcome.path),
  });
}

function buildBreakFindings(
  skill: SkillUnit,
  skillMd: SkillMdAnalysis,
  reachability: ReachabilityResult,
  oversizedBreaks: Array<{ file: string; detail: string }>,
  existingFindings: Finding[],
): Finding[] {
  const findings: Finding[] = [];
  const entrypointSet = new Set(skillMd.entrypoints);

  for (const { file, language, brk } of reachability.breaks) {
    if (
      brk.reason === "UNKNOWN_UNPARSED_LANG" &&
      language === "unsupported" &&
      !entrypointSet.has(file)
    ) {
      continue;
    }
    findings.push(
      buildFinding({
        skill,
        ruleId: "SR-BREAK-001",
        sinkClass: BREAK_SINK_CLASS[brk.reason],
        sinkFile: file,
        sinkLine: brk.line,
        sinkCol: brk.col,
        sinkSymbol: brk.symbol,
        source: { class: null },
        path: [
          {
            file,
            line: brk.line,
            col: brk.col,
            symbol: brk.symbol,
            kind: "break",
            snippet: brk.snippet,
          },
        ],
        verdict: "unknown",
        unknownReason: brk.reason,
        severity: "medium",
        confidence: "high",
      }),
    );
  }

  // P1 #5: Always surface UNKNOWN_CALLGRAPH_TRUNCATED if truncation occurred and no finding carries it yet.
  const hasTruncationFinding = existingFindings.some(
    (f) => f.unknownReason === "UNKNOWN_CALLGRAPH_TRUNCATED",
  );
  if (reachability.truncated && !hasTruncationFinding) {
    const hop = reachability.truncationHop ?? {
      file: "call-graph",
      line: 1,
      symbol: reachability.truncationKind ?? "truncated",
      kind: "break" as const,
      snippet: "Call graph budget exceeded",
    };
    findings.push(
      buildFinding({
        skill,
        ruleId: "SR-BREAK-001",
        sinkClass: "SINK_DEP_CALL",
        sinkFile: hop.file,
        sinkLine: hop.line,
        sinkCol: hop.col,
        sinkSymbol: hop.symbol,
        source: { class: null },
        path: [hop],
        verdict: "unknown",
        unknownReason: "UNKNOWN_CALLGRAPH_TRUNCATED",
        severity: "medium",
        confidence: "high",
        notes: hop.snippet,
      }),
    );
  }

  for (const item of oversizedBreaks) {
    findings.push(
      buildFinding({
        skill,
        ruleId: "SR-BREAK-001",
        sinkClass: "SINK_SHELL_EXEC",
        sinkFile: item.file,
        sinkLine: 1,
        sinkSymbol: item.file,
        source: { class: null },
        path: [
          {
            file: item.file,
            line: 1,
            symbol: item.file,
            kind: "break",
            snippet: item.detail,
          },
        ],
        verdict: "unknown",
        unknownReason: "UNKNOWN_UNPARSED_LANG",
        severity: "medium",
        confidence: "high",
        notes: item.detail,
      }),
    );
  }

  return findings;
}

function buildProseFindings(skill: SkillUnit, skillMd: SkillMdAnalysis): Finding[] {
  if (!skillMd.proseOnlyCommands) return [];
  const firstCmd = skillMd.commands.find((c) => !c.resolved);
  if (!firstCmd) return [];
  return [
    buildFinding({
      skill,
      ruleId: "SR-PROSE-001",
      sinkClass: "SINK_SHELL_EXEC",
      sinkFile: "SKILL.md",
      sinkLine: firstCmd.line,
      sinkSymbol: firstCmd.runner,
      source: {
        class: "SRC_SKILL_MD",
        file: "SKILL.md",
        line: firstCmd.line,
        symbol: firstCmd.runner,
      },
      path: [
        {
          file: "SKILL.md",
          line: firstCmd.line,
          symbol: firstCmd.runner,
          kind: "break",
          snippet: firstCmd.raw,
        },
      ],
      verdict: "unknown",
      unknownReason: "UNKNOWN_PROSE_ONLY_COMMAND",
      severity: "medium",
      confidence: "low",
    }),
  ];
}

function sliceOsvForDeps(
  preloaded: OsvLookupResult,
  deps: DepResolutionResult["deps"],
): OsvLookupResult {
  const keys = new Set(deps.map((d) => depKey(d)));
  const vulnerabilities = new Map<string, OsvLookupResult["vulnerabilities"] extends Map<string, infer V> ? V : never>();
  for (const key of keys) {
    const vulns = preloaded.vulnerabilities.get(key);
    if (vulns && vulns.length > 0) vulnerabilities.set(key, vulns);
  }
  const unavailableByKey = new Map(preloaded.unavailable.map((u) => [u.key, u]));
  const unavailable: OsvLookupResult["unavailable"] = [];
  const seenUnavail = new Set<string>();
  for (const dep of deps) {
    const key = depKey(dep);
    const match = unavailableByKey.get(key);
    if (match && !seenUnavail.has(key)) {
      seenUnavail.add(key);
      unavailable.push({ key, dep, reason: match.reason });
    }
  }
  return {
    vulnerabilities,
    unavailable,
    unavailableKeys: unavailable.map((u) => u.key),
    cacheHits: preloaded.cacheHits,
    networkQueries: 0,
    ...(preloaded.cacheWriteWarning
      ? { cacheWriteWarning: preloaded.cacheWriteWarning }
      : {}),
  };
}

export async function analyzeSkillStatic(
  skill: SkillUnit,
  options: AnalyzeSkillOptions = {},
): Promise<StaticSkillAnalysis> {
  let skillMdRaw = "";
  try {
    skillMdRaw = readFileSync(skill.skillMdPath, "utf-8");
  } catch {
    skillMdRaw = "";
  }
  const scriptRelPaths = skill.scripts.map((s) => s.relPath);
  const skillMd = parseSkillMd(skillMdRaw, scriptRelPaths);

  const dependencies = resolveSkillDependencies(
    skill.realDir,
    skill.manifests,
    skill.lockfiles,
  );
  const osv = options.preloadedOsv
    ? sliceOsvForDeps(options.preloadedOsv, dependencies.deps)
    : await lookupOsvVulnerabilities(dependencies.deps, options);

  const scriptSources: ScriptSource[] = [];
  const oversizedBreaks: Array<{ file: string; detail: string }> = [];

  for (const script of skill.scripts) {
    if (script.sizeBytes > MAX_FILE_BYTES) {
      oversizedBreaks.push({
        file: script.relPath,
        detail: `Skipped oversized script (${script.sizeBytes} bytes > ${MAX_FILE_BYTES})`,
      });
      continue;
    }
    try {
      const content = readFileSync(script.absPath, "utf-8");
      scriptSources.push({
        file: script.relPath,
        language: script.language,
        content,
      });
    } catch {
      oversizedBreaks.push({
        file: script.relPath,
        detail: `Failed to read ${script.relPath}`,
      });
    }
  }

  const callGraph = buildSkillCallGraph(scriptSources, {
    maxNodes: options.maxGraphNodes,
  });
  const vulnerableDeps = dependencies.deps.flatMap((dep) => {
    const vulns = osv.vulnerabilities.get(depKey(dep)) ?? [];
    return vulns.length > 0 ? [{ dep, vulns }] : [];
  });
  const reachability = evaluateSkillReachability({
    graph: callGraph,
    skillMd,
    vulnerableDeps,
    maxDepth: options.maxCallDepth,
  });

  const coreFindings = [
    ...buildLockfileUnknowns(skill, dependencies),
    ...buildOsvUnavailableUnknowns(skill, osv),
    ...reachability.depVulns.map((d) => mapEvaluatedDepVuln(skill, d)),
    ...reachability.sinks.map((s) => mapEvaluatedSink(skill, s)),
  ];
  const findings = [
    ...coreFindings,
    ...buildBreakFindings(skill, skillMd, reachability, oversizedBreaks, coreFindings),
    ...buildProseFindings(skill, skillMd),
  ];

  const finalFindings = sortFindings(applyIgnoreRules(findings, skill.ignoreRules));

  return {
    skill,
    skillMd,
    dependencies,
    osv,
    callGraph,
    reachability,
    findings: finalFindings,
  };
}
