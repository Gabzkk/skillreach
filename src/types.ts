// Canonical types matching docs/SPEC.md (v0.1).

export type Verdict = "reachable" | "unreachable" | "unknown" | "ignored";
export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Confidence = "high" | "medium" | "low";

export type SourceClass =
  | "SRC_SKILL_MD"
  | "SRC_TOOL_ARG"
  | "SRC_FETCHED"
  | "SRC_ENV";

export type SinkClass =
  | "SINK_DEP_CALL"
  | "SINK_SHELL_EXEC"
  | "SINK_NET_WRITE"
  | "SINK_FS_WRITE_OUTSIDE"
  | "SINK_CRED_READ";

export type UnknownReason =
  | "UNKNOWN_PROSE_ONLY_COMMAND"
  | "UNKNOWN_DYNAMIC_IMPORT"
  | "UNKNOWN_SUBPROCESS_CHAIN"
  | "UNKNOWN_NO_LOCKFILE"
  | "UNKNOWN_UNPARSED_LANG"
  | "UNKNOWN_CALLGRAPH_TRUNCATED"
  | "UNKNOWN_OSV_UNAVAILABLE";

export type ScriptLanguage = "ts" | "js" | "python" | "shell" | "unsupported";
export type Ecosystem = "npm" | "PyPI";

export interface PathHop {
  file: string;
  line: number;
  col?: number;
  symbol: string;
  kind: "source" | "assign" | "call" | "import" | "return" | "sink" | "break";
  snippet?: string;
}

export interface Evidence {
  method: "static" | "sandbox_canary" | "static+sandbox";
  osvId?: string;
  package?: string;
  canaryHit?: boolean;
  sandboxLog?: string;
  notes?: string;
}

export interface Finding {
  id: string;
  ruleId: string;
  skill: string;
  skillHash: string;
  trees: string[];
  sink: {
    class: SinkClass;
    file: string;
    line: number;
    col?: number;
    symbol: string;
  };
  source: {
    class: SourceClass | null;
    file?: string;
    line?: number;
    symbol?: string;
  };
  path: PathHop[];
  verdict: Verdict;
  unknownReason?: UnknownReason;
  severity: Severity;
  confidence: Confidence;
  score: number;
  evidence: Evidence;
}

export interface ScanReport {
  schemaVersion: "0.1.0";
  generatedAt: string;
  anonymized: boolean;
  corpusSha256: string;
  skillsScanned: number;
  minVerdict?: Verdict;
  suppressedCount?: number;
  counts: {
    reachable: number;
    unreachable: number;
    unknown: number;
    ignored: number;
    unknownByReason: Partial<Record<UnknownReason, number>>;
  };
  findings: Finding[];
}

export interface ScriptInfo {
  relPath: string;
  absPath: string;
  language: ScriptLanguage;
  executable: boolean;
  sizeBytes: number;
}

export interface IgnoreRule {
  findingId?: string;
  skill?: string;
  ruleId?: string;
  sink?: string;
  reason: string;
  owner: string;
}

export interface SkillUnit {
  name: string;
  rootDir: string;
  realDir: string;
  trees: string[];
  skillMdPath: string;
  skillHash: string;
  files: string[];
  scripts: ScriptInfo[];
  manifests: string[];
  lockfiles: string[];
  ignoreRules: IgnoreRule[];
  proseOnly: boolean;
}

export interface CommandRef {
  line: number;
  raw: string;
  runner: string;
  targetScript: string | null;
  hasArgPlaceholder: boolean;
  resolved: boolean;
  context: "fence" | "inline";
}

export interface SkillMdAnalysis {
  name: string | null;
  description: string | null;
  commands: CommandRef[];
  entrypoints: string[];
  taintedEntrypoints: string[];
  proseOnlyCommands: boolean;
}

export interface LockfileDep {
  ecosystem: Ecosystem;
  name: string;
  version: string;
  sourceFile: string;
}

export interface DepResolutionResult {
  deps: LockfileDep[];
  unknownReasons: Array<{
    reason: "UNKNOWN_NO_LOCKFILE";
    file: string;
    detail: string;
  }>;
}

export interface OsvVulnerability {
  id: string;
  aliases: string[];
  summary: string;
  severity: Severity;
}

export interface OsvUnavailableItem {
  key: string;
  dep: LockfileDep;
  reason: "offline" | "network_error" | "detail_failed" | "malformed_response";
}

export interface OsvLookupResult {
  vulnerabilities: Map<string, OsvVulnerability[]>;
  unavailable: OsvUnavailableItem[];
  unavailableKeys: string[];
  cacheHits: number;
  networkQueries: number;
  cacheWriteWarning?: string;
}

export interface SourceFact {
  sourceClass: SourceClass;
  line: number;
  col: number;
  symbol: string;
  snippet: string;
}

export interface SinkFact {
  sinkClass: SinkClass;
  line: number;
  col: number;
  symbol: string;
  snippet: string;
  argsText: string;
  hardcodedOnly: boolean;
}

export interface ImportFact {
  specifier: string;
  packageName: string | null;
  line: number;
  col: number;
  localBindings: string[];
}

export interface DynamicBreakFact {
  reason: "UNKNOWN_DYNAMIC_IMPORT" | "UNKNOWN_SUBPROCESS_CHAIN" | "UNKNOWN_UNPARSED_LANG";
  line: number;
  col: number;
  symbol: string;
  snippet: string;
}

export interface ParsedScriptFacts {
  file: string;
  language: ScriptLanguage;
  imports: ImportFact[];
  sources: SourceFact[];
  sinks: SinkFact[];
  breaks: DynamicBreakFact[];
  parseError?: string;
}
