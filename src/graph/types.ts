import { posix } from "node:path";
import type {
  DynamicBreakFact,
  ImportFact,
  ScriptLanguage,
  SinkClass,
  SourceClass,
} from "../types";

export const DEFAULT_MAX_GRAPH_NODES = 2000;
export const MODULE_FN = "<module>";

export interface VarAssignment {
  target: string;
  line: number;
  col: number;
  snippet: string;
  deps: string[];
  directSources: Array<{ sourceClass: SourceClass; symbol: string }>;
  callExprIndices: number[];
}

export interface CallSite {
  index: number;
  line: number;
  col: number;
  snippet: string;
  calleeName: string;
  targetFnId: string | null;
  argDeps: string[][];
  argDirectSources: Array<Array<{ sourceClass: SourceClass; symbol: string }>>;
  argCallIndices: number[][];
  assignedTo?: string;
}

export interface ReturnSite {
  line: number;
  col: number;
  snippet: string;
  deps: string[];
  directSources: Array<{ sourceClass: SourceClass; symbol: string }>;
  callExprIndices: number[];
}

export interface SinkSite {
  sinkClass: SinkClass;
  line: number;
  col: number;
  symbol: string;
  snippet: string;
  argDeps: string[];
  argDirectSources: Array<{ sourceClass: SourceClass; symbol: string }>;
  argCallIndices: number[];
  hardcodedOnly: boolean;
  depPackage?: string;
  sideEffectImport?: boolean;
}

export interface FunctionNode {
  id: string;
  file: string;
  name: string;
  language: ScriptLanguage;
  line: number;
  col: number;
  isExported: boolean;
  params: string[];
  assignments: VarAssignment[];
  calls: CallSite[];
  returns: ReturnSite[];
  sinks: SinkSite[];
  breaks: DynamicBreakFact[];
  directSources: Array<{
    sourceClass: SourceClass;
    line: number;
    col: number;
    symbol: string;
    snippet: string;
  }>;
}

export interface ScriptSource {
  file: string;
  language: ScriptLanguage;
  content: string;
}

export type ExternalImportMap = Map<
  string,
  Map<string, { packageName: string; line: number; col: number }>
>;

export interface SkillCallGraph {
  functions: Map<string, FunctionNode>;
  /** Alias map e.g. `file::default` -> `file::run` for default exports. */
  exportAliases: Map<string, string>;
  truncated: boolean;
  nodeCount: number;
  fileExternalImports: ExternalImportMap;
  fileImports: Map<string, ImportFact[]>;
  fileParseErrors: Map<string, string>;
}

export function fnId(file: string, name: string): string {
  return `${file}::${name}`;
}

export function resolveFnTarget(
  graph: SkillCallGraph,
  targetId: string | null,
): FunctionNode | undefined {
  if (!targetId) return undefined;
  const direct = graph.functions.get(targetId);
  if (direct) return direct;
  const aliased = graph.exportAliases.get(targetId);
  return aliased ? graph.functions.get(aliased) : undefined;
}

export function createFunctionNode(
  file: string,
  name: string,
  language: ScriptLanguage,
  line: number,
  col: number,
  params: string[],
  isExported = false,
): FunctionNode {
  return {
    id: fnId(file, name),
    file,
    name,
    language,
    line,
    col,
    isExported,
    params,
    assignments: [],
    calls: [],
    returns: [],
    sinks: [],
    breaks: [],
    directSources: [],
  };
}

const TIER1_EXTS = [".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"];

export function resolveLocalModule(
  fromFile: string,
  specifier: string,
  knownFiles: Set<string>,
): string | null {
  if (!specifier.startsWith(".")) return null;
  const dir = posix.dirname(fromFile);
  const raw = posix.normalize(posix.join(dir, specifier));
  if (knownFiles.has(raw)) return raw;
  const stripped = raw.replace(/\.(?:js|jsx|mjs|cjs)$/, "");

  for (const ext of TIER1_EXTS) {
    if (knownFiles.has(`${raw}${ext}`)) return `${raw}${ext}`;
    if (stripped !== raw && knownFiles.has(`${stripped}${ext}`)) {
      return `${stripped}${ext}`;
    }
    if (knownFiles.has(`${raw}/index${ext}`)) return `${raw}/index${ext}`;
  }
  return null;
}

export function resolvePythonLocalModule(
  fromFile: string,
  moduleSpec: string,
  knownFiles: Set<string>,
  importedSymbol?: string,
): string | null {
  const dir = posix.dirname(fromFile);
  const dotMatch = moduleSpec.match(/^(\.+)(.*)$/);
  let baseDir = dir;
  let relPart = moduleSpec;

  if (dotMatch) {
    const dots = dotMatch[1]?.length ?? 1;
    relPart = dotMatch[2] ?? "";
    for (let up = 1; up < dots; up++) {
      baseDir = posix.dirname(baseDir);
    }
  }

  const clean = relPart.replace(/\./g, "/");
  const candidates: string[] = [];
  if (clean) {
    const joined = dotMatch ? posix.normalize(posix.join(baseDir, clean)) : clean;
    candidates.push(`${joined}.py`, `${joined}/__init__.py`);
    if (!dotMatch) {
      const sibling = posix.normalize(posix.join(dir, `${clean}.py`));
      candidates.push(sibling);
    }
  } else if (dotMatch && importedSymbol) {
    const joined = posix.normalize(posix.join(baseDir, importedSymbol));
    candidates.push(`${joined}.py`, `${joined}/__init__.py`);
  }

  for (const c of candidates) {
    const norm = posix.normalize(c);
    if (knownFiles.has(norm)) return norm;
  }
  return null;
}
