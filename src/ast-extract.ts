import { buildSkillCallGraph } from "./call-graph";
import type {
  DynamicBreakFact,
  ParsedScriptFacts,
  ScriptLanguage,
  SinkFact,
  SourceFact,
} from "./types";

/**
 * Single-file static fact projection backed by `buildSkillCallGraph` (one canonical extractor).
 */
export function extractScriptFacts(
  file: string,
  content: string,
  language: ScriptLanguage,
): ParsedScriptFacts {
  const graph = buildSkillCallGraph([{ file, language, content }]);
  const imports = graph.fileImports.get(file) ?? [];
  const parseError = graph.fileParseErrors.get(file);

  const sources: SourceFact[] = [];
  const seenSources = new Set<string>();
  const sinks: SinkFact[] = [];
  const seenSinks = new Set<string>();
  const breaks: DynamicBreakFact[] = [];

  for (const fn of graph.functions.values()) {
    if (fn.file !== file) continue;
    for (const s of fn.directSources) {
      const k = `${s.sourceClass}:${s.line}:${s.col}:${s.symbol}`;
      if (seenSources.has(k)) continue;
      seenSources.add(k);
      sources.push(s);
    }
    for (const assign of fn.assignments) {
      for (const s of assign.directSources) {
        const k = `${s.sourceClass}:${assign.line}:${assign.col}:${s.symbol}`;
        if (seenSources.has(k)) continue;
        seenSources.add(k);
        sources.push({
          sourceClass: s.sourceClass,
          line: assign.line,
          col: assign.col,
          symbol: s.symbol,
          snippet: assign.snippet,
        });
      }
    }
    for (const sink of fn.sinks) {
      if (sink.sinkClass === "SINK_DEP_CALL") continue;
      const k = `${sink.sinkClass}:${sink.line}:${sink.col}:${sink.symbol}`;
      if (seenSinks.has(k)) continue;
      seenSinks.add(k);
      sinks.push({
        sinkClass: sink.sinkClass,
        line: sink.line,
        col: sink.col,
        symbol: sink.symbol,
        snippet: sink.snippet,
        argsText: sink.argDeps.join(", "),
        hardcodedOnly: sink.hardcodedOnly,
      });
    }
    breaks.push(...fn.breaks);
  }

  return {
    file,
    language,
    imports,
    sources,
    sinks,
    breaks,
    ...(parseError ? { parseError } : {}),
  };
}
