import {
  type FunctionNode,
  MODULE_FN,
  resolveFnTarget,
  type SinkSite,
  type SkillCallGraph,
} from "./call-graph";
import type {
  CommandRef,
  DynamicBreakFact,
  LockfileDep,
  OsvVulnerability,
  PathHop,
  ScriptLanguage,
  SkillMdAnalysis,
  SourceClass,
  UnknownReason,
} from "./types";
import { compareStrings, normalizePyPiName } from "./utils";

export const DEFAULT_MAX_CALL_DEPTH = 12;

export interface TaintState {
  sourceClass: SourceClass;
  path: PathHop[];
  depth: number;
}

export type ReachabilityOutcome =
  | {
      verdict: "reachable";
      sourceClass: SourceClass;
      path: PathHop[];
    }
  | {
      verdict: "unreachable";
      path: [];
    }
  | {
      verdict: "unknown";
      reason: UnknownReason;
      path: PathHop[];
    };

export interface EvaluatedSink {
  fn: FunctionNode;
  sink: SinkSite;
  outcome: ReachabilityOutcome;
  hasCredOrEnvContext: boolean;
  hasUntrustedArgOrFetch: boolean;
}

export interface EvaluatedDepVuln {
  dep: LockfileDep;
  vuln: OsvVulnerability;
  sinkFile: string;
  sinkLine: number;
  sinkCol?: number;
  sinkSymbol: string;
  language?: ScriptLanguage;
  outcome: ReachabilityOutcome;
}

export interface ReachabilityInput {
  graph: SkillCallGraph;
  skillMd: SkillMdAnalysis;
  vulnerableDeps: Array<{ dep: LockfileDep; vulns: OsvVulnerability[] }>;
  maxDepth?: number;
}

export interface ReachabilityResult {
  sinks: EvaluatedSink[];
  depVulns: EvaluatedDepVuln[];
  breaks: Array<{ file: string; language: ScriptLanguage; brk: DynamicBreakFact }>;
  truncated: boolean;
  truncationKind?: "maxNodes" | "maxDepth";
  truncationHop?: PathHop;
}

const SOURCE_PRIORITY: Record<SourceClass, number> = {
  SRC_SKILL_MD: 0,
  SRC_FETCHED: 1,
  SRC_TOOL_ARG: 2,
  SRC_ENV: 3,
};

function pathKey(path: PathHop[]): string {
  return path.map((h) => `${h.file}:${h.line}:${h.symbol}`).join("->");
}

function isBetterState(candidate: TaintState, existing: TaintState | undefined): boolean {
  if (!existing) return true;
  if (candidate.path.length !== existing.path.length) {
    return candidate.path.length < existing.path.length;
  }
  const sp = SOURCE_PRIORITY[candidate.sourceClass] - SOURCE_PRIORITY[existing.sourceClass];
  if (sp !== 0) return sp < 0;
  return compareStrings(pathKey(candidate.path), pathKey(existing.path)) < 0;
}

function pickBestState(
  candidates: TaintState[],
  preferEnv: boolean,
): TaintState | undefined {
  let best: TaintState | undefined;
  for (const c of candidates) {
    if (!best) {
      best = c;
      continue;
    }
    if (preferEnv) {
      const cEnv = c.sourceClass === "SRC_ENV" ? 0 : 1;
      const bEnv = best.sourceClass === "SRC_ENV" ? 0 : 1;
      if (cEnv !== bEnv) {
        if (cEnv < bEnv) best = c;
        continue;
      }
    }
    if (isBetterState(c, best)) best = c;
  }
  return best;
}

function matchesPackage(
  ecosystem: "npm" | "PyPI",
  depName: string,
  importedName: string,
): boolean {
  if (ecosystem === "PyPI") {
    return normalizePyPiName(importedName) === normalizePyPiName(depName);
  }
  return importedName === depName;
}

function makeMdHop(cmd: CommandRef): PathHop {
  return {
    file: "SKILL.md",
    line: cmd.line,
    symbol: cmd.runner,
    kind: "source",
    snippet: cmd.raw,
  };
}

function directSourceState(
  file: string,
  line: number,
  col: number,
  snippet: string,
  src: { sourceClass: SourceClass; symbol: string },
  mdCmd: CommandRef | undefined,
  kind: PathHop["kind"] = "source",
): TaintState {
  if (mdCmd && src.sourceClass === "SRC_TOOL_ARG") {
    return {
      sourceClass: "SRC_SKILL_MD",
      depth: 0,
      path: [
        makeMdHop(mdCmd),
        { file, line, col, symbol: src.symbol, kind: kind === "source" ? "call" : kind, snippet },
      ],
    };
  }
  return {
    sourceClass: src.sourceClass,
    depth: 0,
    path: [{ file, line, col, symbol: src.symbol, kind, snippet }],
  };
}

/** BFS from `<module>` roots; also propagates `SKILL.md` command attribution to transitive callees (P1 #7). */
function computeReachableFunctions(
  graph: SkillCallGraph,
  mdCmdByFile: Map<string, CommandRef>,
): { reachableFns: Set<string>; mdCmdByFnId: Map<string, CommandRef> } {
  const reachableFns = new Set<string>();
  const mdCmdByFnId = new Map<string, CommandRef>();
  const queue: string[] = [];

  for (const fn of graph.functions.values()) {
    if (fn.name === MODULE_FN || fn.isExported) {
      reachableFns.add(fn.id);
      const cmd = mdCmdByFile.get(fn.file);
      if (cmd) mdCmdByFnId.set(fn.id, cmd);
      queue.push(fn.id);
    }
  }

  while (queue.length > 0) {
    const id = queue.shift()!;
    const fn = graph.functions.get(id);
    if (!fn) continue;
    const callerCmd = mdCmdByFnId.get(id);
    for (const call of fn.calls) {
      const target = resolveFnTarget(graph, call.targetFnId);
      if (!target) continue;
      const firstVisit = !reachableFns.has(target.id);
      if (firstVisit) reachableFns.add(target.id);
      const gainedCmd = Boolean(callerCmd && !mdCmdByFnId.has(target.id));
      if (gainedCmd && callerCmd) mdCmdByFnId.set(target.id, callerCmd);
      if (firstVisit || gainedCmd) queue.push(target.id);
    }
  }

  return { reachableFns, mdCmdByFnId };
}

/**
 * Computes context-sensitive parameter-to-return summaries:
 * for each function `fn`, maps `paramIdx -> shortest internal PathHop[]` flowing from `params[paramIdx]` to `return`.
 */
function computeParamReturnSummaries(
  graph: SkillCallGraph,
  reachableFns: Set<string>,
): Map<string, Map<number, PathHop[]>> {
  const summaries = new Map<string, Map<number, PathHop[]>>();

  for (let pass = 0; pass < Math.max(8, graph.functions.size * 2); pass++) {
    let changed = false;

    for (const fn of graph.functions.values()) {
      if (!reachableFns.has(fn.id) || fn.params.length === 0) continue;

      let fnMap = summaries.get(fn.id);
      if (!fnMap) {
        fnMap = new Map();
        summaries.set(fn.id, fnMap);
      }

      for (let paramIdx = 0; paramIdx < fn.params.length; paramIdx++) {
        const paramName = fn.params[paramIdx];
        if (!paramName) continue;

        // Track shortest internal hop chain from paramName to each local variable & call return inside fn.
        const varPaths = new Map<string, PathHop[]>([[paramName, []]]);
        const callRetPaths = new Map<number, PathHop[]>();

        const relaxLocal = (map: Map<string, PathHop[]>, key: string, hops: PathHop[]) => {
          const prev = map.get(key);
          if (!prev || hops.length < prev.length) {
            map.set(key, hops);
            return true;
          }
          return false;
        };

        for (let localIter = 0; localIter < fn.assignments.length + fn.calls.length + 2; localIter++) {
          let localChanged = false;

          for (const call of fn.calls) {
            const callee = resolveFnTarget(graph, call.targetFnId);
            if (!callee) continue;
            const calleeSummary = summaries.get(callee.id);
            if (!calleeSummary) continue;
            const callHop: PathHop = {
              file: fn.file,
              line: call.line,
              col: call.col,
              symbol: call.calleeName,
              kind: "call",
              snippet: call.snippet,
            };
            for (let aIdx = 0; aIdx < call.argDeps.length; aIdx++) {
              const subHops = calleeSummary.get(aIdx);
              if (!subHops) continue;
              let bestArgHops: PathHop[] | undefined;
              for (const dep of call.argDeps[aIdx] ?? []) {
                const hp = varPaths.get(dep);
                if (hp && (!bestArgHops || hp.length < bestArgHops.length)) bestArgHops = hp;
              }
              for (const cIdx of call.argCallIndices[aIdx] ?? []) {
                const hp = callRetPaths.get(cIdx);
                if (hp && (!bestArgHops || hp.length < bestArgHops.length)) bestArgHops = hp;
              }
              if (bestArgHops) {
                const cand = [...bestArgHops, callHop, ...subHops];
                const prev = callRetPaths.get(call.index);
                if (!prev || cand.length < prev.length) {
                  callRetPaths.set(call.index, cand);
                  localChanged = true;
                }
              }
            }
          }

          for (const assign of fn.assignments) {
            const assignHop: PathHop = {
              file: fn.file,
              line: assign.line,
              col: assign.col,
              symbol: assign.target,
              kind: "assign",
              snippet: assign.snippet,
            };
            for (const dep of assign.deps) {
              const hp = varPaths.get(dep);
              if (hp && relaxLocal(varPaths, assign.target, [...hp, assignHop])) {
                localChanged = true;
              }
            }
            for (const cIdx of assign.callExprIndices) {
              const hp = callRetPaths.get(cIdx);
              if (hp && relaxLocal(varPaths, assign.target, [...hp, assignHop])) {
                localChanged = true;
              }
            }
          }

          if (!localChanged) break;
        }

        for (const ret of fn.returns) {
          const retHop: PathHop = {
            file: fn.file,
            line: ret.line,
            col: ret.col,
            symbol: `return ${fn.name}`,
            kind: "return",
            snippet: ret.snippet,
          };
          let bestHops: PathHop[] | undefined;
          for (const dep of ret.deps) {
            const hp = varPaths.get(dep);
            if (hp && (!bestHops || hp.length < bestHops.length)) bestHops = hp;
          }
          for (const cIdx of ret.callExprIndices) {
            const hp = callRetPaths.get(cIdx);
            if (hp && (!bestHops || hp.length < bestHops.length)) bestHops = hp;
          }
          if (bestHops) {
            const cand = [...bestHops, retHop];
            const prev = fnMap.get(paramIdx);
            if (!prev || cand.length < prev.length) {
              fnMap.set(paramIdx, cand);
              changed = true;
            }
          }
        }
      }
    }

    if (!changed) break;
  }

  return summaries;
}

export function evaluateSkillReachability(
  input: ReachabilityInput,
): ReachabilityResult {
  const { graph, skillMd, vulnerableDeps } = input;
  const maxDepth = input.maxDepth ?? DEFAULT_MAX_CALL_DEPTH;

  const mdCmdByFile = new Map<string, CommandRef>();
  for (const cmd of skillMd.commands) {
    if (cmd.resolved && cmd.hasArgPlaceholder && cmd.targetScript && !mdCmdByFile.has(cmd.targetScript)) {
      mdCmdByFile.set(cmd.targetScript, cmd);
    }
  }

  const { reachableFns, mdCmdByFnId } = computeReachableFunctions(graph, mdCmdByFile);
  const paramReturnSummaries = computeParamReturnSummaries(graph, reachableFns);

  const varTaint = new Map<string, Map<string, TaintState>>();
  const callReturnTaint = new Map<string, Map<number, TaintState>>();
  /** Context-free internal-source returns ONLY (e.g. `function readInput() { return process.argv[2]; }`). */
  const fnInternalReturnTaint = new Map<string, TaintState>();

  const getVarMap = (id: string): Map<string, TaintState> => {
    let m = varTaint.get(id);
    if (!m) {
      m = new Map();
      varTaint.set(id, m);
    }
    return m;
  };

  const getCallRetMap = (id: string): Map<number, TaintState> => {
    let m = callReturnTaint.get(id);
    if (!m) {
      m = new Map();
      callReturnTaint.set(id, m);
    }
    return m;
  };

  const relaxVar = (fnId: string, varName: string, cand: TaintState): boolean => {
    const m = getVarMap(fnId);
    if (isBetterState(cand, m.get(varName))) {
      m.set(varName, cand);
      return true;
    }
    return false;
  };

  const relaxCallRet = (fnId: string, callIdx: number, cand: TaintState): boolean => {
    const m = getCallRetMap(fnId);
    if (isBetterState(cand, m.get(callIdx))) {
      m.set(callIdx, cand);
      return true;
    }
    return false;
  };

  const relaxInternalRet = (fnId: string, cand: TaintState): boolean => {
    if (isBetterState(cand, fnInternalReturnTaint.get(fnId))) {
      fnInternalReturnTaint.set(fnId, cand);
      return true;
    }
    return false;
  };

  // Seed direct-source assignments & internal-source returns inside reachable functions.
  // Also track per-function variables tainted purely by internal sources (not parameters) for fnInternalReturnTaint!
  const internalOnlyVarTaint = new Map<string, Map<string, TaintState>>();
  const getInternalVarMap = (id: string): Map<string, TaintState> => {
    let m = internalOnlyVarTaint.get(id);
    if (!m) {
      m = new Map();
      internalOnlyVarTaint.set(id, m);
    }
    return m;
  };

  for (const fn of graph.functions.values()) {
    if (!reachableFns.has(fn.id)) continue;
    const mdCmd = mdCmdByFnId.get(fn.id);
    for (const assign of fn.assignments) {
      for (const src of assign.directSources) {
        const seeded = directSourceState(
          fn.file,
          assign.line,
          assign.col,
          assign.snippet,
          src,
          mdCmd,
          "source",
        );
        relaxVar(fn.id, assign.target, seeded);
        const im = getInternalVarMap(fn.id);
        if (isBetterState(seeded, im.get(assign.target))) im.set(assign.target, seeded);
      }
    }
  }

  let depthTruncated = false;
  let depthTruncationHop: PathHop | undefined;

  const maxIterations = Math.max(16, graph.functions.size * 4);
  for (let iter = 0; iter < maxIterations; iter++) {
    let changed = false;

    for (const fn of graph.functions.values()) {
      if (!reachableFns.has(fn.id)) continue;
      const vars = getVarMap(fn.id);
      const internalVars = getInternalVarMap(fn.id);
      const callRets = getCallRetMap(fn.id);
      const mdCmd = mdCmdByFnId.get(fn.id);

      // 1. Intraprocedural assignments
      for (const assign of fn.assignments) {
        const assignHop: PathHop = {
          file: fn.file,
          line: assign.line,
          col: assign.col,
          symbol: assign.target,
          kind: "assign",
          snippet: assign.snippet,
        };
        for (const dep of assign.deps) {
          const depState = vars.get(dep);
          if (depState) {
            if (
              relaxVar(fn.id, assign.target, {
                sourceClass: depState.sourceClass,
                depth: depState.depth,
                path: [...depState.path, assignHop],
              })
            ) {
              changed = true;
            }
          }
          const intState = internalVars.get(dep);
          if (intState) {
            const cand: TaintState = {
              sourceClass: intState.sourceClass,
              depth: intState.depth,
              path: [...intState.path, assignHop],
            };
            if (isBetterState(cand, internalVars.get(assign.target))) {
              internalVars.set(assign.target, cand);
              changed = true;
            }
          }
        }
        for (const cIdx of assign.callExprIndices) {
          const retState = callRets.get(cIdx);
          if (
            retState &&
            relaxVar(fn.id, assign.target, {
              sourceClass: retState.sourceClass,
              depth: retState.depth,
              path: [...retState.path, assignHop],
            })
          ) {
            changed = true;
          }
        }
      }

      // 2. Interprocedural call edges (arg -> callee param; context-sensitive & internal returns -> call site)
      for (const call of fn.calls) {
        const callee = resolveFnTarget(graph, call.targetFnId);
        if (!callee) continue;

        const callHop: PathHop = {
          file: fn.file,
          line: call.line,
          col: call.col,
          symbol: call.calleeName,
          kind: "call",
          snippet: call.snippet,
        };
        const calleeParamSummary = paramReturnSummaries.get(callee.id);

        for (let argIdx = 0; argIdx < call.argDeps.length; argIdx++) {
          const argCandidates: TaintState[] = [];
          for (const src of call.argDirectSources[argIdx] ?? []) {
            argCandidates.push(
              directSourceState(fn.file, call.line, call.col, call.snippet, src, mdCmd, "source"),
            );
          }
          for (const dep of call.argDeps[argIdx] ?? []) {
            const st = vars.get(dep);
            if (st) argCandidates.push(st);
          }
          for (const cIdx of call.argCallIndices[argIdx] ?? []) {
            const st = callRets.get(cIdx);
            if (st) argCandidates.push(st);
          }

          const bestArg = pickBestState(argCandidates, false);
          if (!bestArg) continue;

          // Propagate to callee parameter
          const paramName = callee.params[argIdx];
          if (paramName) {
            const candParam: TaintState = {
              sourceClass: bestArg.sourceClass,
              depth: bestArg.depth + 1,
              path: [...bestArg.path, callHop],
            };
            if (candParam.depth > maxDepth) {
              // P2 #9: Only record depthTruncated if this pruned path would actually improve the param's taint!
              if (isBetterState(candParam, getVarMap(callee.id).get(paramName))) {
                depthTruncated = true;
                depthTruncationHop ??= { ...callHop, kind: "break" };
              }
            } else if (relaxVar(callee.id, paramName, candParam)) {
              changed = true;
            }
          }

          // P0 #4: Context-sensitive return instantiation — ONLY if this call site's argIdx is tainted!
          const retHops = calleeParamSummary?.get(argIdx);
          if (retHops) {
            const candRet: TaintState = {
              sourceClass: bestArg.sourceClass,
              depth: bestArg.depth,
              path: [...bestArg.path, callHop, ...retHops],
            };
            if (relaxCallRet(fn.id, call.index, candRet)) changed = true;
          }
        }

        // P0 #4: Internal-source returns keep source hop FIRST (never prepend callHop before source).
        const internalRet = fnInternalReturnTaint.get(callee.id);
        if (internalRet) {
          if (relaxCallRet(fn.id, call.index, internalRet)) changed = true;
          if (call.assignedTo) {
            const assignHop: PathHop = {
              file: fn.file,
              line: call.line,
              col: call.col,
              symbol: call.assignedTo,
              kind: "assign",
              snippet: call.snippet,
            };
            const candInt: TaintState = {
              sourceClass: internalRet.sourceClass,
              depth: internalRet.depth,
              path: [...internalRet.path, assignHop],
            };
            if (isBetterState(candInt, internalVars.get(call.assignedTo))) {
              internalVars.set(call.assignedTo, candInt);
              changed = true;
            }
          }
        }
      }

      // 3. Internal-source function return summaries
      for (const ret of fn.returns) {
        const retHop: PathHop = {
          file: fn.file,
          line: ret.line,
          col: ret.col,
          symbol: `return ${fn.name}`,
          kind: "return",
          snippet: ret.snippet,
        };
        for (const src of ret.directSources) {
          const base = directSourceState(fn.file, ret.line, ret.col, ret.snippet, src, mdCmd, "source");
          if (
            relaxInternalRet(fn.id, {
              sourceClass: base.sourceClass,
              depth: base.depth,
              path: [...base.path, retHop],
            })
          ) {
            changed = true;
          }
        }
        for (const dep of ret.deps) {
          const st = internalVars.get(dep);
          if (
            st &&
            relaxInternalRet(fn.id, {
              sourceClass: st.sourceClass,
              depth: st.depth,
              path: [...st.path, retHop],
            })
          ) {
            changed = true;
          }
        }
        for (const cIdx of ret.callExprIndices) {
          const call = fn.calls[cIdx];
          const callee = call ? resolveFnTarget(graph, call.targetFnId) : undefined;
          const intRet = callee ? fnInternalReturnTaint.get(callee.id) : undefined;
          if (
            intRet &&
            relaxInternalRet(fn.id, {
              sourceClass: intRet.sourceClass,
              depth: intRet.depth,
              path: [...intRet.path, retHop],
            })
          ) {
            changed = true;
          }
        }
      }
    }

    if (!changed) break;
  }

  // P2 #13: Collect breaks ONLY from reachable functions.
  const allBreaks: Array<{ file: string; language: ScriptLanguage; brk: DynamicBreakFact }> = [];
  const fileDynamicBreak = new Map<string, DynamicBreakFact>();
  for (const fn of graph.functions.values()) {
    if (!reachableFns.has(fn.id)) continue;
    for (const brk of fn.breaks) {
      allBreaks.push({ file: fn.file, language: fn.language, brk });
      if (
        (brk.reason === "UNKNOWN_DYNAMIC_IMPORT" || brk.reason === "UNKNOWN_SUBPROCESS_CHAIN") &&
        !fileDynamicBreak.has(fn.file)
      ) {
        fileDynamicBreak.set(fn.file, brk);
      }
    }
  }
  const anyDynImportBreak = allBreaks.find((b) => b.brk.reason === "UNKNOWN_DYNAMIC_IMPORT");
  const isTruncated = graph.truncated || depthTruncated;
  const truncationKind: "maxNodes" | "maxDepth" | undefined = graph.truncated
    ? "maxNodes"
    : depthTruncated
      ? "maxDepth"
      : undefined;

  const makeTruncationHop = (file: string, line: number, col: number, symbol: string): PathHop => {
    if (truncationKind === "maxDepth" && depthTruncationHop) return depthTruncationHop;
    return {
      file,
      line,
      col,
      symbol,
      kind: "break",
      snippet:
        truncationKind === "maxNodes"
          ? `Call graph node budget exceeded (maxNodes=${graph.nodeCount})`
          : `Call graph depth budget exceeded (maxDepth=${maxDepth})`,
    };
  };

  function evaluateSinkSite(fn: FunctionNode, sink: SinkSite): ReachabilityOutcome {
    if (sink.hardcodedOnly) return { verdict: "unreachable", path: [] };

    // P1 #5: Check truncation / dynamic-import breaks BEFORE declaring an unreached function unreachable!
    if (!reachableFns.has(fn.id)) {
      if (isTruncated) {
        return {
          verdict: "unknown",
          reason: "UNKNOWN_CALLGRAPH_TRUNCATED",
          path: [makeTruncationHop(fn.file, sink.line, sink.col, sink.symbol)],
        };
      }
      if (anyDynImportBreak) {
        return {
          verdict: "unknown",
          reason: "UNKNOWN_DYNAMIC_IMPORT",
          path: [
            {
              file: anyDynImportBreak.file,
              line: anyDynImportBreak.brk.line,
              col: anyDynImportBreak.brk.col,
              symbol: anyDynImportBreak.brk.symbol,
              kind: "break",
              snippet: anyDynImportBreak.brk.snippet,
            },
          ],
        };
      }
      return { verdict: "unreachable", path: [] };
    }

    const vars = getVarMap(fn.id);
    const callRets = getCallRetMap(fn.id);
    const mdCmd = mdCmdByFnId.get(fn.id);
    const candidates: TaintState[] = [];

    for (const src of sink.argDirectSources) {
      candidates.push(
        directSourceState(fn.file, sink.line, sink.col, sink.snippet, src, mdCmd, "source"),
      );
    }
    for (const dep of sink.argDeps) {
      const st = vars.get(dep);
      if (st) candidates.push(st);
    }
    for (const callIdx of sink.argCallIndices) {
      const st = callRets.get(callIdx);
      if (st) candidates.push(st);
    }

    const preferEnv = sink.sinkClass === "SINK_NET_WRITE" || sink.sinkClass === "SINK_CRED_READ";
    const best = pickBestState(candidates, preferEnv);
    if (best) {
      const sinkHop: PathHop = {
        file: fn.file,
        line: sink.line,
        col: sink.col,
        symbol: sink.symbol,
        kind: "sink",
        snippet: sink.snippet,
      };
      const last = best.path[best.path.length - 1];
      const fullPath =
        last &&
        last.file === sinkHop.file &&
        last.line === sinkHop.line &&
        last.symbol === sinkHop.symbol
          ? [...best.path.slice(0, -1), sinkHop]
          : [...best.path, sinkHop];
      return {
        verdict: "reachable",
        sourceClass: best.sourceClass,
        path: fullPath,
      };
    }

    if (isTruncated) {
      return {
        verdict: "unknown",
        reason: "UNKNOWN_CALLGRAPH_TRUNCATED",
        path: [makeTruncationHop(fn.file, sink.line, sink.col, sink.symbol)],
      };
    }

    const dynBrk = fileDynamicBreak.get(fn.file);
    if (dynBrk) {
      return {
        verdict: "unknown",
        reason: dynBrk.reason,
        path: [
          {
            file: fn.file,
            line: dynBrk.line,
            col: dynBrk.col,
            symbol: dynBrk.symbol,
            kind: "break",
            snippet: dynBrk.snippet,
          },
        ],
      };
    }

    return { verdict: "unreachable", path: [] };
  }

  // Evaluate direct (non-dep) sinks across all functions.
  const evaluatedSinks: EvaluatedSink[] = [];
  for (const fn of graph.functions.values()) {
    const hasCredRead = fn.sinks.some((s) => s.sinkClass === "SINK_CRED_READ");
    const vars = getVarMap(fn.id);
    const hasEnvTaint =
      hasCredRead ||
      [...vars.values()].some((s) => s.sourceClass === "SRC_ENV") ||
      fn.directSources.some((s) => s.sourceClass === "SRC_ENV");

    for (const sink of fn.sinks) {
      if (sink.sinkClass === "SINK_DEP_CALL") continue;
      const outcome = evaluateSinkSite(fn, sink);
      const hasUntrustedArgOrFetch =
        outcome.verdict === "reachable" &&
        (outcome.sourceClass === "SRC_SKILL_MD" ||
          outcome.sourceClass === "SRC_TOOL_ARG" ||
          outcome.sourceClass === "SRC_FETCHED");
      evaluatedSinks.push({
        fn,
        sink,
        outcome,
        // P2 #12: Also escalate SINK_NET_WRITE when outcome.sourceClass is directly SRC_ENV.
        hasCredOrEnvContext:
          hasEnvTaint || (outcome.verdict === "reachable" && outcome.sourceClass === "SRC_ENV"),
        hasUntrustedArgOrFetch,
      });
    }
  }

  // Evaluate vulnerable OSV dependencies against SINK_DEP_CALL sites & imports.
  const evaluatedDepVulns: EvaluatedDepVuln[] = [];
  for (const { dep, vulns } of vulnerableDeps) {
    const depCallSites: Array<{ fn: FunctionNode; sink: SinkSite; outcome: ReachabilityOutcome }> = [];
    for (const fn of graph.functions.values()) {
      for (const sink of fn.sinks) {
        if (
          sink.sinkClass === "SINK_DEP_CALL" &&
          sink.depPackage &&
          matchesPackage(dep.ecosystem, dep.name, sink.depPackage)
        ) {
          depCallSites.push({ fn, sink, outcome: evaluateSinkSite(fn, sink) });
        }
      }
    }

    // P2 #13: Deterministic tie-breaking across reachable and unknown sites.
    const reachableSites = depCallSites
      .filter((s): s is { fn: FunctionNode; sink: SinkSite; outcome: Extract<ReachabilityOutcome, { verdict: "reachable" }> } =>
        s.outcome.verdict === "reachable",
      )
      .sort((a, b) => {
        if (a.outcome.path.length !== b.outcome.path.length) {
          return a.outcome.path.length - b.outcome.path.length;
        }
        const sp = SOURCE_PRIORITY[a.outcome.sourceClass] - SOURCE_PRIORITY[b.outcome.sourceClass];
        if (sp !== 0) return sp;
        return (
          compareStrings(a.fn.file, b.fn.file) ||
          a.sink.line - b.sink.line ||
          compareStrings(a.sink.symbol, b.sink.symbol)
        );
      });

    const unknownSites = depCallSites
      .filter((s) => s.outcome.verdict === "unknown")
      .sort(
        (a, b) =>
          compareStrings(a.fn.file, b.fn.file) ||
          a.sink.line - b.sink.line ||
          compareStrings(a.sink.symbol, b.sink.symbol),
      );

    const firstImportSite = [...graph.fileExternalImports.entries()]
      .sort(([a], [b]) => compareStrings(a, b))
      .flatMap(([file, bindings]) =>
        [...bindings.values()]
          .filter((b) => matchesPackage(dep.ecosystem, dep.name, b.packageName))
          .map((b) => ({ file, line: b.line, col: b.col })),
      )[0];

    for (const vuln of vulns) {
      const bestReach = reachableSites[0];
      if (bestReach) {
        evaluatedDepVulns.push({
          dep,
          vuln,
          sinkFile: bestReach.fn.file,
          sinkLine: bestReach.sink.line,
          sinkCol: bestReach.sink.col,
          sinkSymbol: `${dep.name}@${dep.version} (${bestReach.sink.symbol})`,
          language: bestReach.fn.language,
          outcome: bestReach.outcome,
        });
        continue;
      }

      const bestUnk = unknownSites[0];
      if (bestUnk) {
        evaluatedDepVulns.push({
          dep,
          vuln,
          sinkFile: bestUnk.fn.file,
          sinkLine: bestUnk.sink.line,
          sinkCol: bestUnk.sink.col,
          sinkSymbol: `${dep.name}@${dep.version} (${bestUnk.sink.symbol})`,
          language: bestUnk.fn.language,
          outcome: bestUnk.outcome,
        });
        continue;
      }

      if (anyDynImportBreak) {
        evaluatedDepVulns.push({
          dep,
          vuln,
          sinkFile: firstImportSite?.file ?? dep.sourceFile,
          sinkLine: firstImportSite?.line ?? 1,
          sinkCol: firstImportSite?.col,
          sinkSymbol: `${dep.name}@${dep.version}`,
          outcome: {
            verdict: "unknown",
            reason: "UNKNOWN_DYNAMIC_IMPORT",
            path: [
              {
                file: anyDynImportBreak.file,
                line: anyDynImportBreak.brk.line,
                col: anyDynImportBreak.brk.col,
                symbol: anyDynImportBreak.brk.symbol,
                kind: "break",
                snippet: anyDynImportBreak.brk.snippet,
              },
            ],
          },
        });
        continue;
      }

      if (isTruncated) {
        evaluatedDepVulns.push({
          dep,
          vuln,
          sinkFile: firstImportSite?.file ?? dep.sourceFile,
          sinkLine: firstImportSite?.line ?? 1,
          sinkCol: firstImportSite?.col,
          sinkSymbol: `${dep.name}@${dep.version}`,
          outcome: {
            verdict: "unknown",
            reason: "UNKNOWN_CALLGRAPH_TRUNCATED",
            path: [
              makeTruncationHop(
                firstImportSite?.file ?? dep.sourceFile,
                firstImportSite?.line ?? 1,
                firstImportSite?.col ?? 1,
                dep.name,
              ),
            ],
          },
        });
        continue;
      }

      evaluatedDepVulns.push({
        dep,
        vuln,
        sinkFile: firstImportSite?.file ?? dep.sourceFile,
        sinkLine: firstImportSite?.line ?? 1,
        sinkCol: firstImportSite?.col,
        sinkSymbol: `${dep.name}@${dep.version}`,
        outcome: { verdict: "unreachable", path: [] },
      });
    }
  }

  return {
    sinks: evaluatedSinks,
    depVulns: evaluatedDepVulns,
    breaks: allBreaks,
    truncated: isTruncated,
    ...(truncationKind ? { truncationKind } : {}),
    ...(truncationKind
      ? { truncationHop: makeTruncationHop("call-graph", 1, 1, truncationKind) }
      : {}),
  };
}
