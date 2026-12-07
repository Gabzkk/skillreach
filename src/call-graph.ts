import { buildPythonFileGraph } from "./graph/python";
import { buildShellFileGraph } from "./graph/shell";
import { buildTsFileGraph } from "./graph/ts";
import {
  createFunctionNode,
  DEFAULT_MAX_GRAPH_NODES,
  type ExternalImportMap,
  type FunctionNode,
  MODULE_FN,
  type ScriptSource,
  type SkillCallGraph,
} from "./graph/types";
import type { ImportFact } from "./types";

export * from "./graph/types";

export function buildSkillCallGraph(
  scripts: ScriptSource[],
  options: { maxNodes?: number } = {},
): SkillCallGraph {
  const maxNodes = options.maxNodes ?? DEFAULT_MAX_GRAPH_NODES;
  const functions = new Map<string, FunctionNode>();
  const exportAliases = new Map<string, string>();
  const fileExternalImports: ExternalImportMap = new Map();
  const fileImports = new Map<string, ImportFact[]>();
  const fileParseErrors = new Map<string, string>();
  const knownFiles = new Set(scripts.map((s) => s.file));
  let truncated = false;

  const addNode = (fn: FunctionNode): boolean => {
    if (functions.size >= maxNodes) {
      truncated = true;
      return false;
    }
    functions.set(fn.id, fn);
    return true;
  };

  for (const script of scripts) {
    if (truncated) break;
    if (script.language === "ts" || script.language === "js") {
      buildTsFileGraph(
        script,
        knownFiles,
        addNode,
        fileExternalImports,
        fileImports,
        exportAliases,
        fileParseErrors,
      );
    } else if (script.language === "python") {
      buildPythonFileGraph(script, knownFiles, addNode, fileExternalImports, fileImports);
    } else if (script.language === "shell") {
      buildShellFileGraph(script, addNode);
    } else {
      const modFn = createFunctionNode(script.file, MODULE_FN, script.language, 1, 1, []);
      if (addNode(modFn)) {
        modFn.breaks.push({
          reason: "UNKNOWN_UNPARSED_LANG",
          line: 1,
          col: 1,
          symbol: script.file,
          snippet: `Unsupported script language: ${script.file}`,
        });
      }
    }
  }

  return {
    functions,
    exportAliases,
    truncated,
    nodeCount: functions.size,
    fileExternalImports,
    fileImports,
    fileParseErrors,
  };
}
