import { CRED_PATH_RE, SECRET_KEY_RE } from "../extractors/shared";
import type { SourceClass } from "../types";
import { createFunctionNode, type FunctionNode, MODULE_FN, type ScriptSource } from "./types";

const SHELL_READ_RE = /\bread\b(?:\s+-[a-zA-Z]+(?:\s+\S+)?)*\s+([A-Za-z_][A-Za-z0-9_]*)/;

export function buildShellFileGraph(
  script: ScriptSource,
  addNode: (fn: FunctionNode) => boolean,
): void {
  const modFn = createFunctionNode(script.file, MODULE_FN, "shell", 1, 1, []);
  if (!addNode(modFn)) return;

  const localAssigned = new Set<string>();
  const lines = script.content.split("\n");

  for (let i = 0; i < lines.length; i++) {
    const trimmed = (lines[i] ?? "").trim();
    const line = i + 1;
    if (!trimmed || trimmed.startsWith("#")) continue;
    const snippet = trimmed.slice(0, 160);

    const assignM = trimmed.match(/^([A-Za-z_][A-Za-z0-9_]*)=(.+)$/);
    const rhs = assignM?.[2] ?? trimmed;

    const varRefs = [...rhs.matchAll(/\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?/g)]
      .map((m) => m[1] ?? "")
      .filter(Boolean);
    const directSources: Array<{ sourceClass: SourceClass; symbol: string }> = [];

    if (/\$(?:[1-9]|@|\*|\{[1-9@*]\})/.test(rhs)) {
      directSources.push({ sourceClass: "SRC_TOOL_ARG", symbol: "$1" });
    }
    const readM = trimmed.match(SHELL_READ_RE);
    if (readM?.[1]) {
      directSources.push({ sourceClass: "SRC_TOOL_ARG", symbol: "read" });
      localAssigned.add(readM[1]);
      modFn.assignments.push({
        target: readM[1],
        line,
        col: 1,
        snippet,
        deps: [],
        directSources: [{ sourceClass: "SRC_TOOL_ARG", symbol: "read" }],
        callExprIndices: [],
      });
    }
    if (/\$\(\s*(?:curl|wget)\b/.test(rhs)) {
      directSources.push({ sourceClass: "SRC_FETCHED", symbol: "$(curl)" });
    }
    for (const v of varRefs) {
      if (/^[A-Z][A-Z0-9_]{2,}$/.test(v) && !localAssigned.has(v)) {
        directSources.push({ sourceClass: "SRC_ENV", symbol: `$${v}` });
        if (SECRET_KEY_RE.test(v)) {
          modFn.sinks.push({
            sinkClass: "SINK_CRED_READ",
            line,
            col: 1,
            symbol: `$${v}`,
            snippet,
            argDeps: [],
            argDirectSources: [{ sourceClass: "SRC_ENV", symbol: `$${v}` }],
            argCallIndices: [],
            hardcodedOnly: false,
          });
        }
      }
    }

    for (const s of directSources) {
      modFn.directSources.push({
        sourceClass: s.sourceClass,
        line,
        col: 1,
        symbol: s.symbol,
        snippet,
      });
    }

    if (assignM?.[1]) {
      localAssigned.add(assignM[1]);
      modFn.assignments.push({
        target: assignM[1],
        line,
        col: 1,
        snippet,
        deps: varRefs,
        directSources,
        callExprIndices: [],
      });
    }

    if (/\beval\b|\b(?:ba|z)?sh\s+-c\b|(?:curl|wget)[^|]*\|\s*(?:ba|z)?sh\b/.test(rhs)) {
      modFn.sinks.push({
        sinkClass: "SINK_SHELL_EXEC",
        line,
        col: 1,
        symbol: rhs.includes("eval") ? "eval" : "sh -c",
        snippet,
        argDeps: varRefs,
        argDirectSources: directSources,
        argCallIndices: [],
        hardcodedOnly: false,
      });
    }
    if (/\bcurl\b[^#\n]*(?:-d\b|--data|-F\b|-X\s*POST)|\bwget\b[^#\n]*--post-data/.test(rhs)) {
      modFn.sinks.push({
        sinkClass: "SINK_NET_WRITE",
        line,
        col: 1,
        symbol: rhs.includes("wget") ? "wget" : "curl",
        snippet,
        argDeps: varRefs,
        argDirectSources: directSources,
        argCallIndices: [],
        hardcodedOnly: false,
      });
    }
    if (
      /(?:>>?|\b(?:rm|mv|cp|chmod)\b)[^#\n]*(?:~\/|\/etc\/|\/tmp\/|\$HOME|\$(?:[1-9]|@|\{[1-9A-Za-z_]+\}))/.test(
        rhs,
      )
    ) {
      modFn.sinks.push({
        sinkClass: "SINK_FS_WRITE_OUTSIDE",
        line,
        col: 1,
        symbol: "shell_fs_write",
        snippet,
        argDeps: varRefs,
        argDirectSources: directSources,
        argCallIndices: [],
        hardcodedOnly: false,
      });
    }
    if (CRED_PATH_RE.test(rhs)) {
      modFn.sinks.push({
        sinkClass: "SINK_CRED_READ",
        line,
        col: 1,
        symbol: "shell_cred_read",
        snippet,
        argDeps: [],
        argDirectSources: [{ sourceClass: "SRC_ENV", symbol: "cred_file" }],
        argCallIndices: [],
        hardcodedOnly: false,
      });
    }
  }
}
