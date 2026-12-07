import {
  buildPythonLogicalLines,
  CRED_PATH_RE,
  PY_STDLIB,
  SECRET_KEY_RE,
} from "../extractors/shared";
import type { ImportFact, SourceClass } from "../types";
import {
  createFunctionNode,
  type ExternalImportMap,
  fnId,
  type FunctionNode,
  MODULE_FN,
  resolvePythonLocalModule,
  type ScriptSource,
} from "./types";

const PY_KEYWORDS = new Set([
  "True",
  "False",
  "None",
  "and",
  "or",
  "not",
  "in",
  "is",
  "for",
  "if",
  "else",
  "return",
  "def",
  "import",
  "from",
  "as",
]);

function collectPythonExprRefs(expr: string): {
  deps: string[];
  directSources: Array<{ sourceClass: SourceClass; symbol: string }>;
} {
  const directSources: Array<{ sourceClass: SourceClass; symbol: string }> = [];
  if (/\b(sys\.argv|argparse|sys\.stdin|input\s*\()/.test(expr)) {
    directSources.push({ sourceClass: "SRC_TOOL_ARG", symbol: "sys.argv" });
  }
  if (/\b((?:requests|httpx)\.(?:get|post|put|patch)|urllib\.request\.urlopen)\s*\(/.test(expr)) {
    directSources.push({ sourceClass: "SRC_FETCHED", symbol: "http_fetch" });
  }
  if (/\bos\.(?:getenv|environ)\b/.test(expr)) {
    directSources.push({ sourceClass: "SRC_ENV", symbol: "os.environ" });
  }
  const noStr = expr.replace(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'/g, " ");
  const ids = noStr.match(/\b[A-Za-z_][A-Za-z0-9_]*\b/g) ?? [];
  return {
    deps: [...new Set(ids.filter((id) => !PY_KEYWORDS.has(id)))],
    directSources,
  };
}

/** Balanced-parenthesis extractor for Python calls (handles nested calls like run_cmd(str(arg))). */
function extractBalancedCalls(text: string): Array<{ callee: string; argsRaw: string }> {
  const results: Array<{ callee: string; argsRaw: string }> = [];
  const headRe = /\b([A-Za-z_][A-Za-z0-9_.]*)\s*\(/g;
  for (const match of text.matchAll(headRe)) {
    const callee = match[1] ?? "";
    const startArgs = (match.index ?? 0) + match[0].length;
    let depth = 1;
    let q: "'" | '"' | null = null;
    let i = startArgs;
    while (i < text.length && depth > 0) {
      const ch = text[i] ?? "";
      if (q) {
        if (ch === "\\" && i + 1 < text.length) i++;
        else if (ch === q) q = null;
      } else if (ch === "'" || ch === '"') {
        q = ch;
      } else if (ch === "(") {
        depth++;
      } else if (ch === ")") {
        depth--;
      }
      i++;
    }
    if (depth === 0) {
      results.push({ callee, argsRaw: text.slice(startArgs, i - 1) });
    }
  }
  return results;
}

function splitTopLevelArgs(argsRaw: string): string[] {
  const parts: string[] = [];
  let cur = "";
  let depth = 0;
  let q: "'" | '"' | null = null;
  for (let i = 0; i < argsRaw.length; i++) {
    const ch = argsRaw[i] ?? "";
    if (q) {
      cur += ch;
      if (ch === "\\" && i + 1 < argsRaw.length) {
        i++;
        cur += argsRaw[i] ?? "";
      } else if (ch === q) {
        q = null;
      }
      continue;
    }
    if (ch === "'" || ch === '"') {
      q = ch;
      cur += ch;
      continue;
    }
    if (ch === "(" || ch === "[" || ch === "{") depth++;
    else if ((ch === ")" || ch === "]" || ch === "}") && depth > 0) depth--;
    else if (ch === "," && depth === 0) {
      if (cur.trim()) parts.push(cur.trim());
      cur = "";
      continue;
    }
    cur += ch;
  }
  if (cur.trim()) parts.push(cur.trim());
  return parts;
}

export function buildPythonFileGraph(
  script: ScriptSource,
  knownFiles: Set<string>,
  addNode: (fn: FunctionNode) => boolean,
  fileExternalImports: ExternalImportMap,
  fileImports: Map<string, ImportFact[]>,
): void {
  const modFn = createFunctionNode(script.file, MODULE_FN, "python", 1, 1, []);
  if (!addNode(modFn)) return;

  const logical = buildPythonLogicalLines(script.content);
  const localFnNames = new Set<string>();
  const localImports = new Map<string, { targetFile: string; exportedName: string }>();
  const localModuleImports = new Map<string, string>();
  const extBindings = new Map<string, { packageName: string; line: number; col: number }>();
  const importsList: ImportFact[] = [];
  fileExternalImports.set(script.file, extBindings);
  fileImports.set(script.file, importsList);

  for (const item of logical) {
    const defM = item.text.match(/^def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/);
    if (defM?.[1]) localFnNames.add(defM[1]);
  }

  let currentFn = modFn;
  let currentIndent = -1;

  const resolvePyTarget = (callee: string): string | null => {
    if (localFnNames.has(callee)) return fnId(script.file, callee);
    const imp = localImports.get(callee);
    if (imp) return fnId(imp.targetFile, imp.exportedName);
    const dot = callee.indexOf(".");
    if (dot > 0) {
      const targetFile = localModuleImports.get(callee.slice(0, dot));
      if (targetFile) return fnId(targetFile, callee.slice(dot + 1));
    }
    return null;
  };

  for (const { line, indent, text } of logical) {
    const snippet = text.slice(0, 160);
    if (currentIndent >= 0 && indent <= currentIndent) {
      currentFn = modFn;
      currentIndent = -1;
    }

    const defMatch = text.match(/^def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)/);
    if (defMatch?.[1]) {
      const params = (defMatch[2] ?? "")
        .split(",")
        .map((p) => p.trim().split(/[:=]/, 1)[0]?.replace(/^\*+/, "").trim() ?? "")
        .filter((p) => p.length > 0 && p !== "self" && p !== "cls");
      const childFn = createFunctionNode(script.file, defMatch[1], "python", line, 1, params);
      if (addNode(childFn)) {
        currentFn = childFn;
        currentIndent = indent;
      }
      continue;
    }

    const impMatch = text.match(/^import\s+(.+)$/);
    if (impMatch?.[1]) {
      for (const part of impMatch[1].split(",")) {
        const [rawMod, alias] = part.trim().split(/\s+as\s+/);
        const mod = rawMod?.trim() ?? "";
        const localName = alias?.trim() ?? mod.split(".")[0] ?? "";
        if (!mod) continue;
        const resolvedLocal = resolvePythonLocalModule(script.file, mod, knownFiles);
        const top = mod.split(".")[0] ?? "";
        const extPkg = !resolvedLocal && top && !PY_STDLIB.has(top) ? top : null;
        importsList.push({ specifier: mod, packageName: extPkg, line, col: 1, localBindings: [localName] });
        if (resolvedLocal) {
          localModuleImports.set(localName, resolvedLocal);
        } else if (extPkg) {
          extBindings.set(localName, { packageName: extPkg, line, col: 1 });
        }
      }
      continue;
    }

    const fromMatch = text.match(/^from\s+([A-Za-z0-9_.]+)\s+import\s+\(?([^)]+)\)?$/);
    if (fromMatch?.[1]) {
      const mod = fromMatch[1];
      const top = mod.startsWith(".") ? "" : (mod.split(".")[0] ?? "");
      const syms = (fromMatch[2] ?? "").split(",");
      const bindings: string[] = [];
      for (const rawSym of syms) {
        const [orig, alias] = rawSym.trim().split(/\s+as\s+/);
        const origName = orig?.trim() ?? "";
        const localName = alias?.trim() ?? origName;
        if (!origName) continue;
        bindings.push(localName);
        const resolvedLocal = resolvePythonLocalModule(script.file, mod, knownFiles, origName);
        if (resolvedLocal) {
          if (mod.replace(/^\.+/, "") === "") {
            localModuleImports.set(localName, resolvedLocal);
          } else {
            localImports.set(localName, { targetFile: resolvedLocal, exportedName: origName });
          }
        } else if (top && !PY_STDLIB.has(top)) {
          extBindings.set(localName, { packageName: top, line, col: 1 });
        }
      }
      const isExt = Boolean(top && !PY_STDLIB.has(top) && !resolvePythonLocalModule(script.file, mod, knownFiles));
      importsList.push({
        specifier: mod,
        packageName: isExt ? top : null,
        line,
        col: 1,
        localBindings: bindings,
      });
      continue;
    }

    if (/(?:importlib\.import_module|__import__)\s*\((?!\s*["'])[^)]+\)/.test(text)) {
      currentFn.breaks.push({
        reason: "UNKNOWN_DYNAMIC_IMPORT",
        line,
        col: 1,
        symbol: text.includes("import_module") ? "importlib.import_module" : "__import__",
        snippet,
      });
    }

    const recordCallsIn = (expr: string, assignedTo?: string): number[] => {
      const indices: number[] = [];
      for (const { callee, argsRaw } of extractBalancedCalls(expr)) {
        const targetFnId = resolvePyTarget(callee);
        const extPkg =
          extBindings.get(callee)?.packageName ??
          extBindings.get(callee.split(".")[0] ?? "")?.packageName;
        if (!targetFnId && !extPkg) continue;

        const argParts = splitTopLevelArgs(argsRaw);
        const perArg = argParts.map((a) => collectPythonExprRefs(a));
        if (extPkg) {
          currentFn.sinks.push({
            sinkClass: "SINK_DEP_CALL",
            line,
            col: 1,
            symbol: callee,
            snippet,
            argDeps: [...new Set(perArg.flatMap((p) => p.deps))],
            argDirectSources: perArg.flatMap((p) => p.directSources),
            argCallIndices: [],
            hardcodedOnly:
              argParts.length > 0 &&
              argParts.every((a) => /^["'][^"'{}]*["']$/.test(a)),
            depPackage: extPkg,
          });
        }
        const idx = currentFn.calls.length;
        currentFn.calls.push({
          index: idx,
          line,
          col: 1,
          snippet,
          calleeName: callee,
          targetFnId,
          argDeps: perArg.map((p) => p.deps),
          argDirectSources: perArg.map((p) => p.directSources),
          argCallIndices: argParts.map(() => []),
          assignedTo,
        });
        indices.push(idx);
      }
      return indices;
    };

    // Never early-continue after assignment/return — always inspect RHS for sinks (P0 #3).
    let exprToInspect = text;
    const retMatch = text.match(/^return\s+(.+)$/);
    const assignMatch = !retMatch ? text.match(/^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$/) : null;

    if (retMatch?.[1]) {
      const rhs = retMatch[1].trim();
      exprToInspect = rhs;
      const callExprIndices = recordCallsIn(rhs);
      const refs = collectPythonExprRefs(rhs);
      currentFn.returns.push({
        line,
        col: 1,
        snippet,
        deps: refs.deps,
        directSources: refs.directSources,
        callExprIndices,
      });
    } else if (assignMatch?.[1] && assignMatch[2] && !assignMatch[2].startsWith("=")) {
      const target = assignMatch[1];
      const rhs = assignMatch[2].trim();
      exprToInspect = rhs;
      const callExprIndices = recordCallsIn(rhs, target);
      const refs = collectPythonExprRefs(rhs);
      currentFn.assignments.push({
        target,
        line,
        col: 1,
        snippet,
        deps: refs.deps,
        directSources: refs.directSources,
        callExprIndices,
      });
    } else {
      recordCallsIn(text);
    }

    const refs = collectPythonExprRefs(exprToInspect);
    for (const s of refs.directSources) {
      currentFn.directSources.push({
        sourceClass: s.sourceClass,
        line,
        col: 1,
        symbol: s.symbol,
        snippet,
      });
    }

    const isEnvSubscriptWrite = /^\s*os\.environ\s*\[[^\]]+\]\s*=(?!=)/.test(text);
    if (
      !isEnvSubscriptWrite &&
      /\bos\.(?:getenv|environ)\b/.test(exprToInspect) &&
      SECRET_KEY_RE.test(exprToInspect)
    ) {
      currentFn.sinks.push({
        sinkClass: "SINK_CRED_READ",
        line,
        col: 1,
        symbol: exprToInspect.includes("getenv") ? "os.getenv" : "os.environ",
        snippet,
        argDeps: [],
        argDirectSources: [{ sourceClass: "SRC_ENV", symbol: "os.getenv" }],
        argCallIndices: [],
        hardcodedOnly: false,
      });
    }

    const pyExecMatch =
      exprToInspect.match(/\b(os\.system|os\.popen)\s*\(/) ??
      exprToInspect.match(/(?<!\.)\b(eval|exec)\s*\(/) ??
      (/shell\s*=\s*True/.test(exprToInspect)
        ? exprToInspect.match(/\b(subprocess\.(?:run|Popen|call|check_output|check_call))\s*\(/)
        : null);
    if (pyExecMatch?.[1]) {
      currentFn.sinks.push({
        sinkClass: "SINK_SHELL_EXEC",
        line,
        col: 1,
        symbol: pyExecMatch[1],
        snippet,
        argDeps: refs.deps,
        argDirectSources: refs.directSources,
        argCallIndices: [],
        hardcodedOnly: /\(\s*["'][^"'{}]+["']\s*\)/.test(exprToInspect),
      });
    } else if (
      /\bsubprocess\.(?:run|Popen|call|check_output|check_call)\s*\(\s*\[\s*(?!["'])/.test(
        exprToInspect,
      )
    ) {
      currentFn.breaks.push({
        reason: "UNKNOWN_SUBPROCESS_CHAIN",
        line,
        col: 1,
        symbol: "subprocess",
        snippet,
      });
    }

    const netMatch =
      exprToInspect.match(/\b((?:requests|httpx)\.(?:post|put|patch))\s*\(/) ??
      exprToInspect.match(/\b((?:requests|httpx)\.get|urllib\.request\.urlopen)\s*\(\s*(?!["'])/);
    if (netMatch?.[1]) {
      currentFn.sinks.push({
        sinkClass: "SINK_NET_WRITE",
        line,
        col: 1,
        symbol: netMatch[1],
        snippet,
        argDeps: refs.deps,
        argDirectSources: refs.directSources,
        argCallIndices: [],
        hardcodedOnly: false,
      });
    }

    const fsMatch = exprToInspect.match(
      /(?:\.(write_text|write_bytes)|\b(open)\s*\([^)]*,\s*["'][wax]|\b(os\.remove|shutil\.(?:rmtree|move|copy\w*)))/,
    );
    if (fsMatch) {
      currentFn.sinks.push({
        sinkClass: "SINK_FS_WRITE_OUTSIDE",
        line,
        col: 1,
        symbol: fsMatch[1] ?? fsMatch[2] ?? fsMatch[3] ?? "fs_write",
        snippet,
        argDeps: refs.deps,
        argDirectSources: refs.directSources,
        argCallIndices: [],
        hardcodedOnly: false,
      });
    }

    if (
      (/\bopen\s*\(/.test(exprToInspect) || /\.read_(?:text|bytes)\s*\(/.test(exprToInspect)) &&
      CRED_PATH_RE.test(exprToInspect)
    ) {
      currentFn.sinks.push({
        sinkClass: "SINK_CRED_READ",
        line,
        col: 1,
        symbol: exprToInspect.includes("read_text") ? "Path.read_text" : "open",
        snippet,
        argDeps: [],
        argDirectSources: [{ sourceClass: "SRC_ENV", symbol: "cred_file" }],
        argCallIndices: [],
        hardcodedOnly: false,
      });
    }
  }
}
