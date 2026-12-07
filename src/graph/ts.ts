import ts from "typescript";
import {
  CRED_PATH_RE,
  CRED_READ_METHODS,
  fetchOptionsWriteMethod,
  FS_WRITE_METHODS,
  getCallName,
  hasShellOptionEnabled,
  isSafeRelativeSkillPath,
  isShellDashCArray,
  isStringLiteralNode,
  lineSnippet,
  normalizeNpmPackage,
  SECRET_KEY_RE,
} from "../extractors/shared";
import type { ImportFact, SourceClass } from "../types";
import {
  createFunctionNode,
  type ExternalImportMap,
  fnId,
  type FunctionNode,
  MODULE_FN,
  resolveLocalModule,
  type ScriptSource,
} from "./types";

function nodeLoc(sf: ts.SourceFile, node: ts.Node): { line: number; col: number } {
  const pos = sf.getLineAndCharacterOfPosition(node.getStart(sf));
  return { line: pos.line + 1, col: pos.character + 1 };
}

function isEnvContainer(expr: ts.Expression, sf: ts.SourceFile): boolean {
  const txt = expr.getText(sf);
  return txt === "process.env" || txt === "Bun.env";
}

function hasExportModifier(node: ts.Node): boolean {
  const mods = ts.canHaveModifiers(node) ? ts.getModifiers(node) : undefined;
  return Boolean(mods?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword));
}

function hasDefaultModifier(node: ts.Node): boolean {
  const mods = ts.canHaveModifiers(node) ? ts.getModifiers(node) : undefined;
  return Boolean(mods?.some((m) => m.kind === ts.SyntaxKind.DefaultKeyword));
}

function collectExprRefs(
  expr: ts.Node,
  sf: ts.SourceFile,
  resolveCalleeTarget: (callee: string) => string | null,
): {
  deps: string[];
  directSources: Array<{ sourceClass: SourceClass; symbol: string }>;
} {
  const deps = new Set<string>();
  const directSources: Array<{ sourceClass: SourceClass; symbol: string }> = [];
  const seenSrc = new Set<string>();

  const addSrc = (sourceClass: SourceClass, symbol: string) => {
    const k = `${sourceClass}:${symbol}`;
    if (seenSrc.has(k)) return;
    seenSrc.add(k);
    directSources.push({ sourceClass, symbol });
  };

  function walk(n: ts.Node): void {
    if (ts.isFunctionLike(n)) return;

    if (ts.isPropertyAccessExpression(n)) {
      const txt = n.getText(sf);
      if (
        txt === "process.argv" ||
        txt === "Bun.argv" ||
        txt === "process.stdin" ||
        txt === "Bun.stdin"
      ) {
        addSrc("SRC_TOOL_ARG", txt);
        return;
      }
      if (isEnvContainer(n.expression, sf) || txt === "process.env" || txt === "Bun.env") {
        addSrc("SRC_ENV", txt);
        return;
      }
      walk(n.expression);
      return;
    }

    if (ts.isElementAccessExpression(n)) {
      const txt = n.expression.getText(sf);
      if (txt === "process.argv" || txt === "Bun.argv") {
        addSrc("SRC_TOOL_ARG", txt);
        return;
      }
      if (txt === "process.env" || txt === "Bun.env") {
        addSrc("SRC_ENV", n.getText(sf));
        return;
      }
      walk(n.expression);
      if (n.argumentExpression) walk(n.argumentExpression);
      return;
    }

    if (ts.isCallExpression(n)) {
      const callee = getCallName(n.expression, sf);
      const tail = callee.split(".").pop() ?? callee;
      if (callee === "fetch" || tail === "fetch") addSrc("SRC_FETCHED", callee);
      else if (tail === "parseArgs") addSrc("SRC_TOOL_ARG", callee);

      // P0 #2: Propagate receiver taint on method calls (e.g. res.text(), arg.trim()).
      if (ts.isPropertyAccessExpression(n.expression)) {
        walk(n.expression.expression);
      } else if (ts.isCallExpression(n.expression) || ts.isElementAccessExpression(n.expression)) {
        walk(n.expression);
      }

      // P1 #6: Do NOT inline arguments of resolved internal callees — rely on callReturnTaint instead.
      if (resolveCalleeTarget(callee) === null) {
        for (const arg of n.arguments) walk(arg);
      }
      return;
    }

    if (ts.isIdentifier(n)) {
      deps.add(n.text);
      return;
    }

    ts.forEachChild(n, walk);
  }

  walk(expr);
  return { deps: [...deps], directSources };
}

function collectBindingNames(name: ts.BindingName): Array<{ prop: string; local: string }> {
  const out: Array<{ prop: string; local: string }> = [];
  if (ts.isIdentifier(name)) {
    out.push({ prop: name.text, local: name.text });
    return out;
  }
  for (const el of name.elements) {
    if (ts.isOmittedExpression(el)) continue;
    const prop =
      el.propertyName && ts.isIdentifier(el.propertyName)
        ? el.propertyName.text
        : ts.isIdentifier(el.name)
          ? el.name.text
          : "";
    if (ts.isIdentifier(el.name)) {
      out.push({ prop: prop || el.name.text, local: el.name.text });
    } else {
      out.push(...collectBindingNames(el.name));
    }
  }
  return out;
}

function collectStringLiteralTexts(node: ts.Node | undefined): string {
  if (!node) return "";
  const parts: string[] = [];
  function walk(n: ts.Node): void {
    if (
      ts.isStringLiteral(n) ||
      ts.isNoSubstitutionTemplateLiteral(n) ||
      ts.isTemplateHead(n) ||
      ts.isTemplateMiddle(n) ||
      ts.isTemplateTail(n)
    ) {
      parts.push(n.text);
      return;
    }
    ts.forEachChild(n, walk);
  }
  walk(node);
  return parts.join(" ");
}

function selectScriptKind(file: string, language: ScriptSource["language"]): ts.ScriptKind {
  const lower = file.toLowerCase();
  if (lower.endsWith(".tsx")) return ts.ScriptKind.TSX;
  if (lower.endsWith(".jsx")) return ts.ScriptKind.JSX;
  if (language === "ts") return ts.ScriptKind.TS;
  return ts.ScriptKind.JS;
}

export function buildTsFileGraph(
  script: ScriptSource,
  knownFiles: Set<string>,
  addNode: (fn: FunctionNode) => boolean,
  fileExternalImports: ExternalImportMap,
  fileImports: Map<string, ImportFact[]>,
  exportAliases: Map<string, string>,
  fileParseErrors: Map<string, string>,
): void {
  const scriptKind = selectScriptKind(script.file, script.language);
  const sf = ts.createSourceFile(script.file, script.content, ts.ScriptTarget.Latest, true, scriptKind);
  const lines = script.content.split("\n");

  const modFn = createFunctionNode(script.file, MODULE_FN, script.language, 1, 1, []);
  if (!addNode(modFn)) return;

  const importsList: ImportFact[] = [];
  fileImports.set(script.file, importsList);
  const extBindings = new Map<string, { packageName: string; line: number; col: number }>();
  fileExternalImports.set(script.file, extBindings);

  const parseDiagnostics = (
    sf as ts.SourceFile & { parseDiagnostics?: ts.Diagnostic[] }
  ).parseDiagnostics;
  if (parseDiagnostics && parseDiagnostics.length > 0) {
    const first = parseDiagnostics[0]!;
    const msg = ts.flattenDiagnosticMessageText(first.messageText, " ");
    const pos =
      first.start !== undefined
        ? sf.getLineAndCharacterOfPosition(first.start)
        : { line: 0, character: 0 };
    fileParseErrors.set(script.file, msg);
    modFn.breaks.push({
      reason: "UNKNOWN_UNPARSED_LANG",
      line: pos.line + 1,
      col: pos.character + 1,
      symbol: script.file,
      snippet: `Syntax error: ${msg}`.slice(0, 160),
    });
    return;
  }

  const localImports = new Map<string, { targetFile: string; exportedName: string }>();
  const namespaceImports = new Map<string, string>();
  const childProcessNs = new Set<string>();
  const childProcessExec = new Set<string>();
  const childProcessSpawn = new Set<string>();
  const localFnNames = new Set<string>();

  const registerRequireBindings = (
    spec: string,
    bindingName: ts.BindingName | undefined,
    line: number,
    col: number,
    snippet: string,
  ) => {
    const bindings = bindingName ? collectBindingNames(bindingName) : [];
    const pkg = normalizeNpmPackage(spec);
    importsList.push({
      specifier: spec,
      packageName: pkg,
      line,
      col,
      localBindings: bindings.map((b) => b.local),
    });

    if (spec === "child_process" || spec === "node:child_process") {
      if (bindingName && ts.isIdentifier(bindingName)) {
        childProcessNs.add(bindingName.text);
      } else {
        for (const { prop, local } of bindings) {
          if (prop === "exec" || prop === "execSync") childProcessExec.add(local);
          else if (
            prop === "spawn" ||
            prop === "spawnSync" ||
            prop === "execFile" ||
            prop === "execFileSync"
          ) {
            childProcessSpawn.add(local);
          }
        }
      }
      return;
    }

    const localFile = resolveLocalModule(script.file, spec, knownFiles);
    if (localFile) {
      if (bindingName && ts.isIdentifier(bindingName)) {
        namespaceImports.set(bindingName.text, localFile);
        localImports.set(bindingName.text, { targetFile: localFile, exportedName: "default" });
      } else {
        for (const { prop, local } of bindings) {
          localImports.set(local, { targetFile: localFile, exportedName: prop });
        }
      }
      return;
    }

    if (pkg) {
      if (bindings.length === 0) {
        extBindings.set(`__side_effect__:${pkg}`, { packageName: pkg, line, col });
        modFn.sinks.push({
          sinkClass: "SINK_DEP_CALL",
          line,
          col,
          symbol: `require("${spec}")`,
          snippet,
          argDeps: [],
          argDirectSources: [{ sourceClass: "SRC_TOOL_ARG", symbol: `require("${spec}")` }],
          argCallIndices: [],
          hardcodedOnly: false,
          depPackage: pkg,
          sideEffectImport: true,
        });
      } else {
        for (const { local } of bindings) {
          extBindings.set(local, { packageName: pkg, line, col });
        }
      }
    }
  };

  // Pass 1: collect all function declarations (including nested), imports, re-exports, and default exports.
  function preCollect(n: ts.Node): void {
    if (ts.isFunctionDeclaration(n) && n.name) {
      localFnNames.add(n.name.text);
      if (hasDefaultModifier(n)) {
        exportAliases.set(fnId(script.file, "default"), fnId(script.file, n.name.text));
      }
    } else if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer) {
      if (ts.isArrowFunction(n.initializer) || ts.isFunctionExpression(n.initializer)) {
        localFnNames.add(n.name.text);
      }
    } else if (ts.isExportAssignment(n) && !n.isExportEquals && ts.isIdentifier(n.expression)) {
      exportAliases.set(fnId(script.file, "default"), fnId(script.file, n.expression.text));
    }
    ts.forEachChild(n, preCollect);
  }
  preCollect(sf);

  for (const stmt of sf.statements) {
    if (ts.isExportDeclaration(stmt) && !stmt.isTypeOnly && stmt.moduleSpecifier && ts.isStringLiteral(stmt.moduleSpecifier)) {
      const spec = stmt.moduleSpecifier.text;
      const { line, col } = nodeLoc(sf, stmt);
      const pkg = normalizeNpmPackage(spec);
      importsList.push({ specifier: spec, packageName: pkg, line, col, localBindings: [] });
      if (pkg) {
        extBindings.set(`__reexport__:${pkg}`, { packageName: pkg, line, col });
      }
      const localFile = resolveLocalModule(script.file, spec, knownFiles);
      if (localFile && stmt.exportClause && ts.isNamedExports(stmt.exportClause)) {
        for (const el of stmt.exportClause.elements) {
          if (el.isTypeOnly) continue;
          const orig = el.propertyName?.text ?? el.name.text;
          exportAliases.set(fnId(script.file, el.name.text), fnId(localFile, orig));
        }
      }
      continue;
    }

    if (ts.isImportDeclaration(stmt) && ts.isStringLiteral(stmt.moduleSpecifier)) {
      if (stmt.importClause?.isTypeOnly) continue;
      const spec = stmt.moduleSpecifier.text;
      const { line, col } = nodeLoc(sf, stmt);
      const snippet = lineSnippet(lines, line);
      const clause = stmt.importClause;

      const localBindings: string[] = [];
      if (clause?.name) localBindings.push(clause.name.text);
      if (clause?.namedBindings) {
        if (ts.isNamespaceImport(clause.namedBindings)) {
          localBindings.push(clause.namedBindings.name.text);
        } else {
          const vals = clause.namedBindings.elements.filter((el) => !el.isTypeOnly);
          if (vals.length === 0 && !clause.name) continue;
          for (const el of vals) localBindings.push(el.name.text);
        }
      }

      const pkg = normalizeNpmPackage(spec);
      importsList.push({ specifier: spec, packageName: pkg, line, col, localBindings });

      if (spec === "child_process" || spec === "node:child_process") {
        if (clause?.name) childProcessNs.add(clause.name.text);
        if (clause?.namedBindings) {
          if (ts.isNamespaceImport(clause.namedBindings)) {
            childProcessNs.add(clause.namedBindings.name.text);
          } else {
            for (const el of clause.namedBindings.elements) {
              if (el.isTypeOnly) continue;
              const orig = el.propertyName?.text ?? el.name.text;
              if (orig === "exec" || orig === "execSync") childProcessExec.add(el.name.text);
              else if (
                orig === "spawn" ||
                orig === "spawnSync" ||
                orig === "execFile" ||
                orig === "execFileSync"
              ) {
                childProcessSpawn.add(el.name.text);
              }
            }
          }
        }
        continue;
      }

      const localFile = resolveLocalModule(script.file, spec, knownFiles);
      if (localFile && clause) {
        if (clause.name) {
          localImports.set(clause.name.text, { targetFile: localFile, exportedName: "default" });
        }
        if (clause.namedBindings) {
          if (ts.isNamespaceImport(clause.namedBindings)) {
            namespaceImports.set(clause.namedBindings.name.text, localFile);
          } else {
            for (const el of clause.namedBindings.elements) {
              if (!el.isTypeOnly) {
                localImports.set(el.name.text, {
                  targetFile: localFile,
                  exportedName: el.propertyName?.text ?? el.name.text,
                });
              }
            }
          }
        }
        continue;
      }

      if (pkg) {
        if (!clause) {
          // Side-effect import `import "vuln-pkg"` executes module top-level on load (docs/SPEC.md §5).
          extBindings.set(`__side_effect__:${pkg}`, { packageName: pkg, line, col });
          modFn.sinks.push({
            sinkClass: "SINK_DEP_CALL",
            line,
            col,
            symbol: `import "${spec}"`,
            snippet,
            argDeps: [],
            argDirectSources: [{ sourceClass: "SRC_TOOL_ARG", symbol: `import "${spec}"` }],
            argCallIndices: [],
            hardcodedOnly: false,
            depPackage: pkg,
            sideEffectImport: true,
          });
        } else {
          for (const b of localBindings) {
            extBindings.set(b, { packageName: pkg, line, col });
          }
        }
      }
    }
  }

  const resolveCalleeTarget = (callee: string): string | null => {
    if (localFnNames.has(callee)) return fnId(script.file, callee);
    const imp = localImports.get(callee);
    if (imp) return fnId(imp.targetFile, imp.exportedName);
    const dot = callee.indexOf(".");
    if (dot > 0) {
      const targetFile = namespaceImports.get(callee.slice(0, dot));
      if (targetFile) return fnId(targetFile, callee.slice(dot + 1));
    }
    return null;
  };

  const resolveExternalPkg = (callee: string): string | null =>
    extBindings.get(callee)?.packageName ??
    extBindings.get(callee.split(".")[0] ?? "")?.packageName ??
    null;

  const isExecSink = (callee: string): boolean => {
    if (callee === "eval" || callee === "execSync" || childProcessExec.has(callee)) return true;
    const dot = callee.lastIndexOf(".");
    if (dot > 0) {
      const recv = callee.slice(0, dot);
      const prop = callee.slice(dot + 1);
      return (
        (prop === "exec" || prop === "execSync") &&
        (childProcessNs.has(recv) || recv === "child_process")
      );
    }
    return false;
  };

  const isSpawnCall = (callee: string): boolean => {
    if (callee === "Bun.spawn" || callee === "Bun.spawnSync" || childProcessSpawn.has(callee)) {
      return true;
    }
    const tail = callee.split(".").pop() ?? "";
    return tail === "spawn" || tail === "spawnSync" || tail === "execFile" || tail === "execFileSync";
  };

  function populateScope(rootNode: ts.Node, currentFn: FunctionNode): void {
    const callIndexByNode = new Map<ts.CallExpression, number>();

    function collectNestedCalls(expr: ts.Node): number[] {
      const found: number[] = [];
      function scan(n: ts.Node): void {
        if (ts.isFunctionLike(n)) return;
        if (ts.isCallExpression(n)) {
          found.push(recordCall(n));
          return;
        }
        ts.forEachChild(n, scan);
      }
      scan(expr);
      return found;
    }

    function recordCall(node: ts.CallExpression, bindingName?: ts.BindingName): number {
      const existing = callIndexByNode.get(node);
      if (existing !== undefined) return existing;

      const { line, col } = nodeLoc(sf, node);
      const snippet = lineSnippet(lines, line);
      const assignedTo = bindingName && ts.isIdentifier(bindingName) ? bindingName.text : undefined;

      // Record chained callee calls (`template(raw)({})`, `fetch(u).then(...)`).
      if (ts.isCallExpression(node.expression)) {
        recordCall(node.expression);
      } else if (
        ts.isPropertyAccessExpression(node.expression) &&
        ts.isCallExpression(node.expression.expression)
      ) {
        recordCall(node.expression.expression);
      }

      // Recursively record nested calls inside every argument (including `await fn()`, template expressions).
      const perArgCallIndices = node.arguments.map((a) => collectNestedCalls(a));
      const allArgCallIndices = perArgCallIndices.flat();

      if (node.expression.kind === ts.SyntaxKind.ImportKeyword) {
        const firstArg = node.arguments[0];
        if (!firstArg || !isStringLiteralNode(firstArg)) {
          currentFn.breaks.push({
            reason: "UNKNOWN_DYNAMIC_IMPORT",
            line,
            col,
            symbol: "import()",
            snippet,
          });
        } else {
          registerRequireBindings(firstArg.text, bindingName, line, col, snippet);
        }
        const idx = currentFn.calls.length;
        callIndexByNode.set(node, idx);
        currentFn.calls.push({
          index: idx,
          line,
          col,
          snippet,
          calleeName: "import()",
          targetFnId: null,
          argDeps: [],
          argDirectSources: [],
          argCallIndices: [],
          assignedTo,
        });
        return idx;
      }

      const callee = getCallName(node.expression, sf);
      const tail = callee.split(".").pop() ?? callee;
      const args = [...node.arguments];
      const allLiterals = args.length > 0 && args.every(isStringLiteralNode);
      const perArg = args.map((a) => collectExprRefs(a, sf, resolveCalleeTarget));
      const allArgDeps = [...new Set(perArg.flatMap((p) => p.deps))];
      const allArgSources = perArg.flatMap((p) => p.directSources);

      if (callee === "require") {
        const firstArg = args[0];
        if (firstArg && isStringLiteralNode(firstArg)) {
          registerRequireBindings(firstArg.text, bindingName, line, col, snippet);
        } else {
          currentFn.breaks.push({
            reason: "UNKNOWN_DYNAMIC_IMPORT",
            line,
            col,
            symbol: "require()",
            snippet,
          });
        }
      } else if (tail === "parseArgs") {
        currentFn.directSources.push({ sourceClass: "SRC_TOOL_ARG", line, col, symbol: callee, snippet });
      } else if (isExecSink(callee)) {
        currentFn.sinks.push({
          sinkClass: "SINK_SHELL_EXEC",
          line,
          col,
          symbol: callee,
          snippet,
          argDeps: allArgDeps,
          argDirectSources: allArgSources,
          argCallIndices: allArgCallIndices,
          hardcodedOnly: allLiterals,
        });
      } else if (isSpawnCall(callee)) {
        const isBunSpawn = callee === "Bun.spawn" || callee === "Bun.spawnSync";
        const binArg =
          isBunSpawn && args[0] && ts.isArrayLiteralExpression(args[0])
            ? args[0].elements[0] && ts.isExpression(args[0].elements[0])
              ? args[0].elements[0]
              : undefined
            : args[0];
        const argvArg = isBunSpawn ? args[0] : args[1];
        const optsArg = isBunSpawn ? args[1] : (args[2] ?? args[1]);
        if (hasShellOptionEnabled(optsArg) || isShellDashCArray(binArg, argvArg)) {
          // Only command/argv args (not options like `{ env: process.env }`) taint the shell command sink.
          const cmdIndices = isBunSpawn ? [0] : [0, 1];
          const cmdDeps = [
            ...new Set(cmdIndices.flatMap((idx) => perArg[idx]?.deps ?? [])),
          ];
          const cmdSources = cmdIndices.flatMap(
            (idx) => perArg[idx]?.directSources ?? [],
          );
          const cmdCalls = cmdIndices.flatMap(
            (idx) => perArgCallIndices[idx] ?? [],
          );
          const isLiteralArg = (arg: ts.Expression | undefined): boolean => {
            if (!arg) return true;
            if (isStringLiteralNode(arg)) return true;
            if (ts.isArrayLiteralExpression(arg)) {
              return arg.elements.every((el) => isStringLiteralNode(el));
            }
            return false;
          };
          const cmdLiterals = cmdIndices.every((idx) => isLiteralArg(args[idx]));
          currentFn.sinks.push({
            sinkClass: "SINK_SHELL_EXEC",
            line,
            col,
            symbol: callee,
            snippet,
            argDeps: cmdDeps,
            argDirectSources: cmdSources,
            argCallIndices: cmdCalls,
            hardcodedOnly: cmdLiterals,
          });
        } else if (binArg && !isStringLiteralNode(binArg)) {
          currentFn.breaks.push({ reason: "UNKNOWN_SUBPROCESS_CHAIN", line, col, symbol: callee, snippet });
        }
      } else if (callee === "fetch" || tail === "fetch") {
        currentFn.directSources.push({ sourceClass: "SRC_FETCHED", line, col, symbol: callee, snippet });
        const urlArg = args[0];
        if ((urlArg && !isStringLiteralNode(urlArg)) || fetchOptionsWriteMethod(args[1])) {
          currentFn.sinks.push({
            sinkClass: "SINK_NET_WRITE",
            line,
            col,
            symbol: callee,
            snippet,
            argDeps: allArgDeps,
            argDirectSources: allArgSources,
            argCallIndices: allArgCallIndices,
            hardcodedOnly: false,
          });
        }
      } else if (
        callee === "http.request" ||
        callee === "https.request" ||
        (tail === "send" && /ws|socket/i.test(callee))
      ) {
        currentFn.sinks.push({
          sinkClass: "SINK_NET_WRITE",
          line,
          col,
          symbol: callee,
          snippet,
          argDeps: allArgDeps,
          argDirectSources: allArgSources,
          argCallIndices: allArgCallIndices,
          hardcodedOnly: allLiterals,
        });
      } else if (FS_WRITE_METHODS.has(tail) || callee === "Bun.write") {
        const isRename = tail === "rename" || tail === "renameSync";
        const pathsToCheck = isRename ? [args[0], args[1]] : [args[0]];
        if (!pathsToCheck.every((a) => a !== undefined && isSafeRelativeSkillPath(a))) {
          currentFn.sinks.push({
            sinkClass: "SINK_FS_WRITE_OUTSIDE",
            line,
            col,
            symbol: callee,
            snippet,
            argDeps: allArgDeps,
            argDirectSources: allArgSources,
            argCallIndices: allArgCallIndices,
            hardcodedOnly: allLiterals,
          });
        }
      } else if (
        (CRED_READ_METHODS.has(tail) || callee === "Bun.file") &&
        CRED_PATH_RE.test(collectStringLiteralTexts(args[0]))
      ) {
        currentFn.sinks.push({
          sinkClass: "SINK_CRED_READ",
          line,
          col,
          symbol: callee,
          snippet,
          argDeps: allArgDeps,
          argDirectSources: [{ sourceClass: "SRC_ENV", symbol: callee }],
          argCallIndices: allArgCallIndices,
          hardcodedOnly: false,
        });
      } else {
        const extPkg = resolveExternalPkg(callee);
        if (extPkg) {
          currentFn.sinks.push({
            sinkClass: "SINK_DEP_CALL",
            line,
            col,
            symbol: callee,
            snippet,
            argDeps: allArgDeps,
            argDirectSources: allArgSources,
            argCallIndices: allArgCallIndices,
            hardcodedOnly: allLiterals,
            depPackage: extPkg,
          });
        }
      }

      const idx = currentFn.calls.length;
      callIndexByNode.set(node, idx);
      currentFn.calls.push({
        index: idx,
        line,
        col,
        snippet,
        calleeName: callee,
        targetFnId: resolveCalleeTarget(callee),
        argDeps: perArg.map((p) => p.deps),
        argDirectSources: perArg.map((p) => p.directSources),
        argCallIndices: perArgCallIndices,
        assignedTo,
      });
      return idx;
    }

    function registerChildFunction(
      name: string,
      params: readonly ts.ParameterDeclaration[],
      body: ts.ConciseBody,
      line: number,
      col: number,
      isDefaultExport: boolean,
      isExported: boolean,
    ): void {
      const paramNames = params
        .map((p) => (ts.isIdentifier(p.name) ? p.name.text : ""))
        .filter(Boolean);
      const childFn = createFunctionNode(
        script.file,
        name,
        script.language,
        line,
        col,
        paramNames,
        isExported || isDefaultExport,
      );
      if (isDefaultExport && name !== "default") {
        exportAliases.set(fnId(script.file, "default"), childFn.id);
      }
      if (!addNode(childFn)) return;
      if (ts.isBlock(body)) {
        populateScope(body, childFn);
      } else {
        // P0 #1: Concise arrow expression body — populateScope captures sinks/calls, and record return!
        populateScope(body, childFn);
        const refs = collectExprRefs(body, sf, resolveCalleeTarget);
        const retCallIndices: number[] = [];
        for (const c of childFn.calls) {
          // If the expression body itself is a call, link its return index.
          if (c.line === line) retCallIndices.push(c.index);
        }
        childFn.returns.push({
          line,
          col,
          snippet: lineSnippet(lines, line),
          deps: refs.deps,
          directSources: refs.directSources,
          callExprIndices: retCallIndices,
        });
      }
    }

    function walk(node: ts.Node): void {
      if (node !== rootNode && ts.isFunctionDeclaration(node) && node.body) {
        const { line, col } = nodeLoc(sf, node);
        const isDef = hasDefaultModifier(node);
        const isExp = hasExportModifier(node);
        const name = node.name?.text ?? (isDef ? "default" : `__anon_${line}_${col}`);
        registerChildFunction(name, node.parameters, node.body, line, col, isDef, isExp);
        return;
      }

      if (
        node !== rootNode &&
        (ts.isArrowFunction(node) || ts.isFunctionExpression(node)) &&
        !ts.isVariableDeclaration(node.parent)
      ) {
        // Inline callback (e.g. arr.map(x => execSync(x))) — analyze inside current scope so sinks/breaks aren't dropped!
        ts.forEachChild(node.body, walk);
        if (!ts.isBlock(node.body)) walk(node.body);
        return;
      }

      if (ts.isVariableDeclaration(node) && node.initializer) {
        const { line, col } = nodeLoc(sf, node);
        const snippet = lineSnippet(lines, line);

        if (
          ts.isIdentifier(node.name) &&
          (ts.isArrowFunction(node.initializer) || ts.isFunctionExpression(node.initializer))
        ) {
          const isExp =
            ts.isVariableDeclarationList(node.parent) &&
            ts.isVariableStatement(node.parent.parent) &&
            hasExportModifier(node.parent.parent);
          registerChildFunction(
            node.name.text,
            node.initializer.parameters,
            node.initializer.body,
            line,
            col,
            false,
            isExp,
          );
          return;
        }

        const init = ts.isAwaitExpression(node.initializer)
          ? node.initializer.expression
          : node.initializer;
        if (ts.isCallExpression(init)) {
          recordCall(init, node.name);
        }

        const callExprIndices = collectNestedCalls(node.initializer);
        const refs = collectExprRefs(node.initializer, sf, resolveCalleeTarget);

        if (ts.isObjectBindingPattern(node.name) && isEnvContainer(node.initializer, sf)) {
          for (const { prop, local } of collectBindingNames(node.name)) {
            const sym = `${node.initializer.getText(sf)}.${prop}`;
            currentFn.assignments.push({
              target: local,
              line,
              col,
              snippet,
              deps: [],
              directSources: [{ sourceClass: "SRC_ENV", symbol: sym }],
              callExprIndices: [],
            });
            if (SECRET_KEY_RE.test(prop)) {
              currentFn.sinks.push({
                sinkClass: "SINK_CRED_READ",
                line,
                col,
                symbol: sym,
                snippet,
                argDeps: [],
                argDirectSources: [{ sourceClass: "SRC_ENV", symbol: sym }],
                argCallIndices: [],
                hardcodedOnly: false,
              });
            }
          }
          return;
        }

        for (const { local } of collectBindingNames(node.name)) {
          currentFn.assignments.push({
            target: local,
            line,
            col,
            snippet,
            deps: refs.deps,
            directSources: refs.directSources,
            callExprIndices,
          });
        }

        // P0 #1: Walk node.initializer itself (not just forEachChild) so root env reads / Bun.$ / new Function are never skipped!
        walk(node.initializer);
        return;
      }

      if (
        ts.isBinaryExpression(node) &&
        node.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
        ts.isIdentifier(node.left)
      ) {
        const { line, col } = nodeLoc(sf, node);
        const snippet = lineSnippet(lines, line);
        const rhs = ts.isAwaitExpression(node.right) ? node.right.expression : node.right;
        if (ts.isCallExpression(rhs)) recordCall(rhs, node.left);
        const callExprIndices = collectNestedCalls(node.right);
        const refs = collectExprRefs(node.right, sf, resolveCalleeTarget);
        currentFn.assignments.push({
          target: node.left.text,
          line,
          col,
          snippet,
          deps: refs.deps,
          directSources: refs.directSources,
          callExprIndices,
        });
        walk(node.right);
        return;
      }

      if (ts.isReturnStatement(node) && node.expression) {
        const { line, col } = nodeLoc(sf, node);
        const snippet = lineSnippet(lines, line);
        const callExprIndices = collectNestedCalls(node.expression);
        const refs = collectExprRefs(node.expression, sf, resolveCalleeTarget);
        currentFn.returns.push({
          line,
          col,
          snippet,
          deps: refs.deps,
          directSources: refs.directSources,
          callExprIndices,
        });
        walk(node.expression);
        return;
      }

      if (ts.isCallExpression(node)) {
        recordCall(node);
        // P0 #1: Continue walking children so env reads, templates, callbacks inside args are still captured.
        ts.forEachChild(node, walk);
        return;
      }

      if (ts.isNewExpression(node)) {
        const { line, col } = nodeLoc(sf, node);
        const snippet = lineSnippet(lines, line);
        const args = node.arguments ? [...node.arguments] : [];
        const allLiterals = args.length > 0 && args.every(isStringLiteralNode);
        const callIndices = args.flatMap((a) => collectNestedCalls(a));
        const perArg = args.map((a) => collectExprRefs(a, sf, resolveCalleeTarget));
        const ctor = getCallName(node.expression, sf);

        if (ctor === "Function") {
          currentFn.sinks.push({
            sinkClass: "SINK_SHELL_EXEC",
            line,
            col,
            symbol: "new Function",
            snippet,
            argDeps: [...new Set(perArg.flatMap((p) => p.deps))],
            argDirectSources: perArg.flatMap((p) => p.directSources),
            argCallIndices: callIndices,
            hardcodedOnly: allLiterals,
          });
        } else {
          const extPkg = resolveExternalPkg(ctor);
          if (extPkg) {
            currentFn.sinks.push({
              sinkClass: "SINK_DEP_CALL",
              line,
              col,
              symbol: `new ${ctor}`,
              snippet,
              argDeps: [...new Set(perArg.flatMap((p) => p.deps))],
              argDirectSources: perArg.flatMap((p) => p.directSources),
              argCallIndices: callIndices,
              hardcodedOnly: allLiterals,
              depPackage: extPkg,
            });
          }
        }
        ts.forEachChild(node, walk);
        return;
      }

      if (ts.isTaggedTemplateExpression(node)) {
        const tag = node.tag.getText(sf);
        if (tag === "Bun.$" || tag === "$") {
          const { line, col } = nodeLoc(sf, node);
          const callIndices = collectNestedCalls(node.template);
          const refs = collectExprRefs(node.template, sf, resolveCalleeTarget);
          currentFn.sinks.push({
            sinkClass: "SINK_SHELL_EXEC",
            line,
            col,
            symbol: tag,
            snippet: lineSnippet(lines, line),
            argDeps: refs.deps,
            argDirectSources: refs.directSources,
            argCallIndices: callIndices,
            hardcodedOnly: ts.isNoSubstitutionTemplateLiteral(node.template),
          });
        }
        ts.forEachChild(node, walk);
        return;
      }

      if (ts.isPropertyAccessExpression(node)) {
        const txt = node.getText(sf);
        const { line, col } = nodeLoc(sf, node);
        const snippet = lineSnippet(lines, line);
        if (
          txt === "process.argv" ||
          txt === "Bun.argv" ||
          txt === "process.stdin" ||
          txt === "Bun.stdin"
        ) {
          currentFn.directSources.push({ sourceClass: "SRC_TOOL_ARG", line, col, symbol: txt, snippet });
        } else if (isEnvContainer(node.expression, sf)) {
          currentFn.directSources.push({ sourceClass: "SRC_ENV", line, col, symbol: txt, snippet });
          if (SECRET_KEY_RE.test(node.name.text)) {
            currentFn.sinks.push({
              sinkClass: "SINK_CRED_READ",
              line,
              col,
              symbol: txt,
              snippet,
              argDeps: [],
              argDirectSources: [{ sourceClass: "SRC_ENV", symbol: txt }],
              argCallIndices: [],
              hardcodedOnly: false,
            });
          }
        }
      } else if (
        ts.isElementAccessExpression(node) &&
        isEnvContainer(node.expression, sf) &&
        node.argumentExpression
      ) {
        const keyText = isStringLiteralNode(node.argumentExpression)
          ? node.argumentExpression.text
          : node.argumentExpression.getText(sf);
        if (SECRET_KEY_RE.test(keyText)) {
          const { line, col } = nodeLoc(sf, node);
          const sym = `${node.expression.getText(sf)}[${keyText}]`;
          currentFn.sinks.push({
            sinkClass: "SINK_CRED_READ",
            line,
            col,
            symbol: sym,
            snippet: lineSnippet(lines, line),
            argDeps: [],
            argDirectSources: [{ sourceClass: "SRC_ENV", symbol: sym }],
            argCallIndices: [],
            hardcodedOnly: false,
          });
        }
      }

      ts.forEachChild(node, walk);
    }

    if (ts.isBlock(rootNode) || ts.isSourceFile(rootNode)) {
      ts.forEachChild(rootNode, walk);
    } else {
      walk(rootNode);
    }
  }

  populateScope(sf, modFn);
}
