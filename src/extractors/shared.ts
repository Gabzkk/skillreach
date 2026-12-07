import ts from "typescript";

export const SECRET_KEY_RE =
  /(API_KEY|TOKEN|SECRET|PASSWORD|PRIVATE_KEY|CREDENTIALS)/i;
export const CRED_PATH_RE = /(\.env\b|\.ssh\/|\.aws\/|\.netrc\b|\.config\/gh\/)/i;
export const SHELL_BIN_RE = /(?:^|\/)(?:ba|z|da|k)?sh$/;

export const NODE_BUILTINS = new Set([
  "fs",
  "path",
  "os",
  "crypto",
  "child_process",
  "http",
  "https",
  "net",
  "url",
  "util",
  "stream",
  "events",
  "buffer",
  "process",
  "readline",
  "zlib",
  "bun",
]);

export const FS_WRITE_METHODS = new Set([
  "writeFile",
  "writeFileSync",
  "appendFile",
  "appendFileSync",
  "rm",
  "rmSync",
  "unlink",
  "unlinkSync",
  "rename",
  "renameSync",
  "chmod",
  "chmodSync",
]);

export const CRED_READ_METHODS = new Set(["readFile", "readFileSync"]);

export const PY_STDLIB = new Set([
  "os",
  "sys",
  "re",
  "json",
  "math",
  "time",
  "datetime",
  "pathlib",
  "subprocess",
  "shutil",
  "typing",
  "collections",
  "itertools",
  "functools",
  "argparse",
  "urllib",
  "http",
  "socket",
  "hashlib",
  "base64",
  "importlib",
  "logging",
  "tempfile",
]);

export function normalizeNpmPackage(specifier: string): string | null {
  if (
    !specifier ||
    specifier.startsWith(".") ||
    specifier.startsWith("/") ||
    specifier.startsWith("node:") ||
    specifier.startsWith("bun:")
  ) {
    return null;
  }
  if (specifier.startsWith("@")) {
    const parts = specifier.split("/");
    return parts.length >= 2 ? `${parts[0]}/${parts[1]}` : specifier;
  }
  const top = specifier.split("/")[0] ?? specifier;
  return NODE_BUILTINS.has(top) ? null : top;
}

export function isStringLiteralNode(
  node: ts.Expression,
): node is ts.StringLiteral | ts.NoSubstitutionTemplateLiteral {
  return ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node);
}

export function isSafeRelativeSkillPath(expr: ts.Expression): boolean {
  if (!isStringLiteralNode(expr)) return false;
  const val = expr.text.trim();
  return (
    val.length > 0 &&
    !val.startsWith("/") &&
    !val.startsWith("~") &&
    !val.includes("..")
  );
}

export function getCallName(expr: ts.LeftHandSideExpression, sf: ts.SourceFile): string {
  if (ts.isIdentifier(expr)) return expr.text;
  if (ts.isPropertyAccessExpression(expr)) {
    return `${getCallName(expr.expression, sf)}.${expr.name.text}`;
  }
  return expr.getText(sf);
}

export function getPropNameText(name: ts.PropertyName): string | null {
  if (ts.isIdentifier(name) || ts.isStringLiteral(name)) return name.text;
  return null;
}

export function hasShellOptionEnabled(arg: ts.Expression | undefined): boolean {
  if (!arg || !ts.isObjectLiteralExpression(arg)) return false;
  return arg.properties.some((p) => {
    if (!ts.isPropertyAssignment(p) || getPropNameText(p.name) !== "shell") {
      return false;
    }
    if (p.initializer.kind === ts.SyntaxKind.TrueKeyword) return true;
    return isStringLiteralNode(p.initializer) && p.initializer.text.trim().length > 0;
  });
}

export function isShellDashCArray(
  binArg: ts.Expression | undefined,
  argsArg: ts.Expression | undefined,
): boolean {
  if (!binArg || !isStringLiteralNode(binArg) || !SHELL_BIN_RE.test(binArg.text.trim())) {
    return false;
  }
  if (!argsArg || !ts.isArrayLiteralExpression(argsArg)) return false;
  return argsArg.elements.some(
    (el) => ts.isExpression(el) && isStringLiteralNode(el) && el.text === "-c",
  );
}

export function fetchOptionsWriteMethod(arg: ts.Expression | undefined): boolean {
  if (!arg || !ts.isObjectLiteralExpression(arg)) return false;
  return arg.properties.some((p) => {
    if (ts.isShorthandPropertyAssignment(p) && p.name.text === "body") return true;
    if (!ts.isPropertyAssignment(p)) return false;
    const key = getPropNameText(p.name);
    if (key === "body") return true;
    if (key === "method" && isStringLiteralNode(p.initializer)) {
      return /^(POST|PUT|PATCH|DELETE)$/i.test(p.initializer.text);
    }
    return false;
  });
}

export function lineSnippet(lines: string[], line1Based: number): string {
  return (lines[line1Based - 1] ?? "").trim().slice(0, 160);
}

export function buildPythonLogicalLines(
  content: string,
): Array<{ line: number; indent: number; text: string }> {
  const noDocstrings = content.replace(/("""[\s\S]*?"""|'''[\s\S]*?''')/g, (m) =>
    m.replace(/[^\n]/g, " "),
  );
  const rawLines = noDocstrings.split("\n");
  const logical: Array<{ line: number; indent: number; text: string }> = [];

  let buf = "";
  let startLine = 1;
  let startIndent = 0;
  let parenDepth = 0;

  for (let i = 0; i < rawLines.length; i++) {
    let line = "";
    let q: "'" | '"' | null = null;
    const raw = rawLines[i] ?? "";
    const leadingSpaces = raw.match(/^[ \t]*/)?.[0].replace(/\t/g, "    ").length ?? 0;

    for (let j = 0; j < raw.length; j++) {
      const ch = raw[j] ?? "";
      if (q) {
        line += ch;
        if (ch === "\\" && j + 1 < raw.length) {
          j++;
          line += raw[j] ?? "";
        } else if (ch === q) {
          q = null;
        }
        continue;
      }
      if (ch === "'" || ch === '"') {
        q = ch;
        line += ch;
        continue;
      }
      if (ch === "#") break;
      if (ch === "(" || ch === "[" || ch === "{") parenDepth++;
      else if ((ch === ")" || ch === "]" || ch === "}") && parenDepth > 0) parenDepth--;
      line += ch;
    }

    const trimmed = line.trim();
    if (buf.length === 0) {
      if (!trimmed) continue;
      startLine = i + 1;
      startIndent = leadingSpaces;
      buf = trimmed;
    } else if (trimmed) {
      buf += ` ${trimmed}`;
    }

    if (parenDepth === 0 && !buf.endsWith("\\")) {
      logical.push({ line: startLine, indent: startIndent, text: buf });
      buf = "";
    } else if (buf.endsWith("\\")) {
      buf = buf.slice(0, -1).trimEnd();
    }
  }
  if (buf.length > 0) logical.push({ line: startLine, indent: startIndent, text: buf });
  return logical;
}
