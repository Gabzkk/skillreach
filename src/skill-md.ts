import type { CommandRef, SkillMdAnalysis } from "./types";

const RUNNERS = new Set([
  "bun",
  "bunx",
  "node",
  "tsx",
  "ts-node",
  "python",
  "python3",
  "bash",
  "sh",
  "zsh",
  "uv",
]);
const SUBCOMMANDS = new Set(["run", "exec"]);
const SHELL_CMD_RE =
  /^(?:curl|wget|bash|sh|zsh|python3?|bun|node|git|rm|chmod|pip|uv|npm|npx)$/;
const PLACEHOLDER_RE =
  /<[A-Za-z0-9_.-]+>|\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|\{[A-Za-z0-9_.-]+\}/;
const SCRIPT_EXT_RE = /\.(?:ts|tsx|mts|cts|js|jsx|mjs|cjs|py|sh|bash|zsh)$/i;
const INLINE_CODE_RE = /`([^`\n]+)`/g;
const SHELL_FENCE_LANGS = new Set(["", "sh", "bash", "zsh", "shell", "console"]);

function parseFrontmatter(content: string): {
  name: string | null;
  description: string | null;
  bodyStartLine: number;
} {
  const lines = content.split("\n");
  if (lines[0]?.trim() !== "---") {
    return { name: null, description: null, bodyStartLine: 0 };
  }
  let end = -1;
  for (let i = 1; i < lines.length; i++) {
    if (lines[i]?.trim() === "---") {
      end = i;
      break;
    }
  }
  if (end === -1) return { name: null, description: null, bodyStartLine: 0 };

  let name: string | null = null;
  let description: string | null = null;
  for (let i = 1; i < end; i++) {
    const line = lines[i] ?? "";
    const m = line.match(/^([A-Za-z0-9_-]+)\s*:\s*(.*)$/);
    if (!m) continue;
    const key = m[1];
    const val = (m[2] ?? "").trim().replace(/^["']|["']$/g, "");
    if (key === "name" && val) name = val;
    if (key === "description" && val && val !== ">" && val !== "|") {
      description = val;
    }
  }
  return { name, description, bodyStartLine: end + 1 };
}

/** Splits a shell command segment into tokens while preserving quoted strings. */
function tokenizeSegment(segment: string): string[] {
  const tokens: string[] = [];
  let cur = "";
  let quote: '"' | "'" | null = null;

  for (let i = 0; i < segment.length; i++) {
    const ch = segment[i] ?? "";
    if (quote) {
      if (ch === quote) {
        quote = null;
      } else if (ch === "\\" && quote === '"' && i + 1 < segment.length) {
        i++;
        cur += segment[i] ?? "";
      } else {
        cur += ch;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === " " || ch === "\t") {
      if (cur.length > 0) {
        tokens.push(cur);
        cur = "";
      }
      continue;
    }
    cur += ch;
  }
  if (cur.length > 0) tokens.push(cur);
  return tokens;
}

function normalizeScriptToken(token: string): string {
  return token
    .replace(/^\.\//, "")
    .replace(/^(?:\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|~\/[^/]+\/skills\/[^/]+)\//, "");
}

function resolveKnownScript(
  token: string,
  knownSet: Set<string>,
  knownList: string[],
): string | null {
  const norm = normalizeScriptToken(token);
  if (knownSet.has(norm)) return norm;
  for (const script of knownList) {
    if (norm === script || norm.endsWith(`/${script}`)) return script;
  }
  return null;
}

function parseCommandSegment(
  segment: string,
  lineNum: number,
  context: "fence" | "inline",
  knownSet: Set<string>,
  knownList: string[],
): CommandRef | null {
  const trimmed = segment.trim();
  if (!trimmed || trimmed.startsWith("#")) return null;
  const tokens = tokenizeSegment(trimmed);
  if (tokens.length === 0) return null;

  // Skip leading ENV=val assignments.
  let idx = 0;
  while (idx < tokens.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(tokens[idx] ?? "")) {
    idx++;
  }
  const first = tokens[idx];
  if (!first) return null;

  if (RUNNERS.has(first)) {
    let argIdx = idx + 1;
    let runnerLabel = first;
    if (SUBCOMMANDS.has(tokens[argIdx] ?? "")) {
      runnerLabel = `${first} ${tokens[argIdx]}`;
      argIdx++;
    }
    // Skip runner flags (e.g., python3 -u, bash -e, node --experimental-strip-types).
    while (argIdx < tokens.length && (tokens[argIdx] ?? "").startsWith("-")) {
      argIdx++;
    }
    const target = tokens[argIdx];
    if (target) {
      const resolved = resolveKnownScript(target, knownSet, knownList);
      const trailingArgs = tokens.slice(argIdx + 1).join(" ");
      return {
        line: lineNum,
        raw: trimmed.slice(0, 160),
        runner: runnerLabel,
        targetScript: resolved ?? normalizeScriptToken(target),
        hasArgPlaceholder: PLACEHOLDER_RE.test(trailingArgs),
        resolved: resolved !== null,
        context,
      };
    }
  }

  if (first.startsWith("./") || SCRIPT_EXT_RE.test(first)) {
    const resolved = resolveKnownScript(first, knownSet, knownList);
    const trailingArgs = tokens.slice(idx + 1).join(" ");
    return {
      line: lineNum,
      raw: trimmed.slice(0, 160),
      runner: "direct",
      targetScript: resolved ?? normalizeScriptToken(first),
      hasArgPlaceholder: PLACEHOLDER_RE.test(trailingArgs),
      resolved: resolved !== null,
      context,
    };
  }

  if (context === "fence" && SHELL_CMD_RE.test(first)) {
    const trailingArgs = tokens.slice(idx + 1).join(" ");
    return {
      line: lineNum,
      raw: trimmed.slice(0, 160),
      runner: first,
      targetScript: null,
      hasArgPlaceholder: PLACEHOLDER_RE.test(trailingArgs),
      resolved: false,
      context,
    };
  }

  return null;
}

function extractCommandsFromText(
  text: string,
  lineNum: number,
  context: "fence" | "inline",
  knownSet: Set<string>,
  knownList: string[],
): CommandRef[] {
  const segments = text.split(/\s*(?:&&|\|\||;)\s*/);
  const refs: CommandRef[] = [];
  for (const seg of segments) {
    const ref = parseCommandSegment(seg, lineNum, context, knownSet, knownList);
    if (ref) refs.push(ref);
  }
  return refs;
}

export function parseSkillMd(
  content: string,
  knownScripts: string[],
): SkillMdAnalysis {
  const { name, description, bodyStartLine } = parseFrontmatter(content);
  const knownSet = new Set(knownScripts);
  const lines = content.split("\n");
  const commands: CommandRef[] = [];

  let activeFence: { char: "`" | "~"; len: number; isShell: boolean } | null = null;

  for (let i = bodyStartLine; i < lines.length; i++) {
    const line = lines[i] ?? "";
    const lineNum = i + 1;

    if (!activeFence) {
      const openMatch = line.match(/^\s*(`{3,}|~{3,})([A-Za-z0-9_-]*)\s*$/);
      if (openMatch?.[1]) {
        const marker = openMatch[1];
        const lang = (openMatch[2] ?? "").toLowerCase();
        activeFence = {
          char: marker[0] === "~" ? "~" : "`",
          len: marker.length,
          isShell: SHELL_FENCE_LANGS.has(lang),
        };
        continue;
      }
    } else {
      const closeMatch = line.match(/^\s*(`{3,}|~{3,})\s*$/);
      if (
        closeMatch?.[1] &&
        closeMatch[1][0] === activeFence.char &&
        closeMatch[1].length >= activeFence.len
      ) {
        activeFence = null;
        continue;
      }
      if (activeFence.isShell) {
        commands.push(
          ...extractCommandsFromText(line, lineNum, "fence", knownSet, knownScripts),
        );
      }
      continue;
    }

    for (const inlineMatch of line.matchAll(INLINE_CODE_RE)) {
      const snippet = inlineMatch[1] ?? "";
      commands.push(
        ...extractCommandsFromText(snippet, lineNum, "inline", knownSet, knownScripts),
      );
    }
  }

  const entrypoints = [
    ...new Set(
      commands.flatMap((c) =>
        c.resolved && c.targetScript !== null ? [c.targetScript] : [],
      ),
    ),
  ];

  const taintedEntrypoints = [
    ...new Set(
      commands.flatMap((c) =>
        c.resolved && c.hasArgPlaceholder && c.targetScript !== null
          ? [c.targetScript]
          : [],
      ),
    ),
  ];

  const proseOnlyCommands =
    entrypoints.length === 0 && commands.some((c) => !c.resolved);

  return {
    name,
    description,
    commands,
    entrypoints,
    taintedEntrypoints,
    proseOnlyCommands,
  };
}
