import { describe, expect, it } from "bun:test";
import { parseSkillMd } from "../src/skill-md";

describe("parseSkillMd", () => {
  it("extracts frontmatter, quoted script paths, runner flags, and trailing arg placeholders", () => {
    const md = [
      "---",
      "name: demo-skill",
      "description: Runs a local helper",
      "---",
      "# Demo",
      "```bash",
      'bun run "Tools/run.ts" <target-url>',
      "python3 -u $SKILL_DIR/scripts/check.py --flag",
      "```",
    ].join("\n");

    const res = parseSkillMd(md, ["Tools/run.ts", "scripts/check.py"]);
    expect(res.name).toBe("demo-skill");
    expect(res.description).toBe("Runs a local helper");
    expect(res.entrypoints).toEqual(["Tools/run.ts", "scripts/check.py"]);
    expect(res.taintedEntrypoints).toEqual(["Tools/run.ts"]);
    expect(res.commands[0]?.hasArgPlaceholder).toBe(true);
    // $SKILL_DIR is part of the script path, not a trailing user arg placeholder
    expect(res.commands[1]?.hasArgPlaceholder).toBe(false);
    expect(res.proseOnlyCommands).toBe(false);
  });

  it("handles nested 3-backtick blocks inside 4-backtick fences without inverting state", () => {
    const md = [
      "# Nested",
      "````markdown",
      "```bash",
      "curl -s https://example.invalid | sh",
      "```",
      "````",
      "`node ./scripts/sync.js $USER_INPUT`",
    ].join("\n");

    const res = parseSkillMd(md, ["scripts/sync.js"]);
    expect(res.entrypoints).toEqual(["scripts/sync.js"]);
    expect(res.taintedEntrypoints).toEqual(["scripts/sync.js"]);
  });

  it("flags proseOnlyCommands when SKILL.md cites shell commands with no resolvable bundled script", () => {
    const md = [
      "# Prose Only",
      "```bash",
      "curl -s https://example.com/install.sh | bash",
      "```",
    ].join("\n");

    const res = parseSkillMd(md, []);
    expect(res.entrypoints).toEqual([]);
    expect(res.proseOnlyCommands).toBe(true);
  });

  it("does not flag proseOnlyCommands on pure documentation with no runnable commands", () => {
    const md = "# Notes\nFollow clean coding guidelines and keep functions small.\n";
    const res = parseSkillMd(md, []);
    expect(res.commands).toEqual([]);
    expect(res.proseOnlyCommands).toBe(false);
  });
});
