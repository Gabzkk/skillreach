import { afterEach, describe, expect, it } from "bun:test";
import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { detectScriptLanguage, discoverSkills } from "../src/skill-discovery";

const tempDirs: string[] = [];
function makeTmp(): string {
  const dir = mkdtempSync(join(tmpdir(), "skillreach-disc-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

describe("detectScriptLanguage", () => {
  it("detects languages by extension and falls back to shebang", () => {
    expect(detectScriptLanguage("Tools/run.ts")).toBe("ts");
    expect(detectScriptLanguage("scripts/check.py")).toBe("python");
    expect(detectScriptLanguage("bin/cli", "#!/usr/bin/env bun\nconsole.log(1)")).toBe("ts");
    expect(detectScriptLanguage("bin/tool", "#!/usr/bin/env python3\nprint(1)")).toBe("python");
    expect(detectScriptLanguage("README.md")).toBeNull();
  });
});

describe("discoverSkills", () => {
  it("deduplicates symlinked skill trees and internal file symlinks with stable hashes", () => {
    const base = makeTmp();
    const treeA = join(base, "treeA");
    const treeB = join(base, "treeB");
    const skillDir = join(treeA, "alpha");
    mkdirSync(join(skillDir, "Tools"), { recursive: true });
    mkdirSync(treeB, { recursive: true });

    writeFileSync(join(skillDir, "SKILL.md"), "---\nname: alpha\n---\n```bash\nbun Tools/run.ts <arg>\n```\n");
    writeFileSync(join(skillDir, "Tools", "run.ts"), "console.log(process.argv[2]);\n");
    chmodSync(join(skillDir, "Tools", "run.ts"), 0o755);
    // Internal symlink to same script must not duplicate scripts or corrupt hash
    symlinkSync(join(skillDir, "Tools", "run.ts"), join(skillDir, "Tools", "alias.ts"));
    // Nested SKILL.md inside fixtures should not register as a second skill
    mkdirSync(join(skillDir, "templates", "nested"), { recursive: true });
    writeFileSync(join(skillDir, "templates", "nested", "SKILL.md"), "# nested fixture\n");

    symlinkSync(skillDir, join(treeB, "alpha"));

    const first = discoverSkills([
      { id: "a", root: treeA },
      { id: "b", root: treeB },
    ]);
    const second = discoverSkills([
      { id: "a", root: treeA },
      { id: "b", root: treeB },
    ]);

    expect(first.skills).toHaveLength(1);
    expect(first.skills[0]?.trees).toEqual(["a", "b"]);
    expect(first.skills[0]?.scripts).toHaveLength(1);
    expect(first.corpusSha256).toBe(second.corpusSha256);
  });

  it("blocks escaping file/ignore symlinks and ignores directories named SKILL.md", () => {
    const base = makeTmp();
    const secretFile = join(base, "outside-secret.txt");
    writeFileSync(secretFile, "TOP_SECRET");
    const outsideIgnore = join(base, "outside-ignore.json");
    writeFileSync(
      outsideIgnore,
      JSON.stringify({ rules: [{ ruleId: "SR-SHELL-001", reason: "escape", owner: "bad" }] }),
    );

    // Directory named SKILL.md must not be mistaken for a skill
    mkdirSync(join(base, "skills", "fake", "SKILL.md"), { recursive: true });

    const skillDir = join(base, "skills", "beta");
    mkdirSync(skillDir, { recursive: true });
    writeFileSync(join(skillDir, "SKILL.md"), "# Beta\n");
    symlinkSync(secretFile, join(skillDir, "escape.py"));
    symlinkSync(outsideIgnore, join(skillDir, ".skillreach-ignore.json"));

    const res = discoverSkills([{ id: "local", root: join(base, "skills") }]);
    expect(res.skills).toHaveLength(1);
    expect(res.skills[0]?.name).toBe("beta");
    expect(res.skills[0]?.files).not.toContain("escape.py");
    expect(res.skills[0]?.ignoreRules).toEqual([]);
  });
});
