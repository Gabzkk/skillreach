import { describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  buildInventory,
  classifySkill,
  defaultHarnessTrees,
  formatInventoryHuman,
} from "../src/inventory";
import { discoverSkills } from "../src/skill-discovery";

const FIXTURES_DIR = join(import.meta.dir, "fixtures");

describe("Corpus inventory (Phase 5 / F1)", () => {
  test("four trees: enumerates all four configured harness trees with non-zero counts", () => {
    const trees = defaultHarnessTrees();
    expect(trees.map((t) => t.id)).toEqual([
      "hermes",
      "claude",
      "agy-plugins",
      "lifeos-runtime",
    ]);

    const report = buildInventory(trees);
    expect(report.trees).toHaveLength(4);
    for (const tree of report.trees) {
      expect(tree.exists).toBe(true);
      expect(tree.totalSkills).toBeGreaterThan(0);
    }
    expect(report.uniqueTotal).toBeGreaterThan(0);
    expect(report.rawTotal).toBeGreaterThanOrEqual(report.uniqueTotal);
    expect(report.corpusSha256).toMatch(/^[0-9a-f]{64}$/);
  });

  test("classification: classifies fixtures into scripted-with-lockfile, scripted-no-lockfile, and prose-only", () => {
    const discovery = discoverSkills([{ id: "fixtures", root: FIXTURES_DIR }]);
    const byName = new Map(
      discovery.skills.map((s) => [s.name, classifySkill(s)]),
    );

    expect(byName.get("F03-ts-dep-cve-reachable")).toBe("scripted-with-lockfile");
    expect(byName.get("F04-ts-dep-cve-unused")).toBe("scripted-with-lockfile");
    expect(byName.get("F01-ts-shell-reachable")).toBe("scripted-no-lockfile");
    expect(byName.get("F08-js-manifest-no-lockfile")).toBe("scripted-no-lockfile");
    expect(byName.get("F09-prose-only-skill")).toBe("prose-only");

    const inv = buildInventory([{ id: "fixtures", root: FIXTURES_DIR }]);
    expect(inv.byClass["scripted-with-lockfile"]).toBe(2);
    expect(inv.byClass["scripted-no-lockfile"]).toBe(7);
    expect(inv.byClass["prose-only"]).toBe(1);
  });

  test("emits identical corpusSha256 across consecutive runs and anonymizes private names/paths", () => {
    const tmp = mkdtempSync(join(tmpdir(), "sr-inv-"));
    try {
      const skillA = join(tmp, "secret-skill");
      mkdirSync(skillA, { recursive: true });
      writeFileSync(join(skillA, "SKILL.md"), "# Secret\nJust prose.\n");

      const first = buildInventory([{ id: "custom", root: tmp }], {
        anonymize: true,
        homeDir: tmp,
      });
      const second = buildInventory([{ id: "custom", root: tmp }], {
        anonymize: true,
        homeDir: tmp,
      });

      expect(first.corpusSha256).toBe(second.corpusSha256);
      expect(first.anonymized).toBe(true);
      expect(first.trees[0]?.root).toBe("<redacted>");
      expect(first.skills[0]?.skill).toMatch(/^skill:[0-9a-f]{12}$/);
      expect(JSON.stringify(first)).not.toContain("secret-skill");

      const human = formatInventoryHuman(first);
      expect(human).toContain("corpusSha256:");
      expect(human).toContain("prose-only");
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  test("classifies unpinned requirements.txt as scripted-no-lockfile and redacts custom tree IDs under anonymize", () => {
    const tmp = mkdtempSync(join(tmpdir(), "sr-inv-req-"));
    try {
      const skillDir = join(tmp, "my-private-tool");
      mkdirSync(skillDir, { recursive: true });
      writeFileSync(join(skillDir, "SKILL.md"), "# Tool\n`python3 run.py <arg>`\n");
      writeFileSync(join(skillDir, "run.py"), "import requests\n");
      writeFileSync(join(skillDir, "requirements.txt"), "requests>=2.31\n");

      const inv = buildInventory([{ id: "my-private-tool", root: skillDir }], {
        anonymize: true,
        homeDir: tmp,
      });

      expect(inv.byClass["scripted-no-lockfile"]).toBe(1);
      expect(inv.byClass["scripted-with-lockfile"]).toBe(0);
      expect(inv.trees[0]?.id).toMatch(/^tree-[0-9a-f]{8}$/);
      expect(JSON.stringify(inv)).not.toContain("my-private-tool");
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});
