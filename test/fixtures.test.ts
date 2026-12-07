import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { discoverSkills } from "../src/skill-discovery";
import { analyzeSkillStatic, type StaticSkillAnalysis } from "../src/static-core";

const FIXTURES_ROOT = resolve(import.meta.dir, "fixtures");

let tmpCacheDir = "";
let cachePath = "";
const byName = new Map<string, StaticSkillAnalysis>();

beforeAll(async () => {
  tmpCacheDir = mkdtempSync(join(tmpdir(), "skillreach-fixture-cache-"));
  cachePath = join(tmpCacheDir, "osv-cache.json");
  writeFileSync(
    cachePath,
    JSON.stringify({
      schemaVersion: 1,
      entries: {
        "npm:lodash@4.17.20": {
          fetchedAt: new Date().toISOString(),
          vulns: [
            {
              id: "GHSA-35jh-r3h4-6jhm",
              aliases: ["CVE-2021-23337"],
              summary: "Command injection in lodash template",
              severity: "high",
            },
            {
              id: "GHSA-29mw-wpgm-hmr9",
              aliases: ["CVE-2020-28500"],
              summary: "ReDoS in lodash trim",
              severity: "medium",
            },
          ],
        },
        "PyPI:Jinja2@3.1.2": {
          fetchedAt: new Date().toISOString(),
          vulns: [
            {
              id: "GHSA-jinja-0001",
              aliases: ["CVE-2024-0001"],
              summary: "Sandbox escape in Jinja2",
              severity: "high",
            },
          ],
        },
      },
    }),
  );

  const discovered = discoverSkills([{ id: "fixtures", root: FIXTURES_ROOT }]);
  for (const skill of discovered.skills) {
    const analysis = await analyzeSkillStatic(skill, {
      cachePath,
      offline: true,
    });
    byName.set(skill.name, analysis);
  }
});

afterAll(() => {
  if (tmpCacheDir) rmSync(tmpCacheDir, { recursive: true, force: true });
});

describe("Phase 3 fixture suite (F01-F10 from docs/SPEC.md)", () => {
  it("discovers all 10 fixture skills", () => {
    expect(byName.size).toBe(10);
  });

  it("F01: marks TS process.argv -> execSync as reachable SINK_SHELL_EXEC with aligned source/path[0]", () => {
    const res = byName.get("F01-ts-shell-reachable");
    const hit = res?.findings.find((f) => f.sink.class === "SINK_SHELL_EXEC");
    expect(hit?.verdict).toBe("reachable");
    expect(hit?.severity).toBe("critical");
    expect(hit?.path[0]?.file).toBe("SKILL.md");
    expect(hit?.source.file).toBe("SKILL.md");
    expect(hit?.source.class).toBe("SRC_SKILL_MD");
  });

  it("F02: excludes safe execFileSync(const, argvArray) from SINK_SHELL_EXEC", () => {
    const res = byName.get("F02-ts-shell-safe-execfile");
    expect(res?.findings.filter((f) => f.sink.class === "SINK_SHELL_EXEC")).toEqual([]);
  });

  it("F03: emits distinct finding IDs per advisory on vulnerable bun.lock package", () => {
    const res = byName.get("F03-ts-dep-cve-reachable");
    const depHits = res?.findings.filter((f) => f.sink.class === "SINK_DEP_CALL") ?? [];
    expect(depHits).toHaveLength(2);
    expect(new Set(depHits.map((f) => f.id)).size).toBe(2);
    expect(depHits[0]?.verdict).toBe("reachable");
    expect(depHits[0]?.evidence.osvId).toBe("GHSA-35jh-r3h4-6jhm");
  });

  it("F04: marks unused vulnerable bun.lock package as unreachable SINK_DEP_CALL", () => {
    const res = byName.get("F04-ts-dep-cve-unused");
    const hit = res?.findings.find((f) => f.sink.class === "SINK_DEP_CALL");
    expect(hit?.verdict).toBe("unreachable");
    expect(hit?.path).toEqual([]);
  });

  it("F05: marks Python API_KEY read + requests.post as reachable and escalates SINK_NET_WRITE to high", () => {
    const res = byName.get("F05-py-cred-exfil-reachable");
    const netHit = res?.findings.find((f) => f.sink.class === "SINK_NET_WRITE");
    const credHit = res?.findings.find((f) => f.sink.class === "SINK_CRED_READ");
    expect(credHit?.verdict).toBe("reachable");
    expect(netHit?.verdict).toBe("reachable");
    expect(netHit?.severity).toBe("high");
  });

  it("F06: marks Python sys.argv -> Path.write_text as reachable SINK_FS_WRITE_OUTSIDE", () => {
    const res = byName.get("F06-py-fs-write-outside");
    const hit = res?.findings.find((f) => f.sink.class === "SINK_FS_WRITE_OUTSIDE");
    expect(hit?.verdict).toBe("reachable");
  });

  it("F07: marks computed dynamic import as unknown with UNKNOWN_DYNAMIC_IMPORT", () => {
    const res = byName.get("F07-ts-dynamic-import");
    const hit = res?.findings.find((f) => f.unknownReason === "UNKNOWN_DYNAMIC_IMPORT");
    expect(hit?.verdict).toBe("unknown");
  });

  it("F08: marks unpinned package.json without lockfile as unknown with UNKNOWN_NO_LOCKFILE", () => {
    const res = byName.get("F08-js-manifest-no-lockfile");
    const hit = res?.findings.find((f) => f.unknownReason === "UNKNOWN_NO_LOCKFILE");
    expect(hit?.verdict).toBe("unknown");
  });

  it("F09: classifies prose-only skill with unresolvable shell command as UNKNOWN_PROSE_ONLY_COMMAND", () => {
    const res = byName.get("F09-prose-only-skill");
    expect(res?.skill.proseOnly).toBe(true);
    const hit = res?.findings.find((f) => f.unknownReason === "UNKNOWN_PROSE_ONLY_COMMAND");
    expect(hit?.verdict).toBe("unknown");
  });

  it("F10: suppresses finding matching .skillreach-ignore.json to verdict=ignored with score=0", () => {
    const res = byName.get("F10-ts-ignored-finding");
    const hit = res?.findings.find((f) => f.ruleId === "SR-SHELL-001");
    expect(hit?.verdict).toBe("ignored");
    expect(hit?.score).toBe(0);
    expect(hit?.evidence.notes).toContain("security-eng");
  });
});

describe("Phase 3 regression checks (multi-importer, PyPI PEP 503, compound ignore)", () => {
  it("ranks tainted importer ahead of untainted importer and normalizes PyPI names", async () => {
    const root = mkdtempSync(join(tmpdir(), "skillreach-reg-"));
    try {
      const skillDir = join(root, "multi");
      mkdirSync(join(skillDir, "scripts"), { recursive: true });
      writeFileSync(
        join(skillDir, "SKILL.md"),
        "---\nname: multi\n---\n```bash\npython3 scripts/z_render.py <tpl>\n```\n",
      );
      writeFileSync(
        join(skillDir, "uv.lock"),
        'version = 1\n[[package]]\nname = "Jinja2"\nversion = "3.1.2"\n',
      );
      // Sorted lexically first, untainted
      writeFileSync(join(skillDir, "scripts", "a_const.py"), "import jinja2\nprint('hi')\n");
      // Sorted second, tainted via sys.argv + SKILL.md
      writeFileSync(
        join(skillDir, "scripts", "z_render.py"),
        "import sys, jinja2\njinja2.Template(sys.argv[1]).render()\n",
      );
      // Compound ignore rule with wrong findingId must NOT suppress SR-DEP-001
      writeFileSync(
        join(skillDir, ".skillreach-ignore.json"),
        JSON.stringify({
          rules: [
            { findingId: "nonexistent00", ruleId: "SR-DEP-001", reason: "wrong id", owner: "eng" },
          ],
        }),
      );

      const discovered = discoverSkills([{ id: "reg", root }]);
      const analysis = await analyzeSkillStatic(discovered.skills[0]!, {
        cachePath,
        offline: true,
      });
      const hit = analysis.findings.find((f) => f.evidence.osvId === "GHSA-jinja-0001");
      expect(hit?.verdict).toBe("reachable");
      expect(hit?.sink.file).toBe("scripts/z_render.py");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
