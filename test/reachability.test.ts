import { describe, expect, it } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildSkillCallGraph } from "../src/call-graph";
import { evaluateSkillReachability } from "../src/reachability";
import { discoverSkills } from "../src/skill-discovery";
import { parseSkillMd } from "../src/skill-md";
import { analyzeSkillStatic } from "../src/static-core";
import type { LockfileDep, OsvVulnerability } from "../src/types";

const LODASH_DEP: LockfileDep = {
  ecosystem: "npm",
  name: "lodash",
  version: "4.17.20",
  sourceFile: "bun.lock",
};

const LODASH_VULN: OsvVulnerability = {
  id: "GHSA-35jh-r3h4-6jhm",
  aliases: ["CVE-2021-23337"],
  summary: "Command injection in lodash template",
  severity: "high",
};

describe("evaluateSkillReachability (Phase 4 interprocedural engine)", () => {
  it("traces cross-file TS taint from SKILL.md -> entry.ts -> helper.ts -> execSync", () => {
    const scripts = [
      {
        file: "Tools/entry.ts",
        language: "ts" as const,
        content: [
          'import { runHelper } from "./helper";',
          "const target = process.argv[2] ?? '';",
          "runHelper(target);",
        ].join("\n"),
      },
      {
        file: "Tools/helper.ts",
        language: "ts" as const,
        content: [
          'import { execSync } from "node:child_process";',
          "export function runHelper(cmd: string) {",
          "  const full = `echo ${cmd}`;",
          "  execSync(full);",
          "}",
        ].join("\n"),
      },
    ];
    const skillMd = parseSkillMd("```bash\nbun Tools/entry.ts <arg>\n```", [
      "Tools/entry.ts",
      "Tools/helper.ts",
    ]);
    const graph = buildSkillCallGraph(scripts);
    const result = evaluateSkillReachability({ graph, skillMd, vulnerableDeps: [] });

    const hit = result.sinks.find((s) => s.sink.sinkClass === "SINK_SHELL_EXEC");
    expect(hit?.outcome.verdict).toBe("reachable");
    if (hit?.outcome.verdict === "reachable") {
      expect(hit.outcome.sourceClass).toBe("SRC_SKILL_MD");
      expect(hit.outcome.path[0]?.file).toBe("SKILL.md");
      expect(hit.outcome.path[hit.outcome.path.length - 1]?.file).toBe("Tools/helper.ts");
    }
  });

  it("propagates context-sensitive helper returns without leaking taint across clean calls (P0 #4 & P1 #6)", () => {
    const scripts = [
      {
        file: "Tools/ctx.ts",
        language: "ts" as const,
        content: [
          'import { execSync } from "node:child_process";',
          "function id(x: string) { return x; }",
          'function alwaysSafe(_x: string) { return "git status"; }',
          "function readInput() { return process.argv[2] ?? ''; }",
          "function runCmd(c: string) { execSync(c); }",
          "const u = process.argv[2] ?? '';",
          "const t = id(u);",
          'const clean = id("git status");',
          "const safe = alwaysSafe(u);",
          "execSync(clean);",
          "execSync(safe);",
          "runCmd(readInput());",
          "execSync(t);",
        ].join("\n"),
      },
    ];
    const graph = buildSkillCallGraph(scripts);
    const res = evaluateSkillReachability({
      graph,
      skillMd: parseSkillMd("", ["Tools/ctx.ts"]),
      vulnerableDeps: [],
    });

    const byLine = new Map(res.sinks.map((s) => [s.sink.line, s]));
    // Line 10: execSync(id("git status")) MUST be unreachable (no taint leak from line 7!)
    expect(byLine.get(10)?.outcome.verdict).toBe("unreachable");
    // Line 11: execSync(alwaysSafe(u)) MUST be unreachable (constant return!)
    expect(byLine.get(11)?.outcome.verdict).toBe("unreachable");
    // Line 5 (called via runCmd(readInput())): reachable with source hop FIRST (never call before source!)
    const viaRead = byLine.get(5);
    expect(viaRead?.outcome.verdict).toBe("reachable");
    if (viaRead?.outcome.verdict === "reachable") {
      expect(viaRead.outcome.path[0]?.kind).toBe("source");
    }
    // Line 13: execSync(id(u)) reachable with id call & return in path
    const viaId = byLine.get(13);
    expect(viaId?.outcome.verdict).toBe("reachable");
    if (viaId?.outcome.verdict === "reachable") {
      expect(viaId.outcome.path.some((h) => h.kind === "return")).toBe(true);
    }
  });

  it("propagates receiver taint on method calls (res.text(), arg.trim()) and SKILL.md into main() (P0 #2 & P1 #7)", () => {
    const scripts = [
      {
        file: "Tools/cli.ts",
        language: "ts" as const,
        content: [
          'import { execSync } from "node:child_process";',
          "async function main() {",
          '  const arg = (process.argv[2] ?? "").trim();',
          "  execSync(arg);",
          '  const res = await fetch("https://example.invalid");',
          "  const body = await res.text();",
          "  execSync(body);",
          "}",
          "main();",
        ].join("\n"),
      },
    ];
    const skillMd = parseSkillMd("```bash\nbun Tools/cli.ts <arg>\n```", ["Tools/cli.ts"]);
    const graph = buildSkillCallGraph(scripts);
    const res = evaluateSkillReachability({ graph, skillMd, vulnerableDeps: [] });

    const execHits = res.sinks.filter((s) => s.sink.sinkClass === "SINK_SHELL_EXEC");
    expect(execHits).toHaveLength(2);
    expect(execHits[0]?.outcome.verdict).toBe("reachable");
    if (execHits[0]?.outcome.verdict === "reachable") {
      expect(execHits[0].outcome.sourceClass).toBe("SRC_SKILL_MD");
      expect(execHits[0].outcome.path[0]?.file).toBe("SKILL.md");
    }
    expect(execHits[1]?.outcome.verdict).toBe("reachable");
    if (execHits[1]?.outcome.verdict === "reachable") {
      expect(execHits[1].outcome.sourceClass).toBe("SRC_FETCHED");
    }
  });

  it("marks side-effect vulnerable dep import reachable and literal-only dep call unreachable", () => {
    const sideEffectGraph = buildSkillCallGraph([
      { file: "Tools/se.ts", language: "ts", content: 'import "lodash";\n' },
    ]);
    const seRes = evaluateSkillReachability({
      graph: sideEffectGraph,
      skillMd: parseSkillMd("```bash\nbun Tools/se.ts\n```", ["Tools/se.ts"]),
      vulnerableDeps: [{ dep: LODASH_DEP, vulns: [LODASH_VULN] }],
    });
    expect(seRes.depVulns[0]?.outcome.verdict).toBe("reachable");

    const literalOnlyGraph = buildSkillCallGraph([
      {
        file: "Tools/safe.ts",
        language: "ts",
        content: [
          'import { template } from "lodash";',
          "const raw = process.argv[2] ?? '';",
          "console.log(raw);",
          'const compiled = template("hello <%= name %>");',
          'console.log(compiled({ name: "world" }));',
        ].join("\n"),
      },
    ]);
    const safeRes = evaluateSkillReachability({
      graph: literalOnlyGraph,
      skillMd: parseSkillMd("```bash\nbun Tools/safe.ts <arg>\n```", ["Tools/safe.ts"]),
      vulnerableDeps: [{ dep: LODASH_DEP, vulns: [LODASH_VULN] }],
    });
    expect(safeRes.depVulns[0]?.outcome.verdict).toBe("unreachable");
  });

  it("emits shortest path, does not spuriously truncate on recursive cycles, and surfaces maxNodes in static-core (P1 #5 & P2 #9)", async () => {
    const cycleGraph = buildSkillCallGraph([
      {
        file: "Tools/cycle.ts",
        language: "ts",
        content: [
          'import { execSync } from "node:child_process";',
          "function a(x: string) { b(x); }",
          "function b(x: string) { a(x); }",
          "function dead(y: string) { execSync(y); }",
          "const u = process.argv[2] ?? '';",
          "a(u);",
        ].join("\n"),
      },
    ]);
    const cycleRes = evaluateSkillReachability({
      graph: cycleGraph,
      skillMd: parseSkillMd("", ["Tools/cycle.ts"]),
      vulnerableDeps: [],
      maxDepth: 2,
    });
    // Cycle must NOT spuriously set depthTruncated and flip dead() to UNKNOWN_CALLGRAPH_TRUNCATED
    expect(cycleRes.truncated).toBe(false);
    expect(cycleRes.sinks[0]?.outcome.verdict).toBe("unreachable");

    // Verify maxNodes truncation emits standalone UNKNOWN_CALLGRAPH_TRUNCATED through analyzeSkillStatic
    const tmp = mkdtempSync(join(tmpdir(), "skillreach-trunc-"));
    try {
      const skillDir = join(tmp, "big");
      mkdirSync(join(skillDir, "Tools"), { recursive: true });
      writeFileSync(join(skillDir, "SKILL.md"), "# Big\n```bash\nbun Tools/a.ts\n```\n");
      writeFileSync(
        join(skillDir, "Tools", "a.ts"),
        "function f1() {}\nfunction f2() {}\nfunction f3() {}\n",
      );
      const discovered = discoverSkills([{ id: "t", root: tmp }]);
      const analysis = await analyzeSkillStatic(discovered.skills[0]!, {
        offline: true,
        maxGraphNodes: 2,
      });
      expect(
        analysis.findings.some((f) => f.unknownReason === "UNKNOWN_CALLGRAPH_TRUNCATED"),
      ).toBe(true);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("keeps Shell local ALL_CAPS var tainted as SRC_SKILL_MD (not shadowed by SRC_ENV) and tracks read target (P2 #11)", () => {
    const graph = buildSkillCallGraph([
      {
        file: "scripts/run.sh",
        language: "shell",
        content: [
          "#!/usr/bin/env bash",
          'CMD="$1"',
          'eval "$CMD"',
          "read -r target",
          'eval "$target"',
        ].join("\n"),
      },
    ]);
    const skillMd = parseSkillMd("```bash\nbash scripts/run.sh <arg>\n```", ["scripts/run.sh"]);
    const res = evaluateSkillReachability({ graph, skillMd, vulnerableDeps: [] });
    const hits = res.sinks.filter((s) => s.sink.sinkClass === "SINK_SHELL_EXEC");
    expect(hits).toHaveLength(2);
    expect(hits[0]?.outcome.verdict).toBe("reachable");
    if (hits[0]?.outcome.verdict === "reachable") {
      expect(hits[0].outcome.sourceClass).toBe("SRC_SKILL_MD");
      expect(hits[0].hasUntrustedArgOrFetch).toBe(true);
    }
    expect(hits[1]?.outcome.verdict).toBe("reachable");
  });
});
