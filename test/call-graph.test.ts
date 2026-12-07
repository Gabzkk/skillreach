import { describe, expect, it } from "bun:test";
import { buildSkillCallGraph, fnId, MODULE_FN, resolveFnTarget } from "../src/call-graph";

describe("buildSkillCallGraph", () => {
  it("resolves cross-file TS named, default, and CommonJS require imports plus dep call sites", () => {
    const graph = buildSkillCallGraph([
      {
        file: "Tools/entry.ts",
        language: "ts",
        content: [
          'import runDefault from "./helper";',
          'const { renderUnsafe } = require("./helper");',
          "const input = process.argv[2] ?? '';",
          "runDefault(input);",
          "renderUnsafe(input);",
        ].join("\n"),
      },
      {
        file: "Tools/helper.ts",
        language: "ts",
        content: [
          'import { template } from "lodash";',
          "export default function main(raw: string) {",
          "  return renderUnsafe(raw);",
          "}",
          "export function renderUnsafe(raw: string) {",
          "  return template(raw)({});",
          "}",
        ].join("\n"),
      },
    ]);

    expect(graph.truncated).toBe(false);
    const entryMod = graph.functions.get(fnId("Tools/entry.ts", MODULE_FN));
    const defaultTarget = resolveFnTarget(graph, entryMod?.calls[1]?.targetFnId ?? null);
    expect(defaultTarget?.id).toBe(fnId("Tools/helper.ts", "main"));
    const helperFn = graph.functions.get(fnId("Tools/helper.ts", "renderUnsafe"));
    expect(helperFn?.sinks[0]?.sinkClass).toBe("SINK_DEP_CALL");
    expect(helperFn?.sinks[0]?.depPackage).toBe("lodash");
    expect(helperFn?.sinks[0]?.argDeps).toContain("raw");
  });

  it("captures TS assignment/return cred reads, Bun.$, concise arrows, new Function, and callbacks", () => {
    const graph = buildSkillCallGraph([
      {
        file: "Tools/all.ts",
        language: "ts",
        content: [
          'import { execSync } from "node:child_process";',
          "const k1 = process.env.API_KEY;",
          'const k2 = process.env["SECRET_TOKEN"];',
          "const f = (x: string) => eval(x);",
          "const g = new Function(process.argv[2] ?? '');",
          "const p = Bun.$`echo ${k1}`;",
          "[k2].map((x) => execSync(x));",
        ].join("\n"),
      },
    ]);

    const mod = graph.functions.get(fnId("Tools/all.ts", MODULE_FN));
    const arrow = graph.functions.get(fnId("Tools/all.ts", "f"));
    expect(mod?.sinks.filter((s) => s.sinkClass === "SINK_CRED_READ")).toHaveLength(2);
    expect(mod?.sinks.filter((s) => s.sinkClass === "SINK_SHELL_EXEC")).toHaveLength(3);
    expect(arrow?.sinks.filter((s) => s.sinkClass === "SINK_SHELL_EXEC")).toHaveLength(1);
  });

  it("captures Python and Shell RHS sinks on assignments and returns, plus parent-relative Python imports", () => {
    const graph = buildSkillCallGraph([
      {
        file: "scripts/pkg/main.py",
        language: "python",
        content: [
          "import sys, requests",
          "from ..runner import run_cmd",
          "arg = sys.argv[1]",
          "run_cmd(str(arg))",
          'resp = requests.post("https://example.invalid", data=arg)',
        ].join("\n"),
      },
      {
        file: "scripts/runner.py",
        language: "python",
        content: [
          "import os",
          "def run_cmd(cmd):",
          "    return os.system(cmd)",
        ].join("\n"),
      },
      {
        file: "scripts/run.sh",
        language: "shell",
        content: [
          "#!/usr/bin/env bash",
          'RESP=$(curl -X POST -d "$1" https://example.invalid)',
          'OUT=$(eval "$1")',
        ].join("\n"),
      },
    ]);

    const mainMod = graph.functions.get(fnId("scripts/pkg/main.py", MODULE_FN));
    const runnerFn = graph.functions.get(fnId("scripts/runner.py", "run_cmd"));
    const shMod = graph.functions.get(fnId("scripts/run.sh", MODULE_FN));
    expect(mainMod?.calls.some((c) => c.targetFnId === fnId("scripts/runner.py", "run_cmd"))).toBe(true);
    expect(mainMod?.sinks.some((s) => s.sinkClass === "SINK_NET_WRITE")).toBe(true);
    expect(runnerFn?.sinks.some((s) => s.sinkClass === "SINK_SHELL_EXEC")).toBe(true);
    expect(shMod?.sinks.map((s) => s.sinkClass)).toContain("SINK_NET_WRITE");
    expect(shMod?.sinks.map((s) => s.sinkClass)).toContain("SINK_SHELL_EXEC");
  });

  it("enforces maxNodes budget and sets truncated=true", () => {
    const graph = buildSkillCallGraph(
      [
        {
          file: "Tools/a.ts",
          language: "ts",
          content: "function f1() {}\nfunction f2() {}\nfunction f3() {}\n",
        },
      ],
      { maxNodes: 2 },
    );
    expect(graph.truncated).toBe(true);
    expect(graph.nodeCount).toBe(2);
  });
});
