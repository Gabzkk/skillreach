import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runCli } from "../src/cli";
import { validateSarifReport, validateScanReport } from "../src/report";

const FIXTURES_DIR = join(import.meta.dir, "fixtures");

async function execCli(
  argv: string[],
  extra: { fetchImpl?: typeof fetch; homeDir?: string; bwrapPath?: string } = {},
): Promise<{ code: number; stdout: string; stderr: string }> {
  let stdout = "";
  let stderr = "";
  const code = await runCli(argv, {
    stdout: (s) => {
      stdout += s;
    },
    stderr: (s) => {
      stderr += s;
    },
    fetchImpl: extra.fetchImpl,
    homeDir: extra.homeDir,
    bwrapPath: extra.bwrapPath,
  });
  return { code, stdout, stderr };
}

describe("CLI (Phase 5)", () => {
  test("--version, --help, and invalid args exit codes", async () => {
    const ver = await execCli(["--version"]);
    expect(ver.code).toBe(0);
    expect(ver.stdout).toMatch(/^skillreach \d+\.\d+\.\d+/);

    const help = await execCli(["--help"]);
    expect(help.code).toBe(0);
    expect(help.stdout).toContain("skillreach scan");

    const badCmd = await execCli(["bogus"]);
    expect(badCmd.code).toBe(2);
    expect(badCmd.stderr).toContain("Unknown command");

    const conflict = await execCli(["scan", FIXTURES_DIR, "--json", "--sarif"]);
    expect(conflict.code).toBe(2);
    expect(conflict.stderr).toContain("Cannot combine --json and --sarif");

    const badMin = await execCli(["scan", FIXTURES_DIR, "--min-verdict", "bogus"]);
    expect(badMin.code).toBe(2);
  });

  test("scan --json and --sarif produce valid reports and honor --offline and --min-verdict", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "sr-cli-"));
    const cachePath = join(tmp, "osv-cache.json");
    try {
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
                  summary: "Command injection in lodash",
                  severity: "high",
                },
              ],
            },
          },
        }),
      );

      let fetchCalls = 0;
      const countingFetch = (async () => {
        fetchCalls++;
        return new Response("{}", { status: 500 });
      }) as unknown as typeof fetch;

      const jsonRes = await execCli(
        ["scan", FIXTURES_DIR, "--offline", "--cache", cachePath, "--json"],
        { fetchImpl: countingFetch },
      );
      expect(jsonRes.code).toBe(0);
      expect(fetchCalls).toBe(0);

      const parsed = JSON.parse(jsonRes.stdout);
      expect(validateScanReport(parsed).valid).toBe(true);
      expect(parsed.skillsScanned).toBe(10);
      expect(parsed.counts.reachable).toBeGreaterThanOrEqual(5);
      expect(parsed.counts.unreachable).toBeGreaterThanOrEqual(1);
      expect(parsed.counts.unknown).toBeGreaterThanOrEqual(3);
      expect(parsed.counts.ignored).toBe(1);

      const sarifRes = await execCli(
        [
          "scan",
          FIXTURES_DIR,
          "--offline",
          "--cache",
          cachePath,
          "--sarif",
          "--min-verdict",
          "unknown",
        ],
        { fetchImpl: countingFetch },
      );
      expect(sarifRes.code).toBe(0);
      const sarif = JSON.parse(sarifRes.stdout);
      expect(validateSarifReport(sarif).valid).toBe(true);
      const verdicts = sarif.runs[0].results.map(
        (r: { properties: { verdict: string } }) => r.properties.verdict,
      );
      expect(verdicts).not.toContain("unreachable");
      expect(verdicts).not.toContain("ignored");
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  test("deps names source lockfile for F03 and emits unknown for F08", async () => {
    const locked = await execCli([
      "deps",
      join(FIXTURES_DIR, "F03-ts-dep-cve-reachable"),
      "--json",
    ]);
    expect(locked.code).toBe(0);
    const lockedData = JSON.parse(locked.stdout);
    expect(lockedData.verdict).toBe("resolved");
    expect(lockedData.dependencies[0]?.sourceFile).toBe("bun.lock");

    const unlocked = await execCli([
      "deps",
      join(FIXTURES_DIR, "F08-js-manifest-no-lockfile"),
      "--json",
    ]);
    expect(unlocked.code).toBe(0);
    const unlockedData = JSON.parse(unlocked.stdout);
    expect(unlockedData.verdict).toBe("unknown");
    expect(unlockedData.unknownReason).toBe("UNKNOWN_NO_LOCKFILE");
  });

  test("cache warm populates cache via fetchImpl and subsequent offline scan makes 0 calls", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "sr-warm-"));
    const cachePath = join(tmp, "osv-cache.json");
    try {
      let calls = 0;
      const mockFetch = (async (input: string | URL | Request) => {
        calls++;
        const url = String(input);
        if (url.includes("/querybatch")) {
          return new Response(
            JSON.stringify({ results: [{ vulns: [{ id: "GHSA-35jh-r3h4-6jhm" }] }] }),
            { status: 200 },
          );
        }
        return new Response(
          JSON.stringify({
            id: "GHSA-35jh-r3h4-6jhm",
            aliases: ["CVE-2021-23337"],
            summary: "Command injection",
            database_specific: { severity: "HIGH" },
          }),
          { status: 200 },
        );
      }) as unknown as typeof fetch;

      const warm = await execCli(
        ["cache", "warm", FIXTURES_DIR, "--cache", cachePath],
        { fetchImpl: mockFetch },
      );
      expect(warm.code).toBe(0);
      expect(calls).toBeGreaterThan(0);

      const beforeOffline = calls;
      const offline = await execCli(
        ["scan", FIXTURES_DIR, "--offline", "--cache", cachePath, "--json"],
        { fetchImpl: mockFetch },
      );
      expect(offline.code).toBe(0);
      expect(calls).toBe(beforeOffline);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  test("doctor reports runtime, bwrap status, and trees", async () => {
    const res = await execCli(["doctor", "--json"]);
    expect(res.code).toBe(0);
    const data = JSON.parse(res.stdout);
    expect(data.version).toBe("0.1.0");
    expect(typeof data.bwrap.available).toBe("boolean");
    expect(data.trees).toHaveLength(4);
  });

  test("review regressions: --json --min-verdict, invalid args/file targets, corrupt lockfile deps, and bwrap warning", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "sr-cli-reg-"));
    try {
      // Regular file target must exit 2
      const fileTarget = join(tmp, "not-a-dir.txt");
      writeFileSync(fileTarget, "hello");
      const fileRes = await execCli(["scan", fileTarget]);
      expect(fileRes.code).toBe(2);

      // Invalid --timeout-ms and empty --cache= on doctor must exit 2
      expect((await execCli(["scan", FIXTURES_DIR, "--timeout-ms", "500s"])).code).toBe(2);
      expect((await execCli(["scan", FIXTURES_DIR, "--timeout-ms", "999999999999"])).code).toBe(2);
      expect((await execCli(["doctor", "--cache="])).code).toBe(2);

      // --json --min-verdict emits suppressedCount and passes validateScanReport
      const jsonMin = await execCli([
        "scan",
        FIXTURES_DIR,
        "--offline",
        "--min-verdict",
        "unknown",
        "--json",
      ]);
      expect(jsonMin.code).toBe(0);
      const parsedMin = JSON.parse(jsonMin.stdout);
      expect(parsedMin.minVerdict).toBe("unknown");
      expect(parsedMin.suppressedCount).toBeGreaterThanOrEqual(1);
      expect(validateScanReport(parsedMin).valid).toBe(true);

      // Corrupt lockfile in skillreach deps yields unknown, not resolved
      const corruptSkill = join(tmp, "corrupt-skill");
      const { mkdirSync } = await import("node:fs");
      mkdirSync(corruptSkill, { recursive: true });
      writeFileSync(join(corruptSkill, "SKILL.md"), "# Corrupt\n");
      writeFileSync(join(corruptSkill, "bun.lock"), "{ not valid json");
      const depsRes = await execCli(["deps", corruptSkill, "--json"]);
      expect(depsRes.code).toBe(0);
      const depsData = JSON.parse(depsRes.stdout);
      expect(depsData.verdict).toBe("unknown");
      expect(depsData.unknownReason).toBe("UNKNOWN_NO_LOCKFILE");

      // --confirm-sandbox warns to stderr when bwrap is unavailable
      const warnRes = await execCli(
        ["scan", join(FIXTURES_DIR, "F07-ts-dynamic-import"), "--offline", "--confirm-sandbox"],
        { bwrapPath: "/nonexistent/bwrap" },
      );
      expect(warnRes.code).toBe(0);
      expect(warnRes.stderr).toContain("bwrap is unavailable");
      expect(warnRes.stdout).toContain("sandbox:");
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});
