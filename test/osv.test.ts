import { afterEach, describe, expect, it } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  depKey,
  lookupOsvVulnerabilities,
  normalizeOsvSeverity,
  scoreCvss3Vector,
} from "../src/osv";
import type { LockfileDep } from "../src/types";

const tempDirs: string[] = [];
function makeTmp(): string {
  const dir = mkdtempSync(join(tmpdir(), "skillreach-osv-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

describe("OSV lookup & offline cache", () => {
  const sampleDep: LockfileDep = {
    ecosystem: "npm",
    name: "lodash",
    version: "4.17.20",
    sourceFile: "bun.lock",
  };

  it("reads fresh cache hits with zero network calls", async () => {
    const cachePath = join(makeTmp(), "osv-cache.json");
    writeFileSync(
      cachePath,
      JSON.stringify({
        schemaVersion: 1,
        entries: {
          [depKey(sampleDep)]: {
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
    const res = await lookupOsvVulnerabilities([sampleDep], {
      cachePath,
      offline: true,
      fetchImpl: async () => {
        fetchCalls++;
        return new Response("{}", { status: 200 });
      },
    });

    expect(fetchCalls).toBe(0);
    expect(res.cacheHits).toBe(1);
    expect(res.unavailableKeys).toEqual([]);
    expect(res.vulnerabilities.get(depKey(sampleDep))?.[0]?.id).toBe("GHSA-35jh-r3h4-6jhm");
  });

  it("reports unavailableKeys on cache miss in offline mode without touching the network", async () => {
    const cachePath = join(makeTmp(), "osv-cache.json");
    let fetchCalls = 0;
    const res = await lookupOsvVulnerabilities([sampleDep], {
      cachePath,
      offline: true,
      fetchImpl: async () => {
        fetchCalls++;
        return new Response("{}", { status: 200 });
      },
    });

    expect(fetchCalls).toBe(0);
    expect(res.unavailableKeys).toEqual([depKey(sampleDep)]);
    expect(res.unavailable[0]?.reason).toBe("offline");
  });

  it("preserves advisories even when /v1/vulns returns a different canonical ID", async () => {
    const cachePath = join(makeTmp(), "osv-cache.json");
    const fakeFetch = async (input: string | URL | Request) => {
      const url = String(input);
      if (url.endsWith("/v1/querybatch")) {
        return new Response(
          JSON.stringify({ results: [{ vulns: [{ id: "PYSEC-2026-001" }] }] }),
          { status: 200 },
        );
      }
      return new Response(
        JSON.stringify({
          id: "GHSA-canonical-0001",
          aliases: ["CVE-2026-0001"],
          summary: "Canonical ID differs from requested batch ID",
          severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }],
        }),
        { status: 200 },
      );
    };

    const res = await lookupOsvVulnerabilities([sampleDep], {
      cachePath,
      offline: false,
      fetchImpl: fakeFetch,
    });

    const vulns = res.vulnerabilities.get(depKey(sampleDep));
    expect(vulns).toHaveLength(1);
    expect(vulns?.[0]?.id).toBe("GHSA-canonical-0001");
    expect(vulns?.[0]?.severity).toBe("critical");
  });

  it("does not poison cache on transient /v1/vulns 500 failure or truncated querybatch response", async () => {
    const cachePath = join(makeTmp(), "osv-cache.json");

    const failDetail = await lookupOsvVulnerabilities([sampleDep], {
      cachePath,
      offline: false,
      fetchImpl: async (input) => {
        if (String(input).endsWith("/v1/querybatch")) {
          return new Response(
            JSON.stringify({ results: [{ vulns: [{ id: "GHSA-fail-1" }] }] }),
            { status: 200 },
          );
        }
        return new Response("Internal error", { status: 500 });
      },
    });
    expect(failDetail.unavailable[0]?.reason).toBe("detail_failed");
    expect(failDetail.vulnerabilities.size).toBe(0);

    const truncatedBatch = await lookupOsvVulnerabilities([sampleDep], {
      cachePath,
      offline: false,
      fetchImpl: async () => new Response(JSON.stringify({ results: [] }), { status: 200 }),
    });
    expect(truncatedBatch.unavailable[0]?.reason).toBe("malformed_response");
  });

  it("recovers safely from corrupt or array-shaped cache files and expired TTL", async () => {
    const cachePath = join(makeTmp(), "osv-cache.json");
    writeFileSync(cachePath, JSON.stringify({ schemaVersion: 1, entries: ["not-a-map"] }));

    const res = await lookupOsvVulnerabilities([sampleDep], {
      cachePath,
      offline: true,
    });
    expect(res.unavailableKeys).toEqual([depKey(sampleDep)]);

    // Write valid but expired cache entry
    writeFileSync(
      cachePath,
      JSON.stringify({
        schemaVersion: 1,
        entries: {
          [depKey(sampleDep)]: {
            fetchedAt: "2020-01-01T00:00:00.000Z",
            vulns: [],
          },
        },
      }),
    );
    const expired = await lookupOsvVulnerabilities([sampleDep], {
      cachePath,
      offline: true,
      ttlMs: 1000,
    });
    expect(expired.cacheHits).toBe(0);
    expect(expired.unavailableKeys).toEqual([depKey(sampleDep)]);
  });

  it("computes CVSS v3.1 vector scores and normalizes database_specific severity", () => {
    expect(scoreCvss3Vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")).toBe(9.8);
    expect(
      normalizeOsvSeverity({
        severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }],
      }),
    ).toBe("critical");
    expect(normalizeOsvSeverity({ database_specific: { severity: "MODERATE" } })).toBe("medium");
    expect(normalizeOsvSeverity({})).toBe("medium");
  });

  it("persists cache atomically on successful batch fetch", async () => {
    const cachePath = join(makeTmp(), "osv-cache.json");
    const res = await lookupOsvVulnerabilities([sampleDep], {
      cachePath,
      offline: false,
      fetchImpl: async (input) => {
        if (String(input).endsWith("/v1/querybatch")) {
          return new Response(
            JSON.stringify({ results: [{ vulns: [{ id: "GHSA-ok-1" }] }] }),
            { status: 200 },
          );
        }
        return new Response(
          JSON.stringify({
            id: "GHSA-ok-1",
            aliases: ["CVE-2026-1000"],
            summary: "OK",
            database_specific: { severity: "HIGH" },
          }),
          { status: 200 },
        );
      },
    });
    expect(res.networkQueries).toBe(1);
    const disk = JSON.parse(readFileSync(cachePath, "utf-8")) as {
      entries: Record<string, { vulns: Array<{ id: string }> }>;
    };
    expect(disk.entries[depKey(sampleDep)]?.vulns[0]?.id).toBe("GHSA-ok-1");
  });
});
