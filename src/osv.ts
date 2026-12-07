import { randomUUID } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import type {
  LockfileDep,
  OsvLookupResult,
  OsvUnavailableItem,
  OsvVulnerability,
  Severity,
} from "./types";
import { isPlainRecord } from "./utils";

const OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch";
const OSV_VULN_URL = "https://api.osv.dev/v1/vulns";
const DEFAULT_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const BATCH_SIZE = 200;
const DETAIL_CONCURRENCY = 8;
const REQUEST_TIMEOUT_MS = 10_000;

interface CacheEntry {
  fetchedAt: string;
  vulns: OsvVulnerability[];
}

interface OsvCacheFile {
  schemaVersion: 1;
  entries: Record<string, CacheEntry>;
}

export type FetchLike = (
  input: string | URL | Request,
  init?: RequestInit,
) => Promise<Response>;

export interface OsvLookupOptions {
  cachePath?: string;
  ttlMs?: number;
  offline?: boolean;
  fetchImpl?: FetchLike;
}

export function defaultOsvCachePath(): string {
  return join(homedir(), ".cache", "skillreach", "osv-cache.json");
}

export function depKey(dep: Pick<LockfileDep, "ecosystem" | "name" | "version">): string {
  return `${dep.ecosystem}:${dep.name}@${dep.version}`;
}

function severityFromCvssScore(score: number): Severity {
  if (score >= 9.0) return "critical";
  if (score >= 7.0) return "high";
  if (score >= 4.0) return "medium";
  return "low";
}

/** Computes CVSS v3.0/v3.1 base score per FIRST.org specification. */
export function scoreCvss3Vector(vector: string): number | null {
  if (!/^CVSS:3\.[01]\//.test(vector)) return null;
  const metrics = new Map<string, string>();
  for (const part of vector.split("/").slice(1)) {
    const [k, v] = part.split(":");
    if (k && v) metrics.set(k, v);
  }
  const avMap: Record<string, number> = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
  const acMap: Record<string, number> = { L: 0.77, H: 0.44 };
  const uiMap: Record<string, number> = { N: 0.85, R: 0.62 };
  const ciaMap: Record<string, number> = { N: 0.0, L: 0.22, H: 0.56 };

  const scope = metrics.get("S");
  if (scope !== "U" && scope !== "C") return null;
  const prMap: Record<string, number> =
    scope === "C" ? { N: 0.85, L: 0.68, H: 0.5 } : { N: 0.85, L: 0.62, H: 0.27 };

  const av = avMap[metrics.get("AV") ?? ""];
  const ac = acMap[metrics.get("AC") ?? ""];
  const pr = prMap[metrics.get("PR") ?? ""];
  const ui = uiMap[metrics.get("UI") ?? ""];
  const c = ciaMap[metrics.get("C") ?? ""];
  const i = ciaMap[metrics.get("I") ?? ""];
  const a = ciaMap[metrics.get("A") ?? ""];
  if (
    av === undefined ||
    ac === undefined ||
    pr === undefined ||
    ui === undefined ||
    c === undefined ||
    i === undefined ||
    a === undefined
  ) {
    return null;
  }

  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact =
    scope === "U"
      ? 6.42 * iss
      : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
  if (impact <= 0) return 0;

  const exploitability = 8.22 * av * ac * pr * ui;
  const raw =
    scope === "U"
      ? Math.min(impact + exploitability, 10)
      : Math.min(1.08 * (impact + exploitability), 10);
  return Math.ceil(raw * 10 - 1e-9) / 10;
}

export function normalizeOsvSeverity(raw: {
  database_specific?: { severity?: unknown };
  severity?: Array<{ type?: string; score?: string }>;
}): Severity {
  const dbSev =
    typeof raw.database_specific?.severity === "string"
      ? raw.database_specific.severity.toUpperCase()
      : "";
  if (dbSev === "CRITICAL") return "critical";
  if (dbSev === "HIGH") return "high";
  if (dbSev === "MODERATE" || dbSev === "MEDIUM") return "medium";
  if (dbSev === "LOW") return "low";

  let maxScore: number | null = null;
  for (const s of raw.severity ?? []) {
    const rawScore = s.score ?? "";
    let parsed: number | null = null;
    if (/^\d+(\.\d+)?$/.test(rawScore)) {
      parsed = Number.parseFloat(rawScore);
    } else if (rawScore.startsWith("CVSS:3.")) {
      parsed = scoreCvss3Vector(rawScore);
    }
    if (parsed !== null && (maxScore === null || parsed > maxScore)) {
      maxScore = parsed;
    }
  }
  if (maxScore !== null) return severityFromCvssScore(maxScore);

  return "medium";
}

function isValidVuln(value: unknown): value is OsvVulnerability {
  if (!isPlainRecord(value)) return false;
  return (
    typeof value.id === "string" &&
    Array.isArray(value.aliases) &&
    typeof value.summary === "string" &&
    typeof value.severity === "string"
  );
}

function loadCache(cachePath: string): OsvCacheFile {
  if (!existsSync(cachePath)) return { schemaVersion: 1, entries: {} };
  try {
    const parsed: unknown = JSON.parse(readFileSync(cachePath, "utf-8"));
    if (
      !isPlainRecord(parsed) ||
      parsed.schemaVersion !== 1 ||
      !isPlainRecord(parsed.entries)
    ) {
      return { schemaVersion: 1, entries: {} };
    }
    const entries: Record<string, CacheEntry> = {};
    for (const [k, v] of Object.entries(parsed.entries)) {
      if (
        isPlainRecord(v) &&
        typeof v.fetchedAt === "string" &&
        Array.isArray(v.vulns) &&
        v.vulns.every(isValidVuln)
      ) {
        entries[k] = { fetchedAt: v.fetchedAt, vulns: v.vulns };
      }
    }
    return { schemaVersion: 1, entries };
  } catch {
    return { schemaVersion: 1, entries: {} };
  }
}

function saveCacheAtomic(cachePath: string, cache: OsvCacheFile): string | undefined {
  const tmpPath = `${cachePath}.${randomUUID()}.tmp`;
  try {
    mkdirSync(dirname(cachePath), { recursive: true });
    writeFileSync(tmpPath, JSON.stringify(cache, null, 2), "utf-8");
    renameSync(tmpPath, cachePath);
    return undefined;
  } catch (err) {
    try {
      if (existsSync(tmpPath)) unlinkSync(tmpPath);
    } catch {
      // ignore cleanup failure
    }
    return err instanceof Error ? err.message : String(err);
  }
}

type DetailResult =
  | { ok: true; requestedId: string; vuln: OsvVulnerability }
  | { ok: false; requestedId: string };

async function fetchVulnDetail(
  requestedId: string,
  fetchImpl: FetchLike,
): Promise<DetailResult> {
  try {
    const resp = await fetchImpl(`${OSV_VULN_URL}/${encodeURIComponent(requestedId)}`, {
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });
    if (!resp.ok) return { ok: false, requestedId };
    const data: unknown = await resp.json();
    if (!isPlainRecord(data)) return { ok: false, requestedId };
    const severityList = Array.isArray(data.severity)
      ? data.severity.filter(isPlainRecord).map((s) => ({
          type: typeof s.type === "string" ? s.type : undefined,
          score: typeof s.score === "string" ? s.score : undefined,
        }))
      : undefined;
    const dbSpec = isPlainRecord(data.database_specific)
      ? { severity: data.database_specific.severity }
      : undefined;
    return {
      ok: true,
      requestedId,
      vuln: {
        id: typeof data.id === "string" && data.id ? data.id : requestedId,
        aliases: Array.isArray(data.aliases)
          ? data.aliases.filter((a): a is string => typeof a === "string")
          : [],
        summary: typeof data.summary === "string" ? data.summary : "",
        severity: normalizeOsvSeverity({
          database_specific: dbSpec,
          severity: severityList,
        }),
      },
    };
  } catch {
    return { ok: false, requestedId };
  }
}

async function fetchDetailsParallel(
  ids: string[],
  fetchImpl: FetchLike,
): Promise<{ resolved: Map<string, OsvVulnerability>; failedIds: Set<string> }> {
  const unique = [...new Set(ids)];
  const resolved = new Map<string, OsvVulnerability>();
  const failedIds = new Set<string>();

  for (let i = 0; i < unique.length; i += DETAIL_CONCURRENCY) {
    const slice = unique.slice(i, i + DETAIL_CONCURRENCY);
    const batch = await Promise.all(
      slice.map((id) => fetchVulnDetail(id, fetchImpl)),
    );
    for (const item of batch) {
      if (item.ok) {
        resolved.set(item.requestedId, item.vuln);
      } else {
        failedIds.add(item.requestedId);
      }
    }
  }
  return { resolved, failedIds };
}

export async function lookupOsvVulnerabilities(
  deps: LockfileDep[],
  options: OsvLookupOptions = {},
): Promise<OsvLookupResult> {
  const cachePath = options.cachePath ?? defaultOsvCachePath();
  const ttlMs = options.ttlMs ?? DEFAULT_TTL_MS;
  const offline = options.offline ?? false;
  const fetchImpl = options.fetchImpl ?? fetch;

  const uniqueDeps = new Map<string, LockfileDep>();
  for (const dep of deps) uniqueDeps.set(depKey(dep), dep);

  const cache = loadCache(cachePath);
  const now = Date.now();
  const vulnerabilities = new Map<string, OsvVulnerability[]>();
  const misses: LockfileDep[] = [];
  let cacheHits = 0;

  for (const [key, dep] of uniqueDeps) {
    const entry = cache.entries[key];
    const age = entry ? now - Date.parse(entry.fetchedAt) : Number.POSITIVE_INFINITY;
    if (entry && Number.isFinite(age) && age >= 0 && age <= ttlMs) {
      cacheHits++;
      if (entry.vulns.length > 0) vulnerabilities.set(key, entry.vulns);
    } else {
      misses.push(dep);
    }
  }

  if (misses.length === 0) {
    return {
      vulnerabilities,
      unavailable: [],
      unavailableKeys: [],
      cacheHits,
      networkQueries: 0,
    };
  }

  if (offline) {
    const unavailable: OsvUnavailableItem[] = misses.map((dep) => ({
      key: depKey(dep),
      dep,
      reason: "offline",
    }));
    return {
      vulnerabilities,
      unavailable,
      unavailableKeys: unavailable.map((u) => u.key),
      cacheHits,
      networkQueries: 0,
    };
  }

  const unavailable: OsvUnavailableItem[] = [];
  let networkQueries = 0;
  let dirty = false;

  for (let i = 0; i < misses.length; i += BATCH_SIZE) {
    const chunk = misses.slice(i, i + BATCH_SIZE);
    const payload = {
      queries: chunk.map((d) => ({
        version: d.version,
        package: { name: d.name, ecosystem: d.ecosystem },
      })),
    };

    try {
      networkQueries++;
      const resp = await fetchImpl(OSV_BATCH_URL, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      });
      if (!resp.ok) {
        for (const dep of chunk) {
          unavailable.push({ key: depKey(dep), dep, reason: "network_error" });
        }
        continue;
      }

      const body: unknown = await resp.json();
      if (
        !isPlainRecord(body) ||
        !Array.isArray(body.results) ||
        body.results.length !== chunk.length
      ) {
        for (const dep of chunk) {
          unavailable.push({ key: depKey(dep), dep, reason: "malformed_response" });
        }
        continue;
      }

      const perDepIds: string[][] = body.results.map((r) => {
        if (!isPlainRecord(r) || !Array.isArray(r.vulns)) return [];
        return r.vulns
          .filter(isPlainRecord)
          .map((v) => v.id)
          .filter((id): id is string => typeof id === "string" && id.length > 0);
      });

      const neededIds = perDepIds.flat();
      const { resolved, failedIds } =
        neededIds.length > 0
          ? await fetchDetailsParallel(neededIds, fetchImpl)
          : { resolved: new Map<string, OsvVulnerability>(), failedIds: new Set<string>() };

      const stamp = new Date().toISOString();
      for (let j = 0; j < chunk.length; j++) {
        const dep = chunk[j];
        const ids = perDepIds[j];
        if (!dep || !ids) continue;
        const key = depKey(dep);

        if (ids.some((id) => failedIds.has(id))) {
          // Never poison cache on transient detail-fetch failures
          unavailable.push({ key, dep, reason: "detail_failed" });
          continue;
        }

        const vulns = ids
          .map((id) => resolved.get(id))
          .filter((v): v is OsvVulnerability => v !== undefined);
        cache.entries[key] = { fetchedAt: stamp, vulns };
        dirty = true;
        if (vulns.length > 0) vulnerabilities.set(key, vulns);
      }
    } catch {
      for (const dep of chunk) {
        unavailable.push({ key: depKey(dep), dep, reason: "network_error" });
      }
    }
  }

  let cacheWriteWarning: string | undefined;
  if (dirty) {
    cacheWriteWarning = saveCacheAtomic(cachePath, cache);
  }

  return {
    vulnerabilities,
    unavailable,
    unavailableKeys: unavailable.map((u) => u.key),
    cacheHits,
    networkQueries,
    ...(cacheWriteWarning ? { cacheWriteWarning } : {}),
  };
}
