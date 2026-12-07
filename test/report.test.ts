import { describe, expect, test } from "bun:test";
import {
  applyMinVerdictToReport,
  buildScanReport,
  formatHumanReport,
  formatSarifReport,
  sarifArtifactUri,
  validateSarifReport,
  validateScanReport,
} from "../src/report";
import { computeScore } from "../src/static-core";
import type { Finding, Severity, UnknownReason, Verdict } from "../src/types";

const HASH_A = "a".repeat(64);
const HASH_B = "b".repeat(64);

function makeFinding(overrides: {
  id: string;
  skill?: string;
  ruleId?: string;
  verdict: Verdict;
  severity: Severity;
  unknownReason?: UnknownReason;
  notes?: string;
}): Finding {
  const confidence = "high";
  return {
    id: overrides.id,
    ruleId: overrides.ruleId ?? "SR-SHELL-001",
    skill: overrides.skill ?? "demo-skill",
    skillHash: HASH_A,
    trees: ["claude"],
    sink: {
      class: "SINK_SHELL_EXEC",
      file: "Tools/run.ts",
      line: 12,
      symbol: "execSync",
    },
    source:
      overrides.verdict === "reachable"
        ? {
            class: "SRC_TOOL_ARG",
            file: "Tools/run.ts",
            line: 4,
            symbol: "process.argv",
          }
        : { class: null },
    path:
      overrides.verdict === "reachable"
        ? [
            { file: "Tools/run.ts", line: 4, symbol: "process.argv", kind: "source" },
            { file: "Tools/run.ts", line: 12, symbol: "execSync", kind: "sink" },
          ]
        : overrides.verdict === "unknown"
          ? [{ file: "Tools/run.ts", line: 12, symbol: "import()", kind: "break" }]
          : [],
    verdict: overrides.verdict,
    ...(overrides.unknownReason ? { unknownReason: overrides.unknownReason } : {}),
    severity: overrides.severity,
    confidence,
    score: computeScore(overrides.severity, overrides.verdict, confidence),
    evidence: {
      method: "static",
      ...(overrides.notes ? { notes: overrides.notes } : {}),
    },
  };
}

describe("Reports (Phase 5 / F0 & F4)", () => {
  test("unknown count: always prints unknown count line when zero and non-zero", () => {
    const zeroReport = buildScanReport({
      corpusSha256: HASH_B,
      skillsScanned: 2,
      findings: [
        makeFinding({ id: "f1", verdict: "reachable", severity: "high" }),
      ],
    });
    const zeroHuman = formatHumanReport(zeroReport, { targetLabel: "fixtures" });
    expect(zeroHuman).toContain("reachable 1 · unreachable 0 · unknown 0");
    expect(zeroHuman).toMatch(/unknown\s+0/);

    const nonZeroReport = buildScanReport({
      corpusSha256: HASH_B,
      skillsScanned: 2,
      findings: [
        makeFinding({
          id: "f2",
          verdict: "unknown",
          severity: "medium",
          unknownReason: "UNKNOWN_DYNAMIC_IMPORT",
        }),
      ],
    });
    const nonZeroHuman = formatHumanReport(nonZeroReport, { targetLabel: "fixtures" });
    expect(nonZeroHuman).toContain("unknown 1");
    expect(nonZeroHuman).toContain("dynamic_import: 1");
    expect(nonZeroHuman).toContain("UNKNOWN_DYNAMIC_IMPORT");
  });

  test("ranking: sorts reachable above unknown above unreachable at equal severity", () => {
    const report = buildScanReport({
      corpusSha256: HASH_B,
      skillsScanned: 3,
      findings: [
        makeFinding({ id: "u1", verdict: "unreachable", severity: "high" }),
        makeFinding({
          id: "k1",
          verdict: "unknown",
          severity: "high",
          unknownReason: "UNKNOWN_DYNAMIC_IMPORT",
        }),
        makeFinding({ id: "r1", verdict: "reachable", severity: "high" }),
        makeFinding({
          id: "i1",
          verdict: "ignored",
          severity: "critical",
          notes: "Ignored by alice: test",
        }),
      ],
    });

    expect(report.findings.map((f) => f.verdict)).toEqual([
      "reachable",
      "unknown",
      "unreachable",
      "ignored",
    ]);
    expect(report.findings[0]!.score).toBeGreaterThan(report.findings[1]!.score);
    expect(report.findings[1]!.score).toBeGreaterThan(report.findings[2]!.score);
    expect(report.findings[3]!.score).toBe(0);
  });

  test("min verdict: --min-verdict unknown suppresses unreachable rows and prints suppressed count", () => {
    const report = buildScanReport({
      corpusSha256: HASH_B,
      skillsScanned: 4,
      findings: [
        makeFinding({ id: "r1", verdict: "reachable", severity: "high", skill: "s-reach" }),
        makeFinding({
          id: "k1",
          verdict: "unknown",
          severity: "medium",
          unknownReason: "UNKNOWN_NO_LOCKFILE",
          skill: "s-unk",
        }),
        makeFinding({ id: "u1", verdict: "unreachable", severity: "high", skill: "s-unreach" }),
        makeFinding({ id: "i1", verdict: "ignored", severity: "low", skill: "s-ign" }),
      ],
    });

    const human = formatHumanReport(report, {
      targetLabel: "demo",
      minVerdict: "unknown",
    });

    expect(human).toContain("s-reach");
    expect(human).toContain("s-unk");
    expect(human).not.toContain("s-unreach");
    expect(human).not.toContain("s-ign");
    expect(human).toMatch(/suppressed\s+2\s+\(--min-verdict unknown\)/);
  });

  test("anonymize strips home paths and replaces skill names, and JSON/SARIF pass schema validation", () => {
    const report = buildScanReport({
      corpusSha256: HASH_B,
      skillsScanned: 2,
      anonymize: true,
      homeDir: "/home/alice",
      findings: [
        makeFinding({
          id: "r1",
          skill: "private-skill",
          verdict: "reachable",
          severity: "critical",
          notes: "Found under /home/alice/.claude/skills/private-skill",
        }),
        makeFinding({
          id: "i1",
          skill: "private-skill",
          verdict: "ignored",
          severity: "high",
          notes: "Ignored by alice: approved",
        }),
      ],
    });

    expect(report.anonymized).toBe(true);
    expect(report.findings[0]?.skill).toBe(`skill:${HASH_A.slice(0, 12)}`);
    expect(JSON.stringify(report)).not.toContain("private-skill");
    expect(JSON.stringify(report)).not.toContain("/home/alice");

    const jsonCheck = validateScanReport(report);
    expect(jsonCheck.valid).toBe(true);
    expect(jsonCheck.errors).toEqual([]);

    const sarif = formatSarifReport(report, "0.1.0");
    const sarifCheck = validateSarifReport(sarif);
    expect(sarifCheck.valid).toBe(true);
    expect(sarifCheck.errors).toEqual([]);
    expect(sarif.runs[0]?.results[0]?.level).toBe("error");
    expect(sarif.runs[0]?.results[0]?.locations[0]?.physicalLocation.artifactLocation.uri).toBe(
      `skill%3A${HASH_A.slice(0, 12)}/Tools/run.ts`,
    );
    expect(sarif.runs[0]?.results[0]?.codeFlows?.[0]?.threadFlows[0]?.locations.length).toBe(2);
    expect(sarif.runs[0]?.results[1]?.suppressions?.[0]?.kind).toBe("inSource");
  });

  test("anonymize scrubs custom tree IDs, ~/.claude paths, and symbols; --min-verdict JSON keeps counts consistent", () => {
    const rawFinding = makeFinding({
      id: "r2",
      skill: "secret-skill",
      verdict: "reachable",
      severity: "high",
      notes: "Loaded from /home/alice/.claude/skills/secret-skill/Tools/run.ts",
    });
    rawFinding.trees = ["secret-skill"];
    rawFinding.sink.symbol = "secret-skill/run";

    const report = buildScanReport({
      corpusSha256: HASH_B,
      skillsScanned: 2,
      anonymize: true,
      homeDir: "/home/alice",
      findings: [
        rawFinding,
        makeFinding({ id: "u2", skill: "secret-skill", verdict: "unreachable", severity: "low" }),
      ],
    });

    const serialized = JSON.stringify(report);
    expect(serialized).not.toContain("secret-skill");
    expect(serialized).not.toContain(".claude");
    expect(report.findings[0]?.trees[0]).toMatch(/^tree-[0-9a-f]{8}$/);

    const filtered = applyMinVerdictToReport(report, "unknown");
    expect(filtered.minVerdict).toBe("unknown");
    expect(filtered.suppressedCount).toBe(1);
    expect(filtered.findings).toHaveLength(1);
    expect(validateScanReport(filtered).valid).toBe(true);

    // Special chars and colons in SARIF URIs are RFC 3986 percent-encoded
    expect(sarifArtifactUri("skill:deadbeef1234", "dir with space/a#b?.ts")).toBe(
      "skill%3Adeadbeef1234/dir%20with%20space/a%23b%3F.ts",
    );
  });
});
