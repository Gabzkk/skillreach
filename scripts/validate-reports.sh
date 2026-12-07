#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

TARGET="${1:-test/fixtures}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

bun bin/skillreach scan "$TARGET" --offline --json > "$TMP_DIR/report.json"
bun bin/skillreach scan "$TARGET" --offline --sarif > "$TMP_DIR/report.sarif"
bun bin/skillreach scan "$TARGET" --offline --anonymize --min-verdict unknown --json > "$TMP_DIR/report-anon.json"
bun bin/skillreach scan "$TARGET" --offline --anonymize --min-verdict unknown --sarif > "$TMP_DIR/report-anon.sarif"

bun -e '
import { readFileSync } from "node:fs";
import { validateScanReport, validateSarifReport } from "./src/report.ts";

for (const path of [process.argv[1], process.argv[3]]) {
  const report = JSON.parse(readFileSync(path, "utf-8"));
  const res = validateScanReport(report);
  if (!res.valid) {
    console.error("JSON report validation failed (" + path + "):", res.errors);
    process.exit(1);
  }
}

for (const path of [process.argv[2], process.argv[4]]) {
  const sarif = JSON.parse(readFileSync(path, "utf-8"));
  const res = validateSarifReport(sarif);
  if (!res.valid) {
    console.error("SARIF 2.1.0 validation failed (" + path + "):", res.errors);
    process.exit(1);
  }
}

const full = JSON.parse(readFileSync(process.argv[1], "utf-8"));
const filtered = JSON.parse(readFileSync(process.argv[3], "utf-8"));
console.log(
  "PASS: JSON ScanReport + SARIF 2.1.0 validated (full=" +
    full.findings.length +
    ", anon-filtered=" +
    filtered.findings.length +
    ", suppressed=" +
    (filtered.suppressedCount ?? 0) +
    ")"
);
' "$TMP_DIR/report.json" "$TMP_DIR/report.sarif" "$TMP_DIR/report-anon.json" "$TMP_DIR/report-anon.sarif"
