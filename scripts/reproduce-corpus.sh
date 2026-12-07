#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

PUBLISHED="data/corpus-2026-12.json"
if [ ! -f "$PUBLISHED" ]; then
  echo "FAIL: missing published corpus file: $PUBLISHED" >&2
  exit 1
fi

TMP_FILE="$(mktemp)"
trap 'rm -f "$TMP_FILE"' EXIT

bun bin/skillreach scan --inventory --anonymize --json > "$TMP_FILE"

bun -e '
import { readFileSync } from "node:fs";

const published = JSON.parse(readFileSync(process.argv[1], "utf-8"));
const fresh = JSON.parse(readFileSync(process.argv[2], "utf-8"));

const mismatches: string[] = [];
if (published.corpusSha256 !== fresh.corpusSha256) {
  mismatches.push(`corpusSha256: published=${published.corpusSha256} fresh=${fresh.corpusSha256}`);
}
if (published.rawTotal !== fresh.rawTotal) {
  mismatches.push(`rawTotal: published=${published.rawTotal} fresh=${fresh.rawTotal}`);
}
if (published.uniqueTotal !== fresh.uniqueTotal) {
  mismatches.push(`uniqueTotal: published=${published.uniqueTotal} fresh=${fresh.uniqueTotal}`);
}
for (const cls of ["scripted-with-lockfile", "scripted-no-lockfile", "prose-only"]) {
  if (published.byClass?.[cls] !== fresh.byClass?.[cls]) {
    mismatches.push(`byClass.${cls}: published=${published.byClass?.[cls]} fresh=${fresh.byClass?.[cls]}`);
  }
}
for (const tree of published.trees ?? []) {
  const match = (fresh.trees ?? []).find((t: { id: string }) => t.id === tree.id);
  if (!match || match.totalSkills !== tree.totalSkills) {
    mismatches.push(`tree.${tree.id}: published=${tree.totalSkills} fresh=${match?.totalSkills ?? "missing"}`);
  }
}

if (mismatches.length > 0) {
  console.error("FAIL: corpus reproduction mismatch:\n  " + mismatches.join("\n  "));
  process.exit(1);
}

console.log(
  `PASS: reproduced published corpus (raw=${fresh.rawTotal}, unique=${fresh.uniqueTotal}, sha256=${fresh.corpusSha256.slice(0, 12)})`
);
' "$PUBLISHED" "$TMP_FILE"
