#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

TARGET="${1:-}"
if [ -n "$TARGET" ]; then
  HASH1="$(bun bin/skillreach scan "$TARGET" --inventory --json | bun -e 'const d = JSON.parse(await Bun.stdin.text()); console.log(d.corpusSha256);')"
  HASH2="$(bun bin/skillreach scan "$TARGET" --inventory --json | bun -e 'const d = JSON.parse(await Bun.stdin.text()); console.log(d.corpusSha256);')"
else
  HASH1="$(bun bin/skillreach scan --inventory --json | bun -e 'const d = JSON.parse(await Bun.stdin.text()); console.log(d.corpusSha256);')"
  HASH2="$(bun bin/skillreach scan --inventory --json | bun -e 'const d = JSON.parse(await Bun.stdin.text()); console.log(d.corpusSha256);')"
fi

if [ -z "$HASH1" ] || [ "$HASH1" != "$HASH2" ]; then
  echo "FAIL: corpus hash mismatch ($HASH1 vs $HASH2)" >&2
  exit 1
fi

echo "PASS: stable corpusSha256=$HASH1"
