# SkillReach

Reachability-ranked audit for AI agent skills.

Every shipping scanner answers *"does this skill contain something bad?"* — NVIDIA SkillSpector, Cisco skill-scanner, Snyk agent-scan, mcp-warden, mcpmoat. The result is a long list of dependency CVEs and suspicious strings, most of which no input can actually reach.

SkillReach answers the next question: **can untrusted input reach that code, here, in this harness?**

```text
skillreach scan ~/.claude/skills  (skills: 110 · unique: 110 · corpus: dd0f8e7ff1e3)
reachable 397 · unreachable 284 · unknown 746 · ignored 0

  reachable     397  [23 critical, 350 high, 24 medium]
  unreachable   284
  unknown       746  (osv_unavailable: 532, subprocess: 116, prose_only: 51, dynamic_import: 41, unparsed_lang: 4, no_lockfile: 2)
  ignored         0
```

## Why

[arxiv 2611.30932](https://arxiv.org/abs/2611.30932) measured 48,682 ClawHub skills: 49.6% of those with resolvable dependencies pin a version with a known CVE, and 78.3% of those are *born vulnerable*. The authors then tested reachability and found few are reachable — and shipped no tool. Static scanners are loud; reachability is the work queue.

## Visual Overview

### How It Works
![How SkillReach Works](docs/visuals/01-how-it-works.png)

### Live Corpus Evidence — CVE Noise Reduction & 4-Harness Breakdown
![Live Corpus Evidence](docs/visuals/02-cve-funnel-evidence.png)

### Hand-Verified Precision & Real-Corpus Hardening
![Validation Precision](docs/visuals/03-validation-precision.png)

### Multi-Hop Taint Receipts & `bwrap` Sandbox Isolation
![Traces and Sandbox](docs/visuals/04-trace-and-sandbox.png)

*(Regenerate all SVG/PNG visuals directly from `data/corpus-2026-12.json` with `bun scripts/generate-visuals.ts`.)*

## Install & Quick Start

Requires [Bun](https://bun.sh) (v1.2+) on Linux. Optional `--confirm-sandbox` requires `bubblewrap` (`bwrap`).

```bash
git clone https://github.com/Gabzkk/skillreach.git
cd skillreach
bun install

# Check runtime, bwrap availability, OSV cache, and default 4 harness trees
bun bin/skillreach doctor

# Inventory all 4 harness trees with stable SHA-256 corpus hash
bun bin/skillreach scan --inventory

# Seed the local OSV cache once, then scan fully offline
bun bin/skillreach cache warm
bun bin/skillreach scan --offline --min-verdict unknown

# Scan a specific directory in JSON or SARIF 2.1.0, optionally anonymized
bun bin/skillreach scan test/fixtures --offline --json
bun bin/skillreach scan test/fixtures --offline --sarif --anonymize

# Resolve lockfile-only dependencies for a single skill
bun bin/skillreach deps test/fixtures/F03-ts-dep-cve-reachable

# Opt-in bwrap sandbox canary confirmation for eligible unknown findings
bun bin/skillreach scan test/fixtures --offline --confirm-sandbox
```

## Method

1. **Enumerate** skills across harness trees (Hermes, Claude Code, agy plugins, LifeOS runtime) with `realpath` deduplication and a deterministic SHA-256 corpus hash.
2. **Resolve** dependencies from lockfiles only (`bun.lock`, `package-lock.json`, `uv.lock`, pinned `requirements.txt`) — never network resolution at scan time.
3. **Lookup** vulnerabilities in OSV via an atomic on-disk cache (`~/.cache/skillreach/osv-cache.json`, 7-day TTL, `--offline` safe).
4. **Trace** interprocedural reachability across TypeScript/JavaScript (TypeScript Compiler API AST), Python, and Shell from untrusted sources (`SRC_SKILL_MD`, `SRC_TOOL_ARG`, `SRC_FETCHED`, `SRC_ENV`) to sinks (`SINK_DEP_CALL`, `SINK_SHELL_EXEC`, `SINK_NET_WRITE`, `SINK_FS_WRITE_OUTSIDE`, `SINK_CRED_READ`), emitting the shortest source→sink path.
5. **Verdict**: `reachable` only with a verified path (or sandbox canary hit); `unreachable` when resolved statically with no untrusted path; `unknown` with an explicit `UnknownReason` when a boundary breaks static analysis; `ignored` for documented `.skillreach-ignore.json` entries. Every scan prints the `unknown` count, even when 0.
6. **Confirm (opt-in)** eligible `unknown` findings inside `bwrap` (`--confirm-sandbox`) with `--unshare-all` (no network), read-only skill root, 64 MiB capped `--tmpfs` scratch, `prlimit` process/file-size limits, zero writable host mounts, and deterministic canary probes.

## Honest Limits

### Static limits
- **Prose instructions are under-determined.** `SKILL.md` is treated as a taint source only when it names a concrete command invocation; prose-only shell hints emit `UNKNOWN_PROSE_ONLY_COMMAND`.
- **Dynamic boundaries break call graphs.** Computed imports (`import(expr)`), opaque subprocess chains, unsupported languages, and graphs exceeding budget (`maxDepth=12`, `maxNodes=2000`) emit `unknown` and are counted loudly rather than guessed.
- **Unpinned manifests are not resolved.** `package.json` / `pyproject.toml` / unpinned `requirements.txt` without a lockfile emit `UNKNOWN_NO_LOCKFILE`.

### Dynamic (`bwrap`) confirmation limits
- **Single-probe coverage:** `--confirm-sandbox` passes a deterministic canary in CLI args, stdin, and common credential env vars (`SKILLREACH_CANARY`, `API_KEY`, `TOKEN`). Code paths gated on specific subcommand flags, interactive prompts, external API responses (blocked by `--unshare-net`), or specific file fixtures will not trigger the canary and remain `unknown`.
- **Non-runnable unknowns cannot be probed:** `UNKNOWN_NO_LOCKFILE`, `UNKNOWN_OSV_UNAVAILABLE`, `UNKNOWN_PROSE_ONLY_COMMAND`, and `UNKNOWN_UNPARSED_LANG` cannot be resolved dynamically and stay `unknown`.
- **No host fallback:** if `bwrap` is absent or unprivileged namespaces are disabled on the kernel, SkillReach refuses to execute skill code and leaves findings `unknown`.
- **Corpus scope:** one machine's corpus is not the ecosystem. Enumeration scripts and corpus hashes ship alongside published data so measurements can be rerun.

## Status

**v0.1.0** (70 passing tests, strict TypeScript). Covers harness inventory, lockfile-only OSV cache, interprocedural TS/JS/Python/Shell reachability, JSON/SARIF/human reports with anonymization, opt-in `bwrap` canary confirmation, and real-corpus validation (**17/20 = 85.0%** precision on `reachable`, recall unknown; 53 OSV CVEs reduced to 0 reachable, 1 unknown, 52 unreachable). See `docs/VALIDATION.md` and `data/corpus-2026-12.json`.

## Layout

```text
bin/skillreach        CLI entrypoint (bun)
src/                  discovery, lockfiles, OSV cache, call graph, reachability, reports, bwrap sandbox, CLI
scripts/              hash-parity, corpus reproduction, visual generation, and JSON/SARIF validation probes
test/                 unit, fixture (F01-F10), CLI, and live bwrap sandbox tests
docs/SPEC.md          normative detection spec, schema, and verdict semantics
docs/VALIDATION.md    hand-checked precision table (Phase 7)
docs/visuals/         architecture, CVE funnel, validation, and sandbox visuals (SVG + PNG)
data/                 anonymized corpus dataset + hash (Phase 7)
```

## License

MIT — see [LICENSE](LICENSE).
