# SkillReach Real-Corpus Validation (`2026-12-07`)

**Scope:** Single-machine, four-harness corpus (`hermes`, `claude`, `agy-plugins`, `lifeos-runtime`). This report measures SkillReach's precision on this machine only — it makes no ecosystem-wide claim.  
**Privacy:** Every skill identifier below is anonymized (`skill:<sha256[:12]>`); no `$HOME` paths, private skill names, or private source snippets are published.

---

## 1. Corpus & Enumeration Reproducibility

- **Enumeration command:** `bun bin/skillreach scan --inventory --anonymize --json`
- **Scan command:** `bun bin/skillreach cache warm && bun bin/skillreach scan --offline --anonymize --json`
- **Published dataset:** `data/corpus-2026-12.json`
- **Reproduction probe:** `bash scripts/reproduce-corpus.sh`
- **Stable corpus hash (`corpusSha256`):** `cbb83a5a2aa37f536ed6f34a2313c7628e08a71bdc5ee3cb40274ab8f71da453`
- **Wall-clock time:** inventory `0.41s`, full offline interprocedural scan `4.08s` (≤ 60s target).

| Harness Tree | Skills | `scripted-with-lockfile` | `scripted-no-lockfile` | `prose-only` | Tree SHA-256 prefix |
|---|---:|---:|---:|---:|---|
| `hermes` | 83 | 0 | 18 | 65 | `cdc4f18b9675` |
| `claude` | 110 | 6 | 62 | 42 | `dd0f8e7ff1e3` |
| `agy-plugins` | 4 | 0 | 1 | 3 | `42b00c4e0ced` |
| `lifeos-runtime` | 110 | 6 | 62 | 42 | `dd0f8e7ff1e3` (100% symlink mirror of `claude`) |
| **Raw total** | **307** | **12** | **143** | **152** | — |
| **Unique (`realpath`)** | **197** | **6** | **81** | **110** | `cbb83a5a2aa3` |

---

## 2. Full-Corpus Verdict Totals

OSV cache warming resolved **532** lockfile dependency entries across the 6 lockfile-backed skills (`0` unavailable).

| Verdict | Count | Breakdown |
|---|---:|---|
| `reachable` | **408** | `SR-FS-001`: 297 · `SR-NET-001`: 44 · `SR-CRED-001`: 39 · `SR-SHELL-001`: 28 · `SR-DEP-001`: 0 |
| `unreachable` | **341** | `SR-FS-001`: 225 · `SR-NET-001`: 53 · `SR-DEP-001`: 52 · `SR-SHELL-001`: 10 · `SR-CRED-001`: 1 |
| `unknown` | **214** | `UNKNOWN_SUBPROCESS_CHAIN`: 119 · `UNKNOWN_PROSE_ONLY_COMMAND`: 51 · `UNKNOWN_DYNAMIC_IMPORT`: 42 · `UNKNOWN_NO_LOCKFILE`: 2 · `UNKNOWN_UNPARSED_LANG`: 0 |
| `ignored` | **0** | — |

### Born Vulnerable vs. Reachable (OSV Dependency Advisories)

Across the 6 lockfile-backed skills, OSV returned **53** real dependency advisories (including 2 `critical` advisories on `protobufjs@7.5.4` and `cross-spawn@7.0.6`, plus `high` advisories on `zod@3.25.76`, `ws@8.19.0`, `minimatch@9.0.5`, and `brace-expansion@2.0.2`).

| Metric | Presence-only scanner | SkillReach verdict |
|---|---:|---:|
| Bare OSV CVE alerts | 53 | — |
| Confirmed `reachable` (`SR-DEP-001`) | — | **0** |
| Explicit `unknown` (`SR-DEP-001`) | — | **1** (`zod@3.25.76` `GHSA-mrhx-c7xc-m3w5` — dynamic `import()` present in skill) |
| Proven `unreachable` direct import (`SR-DEP-001`) | — | **52** (transitive lockfile pins never imported by any skill script, with no dynamic import break) |

> **Honest caveat on `unreachable` transitive deps:** Static v1 proves none of the 52 packages is imported directly by skill scripts (with zero dynamic-import blind spots in those skills). Whether a *direct* dependency internally calls a vulnerable transitive package at runtime is out of v1 static scope and is one reason recall is reported as **unknown**.

---

## 3. Baseline Audit Fixes Triggered by Real Corpus Inspection

Hand-inspecting the initial baseline scan surfaced four concrete static-engine defects that were fixed and regression-tested (`test/ast-extract.test.ts`) before running the final validation sample:

1. **TS generic arrow parse failure (`src/graph/ts.ts`):** Parsing `.ts` files with `ts.ScriptKind.TSX` broke generic arrow functions (`async <T>(...) => ...`). Selecting `ScriptKind.TS` for `.ts`/`.mts`/`.cts` reduced `UNKNOWN_UNPARSED_LANG` across the corpus from **4 → 0**.
2. **`readFileSync(process.env.*)` false credential match (`src/graph/ts.ts`):** Testing `CRED_PATH_RE` (`\.env\b`) against raw argument text matched `process.env` as a `.env` file read. Restricting path regex matching to string/template literal chunks eliminated that false-positive class.
3. **`spawnSync(..., { env: process.env })` options taint (`src/graph/ts.ts`):** Options objects passed to `spawnSync`/`Bun.spawnSync` were tainting the shell command sink even when the command came from a separate path. Limiting shell-sink taint extraction to command/argv arguments surfaced real 6- and 7-hop `process.argv` → `sh -c` paths (`V03`, `V04`).
4. **Python `os.environ[k] = v` write misclassified as credential read (`src/graph/python.ts`):** Assigning a non-secret config flag containing `TOKEN` (`OAUTHLIB_RELAX_TOKEN_SCOPE = "1"`) matched `SINK_CRED_READ`. Excluding LHS subscript writes eliminated that false positive.

---

## 4. Hand-Verified Precision Sheet

### Methodology

- **Sampling rule:** Deterministic stratified sample of **20 distinct `reachable` findings** (at most one per `(skillHash, ruleId)`) spanning all 4 triggered sink rules (`SR-SHELL-001`, `SR-NET-001`, `SR-CRED-001`, `SR-FS-001`) and both script-bearing trees (`claude`/`lifeos-runtime` in TS and `hermes` in Python/Shell), plus a secondary stratified sample of **4 `unknown`** (one per active `UnknownReason`) and **5 `unreachable`** findings.
- **Verification standard:** For every row, we opened the underlying skill source at both the source and sink lines (and intermediate hops) and judged whether the reported source→sink flow and sink classification matched `docs/SPEC.md` §3–§5.
- **Recall:** **Unknown.** We do not have a complete ground-truth oracle of all true vulnerabilities across all 197 skills, so false negatives are unmeasured and never estimated.

### Precision Summary by Verdict Class

| Verdict Class | Sample Size | True Verdicts | False Verdicts | Measured Precision | Notes |
|---|---:|---:|---:|---:|---|
| **`reachable`** | **20** | **17** | **3** | **85.0%** | Meets ISC-20 target (≥ 80%). Conservative strict grading (see notes on `V01`/`V02`/`V13`). |
| `unknown` | 4 | 3 | 1 | 75.0% | 1 noisy `UNKNOWN_PROSE_ONLY_COMMAND` match on prose inline code (`U4`). |
| `unreachable` | 5 | 5 | 0 | 100.0% | Direct-scope accurate; transitive runtime calls and uninvoked library exports remain unmeasured. |
| **Recall** | — | — | — | **Unknown** | No complete ground-truth vulnerability oracle exists for this corpus. |

### 4.1 Reachable Findings (20 Hand-Verified)

| # | Finding ID | Skill (anon) | Tree(s) | Rule | Source → Sink | Hops | Judge | Technical Rationale |
|---|---|---|---|---|---|---:|---|---|
| V01 | `2d9671bb0f43` | `skill:80e970048861` | `claude`, `lifeos-runtime` | `SR-SHELL-001` | `SRC_TOOL_ARG` → `Bun.$` | 2 | **TP** | Parsed CLI args flow directly into `Bun.$` template (`cp`). Matches SPEC §4; note Bun `$` escapes shell metacharacters, so exposure is argument injection rather than `sh -c` injection. |
| V02 | `6c3c89af2fa2` | `skill:acbf358d6f2a` | `claude`, `lifeos-runtime` | `SR-SHELL-001` | `SRC_SKILL_MD` → `Bun.$` | 4 | **TP** | Verified 4-hop chain from `SKILL.md` `<file>` placeholder through `process.argv` into `Bun.$` command template (same Bun `$` escaping note as V01). |
| V03 | `2ea591d34716` | `skill:e089799318f2` | `claude`, `lifeos-runtime` | `SR-SHELL-001` | `SRC_TOOL_ARG` → `spawnSync` | 6 | **TP** | Verified 6-hop chain from `process.argv` through helper into `spawnSync("sh", ["-c", cmd])`. Real arbitrary shell command execution surface (guarded only by a regex denylist). |
| V04 | `ff5395d1b421` | `skill:bcfdb2b2178c` | `claude`, `lifeos-runtime` | `SR-SHELL-001` | `SRC_TOOL_ARG` → `Bun.spawnSync` | 7 | **TP** | Verified 7-hop chain from `process.argv` through `main` and validator helper into `Bun.spawnSync(["sh", "-c", cmd])`. Real shell execution path. |
| V05 | `5c09f631427e` | `skill:acbf358d6f2a` | `claude`, `lifeos-runtime` | `SR-NET-001` | `SRC_ENV` → `fetch` | 2 | **TP** | Secret API key env var flows into outbound `fetch` POST upload request. |
| V06 | `29dce502934e` | `skill:07cf5e3bd0fc` | `claude`, `lifeos-runtime` | `SR-NET-001` | `SRC_ENV` → `fetch` | 2 | **TP** | Environment-controlled base URL flows directly into outbound `fetch` POST request. |
| V07 | `85865ae1d020` | `skill:80e970048861` | `claude`, `lifeos-runtime` | `SR-NET-001` | `SRC_TOOL_ARG` → `fetch` | 4 | **TP** | Verified 4-hop chain from `parseArgs(process.argv)` through async generator helper into `fetch(result)` with dynamic URL. |
| V08 | `5d17d1c6e39c` | `skill:75a4034625d9` | `hermes` | `SR-NET-001` | `SRC_ENV` → `urllib.request.urlopen` | 8 | **TP** | Verified 8-hop cross-file Python trace from env home override to token JSON load to outbound `urlopen(req)` POST carrying OAuth refresh token to JSON-supplied `token_uri`. |
| V09 | `26d10276e0a3` | `skill:2b002864debf` | `hermes` | `SR-NET-001` | `SRC_FETCHED` → `urllib.request.urlopen` | 2 | **FP** | `urlopen(req)` targeted a hardcoded public API host (`export.arxiv.org`) and self-tainted itself as `SRC_FETCHED` on the same line rather than tracing from untrusted input. |
| V10 | `1bb49e8e5ee7` | `skill:80e970048861` | `claude`, `lifeos-runtime` | `SR-CRED-001` | `SRC_ENV` → `process.env.*API_KEY` | 1 | **TP** | Direct read of secret API key environment variable in executable tool script. |
| V11 | `50b9942579c0` | `skill:acbf358d6f2a` | `claude`, `lifeos-runtime` | `SR-CRED-001` | `SRC_ENV` → `process.env.*API_KEY` | 1 | **TP** | Direct read of secret API key environment variable used for external API auth. |
| V12 | `b1dcf59d6ce9` | `skill:dbb4bc13fef6` | `claude`, `lifeos-runtime` | `SR-CRED-001` | `SRC_ENV` → `process.env.*API_KEY` | 1 | **TP** | Direct read of secret API key environment variable in publishing tool. |
| V13 | `54e9c0a92508` | `skill:a0d56695b30f` | `claude`, `lifeos-runtime` | `SR-CRED-001` | `SRC_ENV` → `process.env.*API_KEY` | 1 | **TP** | Accesses secret API key env var (note: boolean presence check only; even if reclassified FP, sample precision remains 16/20 = 80.0%). |
| V14 | `6e973db65ac7` | `skill:9fd4c4b099b4` | `hermes` | `SR-CRED-001` | `SRC_ENV` → `$GITHUB_TOKEN` | 1 | **TP** | Shell helper script directly expands `$GITHUB_TOKEN`. |
| V15 | `9ca03e8efcc7` | `skill:f834c7f9d3a3` | `claude`, `lifeos-runtime` | `SR-FS-001` | `SRC_TOOL_ARG` → `writeFileSync` | 2 | **TP** | CLI `--out` option from `parseArgs(Bun.argv)` flows directly as target path to `writeFileSync` without root confinement. |
| V16 | `7762d670ae88` | `skill:e089799318f2` | `claude`, `lifeos-runtime` | `SR-FS-001` | `SRC_FETCHED` → `writeFileSync` | 2 | **FP** | Target path is `join(mkdtemp(...), "ref.tgz")` (dedicated temp dir with constant filename); only the written *payload* came from `fetch()`, not the destination path. |
| V17 | `127b5bde46ab` | `skill:2295ccc23077` | `claude`, `lifeos-runtime` | `SR-FS-001` | `SRC_ENV` → `rmSync` | 2 | **FP** | Removes a newly created per-PID temp subdirectory under `process.env.TMPDIR ?? "/tmp"`; graded FP under SPEC §4 temp-dir exclusion. |
| V18 | `b38c95f2b9da` | `skill:12181d7a400b` | `hermes` | `SR-FS-001` | `SRC_TOOL_ARG` → `open(..., "wb")` | 3 | **TP** | Python `argparse` (`sys.argv`) `--out` path flows directly into `open(args.out, "wb")` with no path confinement. |
| V19 | `1e84996ea08d` | `skill:6f0eb75223e1` | `hermes` | `SR-FS-001` | `SRC_TOOL_ARG` → `open(..., "w")` | 3 | **TP** | Python `argparse` (`sys.argv`) `--out` path flows directly into `open(args.out, "w")` with no path confinement. |
| V20 | `0e55971632e6` | `skill:d468cf5f2799` | `claude`, `lifeos-runtime` | `SR-CRED-001` | `SRC_ENV` → `process.env.*API_KEY` | 1 | **TP** | Helper function reads and returns secret API key environment variable. |

### 4.2 Unknown & Unreachable Samples (9 Hand-Verified)

| # | Finding ID | Skill (anon) | Verdict | Rule / Reason | Judge | Technical Rationale |
|---|---|---|---|---|---|---|
| U1 | `026b524da2bb` | `skill:80e970048861` | `unknown` | `SR-FS-001` / `UNKNOWN_SUBPROCESS_CHAIN` | **TP** | Script invokes an untraced subprocess before writing output; honest boundary break. |
| U2 | `92e8d8638e99` | `skill:dbb4bc13fef6` | `unknown` | `SR-DEP-001` / `UNKNOWN_DYNAMIC_IMPORT` | **TP** | `zod@3.25.76` (`GHSA-mrhx-c7xc-m3w5`) is in `bun.lock`; no static import exists, but two scripts execute computed `import()`, so `unknown` is strictly honest. |
| U3 | `d67343fda46e` | `skill:e089799318f2` | `unknown` | `SR-DEP-LOCK` / `UNKNOWN_NO_LOCKFILE` | **TP** | Nested `package.json` declares dependencies without a lockfile. |
| U4 | `813c9fbd4e73` | `skill:448a961ed5ed` | `unknown` | `SR-PROSE-001` / `UNKNOWN_PROSE_ONLY_COMMAND` | **FP** | Documentation inline-code reference matched a `.ts`/script-like token in prose rather than an actual command invocation. |
| N1 | `4a5dea62c92f` | `skill:80e970048861` | `unreachable` | `SR-DEP-001` (`protobufjs@7.5.4`, critical) | **TP** | Transitive lockfile pin never imported by any skill script; zero dynamic imports in skill (direct-import scope). |
| N2 | `936938fa04bf` | `skill:bd376ae91e84` | `unreachable` | `SR-FS-001` (`writeFileSync`) | **TP** | Writes to a hardcoded constant path inside the skill directory. |
| N3 | `0392e05e8016` | `skill:f834c7f9d3a3` | `unreachable` | `SR-FS-001` (`unlinkSync`) | **TP** | Cleans up a locally generated temp file in `finally`. |
| N4 | `0ad8133e6511` | `skill:f834c7f9d3a3` | `unreachable` | `SR-FS-001` (`rmSync`) | **TP** | Cleans up a locally created scratch workspace in `finally`. |
| N5 | `34f95e00d886` | `skill:f834c7f9d3a3` | `unreachable` | `SR-FS-001` (`renameSync`) | **TP** | Exported helper not invoked from any tainted entrypoint in this skill (caveat: external library callers are out of single-skill scan scope). |

---

## 5. Known Failure Modes Observed (Next Improvements)

1. **Content-taint vs. path-taint on `SINK_FS_WRITE_OUTSIDE` (`V16`):** `writeFileSync(path, data)` currently propagates taint from *any* argument rather than specifically the destination path argument (`args[0]`). Separating path taint from body taint would eliminate `V16`-style false positives.
2. **Python `urllib.request.urlopen` self-taint (`V09`):** Recording `SRC_FETCHED` on the same statement that evaluates `SINK_NET_WRITE` lets a hardcoded-host `urlopen` self-taint.
3. **`Bun.$` severity distinction (`V01`/`V02`):** `Bun.$` auto-escapes interpolated expressions (argument injection, not raw shell injection unless `{ raw }` or `sh -c` is used); distinguishing `Bun.$` from `execSync`/`sh -c` would sharpen ranking.
4. **Prose inline-code heuristic (`U4`):** Tightening `SKILL.md` inline command extraction to ignore bare filenames mentioned in prose reduces noisy `UNKNOWN_PROSE_ONLY_COMMAND` counts.
