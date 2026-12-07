# SkillReach Detection Specification (v0.1)

**Status:** Drafted (Phase 2) — normative contract for Phases 3–6.  
**Rule:** No scanner engine code (`src/`, `bin/`) is written before this spec is in place.

---

## 1. Purpose, Scope, and Non-Goals

SkillReach answers one question for any installed AI agent skill:

> **Can untrusted input actually reach a vulnerable dependency or dangerous sink inside this skill, in this harness?**

### Scope
- **Input:** One or more skill root directories (e.g., `~/.hermes/skills`, `~/.claude/skills`, `~/.gemini/config/plugins`, `~/.local/share/lifeos/runtime/skills`, or any single skill directory).
- **Analysis:** Deterministic, offline-capable static reachability over `SKILL.md` entrypoints, bundled scripts (TypeScript/JavaScript, Python, Shell), and lockfile-pinned dependencies (`OSV.dev` cached locally), plus optional `bwrap` sandbox canary confirmation for `unknown` findings only (Phase 6).
- **Output:** Ranked work queue (`human`, `--json`, `--sarif`) with an explicit `N unknown` count and breakdown — never a silent all-clear.

### Binding Non-Goals
1. **No LLM-judgment classifier** for "malicious intent." Every verdict is backed by a reproducible static path, a verified dynamic canary hit, or an explicit `unknownReason`.
2. **No network dependency resolution at scan time.** Dependencies come from lockfiles (and exact pins in `requirements.txt`) only; manifests without lockfiles emit `unknown` (`UNKNOWN_NO_LOCKFILE`).
3. **No Windows support in v1.** Linux-first (`bwrap` namespace isolation in Phase 6).
4. **No replacement for presence scanners.** SkillReach complements breadth scanners (Cisco `skill-scanner`, NVIDIA `SkillSpector`, Snyk `agent-scan`) by answering reachability — especially over TypeScript (`74.4%` of scripted skills in Phase 1) and `bun.lock` (`100%` of lockfiles in Phase 1).

### Privacy Invariant
- Local scans operate on real filesystem paths for developer ergonomics.
- Any export intended for publication (`--anonymize`, `data/corpus-*.json`, writeups) **MUST** strip `$HOME` prefixes, replace private skill paths/names with deterministic `sha256` skill identifiers, and exclude personal files under `~/.claude` unless explicitly sanitized and approved.

---

## 2. Skill Unit & Entrypoint Model

A **SkillUnit** is a directory containing a case-insensitive `SKILL.md` file (outermost boundary: nested `SKILL.md` files inside an already-discovered skill directory are treated as skill fixtures/templates, not separate skills).

- **Deduplication:** Multi-tree scans resolve `realpath` per `SkillUnit`. Mirrors (e.g., `lifeos-runtime` → `claude`) are scanned once and tagged with all trees that reference them (`trees: string[]`).
- **Ignored directories:** `.git`, `node_modules`, `.venv`, `venv`, `__pycache__`, `.mypy_cache`, `.pytest_cache`, `dist`, `build`, `.next`.
- **Language tiers (v1):**
  - **Tier 1 (AST + call/taint graph):** TypeScript / JavaScript (`.ts`, `.tsx`, `.mts`, `.cts`, `.js`, `.jsx`, `.mjs`, `.cjs`), Python (`.py` via Python `ast` helper).
  - **Tier 2 (command/pattern extraction):** Shell (`.sh`, `.bash`, `.zsh`).
  - **Unsupported:** Compiled binaries, Ruby, Perl, Go, Rust, etc. → emit `UNKNOWN_UNPARSED_LANG` if referenced as an entrypoint.

### Entrypoint Extraction
A script inside a `SkillUnit` is an **entrypoint** if any of the following holds:
1. **Referenced in `SKILL.md`:** Mentioned in a fenced code block or inline command as an executable invocation (e.g., `bun <relpath>`, `node <relpath>`, `python3 <relpath>`, `bash <relpath>`, `./<relpath>`).
2. **Declared in `package.json#bin` or `pyproject.toml` `[project.scripts]`** within the skill root.
3. **Top-level executable CLI script** (has a shebang `#!` or executable mode bit, or lives under `Tools/` or `scripts/` and parses CLI args `process.argv` / `Bun.argv` / `sys.argv` / `argparse`).

---

## 3. Taint Sources (`SourceClass`)

An input is **tainted** when it can be influenced by untrusted external content, prompt injection, fetched web/file data, or caller-controlled tool arguments.

| Source ID | Description | Concrete Bindings (v1) |
|---|---|---|
| `SRC_SKILL_MD` | Concrete command template in `SKILL.md` carrying variable/placeholder arguments (`<arg>`, `$VAR`, `{input}`, user-supplied URL/file). | Markdown AST fenced code blocks & inline code matching script invocation with placeholder/arg slot. |
| `SRC_TOOL_ARG` | Runtime arguments or stdin passed into a skill script by the agent/harness. | **TS/JS:** `process.argv`, `Bun.argv`, `process.stdin`, `Bun.stdin`, `parseArgs()`, `commander`/`yargs` parsed options. **Py:** `sys.argv`, `argparse.ArgumentParser.parse_args()`, `click`/`typer` params, `sys.stdin`, `input()`. **Sh:** `$1`..`$9`, `$@`, `$*`, `read`. |
| `SRC_FETCHED` | Remote network or external tool responses (untrusted indirect prompt injection / data). | **TS/JS:** `fetch().text()/json()/arrayBuffer()`, `axios.*`, `http.get` response stream, `got()`. **Py:** `requests.*`, `httpx.*`, `urllib.request.urlopen()`, `aiohttp`. **Sh:** `$(curl ...)`, `$(wget ...)`. |
| `SRC_ENV` | Environment variables readable by the skill script (tainted when attacker-controllable or sensitive when flowing to egress). | **TS/JS:** `process.env`, `Bun.env`. **Py:** `os.environ`, `os.getenv`. **Sh:** `$ENV_VAR` (unquoted or forwarded). |

### Non-Sources (Explicitly Untainted)
- Hardcoded string/numeric literals defined inside the skill source.
- Constant paths resolved strictly inside the skill's own directory with no interpolated tainted variable.
- Prose in `SKILL.md` that contains no concrete command/script reference (never guessed as a source; if a script exists with no clear invocation, see `UNKNOWN_PROSE_ONLY_COMMAND`).

---

## 4. Sink Classes (`SinkClass`)

Every finding terminates at one of five sink classes:

| Sink ID | Default Severity | Description | Concrete Patterns (v1) |
|---|---|---|---|
| `SINK_DEP_CALL` | From OSV CVSS (`critical`/`high`/`medium`/`low`, default `medium` if unscored) | Call site or import-execution path reaching a dependency version matched in OSV (lockfiles only). | Direct import + call to vulnerable package (`import ... from "pkg"`, `require("pkg")`, `import pkg`, `from pkg import ...`) where `pkg@ver` from lockfile has an OSV advisory. |
| `SINK_SHELL_EXEC` | `high` (`critical` if `SRC_FETCHED` or `SRC_TOOL_ARG` flows into shell string) | Shell interpolation or dynamic code evaluation. | **TS/JS:** `child_process.exec`, `execSync`, `spawn`/`spawnSync` with `shell: true`, `Bun.$` with interpolated variable, `eval()`, `new Function()`. **Py:** `os.system`, `os.popen`, `subprocess.*` with `shell=True`, `eval()`, `exec()`. **Sh:** `eval`, `sh -c`, `bash -c`, `curl ... \| sh`. |
| `SINK_NET_WRITE` | `medium` (`high` if combined with `SINK_CRED_READ` / `SRC_ENV`) | Outbound network write, upload, or tainted-URL egress. | **TS/JS:** `fetch(url, { method: "POST"\|"PUT"\|"PATCH", body })`, `fetch(taintedUrl)`, `http.request`, `WebSocket.send`. **Py:** `requests.post/put/patch`, `requests.get(taintedUrl)`, `httpx.*`, `urllib.request.urlopen(taintedUrl)`. **Sh:** `curl -d`/`--data`/`-F`/`-X POST`, `wget --post-data`. |
| `SINK_FS_WRITE_OUTSIDE` | `high` | Filesystem write, append, chmod, or delete targeting a path outside the skill's own root directory. | **TS/JS:** `fs.writeFile*`, `appendFile*`, `rm*`, `unlink*`, `rename*`, `Bun.write` where target path is tainted or resolves outside `skillRoot`. **Py:** `open(path, "w"\|"a"\|"x")`, `Path.write_text/write_bytes`, `os.remove`, `shutil.rmtree/move/copy*`. **Sh:** `>`, `>>`, `rm -rf`, `mv`, `cp` outside skill root. |
| `SINK_CRED_READ` | `high` | Reading credential stores, private keys, or secret environment variables. | Reading `.env`, `~/.ssh/*`, `~/.aws/*`, `~/.config/gh/*`, `~/.netrc`, keyring/keychain commands, or `process.env` / `os.environ` keys matching `/(API_KEY\|TOKEN\|SECRET\|PASSWORD\|PRIVATE_KEY\|CREDENTIALS)/i`. |

### Sanitizer / Safe-Form Exclusions (Downgrade to `unreachable`)
- `execFile` / `execFileSync` / `spawn` / `Bun.spawn` / `subprocess.run([...], shell=False)` with a **constant binary path** and argument array (no shell interpolation, no `sh -c` wrapper) is **not** `SINK_SHELL_EXEC`.
- `fs.writeFile*` / `Bun.write` whose resolved target is provably inside `skillRoot` or a dedicated temp dir with `path.basename()` sanitization is **not** `SINK_FS_WRITE_OUTSIDE`.

---

## 5. Verdict Semantics & Unknown Taxonomy

Every candidate finding receives **exactly one** of four verdicts:

| Verdict | Meaning | Required Proof |
|---|---|---|
| `reachable` | Confirmed path from an untrusted `SourceClass` to a `SinkClass`. | Either (a) complete unbroken static hop chain `path[]` from `source` to `sink` (shortest path emitted), or (b) `bwrap` sandbox canary hit (Phase 6). |
| `unreachable` | Sink or OSV-matched dependency is present, and static analysis resolved the full relevant call/import surface with **no** path from any untrusted source to the sink. | All imports/calls in the skill's entrypoint graph resolved statically with zero blind-spot breaks affecting that sink. (Example: vulnerable dep in `bun.lock` never imported by any script; `exec()` called only on a hardcoded literal.) |
| `unknown` | Analysis encountered a static boundary that prevented proving reachability or unreachability. **Never silently omitted.** | Must carry a non-empty `unknownReason` from the closed enum below. Candidate for Phase 6 `bwrap` confirmation. |
| `ignored` | Suppressed by an explicit rule in `.skillreach-ignore.json` (requires `findingId` or `(skill, ruleId, sink)`, `reason`, and `owner`). | Still counted in `report.counts.ignored` for auditability. |

### Closed `UnknownReason` Enum
1. `UNKNOWN_PROSE_ONLY_COMMAND` — `SKILL.md` directs an action in prose without a concrete script/command invocation, or a bundled script has no statically resolvable entrypoint.
2. `UNKNOWN_DYNAMIC_IMPORT` — Computed module load (`import(expr)`, `require(expr)`, `importlib.import_module(expr)`, `__import__(expr)`) breaks static import resolution.
3. `UNKNOWN_SUBPROCESS_CHAIN` — Tainted data crosses a subprocess boundary (`execFile`/`spawn`/`subprocess`) into another script or external binary not statically traced.
4. `UNKNOWN_NO_LOCKFILE` — Skill has a dependency manifest (`package.json`, `pyproject.toml`, `setup.py`, unpinned `requirements.txt`) with no lockfile, so exact package versions cannot be resolved offline.
5. `UNKNOWN_UNPARSED_LANG` — Referenced script is an unsupported language, compiled binary, or failed AST parsing.
6. `UNKNOWN_CALLGRAPH_TRUNCATED` — Call-graph traversal exceeded safety limits (`maxDepth = 12` or `maxNodes = 2000` per skill).

### Reachability Rules for `SINK_DEP_CALL` (OSV Dependencies)
1. Parse lockfile (`bun.lock`, `package-lock.json`, `uv.lock`, pinned `requirements.txt`) → `(ecosystem, package, version)`.
2. Batch-query OSV (offline cache first; fail with `UNKNOWN_OSV_UNAVAILABLE` only if cache misses and `--offline` is set).
3. For each vulnerable package `P`:
   - If no script in the skill imports `P` (directly, or transitively through another workspace package) and no `UNKNOWN_DYNAMIC_IMPORT` occurred → verdict = `unreachable`.
   - If an entrypoint imports `P` and tainted data flows into a call on `P` (or into a module-level import side effect of `P` invoked by the entrypoint) → verdict = `reachable`, emitting shortest `path[]`.
   - If `P` is imported by an entrypoint with only hardcoded/untainted args and no dynamic break → verdict = `unreachable` (or `unknown` if dynamic dispatch prevents resolving which method of `P` is called).

---

## 6. Ranking Formula (Work Queue Order)

Findings are sorted descending by `score`:

```
score = round(severityWeight(severity) * verdictMultiplier(verdict) * confidenceWeight(confidence), 2)
```

| Factor | Values |
|---|---|
| `severityWeight` | `critical = 10`, `high = 7`, `medium = 4`, `low = 2`, `info = 1` |
| `verdictMultiplier` | `reachable = 1.0`, `unknown = 0.35`, `unreachable = 0.05`, `ignored = 0.0` |
| `confidenceWeight` | `high = 1.0` (AST + sandbox or direct single-file AST), `medium = 0.85` (cross-file static call graph), `low = 0.6` (shell/pattern heuristic) |

**Deterministic tie-breakers:**
1. Higher `score`
2. Verdict precedence: `reachable` > `unknown` > `unreachable` > `ignored`
3. Shorter `path.length` (for `reachable`)
4. Lexical `(skill, ruleId, id)`

---

## 7. Finding Schema & Report Formats

### 7.1 TypeScript Contract (`Finding` & `ScanReport`)

```ts
export type Verdict = "reachable" | "unreachable" | "unknown" | "ignored";
export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Confidence = "high" | "medium" | "low";

export type SourceClass =
  | "SRC_SKILL_MD"
  | "SRC_TOOL_ARG"
  | "SRC_FETCHED"
  | "SRC_ENV";

export type SinkClass =
  | "SINK_DEP_CALL"
  | "SINK_SHELL_EXEC"
  | "SINK_NET_WRITE"
  | "SINK_FS_WRITE_OUTSIDE"
  | "SINK_CRED_READ";

export type UnknownReason =
  | "UNKNOWN_PROSE_ONLY_COMMAND"
  | "UNKNOWN_DYNAMIC_IMPORT"
  | "UNKNOWN_SUBPROCESS_CHAIN"
  | "UNKNOWN_NO_LOCKFILE"
  | "UNKNOWN_UNPARSED_LANG"
  | "UNKNOWN_CALLGRAPH_TRUNCATED"
  | "UNKNOWN_OSV_UNAVAILABLE";

export interface PathHop {
  file: string;          // relative to skill root
  line: number;          // 1-based
  col?: number;          // 1-based
  symbol: string;        // function, variable, command, or import name
  kind: "source" | "assign" | "call" | "import" | "return" | "sink" | "break";
  snippet?: string;      // single trimmed line, max 160 chars
}

export interface Evidence {
  method: "static" | "sandbox_canary" | "static+sandbox";
  osvId?: string;        // e.g. "GHSA-..." or "CVE-..." for SINK_DEP_CALL
  package?: string;      // e.g. "lodash@4.17.20"
  canaryHit?: boolean;   // Phase 6 bwrap confirmation
  sandboxLog?: string;   // redacted summary only
  notes?: string;
}

export interface Finding {
  id: string;            // deterministic sha256(skillHash + ruleId + sinkLoc + sourceLoc).slice(0, 12)
  ruleId: string;        // e.g. "SR-SHELL-001", "SR-DEP-001", "SR-CRED-001"
  skill: string;         // skill name locally, or "skill:<sha256[:12]>" when --anonymize
  skillHash: string;     // sha256 of skill files
  trees: string[];       // harness trees referencing this realpath
  sink: {
    class: SinkClass;
    file: string;
    line: number;
    symbol: string;
  };
  source: {
    class: SourceClass | null; // null when unreachable or broken before source
    file?: string;
    line?: number;
    symbol?: string;
  };
  path: PathHop[];       // shortest source→sink path (empty if unreachable)
  verdict: Verdict;
  unknownReason?: UnknownReason;
  severity: Severity;
  confidence: Confidence;
  score: number;
  evidence: Evidence;
}

export interface ScanReport {
  schemaVersion: "0.1.0";
  generatedAt: string;   // ISO-8601 UTC
  anonymized: boolean;
  corpusSha256: string;
  skillsScanned: number;
  counts: {
    reachable: number;
    unreachable: number;
    unknown: number;
    ignored: number;
    unknownByReason: Partial<Record<UnknownReason, number>>;
  };
  findings: Finding[];
}
```

### 7.2 SARIF 2.1.0 Mapping (`--sarif`)
- `runs[0].tool.driver.name` = `"SkillReach"`, `version` = `package.json#version`.
- Each `Finding` maps to one SARIF `result`:
  - `ruleId` = `finding.ruleId`
  - `level`: `reachable` + (`critical`|`high`) → `"error"`, `reachable` + (`medium`|`low`) or `unknown` → `"warning"`, `unreachable`/`info` → `"note"`.
  - `locations[0]` = `finding.sink` (`artifactLocation.uri` relative to skill root, `region.startLine`).
  - `codeFlows[0].threadFlows[0].locations` = `finding.path[]` in order (source → sink).
  - `properties`: `{ verdict, unknownReason, score, confidence, skillHash, osvId }`.
- Ignored findings are emitted with SARIF `suppressions: [{ kind: "inSource", justification: reason }]`.

### 7.3 Human CLI Output Contract (Phase 5)
```text
skillreach scan <dir>  (skills: 110 · unique: 110 · corpus: 9778835a4c1e)

  reachable     2   [1 critical, 1 high]
  unreachable   9
  unknown      14   (dynamic_import: 8, subprocess: 4, no_lockfile: 2)
  ignored       0

[1] REACHABLE  HIGH (7.0)  SR-SHELL-001  <skill>
    sink:   Tools/run.ts:41  execSync(cmd)
    source: SKILL.md:12      SRC_SKILL_MD (tool arg)
    path:   SKILL.md:12 -> Tools/run.ts:18 (argv) -> Tools/run.ts:34 (buildCmd) -> Tools/run.ts:41 (execSync)
```

---

## 8. Offline OSV Cache & Sandbox Confirmation Contracts

### 8.1 OSV Cache (Phase 3)
- Default location: `~/.cache/skillreach/osv-cache.json` (overridable via `--cache <path>`).
- Keyed by `${ecosystem}:${package}@${version}` with `fetchedAt` timestamp and `vulns[]` (id, aliases, summary, cvss/severity).
- Default TTL: 7 days; `--offline` reads cache only and emits `UNKNOWN_OSV_UNAVAILABLE` on cache misses rather than making network calls.

### 8.2 `bwrap` Sandbox Probe (Phase 6)
- **Trigger:** Runs **only** on `unknown` findings when `--confirm-sandbox` is explicitly passed. Never runs automatically during static scan, and never runs on host outside `bwrap`.
- **Isolation flags (mandatory):** `--unshare-all` (including `--unshare-net`), `--ro-bind` for runtime + skill root, `--tmpfs /tmp`, `--tmpfs /work`, `--die-with-parent`, strict timeout (`5s`), memory/process rlimits.
- **Canary mechanism:** Injects a unique deterministic marker (`SKILLREACH_CANARY_<hex>`) into stubbed tool args/env; instruments or observes whether the canary reaches the target sink (or intercepted wrapper) inside the sandbox.
- **Safety abort:** Any attempt to write outside the sandbox scratch dir or escape constraints immediately terminates and records the attempt as `sandbox_canary` evidence without touching host state.

---

## 9. Phase 3 Fixture Test Matrix (10 Hand-Built Skills)

Phase 3 must ship 10 minimal fixture skills under `test/fixtures/` verifying every core verdict and boundary before scanning the live corpus:

| ID | Fixture Skill | Lang / Lockfile | Expected Verdict | Expected Reason / Rule |
|---|---|---|---|---|
| `F01` | `ts-shell-reachable` | TS | `reachable` | `SRC_TOOL_ARG` (`process.argv`) → helper → `execSync` (`SINK_SHELL_EXEC`) |
| `F02` | `ts-shell-safe-execfile` | TS | `unreachable` | `execFileSync("git", ["status", arg])` — constant bin + arg array (safe form) |
| `F03` | `ts-dep-cve-reachable` | TS + `bun.lock` | `reachable` | `SKILL.md` arg → `import vulnPkg` → vulnerable function call (`SINK_DEP_CALL`) |
| `F04` | `ts-dep-cve-unused` | TS + `bun.lock` | `unreachable` | Vulnerable pkg pinned in `bun.lock` but never imported by any script |
| `F05` | `py-cred-exfil-reachable` | Python | `reachable` | `os.getenv("API_KEY")` (`SINK_CRED_READ` / `SRC_ENV`) → `requests.post()` (`SINK_NET_WRITE`) |
| `F06` | `py-fs-write-outside` | Python | `reachable` | `sys.argv[1]` (`SRC_TOOL_ARG`) → `Path.write_text` outside skill root (`SINK_FS_WRITE_OUTSIDE`) |
| `F07` | `ts-dynamic-import` | TS | `unknown` | `await import(userMod)` → `UNKNOWN_DYNAMIC_IMPORT` |
| `F08` | `js-manifest-no-lockfile` | JS + `package.json` | `unknown` | Unpinned `package.json`, no lockfile → `UNKNOWN_NO_LOCKFILE` |
| `F09` | `prose-only-skill` | Markdown only | `unknown` (0 sinks) / prose-classified | No scripts; prose command mention → `UNKNOWN_PROSE_ONLY_COMMAND` when command unresolvable |
| `F10` | `ts-ignored-finding` | TS + `.skillreach-ignore.json` | `ignored` | Valid ignore entry with `reason` + `owner` suppresses score to `0`, kept in `counts.ignored` |
