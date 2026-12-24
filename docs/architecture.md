# Asept Architecture

Asept is a standalone Rust CLI for multi-ecosystem dependency and supply-chain governance (`Rust`, `JavaScript/TypeScript`, `Python`, `Go`, and `GitHub Actions`).

## One-Way Module DAG (`L0..L6`)

All internal modules remain private behind `src/lib.rs`, which exports only the CLI entrypoint facade and `active_rule_ids()`. Imports strictly flow downward through layers `L0..L6`.

| Layer | Modules | Allowed Internal Imports | Responsibility |
| --- | --- | --- | --- |
| `L0` | `ir` | none | Pure data types (zero I/O): `UtcDate`, `Ecosystem`, `Scope`, `Dependency`, `RuleId`, `Severity`, `FindingStatus`, `Fingerprint`, `LocalFinding`, `Finding`, `Warning`, `RepoReport`, `CheckReport`, `SealReport`, `AseptError` |
| `L1` | `store`, `policy`, `ratchet` | `store`: `L0`; `policy`, `ratchet`: `L0`, `store` | Shared atomic write / XDG dir / canonical path primitives, global-to-local `policy.toml` / `.asept.toml` cascade (`[[profile]]`, expiring `[[waive]]`, `today_utc()`), and central/local ratchet loading and atomic sealing |
| `L2` | `discover`, `parsers` (`rust`, `js`, `python`, `go`, `actions`) | `discover`: `L0`, `policy`, `store`; `parsers`: `L0` | Git-tracked / staged / fleet repository discovery (`.aseptignore`, global/profile/repo `skip_if_file`, ignored build/vendor dirs) and ecosystem manifest/lockfile/workflow parsing |
| `L3` | `osv` | `L0`, `store` | Keyless OSV.dev HTTP client (`POST /v1/querybatch`, `GET /v1/vulns/{id}`), 2-layer disk cache, retry backoff, per-key stale ages, and stale-cache/offline handling |
| `L4` | `engine` | `L0`, `L1` (`policy`, `ratchet`), `L2`, `L3` | Linear pipeline: `discover -> parse -> fleet-deduplicated osv -> D01..D04 -> D02 triage + waivers + policy/ratchet -> CheckReport / SealReport` |
| `L5` | `output` | `L0` | Quiet-by-default action-first human output (package-grouped blocking `D01`, normalized summaries, `--all` expansion), compact single-line `schema: 1` JSON output, seal summary output, and unconditional `stderr` warning emission |
| `L6` | `cli` | `L0`, `L4`, `L5` | Minimal hand-written CLI argument parser (`check`, `seal`) and exit-code mapping |

## Live Rule Table

Every rule in this table maps 1:1 to `asept::active_rule_ids()`.

| Rule ID | Name | Scope & Trigger |
| --- | --- | --- |
| `D01` | OSV Advisories | Known vulnerability, unsound, or unmaintained advisories reported by OSV.dev for pinned dependencies and pinned GitHub Actions commits (Actions `D01` matching depends on upstream OSV `GIT` commit-range indexing) |
| `D02` | Scope Severity Triage | Downgrades `D01` OSV advisory severity by one tier for `dev`/`build` scopes (blocking only at effective `>= high`, i.e. raw `critical`), while `runtime`/`ci` keep raw severity (blocking at `>= medium`); `D03` and `D04` integrity/source violations retain raw blocking severity across all scopes |
| `D03` | Lockfile Honesty | Detects `unlocked-manifest` (external dependencies without a sibling/ancestor lockfile), `unpinned-spec` (unpinned `requirements*.txt` specifiers), and `unparseable-lockfile` (malformed, unreadable, or unsupported lockfiles/manifests such as legacy npm v1) with zero live registry resolution |
| `D04` | Source & Pinning Hygiene | Detects `non-standard-source` (git/URL/custom registries, including pip `--index-url`/`--extra-index-url`/`--find-links`, outside canonical ecosystem registries) and `unpinned-action` (GitHub Actions `uses:` not pinned to a 40-char hex commit SHA or Docker digest) |

## Parser Boundaries

Asept parses Git-tracked files statically without executing ecosystem toolchains or querying live registries during parsing:

- **Fail-closed decoding & surface safety:** Malformed, unreadable, symlinked, oversized (>64 MiB), or unsupported lockfiles and manifests (including legacy npm v1 `package-lock.json`) emit `D03 [unparseable-lockfile]` instead of passing silently. UTF-8 BOM and UTF-16 LE/BE inputs are decoded before parsing.
- **JavaScript / TypeScript:** Parses `package-lock.json` (v2/v3), `npm-shrinkwrap.json` (v2/v3), `pnpm-lock.yaml` (v6/v9), `yarn.lock` (v1 and Berry), text JSONC `bun.lock` (Bun 1.2+), and `package.json`. `pnpm-lock.yaml` and Berry `yarn.lock` are read via `saphyr-parser`; YAML anchors, aliases, tags, merge and `__proto__` keys, duplicate keys, multi-line double-quoted scalars, glued `---` markers, and pnpm entries whose key does not match their resolution, name, or version fail closed with `D03 [unparseable-lockfile]`. Legacy binary `bun.lockb` is not parsed.
- **Python:** Parses `uv.lock`, `poetry.lock`, `Pipfile.lock`, `Pipfile`, `requirements*.txt`, and `pyproject.toml` (including `[build-system].requires` and custom source/index `D04`). `requirements*.txt` inspects `--index-url`, `--extra-index-url`, `--find-links`, `-e`/`--editable`, and `-r`/`-c` (both standalone and trailing options on requirement lines): remote includes emit `D04`, while local includes outside the tracked `requirements*.txt` surface fail closed with `D03 [unparseable-lockfile]`.
- **Go:** Reads `go.mod`, `go.sum`, and `go.work` statically without invoking `go list`, evaluating build tags, or walking `vendor/`. `go.work` `replace` directives apply to listed `use` modules with `go.work`-over-`go.mod` precedence (suppressing unlocked `D03` and OSV queries for local replaces, and emitting `D04` and unapplied remote `D01` on `go.work`), remote `replace` targets are scanned by OSV `D01` (with cross-module forks flagged `D04`), local path replaces are skipped, and escaped, malformed, or disallowed directives fail closed with `D03 [unparseable-lockfile]`.
- **GitHub Actions:** Parses `.github/workflows/*.yml|yaml` and `action.yml`/`action.yaml` (`jobs.*.uses`, `jobs.*.steps[*].uses`, `runs.steps[*].uses`, and Docker `runs.image`) via `saphyr-parser` (YAML 1.2). `D04` enforces 40-character hex commit SHAs or 64-character hex Docker `@sha256:` digests; malformed YAML and YAML aliases fail closed with `D03 [unparseable-lockfile]`. `D01` advisory matching depends on upstream OSV.dev `GitHub Actions` `GIT` commit-range indexing.

## CLI Contract

```text
asept check [PATH] [--staged] [--fleet] [--json] [--offline] [--all]
asept seal [PATH] [--local]
asept --help | -h
asept --version | -V
```

- `PATH` defaults to `.` (current working directory). For single-repo `check` and `seal`, `PATH` is resolved to the enclosing Git repository root (`git rev-parse --show-toplevel`) so subdirectory invocations consistently load root policy, `.aseptignore`, and central/local ratchets.
- `--staged` inspects Git-staged dependency/workflow changes (`git diff --cached --name-status --no-renames --diff-filter=AMTD -z`), catching additions, edits, symlink/submodule typechanges (`T`), renames (`D`+`A`), and deleted lockfiles (`D`, loading tracked subtree manifests from the index for `D03`). If no relevant surfaces are affected, exits `0` immediately with zero file reads and zero network calls.
- `--fleet` traverses subdirectories under `PATH` for Git repositories, skipping `.git/`, `target/`, `node_modules/`, `.venv/`, `.worktrees/`, `.aseptignore` matches, and repos containing a `skip_if_file` marker (from global config, fleet root `.asept.toml`, matching `[[profile]]`, or repo `.asept.toml`). Fleet checks deduplicate OSV queries across all repositories sharing the same `cache_ttl_hours` while preserving exact per-repository `stale-cache` warnings.
- `--json` emits compact single-line `schema: 1` JSON to `stdout` containing all findings losslessly (regardless of `--all`).
- `--all` expands human output to list every finding individually across all statuses (including `ratcheted`, `waived`, and `observe`) without package grouping or summary footers.
- `--offline` disables all outbound HTTP requests and evaluates strictly from local cache.
- `asept seal [PATH] [--local]` seals current unwaived blocking finding fingerprints into the central ratchet (`~/.local/state/asept/ratchet.json` by default) or repo-local `.asept-ratchet.json` (`--local`).

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | No blocking findings (clean, observe-only, waived, or ratcheted), or `asept seal` succeeded |
| `1` | One or more `blocking` findings or `expired-waiver` findings detected |
| `2` | CLI usage error, invalid configuration/ratchet/ignore file, Git/IO error, or uncached package in offline/unreachable mode |

## Policy Cascade & Expiring Waivers

Global config path resolution:
1. `$ASEPT_CONFIG`: if set to `""`, global config is disabled; if set to a path, that exact file is loaded and missing files fail closed (`exit 2`).
2. Otherwise `$XDG_CONFIG_HOME/asept/policy.toml` (when non-empty), falling back to `$HOME/.config/asept/policy.toml` (or `%USERPROFILE%` on Windows; absent treated as defaults; malformed fails closed with `exit 2`).

Cascade precedence (lowest to highest):
1. Built-in defaults (`mode = "ratchet"`, `cache_ttl_hours = 12`, `skip_if_file = []`)
2. Global `policy.toml` top-level fields
3. Matching `[[profile]]` blocks in declaration order (`match_path` globs match repo basename or full canonical path when containing `/`, with leading `~/` expanded from `$HOME`)
4. Repository-local `<repo>/.asept.toml`

Scalar settings (`mode`, `cache_ttl_hours`) override earlier layers; `skip_if_file` and `[[waive]]` entries are additive. `[[waive]]` entries are supported in global config, profiles, and repo-local `.asept.toml` (with optional `match_path` evaluated uniformly). Each `[[waive]]` requires non-empty `reason`, valid calendar UTC `expires = "YYYY-MM-DD"`, and at least `fingerprint` or `advisory` (unbounded match-all waivers are rejected with `exit 2`).

Status precedence:
1. Matching active waiver (`today_utc <= expires`, overrideable via `ASEPT_TODAY_UTC`) -> `waived` (`exit 0`)
2. Matching expired waiver (`today_utc > expires`) -> `expired-waiver` (always fails closed with `exit 1`, even under `mode = "observe"` or when fingerprinted in a ratchet)
3. Below D02 threshold or `mode = "observe"` -> `observe`
4. `mode = "ratchet"` and fingerprinted in ratchet -> `ratcheted`
5. Otherwise -> `blocking` (`exit 1`)

## Ratchet Sealing

Central ratchet path resolution: `$ASEPT_STATE_DIR/ratchet.json` -> `$XDG_STATE_HOME/asept/ratchet.json` -> `$HOME/.local/state/asept/ratchet.json` (falling back to `%USERPROFILE%` on Windows).

- **Precedence:** If `<repo>/.asept-ratchet.json` exists, Asept reads only the repo-local ratchet file. Otherwise it looks up the repository's canonical path in the central `ratchet.json` (`{ "schema": 1, "repos": { "<canonical-path>": [...] } }`).
- **Monotonic sealing:** `asept seal` writes current unwaived blocking fingerprints atomically, automatically dropping previously sealed findings that have been resolved. Active and expired waivers are never sealed into the ratchet. Running a central `asept seal` while `<repo>/.asept-ratchet.json` exists emits a warning on `stderr` noting local precedence.

## JSON Output Contract (`schema: 1`)

```json
{
  "schema": 1,
  "repos": [
    {
      "root": "/path/to/repo",
      "deps_scanned": 12,
      "findings": [
        {
          "rule": "D01",
          "ecosystem": "crates.io",
          "package": "example",
          "version": "1.0.0",
          "scope": "runtime",
          "manifest_path": "Cargo.lock",
          "advisory": "RUSTSEC-2026-0001",
          "raw_severity": "high",
          "severity": "high",
          "status": "blocking",
          "fingerprint": "D01|crates.io|example|RUSTSEC-2026-0001|runtime",
          "summary": "Advisory summary",
          "fixed_version": "1.0.1",
          "url": "https://osv.dev/vulnerability/RUSTSEC-2026-0001"
        }
      ],
      "warnings": [
        {
          "code": "stale-cache",
          "message": "Using stale OSV cache for 1 package(s) (max age 72000s)",
          "stale_count": 1,
          "max_age_secs": 72000
        }
      ]
    }
  ]
}
```

Valid `status` values are `"blocking"`, `"expired-waiver"`, `"ratcheted"`, `"waived"`, and `"observe"`. For `"waived"` and `"expired-waiver"` findings, optional `"waiver_reason"` and `"waiver_expires"` string fields are included (omitted otherwise).

In human mode, clean runs (`0` findings) produce empty `stdout`. Default human output is action-first: multi-advisory `blocking` `D01` findings for the same `(ecosystem, manifest_path, package, version, scope)` are grouped into one line with max severity, up to 3 advisory IDs (plus `+N`), and natural-version max `(fix: ...)` (noting unfixed counts); single findings include `in <manifest_path>`, `(fix: ...)`, and single-line summaries normalized and capped to 120 characters; `expired-waiver`, `D03`, and `D04` stay ungrouped; and non-blocking `ratcheted`/`waived`/`observe` findings collapse into a `# +... (run with --all to list)` footer. Pass `--all` to list every finding individually, or `--json` for compact single-line `schema: 1` output with full unmodified summaries. Warnings are always printed to `stderr` in both human and `--json` modes.

## Two-Layer OSV Cache & Offline Semantics

Cache root resolution order: `$ASEPT_CACHE_DIR` -> `$XDG_CACHE_HOME/asept` -> `$HOME/.cache/asept` (falling back to `%USERPROFILE%` on Windows).

1. **Layer 1 (`queries/<sha256>.json`):** Maps a canonical dependency query `(ecosystem, name, version, commit)` to `{ fetched_at_unix, vulns: [{ id, modified }] }`. Freshness is governed by `cache_ttl_hours` (default `12`).
2. **Layer 2 (`vulns/<safe-id>.json`):** Stores parsed advisory details `{ id, modified, summary, severity, fixed_version, url }`. When Layer 1 refreshes after TTL expiry and returns the same `(id, modified)` pair, Layer 2 serves the detail with zero `GET /v1/vulns/{id}` requests.
3. **Crash-Safe Atomic Writes & Pagination Cap:** Ratchet files are written to a sibling temporary file, flushed with `sync_all()` (`fsync`), and renamed atomically; disposable OSV cache files use atomic temp-file renames without `fsync`. OSV `/v1/querybatch` pagination is bounded by `MAX_QUERYBATCH_PAGES` (`100` rounds) to prevent infinite token loops.
4. **Stale-Cache, Offline & `HOME`-less Policy:** When `--offline` is set or `api.osv.dev` (or `$ASEPT_OSV_URL`) is unreachable after bounded retries, Asept evaluates using stale Layer 1 + valid Layer 2 entries and emits a `stale-cache` warning on `stderr` and in JSON `warnings[]` (exiting `0` or `1` based on findings). If any required dependency lacks a Layer 1 entry or is missing a Layer 2 detail for a cached vulnerability ID, Asept fails closed with exit code `2`. When no cache directory can be resolved (e.g., `HOME`-less containers without `ASEPT_CACHE_DIR`/`XDG_CACHE_HOME`), live `check` queries OSV directly without disk caching while `--offline` fails closed with exit code `2`.
