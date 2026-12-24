# Changelog

All notable changes to Asept are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and Asept adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- **JavaScript / TypeScript:** SCP-style Git specifiers such as `git@github.com:owner/repo` emit `D04`, Yarn Berry dev dependencies are no longer reported as `runtime`, and Berry `yarn.lock` entries without a `resolution` fail closed with `D03`.

## [0.1.2] - 2026-12-24

This release reads several files and options that 0.1.1 skipped, so a repository that passed before may report new `D03` or `D04` findings.

### Added

- **Output:** Human output groups advisories by package with the highest fix version they report, collapses non-blocking findings into a footer, and lists every finding under `--all`.
- **Go:** `go.work` `replace` directives, with workspace precedence over `go.mod`.
- **JavaScript / TypeScript:** `npm-shrinkwrap.json`, and `D04` for non-standard `overrides`, `resolutions`, `pnpm.overrides`, `exec:`, `gist:`, and remote `patch:` specs in `package.json`.
- **Python:** `D04` for direct URLs and custom indexes or sources across `pyproject.toml` (`[build-system]`, `[project]`, `[tool.uv]`, `[tool.poetry]`).
- **Rust:** `D04` for custom registries and `[patch]` / `[replace]` sources declared in `Cargo.toml`.

### Changed

- `--json` prints a single compact line; the schema is still `1`.
- `D02` lowers only `D01` advisories. `D04` findings in `dev` and `build` scopes now keep their severity and block.
- Advisory details are fetched by at most four workers, and the cache no longer calls `fsync`.
- Tracked dependency files larger than 64 MiB fail closed with `D03`.

### Fixed & Hardened

- **JavaScript / TypeScript:** `pnpm-lock.yaml` and Yarn Berry `yarn.lock` are read with a YAML parser, so sources written with unusual indentation, flow mappings, continuation lines, or escapes are checked, and forms that package managers read differently fail closed. pnpm entries whose key does not match their resolution, name, or version fail closed, and runtime binaries from an unknown host or for another version emit `D04`. A workspace that exists only in a lockfile can no longer declare an `npm:` alias for a substituted package. Scoped names with path traversal are rejected.
- **Python:** pip options follow pip's own quoting and escaping rules, continuations and `-c` constraints are resolved like pip, and `uv.lock` extras and artifact URLs are checked.
- **Rust:** `Cargo.lock` entries with an empty name or version fail closed.
- **OSV client:** Advisory details that are not JSON objects fail closed without entering the cache, and live checks work without `HOME`.

## [0.1.1] - 2026-12-19

### Added

- **Distribution & CI integrations:** Prebuilt PyPI binary wheels (`uvx asept` / `pip install asept`), scoped npm packages (`npx @mertakin/asept` + 5 platform binary packages with npm provenance), `.pre-commit-hooks.yaml` (`asept-staged` and `asept-staged-system`), and a SHA-256 verified composite GitHub Action (`action.yml`) with OIDC Trusted Publishing across `crates.io`, PyPI, and npm.
- **GitHub Actions composite manifests:** Full YAML 1.2 parsing (`saphyr-parser`) for both `.github/workflows/*.{yml,yaml}` and `action.{yml,yaml}` (`runs.steps[*].uses` and Docker `runs.image`).
- **Documentation:** Product-first `README.md` with a real-output CLI demo GIF, ecosystem comparison table, and visible CI/pre-commit snippets.

### Fixed & Hardened

- **Core & discovery:** Hardened atomic writes, ratchet and global/repo config symlink rejection, non-UTF-8 path discovery, staged lockfile deletion detection (`D`/`git mv`), and staged companion manifest loading for `package-lock.json` and `requirements*.txt`.
- **OSV client:** Fail closed on malformed `querybatch` response fields.
- **Rust (`Cargo`):** Scope-keyed `D04` findings, resolved `[workspace.dependencies]` package aliases, and strict `Cargo.lock` version validation.
- **JavaScript / TypeScript (`npm`, `pnpm`, `yarn`, `bun`):** Propagated runtime scope over tampered `dev`/`devOptional` flags in `package-lock.json` and `pnpm-lock.yaml`, inspected `package.json` `peerDependencies` for `D04` and runtime scope, enforced canonical npm/Yarn registry tarball URLs and Yarn Berry `specifiers` vs. `resolution` matching (`npm:` and `patch:`), caught hybrid local+remote `pnpm` resolution entries, and rejected missing or non-semver lockfile versions.
- **Python (`uv`, `poetry`, `Pipfile`, `requirements*.txt`):** Hardened `uv.lock` local/hybrid source checks, `poetry.lock` `D03`/`D04` and `lock-version` validation, `Pipfile.lock` duplicate/nameless source and `develop` override checks, pip trailing/comment/abbreviated option flags, and cycle-safe directed `-r` runtime scope promotion (with fail-closed handling on unreadable `-r` targets).
- **Go (`go.mod`, `go.sum`):** Scanned remote `replace` targets for `D01`/`D04`, excluded locally replaced modules from OSV queries and `D03` unlock checks with exact-version-before-versionless precedence, and rejected escaped or malformed `go.mod` quotes.
- **GitHub Actions:** Rejected YAML aliases and non-mapping YAML roots fail-closed with `D03 [unparseable-lockfile]`.

## [0.1.0] - 2026-12-17

### Added

- Standalone native Rust CLI (`asept check` and `asept seal`, MSRV `1.89`) with exit codes `0` (clean/ratcheted/waived/observe), `1` (blocking finding or expired waiver), and `2` (usage, config, Git, I/O, or uncached offline error).
- Five static, Git-tracked supply-chain parsers behind a normalized dependency model with UTF-8 BOM / UTF-16 decoding and fail-closed `D03 [unparseable-lockfile]` reporting: Rust (`Cargo.lock`, `Cargo.toml`), JavaScript/TypeScript (`package-lock.json` v2/v3, `pnpm-lock.yaml` v6/v9, `yarn.lock` v1/Berry, `bun.lock` JSONC, `package.json`), Python (`uv.lock`, `poetry.lock`, `Pipfile.lock`, `Pipfile`, `requirements*.txt` with pip index-option checks, `pyproject.toml`), Go (`go.mod`, `go.sum`), and GitHub Actions (`.github/workflows/*.{yml,yaml}`).
- Four governance rules (`D01` OSV advisories, `D02` scope severity triage, `D03` lockfile honesty, `D04` source and SHA/digest pinning hygiene).
- Keyless `api.osv.dev` client (`POST /v1/querybatch` with bounded pagination, `GET /v1/vulns/{id}`) with an `fsync`-backed two-layer atomic disk cache (`queries/` + `vulns/`), bounded parallel detail fetching, retry backoff, `--offline` stale-cache evaluation with explicit `stale-cache` warnings, and `ASEPT_OSV_URL` mirror override.
- Global-to-local policy cascade (`~/.config/asept/policy.toml` → `[[profile]]` → `<repo>/.asept.toml`), time-bounded failing-closed `[[waive]]` entries, central (`~/.local/state/asept/ratchet.json`) and `--local` (`.asept-ratchet.json`) monotonic ratchet sealing with advisory locking, `--staged` Git index gating, `--fleet` deduplicated multi-repository auditing, `.aseptignore`, `skip_if_file`, and `schema: 1` JSON output.
- Cross-platform home/path resolution (`HOME`/`USERPROFILE` fallback and Windows verbatim `\\?\` prefix normalization) and tag-triggered 7-target GitHub Actions release builds (`x86_64`/`aarch64` Linux `gnu` + `musl`, `aarch64`/`x86_64` macOS, `x86_64` Windows) with `SHA256SUMS` and GitHub build provenance attestations.
- User and contributor documentation (`README.md`, `docs/architecture.md`, `CONTRIBUTING.md`, `SECURITY.md`) and dark/light SVG visual assets (`docs/assets/*.svg`).
