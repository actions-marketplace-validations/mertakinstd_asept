# Changelog

All notable changes to Asept are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and Asept adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-17

### Added

- Standalone native Rust CLI (`asept check` and `asept seal`, MSRV `1.89`) with exit codes `0` (clean/ratcheted/waived/observe), `1` (blocking finding or expired waiver), and `2` (usage, config, Git, I/O, or uncached offline error).
- Five static, Git-tracked supply-chain parsers behind a normalized dependency model with UTF-8 BOM / UTF-16 decoding and fail-closed `D03 [unparseable-lockfile]` reporting: Rust (`Cargo.lock`, `Cargo.toml`), JavaScript/TypeScript (`package-lock.json` v2/v3, `pnpm-lock.yaml` v6/v9, `yarn.lock` v1/Berry, `bun.lock` JSONC, `package.json`), Python (`uv.lock`, `poetry.lock`, `Pipfile.lock`, `Pipfile`, `requirements*.txt` with pip index-option checks, `pyproject.toml`), Go (`go.mod`, `go.sum`), and GitHub Actions (`.github/workflows/*.{yml,yaml}`).
- Four governance rules (`D01` OSV advisories, `D02` scope severity triage, `D03` lockfile honesty, `D04` source and SHA/digest pinning hygiene).
- Keyless `api.osv.dev` client (`POST /v1/querybatch` with bounded pagination, `GET /v1/vulns/{id}`) with an `fsync`-backed two-layer atomic disk cache (`queries/` + `vulns/`), bounded parallel detail fetching, retry backoff, `--offline` stale-cache evaluation with explicit `stale-cache` warnings, and `ASEPT_OSV_URL` mirror override.
- Global-to-local policy cascade (`~/.config/asept/policy.toml` → `[[profile]]` → `<repo>/.asept.toml`), time-bounded failing-closed `[[waive]]` entries, central (`~/.local/state/asept/ratchet.json`) and `--local` (`.asept-ratchet.json`) monotonic ratchet sealing with advisory locking, `--staged` Git index gating, `--fleet` deduplicated multi-repository auditing, `.aseptignore`, `skip_if_file`, and `schema: 1` JSON output.
- Cross-platform home/path resolution (`HOME`/`USERPROFILE` fallback and Windows verbatim `\\?\` prefix normalization) and tag-triggered 7-target GitHub Actions release builds (`x86_64`/`aarch64` Linux `gnu` + `musl`, `aarch64`/`x86_64` macOS, `x86_64` Windows) with `SHA256SUMS` and GitHub build provenance attestations.
- User and contributor documentation (`README.md`, `docs/architecture.md`, `CONTRIBUTING.md`, `SECURITY.md`) and dark/light SVG visual assets (`docs/assets/*.svg`).
