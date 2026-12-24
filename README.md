<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hero-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/hero-light.svg">
    <img alt="asept: multi-ecosystem dependency and supply-chain control plane" src="docs/assets/hero-light.svg" width="100%">
  </picture>
</p>

<div align="center">

[![GitHub Release](https://img.shields.io/github/v/release/mertakinstd/asept?style=flat-square&logo=github&logoColor=F2F5F8&label=Release&labelColor=131B25&color=2DD4BF)](https://github.com/mertakinstd/asept/releases/latest)
[![PyPI](https://img.shields.io/pypi/v/asept?style=flat-square&logo=pypi&logoColor=F2F5F8&label=PyPI&labelColor=131B25&color=3776AB)](https://pypi.org/project/asept/)
[![npm](https://img.shields.io/npm/v/%40mertakin%2Fasept?style=flat-square&logo=npm&logoColor=F2F5F8&label=npm&labelColor=131B25&color=CB3837)](https://www.npmjs.com/package/@mertakin/asept)
[![crates.io](https://img.shields.io/crates/v/asept?style=flat-square&logo=rust&logoColor=F2F5F8&label=crates.io&labelColor=131B25&color=DEA584)](https://crates.io/crates/asept)
[![GitHub Actions Marketplace](https://img.shields.io/badge/GitHub_Action-Marketplace-2DD4BF?style=flat-square&logo=githubactions&logoColor=F2F5F8&labelColor=131B25)](https://github.com/marketplace/actions/asept-supply-chain-check)

</div>

<p align="center">
  <a href="#install--quick-start">Quick start</a> &nbsp;·&nbsp;
  <a href="#why-asept">Why Asept</a> &nbsp;·&nbsp;
  <a href="#how-asept-compares">Compare</a> &nbsp;·&nbsp;
  <a href="#ecosystems">Ecosystems</a> &nbsp;·&nbsp;
  <a href="#ci--pre-commit">CI &amp; Pre-commit</a> &nbsp;·&nbsp;
  <a href="#reference">Reference</a> &nbsp;·&nbsp;
  <a href="docs/architecture.md">Architecture</a>
</p>

**Asept** is a single ~4 MB Rust binary that enforces dependency and supply-chain hygiene across **Rust, JS/TS, Python, Go, and GitHub Actions**—with keyless [OSV.dev](https://osv.dev) queries, zero target-repo toolchains, and one policy from `git commit` to multi-repo fleet audits.

Adopt it on existing repositories in one command: freeze legacy debt with `asept seal`, then block only **new** vulnerabilities, unlocked manifests, non-standard package sources, and unpinned GitHub Actions before they merge.

<p align="center">
  <img alt="Asept CLI demo: asept check catches D01, D03, and D04 findings, asept seal ratchets existing debt, and asept check --staged blocks only newly introduced risk" src="docs/assets/demo.gif" width="100%">
</p>

## Install & quick start

Run immediately without installing a Rust toolchain:

```bash
uvx asept check .                  # Python (PyPI binary wheel)
npx @mertakin/asept check .        # Node.js (npm platform binary)
```

Or install globally:

- **PyPI:** `pip install asept` ([pypi.org/project/asept](https://pypi.org/project/asept))
- **npm:** `npm install -g @mertakin/asept` ([npmjs.com/package/@mertakin/asept](https://www.npmjs.com/package/@mertakin/asept))
- **Cargo prebuilt:** `cargo binstall asept` ([cargo-binstall](https://github.com/cargo-bins/cargo-binstall))
- **Cargo from source** (`Rust 1.89+`): `cargo install asept --locked`
- **Prebuilt binaries:** Linux (`x86_64`/`aarch64`, `gnu` & static `musl`), macOS (Apple Silicon & Intel), and Windows (`x86_64`) on [GitHub Releases](https://github.com/mertakinstd/asept/releases) (`SHA256SUMS` + build provenance attestations).

<details>
<summary><strong>Supported prebuilt platforms by install channel</strong></summary>

| Platform | Arch | PyPI (`uvx`/`pip`) | npm (`npx`) | `cargo binstall` & GitHub Releases |
| :--- | :--- | :---: | :---: | :---: |
| **Linux** | `x86_64` | Yes (`musl`) | Yes (`musl`) | `gnu` & static `musl` |
| **Linux** | `aarch64` | Yes (`musl`) | Yes (`musl`) | `gnu` & static `musl` |
| **macOS** | `arm64` (Apple Silicon) | Yes | Yes | Yes |
| **macOS** | `x86_64` (Intel) | Yes | Yes | Yes |
| **Windows** | `x86_64` | Yes | Yes | Yes (`.zip`) |

</details>

Four commands cover local pre-commit, CI, and multi-repo audits:

```bash
asept check .                # audit repo (silent + exit 0 when clean)
asept seal .                 # freeze current blocking debt centrally (--local for CI)
asept check --staged         # pre-commit gate: reads Git index only, 0 I/O if untouched
asept check ~/code --fleet   # audit all Git repos under a directory with deduplicated OSV batches
```

Exit codes: `0` clean, ratcheted, waived, or observe · `1` blocking finding or expired waiver · `2` CLI, config, Git, or uncached offline error.

## Why Asept

- **Zero alert fatigue on day one (`observe -> ratchet -> block`):** `asept seal` freezes existing findings by version-free fingerprint (`rule|ecosystem|package|advisory|scope`) and automatically drops them as they get fixed. Temporary exceptions use `[[waive]]` with a mandatory UTC expiry date that always fails closed once expired.
- **Supply-chain gates beyond CVE matching (`D01`–`D04`):** Combines keyless OSV advisories (`D01`) with scope severity triage (`D02`, downgrading `dev`/`build` advisories by one tier), fail-closed lockfile honesty (`D03`: unlocked manifests, unpinned requirements, malformed or symlinked lockfiles), and source/SHA hygiene (`D04`: git/URL/custom registries, spoofed JS registry tarballs, unpinned GitHub Actions).
- **Fast enough for every commit, scalable to a fleet:** `--staged` inspects only the Git index and exits `0` immediately with zero I/O or HTTP calls when dependency/workflow files are untouched. `--fleet` deduplicates OSV queries across repositories behind a crash-safe two-layer disk cache (`--offline` ready).
- **One static binary, zero target-repo runtimes:** Reads Git-tracked manifests, lockfiles, and workflows directly without running `cargo`, `npm`, `pip`, or `go` and without requiring API keys or SaaS accounts.

## How Asept compares

| Capability | **Asept** | `osv-scanner` | `Trivy` | Ecosystem audits (`cargo-audit`, `npm audit`, …) | `Dependabot` / `Renovate` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Single standalone binary, zero repo toolchains | **Yes** | Yes | Yes | No (per-language) | SaaS / Bot |
| Keyless OSV vulnerability checks (`D01`) | **Yes** | Yes | Yes | Varies | Alerts / PRs |
| Scope severity triage (`runtime` vs `dev`/`build`, `D02`) | **Yes** | Partial | Partial | Varies | No |
| Fail-closed lockfile honesty & malformed checks (`D03`) | **Yes** | No | No | No | No |
| Source hygiene, tarball verification & Actions SHA pinning (`D04`) | **Yes** | No | Separate checks | No | Partial |
| Monotonic `seal` ratchet + fail-closed expiring waivers | **Yes** | Ignore file | Ignore file | Ignore file | No |
| Zero-I/O `--staged` Git-index pre-commit gate | **Yes** | No | No | No | No |
| Deduplicated local multi-repo `--fleet` audit | **Yes** | No | No | No | Org-level SaaS |

**Focused boundary:** Asept intentionally governs dependency and workflow supply-chain posture (`D01`–`D04`) only. Container images and OS packages (`Trivy`/`Grype`), secret scanning (`gitleaks`), code SAST, and automated upgrade PRs (`Dependabot`/`Renovate`) stay in dedicated tools that pair cleanly alongside Asept.

## Ecosystems

Asept inspects Git-tracked files only (`git ls-files`) and skips `.git/`, `target/`, `node_modules/`, and `.venv/`. Malformed, unreadable, symlinked, or unsupported lockfiles fail closed with `D03 [unparseable-lockfile]`.

| Ecosystem | Tracked files | Scopes | Local checks (`D03` / `D04`) |
| :--- | :--- | :--- | :--- |
| **Rust** | `Cargo.lock`, `Cargo.toml` | `runtime`, `dev`, `build` | Unlocked external manifest; git or custom registry |
| **JS / TS** | `package-lock.json` (v2/v3), `pnpm-lock.yaml` (v6/v9), `yarn.lock` (v1/Berry), `bun.lock` (JSONC), `package.json` | `runtime`, `dev` | Unlocked `package.json`; git, URL, GitHub, custom registry, or spoofed tarball/locator sources |
| **Python** | `uv.lock`, `poetry.lock`, `Pipfile.lock`, `Pipfile`, `requirements*.txt`, `pyproject.toml` | `runtime`, `dev` | Unlocked `pyproject.toml`/`Pipfile`; unpinned `requirements*.txt` (`-r` runtime propagation); git, URL, or custom index |
| **Go** | `go.mod`, `go.sum` | `runtime` | Missing/malformed `go.sum`; remote URL `replace` (local path replaces excluded cleanly) |
| **GitHub Actions** | `.github/workflows/*.{yml,yaml}`, `action.{yml,yaml}` | `ci` | `uses:` or Docker `runs.image` not pinned to 40-char commit SHA or `@sha256:` digest |

## CI & pre-commit

**GitHub Actions** (downloads a SHA-256 verified release binary for Linux, macOS, or Windows):

```yaml
- uses: mertakinstd/asept@<commit-sha>
  with:
    args: check .
```

In CI, run `asept seal --local` once and commit `.asept-ratchet.json` so baselines are shared across runners.

**`pre-commit` framework** (`.pre-commit-config.yaml` — pin `rev` to a commit SHA or release tag; use `asept-staged-system` if `asept` is already on `PATH`):

```yaml
repos:
  - repo: https://github.com/mertakinstd/asept
    rev: <commit-sha>
    hooks:
      - id: asept-staged
```

Or a plain Git hook (`.git/hooks/pre-commit`):

```sh
#!/bin/sh
exec asept check --staged
```

## How it works

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/pipeline-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/pipeline-light.svg">
    <img alt="Asept pipeline from Git-tracked manifests and lockfiles through multi-ecosystem parsing, keyless OSV.dev batch querying with two-layer cache, and policy and seal gating" src="docs/assets/pipeline-light.svg" width="100%">
  </picture>
</p>

Offline or OSV-outage runs fall back to the two-layer disk cache (`queries/` + `vulns/`) with an explicit `stale-cache` warning on `stderr` and fail closed (`exit 2`) on any uncached package.

## Reference

<details>
<summary><strong>Policy cascade (<code>policy.toml</code> / <code>.asept.toml</code>), profiles, waivers, and <code>.aseptignore</code></strong></summary>

```toml
# ~/.config/asept/policy.toml (overridden per-repo by <repo>/.asept.toml)
mode = "ratchet"          # "observe" | "ratchet" | "block"
cache_ttl_hours = 12
skip_if_file = [".asept-skip"]

[[profile]]
name = "production"
match_path = ["~/code/services/**"]
mode = "block"

[[waive]]
fingerprint = "D01|crates.io|serde_yaml|RUSTSEC-2024-0320|runtime"
reason = "Migrating config loader off serde_yaml in Q1"
expires = "2027-03-31"    # required UTC date; past expiry always exits 1
```

Exclude subtrees or fleet repos via `.aseptignore` globs (`fixtures/`, `vendor/**`).

</details>

<details>
<summary><strong>CLI flags, JSON output (<code>schema: 1</code>), and environment variables</strong></summary>

```text
asept check [PATH] [--staged] [--fleet] [--json] [--offline] [--all]
asept seal [PATH] [--local]
```

Default human output is action-first (grouping multi-advisory blocking `D01` findings per package with manifest paths, fix versions, and 120-char normalized summaries, while collapsing `ratcheted`/`waived`/`observe` findings into a footer). Pass `--all` to list every finding individually, or `--json` for compact single-line `schema: 1` output with full unmodified summaries.

| Variable | Effect |
| :--- | :--- |
| `ASEPT_CONFIG` | Path to global `policy.toml` (`""` disables global config) |
| `ASEPT_STATE_DIR` / `ASEPT_CACHE_DIR` | Override central `ratchet.json` or two-layer OSV cache directory |
| `ASEPT_OSV_URL` / `ASEPT_OSV_RETRY_MS` | Custom OSV mirror URL (default `https://api.osv.dev`) / retry backoff ms |
| `ASEPT_TODAY_UTC` | Override UTC date (`YYYY-MM-DD`) for deterministic waiver expiry |

Full `schema: 1` JSON output, config path resolution, and rule definitions live in [docs/architecture.md](docs/architecture.md).

</details>

---

[Architecture](docs/architecture.md) · [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md) · [Security](SECURITY.md) · [Apache-2.0 license](LICENSE) · [NOTICE](NOTICE)

<p align="center">
  <br>
  <img src="docs/assets/mark.svg" width="48" alt="Asept mark">
</p>
