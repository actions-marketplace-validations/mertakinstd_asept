<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hero-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/hero-light.svg">
    <img alt="asept: freeze existing dependency debt, block new risk" src="docs/assets/hero-light.svg" width="100%">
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
  <a href="#limits">Limits</a> &nbsp;·&nbsp;
  <a href="#ci--pre-commit">CI &amp; Pre-commit</a> &nbsp;·&nbsp;
  <a href="#reference">Reference</a> &nbsp;·&nbsp;
  <a href="docs/architecture.md">Architecture</a>
</p>

**Freeze the dependency debt you already have. Block what's new.**

Asept is a single ~4 MB binary that checks the dependencies of **Rust, JS/TS, Python, Go, and GitHub Actions** projects. Run `asept seal` once on an existing repository; after that, checks fail only on findings you have not sealed: known vulnerabilities from [OSV.dev](https://osv.dev), unlocked manifests, packages from outside their official registry, and unpinned Actions. It needs no API key and no language toolchain.

<p align="center">
  <img alt="Asept CLI demo: asept check catches D01, D03, and D04 findings, asept seal ratchets existing debt, and asept check --staged blocks a newly added unpinned action" src="docs/assets/demo.gif" width="100%">
</p>

## Install & quick start

Run without installing:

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

Four commands cover local, CI, and multi-repo use:

```bash
asept check .                # audit a repository (silent, exit 0 when clean)
asept seal . --local         # freeze current findings in .asept-ratchet.json; commit it
asept check --staged         # pre-commit gate for staged dependency and workflow files
asept check ~/code --fleet   # audit every Git repository under a directory
```

Without `--local`, the baseline is stored in your user state directory instead of the repository.

Exit codes: `0` nothing blocking · `1` blocking finding or expired waiver · `2` CLI, config, Git, or uncached offline error.

## Why Asept

- **Adopt it without fixing everything first:** `asept seal` records today's blocking findings as a baseline. They are still counted but no longer fail the check, and fixed ones drop out the next time you seal. Temporary exceptions (`[[waive]]`) need a reason and an expiry date, and fail the check once expired.
- **More than known vulnerabilities:** OSV advisories (`D01`), weighted one severity tier lower for `dev`/`build` dependencies (`D02`); unlocked, unpinned, or unreadable manifests and lockfiles (`D03`); git, URL, and custom-registry sources and unpinned GitHub Actions (`D04`).
- **The same check at commit, in CI, and across repositories:** `--staged` makes no network calls when no dependency or workflow file is staged. `--fleet` shares OSV lookups between repositories, and `--offline` runs from the local cache.
- **One binary, nothing else to install:** Asept reads Git-tracked files directly and never runs `cargo`, `npm`, `pip`, or `go`.

## How Asept compares

| Feature | **Asept** | `osv-scanner` | `Trivy` | `zizmor` |
| :--- | :---: | :---: | :---: | :---: |
| Known vulnerabilities in lockfiles | **Yes** | Yes | Yes | No |
| Baseline file that freezes existing findings (`seal`) | **Yes** | PR diff only | No | No |
| Exceptions that expire on a set date | **Yes** | Yes | Yes | No |
| Fails on missing lockfiles and unpinned requirements | **Yes** | No | No | No |
| Fails on unreadable lockfiles | **Yes** | Yes | No | No |
| Flags git, URL, and custom-registry packages | **Yes** | No | No | No |
| Flags unpinned GitHub Actions | **Yes** | No | No | Yes |
| Lower severity for `dev`/`build` dependencies | **Yes** | Label only | Include or skip | No |
| Staged-files mode for pre-commit (`--staged`) | **Yes** | No | No | No |
| Container images and OS packages | No | Yes | Yes | No |

Compared in December 2026: Asept 0.1.2, osv-scanner 2.8.1, Trivy 0.77.0, zizmor 1.33.1. Asept does not scan secrets or source code and does not open upgrade pull requests.

## Ecosystems

Asept inspects Git-tracked files only (`git ls-files`) and skips `.git/`, `target/`, `node_modules/`, and `.venv/`. Malformed, unreadable, symlinked, or unsupported lockfiles fail closed with `D03 [unparseable-lockfile]`.

| Ecosystem | Tracked files | Scopes | Local checks (`D03` / `D04`) |
| :--- | :--- | :--- | :--- |
| **Rust** | `Cargo.lock`, `Cargo.toml` | `runtime`, `dev`, `build` | Unlocked external manifest; git or custom registry |
| **JS / TS** | `package-lock.json` / `npm-shrinkwrap.json` (v2/v3), `pnpm-lock.yaml` (v6/v9), `yarn.lock` (v1/Berry), `bun.lock` (JSONC), `package.json` | `runtime`, `dev` | Unlocked `package.json`; git, URL, GitHub, or custom registry source |
| **Python** | `uv.lock`, `poetry.lock`, `Pipfile.lock`, `Pipfile`, `requirements*.txt`, `pyproject.toml` | `runtime`, `dev` | Unlocked `pyproject.toml`/`Pipfile`; unpinned `requirements*.txt` (`-r` runtime propagation); git, URL, or custom index |
| **Go** | `go.mod`, `go.sum`, `go.work` | `runtime` | Missing/malformed `go.sum`; remote URL `replace` (local path replaces are skipped) |
| **GitHub Actions** | `.github/workflows/*.{yml,yaml}`, `action.{yml,yaml}` | `ci` | `uses:` or Docker `runs.image` not pinned to 40-char commit SHA or `@sha256:` digest |

## Limits

- **Sealed findings are matched by rule, package, advisory, and scope, not by file or version.** The same finding in another file, or on another version of the package, stays sealed.
- **The repository holds its own settings.** `.asept.toml`, `.aseptignore`, and `.asept-ratchet.json` can relax the check, so review changes to them as you would CI configuration.
- **Only the files listed above are read.** For example, `constraints.txt`, `requirements/*.txt`, `.npmrc`, `.cargo/config.toml`, and workflow `container:` images are not.
- **`dev`/`build` advisories block only when critical.** Advisories without a severity count as medium, so a known-malicious package in `devDependencies` can be reported without blocking.

## CI & pre-commit

**GitHub Actions** (downloads the release binary for Linux, macOS, or Windows and checks its SHA-256):

```yaml
- uses: mertakinstd/asept@<commit-sha>
  with:
    args: check .
```

Commit the `.asept-ratchet.json` from `asept seal --local` so every runner uses the same baseline.

**`pre-commit` framework** (`.pre-commit-config.yaml` — builds from source with Cargo; use `asept-staged-system` if `asept` is already on `PATH`):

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

When offline or when OSV is unreachable, Asept uses cached results of any age, prints a `stale-cache` warning, and exits `2` if a package was never cached.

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
fingerprint = "D01|crates.io|yaml-rust|RUSTSEC-2024-0320|runtime"
reason = "Migrating config loader off yaml-rust in Q1"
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
