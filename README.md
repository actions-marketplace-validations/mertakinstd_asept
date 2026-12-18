<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hero-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/hero-light.svg">
    <img alt="asept: multi-ecosystem dependency and supply-chain control plane" src="docs/assets/hero-light.svg" width="100%">
  </picture>
</p>

<p align="center">
  <a href="#install">Install</a> &nbsp;·&nbsp;
  <a href="#quick-start">Quick start</a> &nbsp;·&nbsp;
  <a href="#ecosystems">Ecosystems</a> &nbsp;·&nbsp;
  <a href="#how-it-works">How it works</a> &nbsp;·&nbsp;
  <a href="#reference">Reference</a> &nbsp;·&nbsp;
  <a href="docs/architecture.md">Architecture</a>
</p>

**Asept** governs dependency and supply-chain posture across Git repositories from one standalone Rust binary—keyless [OSV.dev](https://osv.dev) queries, zero target-repo toolchains, and one policy from pre-commit to fleet audit.

Unlike standalone advisory scanners such as `osv-scanner`, Asept pairs keyless OSV checks (`D01`) with `D02` scope triage, `D03` lockfile honesty, `D04` source/SHA pinning, monotonic `seal`, and fail-closed expiring `[[waive]]` in one policy engine. It stays strictly focused on dependencies and workflow pinning (`D01`–`D04`); secrets (`gitleaks`), container/OS scanning (`Trivy`), and automated upgrade PRs (`Renovate`/`Dependabot`) remain separate tools.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/workflow-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/workflow-light.svg">
    <img alt="Asept workflow: check catches D01 and D04 while downgrading dev findings under D02, seal ratchets existing debt centrally, and expiring waivers fail closed" src="docs/assets/workflow-light.svg" width="100%">
  </picture>
</p>

## Install

- **Python** ([PyPI](https://pypi.org/project/asept)): `uvx asept check .` or `pip install asept`
- **Node.js** ([npm](https://www.npmjs.com/package/@mertakin/asept)): `npx @mertakin/asept check .` or `npm install -g @mertakin/asept`
- **Cargo prebuilt** ([cargo-binstall](https://github.com/cargo-bins/cargo-binstall)): `cargo binstall asept`
- **Cargo from source** (`Rust 1.89+` and `git`): `cargo install asept --locked`
- **Prebuilt binaries:** Linux (`x86_64`/`aarch64`, `gnu` & static `musl`), macOS (Apple Silicon & Intel), and Windows (`x86_64`) on [GitHub Releases](https://github.com/mertakinstd/asept/releases) (`SHA256SUMS` + build provenance attestations).

## Quick start

```bash
asept check .                # audit repo (silent + exit 0 when clean)
asept seal .                 # freeze current blocking debt centrally (--local for repo file)
asept check --staged         # pre-commit gate: reads only the Git index, 0 I/O if untouched
asept check ~/code --fleet   # audit all Git repos under a directory with deduplicated OSV batches
```

Exit codes: `0` clean, ratcheted, waived, or observe · `1` blocking finding or expired waiver · `2` CLI, config, Git, or uncached offline error. In CI, pass `--local` to `asept seal` and commit `.asept-ratchet.json` so baselines are shared across runners.

## Ecosystems

Asept reads Git-tracked files only (`git ls-files`) and skips `.git/`, `target/`, `node_modules/`, and `.venv/`.

| Ecosystem | Tracked files | Scopes | Local checks (`D03` / `D04`) |
| :--- | :--- | :--- | :--- |
| **Rust** | `Cargo.lock`, `Cargo.toml` | `runtime`, `dev`, `build` | Unlocked external manifest; git or custom registry |
| **JS / TS** | `package-lock.json` (v2/v3), `pnpm-lock.yaml` (v6/v9), `yarn.lock` (v1/Berry), `bun.lock` (JSONC), `package.json` | `runtime`, `dev` | Unlocked `package.json`; git, URL, GitHub, or non-canonical package sources |
| **Python** | `uv.lock`, `poetry.lock`, `Pipfile.lock`, `Pipfile`, `requirements*.txt`, `pyproject.toml` | `runtime`, `dev` | Unlocked `pyproject.toml`/`Pipfile`; unpinned `requirements*.txt`; git, URL, or custom index |
| **Go** | `go.mod`, `go.sum` | `runtime` | Missing `go.sum`; non-local URL `replace` |
| **GitHub Actions** | `.github/workflows/*.{yml,yaml}` | `ci` | `uses:` not pinned to 40-char commit SHA or Docker `@sha256:` |

## How it works

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/pipeline-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/pipeline-light.svg">
    <img alt="Asept pipeline from Git-tracked manifests and lockfiles through multi-ecosystem parsing, keyless OSV.dev batch querying with two-layer cache, and policy and seal gating" src="docs/assets/pipeline-light.svg" width="100%">
  </picture>
</p>

Fingerprints omit versions (`rule|ecosystem|package|advisory|scope`), so ratchets stay stable across affected upgrades and drop findings automatically once fixed. Offline or OSV-outage runs fall back to the two-layer cache with an explicit `stale-cache` warning and fail closed (`exit 2`) on any uncached package.

## Scope & limits

- **Fail-closed parsing:** malformed, unreadable, or unsupported lockfiles report `D03 [unparseable-lockfile]` rather than passing as clean. See [docs/architecture.md](docs/architecture.md#parser-boundaries) for exact per-ecosystem parser boundaries.
- **Static-only inspection:** Asept reads Git-tracked manifests, lockfiles, and workflows directly without executing package managers, resolving live registries, or evaluating language build tags.
- **Focused boundary:** container images & OS packages (`Trivy`/`Grype`), secret scanning (`gitleaks`), code SAST, and automated upgrade PRs (`Dependabot`/`Renovate`) are intentionally out of scope.

## Reference

<details>
<summary><strong>Policy cascade (<code>policy.toml</code> / <code>.asept.toml</code>), pre-commit, GitHub Actions, and waivers</strong></summary>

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

`pre-commit` framework (`.pre-commit-config.yaml` — pin `rev` to a commit SHA or release tag; use `asept-staged-system` if `asept` is already on `PATH`):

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

GitHub Actions (downloads a SHA-256 verified release binary for Linux, macOS, or Windows):

```yaml
- uses: mertakinstd/asept@<commit-sha>
  with:
    args: check .
```

Exclude subtrees or fleet repos via `.aseptignore` globs (`fixtures/`, `vendor/**`).

</details>

<details>
<summary><strong>CLI flags, JSON output, and environment variables</strong></summary>

```text
asept check [PATH] [--staged] [--fleet] [--json] [--offline]
asept seal [PATH] [--local]
```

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
