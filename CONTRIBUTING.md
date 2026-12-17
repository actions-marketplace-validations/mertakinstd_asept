# Contributing to Asept

Thanks for your interest in contributing to Asept. Keep changes focused, minimal, and verified locally—GitHub Actions runs only on release tags and manual dispatch, not on pull requests.

## Local Verification

Run these checks before opening a pull request (MSRV: Rust `1.89`):

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo deny check
cargo package --locked --list
```

## Architecture & Code Invariants

`tests/architecture_guards.rs` enforces the following rules mechanically:

- **One-way `L0..L6` module DAG:** Lower layers never import upper layers (see [docs/architecture.md](docs/architecture.md)).
- **Private internal facade:** `src/lib.rs` enforces `#![deny(dead_code, unused)]`, keeps all internal modules private, and exports only `active_rule_ids` and `run`.
- **No inline tests or panic shortcuts in `src/`:** Zero `#[cfg(test)]`, `#[allow(`, `.unwrap()`, or `.expect(` in production code.
- **Minimal dependencies:** Asept ships as a small pure-Rust binary (`5` direct crates). Avoid adding new dependencies unless strictly necessary.

## Tests & Spec Bijections

Follow `behavior -> tests/testing.md -> test -> code`:

- Every `#[test]` function in `tests/` must be listed 1:1 in [tests/testing.md](tests/testing.md) with a clear proposition (`testing_md_matches_suite_tests_bijection`).
- Any change to active rule IDs must stay 1:1 with `## Live Rule Table` in [docs/architecture.md](docs/architecture.md) (`live_rule_table_matches_active_rules_bijection`).
- Write external CLI contract tests over temporary Git repositories and the local mock OSV server in `tests/contracts.rs` (gate Unix-only filesystem checks with `#[cfg(unix)]` so Windows stays green).

## Commits, Security & License

- Use lowercase imperative [Conventional Commits](https://www.conventionalcommits.org/) (`feat(parsers): ...`, `fix(osv): ...`, `docs: ...`, `test: ...`).
- Do **not** report security vulnerabilities in public issues or pull requests—follow [SECURITY.md](SECURITY.md).
- By contributing, you agree that your contributions are licensed under the [Apache-2.0](LICENSE) license.
