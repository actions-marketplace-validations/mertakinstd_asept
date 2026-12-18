# Testing Asept

Asept follows strict `behavior -> tests/testing.md -> test -> code` discipline. Production modules under `src/` contain zero inline `#[cfg(test)]` blocks; all verification lives in external integration suites under `tests/` and exercises the compiled `asept` binary or the minimal `src/lib.rs` public facade.

## External Test Boundary

- **Input:** temporary Git repositories containing real manifests, lockfiles, GitHub Actions workflow files, `.aseptignore`, global-to-local policy cascade TOML (`policy.toml`, `.asept.toml`), ratchet JSON, and a local mock OSV HTTP server paired with isolated cache and state directories.
- **Output:** CLI process exit code (`0` clean / observe / ratcheted / waived, `1` blocking / expired-waiver / unparseable / unlocked findings, `2` usage / config / uncached offline / OSV transport errors), human or `--json` stdout, diagnostics and `stale-cache` / `fleet-skip` warnings on stderr, and persisted cache and ratchet files on disk.

Every `#[test] fn` across `tests/**/*.rs` is mechanically locked 1:1 to the tables below by `testing_md_matches_suite_tests_bijection`.

## Test Catalogue

### 1. Architecture, Visibility & Bijection Guards (`tests/architecture_guards.rs`)

| Test | Proposition |
| --- | --- |
| `module_dag_is_strictly_one_way` | Every `src/` module imports only from allowed lower-layer modules in the one-way `L0..L6` DAG. |
| `lib_rs_keeps_internal_modules_private` | `src/lib.rs` enforces `#![deny(dead_code, unused)]`, keeps all internal modules private without re-exports, and exposes only `active_rule_ids` and `run`. |
| `zero_inline_cfg_test_in_src` | No file under `src/` contains an inline `#[cfg(test)]` block. |
| `live_rule_table_matches_active_rules_bijection` | The `## Live Rule Table` in `docs/architecture.md` matches `asept::active_rule_ids()` 1:1 in exact order. |
| `testing_md_matches_suite_tests_bijection` | The backticked test catalogue in `tests/testing.md` has no duplicates and matches every `#[test]` function across `tests/**/*.rs` 1:1. |

### 2. External CLI & Supply-Chain Contracts (`tests/contracts.rs`)

| Test | Proposition |
| --- | --- |
| `rust_surface_d01_d02_d03_d04_and_workspace_skip` | Rust `Cargo.toml`/`Cargo.lock` parsing skips local workspace crates, classifies runtime/dev/build D01 advisories (including unsound/unmaintained informational metadata, fixed version, and advisory URL), flags git sources as D04, and flags unlocked `Cargo.toml` as D03. |
| `js_surface_scoped_nested_dev_promotion_link_skip_d03_d04` | npm `package-lock.json` parsing promotes runtime-reachable scoped packages over dev duplicates, skips `link: true` entries, flags non-npmjs tarballs and `peerDependencies` URLs as D04, and flags unlocked `package.json` as D03 without false-positiving on `peerDependencies`-only manifests. |
| `python_surface_uv_lock_requirements_pyproject_and_zero_network_unpinned` | Unpinned `requirements.txt` and unlocked `pyproject.toml` emit D03/D04 with zero OSV HTTP calls, while `uv.lock` and pinned `requirements-dev.txt` skip editable local packages and classify runtime vs. dev D01 findings. |
| `go_surface_mod_require_missing_sum_and_url_replace` | Go `go.mod`/`go.sum` parsing handles single-line, block, and parenthesized `require`/`replace` directives (including indirect deps, cross-module remote replaces for D04+D01, same-module version-pin overrides, and local path skips) and flags missing `go.sum` as D03. |
| `github_actions_surface_unpinned_tag_sha_osv_commit_and_local_skip` | YAML 1.2 workflow and `action.yml`/`action.yaml` parsing catches flow/quoted/multiline `uses:`, reusable workflows, composite steps, Docker `runs.image`, and non-64-hex `@sha256:` digests as D04, skips `run: \|`, `env:`, `./` local actions, and empty/`---` docs, queries 40-hex SHAs via OSV, and fails closed with D03 on aliases, symlinks, non-mapping roots, and malformed YAML. |
| `osv_two_layer_cache_ttl_modified_offline_stale_and_retry` | OSV client retries transient 503s with the expected `User-Agent`, serves warm cache with zero HTTP calls, refreshes expired Layer-1 TTL with Layer-2 hits on unchanged `modified` and refetches on changed `modified`, warns `stale-cache` when `--offline` or unreachable with stale cache, and fails closed with exit `2` when uncached. |
| `cli_modes_quiet_json_staged_fleet_ignores_and_errors` | Clean human mode exits `0` with empty stdout, `--json` emits `schema: 1`, `--staged` skips non-dependency changes with zero HTTP calls and resolves tracked sibling lockfiles without false D03, `--fleet` honors `skip_if_file`, `.aseptignore`, and `target/` ignores, and invalid flags or `.asept.toml` keys fail with exit `2`. |
| `cargo_virtual_workspace_scopes_and_staged_member_tomls` | Cargo virtual workspaces propagate `[workspace.dependencies]` and member `[dev-dependencies]` scopes across full and `--staged` root `Cargo.lock` runs, and deduplicate member git D04 findings. |
| `npm_workspaces_aliases_dev_optional_file_and_d04_dedup` | npm lockfile parsing skips workspace packages and `file:` entries, resolves aliased packages via `entry.name`, classifies `devOptional` as dev, rejects URL/non-semver `version` fields (D04/D03), and deduplicates git D04 findings across manifest and lockfile. |
| `python_multiline_hashes_editable_compound_pins_and_private_uv_registry` | Python parsing handles multi-line `--hash` pins, distinguishes `-e git+` (D04) from `-e .`, flags compound version pins as D03 without querying bogus names, and flags `@` URLs, private `uv.lock` registries, and hybrid local+remote `uv.lock` sources as D04. |
| `osv_l2_before_l1_cvss_v3_v4_and_querybatch_pagination` | OSV `querybatch` follows `next_page_token` pagination, scores CVSS v3 and v4 vectors accurately, preserves intact offline cache on partial Layer-2 HTTP 500s, and avoids writing dangling Layer-1 entries when Layer-2 disk persistence fails. |
| `policy_cascade_profiles_fleet_skip_and_config_errors` | Global `policy.toml` defaults cascade through matching `[[profile]]` overrides and repo `.asept.toml` overrides, apply global `skip_if_file` in `--fleet`, reject symlinked/dangling repo `.asept.toml`/`.aseptignore` and broken/non-regular global `policy.toml`/`ASEPT_CONFIG` while allowing valid global dotfiles symlinks, and fail closed with exit `2` on missing `ASEPT_CONFIG`, invalid globs, or empty `match_path`. |
| `expiring_waivers_active_expired_fail_closed_and_validation` | `[[waive]]` entries suppress findings on their exact UTC expiry date (`waived`, exit `0`), fail closed one day after expiry (`expired-waiver`, exit `1`) even under `observe` mode or ratchet with human/JSON details, and reject invalid dates, blank reasons, or overly broad waivers with exit `2`. |
| `seal_central_vs_local_precedence_monotonic_drop_and_waiver_exclusion` | `asept seal` writes central state without touching the repo, excludes active and expired waivers (warning on expired), blocks on new findings, monotonically drops resolved findings on re-seal, and honors local `--local` `.asept-ratchet.json` precedence with a shadow warning. |
| `fleet_deduplicated_osv_batching_and_per_repo_stale_warnings` | Fleet checks deduplicate shared packages across repositories into a single cold-cache `POST /v1/querybatch` while attributing offline `stale-cache` warnings exclusively to repositories whose dependencies are stale. |
| `subdir_toplevel_resolution_and_concurrent_central_seal_locking` | Running `check`, `check --staged`, and `seal` from a subdirectory resolves the Git toplevel consistently without splitting central ratchet keys, and 8 concurrent `asept seal` processes preserve all 8 entries under file locking. |
| `skip_if_file_ordering_validation_and_symlink_home_match_path` | Fleet `skip_if_file` skips repos before parsing malformed `.asept.toml`, `.aseptignore` handles trailing-slash directories, invalid `skip_if_file` entries fail closed with exit `2`, symlinked `$HOME` `~/` `match_path` globs match canonical repos, and `USERPROFILE` fallback resolves policy, cache, and central ratchet. |
| `osv_microsecond_vs_nanosecond_modified_matches_l2_without_stale_warnings` | Timestamp precision differences between microsecond `/v1/querybatch` and nanosecond `/v1/vulns/{id}` `modified` values hit Layer-2 cache with zero warm HTTP calls and zero `--offline` stale warnings, while genuine timestamp updates refetch Layer-2 detail. |
| `pnpm_lock_v6_v9_scopes_peers_non_standard_and_no_false_d03` | `pnpm-lock.yaml` v6–v9 suppress D03 on `package.json`, classify runtime/dev scopes across peer suffixes, `peerDependencies`, and `importers`/`snapshots` BFS with runtime-over-dev promotion (blocking `dev: true` downgrades), skip authentic local directories/tarballs without skipping hybrid remote/integrity entries, and flag non-standard tarballs and git sources as D04. |
| `yarn_lock_v1_berry_scopes_staged_and_non_standard` | Yarn v1 and Berry lockfiles suppress D03, isolate nested subapp lockfile ownership, classify `peerDependencies` (manifest and Berry workspace) as runtime scope, preserve `--staged` scope classification without leaking unstaged manifest D04s, skip `__metadata` and `workspace:` entries, accept standard `npm:` and local `patch:` resolutions, and flag non-standard URLs and remote/crafted patches as D04. |
| `bun_lock_jsonc_comments_urls_workspaces_and_non_standard` | `bun.lock` JSONC parsing strips comments and trailing commas, suppresses D03 on `package.json`, skips `workspace:` entries, classifies runtime (including workspace `peerDependencies`) vs. dev transitive scopes, and flags custom tarballs, `github:`, and shorthand `owner/repo#ref` sources as D04 without querying shorthand refs. |
| `python_poetry_lock_pipfile_lock_and_unlocked_manifests` | Unlocked Poetry `pyproject.toml` and `Pipfile` emit D03, while valid `poetry.lock` (`lock-version` 1.x/2.x) and `Pipfile.lock` suppress D03, fail closed on unsupported lock versions or versionless standard packages, classify v1/v2 dev groups and shared default+develop packages while catching `develop` overrides, skip local path/directory entries without skipping remote `file`/`directory` URLs, and flag git/hg/private-index/duplicate/nameless sources as D04. |
| `fail_closed_unparseable_lockfiles_bom_utf16_pip_index_and_fleet_resilience` | Unsupported npm v1/v4/missing `lockfileVersion`, truncated/malformed/wrong-schema, and binary lockfiles fail closed with D03 `unparseable-lockfile`; UTF-8 BOM and UTF-16 LE BOM files decode cleanly; pip `--index-url`/`--extra-index-url`/`--pypi-url`/`--find-links` (standalone, trailing, post-comment, and unambiguous abbreviated flags) and remote `-r`/`-c` emit D04 while untracked local `-r`/`-c` fail closed with D03; unreadable fleet subdirectories warn `fleet-skip` without aborting; and infinite OSV pagination fails closed with exit `2`. |
| `discovery_deleted_lockfile_and_symlink_fail_closed` | Unstaged and `--staged` lockfile deletions (`D`) and renames (`git mv`) trigger D03 `unlocked-manifest` within the deleted lockfile's subtree without false noise; dangling, external-file, intermediate-directory, and staged mode-120000/`T` symlinks fail closed with D03 `unparseable-lockfile`; committed symlink or `.aseptignore`-d lockfiles do not suppress staged D03; and staged 0-byte `go.sum` fails closed. |
| `parsers_fail_closed_on_malformed_yarn_pnpm_and_go` | Malformed `yarn.lock`, `pnpm-lock.yaml` (including unsupported v5/v10), `bun.lock` (including missing/v2 `lockfileVersion`), `go.mod` (including escaped/malformed quotes and invalid `replace` paths), and `go.sum` inputs fail closed with D03 `unparseable-lockfile`, while authentic empty lockfiles, multi-doc `---` pnpm headers, backtick-quoted Go modules, zero-dep Go modules, and tight Go comments pass cleanly. |

## Running the Suite

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```
