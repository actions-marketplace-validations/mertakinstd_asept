use super::common::{
    JsDepMap, ParsedJsEntry, collect_package_json_scopes, emit_deduped_js_deps,
    extract_npm_alias_name, is_authorized_alias, is_concrete_semver_like, is_local_js_protocol,
    is_non_standard_npm_spec, is_standard_npm_tarball_url, propagate_scopes_by_name, push_js_d04,
    record_js_entry, record_npm_alias, split_npm_name_and_spec, split_npm_name_version,
    split_valid_npm_pkg_name,
};
use super::yaml::parse_yaml_documents;
use crate::ir::{Ecosystem, Scope};
use crate::parsers::common::{ParsedSurface, push_unparseable_d03, starts_with_ignore_ascii_case};
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct PnpmLock {
    lockfile_version: Option<String>,
    #[serde(flatten)]
    root: PnpmImporter,
    importers: BTreeMap<String, PnpmImporter>,
    packages: BTreeMap<String, PnpmPackage>,
    snapshots: BTreeMap<String, PnpmPackage>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct PnpmImporter {
    dependencies: BTreeMap<String, ImporterDep>,
    optional_dependencies: BTreeMap<String, ImporterDep>,
    peer_dependencies: BTreeMap<String, ImporterDep>,
    dev_dependencies: BTreeMap<String, ImporterDep>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ImporterDep {
    Version(String),
    Entry {
        specifier: Option<String>,
        version: Option<String>,
    },
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct PnpmDeps {
    dependencies: BTreeMap<String, String>,
    optional_dependencies: BTreeMap<String, String>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct PnpmPackage {
    name: Option<String>,
    version: Option<String>,
    dev: Option<String>,
    resolution: PnpmResolution,
    #[serde(flatten)]
    deps: PnpmDeps,
}

#[derive(Default, PartialEq, Deserialize)]
#[serde(default)]
struct PnpmResolution {
    #[serde(rename = "type")]
    res_type: Option<String>,
    tarball: Option<String>,
    repo: Option<String>,
    directory: Option<String>,
    integrity: Option<String>,
    variants: Vec<PnpmVariant>,
}

#[derive(PartialEq, Deserialize)]
struct PnpmVariant {
    resolution: PnpmResolution,
}

#[derive(Default)]
struct ScannedPnpmLock {
    runtime_seeds: HashSet<String>,
    dev_seeds: HashSet<String>,
    edges: HashMap<String, Vec<String>>,
    trans_aliases: HashSet<(String, String)>,
    unverified_root_aliases: Vec<(String, String)>,
    importer_redirects: Vec<(String, String, Scope)>,
    packages: Vec<(String, PnpmPackage)>,
}

pub(super) fn parse(
    path: &str,
    content: &str,
    files: &BTreeMap<String, String>,
    tracked_paths: &HashSet<String>,
    d04_seen: &mut HashSet<(String, Scope)>,
    out: &mut ParsedSurface,
) {
    let Some(mut scanned) = read_pnpm_lock(content) else {
        push_unparseable_d03(
            out,
            Ecosystem::Npm,
            path,
            format!("Unrecognized or malformed pnpm-lock.yaml in {path}"),
        );
        return;
    };

    let pkg_seeds = collect_package_json_scopes(path, files, tracked_paths);
    scanned.runtime_seeds.extend(pkg_seeds.runtime);
    scanned.dev_seeds.extend(pkg_seeds.dev);
    let mut root_aliases = pkg_seeds.aliases;
    if !pkg_seeds.has_manifest {
        for (dep_key, spec) in &scanned.unverified_root_aliases {
            record_npm_alias(dep_key, spec, &mut root_aliases);
        }
    }
    for (raw_key, pkg) in &scanned.packages {
        let key = raw_key.trim_start_matches('/');
        if let Some(explicit) = pkg.name.as_deref()
            && split_valid_npm_pkg_name(explicit).is_some()
            && let Some((key_name, key_spec)) = split_npm_name_and_spec(key)
            && !is_local_js_protocol(key_spec)
            && key_name != explicit
        {
            scanned
                .edges
                .entry(key_name.to_string())
                .or_default()
                .push(explicit.to_string());
        }
    }

    let propagated =
        propagate_scopes_by_name(&scanned.runtime_seeds, &scanned.dev_seeds, &scanned.edges);
    let mut dedup: JsDepMap = BTreeMap::new();
    let mut has_unparseable_entry = false;

    for (raw_key, pkg) in scanned.packages {
        let split = split_npm_name_version(&raw_key);
        let key = raw_key.trim_start_matches('/');
        let name = if let Some(explicit) = pkg.name.as_deref() {
            if split_valid_npm_pkg_name(explicit).is_none() {
                has_unparseable_entry = true;
                continue;
            }
            explicit.to_string()
        } else if let Some((n, _)) = split.as_ref() {
            n.clone()
        } else if is_non_standard_pnpm_key(key) || is_local_js_protocol(key) {
            key.to_string()
        } else {
            has_unparseable_entry = true;
            continue;
        };

        let version = pkg
            .version
            .clone()
            .filter(|v| is_concrete_semver_like(v))
            .or_else(|| {
                split
                    .as_ref()
                    .map(|(_, v)| v.clone())
                    .filter(|v| is_concrete_semver_like(v))
            });

        let mut non_std_source =
            non_standard_pnpm_source(&raw_key, &pkg, &name, version.as_deref());
        if is_local_pnpm_package(&raw_key, &pkg, non_std_source.is_some()) {
            continue;
        }
        if non_std_source.is_none()
            && let Some((key_name, key_spec)) = split_npm_name_and_spec(key)
            && !is_local_js_protocol(key_spec)
        {
            let root_ok = is_authorized_alias(key_name, &name, &root_aliases);
            let trans_ok = !pkg_seeds.direct_non_alias_slots.contains(key_name)
                && is_authorized_alias(key_name, &name, &scanned.trans_aliases);
            if !root_ok && !trans_ok {
                non_std_source = Some(format!("unauthorized alias {key_name} -> {name}"));
            }
        }

        let scope = match (propagated.get(&name).copied(), pkg.dev.as_deref()) {
            (Some(Scope::Runtime), _) | (_, Some("false")) => Scope::Runtime,
            (_, Some("true")) | (Some(Scope::Dev), None) => Scope::Dev,
            _ => Scope::Runtime,
        };

        if !record_js_entry(
            path,
            ParsedJsEntry {
                name,
                version,
                scope,
                non_std_source,
            },
            "pnpm package",
            &mut dedup,
            d04_seen,
            out,
        ) {
            has_unparseable_entry = true;
        }
    }

    if has_unparseable_entry {
        push_unparseable_d03(
            out,
            Ecosystem::Npm,
            path,
            format!("Unrecognized or malformed pnpm-lock.yaml in {path}"),
        );
    }

    emit_deduped_js_deps(path, dedup, d04_seen, out);

    for (dep_key, target_pkg, scope) in scanned.importer_redirects {
        if !is_authorized_alias(&dep_key, &target_pkg, &root_aliases) {
            let eff_scope = match (propagated.get(&target_pkg).copied(), scope) {
                (Some(Scope::Runtime), _) | (_, Scope::Runtime) => Scope::Runtime,
                _ => Scope::Dev,
            };
            push_js_d04(
                path,
                target_pkg.clone(),
                None,
                eff_scope,
                format!("Non-standard pnpm alias redirect: {dep_key} -> {target_pkg}"),
                d04_seen,
                out,
            );
        }
    }
}

fn read_pnpm_lock(content: &str) -> Option<ScannedPnpmLock> {
    let mut scanned = ScannedPnpmLock::default();
    let mut has_version = false;
    for doc in parse_yaml_documents(content)? {
        let lock: PnpmLock = serde_json::from_value(doc).ok()?;
        if let Some(version) = lock.lockfile_version {
            if !is_supported_lockfile_version(&version) {
                return None;
            }
            has_version = true;
        }
        record_importer(lock.root, &mut scanned);
        for importer in lock.importers.into_values() {
            record_importer(importer, &mut scanned);
        }
        for (raw_key, pkg) in lock.packages {
            if has_unchecked_source(&raw_key, &pkg.resolution) {
                return None;
            }
            if let Some(slot) = split_npm_name_version(&raw_key)
                .map(|(name, _)| name)
                .or_else(|| pkg.name.clone())
            {
                let name = pkg.name.as_deref().unwrap_or(&slot);
                record_edges(&slot, name, &pkg.deps, &mut scanned);
            }
            scanned.packages.push((raw_key, pkg));
        }
        for (key, snapshot) in &lock.snapshots {
            // pnpm merges snapshots into `packages` but never writes package identity here.
            if snapshot.name.is_some()
                || snapshot.version.is_some()
                || snapshot.resolution != PnpmResolution::default()
            {
                return None;
            }
            if let Some((name, _)) = split_npm_name_version(key) {
                record_edges(&name, &name, &snapshot.deps, &mut scanned);
            }
        }
    }
    has_version.then_some(scanned)
}

fn is_supported_lockfile_version(version: &str) -> bool {
    let mut parts = version.split('.');
    matches!(parts.next(), Some("6" | "7" | "8" | "9"))
        && parts.all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

/// Only runtimes such as `node@runtime:24.0.0` resolve to platform binaries. Anywhere else, and for
/// package sources listed as variants, the download would escape the source checks.
fn has_unchecked_source(raw_key: &str, resolution: &PnpmResolution) -> bool {
    matches!(
        resolution.res_type.as_deref(),
        Some("variations" | "binary")
    ) && !raw_key.contains("@runtime:")
        || resolution.variants.iter().any(|v| {
            v.resolution.tarball.is_some()
                || v.resolution.repo.is_some()
                || v.resolution.directory.is_some()
        })
}

fn record_importer(importer: PnpmImporter, scanned: &mut ScannedPnpmLock) {
    for (deps, scope) in [
        (importer.dependencies, Scope::Runtime),
        (importer.optional_dependencies, Scope::Runtime),
        (importer.peer_dependencies, Scope::Runtime),
        (importer.dev_dependencies, Scope::Dev),
    ] {
        let seeds = match scope {
            Scope::Dev => &mut scanned.dev_seeds,
            _ => &mut scanned.runtime_seeds,
        };
        for (dep_key, dep) in deps {
            let (specifier, version) = match dep {
                ImporterDep::Version(version) => (None, Some(version)),
                ImporterDep::Entry { specifier, version } => (specifier, version),
            };
            if let Some(target) = version.as_deref().and_then(extract_pnpm_dep_target) {
                seeds.insert(target.clone());
                if target != dep_key {
                    scanned
                        .importer_redirects
                        .push((dep_key.clone(), target, scope));
                }
            }
            seeds.insert(dep_key.clone());
            if let Some(specifier) = specifier {
                scanned.unverified_root_aliases.push((dep_key, specifier));
            }
        }
    }
}

fn is_local_pnpm_package(raw_key: &str, pkg: &PnpmPackage, has_non_std: bool) -> bool {
    let has_local_tarball = pkg
        .resolution
        .tarball
        .as_deref()
        .is_some_and(|u| starts_with_ignore_ascii_case(u, "file:"));
    if ((pkg.resolution.integrity.is_some() || pkg.resolution.tarball.is_some())
        && !has_local_tarball)
        || has_non_std
    {
        return false;
    }
    if pkg.resolution.directory.is_some()
        || pkg.resolution.res_type.as_deref() == Some("directory")
        || has_local_tarball
    {
        return true;
    }
    let key = raw_key.trim_start_matches('/');
    if is_local_js_protocol(key) {
        return true;
    }
    split_npm_name_and_spec(key).is_some_and(|(_, spec)| is_local_js_protocol(spec))
}

fn is_non_standard_pnpm_key(key: &str) -> bool {
    starts_with_ignore_ascii_case(key, "github.com/")
        || starts_with_ignore_ascii_case(key, "gitlab.com/")
        || starts_with_ignore_ascii_case(key, "bitbucket.org/")
        || is_non_standard_npm_spec(key)
}

fn non_standard_pnpm_source(
    raw_key: &str,
    pkg: &PnpmPackage,
    name: &str,
    version: Option<&str>,
) -> Option<String> {
    if let Some(repo) = pkg.resolution.repo.as_ref() {
        return Some(repo.clone());
    }
    if pkg.resolution.res_type.as_deref() == Some("git") {
        return Some(raw_key.to_string());
    }
    if let Some(tarball) = pkg.resolution.tarball.as_ref()
        && !starts_with_ignore_ascii_case(tarball, "file:")
    {
        if !is_standard_npm_tarball_url(tarball, name, version) {
            return Some(tarball.clone());
        }
        return None;
    }
    let key = raw_key.trim_start_matches('/');
    if is_non_standard_pnpm_key(key) {
        return Some(key.to_string());
    }
    if let Some((_, spec)) = split_npm_name_and_spec(key)
        && is_non_standard_npm_spec(spec)
    {
        return Some(spec.to_string());
    }
    None
}

fn extract_pnpm_dep_target(val: &str) -> Option<String> {
    let head = val.split('(').next().unwrap_or(val).trim();
    if let Some(real) = extract_npm_alias_name(head) {
        return Some(real);
    }
    if !is_local_js_protocol(head)
        && let Some((real, _)) = split_npm_name_version(head)
    {
        return Some(real);
    }
    None
}

fn record_edges(slot: &str, name: &str, deps: &PnpmDeps, scanned: &mut ScannedPnpmLock) {
    let entry = scanned.edges.entry(name.to_string()).or_default();
    for (dep, version) in deps.dependencies.iter().chain(&deps.optional_dependencies) {
        entry.push(dep.clone());
        if let Some(real) = extract_pnpm_dep_target(version) {
            if real != *dep && ![slot, name].iter().any(|own| *own == dep || *own == real) {
                scanned.trans_aliases.insert((dep.clone(), real.clone()));
            }
            entry.push(real);
        }
    }
}
