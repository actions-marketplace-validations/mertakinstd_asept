use super::common::{
    JsDepMap, ParsedJsEntry, collect_package_json_scopes, emit_deduped_js_deps,
    extract_npm_alias_name, is_authorized_alias, is_concrete_semver_like, is_local_js_protocol,
    is_non_standard_npm_spec, is_standard_npm_tarball_url, propagate_scopes_by_name, push_js_d04,
    record_js_entry, record_npm_alias, split_npm_name_and_spec, split_npm_name_version,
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
    snapshots: BTreeMap<String, PnpmSnapshot>,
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

#[derive(Default, Deserialize)]
#[serde(default)]
struct PnpmSnapshot {
    name: Option<String>,
    version: Option<String>,
    resolution: Option<serde_json::Value>,
    #[serde(flatten)]
    deps: PnpmDeps,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct PnpmResolution {
    #[serde(rename = "type")]
    res_type: Option<String>,
    tarball: Option<String>,
    repo: Option<String>,
    url: Option<String>,
    variants: Vec<PnpmVariant>,
}

#[derive(Deserialize)]
struct PnpmVariant {
    resolution: PnpmResolution,
}

#[derive(Default)]
struct ScannedPnpmLock {
    runtime_seeds: HashSet<String>,
    dev_seeds: HashSet<String>,
    edges: HashMap<String, Vec<String>>,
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
    let propagated =
        propagate_scopes_by_name(&scanned.runtime_seeds, &scanned.dev_seeds, &scanned.edges);
    let mut dedup: JsDepMap = BTreeMap::new();
    let mut has_unparseable_entry = false;

    for (raw_key, pkg) in scanned.packages {
        let identity = registry_identity(&raw_key);
        let non_std_source = non_standard_pnpm_source(&raw_key, &pkg, identity.as_ref());
        let (name, version) = if non_std_source.is_some() {
            let slot = split_npm_name_version(&raw_key).map(|(name, _)| name);
            let name = pkg.name.or(slot).unwrap_or(raw_key);
            let locked = pkg.version.or(identity.map(|(_, version)| version));
            (name, locked.filter(|v| is_concrete_semver_like(v)))
        } else if is_local_package(&raw_key, &pkg.resolution) {
            continue;
        } else if let Some((name, version)) = identity
            && has_registry_shape(&raw_key, &pkg.resolution)
            && pkg.name.is_none_or(|n| n == name)
            && pkg.version.is_none_or(|v| v == version)
        {
            (name, Some(version))
        } else {
            has_unparseable_entry = true;
            continue;
        };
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
            let key_name = split_npm_name_version(&raw_key).map(|(name, _)| name);
            if let Some(name) = pkg.name.clone().or(key_name) {
                record_edges(name, &pkg.deps, &mut scanned);
            }
            scanned.packages.push((raw_key, pkg));
        }
        for (key, snapshot) in &lock.snapshots {
            // pnpm merges snapshots into `packages` but never writes package identity here.
            if snapshot.name.is_some()
                || snapshot.version.is_some()
                || snapshot.resolution.is_some()
            {
                return None;
            }
            if let Some((name, _)) = split_npm_name_version(key) {
                record_edges(name, &snapshot.deps, &mut scanned);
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

/// The name and version pnpm installs from the registry, which it reads from the key alone.
fn registry_identity(raw_key: &str) -> Option<(String, String)> {
    let (name, spec) = split_npm_name_version(raw_key)?;
    let version = spec.strip_prefix("runtime:").unwrap_or(&spec);
    is_concrete_semver_like(version).then(|| (name, version.to_string()))
}

/// pnpm fetches by resolution type, so any other type or a `file:` tarball ignores the key.
fn has_registry_shape(raw_key: &str, resolution: &PnpmResolution) -> bool {
    if raw_key.contains("@runtime:") {
        return binary_urls(resolution).is_some();
    }
    resolution.res_type.is_none() && !has_file_tarball(resolution)
}

fn is_local_package(raw_key: &str, resolution: &PnpmResolution) -> bool {
    let key = raw_key.trim_start_matches('/');
    let spec = split_npm_name_and_spec(key).map_or(key, |(_, spec)| spec);
    is_local_js_protocol(spec)
        && match resolution.res_type.as_deref() {
            Some(kind) => kind == "directory",
            None => has_file_tarball(resolution),
        }
}

fn has_file_tarball(resolution: &PnpmResolution) -> bool {
    resolution
        .tarball
        .as_deref()
        .is_some_and(|url| starts_with_ignore_ascii_case(url, "file:"))
}

/// The platform downloads of a runtime such as `node@runtime:24.0.0`.
fn binary_urls(resolution: &PnpmResolution) -> Option<Vec<&str>> {
    match resolution.res_type.as_deref()? {
        "binary" => Some(vec![resolution.url.as_deref()?]),
        "variations" => resolution
            .variants
            .iter()
            .map(|variant| match variant.resolution.res_type.as_deref() {
                Some("binary") => variant.resolution.url.as_deref(),
                _ => None,
            })
            .collect(),
        _ => None,
    }
}

/// Whether `url` is a file in the release directory of exactly this runtime version on a host pnpm
/// uses by default. Node publishes its musl builds on `unofficial-builds.nodejs.org`.
fn is_official_runtime_url(url: &str, name: &str, version: &str) -> bool {
    let (bases, tag): (&[&str], _) = match name {
        "node" => (
            &[
                "https://nodejs.org/download/",
                "https://unofficial-builds.nodejs.org/download/",
            ],
            "v",
        ),
        "deno" => (
            &["https://github.com/denoland/deno/releases/download/"],
            "v",
        ),
        "bun" => (
            &["https://github.com/oven-sh/bun/releases/download/"],
            "bun-v",
        ),
        _ => return false,
    };
    bases
        .iter()
        .find_map(|base| url.strip_prefix(base))
        .is_some_and(|path| {
            !path.contains("..")
                && path
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-._+/".contains(&b))
                && path
                    .rsplit('/')
                    .nth(1)
                    .and_then(|dir| dir.strip_prefix(tag))
                    == Some(version)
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
            let locator = version.as_deref().unwrap_or_default();
            if let Some(target) = extract_pnpm_dep_target(locator) {
                seeds.insert(target.clone());
                let is_local = split_npm_name_and_spec(locator)
                    .is_some_and(|(_, spec)| is_local_js_protocol(spec));
                if target != dep_key && !is_local {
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

fn is_non_standard_pnpm_key(key: &str) -> bool {
    starts_with_ignore_ascii_case(key, "github.com/")
        || starts_with_ignore_ascii_case(key, "gitlab.com/")
        || starts_with_ignore_ascii_case(key, "bitbucket.org/")
        || is_non_standard_npm_spec(key)
}

fn non_standard_pnpm_source(
    raw_key: &str,
    pkg: &PnpmPackage,
    identity: Option<&(String, String)>,
) -> Option<String> {
    if let Some(repo) = pkg.resolution.repo.as_ref() {
        return Some(repo.clone());
    }
    if pkg.resolution.res_type.as_deref() == Some("git") {
        return Some(raw_key.to_string());
    }
    if let Some(url) = binary_urls(&pkg.resolution)
        .into_iter()
        .flatten()
        .find(|url| !identity.is_some_and(|(name, v)| is_official_runtime_url(url, name, v)))
    {
        return Some(url.to_string());
    }
    if let Some(tarball) = pkg.resolution.tarball.as_ref()
        && !has_file_tarball(&pkg.resolution)
    {
        let is_standard = identity.is_some_and(|(name, version)| {
            is_standard_npm_tarball_url(tarball, name, Some(version))
        });
        return (!is_standard).then(|| tarball.clone());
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

fn record_edges(name: String, deps: &PnpmDeps, scanned: &mut ScannedPnpmLock) {
    let entry = scanned.edges.entry(name).or_default();
    for (dep, version) in deps.dependencies.iter().chain(&deps.optional_dependencies) {
        entry.push(dep.clone());
        entry.extend(extract_pnpm_dep_target(version));
    }
}
