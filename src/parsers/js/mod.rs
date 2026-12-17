mod bun;
mod common;
mod pnpm;
mod yarn;

use crate::ir::{Ecosystem, Scope};
use crate::parsers::common::{
    ParsedSurface, has_any_sibling_or_ancestor_file, push_unlocked_d03, push_unparseable_d03,
};
use common::{
    JS_LOCKFILES, JsDepMap, PackageJson, emit_deduped_js_deps, is_non_standard_npm_spec,
    is_standard_npm_url, push_js_d04, record_js_dep,
};
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

#[derive(Debug, Deserialize)]
struct PackageLock {
    #[serde(rename = "lockfileVersion")]
    lockfile_version: Option<u32>,
    packages: Option<HashMap<String, LockEntry>>,
}

#[derive(Debug, Deserialize)]
struct LockEntry {
    name: Option<String>,
    version: Option<String>,
    #[serde(default)]
    dev: bool,
    #[serde(default, rename = "devOptional")]
    dev_optional: bool,
    #[serde(default)]
    link: bool,
    resolved: Option<String>,
}

pub fn parse(
    files: &BTreeMap<String, String>,
    tracked_paths: &HashSet<String>,
    scope_only_paths: &HashSet<String>,
    out: &mut ParsedSurface,
) {
    let mut d04_seen: HashSet<(String, Scope)> = HashSet::new();
    for (path, content) in files {
        match Path::new(path).file_name().and_then(|s| s.to_str()) {
            Some("package-lock.json") => parse_package_lock(path, content, &mut d04_seen, out),
            Some("pnpm-lock.yaml") => {
                pnpm::parse(path, content, files, tracked_paths, &mut d04_seen, out);
            }
            Some("yarn.lock") => {
                yarn::parse(path, content, files, tracked_paths, &mut d04_seen, out);
            }
            Some("bun.lock") => {
                bun::parse(path, content, files, tracked_paths, &mut d04_seen, out);
            }
            _ => {}
        }
    }
    for (path, content) in files {
        if Path::new(path).file_name().and_then(|s| s.to_str()) == Some("package.json")
            && !scope_only_paths.contains(path)
        {
            parse_package_json(path, content, files, tracked_paths, &mut d04_seen, out);
        }
    }
}

fn parse_package_json(
    path: &str,
    content: &str,
    files: &BTreeMap<String, String>,
    tracked_paths: &HashSet<String>,
    d04_seen: &mut HashSet<(String, Scope)>,
    out: &mut ParsedSurface,
) {
    let pkg = match serde_json::from_str::<PackageJson>(content) {
        Ok(pkg) => pkg,
        Err(e) => {
            push_unparseable_d03(
                out,
                Ecosystem::Npm,
                path,
                format!("Failed to parse package.json ({path}): {e}"),
            );
            return;
        }
    };

    for (dep_map, scope) in [
        (&pkg.dependencies, Scope::Runtime),
        (&pkg.optional_dependencies, Scope::Runtime),
        (&pkg.dev_dependencies, Scope::Dev),
    ] {
        for (name, spec) in dep_map {
            if is_non_standard_npm_spec(spec) {
                push_js_d04(
                    path,
                    name.clone(),
                    None,
                    scope,
                    format!("Non-standard npm dependency specifier: {spec}"),
                    d04_seen,
                    out,
                );
            }
        }
    }

    let has_deps = !pkg.dependencies.is_empty()
        || !pkg.optional_dependencies.is_empty()
        || !pkg.dev_dependencies.is_empty();
    if has_deps && !has_any_sibling_or_ancestor_file(path, JS_LOCKFILES, files, tracked_paths) {
        push_unlocked_d03(
            out,
            Ecosystem::Npm,
            pkg.name.unwrap_or_else(|| path.to_string()),
            path,
            format!("package.json ({path}) declares dependencies without a supported JS lockfile"),
        );
    }
}

fn parse_package_lock(
    path: &str,
    content: &str,
    d04_seen: &mut HashSet<(String, Scope)>,
    out: &mut ParsedSurface,
) {
    let lock = match serde_json::from_str::<PackageLock>(content) {
        Ok(lock) => lock,
        Err(e) => {
            push_unparseable_d03(
                out,
                Ecosystem::Npm,
                path,
                format!("Failed to parse package-lock.json ({path}): {e}"),
            );
            return;
        }
    };
    let Some(packages) = lock
        .packages
        .filter(|_| !lock.lockfile_version.is_some_and(|v| v < 2))
    else {
        push_unparseable_d03(
            out,
            Ecosystem::Npm,
            path,
            format!(
                "Unsupported package-lock.json in {path} (requires lockfileVersion 2 or 3 with packages map)"
            ),
        );
        return;
    };

    let mut dedup: JsDepMap = BTreeMap::new();

    for (key, entry) in packages {
        if key.is_empty() || entry.link || !key.contains("node_modules/") {
            continue;
        }
        if entry
            .resolved
            .as_deref()
            .is_some_and(|u| u.starts_with("file:"))
        {
            continue;
        }
        let Some(version) = entry.version else {
            continue;
        };
        let name = extract_npm_name(&key, entry.name.as_deref());
        if name.is_empty() {
            continue;
        }
        let scope = if entry.dev || entry.dev_optional {
            Scope::Dev
        } else {
            Scope::Runtime
        };
        let is_non_standard = entry
            .resolved
            .as_deref()
            .is_some_and(|url| !is_standard_npm_url(url));

        record_js_dep(
            &mut dedup,
            name,
            version,
            scope,
            is_non_standard,
            entry.resolved,
        );
    }

    emit_deduped_js_deps(path, dedup, d04_seen, out);
}

fn extract_npm_name(key: &str, entry_name: Option<&str>) -> String {
    if let Some(real_name) = entry_name
        && !real_name.trim().is_empty()
    {
        return real_name.trim().to_string();
    }
    if let Some((_, after)) = key.rsplit_once("node_modules/") {
        return after.to_string();
    }
    key.to_string()
}
