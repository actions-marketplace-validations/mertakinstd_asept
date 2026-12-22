mod bun;
mod common;
mod pnpm;
mod yarn;

use crate::ir::{Ecosystem, Scope};
use crate::parsers::common::{
    ParsedSurface, has_any_sibling_or_ancestor_file, push_unlocked_d03, push_unparseable_d03,
    starts_with_ignore_ascii_case,
};
use common::{
    JS_LOCKFILES, JsDepMap, PackageJson, ParsedJsEntry, collect_package_json_scopes,
    emit_deduped_js_deps, extract_npm_alias_name, is_authorized_alias, is_concrete_semver_like,
    is_non_standard_npm_spec, is_standard_npm_tarball_url, join_lock_subdir, norm_parent_dir,
    propagate_scopes_by_name, push_js_d04, record_js_entry, record_npm_alias,
    record_transitive_npm_alias, split_valid_npm_pkg_name,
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
    #[serde(default)]
    dependencies: HashMap<String, String>,
    #[serde(default, rename = "optionalDependencies")]
    optional_dependencies: HashMap<String, String>,
    #[serde(default, rename = "peerDependencies")]
    peer_dependencies: HashMap<String, String>,
    #[serde(default, rename = "devDependencies")]
    dev_dependencies: HashMap<String, String>,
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
            Some("package-lock.json" | "npm-shrinkwrap.json") => {
                parse_package_lock(path, content, files, tracked_paths, &mut d04_seen, out);
            }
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
        (&pkg.peer_dependencies, Scope::Runtime),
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

    for val in [
        pkg.overrides.as_ref(),
        pkg.resolutions.as_ref(),
        pkg.pnpm.as_ref().and_then(|p| p.overrides.as_ref()),
    ]
    .into_iter()
    .flatten()
    {
        scan_override_map(path, &pkg, val, None, d04_seen, out);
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
    files: &BTreeMap<String, String>,
    tracked_paths: &HashSet<String>,
    d04_seen: &mut HashSet<(String, Scope)>,
    out: &mut ParsedSurface,
) {
    let lock_name = Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("package-lock.json");
    let lock = match serde_json::from_str::<PackageLock>(content) {
        Ok(lock) => lock,
        Err(e) => {
            push_unparseable_d03(
                out,
                Ecosystem::Npm,
                path,
                format!("Failed to parse {lock_name} ({path}): {e}"),
            );
            return;
        }
    };
    let Some(packages) = lock
        .packages
        .filter(|_| matches!(lock.lockfile_version, Some(2 | 3)))
    else {
        push_unparseable_d03(
            out,
            Ecosystem::Npm,
            path,
            format!(
                "Unsupported {lock_name} in {path} (requires lockfileVersion 2 or 3 with packages map)"
            ),
        );
        return;
    };

    let lock_dir = norm_parent_dir(path);
    let mut seeds = collect_package_json_scopes(path, files, tracked_paths);
    let mut root_aliases = std::mem::take(&mut seeds.aliases);
    let mut trans_aliases: HashSet<(String, String)> = HashSet::new();
    let mut edges: HashMap<String, Vec<String>> = HashMap::new();

    for (key, entry) in &packages {
        if entry.link {
            continue;
        }
        if !key.contains("node_modules/") {
            let ws_dir = join_lock_subdir(&lock_dir, key);
            let trust_aliases = !seeds.pkg_json_dirs.contains(&ws_dir);
            for (dep_name, spec) in entry
                .dependencies
                .iter()
                .chain(entry.optional_dependencies.iter())
                .chain(entry.peer_dependencies.iter())
            {
                seeds.runtime.insert(dep_name.clone());
                if trust_aliases {
                    record_npm_alias(dep_name, spec, &mut root_aliases);
                }
                if let Some(real) = extract_npm_alias_name(spec) {
                    seeds.runtime.insert(real);
                }
            }
            for (dep_name, spec) in &entry.dev_dependencies {
                seeds.dev.insert(dep_name.clone());
                if trust_aliases {
                    record_npm_alias(dep_name, spec, &mut root_aliases);
                }
                if let Some(real) = extract_npm_alias_name(spec) {
                    seeds.dev.insert(real);
                }
            }
            continue;
        }
        let name = extract_npm_name(key, entry.name.as_deref());
        if split_valid_npm_pkg_name(&name).is_none() {
            continue;
        }
        let install_slot = key
            .rsplit_once("node_modules/")
            .map_or("", |(_, slot)| slot);
        for (dep_name, spec) in entry
            .dependencies
            .iter()
            .chain(entry.optional_dependencies.iter())
            .chain(entry.peer_dependencies.iter())
        {
            record_transitive_npm_alias(install_slot, &name, dep_name, spec, &mut trans_aliases);
        }
        if !install_slot.is_empty() && install_slot != name {
            edges
                .entry(install_slot.to_string())
                .or_default()
                .push(name.clone());
        }
        for (dep_name, spec) in entry
            .dependencies
            .iter()
            .chain(entry.optional_dependencies.iter())
        {
            let list = edges.entry(name.clone()).or_default();
            list.push(dep_name.clone());
            if let Some(real) = extract_npm_alias_name(spec) {
                list.push(real);
            }
        }
        if let Some(last_nm_idx) = key.rfind("node_modules/") {
            let parent_key = key[..last_nm_idx].trim_end_matches('/');
            if parent_key.contains("node_modules/") {
                let parent_name = extract_npm_name(
                    parent_key,
                    packages.get(parent_key).and_then(|p| p.name.as_deref()),
                );
                if !parent_name.is_empty() {
                    edges.entry(parent_name).or_default().push(name);
                }
            }
        }
    }

    let propagated = propagate_scopes_by_name(&seeds.runtime, &seeds.dev, &edges);
    let mut dedup: JsDepMap = BTreeMap::new();
    let mut has_unparseable_entry = false;

    for (key, entry) in packages {
        if key.is_empty() || entry.link || !key.contains("node_modules/") {
            continue;
        }
        if entry
            .resolved
            .as_deref()
            .is_some_and(|u| starts_with_ignore_ascii_case(u, "file:"))
        {
            continue;
        }
        let name = extract_npm_name(&key, entry.name.as_deref());
        if split_valid_npm_pkg_name(&name).is_none() {
            has_unparseable_entry = true;
            continue;
        }
        let scope = if propagated.get(&name) == Some(&Scope::Runtime) {
            Scope::Runtime
        } else if entry.dev || entry.dev_optional {
            Scope::Dev
        } else {
            Scope::Runtime
        };
        let raw_ver = entry
            .version
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty());
        let ver_non_std = raw_ver
            .filter(|v| !starts_with_ignore_ascii_case(v, "patch:") && is_non_standard_npm_spec(v))
            .map(String::from);
        let version = raw_ver
            .filter(|v| is_concrete_semver_like(v))
            .map(String::from);
        let resolved_non_std = entry
            .resolved
            .as_deref()
            .filter(|url| !is_standard_npm_tarball_url(url, &name, version.as_deref()))
            .map(String::from);
        let unauthorized_alias = key.rsplit_once("node_modules/").and_then(|(prefix, slot)| {
            let is_top_level = !prefix.contains("node_modules/");
            let root_ok = is_authorized_alias(slot, &name, &root_aliases);
            let trans_ok = (!is_top_level || !seeds.direct_non_alias_slots.contains(slot))
                && is_authorized_alias(slot, &name, &trans_aliases);
            (!root_ok && !trans_ok).then(|| format!("unauthorized alias {slot} -> {name}"))
        });
        let non_std_source = resolved_non_std.or(ver_non_std).or(unauthorized_alias);

        if !record_js_entry(
            path,
            ParsedJsEntry {
                name,
                version,
                scope,
                non_std_source,
            },
            "npm package-lock",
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
            format!("Malformed {lock_name} ({path}): package entry missing version"),
        );
    }

    emit_deduped_js_deps(path, dedup, d04_seen, out);
}

fn strip_pkg_version_range(token: &str) -> &str {
    let t = token.trim();
    if let Some(after_at) = t.strip_prefix('@') {
        if let Some(slash) = after_at.find('/')
            && let Some(ver_at) = after_at[slash + 1..].find('@')
        {
            return t[..1 + slash + 1 + ver_at].trim();
        }
        t
    } else {
        t.split_once('@').map_or(t, |(name, _)| name.trim())
    }
}

fn normalize_override_pkg_name(raw_key: &str) -> &str {
    let bytes = raw_key.as_bytes();
    let mut last_gt_split = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'>' {
            let next_non_ws = bytes[i + 1..]
                .iter()
                .copied()
                .find(|c| !c.is_ascii_whitespace());
            if !matches!(next_non_ws, Some(b'=' | b'0'..=b'9')) {
                last_gt_split = i + 1;
            }
        }
    }
    let seg = raw_key[last_gt_split..].trim();
    let seg = seg.rsplit("/**/").next().unwrap_or(seg).trim();
    let seg = seg.strip_prefix("**/").unwrap_or(seg).trim();
    let mut rem = seg;
    let mut last_pkg = seg;
    while !rem.is_empty() {
        if rem.starts_with('@') {
            let Some(scope_slash) = rem.find('/') else {
                last_pkg = rem;
                break;
            };
            let after_scope = &rem[scope_slash + 1..];
            if let Some(next_slash) = after_scope.find('/') {
                last_pkg = &rem[..scope_slash + 1 + next_slash];
                rem = after_scope[next_slash + 1..].trim_start_matches('/');
            } else {
                last_pkg = rem;
                break;
            }
        } else if let Some((pkg, rest)) = rem.split_once('/') {
            last_pkg = pkg;
            rem = rest.trim_start_matches('/');
        } else {
            last_pkg = rem;
            break;
        }
    }
    strip_pkg_version_range(last_pkg)
}

fn resolve_override_ref<'a>(pkg: &'a PackageJson, raw_ref: &str) -> Option<&'a str> {
    let key = raw_ref.strip_prefix('$')?.trim();
    [
        &pkg.dependencies,
        &pkg.optional_dependencies,
        &pkg.peer_dependencies,
        &pkg.dev_dependencies,
    ]
    .into_iter()
    .find_map(|m| m.get(key).map(String::as_str))
}

fn scan_override_map(
    path: &str,
    pkg: &PackageJson,
    val: &serde_json::Value,
    parent_pkg: Option<&str>,
    d04_seen: &mut HashSet<(String, Scope)>,
    out: &mut ParsedSurface,
) {
    let Some(map) = val.as_object() else {
        return;
    };
    for (raw_key, entry) in map {
        let pkg_name = if raw_key.trim() == "." {
            parent_pkg.unwrap_or(".")
        } else {
            normalize_override_pkg_name(raw_key)
        };
        if pkg_name.is_empty() {
            continue;
        }
        match entry {
            serde_json::Value::String(spec) => {
                let trimmed = spec.trim();
                let effective = if trimmed.starts_with('$') {
                    resolve_override_ref(pkg, trimmed)
                } else {
                    Some(trimmed)
                };
                if let Some(eff) = effective
                    && is_non_standard_npm_spec(eff)
                {
                    push_js_d04(
                        path,
                        pkg_name.to_string(),
                        None,
                        Scope::Runtime,
                        format!("Non-standard npm override/resolution specifier: {trimmed}"),
                        d04_seen,
                        out,
                    );
                }
            }
            serde_json::Value::Object(_) => {
                scan_override_map(path, pkg, entry, Some(pkg_name), d04_seen, out);
            }
            _ => {}
        }
    }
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
