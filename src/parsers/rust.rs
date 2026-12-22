use crate::ir::{Dependency, Ecosystem, Scope};
use crate::parsers::common::{
    ParsedSurface, has_any_sibling_or_ancestor_file, push_non_standard_d04, push_unlocked_d03,
    push_unparseable_d03,
};
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::Path;

const STANDARD_CRATES_IO_SOURCES: &[&str] = &[
    "registry+https://github.com/rust-lang/crates.io-index",
    "sparse+https://index.crates.io/",
];

#[derive(Debug, Deserialize)]
struct CargoLock {
    version: Option<toml::Value>,
    root: Option<toml::Value>,
    #[serde(default)]
    package: Vec<LockPackage>,
}

#[derive(Debug, Deserialize)]
struct LockPackage {
    name: String,
    version: String,
    source: Option<String>,
    #[serde(default)]
    dependencies: Vec<String>,
}

#[derive(Default)]
struct ManifestScopes {
    runtime: HashSet<String>,
    build: HashSet<String>,
    dev: HashSet<String>,
}

pub fn parse(
    files: &BTreeMap<String, String>,
    tracked_paths: &HashSet<String>,
    scope_only_paths: &HashSet<String>,
    out: &mut ParsedSurface,
) {
    let mut scopes_by_dir: HashMap<String, ManifestScopes> = HashMap::new();
    let mut d04_seen: HashSet<(String, Scope)> = HashSet::new();

    parse_cargo_manifests(
        files,
        tracked_paths,
        scope_only_paths,
        &mut scopes_by_dir,
        &mut d04_seen,
        out,
    );
    parse_cargo_locks(files, &scopes_by_dir, &mut d04_seen, out);
}

fn parse_cargo_manifests(
    files: &BTreeMap<String, String>,
    tracked_paths: &HashSet<String>,
    scope_only_paths: &HashSet<String>,
    scopes_by_dir: &mut HashMap<String, ManifestScopes>,
    d04_seen: &mut HashSet<(String, Scope)>,
    out: &mut ParsedSurface,
) {
    let mut parsed_manifests: Vec<(&str, String, bool, toml::Value)> = Vec::new();
    let mut ws_aliases_by_dir: HashMap<String, HashMap<String, String>> = HashMap::new();

    for (path, content) in files {
        if Path::new(path).file_name().and_then(|s| s.to_str()) != Some("Cargo.toml") {
            continue;
        }
        let emit_findings = !scope_only_paths.contains(path);
        let doc = match toml::from_str::<toml::Value>(content) {
            Ok(doc) => doc,
            Err(e) => {
                if emit_findings {
                    push_unparseable_d03(
                        out,
                        Ecosystem::Cargo,
                        path,
                        format!("Failed to parse Cargo.toml ({path}): {e}"),
                    );
                }
                continue;
            }
        };

        let dir = Path::new(path)
            .parent()
            .and_then(|p| p.to_str())
            .unwrap_or("")
            .to_string();

        if let Some(ws) = doc.get("workspace") {
            let aliases = ws_aliases_by_dir.entry(dir.clone()).or_default();
            if let Some(ws_deps) = ws.get("dependencies").and_then(|d| d.as_table()) {
                for (alias, val) in ws_deps {
                    if let Some(real_pkg) = val
                        .as_table()
                        .and_then(|t| t.get("package"))
                        .and_then(|p| p.as_str())
                    {
                        aliases.insert(alias.clone(), real_pkg.to_string());
                    }
                }
            }
        }

        parsed_manifests.push((path.as_str(), dir, emit_findings, doc));
    }

    for (path, dir, emit_findings, doc) in parsed_manifests {
        let ws_aliases = nearest_ws_aliases(&dir, &ws_aliases_by_dir);
        let entry = scopes_by_dir.entry(dir).or_default();

        let mut has_external_deps = false;
        collect_scoped_dep_tables(
            &doc,
            path,
            ws_aliases,
            entry,
            &mut has_external_deps,
            emit_findings.then_some((&mut *d04_seen, &mut *out)),
        );

        // Scan [workspace.dependencies] for D04 sources only; member Cargo.toml files
        // determine whether each inherited workspace dependency is runtime, build, or dev.
        if emit_findings
            && let Some(ws_deps) = doc.get("workspace").and_then(|w| w.get("dependencies"))
        {
            collect_dep_table(
                Some(ws_deps),
                Scope::Runtime,
                path,
                None,
                None,
                &mut has_external_deps,
                Some((&mut *d04_seen, &mut *out)),
            );
        }

        if let Some(targets) = doc.get("target").and_then(|t| t.as_table()) {
            for target_val in targets.values() {
                collect_scoped_dep_tables(
                    target_val,
                    path,
                    ws_aliases,
                    entry,
                    &mut has_external_deps,
                    emit_findings.then_some((&mut *d04_seen, &mut *out)),
                );
            }
        }

        if emit_findings {
            collect_patch_and_replace_d04(&doc, path, d04_seen, out);
        }

        if emit_findings
            && has_external_deps
            && !has_any_sibling_or_ancestor_file(path, &["Cargo.lock"], files, tracked_paths)
        {
            let pkg_name = doc
                .get("package")
                .and_then(|p| p.get("name"))
                .and_then(|n| n.as_str())
                .unwrap_or(path)
                .to_string();
            push_unlocked_d03(
                out,
                Ecosystem::Cargo,
                pkg_name,
                path,
                format!(
                    "Cargo manifest {path} declares external dependencies without a Cargo.lock"
                ),
            );
        }
    }
}

fn nearest_ws_aliases<'a>(
    dir: &str,
    ws_aliases_by_dir: &'a HashMap<String, HashMap<String, String>>,
) -> Option<&'a HashMap<String, String>> {
    let mut cur = Some(Path::new(dir));
    while let Some(p) = cur {
        let key = p.to_str().unwrap_or("");
        if let Some(aliases) = ws_aliases_by_dir.get(key) {
            return Some(aliases);
        }
        cur = p.parent();
    }
    None
}

fn parse_cargo_locks(
    files: &BTreeMap<String, String>,
    scopes_by_dir: &HashMap<String, ManifestScopes>,
    d04_seen: &mut HashSet<(String, Scope)>,
    out: &mut ParsedSurface,
) {
    for (path, content) in files {
        if Path::new(path).file_name().and_then(|s| s.to_str()) != Some("Cargo.lock") {
            continue;
        }
        let lock = match toml::from_str::<CargoLock>(content) {
            Ok(lock) => lock,
            Err(e) => {
                push_unparseable_d03(
                    out,
                    Ecosystem::Cargo,
                    path,
                    format!("Failed to parse Cargo.lock ({path}): {e}"),
                );
                continue;
            }
        };
        if let Some(ver) = &lock.version {
            if !ver.as_integer().is_some_and(|v| (1..=4).contains(&v)) {
                push_unparseable_d03(
                    out,
                    Ecosystem::Cargo,
                    path,
                    format!("Unsupported Cargo.lock version ({ver}) in {path}"),
                );
                continue;
            }
        } else if lock.root.is_none() && lock.package.is_empty() {
            push_unparseable_d03(
                out,
                Ecosystem::Cargo,
                path,
                format!("Empty or malformed Cargo.lock ({path})"),
            );
            continue;
        }
        if lock
            .package
            .iter()
            .any(|p| p.name.trim().is_empty() || p.version.trim().is_empty())
        {
            push_unparseable_d03(
                out,
                Ecosystem::Cargo,
                path,
                format!("Malformed Cargo.lock ({path}): package has empty name or version"),
            );
            continue;
        }

        let lock_dir = Path::new(path)
            .parent()
            .and_then(|p| p.to_str())
            .unwrap_or("");
        let merged_scopes = merge_scopes_under_dir(lock_dir, scopes_by_dir);
        let scope_map = propagate_lock_scopes(&lock.package, &merged_scopes);

        for (idx, pkg) in lock.package.iter().enumerate() {
            let Some(source_str) = pkg.source.as_deref() else {
                // Local workspace/path crate: skip OSV query.
                continue;
            };

            let scope = scope_map.get(&idx).copied().unwrap_or(Scope::Runtime);
            if !STANDARD_CRATES_IO_SOURCES.contains(&source_str) {
                push_cargo_d04(
                    d04_seen,
                    out,
                    pkg.name.clone(),
                    Some(pkg.version.clone()),
                    scope,
                    path,
                    format!("Non-standard Cargo source: {source_str}"),
                );
            }

            out.deps.push(Dependency {
                ecosystem: Ecosystem::Cargo,
                name: pkg.name.clone(),
                version: Some(pkg.version.clone()),
                commit: None,
                scope,
                manifest_path: path.clone(),
            });
        }
    }
}

fn collect_scoped_dep_tables(
    container: &toml::Value,
    manifest_path: &str,
    ws_aliases: Option<&HashMap<String, String>>,
    entry: &mut ManifestScopes,
    has_external: &mut bool,
    mut emit_out: Option<(&mut HashSet<(String, Scope)>, &mut ParsedSurface)>,
) {
    for (key, scope, names) in [
        ("dependencies", Scope::Runtime, &mut entry.runtime),
        ("build-dependencies", Scope::Build, &mut entry.build),
        ("dev-dependencies", Scope::Dev, &mut entry.dev),
    ] {
        let sub_out = emit_out.as_mut().map(|(s, o)| (&mut **s, &mut **o));
        collect_dep_table(
            container.get(key),
            scope,
            manifest_path,
            ws_aliases,
            Some(names),
            has_external,
            sub_out,
        );
    }
}

fn collect_dep_table(
    table_val: Option<&toml::Value>,
    scope: Scope,
    manifest_path: &str,
    ws_aliases: Option<&HashMap<String, String>>,
    mut names_out: Option<&mut HashSet<String>>,
    has_external: &mut bool,
    mut emit_out: Option<(&mut HashSet<(String, Scope)>, &mut ParsedSurface)>,
) {
    let Some(table) = table_val.and_then(|v| v.as_table()) else {
        return;
    };
    for (key, val) in table {
        let val_table = val.as_table();
        let pkg_name = val_table
            .and_then(|t| t.get("package"))
            .and_then(|p| p.as_str())
            .or_else(|| {
                let is_ws = val_table
                    .and_then(|t| t.get("workspace"))
                    .and_then(toml::Value::as_bool)
                    .unwrap_or(false);
                if is_ws {
                    ws_aliases.and_then(|m| m.get(key)).map(String::as_str)
                } else {
                    None
                }
            })
            .unwrap_or(key.as_str())
            .to_string();
        if let Some(names) = names_out.as_deref_mut() {
            names.insert(pkg_name.clone());
        }

        let is_path_only = val_table.is_some_and(|t| {
            t.contains_key("path")
                && !t.contains_key("version")
                && !t.contains_key("git")
                && !t.contains_key("registry")
                && !t.contains_key("registry-index")
        });
        if !is_path_only {
            *has_external = true;
        }

        if let Some((d04_seen, out)) = emit_out.as_mut()
            && let Some(source) = val_table.and_then(non_standard_cargo_manifest_source)
        {
            push_cargo_d04(
                d04_seen,
                out,
                pkg_name,
                None,
                scope,
                manifest_path,
                format!("Non-standard Cargo source in {manifest_path}: {source}"),
            );
        }
    }
}

fn is_canonical_crates_io_index(s: &str) -> bool {
    matches!(
        s.trim_end_matches('/'),
        "https://github.com/rust-lang/crates.io-index"
            | "https://index.crates.io"
            | "sparse+https://index.crates.io"
    )
}

fn non_standard_cargo_manifest_source(t: &toml::map::Map<String, toml::Value>) -> Option<String> {
    let fmt_kv = |k: &str, v: &toml::Value| {
        v.as_str()
            .map_or_else(|| format!("{k}={v}"), |s| format!("{k}={s}"))
    };
    if let Some(git) = t.get("git") {
        return Some(fmt_kv("git", git));
    }
    if let Some(reg) = t
        .get("registry")
        .filter(|v| v.as_str() != Some("crates-io"))
    {
        return Some(fmt_kv("registry", reg));
    }
    t.get("registry-index")
        .filter(|v| !v.as_str().is_some_and(is_canonical_crates_io_index))
        .map(|idx| fmt_kv("registry-index", idx))
}

fn push_cargo_d04(
    d04_seen: &mut HashSet<(String, Scope)>,
    out: &mut ParsedSurface,
    package: String,
    version: Option<String>,
    scope: Scope,
    manifest_path: &str,
    summary: String,
) {
    if d04_seen.insert((package.clone(), scope)) {
        push_non_standard_d04(
            out,
            Ecosystem::Cargo,
            package,
            version,
            scope,
            manifest_path,
            summary,
        );
    }
}

fn collect_patch_and_replace_d04(
    doc: &toml::Value,
    manifest_path: &str,
    d04_seen: &mut HashSet<(String, Scope)>,
    out: &mut ParsedSurface,
) {
    if let Some(patch_sources) = doc.get("patch").and_then(toml::Value::as_table) {
        for entries in patch_sources.values().filter_map(toml::Value::as_table) {
            for (key, val) in entries {
                let Some(t) = val.as_table() else {
                    continue;
                };
                if let Some(source) = non_standard_cargo_manifest_source(t) {
                    let pkg_name = t
                        .get("package")
                        .and_then(toml::Value::as_str)
                        .unwrap_or(key.as_str())
                        .to_string();
                    push_cargo_d04(
                        d04_seen,
                        out,
                        pkg_name,
                        None,
                        Scope::Runtime,
                        manifest_path,
                        format!("Non-standard Cargo patch source in {manifest_path}: {source}"),
                    );
                }
            }
        }
    }
    if let Some(replaces) = doc.get("replace").and_then(toml::Value::as_table) {
        for (spec, val) in replaces {
            let Some(t) = val.as_table() else {
                continue;
            };
            if let Some(source) = non_standard_cargo_manifest_source(t) {
                let after_hash = spec.rsplit_once('#').map_or(spec.as_str(), |(_, r)| r);
                let pkg_name = after_hash
                    .split_once(':')
                    .map_or(after_hash, |(n, _)| n)
                    .to_string();
                push_cargo_d04(
                    d04_seen,
                    out,
                    pkg_name,
                    None,
                    Scope::Runtime,
                    manifest_path,
                    format!("Non-standard Cargo replace source in {manifest_path}: {source}"),
                );
            }
        }
    }
}

fn merge_scopes_under_dir(
    lock_dir: &str,
    scopes_by_dir: &HashMap<String, ManifestScopes>,
) -> ManifestScopes {
    let mut merged = ManifestScopes::default();
    let prefix = if lock_dir.is_empty() {
        String::new()
    } else {
        format!("{lock_dir}/")
    };
    for (dir, sc) in scopes_by_dir {
        if dir == lock_dir || dir.starts_with(&prefix) || lock_dir.is_empty() {
            merged.runtime.extend(sc.runtime.iter().cloned());
            merged.build.extend(sc.build.iter().cloned());
            merged.dev.extend(sc.dev.iter().cloned());
        }
    }
    merged
}

fn propagate_lock_scopes(
    packages: &[LockPackage],
    roots: &ManifestScopes,
) -> HashMap<usize, Scope> {
    let mut by_name: HashMap<&str, Vec<usize>> = HashMap::new();
    for (idx, pkg) in packages.iter().enumerate() {
        by_name.entry(pkg.name.as_str()).or_default().push(idx);
    }

    let mut result: HashMap<usize, Scope> = HashMap::new();
    // Propagate in priority order: Runtime > Build > Dev.
    // Never expand outgoing Cargo.lock edges of local workspace packages (source.is_none()),
    // because Cargo merges runtime + build + dev deps of a member into one flat list.
    for (seed_names, scope) in [
        (&roots.runtime, Scope::Runtime),
        (&roots.build, Scope::Build),
        (&roots.dev, Scope::Dev),
    ] {
        let mut queue = VecDeque::new();
        let mut try_visit = |idx: usize, queue: &mut VecDeque<usize>| {
            if packages[idx].source.is_some() && !result.contains_key(&idx) {
                result.insert(idx, scope);
                queue.push_back(idx);
            }
        };
        for name in seed_names {
            if let Some(indices) = by_name.get(name.as_str()) {
                for &idx in indices {
                    try_visit(idx, &mut queue);
                }
            }
        }
        while let Some(curr) = queue.pop_front() {
            for dep_spec in &packages[curr].dependencies {
                let mut parts = dep_spec.split_whitespace();
                let Some(dep_name) = parts.next() else {
                    continue;
                };
                let dep_ver = parts.next();
                if let Some(candidates) = by_name.get(dep_name) {
                    for &next_idx in candidates {
                        if dep_ver.is_none_or(|ver| packages[next_idx].version == ver) {
                            try_visit(next_idx, &mut queue);
                        }
                    }
                }
            }
        }
    }
    result
}
