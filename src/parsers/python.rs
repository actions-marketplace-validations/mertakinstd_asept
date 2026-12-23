use crate::ir::{Dependency, Ecosystem, LocalFinding, RuleId, Scope, Severity};
use crate::parsers::common::{
    ParsedSurface, has_any_sibling_or_ancestor_file, has_sibling_file, push_non_standard_d04,
    push_unlocked_d03, push_unparseable_d03, starts_with_ignore_ascii_case,
};
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::Path;

const PIPFILE_VCS_KEYS: &[&str] = &["git", "hg", "svn", "bzr", "uri"];
const NON_STANDARD_PY_SCHEMES: &[&str] = &[
    "git+", "hg+", "svn+", "bzr+", "http://", "https://", "ssh://", "ftp://",
];

fn has_non_standard_py_scheme(s: &str) -> bool {
    let trimmed = s.trim();
    NON_STANDARD_PY_SCHEMES
        .iter()
        .any(|scheme| starts_with_ignore_ascii_case(trimmed, scheme))
}

fn is_canonical_pypi_url(url: &str) -> bool {
    url.trim()
        .trim_end_matches('/')
        .eq_ignore_ascii_case("https://pypi.org/simple")
}

#[derive(Debug, Deserialize)]
struct UvLock {
    version: Option<toml::Value>,
    #[serde(default)]
    package: Vec<UvPackage>,
}

#[derive(Debug, Deserialize)]
struct UvPackage {
    name: String,
    version: Option<String>,
    source: Option<toml::Value>,
    sdist: Option<toml::Value>,
    #[serde(default)]
    wheels: Vec<toml::Value>,
    #[serde(default)]
    dependencies: Vec<UvDepRef>,
    #[serde(default, rename = "optional-dependencies")]
    optional_dependencies: HashMap<String, Vec<UvDepRef>>,
    #[serde(default, rename = "dev-dependencies")]
    dev_dependencies: HashMap<String, Vec<UvDepRef>>,
}

#[derive(Debug, Deserialize)]
struct UvDepRef {
    name: String,
    #[serde(default)]
    extra: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct PoetryLock {
    metadata: Option<toml::Value>,
    #[serde(default)]
    package: Vec<PoetryPackage>,
}

#[derive(Debug, Deserialize)]
struct PoetryPackage {
    name: String,
    version: Option<String>,
    #[serde(default)]
    groups: Vec<String>,
    category: Option<String>,
    source: Option<PoetrySource>,
}

#[derive(Debug, Deserialize)]
struct PoetrySource {
    #[serde(rename = "type")]
    source_type: Option<String>,
    url: Option<String>,
}

pub fn parse(
    files: &BTreeMap<String, String>,
    tracked_paths: &HashSet<String>,
    scope_only_paths: &HashSet<String>,
    out: &mut ParsedSurface,
) {
    let mut d04_seen: HashSet<(String, Scope)> = HashSet::new();

    // Pass 1: lockfiles first so lockfile D04 findings deduplicate against pyproject.toml and Pipfile.
    for (path, content) in files {
        match Path::new(path).file_name().and_then(|s| s.to_str()) {
            Some("uv.lock") => parse_uv_lock(path, content, &mut d04_seen, out),
            Some("poetry.lock") => parse_poetry_lock(path, content, &mut d04_seen, out),
            Some("Pipfile.lock") => parse_pipfile_lock(path, content, &mut d04_seen, out),
            _ => {}
        }
    }

    let req_edges: HashMap<&str, (Vec<String>, Vec<String>)> = files
        .iter()
        .filter(|(path, _)| is_requirements_path(path))
        .map(|(path, content)| (path.as_str(), extract_pip_includes(path, content)))
        .collect();
    let (runtime_full, runtime_opts) = collect_reachable_requirements(
        files
            .keys()
            .filter(|p| is_runtime_requirements_seed(p))
            .cloned(),
        &req_edges,
    );
    let (staged_full, staged_opts) = collect_reachable_requirements(
        files
            .keys()
            .filter(|p| is_requirements_path(p) && !scope_only_paths.contains(p.as_str()))
            .cloned(),
        &req_edges,
    );

    // Pass 2: manifests and requirements files.
    for (path, content) in files {
        let Some(fname) = Path::new(path).file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if fname == "pyproject.toml" {
            if !scope_only_paths.contains(path.as_str()) {
                parse_pyproject(path, content, files, tracked_paths, &mut d04_seen, out);
            }
        } else if fname == "Pipfile" {
            parse_pipfile(path, content, files, tracked_paths, &mut d04_seen, out);
        } else if is_requirements_path(path) {
            let is_scope_only = scope_only_paths.contains(path.as_str());
            if is_scope_only
                && !staged_full.contains(path.as_str())
                && !staged_opts.contains(path.as_str())
            {
                continue;
            }
            let pkg_scope = if runtime_full.contains(path.as_str()) {
                Scope::Runtime
            } else {
                Scope::Dev
            };
            let opt_scope = if runtime_opts.contains(path.as_str()) {
                Scope::Runtime
            } else {
                Scope::Dev
            };
            let options_only = is_scope_only && !staged_full.contains(path.as_str());
            parse_requirements(
                path,
                pkg_scope,
                opt_scope,
                options_only,
                content,
                files,
                out,
            );
        }
    }
}

fn is_requirements_path(path: &str) -> bool {
    Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|f| f.starts_with("requirements") && f.ends_with(".txt"))
}

fn is_runtime_requirements_seed(path: &str) -> bool {
    Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|f| {
            f.starts_with("requirements")
                && f.ends_with(".txt")
                && !f.to_ascii_lowercase().contains("dev")
        })
}

fn collect_reachable_requirements(
    seeds: impl IntoIterator<Item = String>,
    edges: &HashMap<&str, (Vec<String>, Vec<String>)>,
) -> (HashSet<String>, HashSet<String>) {
    let mut visited = HashSet::new();
    let mut full = HashSet::new();
    let mut opts = HashSet::new();
    let mut queue = VecDeque::new();
    for seed in seeds {
        if visited.insert((seed.clone(), false)) {
            queue.push_back((seed, false));
        }
    }
    while let Some((curr, is_constraint)) = queue.pop_front() {
        opts.insert(curr.clone());
        if !is_constraint {
            full.insert(curr.clone());
        }
        if let Some((r_targets, c_targets)) = edges.get(curr.as_str()) {
            for target in r_targets {
                if visited.insert((target.clone(), false)) {
                    queue.push_back((target.clone(), false));
                }
            }
            for target in c_targets {
                if visited.insert((target.clone(), true)) {
                    queue.push_back((target.clone(), true));
                }
            }
        }
    }
    (full, opts)
}

const UV_LOCAL_KEYS: &[&str] = &["editable", "virtual", "directory"];

fn is_local_py_path(s: &str) -> bool {
    !s.trim().is_empty() && !is_remote_py_file_url(s)
}

fn is_local_uv_source(source: Option<&toml::Value>) -> bool {
    let Some(tbl) = source.and_then(|v| v.as_table()) else {
        return false;
    };
    !tbl.contains_key("git")
        && !tbl.contains_key("url")
        && !tbl.contains_key("registry")
        && UV_LOCAL_KEYS.iter().any(|k| tbl.contains_key(*k))
        && UV_LOCAL_KEYS
            .iter()
            .filter_map(|k| tbl.get(*k))
            .all(|v| v.as_str().is_some_and(is_local_py_path))
}

fn has_non_standard_uv_artifact_url(val: &toml::Value) -> bool {
    val.as_table()
        .and_then(|tbl| tbl.get("url"))
        .is_some_and(|u| {
            !u.as_str().is_some_and(|s| {
                starts_with_ignore_ascii_case(s.trim(), "https://files.pythonhosted.org/")
            })
        })
}

fn parse_uv_lock(
    path: &str,
    content: &str,
    d04_seen: &mut HashSet<(String, Scope)>,
    out: &mut ParsedSurface,
) {
    let lock = match toml::from_str::<UvLock>(content) {
        Ok(lock) => lock,
        Err(e) => {
            push_unparseable_d03(
                out,
                Ecosystem::PyPi,
                path,
                format!("Failed to parse uv.lock ({path}): {e}"),
            );
            return;
        }
    };
    if lock.version.as_ref().and_then(toml::Value::as_integer) != Some(1) {
        push_unparseable_d03(
            out,
            Ecosystem::PyPi,
            path,
            format!("Unsupported or missing uv.lock version ({path}): expected version = 1"),
        );
        return;
    }

    let mut by_name: HashMap<&str, Vec<usize>> = HashMap::new();
    for (idx, pkg) in lock.package.iter().enumerate() {
        by_name.entry(pkg.name.as_str()).or_default().push(idx);
    }

    let mut runtime_seeds: Vec<&UvDepRef> = Vec::new();
    let mut dev_seeds: Vec<&UvDepRef> = Vec::new();
    for pkg in &lock.package {
        if is_local_uv_source(pkg.source.as_ref()) {
            runtime_seeds.extend(&pkg.dependencies);
            for group in pkg.optional_dependencies.values() {
                runtime_seeds.extend(group);
            }
            for group in pkg.dev_dependencies.values() {
                dev_seeds.extend(group);
            }
        }
    }

    let mut scopes: HashMap<usize, Scope> = HashMap::new();
    let mut visited: HashSet<(usize, Option<&str>)> = HashSet::new();
    fn enqueue_uv_dep<'a>(
        dep: &'a UvDepRef,
        scope: Scope,
        by_name: &HashMap<&str, Vec<usize>>,
        scopes: &mut HashMap<usize, Scope>,
        visited: &mut HashSet<(usize, Option<&'a str>)>,
        queue: &mut VecDeque<(usize, Option<&'a str>)>,
    ) {
        if let Some(indices) = by_name.get(dep.name.as_str()) {
            for &idx in indices {
                scopes.entry(idx).or_insert(scope);
                if visited.insert((idx, None)) {
                    queue.push_back((idx, None));
                }
                for ex in &dep.extra {
                    if visited.insert((idx, Some(ex.as_str()))) {
                        queue.push_back((idx, Some(ex.as_str())));
                    }
                }
            }
        }
    }
    for (seeds, scope) in [(&runtime_seeds, Scope::Runtime), (&dev_seeds, Scope::Dev)] {
        let mut queue: VecDeque<(usize, Option<&str>)> = VecDeque::new();
        for dep in seeds {
            enqueue_uv_dep(dep, scope, &by_name, &mut scopes, &mut visited, &mut queue);
        }
        while let Some((curr, extra_opt)) = queue.pop_front() {
            match extra_opt {
                None => {
                    for dep in &lock.package[curr].dependencies {
                        enqueue_uv_dep(dep, scope, &by_name, &mut scopes, &mut visited, &mut queue);
                    }
                }
                Some(ex) => {
                    if let Some(deps) = lock.package[curr].optional_dependencies.get(ex) {
                        for dep in deps {
                            enqueue_uv_dep(
                                dep,
                                scope,
                                &by_name,
                                &mut scopes,
                                &mut visited,
                                &mut queue,
                            );
                        }
                    }
                }
            }
        }
    }

    let mut unparseable_emitted = false;
    for (idx, pkg) in lock.package.iter().enumerate() {
        if is_local_uv_source(pkg.source.as_ref()) {
            continue;
        }
        let scope = scopes.get(&idx).copied().unwrap_or(Scope::Runtime);
        let is_non_standard = pkg
            .source
            .as_ref()
            .and_then(|v| v.as_table())
            .is_some_and(|tbl| {
                tbl.contains_key("git")
                    || tbl.contains_key("url")
                    || (tbl.contains_key("registry")
                        && !tbl
                            .get("registry")
                            .and_then(toml::Value::as_str)
                            .is_some_and(is_canonical_pypi_url))
                    || UV_LOCAL_KEYS.iter().any(|k| {
                        tbl.get(*k)
                            .and_then(toml::Value::as_str)
                            .is_some_and(is_remote_py_file_url)
                    })
            })
            || pkg
                .sdist
                .as_ref()
                .is_some_and(has_non_standard_uv_artifact_url)
            || pkg.wheels.iter().any(has_non_standard_uv_artifact_url);

        let version = pkg.version.clone().filter(|v| !v.trim().is_empty());

        if is_non_standard {
            push_deduped_py_d04(
                d04_seen,
                out,
                pkg.name.clone(),
                version.clone(),
                scope,
                path,
                format!("Non-standard Python source in {path} for {}", pkg.name),
            );
        }

        if let Some(version) = version {
            out.deps.push(Dependency {
                ecosystem: Ecosystem::PyPi,
                name: pkg.name.clone(),
                version: Some(version),
                commit: None,
                scope,
                manifest_path: path.to_string(),
            });
        } else if !is_non_standard && !unparseable_emitted {
            push_unparseable_d03(
                out,
                Ecosystem::PyPi,
                path,
                format!(
                    "Malformed uv.lock ({path}): package '{}' missing version",
                    pkg.name
                ),
            );
            unparseable_emitted = true;
        }
    }
}

fn is_supported_poetry_lock_version(metadata: Option<&toml::Value>) -> bool {
    let Some(ver) = metadata
        .and_then(toml::Value::as_table)
        .and_then(|m| m.get("lock-version"))
        .and_then(toml::Value::as_str)
    else {
        return false;
    };
    let mut parts = ver.trim().split('.');
    let (Some(major), Some(minor), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    !major.is_empty()
        && !minor.is_empty()
        && major.bytes().all(|b| b.is_ascii_digit())
        && minor.bytes().all(|b| b.is_ascii_digit())
        && matches!(major.parse::<u32>(), Ok(1 | 2))
}

fn parse_poetry_lock(
    path: &str,
    content: &str,
    d04_seen: &mut HashSet<(String, Scope)>,
    out: &mut ParsedSurface,
) {
    let lock = match toml::from_str::<PoetryLock>(content) {
        Ok(lock) => lock,
        Err(e) => {
            push_unparseable_d03(
                out,
                Ecosystem::PyPi,
                path,
                format!("Failed to parse poetry.lock ({path}): {e}"),
            );
            return;
        }
    };
    if !is_supported_poetry_lock_version(lock.metadata.as_ref()) {
        push_unparseable_d03(
            out,
            Ecosystem::PyPi,
            path,
            format!(
                "Unsupported or missing poetry.lock metadata.lock-version ({path}): expected 1.x or 2.x"
            ),
        );
        return;
    }

    let mut unparseable_emitted = false;
    for pkg in lock.package {
        let scope = if !pkg.groups.is_empty() {
            if pkg.groups.iter().any(|g| g == "main") {
                Scope::Runtime
            } else {
                Scope::Dev
            }
        } else if pkg.category.as_deref() == Some("dev") {
            Scope::Dev
        } else {
            Scope::Runtime
        };

        let source_type = pkg.source.as_ref().and_then(|s| s.source_type.as_deref());
        let source_url = pkg.source.as_ref().and_then(|s| s.url.as_deref());

        if matches!(source_type, Some("directory" | "file"))
            && source_url.is_some_and(is_local_py_path)
        {
            continue;
        }

        let is_non_standard = match pkg.source.as_ref() {
            None => false,
            Some(_) => match source_type {
                Some("legacy") => source_url.is_none_or(|u| !is_canonical_pypi_url(u)),
                Some("pypi") => source_url.is_some_and(|u| !is_canonical_pypi_url(u)),
                _ => true,
            },
        };

        let version = pkg.version.filter(|v| !v.trim().is_empty());

        if is_non_standard {
            push_deduped_py_d04(
                d04_seen,
                out,
                pkg.name.clone(),
                version.clone(),
                scope,
                path,
                format!(
                    "Non-standard Poetry source ({}) in {path} for {}",
                    source_url.or(source_type).unwrap_or("unknown"),
                    pkg.name
                ),
            );
        }

        if let Some(version) = version {
            out.deps.push(Dependency {
                ecosystem: Ecosystem::PyPi,
                name: pkg.name,
                version: Some(version),
                commit: None,
                scope,
                manifest_path: path.to_string(),
            });
        } else if !is_non_standard && !unparseable_emitted {
            push_unparseable_d03(
                out,
                Ecosystem::PyPi,
                path,
                format!(
                    "Malformed poetry.lock ({path}): package '{}' missing version",
                    pkg.name
                ),
            );
            unparseable_emitted = true;
        }
    }
}

enum PipfileEntryKind<'a> {
    LocalSkip,
    External { non_std_source: Option<&'a str> },
}

fn classify_pipfile_entry<'a>(
    vcs_url: Option<&'a str>,
    file_val: Option<&'a str>,
    path_val: Option<&'a str>,
    index: Option<&'a str>,
    sources: &'a [(Option<String>, String)],
) -> PipfileEntryKind<'a> {
    let remote_file = file_val.filter(|u| is_remote_py_file_url(u));
    let remote_path = path_val.filter(|u| is_remote_py_file_url(u));
    if vcs_url.is_none()
        && remote_file.is_none()
        && remote_path.is_none()
        && (path_val.is_some_and(is_local_py_path) || file_val.is_some_and(is_local_py_path))
    {
        return PipfileEntryKind::LocalSkip;
    }
    let non_std_index = match index {
        Some(idx) => {
            let mut matched = false;
            let mut bad_url = None;
            for (name, url) in sources {
                if name.as_deref() == Some(idx) {
                    matched = true;
                    if !is_canonical_pypi_url(url) {
                        bad_url = Some(url.as_str());
                        break;
                    }
                }
            }
            if bad_url.is_some() {
                bad_url
            } else if !matched && !idx.eq_ignore_ascii_case("pypi") {
                Some(idx)
            } else {
                None
            }
        }
        None => sources
            .iter()
            .find(|(_, u)| !is_canonical_pypi_url(u))
            .map(|(_, u)| u.as_str()),
    };
    PipfileEntryKind::External {
        non_std_source: vcs_url.or(remote_file).or(remote_path).or(non_std_index),
    }
}

fn parse_pipfile_lock(
    path: &str,
    content: &str,
    d04_seen: &mut HashSet<(String, Scope)>,
    out: &mut ParsedSurface,
) {
    let doc = match serde_json::from_str::<serde_json::Value>(content) {
        Ok(doc) => doc,
        Err(e) => {
            push_unparseable_d03(
                out,
                Ecosystem::PyPi,
                path,
                format!("Failed to parse Pipfile.lock ({path}): {e}"),
            );
            return;
        }
    };
    let Some(obj) = doc.as_object() else {
        push_unparseable_d03(
            out,
            Ecosystem::PyPi,
            path,
            format!("Malformed Pipfile.lock ({path}): expected JSON object"),
        );
        return;
    };
    if (!obj.contains_key("_meta") && !obj.contains_key("default") && !obj.contains_key("develop"))
        || obj.get("default").is_some_and(|v| !v.is_object())
        || obj.get("develop").is_some_and(|v| !v.is_object())
    {
        push_unparseable_d03(
            out,
            Ecosystem::PyPi,
            path,
            format!("Malformed Pipfile.lock ({path}): invalid or missing lockfile sections"),
        );
        return;
    }

    let mut sources: Vec<(Option<String>, String)> = Vec::new();
    if let Some(arr) = doc
        .get("_meta")
        .and_then(|m| m.get("sources"))
        .and_then(|s| s.as_array())
    {
        for src in arr {
            if let Some(url) = src.get("url").and_then(|v| v.as_str()) {
                let name = src.get("name").and_then(|v| v.as_str()).map(str::to_string);
                sources.push((name, url.to_string()));
            }
        }
    }

    let mut default_versions: HashSet<(String, String)> = HashSet::new();
    let mut default_d04: HashSet<(String, String)> = HashSet::new();
    let mut unparseable_emitted = false;

    for (section_key, scope) in [("default", Scope::Runtime), ("develop", Scope::Dev)] {
        let Some(section) = doc.get(section_key).and_then(|v| v.as_object()) else {
            continue;
        };
        for (name, val) in section {
            let Some(entry) = val.as_object() else {
                if !unparseable_emitted {
                    push_unparseable_d03(
                        out,
                        Ecosystem::PyPi,
                        path,
                        format!("Malformed Pipfile.lock ({path}): entry '{name}' is not an object"),
                    );
                    unparseable_emitted = true;
                }
                continue;
            };
            let lower_name = name.to_ascii_lowercase();

            let vcs_url = PIPFILE_VCS_KEYS
                .iter()
                .find_map(|k| entry.get(*k).and_then(|v| v.as_str()));
            let file_val = entry.get("file").and_then(|v| v.as_str());
            let path_val = entry.get("path").and_then(|v| v.as_str());
            let index = entry.get("index").and_then(|v| v.as_str());

            let PipfileEntryKind::External { non_std_source } =
                classify_pipfile_entry(vcs_url, file_val, path_val, index, &sources)
            else {
                continue;
            };

            let is_vcs_or_url = vcs_url.is_some()
                || file_val.is_some_and(is_remote_py_file_url)
                || path_val.is_some_and(is_remote_py_file_url);
            let concrete_ver = entry
                .get("version")
                .and_then(|v| v.as_str())
                .and_then(strip_pipfile_exact_version);

            if let Some(src_desc) = non_std_source {
                let norm = d04_dedup_key(name);
                let d04_key = (norm.clone(), src_desc.to_string());
                let dup_in_default = scope == Scope::Dev && default_d04.contains(&d04_key);
                if scope == Scope::Runtime {
                    default_d04.insert(d04_key);
                }
                let inserted = d04_seen.insert((norm, scope));
                if !dup_in_default && inserted {
                    push_d04(
                        out,
                        name.clone(),
                        concrete_ver.clone(),
                        scope,
                        path,
                        format!(
                            "Non-standard Pipfile.lock source ({src_desc}) in {path} for {name}"
                        ),
                    );
                }
            }

            if let Some(version) = concrete_ver {
                let ver_key = (lower_name, version.clone());
                if scope == Scope::Runtime {
                    default_versions.insert(ver_key);
                } else if default_versions.contains(&ver_key) {
                    continue;
                }
                out.deps.push(Dependency {
                    ecosystem: Ecosystem::PyPi,
                    name: name.clone(),
                    version: Some(version),
                    commit: None,
                    scope,
                    manifest_path: path.to_string(),
                });
            } else if !is_vcs_or_url && !unparseable_emitted {
                push_unparseable_d03(
                    out,
                    Ecosystem::PyPi,
                    path,
                    format!(
                        "Malformed Pipfile.lock ({path}): entry '{name}' missing exact version"
                    ),
                );
                unparseable_emitted = true;
            }
        }
    }
}

fn parse_pipfile(
    path: &str,
    content: &str,
    files: &BTreeMap<String, String>,
    tracked_paths: &HashSet<String>,
    d04_seen: &mut HashSet<(String, Scope)>,
    out: &mut ParsedSurface,
) {
    let doc = match toml::from_str::<toml::Value>(content) {
        Ok(doc) => doc,
        Err(e) => {
            push_unparseable_d03(
                out,
                Ecosystem::PyPi,
                path,
                format!("Failed to parse Pipfile ({path}): {e}"),
            );
            return;
        }
    };

    let mut sources: Vec<(Option<String>, String)> = Vec::new();
    if let Some(arr) = doc.get("source").and_then(|s| s.as_array()) {
        for src in arr {
            if let Some(url) = src.get("url").and_then(|v| v.as_str()) {
                let name = src.get("name").and_then(|v| v.as_str()).map(str::to_string);
                sources.push((name, url.to_string()));
            }
        }
    }

    let mut has_external_deps = false;
    for (section_key, scope) in [("packages", Scope::Runtime), ("dev-packages", Scope::Dev)] {
        let Some(table) = doc.get(section_key).and_then(|v| v.as_table()) else {
            continue;
        };
        for (name, val) in table {
            let (vcs_url, file_val, path_val, index) = if let Some(entry) = val.as_table() {
                (
                    PIPFILE_VCS_KEYS
                        .iter()
                        .find_map(|k| entry.get(*k).and_then(|v| v.as_str())),
                    entry.get("file").and_then(|v| v.as_str()),
                    entry.get("path").and_then(|v| v.as_str()),
                    entry.get("index").and_then(|v| v.as_str()),
                )
            } else {
                (None, None, None, None)
            };

            let PipfileEntryKind::External { non_std_source } =
                classify_pipfile_entry(vcs_url, file_val, path_val, index, &sources)
            else {
                continue;
            };

            has_external_deps = true;
            if let Some(src_desc) = non_std_source {
                push_deduped_py_d04(
                    d04_seen,
                    out,
                    name.clone(),
                    None,
                    scope,
                    path,
                    format!("Non-standard Pipfile source ({src_desc}) in {path} for {name}"),
                );
            }
        }
    }

    if has_external_deps && !has_sibling_file(path, "Pipfile.lock", files, tracked_paths) {
        push_unlocked_d03(
            out,
            Ecosystem::PyPi,
            path.to_string(),
            path,
            format!("Pipfile ({path}) declares dependencies without a Pipfile.lock"),
        );
    }
}

fn is_remote_py_file_url(url: &str) -> bool {
    let u = url.trim();
    has_non_standard_py_scheme(u)
        || (u.contains("://") && !starts_with_ignore_ascii_case(u, "file://"))
}

fn strip_pipfile_exact_version(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let ver = trimmed
        .strip_prefix("===")
        .or_else(|| trimmed.strip_prefix("=="))
        .unwrap_or(trimmed)
        .trim();
    if ver.is_empty() || ver.contains('*') || ver.contains([',', '<', '>', '!', '~', '=']) {
        return None;
    }
    Some(ver.to_string())
}

fn has_poetry_deps(doc: &toml::Value) -> bool {
    let Some(poetry) = doc.get("tool").and_then(|t| t.get("poetry")) else {
        return false;
    };
    let has_main = poetry
        .get("dependencies")
        .and_then(|v| v.as_table())
        .is_some_and(|t| t.keys().any(|k| !k.eq_ignore_ascii_case("python")));
    let has_legacy_dev = poetry
        .get("dev-dependencies")
        .and_then(|v| v.as_table())
        .is_some_and(|t| !t.is_empty());
    let has_groups = poetry
        .get("group")
        .and_then(|v| v.as_table())
        .is_some_and(|groups| {
            groups.values().any(|grp| {
                grp.get("dependencies")
                    .and_then(|d| d.as_table())
                    .is_some_and(|t| !t.is_empty())
            })
        });
    has_main || has_legacy_dev || has_groups
}

fn parse_pyproject(
    path: &str,
    content: &str,
    files: &BTreeMap<String, String>,
    tracked_paths: &HashSet<String>,
    d04_seen: &mut HashSet<(String, Scope)>,
    out: &mut ParsedSurface,
) {
    let doc = match toml::from_str::<toml::Value>(content) {
        Ok(doc) => doc,
        Err(e) => {
            push_unparseable_d03(
                out,
                Ecosystem::PyPi,
                path,
                format!("Failed to parse pyproject.toml ({path}): {e}"),
            );
            return;
        }
    };

    let has_project_deps =
        has_nonempty_array(doc.get("project").and_then(|p| p.get("dependencies")));
    let has_optional_deps = has_nonempty_array_table(
        doc.get("project")
            .and_then(|p| p.get("optional-dependencies")),
    );
    let has_dep_groups = has_nonempty_array_table(doc.get("dependency-groups"));
    let has_uv_dev_deps = has_nonempty_array(
        doc.get("tool")
            .and_then(|t| t.get("uv"))
            .and_then(|u| u.get("dev-dependencies")),
    );
    let has_poetry = has_poetry_deps(&doc);

    if (has_project_deps || has_optional_deps || has_dep_groups || has_uv_dev_deps || has_poetry)
        && !has_any_sibling_or_ancestor_file(
            path,
            &["uv.lock", "poetry.lock"],
            files,
            tracked_paths,
        )
    {
        let pkg_name = doc
            .get("project")
            .and_then(|p| p.get("name"))
            .and_then(|n| n.as_str())
            .or_else(|| {
                doc.get("tool")
                    .and_then(|t| t.get("poetry"))
                    .and_then(|p| p.get("name"))
                    .and_then(|n| n.as_str())
            })
            .unwrap_or(path)
            .to_string();
        push_unlocked_d03(
            out,
            Ecosystem::PyPi,
            pkg_name,
            path,
            format!(
                "pyproject.toml ({path}) declares dependencies without a uv.lock or poetry.lock"
            ),
        );
    }

    let pyproject_scopes = scan_pyproject_pep508_d04(path, &doc, d04_seen, out);
    scan_pyproject_uv_d04(path, &doc, &pyproject_scopes, d04_seen, out);
    scan_pyproject_poetry_d04(path, &doc, d04_seen, out);
}

fn scope_priority(scope: Scope) -> u8 {
    match scope {
        Scope::Runtime | Scope::Ci => 3,
        Scope::Build => 2,
        Scope::Dev => 1,
    }
}

fn record_pyproject_scope(scopes: &mut HashMap<String, Scope>, name: &str, scope: Scope) {
    let norm = normalize_pep503_name(name);
    if norm.is_empty() {
        return;
    }
    scopes
        .entry(norm)
        .and_modify(|existing| {
            if scope_priority(scope) > scope_priority(*existing) {
                *existing = scope;
            }
        })
        .or_insert(scope);
}

fn extract_pep508_scope_name(req: &str) -> Option<String> {
    let base = req.split_once('@').map_or(req, |(lhs, _)| lhs);
    let name = extract_unpinned_name(base);
    (!name.is_empty() && !name.contains("://") && !has_non_standard_py_scheme(&name))
        .then_some(name)
}

fn scan_pep508_array(
    path: &str,
    arr: Option<&toml::Value>,
    scope: Scope,
    scopes: &mut HashMap<String, Scope>,
    d04_seen: &mut HashSet<(String, Scope)>,
    out: &mut ParsedSurface,
) {
    let Some(items) = arr.and_then(toml::Value::as_array) else {
        return;
    };
    for item in items {
        let Some(raw) = item
            .as_str()
            .or_else(|| item.get("requirement").and_then(toml::Value::as_str))
        else {
            continue;
        };
        let req = raw.split(';').next().unwrap_or("").trim();
        if req.is_empty() {
            continue;
        }
        if let Some(name) = extract_pep508_scope_name(req) {
            record_pyproject_scope(scopes, &name, scope);
        }
        if is_non_standard_py_url(req) {
            push_deduped_py_d04(
                d04_seen,
                out,
                extract_url_pkg_name(req),
                None,
                scope,
                path,
                format!("Non-standard Python requirement in {path}: {req}"),
            );
        }
    }
}

fn scan_pyproject_pep508_d04(
    path: &str,
    doc: &toml::Value,
    d04_seen: &mut HashSet<(String, Scope)>,
    out: &mut ParsedSurface,
) -> HashMap<String, Scope> {
    let mut scopes = HashMap::new();
    let project = doc.get("project");
    let uv = doc.get("tool").and_then(|t| t.get("uv"));

    scan_pep508_array(
        path,
        doc.get("build-system").and_then(|b| b.get("requires")),
        Scope::Build,
        &mut scopes,
        d04_seen,
        out,
    );
    scan_pep508_array(
        path,
        project.and_then(|p| p.get("dependencies")),
        Scope::Runtime,
        &mut scopes,
        d04_seen,
        out,
    );
    if let Some(opt_tbl) = project
        .and_then(|p| p.get("optional-dependencies"))
        .and_then(toml::Value::as_table)
    {
        for arr in opt_tbl.values() {
            scan_pep508_array(path, Some(arr), Scope::Runtime, &mut scopes, d04_seen, out);
        }
    }
    if let Some(grp_tbl) = doc.get("dependency-groups").and_then(toml::Value::as_table) {
        for arr in grp_tbl.values() {
            scan_pep508_array(path, Some(arr), Scope::Dev, &mut scopes, d04_seen, out);
        }
    }
    for (field, scope) in [
        ("dev-dependencies", Scope::Dev),
        ("constraint-dependencies", Scope::Runtime),
        ("override-dependencies", Scope::Runtime),
        ("build-constraint-dependencies", Scope::Build),
    ] {
        scan_pep508_array(
            path,
            uv.and_then(|u| u.get(field)),
            scope,
            &mut scopes,
            d04_seen,
            out,
        );
    }
    if let Some(extra_build) = uv
        .and_then(|u| u.get("extra-build-dependencies"))
        .and_then(toml::Value::as_table)
    {
        for arr in extra_build.values() {
            scan_pep508_array(path, Some(arr), Scope::Build, &mut scopes, d04_seen, out);
        }
    }
    scopes
}

fn scan_uv_url_field(
    path: &str,
    val: &toml::Value,
    table_prefix: &str,
    field_name: &str,
    is_find_links: bool,
    d04_seen: &mut HashSet<(String, Scope)>,
    out: &mut ParsedSurface,
) {
    let single = std::slice::from_ref(val);
    let items = val.as_array().map_or(single, Vec::as_slice);
    let qualified = format!("{table_prefix}.{field_name}");
    for item in items {
        let Some(s) = item.as_str() else {
            push_deduped_py_d04(
                d04_seen,
                out,
                qualified.clone(),
                None,
                Scope::Runtime,
                path,
                format!("Non-string {qualified} entry in {path}"),
            );
            continue;
        };
        let trimmed = s.trim();
        let flagged = if is_find_links {
            is_remote_py_file_url(trimmed)
        } else {
            !is_canonical_pypi_url(trimmed)
        };
        if flagged {
            let pkg = if trimmed.is_empty() {
                qualified.clone()
            } else {
                trimmed.to_string()
            };
            push_deduped_py_d04(
                d04_seen,
                out,
                pkg,
                None,
                Scope::Runtime,
                path,
                format!("Non-standard {qualified} URL in {path}: {trimmed}"),
            );
        }
    }
}

fn is_non_standard_py_source_table(
    tbl: &toml::map::Map<String, toml::Value>,
    index_key: &str,
    canonical_indexes: &HashMap<String, bool>,
) -> bool {
    let has_git = tbl.contains_key("git");
    let bad_url = tbl.get("url").is_some_and(|v| {
        v.as_str()
            .is_none_or(|s| s.trim().is_empty() || is_remote_py_file_url(s))
    });
    let bad_path = tbl
        .get("path")
        .is_some_and(|v| v.as_str().is_none_or(is_remote_py_file_url));
    let bad_index = tbl.get(index_key).is_some_and(|v| match v.as_str() {
        Some(idx) => {
            let key = idx.trim().to_ascii_lowercase();
            canonical_indexes
                .get(&key)
                .map_or_else(|| key != "pypi", |&ok| !ok)
        }
        None => true,
    });
    has_git || bad_url || bad_path || bad_index
}

fn collect_named_py_indexes(
    path: &str,
    entries: Option<&toml::Value>,
    table_label: &str,
    fallback_pkg: &str,
    allow_implicit_pypi_url: bool,
    d04_seen: &mut HashSet<(String, Scope)>,
    out: &mut ParsedSurface,
) -> HashMap<String, bool> {
    let mut indexes: HashMap<String, bool> = HashMap::new();
    let Some(items) = entries.and_then(toml::Value::as_array) else {
        return indexes;
    };
    for entry in items {
        let name = entry.get("name").and_then(toml::Value::as_str);
        let is_canon = match entry.get("url") {
            None if allow_implicit_pypi_url
                && name.is_some_and(|n| n.trim().eq_ignore_ascii_case("pypi")) =>
            {
                true
            }
            Some(url_val) => match url_val.as_str() {
                Some(url) if is_canonical_pypi_url(url) => true,
                Some(url) => {
                    let trimmed = url.trim();
                    let pkg = if trimmed.is_empty() {
                        name.unwrap_or(fallback_pkg).to_string()
                    } else {
                        trimmed.to_string()
                    };
                    push_deduped_py_d04(
                        d04_seen,
                        out,
                        pkg,
                        None,
                        Scope::Runtime,
                        path,
                        format!("Non-standard [[{table_label}]] URL in {path}: {trimmed}"),
                    );
                    false
                }
                None => {
                    push_deduped_py_d04(
                        d04_seen,
                        out,
                        name.unwrap_or(fallback_pkg).to_string(),
                        None,
                        Scope::Runtime,
                        path,
                        format!("Non-string [[{table_label}]] URL in {path}"),
                    );
                    false
                }
            },
            None => {
                push_deduped_py_d04(
                    d04_seen,
                    out,
                    name.unwrap_or(fallback_pkg).to_string(),
                    None,
                    Scope::Runtime,
                    path,
                    format!("Missing [[{table_label}]] URL in {path}"),
                );
                false
            }
        };
        if let Some(n) = name {
            let key = n.trim().to_ascii_lowercase();
            indexes
                .entry(key)
                .and_modify(|ok| *ok &= is_canon)
                .or_insert(is_canon);
        }
    }
    indexes
}

fn scan_uv_index_fields(
    path: &str,
    tbl: &toml::map::Map<String, toml::Value>,
    table_prefix: &str,
    d04_seen: &mut HashSet<(String, Scope)>,
    out: &mut ParsedSurface,
) -> HashMap<String, bool> {
    for (field, is_find_links) in [
        ("index-url", false),
        ("extra-index-url", false),
        ("find-links", true),
    ] {
        if let Some(val) = tbl.get(field) {
            scan_uv_url_field(path, val, table_prefix, field, is_find_links, d04_seen, out);
        }
    }
    let idx_label = format!("{table_prefix}.index");
    collect_named_py_indexes(
        path,
        tbl.get("index"),
        &idx_label,
        &idx_label,
        false,
        d04_seen,
        out,
    )
}

fn scan_pyproject_uv_d04(
    path: &str,
    doc: &toml::Value,
    pyproject_scopes: &HashMap<String, Scope>,
    d04_seen: &mut HashSet<(String, Scope)>,
    out: &mut ParsedSurface,
) {
    let Some(uv) = doc
        .get("tool")
        .and_then(|t| t.get("uv"))
        .and_then(toml::Value::as_table)
    else {
        return;
    };

    let mut uv_indexes = scan_uv_index_fields(path, uv, "tool.uv", d04_seen, out);
    if let Some(pip_tbl) = uv.get("pip").and_then(toml::Value::as_table) {
        for (k, ok) in scan_uv_index_fields(path, pip_tbl, "tool.uv.pip", d04_seen, out) {
            uv_indexes.entry(k).and_modify(|v| *v &= ok).or_insert(ok);
        }
    }

    if let Some(sources) = uv.get("sources").and_then(toml::Value::as_table) {
        for (pkg_name, val) in sources {
            let scope = pyproject_scopes
                .get(&normalize_pep503_name(pkg_name))
                .copied()
                .unwrap_or(Scope::Runtime);
            let single = std::slice::from_ref(val);
            let entries = val.as_array().map_or(single, Vec::as_slice);
            if entries.iter().any(|entry| {
                entry
                    .as_table()
                    .is_some_and(|tbl| is_non_standard_py_source_table(tbl, "index", &uv_indexes))
            }) {
                push_deduped_py_d04(
                    d04_seen,
                    out,
                    pkg_name.clone(),
                    None,
                    scope,
                    path,
                    format!("Non-standard [tool.uv.sources] entry in {path} for {pkg_name}"),
                );
            }
        }
    }
}

fn scan_poetry_dep_table(
    path: &str,
    table: Option<&toml::Value>,
    scope: Scope,
    skip_python: bool,
    poetry_sources: &HashMap<String, bool>,
    d04_seen: &mut HashSet<(String, Scope)>,
    out: &mut ParsedSurface,
) {
    let Some(tbl) = table.and_then(toml::Value::as_table) else {
        return;
    };
    for (pkg_name, val) in tbl {
        if skip_python && pkg_name.eq_ignore_ascii_case("python") {
            continue;
        }
        let single = std::slice::from_ref(val);
        let entries = val.as_array().map_or(single, Vec::as_slice);
        if entries.iter().any(|entry| {
            entry
                .as_table()
                .is_some_and(|t| is_non_standard_py_source_table(t, "source", poetry_sources))
        }) {
            push_deduped_py_d04(
                d04_seen,
                out,
                pkg_name.clone(),
                None,
                scope,
                path,
                format!("Non-standard Poetry dependency source in {path} for {pkg_name}"),
            );
        }
    }
}

fn scan_pyproject_poetry_d04(
    path: &str,
    doc: &toml::Value,
    d04_seen: &mut HashSet<(String, Scope)>,
    out: &mut ParsedSurface,
) {
    let Some(poetry) = doc
        .get("tool")
        .and_then(|t| t.get("poetry"))
        .and_then(toml::Value::as_table)
    else {
        return;
    };

    let poetry_sources = collect_named_py_indexes(
        path,
        poetry.get("source"),
        "tool.poetry.source",
        "tool.poetry.source",
        true,
        d04_seen,
        out,
    );

    scan_poetry_dep_table(
        path,
        poetry.get("dependencies"),
        Scope::Runtime,
        true,
        &poetry_sources,
        d04_seen,
        out,
    );
    scan_poetry_dep_table(
        path,
        poetry.get("dev-dependencies"),
        Scope::Dev,
        false,
        &poetry_sources,
        d04_seen,
        out,
    );
    if let Some(groups) = poetry.get("group").and_then(toml::Value::as_table) {
        for (grp_name, grp) in groups {
            let scope = if grp_name == "main" {
                Scope::Runtime
            } else {
                Scope::Dev
            };
            scan_poetry_dep_table(
                path,
                grp.get("dependencies"),
                scope,
                false,
                &poetry_sources,
                d04_seen,
                out,
            );
        }
    }
}

fn has_nonempty_array(val: Option<&toml::Value>) -> bool {
    val.and_then(toml::Value::as_array)
        .is_some_and(|a| !a.is_empty())
}

fn has_nonempty_array_table(val: Option<&toml::Value>) -> bool {
    val.and_then(toml::Value::as_table)
        .is_some_and(|t| t.values().any(|v| has_nonempty_array(Some(v))))
}

fn normalize_pep503_name(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_sep = false;
    for ch in s.trim().chars() {
        if matches!(ch, '-' | '_' | '.') {
            if !prev_sep {
                out.push('-');
                prev_sep = true;
            }
        } else {
            out.push(ch.to_ascii_lowercase());
            prev_sep = false;
        }
    }
    out
}

fn d04_dedup_key(pkg: &str) -> String {
    let trimmed = pkg.trim();
    if trimmed.contains("://") {
        trimmed.trim_end_matches('/').to_ascii_lowercase()
    } else {
        normalize_pep503_name(trimmed)
    }
}

fn push_deduped_py_d04(
    d04_seen: &mut HashSet<(String, Scope)>,
    out: &mut ParsedSurface,
    package: String,
    version: Option<String>,
    scope: Scope,
    manifest_path: &str,
    summary: String,
) {
    if d04_seen.insert((d04_dedup_key(&package), scope)) {
        push_d04(out, package, version, scope, manifest_path, summary);
    }
}

fn push_d04(
    out: &mut ParsedSurface,
    package: String,
    version: Option<String>,
    scope: Scope,
    manifest_path: &str,
    summary: String,
) {
    push_non_standard_d04(
        out,
        Ecosystem::PyPi,
        package,
        version,
        scope,
        manifest_path,
        summary,
    );
}

fn strip_pip_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'#' && (i == 0 || bytes[i - 1].is_ascii_whitespace()) {
            return &line[..i];
        }
    }
    line
}

fn preprocess_requirements_lines(content: &str) -> Vec<String> {
    let mut logical = Vec::new();
    let mut current = String::new();
    for raw_line in content.lines() {
        if raw_line.trim_start().starts_with('#') {
            if !current.is_empty() {
                logical.push(std::mem::take(&mut current));
            }
            continue;
        }
        if raw_line.ends_with('\\') {
            current.push_str(raw_line.trim_matches('\\'));
        } else {
            current.push_str(raw_line);
            logical.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        logical.push(current);
    }
    logical
        .into_iter()
        .filter_map(|line| {
            let trimmed = strip_pip_comment(&line).trim();
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        })
        .collect()
}

const PIP_INDEX_FLAGS: &[(&str, &str)] = &[
    ("--extra-index-url", "--ex"),
    ("--index-url", "--i"),
    ("--pypi-url", "--py"),
];
const PIP_FIND_LINKS_FLAGS: &[(&str, &str)] = &[("--find-links", "--f")];
const PIP_EDITABLE_FLAGS: &[(&str, &str)] = &[("--editable", "--ed")];
const PIP_REQ_FLAGS: &[(&str, &str)] = &[("--requirement", "--requirem")];
const PIP_CONSTRAINT_FLAGS: &[(&str, &str)] = &[("--constraint", "--cons")];
/// Options that name no source but consume a value, which must not be misread as a flag.
const PIP_OTHER_VALUE_FLAGS: &[(&str, &str)] = &[
    ("--no-binary", "--no-b"),
    ("--only-binary", "--o"),
    ("--trusted-host", "--t"),
    ("--use-feature", "--u"),
    ("--global-option", "--g"),
    ("--hash", "--h"),
    ("--config-settings", "--conf"),
];

fn extract_pip_includes(path: &str, content: &str) -> (Vec<String>, Vec<String>) {
    let mut r_targets = Vec::new();
    let mut c_targets = Vec::new();
    for line in preprocess_requirements_lines(content) {
        let opts_line = if line.starts_with('-') {
            Some(line.as_str())
        } else {
            split_requirement_and_trailing_opts(&line).1
        };
        let Some(opts) = opts_line else {
            continue;
        };
        let tokens = tokenize_pip_options(opts);
        let mut i = 0usize;
        while i < tokens.len() {
            if take_flag_value(&tokens, &mut i, PIP_OTHER_VALUE_FLAGS, "-C").is_some()
                || take_flag_value(&tokens, &mut i, PIP_INDEX_FLAGS, "-i").is_some()
                || take_flag_value(&tokens, &mut i, PIP_FIND_LINKS_FLAGS, "-f").is_some()
                || take_flag_value(&tokens, &mut i, PIP_EDITABLE_FLAGS, "-e").is_some()
            {
                // Skip non-include option values so they are never misread as `-r`/`-c`.
            } else if let Some(target) = take_flag_value(&tokens, &mut i, PIP_REQ_FLAGS, "-r") {
                if !is_remote_py_file_url(target)
                    && !is_non_standard_py_url(target)
                    && let Some(resolved) = resolve_relative_repo_path(path, target)
                {
                    r_targets.push(resolved);
                }
            } else if let Some(target) =
                take_flag_value(&tokens, &mut i, PIP_CONSTRAINT_FLAGS, "-c")
                && !is_remote_py_file_url(target)
                && !is_non_standard_py_url(target)
                && let Some(resolved) = resolve_relative_repo_path(path, target)
            {
                c_targets.push(resolved);
            }
            i += 1;
        }
    }
    (r_targets, c_targets)
}

fn parse_requirements(
    path: &str,
    pkg_scope: Scope,
    opt_scope: Scope,
    options_only: bool,
    content: &str,
    files: &BTreeMap<String, String>,
    out: &mut ParsedSurface,
) {
    for line in preprocess_requirements_lines(content) {
        // Handle pip source/index/editable/include option lines (including multi-flag and attached short flags).
        if line.starts_with('-') {
            inspect_pip_option_line(path, &line, pkg_scope, opt_scope, options_only, files, out);
            continue;
        }

        let (without_opts, trailing_opts) = split_requirement_and_trailing_opts(&line);
        if let Some(opts) = trailing_opts {
            inspect_pip_option_line(path, opts, pkg_scope, opt_scope, options_only, files, out);
        }
        let spec = without_opts.split(';').next().unwrap_or("").trim();
        if spec.is_empty() {
            continue;
        }

        if is_non_standard_py_url(spec) {
            push_d04(
                out,
                extract_url_pkg_name(spec),
                None,
                opt_scope,
                path,
                format!("Non-standard Python requirement in {path}: {spec}"),
            );
            continue;
        }
        if options_only {
            continue;
        }

        if let Some((raw_name, raw_ver)) = split_exact_pin(spec) {
            let name = strip_extras(raw_name).trim();
            let ver = raw_ver.split_whitespace().next().unwrap_or("").trim();
            if !name.is_empty() && !ver.is_empty() && !ver.contains('*') {
                out.deps.push(Dependency {
                    ecosystem: Ecosystem::PyPi,
                    name: name.to_string(),
                    version: Some(ver.to_string()),
                    commit: None,
                    scope: pkg_scope,
                    manifest_path: path.to_string(),
                });
                continue;
            }
        }

        // Unpinned requirement specifier -> D03 unpinned-spec with zero network calls.
        let pkg_name = extract_unpinned_name(spec);
        out.local_findings.push(LocalFinding {
            rule: RuleId::D03,
            ecosystem: Ecosystem::PyPi,
            package: pkg_name,
            version: None,
            scope: pkg_scope,
            manifest_path: path.to_string(),
            advisory: "unpinned-spec".to_string(),
            severity: Severity::High,
            summary: format!("Unpinned Python requirement in {path}: {spec}"),
        });
    }
}

/// Splits option text the way pip does (Python `shlex.split`, POSIX mode).
fn tokenize_pip_options(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current: Option<String> = None;
    let mut quote: Option<char> = None;
    let mut chars = line.chars().peekable();

    while let Some(ch) = chars.next() {
        if quote.is_none() && matches!(ch, ' ' | '\t' | '\r' | '\n') {
            tokens.extend(current.take());
            continue;
        }
        let token = current.get_or_insert_default();
        match (quote, ch) {
            (Some(q), _) if ch == q => quote = None,
            (None, '"' | '\'') => quote = Some(ch),
            (None, '\\') => token.extend(chars.next()),
            (Some('"'), '\\') => {
                token.push(chars.next_if(|c| matches!(c, '"' | '\\')).unwrap_or(ch));
            }
            _ => token.push(ch),
        }
    }
    tokens.extend(current);
    tokens
}

fn take_flag_value<'a>(
    tokens: &'a [String],
    idx: &mut usize,
    long_flags: &[(&str, &str)],
    short_flag: &str,
) -> Option<&'a str> {
    let tok = tokens[*idx].as_str();
    let (flag_name, eq_val) = match tok.split_once('=') {
        Some((f, v)) => (f, Some(v)),
        None => (tok, None),
    };
    for &(canonical, min_prefix) in long_flags {
        if flag_name.len() >= min_prefix.len() && canonical.starts_with(flag_name) {
            if let Some(v) = eq_val {
                return (!v.is_empty()).then_some(v);
            }
            if let Some(next) = tokens.get(*idx + 1) {
                *idx += 1;
                return (!next.is_empty()).then_some(next.as_str());
            }
            return None;
        }
    }
    if let Some(rest) = tok.strip_prefix(short_flag) {
        if rest.is_empty() {
            if let Some(next) = tokens.get(*idx + 1) {
                *idx += 1;
                return (!next.is_empty()).then_some(next.as_str());
            }
        } else {
            return Some(rest);
        }
    }
    None
}

fn resolve_relative_repo_path(base_file: &str, t: &str) -> Option<String> {
    let tb = t.as_bytes();
    if t.is_empty()
        || t.starts_with(['/', '\\'])
        || (tb.len() >= 2 && tb[0].is_ascii_alphabetic() && tb[1] == b':')
    {
        return None;
    }
    let mut parts: Vec<&str> = Path::new(base_file)
        .parent()
        .and_then(|p| p.to_str())
        .unwrap_or("")
        .split(['/', '\\'])
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    for comp in t.split(['/', '\\']) {
        match comp {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            seg => parts.push(seg),
        }
    }
    (!parts.is_empty()).then(|| parts.join("/"))
}

fn inspect_pip_option_line(
    path: &str,
    line: &str,
    pkg_scope: Scope,
    opt_scope: Scope,
    options_only: bool,
    files: &BTreeMap<String, String>,
    out: &mut ParsedSurface,
) {
    let tokens = tokenize_pip_options(line);
    let mut i = 0usize;
    while i < tokens.len() {
        if take_flag_value(&tokens, &mut i, PIP_OTHER_VALUE_FLAGS, "-C").is_some() {
            // Consumed: the value names no dependency source.
        } else if let Some(url) = take_flag_value(&tokens, &mut i, PIP_INDEX_FLAGS, "-i") {
            if !is_canonical_pypi_url(url) {
                push_d04(
                    out,
                    url.to_string(),
                    None,
                    opt_scope,
                    path,
                    format!("Non-standard Python index URL in {path}: {url}"),
                );
            }
        } else if let Some(target) = take_flag_value(&tokens, &mut i, PIP_FIND_LINKS_FLAGS, "-f") {
            if is_remote_py_file_url(target) {
                push_d04(
                    out,
                    target.to_string(),
                    None,
                    opt_scope,
                    path,
                    format!("Non-standard Python find-links URL in {path}: {target}"),
                );
            }
        } else if let Some(target) = take_flag_value(&tokens, &mut i, PIP_EDITABLE_FLAGS, "-e") {
            if !options_only && is_non_standard_py_url(target) {
                push_d04(
                    out,
                    extract_url_pkg_name(target),
                    None,
                    pkg_scope,
                    path,
                    format!("Non-standard editable Python requirement in {path}: {line}"),
                );
            }
        } else if let Some(target) = take_flag_value(&tokens, &mut i, PIP_REQ_FLAGS, "-r")
            .or_else(|| take_flag_value(&tokens, &mut i, PIP_CONSTRAINT_FLAGS, "-c"))
        {
            if is_remote_py_file_url(target) || is_non_standard_py_url(target) {
                push_d04(
                    out,
                    target.to_string(),
                    None,
                    opt_scope,
                    path,
                    format!("Non-standard Python requirement include in {path}: {target}"),
                );
            } else {
                let covered = resolve_relative_repo_path(path, target).is_some_and(|resolved| {
                    is_requirements_path(&resolved) && files.contains_key(&resolved)
                });
                if !covered {
                    push_unparseable_d03(
                        out,
                        Ecosystem::PyPi,
                        path,
                        format!(
                            "Unsupported requirements include in {path}: {target} (not a tracked requirements*.txt file)"
                        ),
                    );
                }
            }
        }
        i += 1;
    }
}

fn split_requirement_and_trailing_opts(line: &str) -> (&str, Option<&str>) {
    let mut quote: Option<char> = None;
    let mut ws_start: Option<usize> = None;
    for (i, ch) in line.char_indices() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            }
        } else if matches!(ch, '"' | '\'') {
            quote = Some(ch);
            ws_start = None;
        } else if ch.is_whitespace() {
            ws_start.get_or_insert(i);
        } else if ch == '-'
            && let Some(ws) = ws_start
        {
            return (line[..ws].trim(), Some(line[i..].trim()));
        } else {
            ws_start = None;
        }
    }
    (line.trim(), None)
}

fn is_non_standard_py_url(spec: &str) -> bool {
    if has_non_standard_py_scheme(spec) {
        return true;
    }
    if let Some((_, rhs)) = spec.split_once('@') {
        return has_non_standard_py_scheme(rhs);
    }
    false
}

fn extract_url_pkg_name(spec: &str) -> String {
    if let Some((lhs, _)) = spec.split_once('@') {
        let name = strip_extras(lhs).trim();
        if !name.is_empty() && !name.contains("://") && !has_non_standard_py_scheme(name) {
            return name.to_string();
        }
    }
    spec.to_string()
}

fn is_valid_pep508_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    let (Some(&first), Some(&last)) = (bytes.first(), bytes.last()) else {
        return false;
    };
    first.is_ascii_alphanumeric()
        && last.is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_valid_pep508_target(lhs: &str) -> bool {
    let trimmed = lhs.trim();
    if let Some((name, rest)) = trimmed.split_once('[') {
        let Some(extras) = rest.strip_suffix(']') else {
            return false;
        };
        is_valid_pep508_name(name.trim())
            && extras.split(',').all(|e| is_valid_pep508_name(e.trim()))
    } else {
        is_valid_pep508_name(trimmed)
    }
}

fn split_exact_pin(spec: &str) -> Option<(&str, &str)> {
    let (lhs, rhs) = spec.split_once("===").or_else(|| spec.split_once("=="))?;
    if !is_valid_pep508_target(lhs) || rhs.contains([',', '<', '>', '!', '~', '=']) {
        return None;
    }
    Some((lhs, rhs))
}

fn strip_extras(name: &str) -> &str {
    name.split('[').next().unwrap_or(name)
}

fn extract_unpinned_name(spec: &str) -> String {
    let trimmed = strip_extras(spec);
    let end = trimmed
        .find(['>', '<', '=', '~', '!', ' ', '\t'])
        .unwrap_or(trimmed.len());
    let name = trimmed[..end].trim();
    if name.is_empty() {
        spec.to_string()
    } else {
        name.to_string()
    }
}
