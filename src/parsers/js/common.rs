use crate::ir::{Dependency, Ecosystem, LocalFinding, RuleId, Scope, Severity};
use crate::parsers::common::{
    ParsedSurface, starts_with_ignore_ascii_case, strip_prefix_ignore_ascii_case,
};
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::Path;

pub(super) const STANDARD_NPM_PREFIX: &str = "https://registry.npmjs.org/";
const STANDARD_YARN_PREFIX: &str = "https://registry.yarnpkg.com/";
pub(super) const JS_LOCKFILES: &[&str] = &[
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "bun.lock",
];

pub(super) type JsDepMap = BTreeMap<(String, String), (Scope, bool, Option<String>)>;

#[derive(Default)]
pub(super) struct JsScopeSeeds {
    pub runtime: HashSet<String>,
    pub dev: HashSet<String>,
}

pub(super) struct ParsedJsEntry {
    pub name: String,
    pub version: Option<String>,
    pub scope: Scope,
    pub non_std_source: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(super) struct PackageJson {
    pub name: Option<String>,
    #[serde(default)]
    pub dependencies: HashMap<String, String>,
    #[serde(default, rename = "optionalDependencies")]
    pub optional_dependencies: HashMap<String, String>,
    #[serde(default, rename = "peerDependencies")]
    pub peer_dependencies: HashMap<String, String>,
    #[serde(default, rename = "devDependencies")]
    pub dev_dependencies: HashMap<String, String>,
}

fn norm_parent_dir(path: &str) -> String {
    Path::new(path)
        .parent()
        .and_then(|p| p.to_str())
        .unwrap_or("")
        .replace('\\', "/")
}

fn has_nested_js_lockfile(
    lock_dir: &str,
    pkg_dir: &str,
    files: &BTreeMap<String, String>,
    tracked_paths: &HashSet<String>,
) -> bool {
    let mut cur = pkg_dir;
    while cur != lock_dir && !cur.is_empty() {
        for &lf in JS_LOCKFILES {
            let candidate = format!("{cur}/{lf}");
            if files.contains_key(&candidate) || tracked_paths.contains(&candidate) {
                return true;
            }
        }
        cur = cur.rsplit_once('/').map_or("", |(parent, _)| parent);
    }
    false
}

pub(super) fn collect_package_json_scopes(
    lock_path: &str,
    files: &BTreeMap<String, String>,
    tracked_paths: &HashSet<String>,
) -> JsScopeSeeds {
    let mut seeds = JsScopeSeeds::default();
    let lock_dir = norm_parent_dir(lock_path);
    let prefix = if lock_dir.is_empty() {
        String::new()
    } else {
        format!("{lock_dir}/")
    };

    for (path, content) in files {
        if Path::new(path).file_name().and_then(|s| s.to_str()) != Some("package.json") {
            continue;
        }
        let pkg_dir = norm_parent_dir(path);
        if !lock_dir.is_empty() && pkg_dir != lock_dir && !pkg_dir.starts_with(&prefix) {
            continue;
        }
        if has_nested_js_lockfile(&lock_dir, &pkg_dir, files, tracked_paths) {
            continue;
        }
        let Ok(pkg) = serde_json::from_str::<PackageJson>(content) else {
            continue;
        };
        for (name, spec) in pkg
            .dependencies
            .iter()
            .chain(pkg.optional_dependencies.iter())
            .chain(pkg.peer_dependencies.iter())
        {
            seeds.runtime.insert(name.clone());
            if let Some(real) = extract_npm_alias_name(spec) {
                seeds.runtime.insert(real);
            }
        }
        for (name, spec) in &pkg.dev_dependencies {
            seeds.dev.insert(name.clone());
            if let Some(real) = extract_npm_alias_name(spec) {
                seeds.dev.insert(real);
            }
        }
    }

    seeds
}

fn is_valid_npm_pkg_name(name: &str, had_at_sep: bool) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    if matches!(bytes[0], b'^' | b'~' | b'>' | b'<' | b'=' | b'*') {
        return false;
    }
    if !had_at_sep && bytes[0].is_ascii_digit() {
        return false;
    }
    if name.starts_with('@') && !name.contains('/') {
        return false;
    }
    !name
        .chars()
        .any(|c| c.is_whitespace() || matches!(c, '^' | '~' | '>' | '<' | '=' | '*' | '|'))
}

pub(super) fn extract_npm_alias_name(spec: &str) -> Option<String> {
    let rest = strip_prefix_ignore_ascii_case(spec.trim(), "npm:")?;
    let (name, had_at) = if let Some(after_at) = rest.strip_prefix('@') {
        let slash_idx = after_at.find('/')?;
        let after_slash = &after_at[slash_idx + 1..];
        if let Some(ver_at) = after_slash.find('@') {
            (&rest[..1 + slash_idx + 1 + ver_at], true)
        } else {
            (rest, false)
        }
    } else if let Some((pkg, _)) = rest.split_once('@') {
        (pkg, true)
    } else {
        (rest, false)
    };
    let trimmed = name.trim();
    is_valid_npm_pkg_name(trimmed, had_at).then(|| trimmed.to_string())
}

pub(super) fn propagate_scopes_by_name(
    runtime_seeds: &HashSet<String>,
    dev_seeds: &HashSet<String>,
    edges: &HashMap<String, Vec<String>>,
) -> HashMap<String, Scope> {
    let mut result: HashMap<String, Scope> = HashMap::new();
    for (seeds, scope) in [(runtime_seeds, Scope::Runtime), (dev_seeds, Scope::Dev)] {
        let mut queue: VecDeque<String> = VecDeque::new();
        for name in seeds {
            if !result.contains_key(name) {
                result.insert(name.clone(), scope);
                queue.push_back(name.clone());
            }
        }
        while let Some(curr) = queue.pop_front() {
            if let Some(neighbors) = edges.get(&curr) {
                for next in neighbors {
                    if !result.contains_key(next) {
                        result.insert(next.clone(), scope);
                        queue.push_back(next.clone());
                    }
                }
            }
        }
    }
    result
}

pub(super) fn record_js_entry(
    path: &str,
    entry: ParsedJsEntry,
    label: &str,
    dedup: &mut JsDepMap,
    d04_seen: &mut HashSet<(String, Scope)>,
    out: &mut ParsedSurface,
) -> bool {
    if let Some(version) = entry.version {
        record_js_dep(
            dedup,
            entry.name,
            version,
            entry.scope,
            entry.non_std_source.is_some(),
            entry.non_std_source,
        );
        true
    } else if let Some(source) = entry.non_std_source {
        push_js_d04(
            path,
            entry.name,
            None,
            entry.scope,
            format!("Non-standard {label} source: {source}"),
            d04_seen,
            out,
        );
        true
    } else {
        false
    }
}

pub(super) fn record_js_dep(
    dedup: &mut JsDepMap,
    name: String,
    version: String,
    scope: Scope,
    is_non_standard: bool,
    resolved: Option<String>,
) {
    dedup
        .entry((name, version))
        .and_modify(|(existing_scope, existing_non_std, existing_url)| {
            if scope == Scope::Runtime {
                *existing_scope = Scope::Runtime;
            }
            if is_non_standard {
                *existing_non_std = true;
                *existing_url = resolved.clone();
            }
        })
        .or_insert((scope, is_non_standard, resolved));
}

pub(super) fn emit_deduped_js_deps(
    path: &str,
    dedup: JsDepMap,
    d04_seen: &mut HashSet<(String, Scope)>,
    out: &mut ParsedSurface,
) {
    for ((name, version), (scope, is_non_standard, resolved)) in dedup {
        if is_non_standard {
            push_js_d04(
                path,
                name.clone(),
                Some(version.clone()),
                scope,
                format!(
                    "Non-standard npm resolved URL: {}",
                    resolved.as_deref().unwrap_or("unknown")
                ),
                d04_seen,
                out,
            );
        }
        out.deps.push(Dependency {
            ecosystem: Ecosystem::Npm,
            name,
            version: Some(version),
            commit: None,
            scope,
            manifest_path: path.to_string(),
        });
    }
}

pub(super) fn push_js_d04(
    path: &str,
    name: String,
    version: Option<String>,
    scope: Scope,
    summary: String,
    d04_seen: &mut HashSet<(String, Scope)>,
    out: &mut ParsedSurface,
) {
    if d04_seen.insert((name.clone(), scope)) {
        out.local_findings.push(LocalFinding {
            rule: RuleId::D04,
            ecosystem: Ecosystem::Npm,
            package: name,
            version,
            scope,
            manifest_path: path.to_string(),
            advisory: "non-standard-source".to_string(),
            severity: Severity::High,
            summary,
        });
    }
}

fn matches_npm_tarball_path(rest: &str, name: &str, version: Option<&str>) -> bool {
    let Some(ver) = version else {
        return false;
    };
    let path = rest.split('#').next().unwrap_or(rest);
    let Some((pkg_part, file_part)) = path.split_once("/-/") else {
        return false;
    };
    let expected_base = if let Some((scope_with_at, unscoped)) = name.split_once('/') {
        let Some(scope) = scope_with_at.strip_prefix('@') else {
            return false;
        };
        let pkg_matches = pkg_part == name
            || pkg_part
                .strip_prefix('@')
                .or_else(|| pkg_part.strip_prefix("%40"))
                .and_then(|s| s.strip_prefix(scope))
                .and_then(|s| s.strip_prefix("%2f").or_else(|| s.strip_prefix("%2F")))
                .is_some_and(|s| s == unscoped);
        if !pkg_matches {
            return false;
        }
        unscoped
    } else {
        if pkg_part != name {
            return false;
        }
        name
    };
    file_part
        .strip_prefix(expected_base)
        .and_then(|s| s.strip_prefix('-'))
        .and_then(|s| s.strip_prefix(ver))
        .is_some_and(|s| s == ".tgz")
}

pub(super) fn is_standard_npm_tarball_url(url: &str, name: &str, version: Option<&str>) -> bool {
    strip_prefix_ignore_ascii_case(url, STANDARD_NPM_PREFIX)
        .is_some_and(|rest| matches_npm_tarball_path(rest, name, version))
}

pub(super) fn is_standard_yarn_tarball_url(url: &str, name: &str, version: Option<&str>) -> bool {
    strip_prefix_ignore_ascii_case(url, STANDARD_NPM_PREFIX)
        .or_else(|| strip_prefix_ignore_ascii_case(url, STANDARD_YARN_PREFIX))
        .is_some_and(|rest| matches_npm_tarball_path(rest, name, version))
}

pub(super) fn is_local_js_protocol(spec: &str) -> bool {
    let s = spec.trim();
    ["workspace:", "file:", "link:", "portal:"]
        .iter()
        .any(|p| starts_with_ignore_ascii_case(s, p))
}

pub(super) fn strip_quotes(s: &str) -> &str {
    let trimmed = s.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    }
}

pub(super) fn has_unclosed_quote(val: &str) -> bool {
    let trimmed = val.trim();
    let Some(quote) = trimmed
        .as_bytes()
        .first()
        .copied()
        .filter(|&b| b == b'\'' || b == b'"')
    else {
        return false;
    };
    let bytes = &trimmed.as_bytes()[1..];
    let mut i = 0;
    while i < bytes.len() {
        if quote == b'"' && bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if quote == b'\'' && bytes[i] == b'\'' && i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
            i += 2;
            continue;
        }
        if bytes[i] == quote {
            return false;
        }
        i += 1;
    }
    true
}

pub(super) fn parse_yaml_kv(trimmed: &str) -> Option<(&str, &str)> {
    if let Some(quote) = trimmed.chars().next().filter(|&c| c == '\'' || c == '"') {
        let rest = &trimmed[1..];
        let close = rest.find(quote)?;
        let key = &rest[..close];
        let after = rest[close + 1..].trim_start();
        let val = after.strip_prefix(':')?.trim();
        return Some((key, val));
    }
    if let Some((key, val)) = trimmed.split_once(": ") {
        return Some((key.trim(), val.trim()));
    }
    let key = trimmed.strip_suffix(':')?;
    Some((key.trim(), ""))
}

pub(super) fn parse_checked_yaml_kv(trimmed: &str) -> Option<(&str, &str)> {
    parse_yaml_kv(trimmed).filter(|(_, v)| !has_unclosed_quote(v))
}

pub(super) fn split_npm_name_and_spec(raw: &str) -> Option<(&str, &str)> {
    let cleaned = strip_quotes(raw).trim_start_matches('/');
    if cleaned.is_empty() {
        return None;
    }
    let search_end = cleaned.find('(').unwrap_or(cleaned.len());
    let head = &cleaned[..search_end];
    let at_pos = if let Some(after_scope_at) = head.strip_prefix('@') {
        let slash = after_scope_at.find('/')?;
        let after_slash = &after_scope_at[slash + 1..];
        let ver_at = after_slash.find('@')?;
        1 + slash + 1 + ver_at
    } else {
        head.find('@')?
    };
    let name = &cleaned[..at_pos];
    let spec = &cleaned[at_pos + 1..];
    if name.is_empty() || spec.is_empty() || name.chars().any(char::is_whitespace) {
        return None;
    }
    Some((name, spec))
}

pub(super) fn split_npm_name_version(raw: &str) -> Option<(String, String)> {
    let (name, spec) = split_npm_name_and_spec(raw)?;
    let no_parens = spec.split('(').next().unwrap_or(spec);
    let ver = no_parens.split('_').next().unwrap_or(no_parens).trim();
    if ver.is_empty() {
        return None;
    }
    Some((name.to_string(), ver.to_string()))
}

pub(super) fn is_concrete_semver_like(ver: &str) -> bool {
    let v = ver.trim();
    let (without_build, build) = match v.split_once('+') {
        Some((a, b)) => (a, Some(b)),
        None => (v, None),
    };
    let (core, pre) = match without_build.split_once('-') {
        Some((a, b)) => (a, Some(b)),
        None => (without_build, None),
    };
    let mut parts = core.split('.');
    let valid_core = (0..3).all(|_| {
        parts
            .next()
            .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    }) && parts.next().is_none();
    let valid_ext = |opt: Option<&str>| {
        opt.is_none_or(|s| {
            !s.is_empty()
                && s.split('.').all(|seg| {
                    !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
        })
    };
    valid_core && valid_ext(pre) && valid_ext(build)
}

pub(super) fn is_non_standard_npm_spec(spec: &str) -> bool {
    let s = spec.trim();
    if [
        "git+",
        "git://",
        "http://",
        "https://",
        "ssh://",
        "github:",
        "gitlab:",
        "bitbucket:",
    ]
    .iter()
    .any(|p| starts_with_ignore_ascii_case(s, p))
    {
        return true;
    }
    // GitHub shorthand: `owner/repo` or `owner/repo#ref` (non-scoped, non-local, no whitespace).
    if !s.starts_with('@')
        && !is_local_js_protocol(s)
        && !["npm:", "patch:", "jsr:"]
            .iter()
            .any(|p| starts_with_ignore_ascii_case(s, p))
        && !s.contains(char::is_whitespace)
        && let Some((owner, rest)) = s.split_once('/')
    {
        let repo = rest.split('#').next().unwrap_or("");
        return !owner.is_empty() && !repo.is_empty() && !owner.contains(':');
    }
    false
}
