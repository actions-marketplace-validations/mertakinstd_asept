use crate::ir::{Dependency, Ecosystem, Scope};
use crate::parsers::common::{
    ParsedSurface, push_non_standard_d04, starts_with_ignore_ascii_case,
    strip_prefix_ignore_ascii_case,
};
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::Path;

pub(super) const STANDARD_NPM_PREFIX: &str = "https://registry.npmjs.org/";
const STANDARD_YARN_PREFIX: &str = "https://registry.yarnpkg.com/";
pub(super) const JS_LOCKFILES: &[&str] = &[
    "package-lock.json",
    "npm-shrinkwrap.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "bun.lock",
];

pub(super) type JsDepMap = BTreeMap<(String, String), (Scope, bool, Option<String>)>;

#[derive(Default)]
pub(super) struct JsScopeSeeds {
    pub runtime: HashSet<String>,
    pub dev: HashSet<String>,
    pub aliases: HashSet<(String, String)>,
    pub direct_non_alias_slots: HashSet<String>,
    pub pkg_json_dirs: HashSet<String>,
}

pub(super) struct ParsedJsEntry {
    pub name: String,
    pub version: Option<String>,
    pub scope: Scope,
    pub non_std_source: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct PnpmPkgConfig {
    #[serde(default)]
    pub overrides: Option<serde_json::Value>,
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
    #[serde(default)]
    pub overrides: Option<serde_json::Value>,
    #[serde(default)]
    pub resolutions: Option<serde_json::Value>,
    #[serde(default)]
    pub pnpm: Option<PnpmPkgConfig>,
}

pub(super) fn norm_parent_dir(path: &str) -> String {
    Path::new(path)
        .parent()
        .and_then(|p| p.to_str())
        .unwrap_or("")
        .replace('\\', "/")
}

pub(super) fn join_lock_subdir(lock_dir: &str, rel: &str) -> String {
    let mut clean = rel.trim().replace('\\', "/");
    while let Some(rest) = clean.strip_prefix("./") {
        clean = rest.to_string();
    }
    let clean = clean.trim_matches('/');
    if clean.is_empty() || clean == "." {
        lock_dir.to_string()
    } else if lock_dir.is_empty() {
        clean.to_string()
    } else {
        format!("{lock_dir}/{clean}")
    }
}

pub(super) fn record_npm_alias(slot: &str, spec: &str, aliases: &mut HashSet<(String, String)>) {
    if let Some(real) = extract_npm_alias_name(spec)
        && real != slot
    {
        aliases.insert((slot.to_string(), real));
    }
}

pub(super) fn record_transitive_npm_alias(
    parent_slot: &str,
    parent_name: &str,
    dep_slot: &str,
    spec: &str,
    trans_aliases: &mut HashSet<(String, String)>,
) {
    if let Some(real) = extract_npm_alias_name(spec)
        && real != dep_slot
        && dep_slot != parent_slot
        && dep_slot != parent_name
        && real != parent_name
        && real != parent_slot
    {
        trans_aliases.insert((dep_slot.to_string(), real));
    }
}

pub(super) fn is_authorized_alias(
    slot: &str,
    resolved: &str,
    aliases: &HashSet<(String, String)>,
) -> bool {
    slot == resolved || aliases.contains(&(slot.to_string(), resolved.to_string()))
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
    let mut non_alias_candidates: HashSet<String> = HashSet::new();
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
        seeds.pkg_json_dirs.insert(pkg_dir);
        for (name, spec) in pkg
            .dependencies
            .iter()
            .chain(pkg.optional_dependencies.iter())
            .chain(pkg.peer_dependencies.iter())
        {
            seeds.runtime.insert(name.clone());
            record_npm_alias(name, spec, &mut seeds.aliases);
            if let Some(real) = extract_npm_alias_name(spec) {
                seeds.runtime.insert(real);
            } else {
                non_alias_candidates.insert(name.clone());
            }
        }
        for (name, spec) in &pkg.dev_dependencies {
            seeds.dev.insert(name.clone());
            record_npm_alias(name, spec, &mut seeds.aliases);
            if let Some(real) = extract_npm_alias_name(spec) {
                seeds.dev.insert(real);
            } else {
                non_alias_candidates.insert(name.clone());
            }
        }
    }

    seeds.direct_non_alias_slots = non_alias_candidates
        .into_iter()
        .filter(|slot| !seeds.aliases.iter().any(|(s, _)| s == slot))
        .collect();
    seeds
}

fn is_valid_npm_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg != "."
        && seg != ".."
        && !seg.chars().any(|c| {
            c.is_control()
                || c.is_whitespace()
                || matches!(
                    c,
                    '/' | '\\' | '%' | '@' | '?' | '#' | '^' | '~' | '>' | '=' | '<' | '*' | '|'
                )
        })
}

pub(super) fn split_valid_npm_pkg_name(name: &str) -> Option<(Option<&str>, &str)> {
    if let Some(after_at) = name.strip_prefix('@') {
        let (scope, pkg) = after_at.split_once('/')?;
        (is_valid_npm_segment(scope) && is_valid_npm_segment(pkg)).then_some((Some(scope), pkg))
    } else {
        is_valid_npm_segment(name).then_some((None, name))
    }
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
    if !had_at && trimmed.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        return None;
    }
    split_valid_npm_pkg_name(trimmed).map(|_| trimmed.to_string())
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
        push_non_standard_d04(out, Ecosystem::Npm, name, version, scope, path, summary);
    }
}

fn matches_npm_tarball_path(rest: &str, name: &str, version: Option<&str>) -> bool {
    let Some(ver) = version else {
        return false;
    };
    let Some((scope_opt, unscoped)) = split_valid_npm_pkg_name(name) else {
        return false;
    };
    let path = rest.split('#').next().unwrap_or(rest);
    let Some((pkg_part, file_part)) = path.split_once("/-/") else {
        return false;
    };
    let pkg_matches = if let Some(scope) = scope_opt {
        pkg_part == name
            || pkg_part
                .strip_prefix('@')
                .or_else(|| pkg_part.strip_prefix("%40"))
                .and_then(|s| s.strip_prefix(scope))
                .and_then(|s| s.strip_prefix("%2f").or_else(|| s.strip_prefix("%2F")))
                .is_some_and(|s| s == unscoped)
    } else {
        pkg_part == name
    };
    if !pkg_matches {
        return false;
    }
    file_part
        .strip_prefix(unscoped)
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
            let tail = trimmed[i + 2..].trim_start();
            return !tail.is_empty() && !tail.starts_with('#');
        }
        i += 1;
    }
    true
}

fn parse_yaml_kv(trimmed: &str) -> Option<(&str, &str)> {
    if let Some(quote) = trimmed.chars().next().filter(|&c| c == '\'' || c == '"') {
        let rest = &trimmed[1..];
        let close = rest.find(quote)?;
        let key = &rest[..close];
        if key.contains('\\') {
            return None;
        }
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
    if spec.is_empty() || split_valid_npm_pkg_name(name).is_none() {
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

fn percent_decode(input: &str) -> String {
    let mut cur = input.to_string();
    for _ in 0..4 {
        let bytes = cur.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        let mut changed = false;
        while i < bytes.len() {
            if bytes[i] == b'%'
                && i + 2 < bytes.len()
                && let (Some(hi), Some(lo)) = (
                    (bytes[i + 1] as char).to_digit(16),
                    (bytes[i + 2] as char).to_digit(16),
                )
            {
                out.push(((hi << 4) | lo) as u8);
                i += 3;
                changed = true;
            } else {
                out.push(bytes[i]);
                i += 1;
            }
        }
        if !changed {
            break;
        }
        cur = String::from_utf8_lossy(&out).into_owned();
    }
    cur
}

pub(super) fn is_allowed_berry_patch_ref(patch_ref: &str) -> bool {
    let decoded = percent_decode(patch_ref);
    let mut s = decoded.trim();
    while let Some(rest) = strip_prefix_ignore_ascii_case(s, "optional!") {
        s = rest.trim();
    }
    if s.is_empty()
        || s.contains("://")
        || s.starts_with("//")
        || starts_with_ignore_ascii_case(s, "git+")
    {
        return false;
    }
    s.starts_with("~/")
        || s.starts_with("./")
        || s.starts_with("../")
        || s.starts_with("builtin<")
        || s.starts_with("~builtin<")
        || !s.contains(':')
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
        "exec:",
        "gist:",
    ]
    .iter()
    .any(|p| starts_with_ignore_ascii_case(s, p))
    {
        return true;
    }
    if let Some(rest) = strip_prefix_ignore_ascii_case(s, "patch:") {
        let Some((inner, patch_ref)) = rest.split_once('#') else {
            return true;
        };
        let patch_paths = patch_ref.split("::").next().unwrap_or(patch_ref);
        if !patch_paths.split('&').all(is_allowed_berry_patch_ref) {
            return true;
        }
        let decoded_inner = percent_decode(inner);
        let Some((_, inner_spec)) = split_npm_name_and_spec(&decoded_inner) else {
            return true;
        };
        return is_non_standard_npm_spec(inner_spec);
    }
    // GitHub shorthand: `owner/repo` or `owner/repo#ref` (non-scoped, non-local, no whitespace).
    if !s.starts_with('@')
        && !is_local_js_protocol(s)
        && !["npm:", "jsr:"]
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
