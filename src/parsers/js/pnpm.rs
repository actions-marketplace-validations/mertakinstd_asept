use super::common::{
    JsDepMap, ParsedJsEntry, collect_package_json_scopes, emit_deduped_js_deps,
    extract_npm_alias_name, is_concrete_semver_like, is_local_js_protocol,
    is_non_standard_npm_spec, is_standard_npm_tarball_url, parse_checked_yaml_kv,
    propagate_scopes_by_name, record_js_entry, split_npm_name_and_spec, split_npm_name_version,
    split_valid_npm_pkg_name, strip_quotes,
};
use crate::ir::{Ecosystem, Scope};
use crate::parsers::common::{ParsedSurface, push_unparseable_d03, starts_with_ignore_ascii_case};
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Default)]
struct PnpmResolution {
    res_type: Option<String>,
    tarball: Option<String>,
    repo: Option<String>,
    directory: Option<String>,
    integrity: Option<String>,
}

struct PnpmPackage {
    raw_key: String,
    explicit_name: Option<String>,
    explicit_version: Option<String>,
    dev: Option<bool>,
    resolution: PnpmResolution,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TopSection {
    None { allow_block: bool },
    Importers,
    RootDeps(Scope),
    Packages,
    Snapshots,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PkgSubSection {
    None,
    Resolution,
    Dependencies,
}

pub(super) fn parse(
    path: &str,
    content: &str,
    files: &BTreeMap<String, String>,
    tracked_paths: &HashSet<String>,
    d04_seen: &mut HashSet<(String, Scope)>,
    out: &mut ParsedSurface,
) {
    let mut section = TopSection::None { allow_block: false };
    let mut importer_dep_scope: Option<Scope> = None;

    let mut runtime_seeds: HashSet<String> = HashSet::new();
    let mut dev_seeds: HashSet<String> = HashSet::new();
    let mut edges: HashMap<String, Vec<String>> = HashMap::new();

    let mut packages: Vec<PnpmPackage> = Vec::new();
    let mut pkg_sub = PkgSubSection::None;
    let mut current_pkg_name: Option<String> = None;

    let mut current_snap_name: Option<String> = None;
    let mut in_snap_deps = false;
    let mut lockfile_major: Option<u32> = None;
    let mut has_invalid_line = false;

    for raw_line in content.lines() {
        let trimmed_all = raw_line.trim();
        if trimmed_all.is_empty() {
            continue;
        }
        let leading_ws = &raw_line[..raw_line.len() - raw_line.trim_start().len()];
        if leading_ws.contains('\t') {
            has_invalid_line = true;
            continue;
        }
        let indent = leading_ws.len();
        let trimmed = raw_line[indent..].trim();
        if trimmed.starts_with('#') {
            continue;
        }

        if indent == 0 {
            importer_dep_scope = None;
            pkg_sub = PkgSubSection::None;
            current_pkg_name = None;
            current_snap_name = None;
            in_snap_deps = false;

            if trimmed == "---" || trimmed == "..." {
                section = TopSection::None { allow_block: false };
                continue;
            }
            let Some((top_key, top_val)) = parse_checked_yaml_kv(trimmed) else {
                has_invalid_line = true;
                section = TopSection::None { allow_block: false };
                continue;
            };
            if matches!(
                top_key,
                "packages"
                    | "snapshots"
                    | "importers"
                    | "dependencies"
                    | "devDependencies"
                    | "optionalDependencies"
                    | "peerDependencies"
            ) && !top_val.is_empty()
                && top_val != "{}"
            {
                has_invalid_line = true;
                section = TopSection::None { allow_block: false };
                continue;
            }
            if top_key == "lockfileVersion" {
                if let Some(major) = parse_pnpm_lockfile_major(top_val)
                    && matches!(major, 6..=9)
                {
                    lockfile_major = Some(major);
                } else {
                    has_invalid_line = true;
                }
            }
            section = if top_val == "{}" {
                TopSection::None { allow_block: false }
            } else {
                match top_key {
                    "importers" => TopSection::Importers,
                    "dependencies" | "optionalDependencies" | "peerDependencies" => {
                        TopSection::RootDeps(Scope::Runtime)
                    }
                    "devDependencies" => TopSection::RootDeps(Scope::Dev),
                    "packages" => TopSection::Packages,
                    "snapshots" => TopSection::Snapshots,
                    "lockfileVersion" => TopSection::None { allow_block: false },
                    _ => TopSection::None {
                        allow_block: top_val.is_empty(),
                    },
                }
            };
            continue;
        }

        match section {
            TopSection::Importers => match indent {
                1 | 3 | 5 => has_invalid_line = true,
                2 => {
                    importer_dep_scope = None;
                    if !parse_checked_yaml_kv(trimmed)
                        .is_some_and(|(_, v)| v.is_empty() || v == "{}")
                    {
                        has_invalid_line = true;
                    }
                }
                4 => {
                    importer_dep_scope = None;
                    let Some((k, v)) = parse_checked_yaml_kv(trimmed) else {
                        has_invalid_line = true;
                        continue;
                    };
                    if matches!(
                        k,
                        "dependencies"
                            | "devDependencies"
                            | "optionalDependencies"
                            | "peerDependencies"
                    ) && !v.is_empty()
                        && v != "{}"
                    {
                        has_invalid_line = true;
                        continue;
                    }
                    importer_dep_scope = match k {
                        "dependencies" | "optionalDependencies" | "peerDependencies" => {
                            Some(Scope::Runtime)
                        }
                        "devDependencies" => Some(Scope::Dev),
                        _ => None,
                    };
                }
                _ => {
                    if is_yaml_seq_item(trimmed) {
                        continue;
                    }
                    let Some((k, v)) = parse_checked_yaml_kv(trimmed) else {
                        has_invalid_line = true;
                        continue;
                    };
                    if indent == 6
                        && let Some(scope) = importer_dep_scope
                    {
                        record_seed(k, v, scope, &mut runtime_seeds, &mut dev_seeds);
                    } else if indent == 8
                        && k == "version"
                        && let Some(scope) = importer_dep_scope
                    {
                        record_seed_from_version_val(v, scope, &mut runtime_seeds, &mut dev_seeds);
                    }
                }
            },
            TopSection::RootDeps(scope) => match indent {
                1 | 3 => has_invalid_line = true,
                2 => {
                    let Some((dep_key, dep_val)) = parse_checked_yaml_kv(trimmed) else {
                        has_invalid_line = true;
                        continue;
                    };
                    record_seed(dep_key, dep_val, scope, &mut runtime_seeds, &mut dev_seeds);
                }
                _ => {
                    if is_yaml_seq_item(trimmed) {
                        continue;
                    }
                    let Some((k, v)) = parse_checked_yaml_kv(trimmed) else {
                        has_invalid_line = true;
                        continue;
                    };
                    if indent == 4 && k == "version" {
                        record_seed_from_version_val(v, scope, &mut runtime_seeds, &mut dev_seeds);
                    }
                }
            },
            TopSection::Packages => match indent {
                1 | 3 | 5 => has_invalid_line = true,
                2 => {
                    pkg_sub = PkgSubSection::None;
                    let Some((pkg_key, _)) = parse_checked_yaml_kv(trimmed)
                        .filter(|(k, v)| !k.is_empty() && (v.is_empty() || *v == "{}"))
                    else {
                        has_invalid_line = true;
                        continue;
                    };
                    current_pkg_name = split_npm_name_version(pkg_key).map(|(n, _)| n);
                    packages.push(PnpmPackage {
                        raw_key: pkg_key.to_string(),
                        explicit_name: None,
                        explicit_version: None,
                        dev: None,
                        resolution: PnpmResolution::default(),
                    });
                }
                4 => {
                    pkg_sub = PkgSubSection::None;
                    let (Some(pkg), Some((k, v))) =
                        (packages.last_mut(), parse_checked_yaml_kv(trimmed))
                    else {
                        has_invalid_line = true;
                        continue;
                    };
                    match k {
                        "resolution" => {
                            if v.is_empty() {
                                pkg_sub = PkgSubSection::Resolution;
                            } else if v.starts_with('{') && v.ends_with('}') {
                                if !parse_inline_resolution(v, &mut pkg.resolution) {
                                    has_invalid_line = true;
                                }
                            } else {
                                has_invalid_line = true;
                            }
                        }
                        "name" => {
                            let name = strip_quotes(v).to_string();
                            if !name.is_empty() {
                                current_pkg_name = Some(name.clone());
                                pkg.explicit_name = Some(name);
                            }
                        }
                        "version" => {
                            let ver = strip_quotes(v).to_string();
                            if !ver.is_empty() {
                                pkg.explicit_version = Some(ver);
                            }
                        }
                        "dev" => match strip_quotes(v) {
                            "true" => pkg.dev = Some(true),
                            "false" => pkg.dev = Some(false),
                            _ => {}
                        },
                        "dependencies" | "optionalDependencies" => {
                            if v.is_empty() {
                                pkg_sub = PkgSubSection::Dependencies;
                            } else if v != "{}" {
                                has_invalid_line = true;
                            }
                        }
                        _ => {}
                    }
                }
                _ => {
                    let Some(pkg) = packages.last_mut() else {
                        has_invalid_line = true;
                        continue;
                    };
                    if is_yaml_seq_item(trimmed) {
                        continue;
                    }
                    let Some((k, v)) = parse_checked_yaml_kv(trimmed) else {
                        has_invalid_line = true;
                        continue;
                    };
                    match pkg_sub {
                        PkgSubSection::Resolution => {
                            if !apply_resolution_field(k, v, &mut pkg.resolution) {
                                has_invalid_line = true;
                            }
                        }
                        PkgSubSection::Dependencies => {
                            if let Some(parent_name) = current_pkg_name.as_ref() {
                                add_edge(parent_name, k, v, &mut edges);
                            }
                        }
                        PkgSubSection::None => {}
                    }
                }
            },
            TopSection::Snapshots => match indent {
                1 | 3 | 5 => has_invalid_line = true,
                2 => {
                    in_snap_deps = false;
                    let Some((k, _)) =
                        parse_checked_yaml_kv(trimmed).filter(|(_, v)| v.is_empty() || *v == "{}")
                    else {
                        has_invalid_line = true;
                        current_snap_name = None;
                        continue;
                    };
                    current_snap_name = split_npm_name_version(k).map(|(n, _)| n);
                }
                4 => {
                    let Some((k, _)) = parse_checked_yaml_kv(trimmed) else {
                        has_invalid_line = true;
                        in_snap_deps = false;
                        continue;
                    };
                    in_snap_deps = matches!(k, "dependencies" | "optionalDependencies");
                }
                _ => {
                    if is_yaml_seq_item(trimmed) {
                        continue;
                    }
                    let Some((k, v)) = parse_checked_yaml_kv(trimmed) else {
                        has_invalid_line = true;
                        continue;
                    };
                    if in_snap_deps && let Some(parent_name) = current_snap_name.as_ref() {
                        add_edge(parent_name, k, v, &mut edges);
                    }
                }
            },
            TopSection::None { allow_block } => {
                if !allow_block
                    || (!is_yaml_seq_item(trimmed) && parse_checked_yaml_kv(trimmed).is_none())
                {
                    has_invalid_line = true;
                }
            }
        }
    }

    if lockfile_major.is_none() || has_invalid_line {
        push_unparseable_d03(
            out,
            Ecosystem::Npm,
            path,
            format!("Unrecognized or malformed pnpm-lock.yaml in {path}"),
        );
        return;
    }

    let pkg_seeds = collect_package_json_scopes(path, files, tracked_paths);
    runtime_seeds.extend(pkg_seeds.runtime);
    dev_seeds.extend(pkg_seeds.dev);

    let propagated = propagate_scopes_by_name(&runtime_seeds, &dev_seeds, &edges);
    let mut dedup: JsDepMap = BTreeMap::new();
    let mut has_unparseable_entry = false;

    for pkg in packages {
        let split = split_npm_name_version(&pkg.raw_key);
        let key = pkg.raw_key.trim_start_matches('/');
        let name = if let Some(explicit) = pkg.explicit_name.as_deref() {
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
            .explicit_version
            .clone()
            .filter(|v| is_concrete_semver_like(v))
            .or_else(|| {
                split
                    .as_ref()
                    .map(|(_, v)| v.clone())
                    .filter(|v| is_concrete_semver_like(v))
            });

        let non_std_source = non_standard_pnpm_source(&pkg, &name, version.as_deref());
        if is_local_pnpm_package(&pkg, non_std_source.is_some()) {
            continue;
        }

        let scope = match (propagated.get(&name).copied(), pkg.dev) {
            (Some(Scope::Runtime), _) | (_, Some(false)) => Scope::Runtime,
            (_, Some(true)) | (Some(Scope::Dev), None) => Scope::Dev,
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
}

fn parse_pnpm_lockfile_major(raw: &str) -> Option<u32> {
    let s = raw.trim();
    let scalar = if let Some(q) = s.bytes().next().filter(|&b| b == b'\'' || b == b'"') {
        let (inner, after) = s[1..].split_once(q as char)?;
        let tail = after.trim();
        if !tail.is_empty() && !tail.starts_with('#') {
            return None;
        }
        inner.trim()
    } else {
        s.split('#').next()?.trim()
    };
    let is_digits = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
    let mut parts = scalar.split('.');
    let major = parts.next().filter(|p| is_digits(p))?;
    parts.all(is_digits).then(|| major.parse().ok()).flatten()
}

fn is_local_pnpm_package(pkg: &PnpmPackage, has_non_std: bool) -> bool {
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
    let key = pkg.raw_key.trim_start_matches('/');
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
    pkg: &PnpmPackage,
    name: &str,
    version: Option<&str>,
) -> Option<String> {
    if pkg.resolution.res_type.as_deref() == Some("git") {
        return Some(
            pkg.resolution
                .repo
                .clone()
                .unwrap_or_else(|| pkg.raw_key.clone()),
        );
    }
    if let Some(repo) = pkg.resolution.repo.as_ref() {
        return Some(repo.clone());
    }
    if let Some(tarball) = pkg.resolution.tarball.as_ref()
        && !starts_with_ignore_ascii_case(tarball, "file:")
    {
        if !is_standard_npm_tarball_url(tarball, name, version) {
            return Some(tarball.clone());
        }
        return None;
    }
    let key = pkg.raw_key.trim_start_matches('/');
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

fn record_seed(
    dep_key: &str,
    dep_val: &str,
    scope: Scope,
    runtime: &mut HashSet<String>,
    dev: &mut HashSet<String>,
) {
    let target = match scope {
        Scope::Dev => &mut *dev,
        _ => &mut *runtime,
    };
    let name = strip_quotes(dep_key);
    if !name.is_empty() {
        target.insert(name.to_string());
    }
    record_seed_from_version_val(dep_val, scope, runtime, dev);
}

fn is_yaml_seq_item(trimmed: &str) -> bool {
    trimmed == "-" || trimmed.starts_with("- ")
}

fn extract_pnpm_dep_target(val: &str) -> Option<String> {
    let v = strip_quotes(val);
    let head = v.split('(').next().unwrap_or(v).trim();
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

fn record_seed_from_version_val(
    val: &str,
    scope: Scope,
    runtime: &mut HashSet<String>,
    dev: &mut HashSet<String>,
) {
    let target = match scope {
        Scope::Dev => &mut *dev,
        _ => &mut *runtime,
    };
    if let Some(real) = extract_pnpm_dep_target(val) {
        target.insert(real);
    }
}

fn add_edge(parent: &str, dep_key: &str, dep_val: &str, edges: &mut HashMap<String, Vec<String>>) {
    let entry = edges.entry(parent.to_string()).or_default();
    let name = strip_quotes(dep_key);
    if !name.is_empty() {
        entry.push(name.to_string());
    }
    if let Some(real) = extract_pnpm_dep_target(dep_val) {
        entry.push(real);
    }
}

fn parse_inline_resolution(flow: &str, out: &mut PnpmResolution) -> bool {
    let Some(inner) = flow
        .trim()
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
    else {
        return false;
    };
    if inner.trim().is_empty() {
        return true;
    }
    let Some(items) = split_flow_items(inner) else {
        return false;
    };
    for part in items {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            return false;
        }
        let Some((k, v)) = parse_checked_yaml_kv(trimmed) else {
            return false;
        };
        if !apply_resolution_field(k, v, out) {
            return false;
        }
    }
    true
}

fn split_flow_items(s: &str) -> Option<Vec<&str>> {
    let mut items = Vec::new();
    let mut start = 0usize;
    let mut quote: Option<u8> = None;
    let bytes = s.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() {
        let b = bytes[idx];
        if let Some(q) = quote {
            if q == b'"' && b == b'\\' {
                if idx + 1 >= bytes.len() {
                    return None;
                }
                idx += 2;
                continue;
            }
            if q == b'\'' && b == b'\'' && idx + 1 < bytes.len() && bytes[idx + 1] == b'\'' {
                idx += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
        } else if b == b'\'' || b == b'"' {
            quote = Some(b);
        } else if b == b'{' || b == b'}' {
            return None;
        } else if b == b',' {
            items.push(&s[start..idx]);
            start = idx + 1;
        }
        idx += 1;
    }
    if quote.is_some() {
        return None;
    }
    items.push(&s[start..]);
    Some(items)
}

fn apply_resolution_field(key: &str, val: &str, out: &mut PnpmResolution) -> bool {
    let cleaned = strip_quotes(val).to_string();
    if key != "integrity" && cleaned.contains('\\') {
        return false;
    }
    if cleaned.is_empty() {
        return true;
    }
    match key {
        "type" => out.res_type = Some(cleaned),
        "tarball" => out.tarball = Some(cleaned),
        "repo" => out.repo = Some(cleaned),
        "directory" => out.directory = Some(cleaned),
        "integrity" => out.integrity = Some(cleaned),
        _ => {}
    }
    true
}
