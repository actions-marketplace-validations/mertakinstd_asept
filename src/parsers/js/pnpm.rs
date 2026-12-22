use super::common::{
    JsDepMap, ParsedJsEntry, collect_package_json_scopes, emit_deduped_js_deps,
    extract_npm_alias_name, is_authorized_alias, is_concrete_semver_like, is_local_js_protocol,
    is_non_standard_npm_spec, is_standard_npm_tarball_url, join_lock_subdir, norm_parent_dir,
    parse_checked_yaml_kv, propagate_scopes_by_name, push_js_d04, record_js_entry,
    record_npm_alias, split_npm_name_and_spec, split_npm_name_version, split_valid_npm_pkg_name,
    strip_quotes,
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

#[derive(Default)]
struct ScannedPnpmLock {
    runtime_seeds: HashSet<String>,
    dev_seeds: HashSet<String>,
    edges: HashMap<String, Vec<String>>,
    trans_aliases: HashSet<(String, String)>,
    unverified_root_aliases: Vec<(String, String, String)>,
    importer_redirects: Vec<(String, String, Scope)>,
    packages: Vec<PnpmPackage>,
}

pub(super) fn parse(
    path: &str,
    content: &str,
    files: &BTreeMap<String, String>,
    tracked_paths: &HashSet<String>,
    d04_seen: &mut HashSet<(String, Scope)>,
    out: &mut ParsedSurface,
) {
    let Some(mut scanned) = scan_pnpm_yaml(path, content) else {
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
    for (ws_dir, dep_key, spec) in scanned.unverified_root_aliases {
        if !pkg_seeds.pkg_json_dirs.contains(&ws_dir) {
            record_npm_alias(&dep_key, &spec, &mut root_aliases);
        }
    }
    for pkg in &scanned.packages {
        let key = pkg.raw_key.trim_start_matches('/');
        if let Some(explicit) = pkg.explicit_name.as_deref()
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

    for pkg in scanned.packages {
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

        let mut non_std_source = non_standard_pnpm_source(&pkg, &name, version.as_deref());
        if is_local_pnpm_package(&pkg, non_std_source.is_some()) {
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

fn scan_pnpm_yaml(path: &str, content: &str) -> Option<ScannedPnpmLock> {
    let lock_dir = norm_parent_dir(path);
    let mut section = TopSection::None { allow_block: false };
    let mut importer_dep_scope: Option<Scope> = None;
    let mut current_importer_dir: Option<String> = None;
    let mut current_dep_key: Option<String> = None;
    let mut scanned = ScannedPnpmLock::default();

    let mut pkg_sub = PkgSubSection::None;
    let mut current_pkg_slot: Option<String> = None;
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
            current_importer_dir = None;
            current_dep_key = None;
            pkg_sub = PkgSubSection::None;
            current_pkg_slot = None;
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
                    current_dep_key = None;
                    if let Some((imp_key, _)) =
                        parse_checked_yaml_kv(trimmed).filter(|(_, v)| v.is_empty() || *v == "{}")
                    {
                        current_importer_dir =
                            Some(join_lock_subdir(&lock_dir, strip_quotes(imp_key)));
                    } else {
                        current_importer_dir = None;
                        has_invalid_line = true;
                    }
                }
                4 => {
                    importer_dep_scope = None;
                    current_dep_key = None;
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
                    if !is_yaml_seq_item(trimmed) {
                        let Some((k, v)) = parse_checked_yaml_kv(trimmed) else {
                            has_invalid_line = true;
                            continue;
                        };
                        if let Some(scope) = importer_dep_scope {
                            let ws_dir =
                                current_importer_dir.as_deref().unwrap_or(lock_dir.as_str());
                            if !record_dep_block_kv(
                                indent,
                                6,
                                ws_dir,
                                scope,
                                k,
                                v,
                                &mut current_dep_key,
                                &mut scanned,
                            ) {
                                has_invalid_line = true;
                            }
                        }
                    }
                }
            },
            TopSection::RootDeps(scope) => match indent {
                1 | 3 => has_invalid_line = true,
                _ => {
                    if indent > 2 && is_yaml_seq_item(trimmed) {
                        continue;
                    }
                    let Some((k, v)) = parse_checked_yaml_kv(trimmed) else {
                        has_invalid_line = true;
                        continue;
                    };
                    if !record_dep_block_kv(
                        indent,
                        2,
                        &lock_dir,
                        scope,
                        k,
                        v,
                        &mut current_dep_key,
                        &mut scanned,
                    ) {
                        has_invalid_line = true;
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
                    let slot = split_npm_name_version(pkg_key).map(|(n, _)| n);
                    current_pkg_slot.clone_from(&slot);
                    current_pkg_name = slot;
                    scanned.packages.push(PnpmPackage {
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
                        (scanned.packages.last_mut(), parse_checked_yaml_kv(trimmed))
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
                    let Some(pkg) = scanned.packages.last_mut() else {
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
                                let parent_slot =
                                    current_pkg_slot.as_deref().unwrap_or(parent_name.as_str());
                                add_edge(
                                    parent_slot,
                                    parent_name,
                                    k,
                                    v,
                                    &mut scanned.edges,
                                    &mut scanned.trans_aliases,
                                );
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
                        add_edge(
                            parent_name,
                            parent_name,
                            k,
                            v,
                            &mut scanned.edges,
                            &mut scanned.trans_aliases,
                        );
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

    (lockfile_major.is_some() && !has_invalid_line).then_some(scanned)
}

#[allow(clippy::too_many_arguments)]
fn record_dep_block_kv(
    indent: usize,
    base_indent: usize,
    ws_dir: &str,
    scope: Scope,
    k: &str,
    v: &str,
    current_dep_key: &mut Option<String>,
    scanned: &mut ScannedPnpmLock,
) -> bool {
    let apply_sub_kv = |dep_key: &str, fk: &str, fv: &str, scanned: &mut ScannedPnpmLock| {
        if fk == "specifier" {
            scanned.unverified_root_aliases.push((
                ws_dir.to_string(),
                dep_key.to_string(),
                strip_quotes(fv).to_string(),
            ));
        } else if fk == "version" {
            record_seed_from_version_val(
                fv,
                scope,
                &mut scanned.runtime_seeds,
                &mut scanned.dev_seeds,
            );
            if let Some(target) = extract_pnpm_dep_target(fv)
                && target != dep_key
            {
                scanned
                    .importer_redirects
                    .push((dep_key.to_string(), target, scope));
            }
        }
    };

    if indent == base_indent {
        let dep_key = strip_quotes(k);
        if v.starts_with('{') {
            *current_dep_key = None;
            let Some(inner) = v.strip_prefix('{').and_then(|s| s.strip_suffix('}')) else {
                return false;
            };
            if !dep_key.is_empty() {
                match scope {
                    Scope::Dev => &mut scanned.dev_seeds,
                    _ => &mut scanned.runtime_seeds,
                }
                .insert(dep_key.to_string());
            }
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
                let Some((fk, fv)) = parse_checked_yaml_kv(trimmed) else {
                    return false;
                };
                if !dep_key.is_empty() {
                    apply_sub_kv(dep_key, fk, fv, scanned);
                }
            }
            return true;
        }
        if v.contains('{') || v.contains('}') {
            return false;
        }
        *current_dep_key = (!dep_key.is_empty()).then(|| dep_key.to_string());
        record_seed(
            k,
            v,
            scope,
            &mut scanned.runtime_seeds,
            &mut scanned.dev_seeds,
        );
        if !dep_key.is_empty()
            && let Some(target) = extract_pnpm_dep_target(v)
            && target != dep_key
        {
            scanned
                .importer_redirects
                .push((dep_key.to_string(), target, scope));
        }
    } else if indent == base_indent + 2
        && let Some(dep_key) = current_dep_key.as_deref()
    {
        apply_sub_kv(dep_key, k, v, scanned);
    }
    true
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

fn add_edge(
    parent_slot: &str,
    parent_name: &str,
    dep_key: &str,
    dep_val: &str,
    edges: &mut HashMap<String, Vec<String>>,
    trans_aliases: &mut HashSet<(String, String)>,
) {
    let entry = edges.entry(parent_name.to_string()).or_default();
    let name = strip_quotes(dep_key);
    if !name.is_empty() {
        entry.push(name.to_string());
    }
    if let Some(real) = extract_pnpm_dep_target(dep_val) {
        if !name.is_empty()
            && real != name
            && name != parent_slot
            && name != parent_name
            && real != parent_name
            && real != parent_slot
        {
            trans_aliases.insert((name.to_string(), real.clone()));
        }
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
