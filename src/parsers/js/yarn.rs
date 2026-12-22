use super::common::{
    JsDepMap, ParsedJsEntry, collect_package_json_scopes, emit_deduped_js_deps,
    extract_npm_alias_name, has_unclosed_quote, is_allowed_berry_patch_ref, is_authorized_alias,
    is_concrete_semver_like, is_local_js_protocol, is_non_standard_npm_spec,
    is_standard_yarn_tarball_url, join_lock_subdir, norm_parent_dir, parse_checked_yaml_kv,
    propagate_scopes_by_name, record_js_entry, split_npm_name_and_spec, strip_quotes,
};
use crate::ir::{Ecosystem, Scope};
use crate::parsers::common::{
    ParsedSurface, push_unparseable_d03, starts_with_ignore_ascii_case,
    strip_prefix_ignore_ascii_case,
};
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Default)]
struct YarnEntry {
    specifiers: Vec<String>,
    version: Option<String>,
    resolved: Option<String>,
    resolution: Option<String>,
    deps: Vec<String>,
    peer_deps: Vec<String>,
    dev_deps: Vec<String>,
    aliases: Vec<(String, String)>,
}

struct AliasAuthCtx<'a> {
    allow_unbacked_header: bool,
    root_aliases: &'a HashSet<(String, String)>,
    trans_aliases: &'a HashSet<(String, String)>,
    direct_non_alias_slots: &'a HashSet<String>,
    directly_resolved_names: &'a HashSet<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum YarnSubSection {
    None,
    Deps,
    PeerDeps,
    DevDeps,
}

pub(super) fn parse(
    path: &str,
    content: &str,
    files: &BTreeMap<String, String>,
    tracked_paths: &HashSet<String>,
    d04_seen: &mut HashSet<(String, Scope)>,
    out: &mut ParsedSurface,
) {
    let is_berry = detect_berry(content);
    let (entries, has_dangling_header, has_invalid_line) = parse_yarn_entries(content, is_berry);
    let has_v1_header = content.lines().any(|line| {
        let trimmed = line.trim();
        trimmed.starts_with('#') && trimmed.to_ascii_lowercase().contains("yarn lockfile v1")
    });
    let has_metadata = content.lines().any(|line| line.trim() == "__metadata:");
    let has_malformed_entry = entries.iter().any(|entry| {
        entry_package_name(entry).is_none()
            || (entry.version.is_none() && entry.resolved.is_none() && entry.resolution.is_none())
    });
    if has_dangling_header
        || has_invalid_line
        || has_malformed_entry
        || (entries.is_empty() && !has_metadata && !has_v1_header)
    {
        push_unparseable_d03(
            out,
            Ecosystem::Npm,
            path,
            format!("Unrecognized or malformed yarn.lock in {path}"),
        );
        return;
    }

    let lock_dir = norm_parent_dir(path);
    let mut seeds = collect_package_json_scopes(path, files, tracked_paths);
    let allow_unbacked_header = seeds.pkg_json_dirs.is_empty();
    let mut root_aliases = std::mem::take(&mut seeds.aliases);
    let mut trans_aliases: HashSet<(String, String)> = HashSet::new();
    let mut directly_resolved_names: HashSet<String> = HashSet::new();
    let mut edges: HashMap<String, Vec<String>> = HashMap::new();

    for entry in &entries {
        if is_berry
            && let Some(res) = entry.resolution.as_deref()
            && let Some(ws_rel) = berry_workspace_rel_dir(res)
        {
            seeds.runtime.extend(entry.deps.iter().cloned());
            seeds.runtime.extend(entry.peer_deps.iter().cloned());
            seeds.dev.extend(entry.dev_deps.iter().cloned());
            let ws_dir = join_lock_subdir(&lock_dir, ws_rel);
            if !seeds.pkg_json_dirs.contains(&ws_dir) {
                root_aliases.extend(entry.aliases.iter().cloned());
            }
            continue;
        }
        if let Some(name) = entry_package_name(entry) {
            if entry.specifiers.iter().any(|s| {
                split_npm_name_and_spec(s)
                    .is_some_and(|(sn, rng)| sn == name && extract_npm_alias_name(rng).is_none())
            }) {
                directly_resolved_names.insert(name.clone());
            }
            for (dep_slot, real) in &entry.aliases {
                let is_self_spec = entry.specifiers.iter().any(|s| {
                    split_npm_name_and_spec(s).is_some_and(|(sn, _)| sn == dep_slot || sn == real)
                });
                if dep_slot != &name && real != &name && !is_self_spec {
                    trans_aliases.insert((dep_slot.clone(), real.clone()));
                }
            }
            for spec in &entry.specifiers {
                if let Some((spec_name, _)) = split_npm_name_and_spec(spec)
                    && spec_name != name
                {
                    edges
                        .entry(spec_name.to_string())
                        .or_default()
                        .push(name.clone());
                }
            }
            edges
                .entry(name)
                .or_default()
                .extend(entry.deps.iter().cloned());
        }
    }

    let auth_ctx = AliasAuthCtx {
        allow_unbacked_header,
        root_aliases: &root_aliases,
        trans_aliases: &trans_aliases,
        direct_non_alias_slots: &seeds.direct_non_alias_slots,
        directly_resolved_names: &directly_resolved_names,
    };
    let propagated = propagate_scopes_by_name(&seeds.runtime, &seeds.dev, &edges);
    let mut dedup: JsDepMap = BTreeMap::new();
    let mut has_unparseable_entry = false;

    for entry in entries {
        if is_local_yarn_entry(&entry, is_berry) {
            continue;
        }
        let Some(name) = entry_package_name(&entry) else {
            continue;
        };
        let scope = propagated.get(&name).copied().unwrap_or(Scope::Runtime);
        let version = entry
            .version
            .as_deref()
            .filter(|v| is_concrete_semver_like(v))
            .map(String::from);
        let non_std_source =
            non_standard_yarn_source(&entry, is_berry, &name, version.as_deref(), &auth_ctx);

        if !record_js_entry(
            path,
            ParsedJsEntry {
                name,
                version,
                scope,
                non_std_source,
            },
            "yarn",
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
            format!("Unrecognized or malformed yarn.lock in {path}"),
        );
    }

    emit_deduped_js_deps(path, dedup, d04_seen, out);
}

fn detect_berry(content: &str) -> bool {
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed == "__metadata:"
            || line.starts_with("  resolution:")
            || line.starts_with("  version:")
        {
            return true;
        }
    }
    false
}

fn parse_yarn_entries(content: &str, is_berry: bool) -> (Vec<YarnEntry>, bool, bool) {
    let mut entries: Vec<YarnEntry> = Vec::new();
    let mut current: Option<YarnEntry> = None;
    let mut header_buf = String::new();
    let mut skipping_metadata = false;
    let mut sub = YarnSubSection::None;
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
            if let Some(entry) = current.take() {
                entries.push(entry);
            }
            sub = YarnSubSection::None;
            skipping_metadata = false;

            if !trimmed.ends_with(':') && !trimmed.ends_with(',') {
                has_invalid_line = true;
                header_buf.clear();
                continue;
            }
            if !header_buf.is_empty() {
                header_buf.push(' ');
            }
            header_buf.push_str(trimmed);
            if !trimmed.ends_with(':') {
                continue;
            }

            let header = std::mem::take(&mut header_buf);
            if header == "__metadata:" {
                skipping_metadata = true;
                continue;
            }
            let specifiers = parse_header_specifiers(&header, is_berry);
            current = Some(YarnEntry {
                specifiers,
                ..YarnEntry::default()
            });
            continue;
        }

        if indent % 2 == 1 {
            has_invalid_line = true;
            continue;
        }

        if skipping_metadata {
            if parse_checked_yaml_kv(trimmed).is_none() {
                has_invalid_line = true;
            }
            continue;
        }
        let Some(entry) = current.as_mut() else {
            has_invalid_line = true;
            continue;
        };

        if indent == 2 {
            sub = YarnSubSection::None;
            if is_berry {
                let Some((key, val)) = parse_checked_yaml_kv(trimmed) else {
                    has_invalid_line = true;
                    continue;
                };
                match key {
                    "version" => {
                        set_checked_field(&mut entry.version, val, &mut has_invalid_line);
                    }
                    "resolution" => {
                        set_checked_field(&mut entry.resolution, val, &mut has_invalid_line);
                    }
                    "dependencies" | "optionalDependencies" => sub = YarnSubSection::Deps,
                    "peerDependencies" => sub = YarnSubSection::PeerDeps,
                    "devDependencies" => sub = YarnSubSection::DevDeps,
                    _ => {}
                }
            } else if trimmed == "dependencies:" || trimmed == "optionalDependencies:" {
                sub = YarnSubSection::Deps;
            } else if trimmed.ends_with(':') {
                // Other v1 subsection header (e.g., peerDependencies).
            } else if let Some((key, val)) = split_v1_field(trimmed) {
                match key {
                    "version" => set_checked_field(&mut entry.version, val, &mut has_invalid_line),
                    "resolved" => {
                        set_checked_field(&mut entry.resolved, val, &mut has_invalid_line);
                    }
                    _ => {
                        if has_unclosed_quote(val) {
                            has_invalid_line = true;
                        }
                    }
                }
            } else {
                has_invalid_line = true;
            }
        } else if indent >= 4 && sub != YarnSubSection::None {
            let dep_pair = if is_berry {
                parse_checked_yaml_kv(trimmed).filter(|(k, v)| !k.is_empty() && !v.is_empty())
            } else {
                split_v1_dep(trimmed)
            };
            let Some((dep_key, dep_val)) = dep_pair else {
                has_invalid_line = true;
                continue;
            };
            let target = match sub {
                YarnSubSection::DevDeps => &mut entry.dev_deps,
                YarnSubSection::PeerDeps => &mut entry.peer_deps,
                YarnSubSection::Deps | YarnSubSection::None => &mut entry.deps,
            };
            let name = strip_quotes(dep_key);
            if !name.is_empty() {
                target.push(name.to_string());
            }
            if let Some(real) = extract_npm_alias_name(strip_quotes(dep_val)) {
                if !name.is_empty() && real != name {
                    entry.aliases.push((name.to_string(), real.clone()));
                }
                target.push(real);
            }
        }
    }

    if let Some(entry) = current {
        entries.push(entry);
    }
    (entries, !header_buf.is_empty(), has_invalid_line)
}

fn split_v1_field(trimmed: &str) -> Option<(&str, &str)> {
    let (key, val) = trimmed.split_once(' ')?;
    let val = val.trim();
    if key.is_empty()
        || val.is_empty()
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return None;
    }
    Some((key, val))
}

fn set_checked_field(slot: &mut Option<String>, val: &str, has_invalid: &mut bool) {
    let cleaned = strip_quotes(val);
    if has_unclosed_quote(val) || cleaned.is_empty() {
        *has_invalid = true;
    } else {
        *slot = Some(cleaned.to_string());
    }
}

fn split_outside_double_quotes(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' && in_quotes {
            i += 2;
            continue;
        }
        if bytes[i] == b'"' {
            in_quotes = !in_quotes;
        } else if bytes[i] == b',' && !in_quotes {
            parts.push(&s[start..i]);
            start = i + 1;
        }
        i += 1;
    }
    parts.push(&s[start..]);
    parts
}

fn parse_header_specifiers(header: &str, is_berry: bool) -> Vec<String> {
    let without_colon = header.trim().strip_suffix(':').unwrap_or(header).trim();
    let raw_parts: Vec<&str> = if is_berry {
        strip_quotes(without_colon).split(',').collect()
    } else {
        split_outside_double_quotes(without_colon)
    };
    raw_parts
        .into_iter()
        .map(|part| strip_quotes(part).to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn split_v1_dep(trimmed: &str) -> Option<(&str, &str)> {
    let (key, val) = if let Some(rest) = trimmed.strip_prefix('"') {
        let close = rest.find('"')?;
        let key = &rest[..close];
        let after = &rest[close + 1..];
        if !after.starts_with(char::is_whitespace) {
            return None;
        }
        (key, after.trim())
    } else {
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let key = parts.next()?.trim();
        let val = parts.next()?.trim();
        (key, val)
    };
    if key.is_empty() || val.is_empty() || has_unclosed_quote(val) {
        return None;
    }
    Some((key, val))
}

fn entry_package_name(entry: &YarnEntry) -> Option<String> {
    if let Some(res) = entry.resolution.as_deref()
        && let Some((name, _)) = split_npm_name_and_spec(res)
    {
        return Some(name.to_string());
    }
    for spec in &entry.specifiers {
        if let Some((name, range)) = split_npm_name_and_spec(spec) {
            if let Some(real) = extract_npm_alias_name(range) {
                return Some(real);
            }
            return Some(name.to_string());
        }
    }
    None
}

fn berry_workspace_rel_dir(res: &str) -> Option<&str> {
    let (_, locator) = split_npm_name_and_spec(res)?;
    strip_prefix_ignore_ascii_case(locator, "workspace:")
}

fn is_local_yarn_entry(entry: &YarnEntry, is_berry: bool) -> bool {
    if is_berry
        && let Some(res) = entry.resolution.as_deref()
        && let Some((_, locator)) = split_npm_name_and_spec(res)
    {
        return is_local_js_protocol(locator);
    }
    let all_local_specs = !entry.specifiers.is_empty()
        && entry.specifiers.iter().all(|s| {
            split_npm_name_and_spec(s).is_some_and(|(_, range)| is_local_js_protocol(range))
        });
    if all_local_specs
        && entry
            .resolved
            .as_deref()
            .is_none_or(|u| starts_with_ignore_ascii_case(u, "file:"))
    {
        return true;
    }
    entry
        .resolved
        .as_deref()
        .is_some_and(|u| starts_with_ignore_ascii_case(u, "file:"))
}

fn decode_berry_inner_locator(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            match (bytes[i + 1], bytes[i + 2]) {
                (b'4', b'0') => {
                    out.push('@');
                    i += 3;
                    continue;
                }
                (b'2', b'f' | b'F') => {
                    out.push('/');
                    i += 3;
                    continue;
                }
                (b'3', b'a' | b'A') => {
                    out.push(':');
                    i += 3;
                    continue;
                }
                _ => {}
            }
        }
        if let Some(ch) = s[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn specifier_authorizes_name(spec: &str, res_name: &str, auth_ctx: &AliasAuthCtx<'_>) -> bool {
    let Some((spec_name, range)) = split_npm_name_and_spec(spec) else {
        return false;
    };
    if spec_name == res_name {
        return true;
    }
    if extract_npm_alias_name(range).as_deref() != Some(res_name) {
        return false;
    }
    if auth_ctx.allow_unbacked_header
        || is_authorized_alias(spec_name, res_name, auth_ctx.root_aliases)
    {
        return true;
    }
    (!auth_ctx.direct_non_alias_slots.contains(spec_name)
        || auth_ctx.directly_resolved_names.contains(spec_name))
        && is_authorized_alias(spec_name, res_name, auth_ctx.trans_aliases)
}

fn is_standard_berry_locator(
    res: &str,
    specifiers: &[String],
    version: Option<&str>,
    auth_ctx: &AliasAuthCtx<'_>,
) -> bool {
    let Some(ver) = version else {
        return false;
    };
    let Some((res_name, locator)) = split_npm_name_and_spec(res) else {
        return false;
    };
    if specifiers.is_empty()
        || !specifiers
            .iter()
            .all(|spec| specifier_authorizes_name(spec, res_name, auth_ctx))
    {
        return false;
    }
    if let Some(npm_ver) = strip_prefix_ignore_ascii_case(locator, "npm:") {
        return npm_ver == ver;
    }
    if let Some(rest) = strip_prefix_ignore_ascii_case(locator, "patch:") {
        let Some((inner, patch_ref)) = rest.split_once('#') else {
            return false;
        };
        let patch_paths = patch_ref.split("::").next().unwrap_or(patch_ref);
        if !patch_paths.split('&').all(is_allowed_berry_patch_ref) {
            return false;
        }
        let decoded_inner = decode_berry_inner_locator(inner);
        if let Some((inner_name, inner_spec)) = split_npm_name_and_spec(&decoded_inner) {
            return inner_name == res_name
                && strip_prefix_ignore_ascii_case(inner_spec, "npm:") == Some(ver);
        }
        return false;
    }
    false
}

fn non_standard_yarn_source(
    entry: &YarnEntry,
    is_berry: bool,
    name: &str,
    version: Option<&str>,
    auth_ctx: &AliasAuthCtx<'_>,
) -> Option<String> {
    if is_berry && let Some(res) = entry.resolution.as_deref() {
        return (!is_standard_berry_locator(res, &entry.specifiers, version, auth_ctx))
            .then(|| res.to_string());
    }

    if entry.specifiers.is_empty()
        || !entry
            .specifiers
            .iter()
            .all(|s| specifier_authorizes_name(s, name, auth_ctx))
    {
        return Some(
            entry
                .resolved
                .clone()
                .unwrap_or_else(|| entry.specifiers.join(", ")),
        );
    }

    if let Some(url) = entry.resolved.as_deref() {
        if !is_standard_yarn_tarball_url(url, name, version) {
            return Some(url.to_string());
        }
        return None;
    }

    for spec in &entry.specifiers {
        if let Some((_, range)) = split_npm_name_and_spec(spec)
            && is_non_standard_npm_spec(range)
        {
            return Some(range.to_string());
        }
    }
    None
}
