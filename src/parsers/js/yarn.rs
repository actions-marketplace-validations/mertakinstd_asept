use super::common::{
    JsDepMap, ParsedJsEntry, collect_package_json_scopes, emit_deduped_js_deps,
    extract_npm_alias_name, is_allowed_berry_patch_ref, is_authorized_alias,
    is_concrete_semver_like, is_local_js_protocol, is_non_standard_npm_spec,
    is_standard_yarn_tarball_url, propagate_scopes_by_name, record_js_entry,
    split_npm_name_and_spec, strip_quotes,
};
use super::yaml::parse_yaml_documents;
use crate::ir::{Ecosystem, Scope};
use crate::parsers::common::{
    ParsedSurface, push_unparseable_d03, starts_with_ignore_ascii_case,
    strip_prefix_ignore_ascii_case,
};
use serde::Deserialize;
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

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct BerryEntry {
    version: Option<String>,
    resolution: Option<String>,
    dependencies: BTreeMap<String, String>,
    optional_dependencies: BTreeMap<String, String>,
    peer_dependencies: BTreeMap<String, String>,
    dev_dependencies: BTreeMap<String, String>,
}

struct AliasAuthCtx<'a> {
    allow_unbacked_header: bool,
    root_aliases: &'a HashSet<(String, String)>,
    trans_aliases: &'a HashSet<(String, String)>,
    direct_non_alias_slots: &'a HashSet<String>,
    directly_resolved_names: &'a HashSet<String>,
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
    let entries = if is_berry {
        parse_berry_entries(content)
    } else {
        parse_v1_entries(content)
    };
    let has_v1_header = content.lines().any(|line| {
        let trimmed = line.trim();
        trimmed.starts_with('#') && trimmed.to_ascii_lowercase().contains("yarn lockfile v1")
    });
    let with_name = |entry: YarnEntry| {
        let has_identity =
            entry.version.is_some() || entry.resolved.is_some() || entry.resolution.is_some();
        let name = entry_package_name(&entry).filter(|_| has_identity)?;
        Some((name, entry))
    };
    let named_entries: Option<Vec<_>> = entries
        .filter(|entries| is_berry || has_v1_header || !entries.is_empty())
        .and_then(|entries| entries.into_iter().map(with_name).collect());
    let Some(entries) = named_entries else {
        push_unparseable_d03(
            out,
            Ecosystem::Npm,
            path,
            format!("Unrecognized or malformed yarn.lock in {path}"),
        );
        return;
    };

    let mut seeds = collect_package_json_scopes(path, files, tracked_paths);
    let allow_unbacked_header = !seeds.has_manifest;
    let mut trans_aliases: HashSet<(String, String)> = HashSet::new();
    let mut directly_resolved_names: HashSet<String> = HashSet::new();
    let mut edges: HashMap<String, Vec<String>> = HashMap::new();

    for (name, entry) in &entries {
        if is_berry
            && let Some(res) = entry.resolution.as_deref()
            && is_berry_workspace(res)
        {
            seeds.runtime.extend(entry.deps.iter().cloned());
            seeds.runtime.extend(entry.peer_deps.iter().cloned());
            seeds.dev.extend(entry.dev_deps.iter().cloned());
            continue;
        }
        if entry.specifiers.iter().any(|s| {
            split_npm_name_and_spec(s).is_some_and(|(sn, rng)| {
                sn == name.as_str() && extract_npm_alias_name(rng).is_none()
            })
        }) {
            directly_resolved_names.insert(name.clone());
        }
        for (dep_slot, real) in &entry.aliases {
            let is_self_spec = entry.specifiers.iter().any(|s| {
                split_npm_name_and_spec(s).is_some_and(|(sn, _)| sn == dep_slot || sn == real)
            });
            if dep_slot != name && real != name && !is_self_spec {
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
            .entry(name.clone())
            .or_default()
            .extend(entry.deps.iter().cloned());
    }

    let auth_ctx = AliasAuthCtx {
        allow_unbacked_header,
        root_aliases: &seeds.aliases,
        trans_aliases: &trans_aliases,
        direct_non_alias_slots: &seeds.direct_non_alias_slots,
        directly_resolved_names: &directly_resolved_names,
    };
    let propagated = propagate_scopes_by_name(&seeds.runtime, &seeds.dev, &edges);
    let mut dedup: JsDepMap = BTreeMap::new();
    let mut has_unparseable_entry = false;

    for (name, entry) in entries {
        if is_local_yarn_entry(&entry, is_berry) {
            continue;
        }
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

fn parse_berry_entries(content: &str) -> Option<Vec<YarnEntry>> {
    let [doc] = <[_; 1]>::try_from(parse_yaml_documents(content)?).ok()?;
    let mut entries: BTreeMap<String, serde_json::Value> = serde_json::from_value(doc).ok()?;
    entries.remove("__metadata");
    entries
        .into_iter()
        .map(|(header, fields)| {
            let fields: BerryEntry = serde_json::from_value(fields).ok()?;
            let mut entry = YarnEntry {
                specifiers: header.split(',').map(|s| s.trim().to_string()).collect(),
                version: fields.version,
                resolution: fields.resolution,
                ..YarnEntry::default()
            };
            let runtime = fields.dependencies.iter();
            for (name, spec) in runtime.chain(&fields.optional_dependencies) {
                record_dep(name, spec, &mut entry.deps, &mut entry.aliases);
            }
            for (name, spec) in &fields.peer_dependencies {
                record_dep(name, spec, &mut entry.peer_deps, &mut entry.aliases);
            }
            for (name, spec) in &fields.dev_dependencies {
                record_dep(name, spec, &mut entry.dev_deps, &mut entry.aliases);
            }
            Some(entry)
        })
        .collect()
}

fn parse_v1_entries(content: &str) -> Option<Vec<YarnEntry>> {
    let mut entries: Vec<YarnEntry> = Vec::new();
    let mut header_buf = String::new();
    let mut in_deps = false;

    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let leading_ws = &raw_line[..raw_line.len() - raw_line.trim_start().len()];
        if leading_ws.contains('\t') {
            return None;
        }
        if trimmed.starts_with('#') {
            continue;
        }

        let indent = leading_ws.len();
        if indent == 0 {
            in_deps = false;
            if !header_buf.is_empty() {
                header_buf.push(' ');
            }
            header_buf.push_str(trimmed);
            if trimmed.ends_with(',') {
                continue;
            }
            entries.push(YarnEntry {
                specifiers: parse_header_specifiers(header_buf.strip_suffix(':')?),
                ..YarnEntry::default()
            });
            header_buf.clear();
            continue;
        }
        if indent % 2 == 1 || !header_buf.is_empty() {
            return None;
        }

        let entry = entries.last_mut()?;
        if indent == 2 {
            in_deps = matches!(trimmed, "dependencies:" | "optionalDependencies:");
            if trimmed.ends_with(':') {
                continue;
            }
            let (key, val) = split_v1_field(trimmed)?;
            let slot = match key {
                "version" => &mut entry.version,
                "resolved" => &mut entry.resolved,
                _ => continue,
            };
            let cleaned = strip_quotes(val);
            if cleaned.is_empty() {
                return None;
            }
            *slot = Some(cleaned.to_string());
        } else if in_deps {
            let (name, spec) = split_v1_dep(trimmed)?;
            record_dep(name, spec, &mut entry.deps, &mut entry.aliases);
        }
    }
    header_buf.is_empty().then_some(entries)
}

fn record_dep(name: &str, spec: &str, deps: &mut Vec<String>, aliases: &mut Vec<(String, String)>) {
    deps.push(name.to_string());
    if let Some(real) = extract_npm_alias_name(spec) {
        if real != name {
            aliases.push((name.to_string(), real.clone()));
        }
        deps.push(real);
    }
}

fn has_unclosed_quote(val: &str) -> bool {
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

fn split_v1_field(trimmed: &str) -> Option<(&str, &str)> {
    let (key, val) = trimmed.split_once(' ')?;
    let val = val.trim();
    if key.is_empty()
        || val.is_empty()
        || has_unclosed_quote(val)
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return None;
    }
    Some((key, val))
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

fn parse_header_specifiers(header: &str) -> Vec<String> {
    split_outside_double_quotes(header)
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
    Some((key, strip_quotes(val)))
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

fn is_berry_workspace(res: &str) -> bool {
    split_npm_name_and_spec(res)
        .is_some_and(|(_, locator)| starts_with_ignore_ascii_case(locator, "workspace:"))
}

fn is_local_yarn_entry(entry: &YarnEntry, is_berry: bool) -> bool {
    if is_berry
        && let Some(res) = entry.resolution.as_deref()
        && let Some((_, locator)) = split_npm_name_and_spec(res)
    {
        return is_local_js_protocol(locator);
    }
    let all_local_specs = entry
        .specifiers
        .iter()
        .all(|s| split_npm_name_and_spec(s).is_some_and(|(_, range)| is_local_js_protocol(range)));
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
    if !specifiers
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

    if !entry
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
