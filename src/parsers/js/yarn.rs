use super::common::{
    JsDepMap, ParsedJsEntry, collect_package_json_scopes, emit_deduped_js_deps,
    extract_npm_alias_name, has_unclosed_quote, is_concrete_semver_like, is_local_js_protocol,
    is_non_standard_npm_spec, is_standard_yarn_url, parse_checked_yaml_kv,
    propagate_scopes_by_name, record_js_entry, split_npm_name_and_spec, strip_quotes,
};
use crate::ir::{Ecosystem, Scope};
use crate::parsers::common::{ParsedSurface, push_unparseable_d03};
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Default)]
struct YarnEntry {
    specifiers: Vec<String>,
    version: Option<String>,
    resolved: Option<String>,
    resolution: Option<String>,
    deps: Vec<String>,
    dev_deps: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum YarnSubSection {
    None,
    Deps,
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

    let mut seeds = collect_package_json_scopes(path, files, tracked_paths);
    let mut edges: HashMap<String, Vec<String>> = HashMap::new();

    for entry in &entries {
        if is_berry
            && let Some(res) = entry.resolution.as_deref()
            && is_berry_workspace_resolution(res)
        {
            seeds.runtime.extend(entry.deps.iter().cloned());
            seeds.dev.extend(entry.dev_deps.iter().cloned());
            continue;
        }
        if let Some(name) = entry_package_name(entry) {
            edges
                .entry(name)
                .or_default()
                .extend(entry.deps.iter().cloned());
        }
    }

    let propagated = propagate_scopes_by_name(&seeds.runtime, &seeds.dev, &edges);
    let mut dedup: JsDepMap = BTreeMap::new();

    for entry in entries {
        if is_local_yarn_entry(&entry, is_berry) {
            continue;
        }
        let Some(name) = entry_package_name(&entry) else {
            continue;
        };
        let scope = propagated.get(&name).copied().unwrap_or(Scope::Runtime);
        let non_std_source = non_standard_yarn_source(&entry, is_berry);
        let version = entry
            .version
            .as_deref()
            .filter(|v| is_concrete_semver_like(v))
            .map(String::from);

        record_js_entry(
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
            let specifiers = parse_header_specifiers(&header);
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
                    "version" => entry.version = Some(strip_quotes(val).to_string()),
                    "resolution" => entry.resolution = Some(strip_quotes(val).to_string()),
                    "dependencies" | "optionalDependencies" => sub = YarnSubSection::Deps,
                    "devDependencies" => sub = YarnSubSection::DevDeps,
                    _ => {}
                }
            } else if trimmed == "dependencies:" || trimmed == "optionalDependencies:" {
                sub = YarnSubSection::Deps;
            } else if trimmed.ends_with(':') {
                // Other v1 subsection header (e.g., peerDependencies).
            } else if let Some((key, val)) = split_v1_field(trimmed) {
                match key {
                    "version" => set_v1_field(&mut entry.version, val, &mut has_invalid_line),
                    "resolved" => set_v1_field(&mut entry.resolved, val, &mut has_invalid_line),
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
                parse_checked_yaml_kv(trimmed)
            } else {
                split_v1_dep(trimmed)
            };
            if let Some((dep_key, dep_val)) = dep_pair {
                let target = if sub == YarnSubSection::DevDeps {
                    &mut entry.dev_deps
                } else {
                    &mut entry.deps
                };
                let name = strip_quotes(dep_key);
                if !name.is_empty() {
                    target.push(name.to_string());
                }
                if let Some(real) = extract_npm_alias_name(strip_quotes(dep_val)) {
                    target.push(real);
                }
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

fn set_v1_field(slot: &mut Option<String>, val: &str, has_invalid: &mut bool) {
    if has_unclosed_quote(val) {
        *has_invalid = true;
    } else {
        *slot = Some(strip_quotes(val).to_string());
    }
}

fn parse_header_specifiers(header: &str) -> Vec<String> {
    let without_colon = header.trim().strip_suffix(':').unwrap_or(header).trim();
    let unwrapped = strip_quotes(without_colon);
    unwrapped
        .split(',')
        .map(|part| part.trim().trim_matches('"').trim_matches('\'').to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn split_v1_dep(trimmed: &str) -> Option<(&str, &str)> {
    if let Some(rest) = trimmed.strip_prefix('"') {
        let close = rest.find('"')?;
        let key = &rest[..close];
        let val = rest[close + 1..].trim();
        return Some((key, val));
    }
    let mut parts = trimmed.splitn(2, char::is_whitespace);
    let key = parts.next()?.trim();
    let val = parts.next().unwrap_or("").trim();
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

fn is_berry_workspace_resolution(res: &str) -> bool {
    split_npm_name_and_spec(res).is_some_and(|(_, locator)| locator.starts_with("workspace:"))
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
            .is_none_or(|u| u.starts_with("file:"))
    {
        return true;
    }
    entry
        .resolved
        .as_deref()
        .is_some_and(|u| u.starts_with("file:"))
}

fn is_remote_patch_ref(patch_ref: &str) -> bool {
    let lower = patch_ref.trim().to_ascii_lowercase();
    lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("git+")
        || lower.starts_with("git://")
        || lower.starts_with("ssh://")
}

fn is_standard_berry_locator(locator: &str) -> bool {
    if locator.starts_with("npm:") {
        return true;
    }
    if let Some(rest) = locator.strip_prefix("patch:") {
        let (inner, patch_ref) = match rest.split_once('#') {
            Some((a, b)) => (a, Some(b)),
            None => (rest, None),
        };
        if patch_ref.is_some_and(|r| r.split('&').any(is_remote_patch_ref)) {
            return false;
        }
        if let Some((_, inner_spec)) = split_npm_name_and_spec(inner) {
            let lower = inner_spec.to_ascii_lowercase();
            return lower.starts_with("npm:") || lower.starts_with("npm%3a");
        }
        return false;
    }
    false
}

fn non_standard_yarn_source(entry: &YarnEntry, is_berry: bool) -> Option<String> {
    if is_berry && let Some(res) = entry.resolution.as_deref() {
        let Some((_, locator)) = split_npm_name_and_spec(res) else {
            return Some(res.to_string());
        };
        return (!is_standard_berry_locator(locator)).then(|| res.to_string());
    }

    if let Some(url) = entry.resolved.as_deref() {
        if !is_standard_yarn_url(url) {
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
