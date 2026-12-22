use super::common::{
    JsDepMap, ParsedJsEntry, collect_package_json_scopes, emit_deduped_js_deps,
    extract_npm_alias_name, is_authorized_alias, is_concrete_semver_like, is_local_js_protocol,
    is_non_standard_npm_spec, is_standard_npm_tarball_url, join_lock_subdir, norm_parent_dir,
    propagate_scopes_by_name, record_js_entry, record_npm_alias, record_transitive_npm_alias,
    split_npm_name_and_spec,
};
use crate::ir::{Ecosystem, Scope};
use crate::parsers::common::{ParsedSurface, push_unparseable_d03};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};

struct BunEntry {
    is_top_level: bool,
    install_slot: String,
    name: String,
    concrete_version: Option<String>,
    non_std_source: Option<String>,
}

pub(super) fn parse(
    path: &str,
    content: &str,
    files: &BTreeMap<String, String>,
    tracked_paths: &HashSet<String>,
    d04_seen: &mut HashSet<(String, Scope)>,
    out: &mut ParsedSurface,
) {
    let cleaned = strip_jsonc(content);
    let doc = match serde_json::from_str::<Value>(&cleaned) {
        Ok(doc) => doc,
        Err(e) => {
            push_unparseable_d03(
                out,
                Ecosystem::Npm,
                path,
                format!("Failed to parse bun.lock ({path}): {e}"),
            );
            return;
        }
    };
    let fail = |out: &mut ParsedSurface, msg: &str| {
        push_unparseable_d03(
            out,
            Ecosystem::Npm,
            path,
            format!("Malformed bun.lock ({path}): {msg}"),
        );
    };
    let Some(obj) = doc.as_object() else {
        fail(out, "expected JSON object");
        return;
    };
    if !matches!(
        obj.get("lockfileVersion").and_then(Value::as_u64),
        Some(0 | 1)
    ) {
        fail(out, "unsupported or missing lockfileVersion");
        return;
    }
    if obj.get("workspaces").is_some_and(|v| !v.is_object()) {
        fail(out, "workspaces must be an object");
        return;
    }
    let Some(packages_val) = obj.get("packages") else {
        fail(out, "missing packages map");
        return;
    };
    let Some(packages) = packages_val.as_object() else {
        fail(out, "packages must be an object");
        return;
    };

    let lock_dir = norm_parent_dir(path);
    let mut seeds = collect_package_json_scopes(path, files, tracked_paths);
    let mut root_aliases = std::mem::take(&mut seeds.aliases);
    let mut trans_aliases: HashSet<(String, String)> = HashSet::new();
    if let Some(workspaces) = obj.get("workspaces").and_then(Value::as_object) {
        for (ws_key, ws_val) in workspaces {
            let Some(ws) = ws_val.as_object() else {
                continue;
            };
            let ws_dir = join_lock_subdir(&lock_dir, ws_key);
            let mut ws_aliases =
                (!seeds.pkg_json_dirs.contains(&ws_dir)).then_some(&mut root_aliases);
            collect_dep_names(
                ws.get("dependencies"),
                &mut seeds.runtime,
                ws_aliases.as_deref_mut(),
            );
            collect_dep_names(
                ws.get("optionalDependencies"),
                &mut seeds.runtime,
                ws_aliases.as_deref_mut(),
            );
            collect_dep_names(
                ws.get("peerDependencies"),
                &mut seeds.runtime,
                ws_aliases.as_deref_mut(),
            );
            collect_dep_names(ws.get("devDependencies"), &mut seeds.dev, ws_aliases);
        }
    }

    let mut edges: HashMap<String, Vec<String>> = HashMap::new();
    let mut parsed_entries: Vec<BunEntry> = Vec::new();
    for (pkg_key, val) in packages {
        let Some(arr) = val.as_array() else {
            fail(out, "package entries must be arrays");
            return;
        };
        match parse_bun_package_entry(pkg_key, arr, &mut edges, &mut trans_aliases) {
            Ok(Some(entry)) => parsed_entries.push(entry),
            Ok(None) => {}
            Err(()) => {
                fail(out, "invalid package tuple");
                return;
            }
        }
    }

    let propagated = propagate_scopes_by_name(&seeds.runtime, &seeds.dev, &edges);
    let mut dedup: JsDepMap = BTreeMap::new();
    let mut has_unparseable_entry = false;

    for mut entry in parsed_entries {
        let root_ok = is_authorized_alias(&entry.install_slot, &entry.name, &root_aliases);
        let trans_ok = (!entry.is_top_level
            || !seeds.direct_non_alias_slots.contains(&entry.install_slot))
            && is_authorized_alias(&entry.install_slot, &entry.name, &trans_aliases);
        if entry.non_std_source.is_none() && !root_ok && !trans_ok {
            entry.non_std_source = Some(format!(
                "unauthorized alias {} -> {}",
                entry.install_slot, entry.name
            ));
        }
        let scope = propagated
            .get(&entry.name)
            .copied()
            .unwrap_or(Scope::Runtime);
        if !record_js_entry(
            path,
            ParsedJsEntry {
                name: entry.name,
                version: entry.concrete_version,
                scope,
                non_std_source: entry.non_std_source,
            },
            "bun package",
            &mut dedup,
            d04_seen,
            out,
        ) {
            has_unparseable_entry = true;
        }
    }

    if has_unparseable_entry {
        fail(out, "package entry missing version");
    }

    emit_deduped_js_deps(path, dedup, d04_seen, out);
}

fn bun_install_slot(pkg_key: &str) -> &str {
    let Some((prefix, last)) = pkg_key.rsplit_once('/') else {
        return pkg_key;
    };
    let prev = prefix.rsplit_once('/').map_or(prefix, |(_, seg)| seg);
    if prev.starts_with('@') {
        &pkg_key[prefix.len() - prev.len()..]
    } else {
        last
    }
}

fn parse_bun_package_entry(
    pkg_key: &str,
    arr: &[Value],
    edges: &mut HashMap<String, Vec<String>>,
    authorized_aliases: &mut HashSet<(String, String)>,
) -> Result<Option<BunEntry>, ()> {
    let ident = match arr {
        [Value::String(id)]
        | [Value::String(id), Value::String(_)]
        | [Value::String(id), Value::String(_), Value::Object(_)]
        | [
            Value::String(id),
            Value::String(_),
            Value::Object(_),
            Value::String(_),
        ]
        | [Value::String(id), Value::Object(_)]
        | [Value::String(id), Value::Object(_), Value::String(_)] => id.as_str(),
        _ => return Err(()),
    };
    let (raw_name, raw_spec) = split_npm_name_and_spec(ident).ok_or(())?;
    if is_local_js_protocol(raw_spec) {
        return Ok(None);
    }

    let slot_str = bun_install_slot(pkg_key);
    let is_top_level = slot_str == pkg_key;
    let install_slot = slot_str.to_string();
    let name = raw_name.to_string();
    if !install_slot.is_empty() && install_slot != name {
        edges
            .entry(install_slot.clone())
            .or_default()
            .push(name.clone());
    }
    let url_opt = arr
        .get(1)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let mut dep_names: HashSet<String> = HashSet::new();
    for obj in arr.iter().skip(1).filter_map(Value::as_object) {
        collect_trans_dep_names(
            &install_slot,
            &name,
            obj.get("dependencies"),
            &mut dep_names,
            authorized_aliases,
        );
        collect_trans_dep_names(
            &install_slot,
            &name,
            obj.get("optionalDependencies"),
            &mut dep_names,
            authorized_aliases,
        );
        collect_trans_dep_aliases(
            &install_slot,
            &name,
            obj.get("peerDependencies"),
            authorized_aliases,
        );
    }
    if !dep_names.is_empty() {
        edges.entry(name.clone()).or_default().extend(dep_names);
    }

    let ver_candidate = raw_spec.split('(').next().unwrap_or(raw_spec).trim();
    let concrete_version =
        is_concrete_semver_like(ver_candidate).then(|| ver_candidate.to_string());

    let non_std_source = if is_non_standard_npm_spec(raw_spec) {
        Some(raw_spec.to_string())
    } else if let Some(url) = url_opt
        && !is_standard_npm_tarball_url(url, &name, concrete_version.as_deref())
    {
        Some(url.to_string())
    } else {
        None
    };

    Ok(Some(BunEntry {
        is_top_level,
        install_slot,
        name,
        concrete_version,
        non_std_source,
    }))
}

fn collect_dep_names(
    val: Option<&Value>,
    out: &mut HashSet<String>,
    mut aliases: Option<&mut HashSet<(String, String)>>,
) {
    let Some(map) = val.and_then(Value::as_object) else {
        return;
    };
    for (name, spec) in map {
        out.insert(name.clone());
        if let Some(spec_str) = spec.as_str() {
            if let Some(aliases) = aliases.as_deref_mut() {
                record_npm_alias(name, spec_str, aliases);
            }
            if let Some(real) = extract_npm_alias_name(spec_str) {
                out.insert(real);
            }
        }
    }
}

fn collect_trans_dep_names(
    parent_slot: &str,
    parent_name: &str,
    val: Option<&Value>,
    out: &mut HashSet<String>,
    trans_aliases: &mut HashSet<(String, String)>,
) {
    let Some(map) = val.and_then(Value::as_object) else {
        return;
    };
    for (name, spec) in map {
        out.insert(name.clone());
        if let Some(spec_str) = spec.as_str() {
            record_transitive_npm_alias(parent_slot, parent_name, name, spec_str, trans_aliases);
            if let Some(real) = extract_npm_alias_name(spec_str) {
                out.insert(real);
            }
        }
    }
}

fn collect_trans_dep_aliases(
    parent_slot: &str,
    parent_name: &str,
    val: Option<&Value>,
    trans_aliases: &mut HashSet<(String, String)>,
) {
    let Some(map) = val.and_then(Value::as_object) else {
        return;
    };
    for (name, spec) in map {
        if let Some(spec_str) = spec.as_str() {
            record_transitive_npm_alias(parent_slot, parent_name, name, spec_str, trans_aliases);
        }
    }
}

fn copy_json_string(bytes: &[u8], start: usize, out: &mut Vec<u8>) -> usize {
    out.push(bytes[start]);
    let mut i = start + 1;
    let mut escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        out.push(b);
        i += 1;
        if escaped {
            escaped = false;
        } else if b == b'\\' {
            escaped = true;
        } else if b == b'"' {
            break;
        }
    }
    i
}

fn strip_jsonc(input: &str) -> String {
    // Pass 1: strip // line comments and /* ... */ block comments outside double-quoted strings.
    let bytes = input.as_bytes();
    let mut no_comments = Vec::with_capacity(bytes.len());
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            i = copy_json_string(bytes, i, &mut no_comments);
        } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            no_comments.push(b' ');
        } else {
            no_comments.push(b);
            i += 1;
        }
    }

    // Pass 2: strip trailing commas before } or ] outside double-quoted strings.
    let mut out = Vec::with_capacity(no_comments.len());
    let mut j = 0usize;

    while j < no_comments.len() {
        let b = no_comments[j];
        if b == b'"' {
            j = copy_json_string(&no_comments, j, &mut out);
        } else if b == b',' {
            let mut k = j + 1;
            while k < no_comments.len() && no_comments[k].is_ascii_whitespace() {
                k += 1;
            }
            if k < no_comments.len() && (no_comments[k] == b'}' || no_comments[k] == b']') {
                j += 1;
            } else {
                out.push(b);
                j += 1;
            }
        } else {
            out.push(b);
            j += 1;
        }
    }

    String::from_utf8(out).unwrap_or_default()
}
