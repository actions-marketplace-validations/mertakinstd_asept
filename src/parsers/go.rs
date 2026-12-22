use crate::ir::{Dependency, Ecosystem, LocalFinding, RuleId, Scope, Severity};
use crate::parsers::common::{
    ParsedSurface, has_sibling_file, push_unlocked_d03, push_unparseable_d03, sibling_path,
};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

#[derive(Clone, Copy, PartialEq, Eq)]
enum GoBlock {
    None,
    Require,
    Replace,
    Use,
    Other,
}

const MOD_DIRECTIVES: &[(&str, GoBlock)] = &[
    ("require", GoBlock::Require),
    ("replace", GoBlock::Replace),
    ("exclude", GoBlock::Other),
    ("retract", GoBlock::Other),
    ("godebug", GoBlock::Other),
    ("tool", GoBlock::Other),
    ("ignore", GoBlock::Other),
];

const WORK_DIRECTIVES: &[(&str, GoBlock)] = &[
    ("godebug", GoBlock::Other),
    ("use", GoBlock::Use),
    ("replace", GoBlock::Replace),
];

struct GoWork {
    path: String,
    use_mods: HashSet<String>,
    replaces: Vec<GoReplace>,
    applied: Vec<bool>,
    findings: Vec<LocalFinding>,
    emit_output: bool,
}

pub fn parse(
    files: &BTreeMap<String, String>,
    tracked_paths: &HashSet<String>,
    scope_only_paths: &HashSet<String>,
    out: &mut ParsedSurface,
) {
    let mut works: Vec<GoWork> = Vec::new();
    let mut work_by_dir: HashMap<String, usize> = HashMap::new();
    for (path, content) in files {
        if Path::new(path).file_name().and_then(|s| s.to_str()) != Some("go.work") {
            continue;
        }
        let emit_output = !scope_only_paths.contains(path);
        if let Some(work) = parse_go_work(path, content, emit_output, out) {
            let dir = parent_dir_norm(path);
            work_by_dir.insert(dir, works.len());
            works.push(work);
        }
    }

    let mut mod_require_counts: HashMap<String, usize> = HashMap::new();
    for (path, content) in files {
        if Path::new(path).file_name().and_then(|s| s.to_str()) != Some("go.mod") {
            continue;
        }
        let emit_output = !scope_only_paths.contains(path);
        let work = find_enclosing_work(path, &works, &work_by_dir).map(|i| &mut works[i]);
        if let Some(require_count) =
            parse_go_mod(path, content, files, tracked_paths, emit_output, work, out)
        {
            mod_require_counts.insert(sibling_path(path, "go.sum"), require_count);
        }
    }

    for work in works {
        if !work.emit_output {
            continue;
        }
        out.local_findings.extend(work.findings);
        for (rep, was_applied) in work.replaces.into_iter().zip(work.applied) {
            if !was_applied && let GoReplaceTarget::Remote { new_mod, new_ver } = rep.target {
                out.deps.push(Dependency {
                    ecosystem: Ecosystem::Go,
                    name: new_mod,
                    version: Some(new_ver),
                    commit: None,
                    scope: Scope::Runtime,
                    manifest_path: work.path.clone(),
                });
            }
        }
    }

    for (path, content) in files {
        if Path::new(path).file_name().and_then(|s| s.to_str()) != Some("go.sum") {
            continue;
        }
        validate_go_sum(path, content, &mod_require_counts, out);
    }
}

fn parent_dir_norm(path: &str) -> String {
    let norm = path.replace('\\', "/");
    norm.rsplit_once('/').map_or("", |(d, _)| d).to_string()
}

fn resolve_go_work_use(work_path: &str, raw_dir: &str) -> Option<String> {
    let b = raw_dir.as_bytes();
    if raw_dir.starts_with('/')
        || raw_dir.starts_with('\\')
        || (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':')
    {
        return None;
    }
    let work_dir = parent_dir_norm(work_path);
    let mut parts: Vec<&str> = work_dir.split('/').filter(|s| !s.is_empty()).collect();
    for seg in raw_dir.split(['/', '\\']) {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        Some("go.mod".to_string())
    } else {
        Some(format!("{}/go.mod", parts.join("/")))
    }
}

fn find_enclosing_work(
    mod_path: &str,
    works: &[GoWork],
    work_by_dir: &HashMap<String, usize>,
) -> Option<usize> {
    let norm_mod = mod_path.replace('\\', "/");
    let mut dir = norm_mod.rsplit_once('/').map_or("", |(d, _)| d);
    loop {
        if let Some(&idx) = work_by_dir.get(dir) {
            return works[idx].use_mods.contains(&norm_mod).then_some(idx);
        }
        if dir.is_empty() {
            break;
        }
        dir = dir.rsplit_once('/').map_or("", |(d, _)| d);
    }
    works.iter().position(|w| w.use_mods.contains(&norm_mod))
}

fn find_replace(replaces: &[GoReplace], name: &str, version: &Option<String>) -> Option<usize> {
    replaces
        .iter()
        .position(|r| r.old_mod == name && r.old_ver == *version)
        .or_else(|| {
            replaces
                .iter()
                .position(|r| r.old_mod == name && r.old_ver.is_none())
        })
}

fn scan_go_file(
    content: &str,
    allow_module: bool,
    block_directives: &[(&str, GoBlock)],
    on_module: &mut impl FnMut(&str),
    on_entry: &mut impl FnMut(GoBlock, &str) -> bool,
) -> Result<bool, ()> {
    let mut block = GoBlock::None;
    let mut has_invalid = false;
    let mut saw_directive = false;

    for raw_line in content.lines() {
        let code = strip_go_comment(raw_line).trim();
        if code.is_empty() {
            continue;
        }

        if block != GoBlock::None {
            if code == ")" {
                block = GoBlock::None;
            } else if !on_entry(block, code) {
                has_invalid = true;
            }
            continue;
        }

        if code == ")" {
            has_invalid = true;
            continue;
        }

        if allow_module
            && let Some(rest) = code
                .strip_prefix("module")
                .filter(|r| r.starts_with(char::is_whitespace))
        {
            saw_directive = true;
            if let Some(parts) = parse_go_tokens(rest).filter(|p| p.len() == 1) {
                on_module(parts[0]);
            } else {
                has_invalid = true;
            }
            continue;
        }

        if let Some(rest) = code
            .strip_prefix("go")
            .or_else(|| code.strip_prefix("toolchain"))
            .filter(|r| r.starts_with(char::is_whitespace))
        {
            saw_directive = true;
            if parse_go_tokens(rest).is_none_or(|p| p.len() != 1) {
                has_invalid = true;
            }
            continue;
        }

        let mut matched_directive = false;
        for &(keyword, kind) in block_directives {
            if let Some(after) = strip_directive(code, keyword) {
                matched_directive = true;
                saw_directive = true;
                if let Some(inner) = strip_single_line_parens(after) {
                    if !inner.is_empty() && !on_entry(kind, inner) {
                        has_invalid = true;
                    }
                } else if let Some(rest) = after.strip_prefix('(') {
                    let trimmed = rest.trim();
                    if !trimmed.is_empty() && !on_entry(kind, trimmed) {
                        has_invalid = true;
                    }
                    block = kind;
                } else if after.is_empty() || !on_entry(kind, after) {
                    has_invalid = true;
                }
                break;
            }
        }
        if !matched_directive {
            has_invalid = true;
        }
    }

    if block != GoBlock::None || has_invalid {
        Err(())
    } else {
        Ok(saw_directive)
    }
}

fn parse_go_work(
    path: &str,
    content: &str,
    emit_output: bool,
    out: &mut ParsedSurface,
) -> Option<GoWork> {
    let mut use_mods = HashSet::new();
    let mut replaces = Vec::new();
    let mut findings = Vec::new();
    let scanned = scan_go_file(
        content,
        false,
        WORK_DIRECTIVES,
        &mut |_| {},
        &mut |kind, entry| match kind {
            GoBlock::Use => {
                let Some(parts) = parse_go_tokens(entry).filter(|p| p.len() == 1) else {
                    return false;
                };
                let Some(mod_path) = resolve_go_work_use(path, parts[0]) else {
                    return false;
                };
                use_mods.insert(mod_path);
                true
            }
            GoBlock::Replace => parse_replace_entry(entry, path, &mut replaces, &mut findings),
            GoBlock::Other | GoBlock::Require | GoBlock::None => true,
        },
    );
    if scanned != Ok(true) {
        if emit_output {
            push_unparseable_d03(
                out,
                Ecosystem::Go,
                path,
                format!("Unrecognized or malformed go.work in {path}"),
            );
        }
        return None;
    }
    let applied = vec![false; replaces.len()];
    Some(GoWork {
        path: path.to_string(),
        use_mods,
        replaces,
        applied,
        findings,
        emit_output,
    })
}

fn parse_go_mod(
    path: &str,
    content: &str,
    files: &BTreeMap<String, String>,
    tracked_paths: &HashSet<String>,
    emit_output: bool,
    mut work: Option<&mut GoWork>,
    out: &mut ParsedSurface,
) -> Option<usize> {
    let mut has_module_directive = false;
    let mut module_name = path.to_string();
    let mut mod_deps: Vec<Dependency> = Vec::new();
    let mut mod_replaces: Vec<GoReplace> = Vec::new();
    let mut mod_findings: Vec<LocalFinding> = Vec::new();

    let scanned = scan_go_file(
        content,
        true,
        MOD_DIRECTIVES,
        &mut |name| {
            has_module_directive = true;
            module_name = name.to_string();
        },
        &mut |kind, entry| match kind {
            GoBlock::Require => parse_require_entry(entry, path, &mut mod_deps),
            GoBlock::Replace => {
                parse_replace_entry(entry, path, &mut mod_replaces, &mut mod_findings)
            }
            GoBlock::Other | GoBlock::Use | GoBlock::None => true,
        },
    );

    if !has_module_directive || scanned.is_err() {
        if emit_output {
            push_unparseable_d03(
                out,
                Ecosystem::Go,
                path,
                format!("Unrecognized or malformed go.mod in {path}"),
            );
        }
        return None;
    }

    let mut applied = vec![false; mod_replaces.len()];
    mod_deps.retain_mut(|dep| {
        if let Some(w) = work.as_deref_mut()
            && let Some(i) = find_replace(&w.replaces, &dep.name, &dep.version)
        {
            if emit_output {
                w.applied[i] = true;
            }
            if let Some(j) = find_replace(&mod_replaces, &dep.name, &dep.version) {
                applied[j] = true;
            }
            return match &w.replaces[i].target {
                GoReplaceTarget::Local => false,
                GoReplaceTarget::Remote { new_mod, new_ver } => {
                    dep.name = new_mod.clone();
                    dep.version = Some(new_ver.clone());
                    true
                }
            };
        }
        let Some(i) = find_replace(&mod_replaces, &dep.name, &dep.version) else {
            return true;
        };
        applied[i] = true;
        match &mod_replaces[i].target {
            GoReplaceTarget::Local => false,
            GoReplaceTarget::Remote { new_mod, new_ver } => {
                dep.name = new_mod.clone();
                dep.version = Some(new_ver.clone());
                true
            }
        }
    });
    let external_require_count = mod_deps.len();

    if emit_output {
        for (rep, was_applied) in mod_replaces.into_iter().zip(applied) {
            let shadowed_by_work = work
                .as_ref()
                .is_some_and(|w| find_replace(&w.replaces, &rep.old_mod, &rep.old_ver).is_some());
            if !was_applied
                && !shadowed_by_work
                && let GoReplaceTarget::Remote { new_mod, new_ver } = rep.target
            {
                mod_deps.push(Dependency {
                    ecosystem: Ecosystem::Go,
                    name: new_mod,
                    version: Some(new_ver),
                    commit: None,
                    scope: Scope::Runtime,
                    manifest_path: path.to_string(),
                });
            }
        }
        out.deps.extend(mod_deps);
        out.local_findings.extend(mod_findings);

        if external_require_count > 0 && !has_sibling_file(path, "go.sum", files, tracked_paths) {
            push_unlocked_d03(
                out,
                Ecosystem::Go,
                module_name,
                path,
                format!("go.mod ({path}) declares requirements without a sibling go.sum"),
            );
        }
    }

    Some(external_require_count)
}

fn validate_go_sum(
    path: &str,
    content: &str,
    mod_require_counts: &HashMap<String, usize>,
    out: &mut ParsedSurface,
) {
    let mut valid_entries = 0usize;
    let mut has_invalid = false;
    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() != 3
            || parts[2]
                .split_once(':')
                .is_none_or(|(alg, digest)| alg.is_empty() || digest.is_empty())
        {
            has_invalid = true;
            break;
        }
        valid_entries += 1;
    }

    let normalized = path.replace('\\', "/");
    let expected_non_empty = mod_require_counts
        .get(&normalized)
        .is_some_and(|&count| count > 0);
    if has_invalid || (valid_entries == 0 && expected_non_empty) {
        push_unparseable_d03(
            out,
            Ecosystem::Go,
            path,
            format!("Unrecognized or malformed go.sum in {path}"),
        );
    }
}

fn strip_directive<'a>(code: &'a str, keyword: &str) -> Option<&'a str> {
    let rest = code.strip_prefix(keyword)?;
    if rest.starts_with('(') || rest.starts_with(char::is_whitespace) {
        Some(rest.trim())
    } else {
        None
    }
}

fn strip_single_line_parens(s: &str) -> Option<&str> {
    let inner = s.strip_prefix('(')?.strip_suffix(')')?;
    Some(inner.trim())
}

enum GoReplaceTarget {
    Remote { new_mod: String, new_ver: String },
    Local,
}

struct GoReplace {
    old_mod: String,
    old_ver: Option<String>,
    target: GoReplaceTarget,
}

fn unquote_go_token(tok: &str) -> Option<&str> {
    if let Some(rest) = tok.strip_prefix('"') {
        let inner = rest.strip_suffix('"')?;
        (!inner.contains(['\\', '"'])).then_some(inner)
    } else if let Some(rest) = tok.strip_prefix('`') {
        let inner = rest.strip_suffix('`')?;
        (!inner.contains('`')).then_some(inner)
    } else {
        (!tok.contains(['"', '`', '\\'])).then_some(tok)
    }
}

fn is_local_go_replace_path(target: &str) -> bool {
    let b = target.as_bytes();
    matches!(target, "." | "..")
        || target.starts_with("./")
        || target.starts_with("../")
        || target.starts_with('/')
        || target.starts_with(".\\")
        || target.starts_with("..\\")
        || (b.len() >= 3
            && b[0].is_ascii_alphabetic()
            && b[1] == b':'
            && matches!(b[2], b'/' | b'\\'))
}

fn parse_go_tokens(s: &str) -> Option<Vec<&str>> {
    let raw: Vec<&str> = s.split_whitespace().collect();
    if !(1..=2).contains(&raw.len()) {
        return None;
    }
    let mut out = Vec::with_capacity(raw.len());
    for tok in raw {
        out.push(unquote_go_token(tok).filter(|t| !t.is_empty())?);
    }
    Some(out)
}

fn parse_require_entry(entry: &str, manifest_path: &str, deps: &mut Vec<Dependency>) -> bool {
    let Some(parts) = parse_go_tokens(entry).filter(|p| p.len() == 2) else {
        return false;
    };
    deps.push(Dependency {
        ecosystem: Ecosystem::Go,
        name: parts[0].to_string(),
        version: Some(parts[1].to_string()),
        commit: None,
        scope: Scope::Runtime,
        manifest_path: manifest_path.to_string(),
    });
    true
}

fn parse_replace_entry(
    entry: &str,
    manifest_path: &str,
    replaces: &mut Vec<GoReplace>,
    findings: &mut Vec<LocalFinding>,
) -> bool {
    let Some((lhs_raw, rhs_raw)) = entry.split_once("=>") else {
        return false;
    };
    let (Some(lhs), Some(rhs)) = (parse_go_tokens(lhs_raw), parse_go_tokens(rhs_raw)) else {
        return false;
    };
    let old_mod = lhs[0];
    let old_ver = lhs.get(1).copied();
    if rhs.len() == 1 {
        if !is_local_go_replace_path(rhs[0]) {
            return false;
        }
        replaces.push(GoReplace {
            old_mod: old_mod.to_string(),
            old_ver: old_ver.map(String::from),
            target: GoReplaceTarget::Local,
        });
        return true;
    }
    let (new_mod, new_ver) = (rhs[0], rhs[1]);
    if is_local_go_replace_path(new_mod) {
        return false;
    }
    if new_mod != old_mod {
        findings.push(LocalFinding {
            rule: RuleId::D04,
            ecosystem: Ecosystem::Go,
            package: old_mod.to_string(),
            version: old_ver.map(String::from),
            scope: Scope::Runtime,
            manifest_path: manifest_path.to_string(),
            advisory: "non-standard-source".to_string(),
            severity: Severity::High,
            summary: format!(
                "Non-standard Go module replace in {manifest_path}: {old_mod} => {new_mod} {new_ver}"
            ),
        });
    }
    replaces.push(GoReplace {
        old_mod: old_mod.to_string(),
        old_ver: old_ver.map(String::from),
        target: GoReplaceTarget::Remote {
            new_mod: new_mod.to_string(),
            new_ver: new_ver.to_string(),
        },
    });
    true
}

fn strip_go_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_double = false;
    let mut escaped = false;
    let mut in_raw = false;
    for i in 0..bytes.len() {
        let b = bytes[i];
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else if in_raw {
            if b == b'`' {
                in_raw = false;
            }
        } else if b == b'"' {
            in_double = true;
        } else if b == b'`' {
            in_raw = true;
        } else if b == b'/'
            && i + 1 < bytes.len()
            && bytes[i + 1] == b'/'
            && (i == 0 || bytes[i - 1] != b':')
        {
            return &line[..i];
        }
    }
    line
}
