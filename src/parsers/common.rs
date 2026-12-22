use crate::ir::{Dependency, Ecosystem, LocalFinding, RuleId, Scope, Severity};
use std::collections::{BTreeMap, HashSet};
use std::path::Path;

#[derive(Debug, Default)]
pub struct ParsedSurface {
    pub deps: Vec<Dependency>,
    pub local_findings: Vec<LocalFinding>,
}

pub(super) fn push_unparseable_d03(
    out: &mut ParsedSurface,
    ecosystem: Ecosystem,
    path: &str,
    reason: String,
) {
    out.local_findings.push(LocalFinding {
        rule: RuleId::D03,
        ecosystem,
        package: path.to_string(),
        version: None,
        scope: Scope::Runtime,
        manifest_path: path.to_string(),
        advisory: "unparseable-lockfile".to_string(),
        severity: Severity::High,
        summary: reason,
    });
}

pub(super) fn push_unlocked_d03(
    out: &mut ParsedSurface,
    ecosystem: Ecosystem,
    package: String,
    manifest_path: &str,
    summary: String,
) {
    out.local_findings.push(LocalFinding {
        rule: RuleId::D03,
        ecosystem,
        package,
        version: None,
        scope: Scope::Runtime,
        manifest_path: manifest_path.to_string(),
        advisory: "unlocked-manifest".to_string(),
        severity: Severity::High,
        summary,
    });
}

pub(super) fn push_non_standard_d04(
    out: &mut ParsedSurface,
    ecosystem: Ecosystem,
    package: String,
    version: Option<String>,
    scope: Scope,
    manifest_path: &str,
    summary: String,
) {
    out.local_findings.push(LocalFinding {
        rule: RuleId::D04,
        ecosystem,
        package,
        version,
        scope,
        manifest_path: manifest_path.to_string(),
        advisory: "non-standard-source".to_string(),
        severity: Severity::High,
        summary,
    });
}

fn join_rel(dir: Option<&Path>, filename: &str) -> String {
    match dir {
        Some(d) if !d.as_os_str().is_empty() => {
            format!("{}/{filename}", d.to_string_lossy().replace('\\', "/"))
        }
        _ => filename.to_string(),
    }
}

pub(super) fn sibling_path(manifest_rel: &str, target_filename: &str) -> String {
    join_rel(Path::new(manifest_rel).parent(), target_filename)
}

pub(super) fn has_any_sibling_or_ancestor_file(
    manifest_rel: &str,
    target_filenames: &[&str],
    files: &BTreeMap<String, String>,
    tracked_paths: &HashSet<String>,
) -> bool {
    let mut current = Path::new(manifest_rel).parent();
    loop {
        for &target in target_filenames {
            let candidate = join_rel(current, target);
            if files.contains_key(&candidate) || tracked_paths.contains(&candidate) {
                return true;
            }
        }
        match current.and_then(|p| p.parent()) {
            Some(parent) if current != Some(Path::new("")) => current = Some(parent),
            _ => break,
        }
    }
    false
}

pub(super) fn has_sibling_file(
    manifest_rel: &str,
    target_filename: &str,
    files: &BTreeMap<String, String>,
    tracked_paths: &HashSet<String>,
) -> bool {
    let candidate = sibling_path(manifest_rel, target_filename);
    files.contains_key(&candidate) || tracked_paths.contains(&candidate)
}

pub(super) fn starts_with_ignore_ascii_case(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len() && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

pub(super) fn strip_prefix_ignore_ascii_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    starts_with_ignore_ascii_case(s, prefix)
        .then(|| s.get(prefix.len()..))
        .flatten()
}
