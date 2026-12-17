use crate::ir::{Dependency, Ecosystem, LocalFinding, RuleId, Scope, Severity};
use crate::parsers::common::ParsedSurface;
use std::collections::{BTreeMap, HashSet};

pub fn parse(files: &BTreeMap<String, String>, out: &mut ParsedSurface) {
    let mut seen_deps: HashSet<(String, Option<String>, Option<String>)> = HashSet::new();
    let mut seen_d04: HashSet<String> = HashSet::new();

    for (path, content) in files {
        let normalized = path.replace('\\', "/");
        if !normalized.starts_with(".github/workflows/")
            || !(normalized.ends_with(".yml") || normalized.ends_with(".yaml"))
        {
            continue;
        }
        parse_workflow(path, content, &mut seen_deps, &mut seen_d04, out);
    }
}

fn parse_workflow(
    path: &str,
    content: &str,
    seen_deps: &mut HashSet<(String, Option<String>, Option<String>)>,
    seen_d04: &mut HashSet<String>,
    out: &mut ParsedSurface,
) {
    let mut block_scalar_indent: Option<usize> = None;

    for raw_line in content.lines() {
        let indent = raw_line
            .bytes()
            .take_while(|b| *b == b' ' || *b == b'\t')
            .count();
        let trimmed = raw_line.trim();

        if let Some(parent_indent) = block_scalar_indent {
            if trimmed.is_empty() || indent > parent_indent {
                continue;
            }
            block_scalar_indent = None;
        }

        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        if starts_yaml_block_scalar(trimmed) {
            block_scalar_indent = Some(indent);
            continue;
        }

        let after_dash = trimmed.strip_prefix('-').map(str::trim).unwrap_or(trimmed);
        let Some(rest) = after_dash.strip_prefix("uses:") else {
            continue;
        };

        let value = strip_yaml_comment_and_quotes(rest.trim());
        if value.is_empty() || value.starts_with("./") || value.starts_with("../") {
            continue;
        }

        if value.starts_with("docker://") {
            if !value.contains("@sha256:") && seen_d04.insert(value.to_string()) {
                out.local_findings.push(LocalFinding {
                    rule: RuleId::D04,
                    ecosystem: Ecosystem::GitHubActions,
                    package: value.to_string(),
                    version: None,
                    scope: Scope::Ci,
                    manifest_path: path.to_string(),
                    advisory: "unpinned-action".to_string(),
                    severity: Severity::High,
                    summary: format!("Unpinned Docker action in {path}: {value}"),
                });
            }
            continue;
        }

        let Some((target, ref_str)) = value.rsplit_once('@') else {
            continue;
        };
        let mut segments = target.split('/');
        let (Some(owner), Some(repo)) = (segments.next(), segments.next()) else {
            continue;
        };
        let repo_name = format!("{owner}/{repo}");

        if is_full_commit_sha(ref_str) {
            let commit = Some(ref_str.to_string());
            if seen_deps.insert((repo_name.clone(), None, commit.clone())) {
                out.deps.push(Dependency {
                    ecosystem: Ecosystem::GitHubActions,
                    name: repo_name,
                    version: None,
                    commit,
                    scope: Scope::Ci,
                    manifest_path: path.to_string(),
                });
            }
        } else {
            if seen_d04.insert(repo_name.clone()) {
                out.local_findings.push(LocalFinding {
                    rule: RuleId::D04,
                    ecosystem: Ecosystem::GitHubActions,
                    package: repo_name.clone(),
                    version: Some(ref_str.to_string()),
                    scope: Scope::Ci,
                    manifest_path: path.to_string(),
                    advisory: "unpinned-action".to_string(),
                    severity: Severity::High,
                    summary: format!(
                        "GitHub Action {repo_name}@{ref_str} in {path} is not pinned to a 40-char commit SHA"
                    ),
                });
            }
            // Do not query OSV with raw GitHub Actions expressions like ${{ inputs.ref }}.
            if !ref_str.contains("${{") {
                let version = Some(ref_str.to_string());
                if seen_deps.insert((repo_name.clone(), version.clone(), None)) {
                    out.deps.push(Dependency {
                        ecosystem: Ecosystem::GitHubActions,
                        name: repo_name,
                        version,
                        commit: None,
                        scope: Scope::Ci,
                        manifest_path: path.to_string(),
                    });
                }
            }
        }
    }
}

fn starts_yaml_block_scalar(trimmed: &str) -> bool {
    let without_comment = trimmed.split('#').next().unwrap_or("").trim_end();
    let Some((_, val)) = without_comment.split_once(':') else {
        return false;
    };
    let val = val.trim();
    if val.is_empty() {
        return false;
    }
    let first = val.as_bytes()[0];
    if first != b'|' && first != b'>' {
        return false;
    }
    val[1..]
        .bytes()
        .all(|b| b == b'-' || b == b'+' || b.is_ascii_digit())
}

fn strip_yaml_comment_and_quotes(raw: &str) -> &str {
    if let Some(stripped) = raw.strip_prefix('"') {
        return stripped.split('"').next().unwrap_or("").trim();
    }
    if let Some(stripped) = raw.strip_prefix('\'') {
        return stripped.split('\'').next().unwrap_or("").trim();
    }
    raw.split('#').next().unwrap_or("").trim()
}

fn is_full_commit_sha(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}
