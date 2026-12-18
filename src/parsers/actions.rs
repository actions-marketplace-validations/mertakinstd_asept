use crate::ir::{Dependency, Ecosystem, LocalFinding, RuleId, Scope, Severity};
use crate::parsers::common::{
    ParsedSurface, push_unparseable_d03, starts_with_ignore_ascii_case,
    strip_prefix_ignore_ascii_case,
};
use saphyr_parser::{Event, Parser, ScalarStyle};
use std::collections::{BTreeMap, HashSet};
use std::path::Path;

type DepKey = (String, Option<String>, Option<String>);
enum Frame {
    Seq,
    Map(bool, Option<String>),
}

pub(super) fn is_actions_path(path: &str) -> bool {
    is_workflow_path(path) || is_action_manifest_path(path)
}

fn is_workflow_path(path: &str) -> bool {
    path.replace('\\', "/")
        .strip_prefix(".github/workflows/")
        .is_some_and(|r| !r.contains('/') && (r.ends_with(".yml") || r.ends_with(".yaml")))
}

fn is_action_manifest_path(path: &str) -> bool {
    matches!(
        Path::new(path).file_name().and_then(|s| s.to_str()),
        Some("action.yml" | "action.yaml")
    )
}

pub fn parse(files: &BTreeMap<String, String>, out: &mut ParsedSurface) {
    let mut ctx = Collector {
        seen_deps: HashSet::new(),
        seen_d04: HashSet::new(),
        out,
    };
    for (path, content) in files {
        let is_wf = is_workflow_path(path);
        if (is_wf || is_action_manifest_path(path))
            && let Err(msg) = ctx.parse_yaml(path, content, is_wf)
        {
            push_unparseable_d03(ctx.out, Ecosystem::GitHubActions, path, msg);
        }
    }
}

struct Collector<'a> {
    seen_deps: HashSet<DepKey>,
    seen_d04: HashSet<String>,
    out: &'a mut ParsedSurface,
}

impl Collector<'_> {
    fn parse_yaml(&mut self, path: &str, content: &str, is_wf: bool) -> Result<(), String> {
        let mut stack = Vec::new();
        for item in Parser::new_from_str(content) {
            let (ev, _) =
                item.map_err(|e| format!("Failed to parse GitHub Actions YAML ({path}): {e}"))?;
            match ev {
                Event::Alias(_) => {
                    return Err(format!(
                        "Unsupported YAML alias in GitHub Actions file ({path})"
                    ));
                }
                Event::DocumentStart(_) | Event::DocumentEnd => stack.clear(),
                Event::MappingStart(_, _) | Event::SequenceStart(_, _) => {
                    if stack.is_empty() && matches!(ev, Event::SequenceStart(_, _)) {
                        return Err(format!(
                            "GitHub Actions YAML root must be a mapping ({path})"
                        ));
                    }
                    if is_uses_slot(&stack, is_wf) || is_image_slot(&stack, is_wf) {
                        return Err(format!(
                            "Non-scalar action reference in GitHub Actions file ({path})"
                        ));
                    }
                    stack.push(if matches!(ev, Event::MappingStart(_, _)) {
                        Frame::Map(true, None)
                    } else {
                        Frame::Seq
                    });
                }
                Event::MappingEnd | Event::SequenceEnd => {
                    stack.pop();
                    finish_child(&mut stack);
                }
                Event::Scalar(val, style, _, tag) => {
                    if stack.is_empty() {
                        if !(val.is_empty() && style == ScalarStyle::Plain && tag.is_none()) {
                            return Err(format!(
                                "GitHub Actions YAML root must be a mapping ({path})"
                            ));
                        }
                    } else if let Some(Frame::Map(expect @ true, key)) = stack.last_mut() {
                        *key = Some(val.into_owned());
                        *expect = false;
                    } else {
                        let is_img = is_image_slot(&stack, is_wf)
                            && starts_with_ignore_ascii_case(val.trim(), "docker://");
                        if is_uses_slot(&stack, is_wf) || is_img {
                            self.record_uses(path, &val);
                        }
                        finish_child(&mut stack);
                    }
                }
                Event::Nothing | Event::StreamStart | Event::StreamEnd => {}
            }
        }
        Ok(())
    }

    fn record_uses(&mut self, path: &str, raw: &str) {
        let val = raw.trim();
        if val.is_empty() || val.starts_with("./") || val.starts_with("../") {
            return;
        }
        if let Some(rest) = strip_prefix_ignore_ascii_case(val, "docker://") {
            let pinned = rest.rsplit_once("@sha256:").is_some_and(|(img, dig)| {
                !img.is_empty() && !img.chars().any(char::is_whitespace) && is_hex(dig, 64)
            });
            if !pinned {
                let msg = format!("Unpinned Docker action in {path}: {val}");
                self.push_d04(path, val.to_string(), None, msg);
            }
            return;
        }
        let Some((target, ref_str)) = val.rsplit_once('@') else {
            return;
        };
        let mut segs = target.split('/');
        let (Some(owner), Some(repo)) = (segs.next(), segs.next()) else {
            return;
        };
        let name = format!("{owner}/{repo}");
        if is_hex(ref_str, 40) {
            self.push_dep(path, name, None, Some(ref_str.to_string()));
            return;
        }
        let msg = format!(
            "GitHub Action {name}@{ref_str} in {path} is not pinned to a 40-char commit SHA"
        );
        self.push_d04(path, name.clone(), Some(ref_str.to_string()), msg);
        // Do not query OSV with raw GitHub Actions expressions like ${{ inputs.ref }}.
        if !ref_str.contains("${{") {
            self.push_dep(path, name, Some(ref_str.to_string()), None);
        }
    }

    fn push_d04(&mut self, path: &str, pkg: String, version: Option<String>, summary: String) {
        if self.seen_d04.insert(pkg.clone()) {
            self.out.local_findings.push(LocalFinding {
                rule: RuleId::D04,
                ecosystem: Ecosystem::GitHubActions,
                package: pkg,
                version,
                scope: Scope::Ci,
                manifest_path: path.to_string(),
                advisory: "unpinned-action".to_string(),
                severity: Severity::High,
                summary,
            });
        }
    }

    fn push_dep(&mut self, path: &str, name: String, ver: Option<String>, commit: Option<String>) {
        if self
            .seen_deps
            .insert((name.clone(), ver.clone(), commit.clone()))
        {
            self.out.deps.push(Dependency {
                ecosystem: Ecosystem::GitHubActions,
                name,
                version: ver,
                commit,
                scope: Scope::Ci,
                manifest_path: path.to_string(),
            });
        }
    }
}

fn finish_child(stack: &mut [Frame]) {
    if let Some(Frame::Map(expect, key)) = stack.last_mut() {
        *expect = !*expect;
        if *expect {
            *key = None;
        }
    }
}

fn map_key(frame: &Frame) -> Option<&str> {
    match frame {
        Frame::Map(false, Some(k)) => Some(k.as_str()),
        _ => None,
    }
}

fn map_key_eq(frame: &Frame, expected: &str) -> bool {
    map_key(frame).is_some_and(|k| k.eq_ignore_ascii_case(expected))
}

fn is_image_slot(stack: &[Frame], is_wf: bool) -> bool {
    !is_wf && matches!(stack, [a, b] if map_key_eq(a, "runs") && map_key_eq(b, "image"))
}

fn is_uses_slot(stack: &[Frame], is_wf: bool) -> bool {
    match (is_wf, stack) {
        (true, [a, b, c]) => map_key_eq(a, "jobs") && map_key(b).is_some() && map_key_eq(c, "uses"),
        (true, [a, b, c, Frame::Seq, d]) => {
            map_key_eq(a, "jobs")
                && map_key(b).is_some()
                && map_key_eq(c, "steps")
                && map_key_eq(d, "uses")
        }
        (false, [a, b, Frame::Seq, c]) => {
            map_key_eq(a, "runs") && map_key_eq(b, "steps") && map_key_eq(c, "uses")
        }
        _ => false,
    }
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit())
}
