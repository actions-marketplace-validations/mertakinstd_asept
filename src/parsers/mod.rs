mod actions;
mod common;
mod go;
mod js;
mod python;
mod rust;

pub use common::ParsedSurface;

use crate::ir::Ecosystem;
use common::push_unparseable_d03;
use std::collections::{BTreeMap, HashSet};
use std::path::Path;

pub fn parse_surface(
    files: &BTreeMap<String, String>,
    tracked_paths: &HashSet<String>,
    scope_only_paths: &HashSet<String>,
    unreadable_paths: &BTreeMap<String, String>,
) -> ParsedSurface {
    let mut out = ParsedSurface::default();
    for (path, reason) in unreadable_paths {
        let eco = infer_ecosystem(path);
        push_unparseable_d03(&mut out, eco, path, reason.clone());
    }
    rust::parse(files, tracked_paths, scope_only_paths, &mut out);
    js::parse(files, tracked_paths, scope_only_paths, &mut out);
    python::parse(files, tracked_paths, scope_only_paths, &mut out);
    go::parse(files, tracked_paths, scope_only_paths, &mut out);
    actions::parse(files, &mut out);
    out
}

fn infer_ecosystem(path: &str) -> Ecosystem {
    if actions::is_actions_path(path) {
        return Ecosystem::GitHubActions;
    }
    match Path::new(path).file_name().and_then(|s| s.to_str()) {
        Some("Cargo.toml" | "Cargo.lock") => Ecosystem::Cargo,
        Some(
            "package.json"
            | "package-lock.json"
            | "npm-shrinkwrap.json"
            | "pnpm-lock.yaml"
            | "yarn.lock"
            | "bun.lock",
        ) => Ecosystem::Npm,
        Some("uv.lock" | "poetry.lock" | "Pipfile.lock" | "Pipfile" | "pyproject.toml") => {
            Ecosystem::PyPi
        }
        Some(name) if name.starts_with("requirements") && name.ends_with(".txt") => Ecosystem::PyPi,
        Some("go.mod" | "go.sum" | "go.work") => Ecosystem::Go,
        _ => Ecosystem::Npm,
    }
}
