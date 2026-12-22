use crate::ir::AseptError;
use crate::policy::{GlobalPolicy, Policy};
use crate::store::read_regular_text_if_exists;
use globset::{Glob, GlobSet, GlobSetBuilder};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

#[derive(Debug, Default)]
pub struct SurfaceFiles {
    pub files: BTreeMap<String, String>,
    pub tracked_paths: HashSet<String>,
    pub scope_only_paths: HashSet<String>,
    pub unreadable_paths: BTreeMap<String, String>,
}

const IGNORED_DIRS: &[&str] = &[".git", "target", "node_modules", ".venv"];
const FLEET_IGNORED_DIRS: &[&str] = &[".git", "target", "node_modules", ".venv", ".worktrees"];
const MAX_SURFACE_FILE_BYTES: usize = 64 * 1024 * 1024;

const JS_LOCKFILE_NAMES: &[&str] = &[
    "package-lock.json",
    "npm-shrinkwrap.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "bun.lock",
];

const LOCK_TO_MANIFESTS: &[(&[&str], &[&str], bool)] = &[
    (&["Cargo.lock"], &["Cargo.toml"], true),
    (JS_LOCKFILE_NAMES, &["package.json"], true),
    (&["uv.lock", "poetry.lock"], &["pyproject.toml"], true),
    (&["Pipfile.lock"], &["Pipfile"], false),
    (&["go.sum"], &["go.mod"], false),
];

fn file_name(path: &str) -> Option<&str> {
    Path::new(path).file_name().and_then(|s| s.to_str())
}

fn parent_dir_str(path: &str) -> String {
    Path::new(path)
        .parent()
        .and_then(|d| d.to_str())
        .unwrap_or("")
        .to_string()
}

fn lockfile_manifests(rel_path: &str) -> Option<(&'static [&'static str], bool)> {
    let name = file_name(rel_path)?;
    LOCK_TO_MANIFESTS
        .iter()
        .find(|(locks, _, _)| locks.contains(&name))
        .map(|(_, manifests, subtree)| (*manifests, *subtree))
}

fn is_surface_path(rel_path: &str) -> bool {
    let Some(name) = file_name(rel_path) else {
        return false;
    };
    if JS_LOCKFILE_NAMES.contains(&name)
        || matches!(
            name,
            "Cargo.toml"
                | "Cargo.lock"
                | "package.json"
                | "uv.lock"
                | "poetry.lock"
                | "Pipfile.lock"
                | "Pipfile"
                | "pyproject.toml"
                | "go.mod"
                | "go.sum"
                | "go.work"
                | "action.yml"
                | "action.yaml"
        )
        || (name.starts_with("requirements") && name.ends_with(".txt"))
    {
        return true;
    }
    let normalized = rel_path.replace('\\', "/");
    normalized
        .strip_prefix(".github/workflows/")
        .is_some_and(|rest| {
            !rest.contains('/') && (rest.ends_with(".yml") || rest.ends_with(".yaml"))
        })
}

fn has_ignored_component(rel_path: &str) -> bool {
    Path::new(rel_path).components().any(|c| match c {
        Component::Normal(os) => os.to_str().is_some_and(|s| IGNORED_DIRS.contains(&s)),
        _ => false,
    })
}

fn load_ignore_set(root: &Path) -> Result<GlobSet, AseptError> {
    let path = root.join(".aseptignore");
    let mut builder = GlobSetBuilder::new();
    if let Some(raw) = read_regular_text_if_exists(&path)? {
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let parse_glob = |pat: &str| {
                Glob::new(pat).map_err(|e| {
                    AseptError::Config(format!(
                        "invalid glob '{trimmed}' in {}: {e}",
                        path.display()
                    ))
                })
            };
            if let Some(dir) = trimmed.strip_suffix('/') {
                builder.add(parse_glob(dir)?);
                builder.add(parse_glob(&format!("{dir}/**"))?);
            } else {
                builder.add(parse_glob(trimmed)?);
            }
        }
    }
    builder
        .build()
        .map_err(|e| AseptError::Config(format!("build ignore set: {e}")))
}

fn run_git(dir: &Path, args: &[&str]) -> Result<Vec<u8>, AseptError> {
    let out = Command::new("git")
        .stdin(Stdio::null())
        .env("GIT_TERMINAL_PROMPT", "0")
        .arg("-c")
        .arg("core.fsmonitor=false")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .map_err(|e| AseptError::Git(format!("failed to execute git: {e}")))?;
    if !out.status.success() {
        return Err(AseptError::Git(format!(
            "git {} failed in {}: {}",
            args.join(" "),
            dir.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(out.stdout)
}

struct GitPath {
    rel: String,
    valid_utf8: bool,
}

impl GitPath {
    fn from_bytes(slice: &[u8]) -> Self {
        match std::str::from_utf8(slice) {
            Ok(s) => Self {
                rel: s.to_owned(),
                valid_utf8: true,
            },
            Err(_) => Self {
                rel: String::from_utf8_lossy(slice).into_owned(),
                valid_utf8: false,
            },
        }
    }
}

fn git_null_paths(repo_root: &Path, args: &[&str]) -> Result<Vec<GitPath>, AseptError> {
    let stdout = run_git(repo_root, args)?;
    Ok(stdout
        .split(|&b| b == 0)
        .filter(|slice| !slice.is_empty())
        .map(GitPath::from_bytes)
        .collect())
}

fn git_staged_changes(repo_root: &Path) -> Result<Vec<(u8, GitPath)>, AseptError> {
    let stdout = run_git(
        repo_root,
        &[
            "diff",
            "--cached",
            "--name-status",
            "--no-renames",
            "--diff-filter=AMTD",
            "-z",
        ],
    )?;
    let mut parts = stdout.split(|&b| b == 0);
    let mut out = Vec::new();
    while let Some(status) = parts.next() {
        if status.is_empty() {
            break;
        }
        let Some(path) = parts.next() else {
            break;
        };
        if !path.is_empty() {
            out.push((status[0], GitPath::from_bytes(path)));
        }
    }
    Ok(out)
}

fn git_staged_index_entries(
    repo_root: &Path,
    ignore: &GlobSet,
) -> Result<(HashSet<String>, HashSet<String>), AseptError> {
    let stdout = run_git(repo_root, &["ls-files", "-s", "-z"])?;
    let mut tracked_paths = HashSet::new();
    let mut staged_non_regular = HashSet::new();
    for entry in stdout.split(|&b| b == 0).filter(|s| !s.is_empty()) {
        let Some(tab_pos) = entry.iter().position(|&b| b == b'\t') else {
            continue;
        };
        let Ok(meta) = std::str::from_utf8(&entry[..tab_pos]) else {
            continue;
        };
        let raw_path = &entry[tab_pos + 1..];
        if raw_path.is_empty() {
            continue;
        }
        let gp = GitPath::from_bytes(raw_path);
        if !gp.valid_utf8 || has_ignored_component(&gp.rel) || ignore.is_match(&gp.rel) {
            continue;
        }
        let mut parts = meta.split_whitespace();
        let mode = parts.next();
        let _oid = parts.next();
        let stage = parts.next();
        if stage != Some("0") {
            continue;
        }
        match mode {
            Some("100644" | "100755") => {
                tracked_paths.insert(gp.rel);
            }
            Some("120000" | "160000") => {
                staged_non_regular.insert(gp.rel);
            }
            _ => {}
        }
    }
    Ok((tracked_paths, staged_non_regular))
}

enum WorkingTreeFile {
    Missing,
    Regular(PathBuf),
    Unreadable(String),
}

fn inspect_working_tree_surface(
    repo_root: &Path,
    rel: &str,
) -> Result<WorkingTreeFile, AseptError> {
    let components: Vec<Component<'_>> = Path::new(rel).components().collect();
    let mut cursor = repo_root.to_path_buf();
    for (idx, comp) in components.iter().enumerate() {
        cursor.push(comp);
        let is_last = idx + 1 == components.len();
        match fs::symlink_metadata(&cursor) {
            Ok(meta) if is_last => {
                if !meta.file_type().is_file() {
                    return Ok(WorkingTreeFile::Unreadable(
                        "Unreadable surface file (not a regular file: symlink or special file)"
                            .to_string(),
                    ));
                }
                if meta.len() > MAX_SURFACE_FILE_BYTES as u64 {
                    return Ok(WorkingTreeFile::Unreadable(
                        "Unreadable surface file (exceeds maximum supported size of 64 MiB)"
                            .to_string(),
                    ));
                }
                return Ok(WorkingTreeFile::Regular(cursor));
            }
            Ok(meta) => {
                if !meta.file_type().is_dir() {
                    return Ok(WorkingTreeFile::Unreadable(
                        "Unreadable surface file (parent path is a symlink or non-directory)"
                            .to_string(),
                    ));
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Ok(WorkingTreeFile::Missing);
            }
            Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                return Ok(WorkingTreeFile::Unreadable(format!(
                    "Unreadable surface file (permission denied: {e})"
                )));
            }
            Err(e) => {
                return Err(AseptError::Io(format!(
                    "metadata {}: {e}",
                    cursor.display()
                )));
            }
        }
    }
    Ok(WorkingTreeFile::Missing)
}

fn decode_utf16(rest: &[u8], le: bool) -> Result<String, &'static str> {
    let (chunks, rem) = rest.as_chunks::<2>();
    if !rem.is_empty() {
        return Err(if le {
            "odd byte count in UTF-16 LE file"
        } else {
            "odd byte count in UTF-16 BE file"
        });
    }
    let convert = if le {
        u16::from_le_bytes
    } else {
        u16::from_be_bytes
    };
    let units: Vec<u16> = chunks.iter().copied().map(convert).collect();
    String::from_utf16(&units).map_err(|_| {
        if le {
            "invalid UTF-16 LE"
        } else {
            "invalid UTF-16 BE"
        }
    })
}

fn decode_surface_bytes(bytes: Vec<u8>) -> Result<String, &'static str> {
    if bytes.len() > MAX_SURFACE_FILE_BYTES {
        return Err("exceeds maximum supported size of 64 MiB");
    }
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return std::str::from_utf8(rest)
            .map(str::to_owned)
            .map_err(|_| "invalid UTF-8 after BOM");
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        return decode_utf16(rest, true);
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        return decode_utf16(rest, false);
    }
    String::from_utf8(bytes).map_err(|_| "invalid UTF-8")
}

fn read_bounded_surface_file(path: &Path) -> std::io::Result<Vec<u8>> {
    let file = fs::File::open(path)?;
    let mut bytes = Vec::new();
    file.take(MAX_SURFACE_FILE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn git_show_staged_bytes(repo_root: &Path, rel_path: &str) -> Result<Vec<u8>, AseptError> {
    let spec = format!(":{rel_path}");
    run_git(repo_root, &["show", &spec])
}

pub fn resolve_repo_root(target: &Path) -> Result<PathBuf, AseptError> {
    if !target.exists() {
        return Err(AseptError::Cli(format!(
            "target path does not exist: {}",
            target.display()
        )));
    }
    let dir = if target.is_file() {
        target.parent().unwrap_or(target)
    } else {
        target
    };
    let stdout = run_git(dir, &["rev-parse", "--show-toplevel"])?;
    let top = String::from_utf8_lossy(&stdout).trim().to_string();
    if top.is_empty() {
        return Err(AseptError::Git(format!(
            "empty git toplevel for {}",
            dir.display()
        )));
    }
    Ok(PathBuf::from(top))
}

fn load_staged_companion_manifests(
    repo_root: &Path,
    ignore: &GlobSet,
    tracked_paths: &HashSet<String>,
    staged_non_regular: &HashSet<String>,
    files: &mut BTreeMap<String, String>,
    scope_only_paths: &mut HashSet<String>,
) {
    let pairs: &[(&[&str], &str)] = &[
        (&["Cargo.lock"], "Cargo.toml"),
        (JS_LOCKFILE_NAMES, "package.json"),
        (&["go.sum"], "go.mod"),
    ];
    for &(lock_names, manifest_name) in pairs {
        let lock_dirs: Vec<String> = files
            .keys()
            .filter(|p| file_name(p).is_some_and(|n| lock_names.contains(&n)))
            .map(|p| parent_dir_str(p))
            .collect();
        if lock_dirs.is_empty() {
            continue;
        }
        let candidates: Vec<String> = tracked_paths
            .iter()
            .filter(|p| {
                !files.contains_key(*p)
                    && !staged_non_regular.contains(*p)
                    && !has_ignored_component(p)
                    && !ignore.is_match(p)
                    && file_name(p) == Some(manifest_name)
                    && lock_dirs
                        .iter()
                        .any(|dir| dir.is_empty() || p.starts_with(&format!("{dir}/")))
            })
            .cloned()
            .collect();
        for manifest_rel in candidates {
            if let Ok(raw) = git_show_staged_bytes(repo_root, &manifest_rel)
                && let Ok(content) = decode_surface_bytes(raw)
            {
                scope_only_paths.insert(manifest_rel.clone());
                files.insert(manifest_rel, content);
            }
        }
    }
    let load_matching_tracked =
        |pred: &dyn Fn(&str) -> bool,
         files: &mut BTreeMap<String, String>,
         scope_only_paths: &mut HashSet<String>| {
            let candidates: Vec<String> = tracked_paths
                .iter()
                .filter(|p| {
                    !files.contains_key(*p)
                        && !staged_non_regular.contains(*p)
                        && !has_ignored_component(p)
                        && !ignore.is_match(p)
                        && pred(p)
                })
                .cloned()
                .collect();
            for rel in candidates {
                if let Ok(raw) = git_show_staged_bytes(repo_root, &rel)
                    && let Ok(content) = decode_surface_bytes(raw)
                {
                    scope_only_paths.insert(rel.clone());
                    files.insert(rel, content);
                }
            }
        };

    if files
        .keys()
        .any(|p| file_name(p).is_some_and(|n| n.starts_with("requirements") && n.ends_with(".txt")))
    {
        load_matching_tracked(
            &|p| file_name(p).is_some_and(|n| n.starts_with("requirements") && n.ends_with(".txt")),
            files,
            scope_only_paths,
        );
    }
    if files
        .keys()
        .any(|p| matches!(file_name(p), Some("go.mod" | "go.sum")))
    {
        load_matching_tracked(
            &|p| file_name(p) == Some("go.work"),
            files,
            scope_only_paths,
        );
    }
}

fn load_staged_surface_file(
    repo_root: &Path,
    rel: String,
    tracked_paths: &mut HashSet<String>,
    staged_non_regular: &HashSet<String>,
    files: &mut BTreeMap<String, String>,
    unreadable_paths: &mut BTreeMap<String, String>,
) -> Result<(), AseptError> {
    if staged_non_regular.contains(&rel) || !tracked_paths.contains(&rel) {
        tracked_paths.insert(rel.clone());
        unreadable_paths.insert(
            rel,
            "Unreadable staged surface file (not a regular file: symlink or special index entry)"
                .to_string(),
        );
        return Ok(());
    }
    let raw = git_show_staged_bytes(repo_root, &rel)?;
    match decode_surface_bytes(raw) {
        Ok(content) => {
            files.insert(rel, content);
        }
        Err(reason) => {
            unreadable_paths.insert(rel, format!("Unreadable staged surface file ({reason})"));
        }
    }
    Ok(())
}

pub fn discover_repo_surface(repo_root: &Path, staged: bool) -> Result<SurfaceFiles, AseptError> {
    let ignore = load_ignore_set(repo_root)?;

    if staged {
        let staged_changes = git_staged_changes(repo_root)?;
        let mut relevant = Vec::new();
        let mut deleted_locks = Vec::new();
        for (status, entry) in staged_changes {
            if has_ignored_component(&entry.rel) || ignore.is_match(&entry.rel) {
                continue;
            }
            if status == b'D' {
                if let Some((manifests, subtree)) = lockfile_manifests(&entry.rel) {
                    deleted_locks.push((parent_dir_str(&entry.rel), manifests, subtree));
                }
            } else if is_surface_path(&entry.rel) {
                relevant.push(entry);
            }
        }

        if relevant.is_empty() && deleted_locks.is_empty() {
            return Ok(SurfaceFiles::default());
        }

        let (mut tracked_paths, staged_non_regular) = git_staged_index_entries(repo_root, &ignore)?;
        let mut files = BTreeMap::new();
        let mut unreadable_paths = BTreeMap::new();
        for entry in relevant {
            if !entry.valid_utf8 {
                tracked_paths.insert(entry.rel.clone());
                unreadable_paths.insert(
                    entry.rel,
                    "Unreadable staged surface file (non-UTF-8 path in Git index)".to_string(),
                );
                continue;
            }
            load_staged_surface_file(
                repo_root,
                entry.rel,
                &mut tracked_paths,
                &staged_non_regular,
                &mut files,
                &mut unreadable_paths,
            )?;
        }

        for (lock_dir, manifest_names, subtree) in deleted_locks {
            let prefix = format!("{lock_dir}/");
            let hits: Vec<String> = staged_non_regular
                .iter()
                .chain(tracked_paths.iter())
                .filter(|p| {
                    !files.contains_key(*p)
                        && !unreadable_paths.contains_key(*p)
                        && file_name(p).is_some_and(|n| manifest_names.contains(&n))
                        && if subtree {
                            lock_dir.is_empty() || p.starts_with(&prefix)
                        } else {
                            parent_dir_str(p) == lock_dir
                        }
                })
                .cloned()
                .collect();
            for rel in hits {
                load_staged_surface_file(
                    repo_root,
                    rel,
                    &mut tracked_paths,
                    &staged_non_regular,
                    &mut files,
                    &mut unreadable_paths,
                )?;
            }
        }

        if files.is_empty() && unreadable_paths.is_empty() {
            return Ok(SurfaceFiles::default());
        }

        let mut scope_only_paths = HashSet::new();
        load_staged_companion_manifests(
            repo_root,
            &ignore,
            &tracked_paths,
            &staged_non_regular,
            &mut files,
            &mut scope_only_paths,
        );

        return Ok(SurfaceFiles {
            files,
            tracked_paths,
            scope_only_paths,
            unreadable_paths,
        });
    }

    let tracked = git_null_paths(repo_root, &["ls-files", "-z"])?;
    let mut tracked_paths = HashSet::new();
    let mut files = BTreeMap::new();
    let mut unreadable_paths = BTreeMap::new();

    for entry in tracked {
        let rel = entry.rel;
        if has_ignored_component(&rel) || ignore.is_match(&rel) || !is_surface_path(&rel) {
            continue;
        }
        if !entry.valid_utf8 {
            tracked_paths.insert(rel.clone());
            unreadable_paths.insert(
                rel,
                "Unreadable surface file (non-UTF-8 path in Git index)".to_string(),
            );
            continue;
        }
        match inspect_working_tree_surface(repo_root, &rel)? {
            WorkingTreeFile::Missing => continue,
            WorkingTreeFile::Unreadable(reason) => {
                tracked_paths.insert(rel.clone());
                unreadable_paths.insert(rel, reason);
            }
            WorkingTreeFile::Regular(full) => match read_bounded_surface_file(&full) {
                Ok(bytes) => {
                    tracked_paths.insert(rel.clone());
                    match decode_surface_bytes(bytes) {
                        Ok(content) => {
                            files.insert(rel, content);
                        }
                        Err(reason) => {
                            unreadable_paths
                                .insert(rel, format!("Unreadable surface file ({reason})"));
                        }
                    }
                }
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                    tracked_paths.insert(rel.clone());
                    unreadable_paths.insert(
                        rel,
                        format!("Unreadable surface file (permission denied: {e})"),
                    );
                }
                Err(e) => {
                    return Err(AseptError::Io(format!("read {}: {e}", full.display())));
                }
            },
        }
    }

    Ok(SurfaceFiles {
        files,
        tracked_paths,
        scope_only_paths: HashSet::new(),
        unreadable_paths,
    })
}

pub fn discover_fleet_repos(
    root: &Path,
    global: &GlobalPolicy,
) -> Result<Vec<(PathBuf, Policy)>, AseptError> {
    if !root.is_dir() {
        return Err(AseptError::Cli(format!(
            "fleet root is not a directory: {}",
            root.display()
        )));
    }
    let root_skip_files = global.resolve_for_fleet_root(root)?;
    let root_ignore = load_ignore_set(root)?;
    let mut repos = Vec::new();
    walk_fleet(
        root,
        root,
        global,
        &root_skip_files,
        &root_ignore,
        &mut repos,
    )?;
    repos.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(repos)
}

fn walk_fleet(
    root: &Path,
    dir: &Path,
    global: &GlobalPolicy,
    root_skip_files: &[String],
    root_ignore: &GlobSet,
    out: &mut Vec<(PathBuf, Policy)>,
) -> Result<(), AseptError> {
    if dir != root {
        if let Ok(rel) = dir.strip_prefix(root) {
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            if root_ignore.is_match(&rel_str) {
                return Ok(());
            }
        }
        if dir.join(".git").exists() {
            let has_marker = |markers: &[String]| markers.iter().any(|m| dir.join(m).exists());
            if has_marker(root_skip_files) {
                return Ok(());
            }
            let repo_policy = global.resolve_for_repo(dir)?;
            if !has_marker(&repo_policy.skip_if_file) {
                out.push((dir.to_path_buf(), repo_policy));
            }
            return Ok(());
        }
    }

    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if dir != root => {
            eprintln!(
                "asept: warning [fleet-skip]: skipping unreadable path {}: {e}",
                dir.display()
            );
            return Ok(());
        }
        Err(e) => {
            return Err(AseptError::Io(format!("read dir {}: {e}", dir.display())));
        }
    };
    for entry in entries {
        let entry = match entry {
            Ok(ent) => ent,
            Err(e) => {
                eprintln!(
                    "asept: warning [fleet-skip]: skipping unreadable path {}: {e}",
                    dir.display()
                );
                continue;
            }
        };
        let path = entry.path();
        let file_type = match entry.file_type() {
            Ok(ft) => ft,
            Err(e) => {
                eprintln!(
                    "asept: warning [fleet-skip]: skipping unreadable path {}: {e}",
                    path.display()
                );
                continue;
            }
        };
        if !file_type.is_dir() {
            continue;
        }
        let name = entry.file_name();
        if let Some(name_str) = name.to_str()
            && FLEET_IGNORED_DIRS.contains(&name_str)
        {
            continue;
        }
        walk_fleet(root, &path, global, root_skip_files, root_ignore, out)?;
    }

    Ok(())
}
