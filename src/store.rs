use crate::ir::AseptError;
use std::collections::hash_map::RandomState;
use std::env;
use std::fs;
use std::hash::BuildHasher;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);
const MAX_TMP_ATTEMPTS: usize = 16;

pub fn check_regular_file(path: &Path) -> Result<bool, AseptError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_file() => Ok(true),
        Ok(_) => Err(AseptError::Config(format!(
            "path is not a regular file (symlink or special file): {}",
            path.display()
        ))),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(AseptError::Io(format!("metadata {}: {e}", path.display()))),
    }
}

pub fn read_regular_text_if_exists(path: &Path) -> Result<Option<String>, AseptError> {
    if !check_regular_file(path)? {
        return Ok(None);
    }
    fs::read_to_string(path)
        .map(Some)
        .map_err(|e| AseptError::Io(format!("read {}: {e}", path.display())))
}

pub fn atomic_write(path: &Path, content: &[u8]) -> Result<(), AseptError> {
    atomic_write_inner(path, content, true)
}

pub fn atomic_write_cache(path: &Path, content: &[u8]) -> Result<(), AseptError> {
    atomic_write_inner(path, content, false)
}

fn atomic_write_inner(path: &Path, content: &[u8], sync: bool) -> Result<(), AseptError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| AseptError::Io(format!("create dir {}: {e}", parent.display())))?;
    }
    check_regular_file(path)?;
    let (tmp, mut file) = create_unique_tmp(path)?;
    let write_res = file
        .write_all(content)
        .and_then(|()| if sync { file.sync_all() } else { Ok(()) });
    drop(file);
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(AseptError::Io(format!("write {}: {e}", tmp.display())));
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(AseptError::Io(format!(
            "rename {} -> {}: {e}",
            tmp.display(),
            path.display()
        )));
    }
    Ok(())
}

fn create_unique_tmp(path: &Path) -> Result<(PathBuf, fs::File), AseptError> {
    let pid = std::process::id();
    for _ in 0..MAX_TMP_ATTEMPTS {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nonce = RandomState::new().hash_one((pid, seq));
        let tmp = path.with_extension(format!("tmp.{pid}.{seq}.{nonce:016x}"));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
        {
            Ok(file) => return Ok((tmp, file)),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(AseptError::Io(format!("create {}: {e}", tmp.display())));
            }
        }
    }
    Err(AseptError::Io(format!(
        "failed to allocate unique temp file for {} after {MAX_TMP_ATTEMPTS} attempts",
        path.display()
    )))
}

pub fn resolve_home_dir() -> Option<PathBuf> {
    for key in ["HOME", "USERPROFILE"] {
        if let Ok(home) = env::var(key)
            && !home.trim().is_empty()
        {
            return Some(PathBuf::from(home));
        }
    }
    None
}

pub fn resolve_xdg_dir(
    override_env: &str,
    xdg_env: &str,
    fallback_home_rel: &[&str],
) -> Result<PathBuf, AseptError> {
    if !override_env.is_empty()
        && let Ok(dir) = env::var(override_env)
        && !dir.trim().is_empty()
    {
        return Ok(PathBuf::from(dir));
    }
    if let Ok(xdg) = env::var(xdg_env)
        && !xdg.trim().is_empty()
    {
        return Ok(PathBuf::from(xdg).join("asept"));
    }
    if let Some(mut path) = resolve_home_dir() {
        for seg in fallback_home_rel {
            path.push(seg);
        }
        return Ok(path);
    }
    Err(AseptError::Config(format!(
        "unable to resolve directory (set {override_env}, {xdg_env}, or HOME/USERPROFILE)"
    )))
}

pub fn canonical_slash_path(path: &Path) -> String {
    let canon = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let slash = canon.to_string_lossy().replace('\\', "/");
    if let Some(unc) = slash.strip_prefix("//?/UNC/") {
        format!("//{unc}")
    } else if let Some(rest) = slash.strip_prefix("//?/") {
        rest.to_string()
    } else {
        slash
    }
}
