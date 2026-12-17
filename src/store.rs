use crate::ir::AseptError;
use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

pub fn atomic_write(path: &Path, content: &[u8]) -> Result<(), AseptError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| AseptError::Io(format!("create dir {}: {e}", parent.display())))?;
    }
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_extension(format!("tmp.{}.{seq}", std::process::id()));
    let write_res = fs::File::create(&tmp).and_then(|mut file| {
        file.write_all(content)?;
        file.sync_all()
    });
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
