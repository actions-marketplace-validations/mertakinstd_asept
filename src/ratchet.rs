use crate::ir::{AseptError, Fingerprint};
use crate::store::{atomic_write, canonical_slash_path, check_regular_file, resolve_xdg_dir};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalRatchetFile {
    schema: u32,
    fingerprints: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CentralRatchetFile {
    schema: u32,
    repos: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone)]
pub struct SealWriteOutcome {
    pub ratchet_path: PathBuf,
    pub sealed_count: usize,
    pub dropped_count: usize,
    pub shadowed_by_local: bool,
}

#[derive(Debug, Default)]
pub struct CentralRatchetCache {
    loaded: Option<Option<CentralRatchetFile>>,
}

impl CentralRatchetCache {
    pub fn load_for_repo(&mut self, repo_root: &Path) -> Result<RatchetSet, AseptError> {
        let local_path = repo_root.join(".asept-ratchet.json");
        if check_regular_file(&local_path)? {
            let parsed = read_ratchet_json(&local_path, |r: &LocalRatchetFile| r.schema)?;
            return Ok(RatchetSet {
                fingerprints: parsed.fingerprints.into_iter().collect(),
            });
        }

        let Some(parsed) = self.get_or_load()? else {
            return Ok(RatchetSet::default());
        };
        let key = canonical_slash_path(repo_root);
        let fingerprints = parsed
            .repos
            .get(&key)
            .map(|list| list.iter().cloned().collect())
            .unwrap_or_default();
        Ok(RatchetSet { fingerprints })
    }

    fn get_or_load(&mut self) -> Result<Option<&CentralRatchetFile>, AseptError> {
        if self.loaded.is_none() {
            let loaded = match resolve_central_ratchet_path() {
                Ok(central_path) if check_regular_file(&central_path)? => Some(read_ratchet_json(
                    &central_path,
                    |r: &CentralRatchetFile| r.schema,
                )?),
                Ok(_) | Err(_) => None,
            };
            self.loaded = Some(loaded);
        }
        Ok(self.loaded.as_ref().and_then(Option::as_ref))
    }
}

#[derive(Debug, Default)]
pub struct RatchetSet {
    fingerprints: HashSet<String>,
}

impl RatchetSet {
    pub fn contains(&self, fp: &Fingerprint) -> bool {
        self.fingerprints.contains(fp.as_str())
    }

    pub fn seal_repo(
        repo_root: &Path,
        fingerprints: BTreeSet<String>,
        local: bool,
    ) -> Result<SealWriteOutcome, AseptError> {
        let sealed_count = fingerprints.len();

        if local {
            let local_path = repo_root.join(".asept-ratchet.json");
            let prior: BTreeSet<String> = if check_regular_file(&local_path)? {
                read_ratchet_json(&local_path, |r: &LocalRatchetFile| r.schema)?
                    .fingerprints
                    .into_iter()
                    .collect()
            } else {
                BTreeSet::new()
            };
            let dropped_count = prior.difference(&fingerprints).count();
            let file = LocalRatchetFile {
                schema: 1,
                fingerprints: fingerprints.into_iter().collect(),
            };
            write_ratchet_json(&local_path, &file)?;
            return Ok(SealWriteOutcome {
                ratchet_path: local_path,
                sealed_count,
                dropped_count,
                shadowed_by_local: false,
            });
        }

        let shadowed_by_local = check_regular_file(&repo_root.join(".asept-ratchet.json"))?;
        let central_path = resolve_central_ratchet_path()?;
        if let Some(parent) = central_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| AseptError::Io(format!("create dir {}: {e}", parent.display())))?;
        }
        let lock_path = central_path.with_file_name("ratchet.lock");
        check_regular_file(&lock_path)?;
        let lock_file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| AseptError::Io(format!("open lock {}: {e}", lock_path.display())))?;
        lock_file
            .lock()
            .map_err(|e| AseptError::Io(format!("lock {}: {e}", lock_path.display())))?;

        let mut central = if check_regular_file(&central_path)? {
            read_ratchet_json(&central_path, |r: &CentralRatchetFile| r.schema)?
        } else {
            CentralRatchetFile {
                schema: 1,
                repos: BTreeMap::new(),
            }
        };

        let key = canonical_slash_path(repo_root);
        let prior: BTreeSet<String> = central
            .repos
            .get(&key)
            .map(|v| v.iter().cloned().collect())
            .unwrap_or_default();
        let dropped_count = prior.difference(&fingerprints).count();

        if fingerprints.is_empty() {
            central.repos.remove(&key);
        } else {
            central
                .repos
                .insert(key, fingerprints.into_iter().collect());
        }

        write_ratchet_json(&central_path, &central)?;
        drop(lock_file);

        Ok(SealWriteOutcome {
            ratchet_path: central_path,
            sealed_count,
            dropped_count,
            shadowed_by_local,
        })
    }
}

fn resolve_central_ratchet_path() -> Result<PathBuf, AseptError> {
    resolve_xdg_dir(
        "ASEPT_STATE_DIR",
        "XDG_STATE_HOME",
        &[".local", "state", "asept"],
    )
    .map(|dir| dir.join("ratchet.json"))
}

fn write_ratchet_json<T: Serialize>(path: &Path, value: &T) -> Result<(), AseptError> {
    let mut body = serde_json::to_string_pretty(value)
        .map_err(|e| AseptError::Io(format!("serialize ratchet: {e}")))?;
    body.push('\n');
    atomic_write(path, body.as_bytes())
}

fn read_ratchet_json<T: DeserializeOwned>(
    path: &Path,
    schema_of: fn(&T) -> u32,
) -> Result<T, AseptError> {
    let raw = fs::read_to_string(path)
        .map_err(|e| AseptError::Io(format!("read {}: {e}", path.display())))?;
    let parsed: T = serde_json::from_str(&raw)
        .map_err(|e| AseptError::Config(format!("invalid {}: {e}", path.display())))?;
    let schema = schema_of(&parsed);
    if schema != 1 {
        return Err(AseptError::Config(format!(
            "unsupported ratchet schema {schema} in {}",
            path.display()
        )));
    }
    Ok(parsed)
}
