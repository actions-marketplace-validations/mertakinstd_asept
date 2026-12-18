use crate::ir::{AseptError, Ecosystem, Fingerprint, RuleId, Scope, UtcDate};
use crate::store::{
    canonical_slash_path, read_regular_text_if_exists, resolve_home_dir, resolve_xdg_dir,
};
use globset::{Glob, GlobMatcher};
use serde::Deserialize;
use std::env;
use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path};
use std::time::{SystemTime, UNIX_EPOCH};

const DEFAULT_CACHE_TTL_HOURS: u64 = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum PolicyMode {
    Observe,
    #[default]
    Ratchet,
    Block,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WaiverVerdict {
    None,
    Active { reason: String, expires: UtcDate },
    Expired { reason: String, expires: UtcDate },
}

pub struct WaiverTarget<'a> {
    pub fingerprint: &'a Fingerprint,
    pub rule: RuleId,
    pub ecosystem: Ecosystem,
    pub package: &'a str,
    pub advisory: &'a str,
    pub scope: Scope,
}

#[derive(Debug, Clone)]
struct CompiledWaiver {
    fingerprint: Option<String>,
    advisory: Option<String>,
    package: Option<String>,
    ecosystem: Option<Ecosystem>,
    rule: Option<RuleId>,
    scope: Option<Scope>,
    reason: String,
    expires: UtcDate,
}

impl CompiledWaiver {
    fn matches(&self, target: &WaiverTarget<'_>) -> bool {
        self.fingerprint
            .as_deref()
            .is_none_or(|v| v == target.fingerprint.as_str())
            && self
                .advisory
                .as_deref()
                .is_none_or(|v| v == target.advisory)
            && self.package.as_deref().is_none_or(|v| v == target.package)
            && self.ecosystem.is_none_or(|v| v == target.ecosystem)
            && self.rule.is_none_or(|v| v == target.rule)
            && self.scope.is_none_or(|v| v == target.scope)
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct GlobalConfigFile {
    mode: Option<PolicyMode>,
    cache_ttl_hours: Option<u64>,
    #[serde(default)]
    skip_if_file: Vec<String>,
    #[serde(default)]
    profile: Vec<ProfileConfig>,
    #[serde(default)]
    waive: Vec<WaiveConfig>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileConfig {
    name: Option<String>,
    match_path: Vec<String>,
    mode: Option<PolicyMode>,
    cache_ttl_hours: Option<u64>,
    #[serde(default)]
    skip_if_file: Vec<String>,
    #[serde(default)]
    waive: Vec<WaiveConfig>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalConfigFile {
    mode: Option<PolicyMode>,
    cache_ttl_hours: Option<u64>,
    #[serde(default)]
    skip_if_file: Vec<String>,
    #[serde(default)]
    waive: Vec<WaiveConfig>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WaiveConfig {
    fingerprint: Option<String>,
    advisory: Option<String>,
    package: Option<String>,
    ecosystem: Option<Ecosystem>,
    rule: Option<RuleId>,
    scope: Option<Scope>,
    #[serde(default)]
    match_path: Vec<String>,
    reason: String,
    expires: String,
}

struct PathMatcher {
    matchers: Vec<(GlobMatcher, bool)>,
}

impl PathMatcher {
    fn compile(patterns: &[String], context: &str) -> Result<Self, AseptError> {
        let home =
            resolve_home_dir().map(|h| canonical_slash_path(&h).trim_end_matches('/').to_string());
        let mut matchers = Vec::with_capacity(patterns.len());
        for raw in patterns {
            let normalized = raw.trim().replace('\\', "/");
            let expanded = match (normalized.strip_prefix("~/"), &home) {
                (Some(rest), Some(h)) => format!("{h}/{rest}"),
                _ => normalized,
            };
            let cleaned = if expanded.len() > 1 {
                expanded.trim_end_matches('/')
            } else {
                expanded.as_str()
            };
            if cleaned.is_empty() {
                return Err(AseptError::Config(format!(
                    "empty match_path pattern in {context}"
                )));
            }
            let glob = Glob::new(cleaned).map_err(|e| {
                AseptError::Config(format!("invalid glob '{raw}' in {context}: {e}"))
            })?;
            matchers.push((glob.compile_matcher(), cleaned.contains('/')));
        }
        Ok(Self { matchers })
    }

    fn matches(&self, full_path: &str, basename: &str) -> bool {
        self.matchers.iter().any(|(m, has_slash)| {
            if *has_slash {
                m.is_match(full_path)
            } else {
                m.is_match(basename) || m.is_match(full_path)
            }
        })
    }
}

struct CompiledLayer {
    mode: Option<PolicyMode>,
    cache_ttl_hours: Option<u64>,
    skip_if_file: Vec<String>,
    waivers: Vec<(CompiledWaiver, Option<PathMatcher>)>,
}

impl CompiledLayer {
    fn compile(
        mode: Option<PolicyMode>,
        cache_ttl_hours: Option<u64>,
        skip_if_file: &[String],
        waive: &[WaiveConfig],
        context: &str,
    ) -> Result<Self, AseptError> {
        Ok(Self {
            mode,
            cache_ttl_hours,
            skip_if_file: validate_skip_if_file(skip_if_file, context)?,
            waivers: compile_waivers(waive, &format!("{context} [[waive]]"))?,
        })
    }

    fn apply_to(&self, policy: &mut Policy, full_path: &str, basename: &str) {
        if let Some(m) = self.mode {
            policy.mode = m;
        }
        if let Some(ttl) = self.cache_ttl_hours {
            policy.cache_ttl_hours = ttl;
        }
        policy
            .skip_if_file
            .extend(self.skip_if_file.iter().cloned());
        for (cw, matcher) in &self.waivers {
            if matcher
                .as_ref()
                .is_none_or(|m| m.matches(full_path, basename))
            {
                policy.waivers.push(cw.clone());
            }
        }
    }
}

struct CompiledProfile {
    matcher: PathMatcher,
    layer: CompiledLayer,
}

pub struct GlobalPolicy {
    layer: CompiledLayer,
    profiles: Vec<CompiledProfile>,
}

impl GlobalPolicy {
    pub fn load() -> Result<Self, AseptError> {
        let global = load_global_config()?;
        let layer = CompiledLayer::compile(
            global.mode,
            global.cache_ttl_hours,
            &global.skip_if_file,
            &global.waive,
            "global policy.toml",
        )?;

        let mut profiles = Vec::with_capacity(global.profile.len());
        for (idx, p) in global.profile.iter().enumerate() {
            let label = match p.name.as_deref() {
                Some(n) if !n.trim().is_empty() => format!("profile '{n}'"),
                _ => format!("profile #{idx}"),
            };
            if p.match_path.is_empty() {
                return Err(AseptError::Config(format!(
                    "{label} requires a non-empty match_path list"
                )));
            }
            profiles.push(CompiledProfile {
                matcher: PathMatcher::compile(&p.match_path, &label)?,
                layer: CompiledLayer::compile(
                    p.mode,
                    p.cache_ttl_hours,
                    &p.skip_if_file,
                    &p.waive,
                    &label,
                )?,
            });
        }

        Ok(Self { layer, profiles })
    }

    pub fn resolve_for_repo(&self, repo_root: &Path) -> Result<Policy, AseptError> {
        let local = load_local_config(repo_root)?;
        let local_layer = CompiledLayer::compile(
            local.mode,
            local.cache_ttl_hours,
            &local.skip_if_file,
            &local.waive,
            "local .asept.toml",
        )?;
        let (full_path, basename) = normalize_repo_path(repo_root);

        let mut policy = Policy::default();
        self.layer.apply_to(&mut policy, &full_path, &basename);
        for p in &self.profiles {
            if p.matcher.matches(&full_path, &basename) {
                p.layer.apply_to(&mut policy, &full_path, &basename);
            }
        }
        local_layer.apply_to(&mut policy, &full_path, &basename);
        Ok(policy)
    }

    pub fn resolve_for_fleet_root(&self, root: &Path) -> Result<Vec<String>, AseptError> {
        let local = load_local_config(root)?;
        let local_layer = CompiledLayer::compile(
            local.mode,
            local.cache_ttl_hours,
            &local.skip_if_file,
            &local.waive,
            "fleet root .asept.toml",
        )?;
        let mut skip_if_file = self.layer.skip_if_file.clone();
        skip_if_file.extend(local_layer.skip_if_file);
        Ok(skip_if_file)
    }
}

#[derive(Debug, Clone)]
pub struct Policy {
    pub mode: PolicyMode,
    pub cache_ttl_hours: u64,
    pub skip_if_file: Vec<String>,
    waivers: Vec<CompiledWaiver>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            mode: PolicyMode::Ratchet,
            cache_ttl_hours: DEFAULT_CACHE_TTL_HOURS,
            skip_if_file: Vec::new(),
            waivers: Vec::new(),
        }
    }
}

impl Policy {
    pub fn load_for_repo(repo_root: &Path) -> Result<Self, AseptError> {
        GlobalPolicy::load()?.resolve_for_repo(repo_root)
    }

    pub fn evaluate_waiver(&self, target: &WaiverTarget<'_>, today: UtcDate) -> WaiverVerdict {
        let mut expired: Option<(String, UtcDate)> = None;
        for w in &self.waivers {
            if !w.matches(target) {
                continue;
            }
            if today <= w.expires {
                return WaiverVerdict::Active {
                    reason: w.reason.clone(),
                    expires: w.expires,
                };
            }
            if expired.is_none() {
                expired = Some((w.reason.clone(), w.expires));
            }
        }
        expired.map_or(WaiverVerdict::None, |(reason, expires)| {
            WaiverVerdict::Expired { reason, expires }
        })
    }
}

pub fn today_utc() -> Result<UtcDate, AseptError> {
    if let Ok(val) = env::var("ASEPT_TODAY_UTC") {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return UtcDate::parse(trimmed)
                .map_err(|e| AseptError::Config(format!("invalid ASEPT_TODAY_UTC: {e}")));
        }
    }
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    Ok(UtcDate::from_unix_secs(secs))
}

fn validate_skip_if_file(entries: &[String], context: &str) -> Result<Vec<String>, AseptError> {
    let mut out = Vec::with_capacity(entries.len());
    for raw in entries {
        let mut has_normal = false;
        let valid = !raw.trim().is_empty()
            && !raw.starts_with('\\')
            && Path::new(raw).components().all(|c| {
                if matches!(c, Component::Normal(_)) {
                    has_normal = true;
                    true
                } else {
                    false
                }
            });
        if !valid || !has_normal {
            return Err(AseptError::Config(format!(
                "invalid skip_if_file entry '{raw}' in {context} (must contain only normal relative path segments)"
            )));
        }
        out.push(raw.clone());
    }
    Ok(out)
}

fn compile_waivers(
    waivers: &[WaiveConfig],
    context: &str,
) -> Result<Vec<(CompiledWaiver, Option<PathMatcher>)>, AseptError> {
    waivers.iter().map(|w| compile_waiver(w, context)).collect()
}

fn trim_optional_nonempty(
    opt: Option<&str>,
    field: &str,
    context: &str,
) -> Result<Option<String>, AseptError> {
    let Some(s) = opt else {
        return Ok(None);
    };
    let t = s.trim();
    if t.is_empty() {
        return Err(AseptError::Config(format!(
            "waiver {field} cannot be blank in {context}"
        )));
    }
    Ok(Some(t.to_string()))
}

fn compile_waiver(
    w: &WaiveConfig,
    context: &str,
) -> Result<(CompiledWaiver, Option<PathMatcher>), AseptError> {
    let reason = w.reason.trim();
    if reason.is_empty() {
        return Err(AseptError::Config(format!(
            "waiver reason must be non-empty in {context}"
        )));
    }
    let expires = UtcDate::parse(w.expires.trim())
        .map_err(|e| AseptError::Config(format!("invalid waiver expires in {context}: {e}")))?;

    let fingerprint = trim_optional_nonempty(w.fingerprint.as_deref(), "fingerprint", context)?;
    let advisory = trim_optional_nonempty(w.advisory.as_deref(), "advisory", context)?;
    let package = trim_optional_nonempty(w.package.as_deref(), "package", context)?;

    if fingerprint.is_none() && advisory.is_none() {
        return Err(AseptError::Config(format!(
            "waiver must specify at least fingerprint or advisory in {context}"
        )));
    }

    let matcher = if w.match_path.is_empty() {
        None
    } else {
        Some(PathMatcher::compile(&w.match_path, context)?)
    };

    Ok((
        CompiledWaiver {
            fingerprint,
            advisory,
            package,
            ecosystem: w.ecosystem,
            rule: w.rule,
            scope: w.scope,
            reason: reason.to_string(),
            expires,
        },
        matcher,
    ))
}

fn normalize_repo_path(repo_root: &Path) -> (String, String) {
    let full = canonical_slash_path(repo_root);
    let base = Path::new(&full)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_string();
    (full, base)
}

fn check_global_ancestors(path: &Path) -> Result<(), AseptError> {
    let mut cur = path.parent();
    while let Some(dir) = cur {
        if dir.as_os_str().is_empty() {
            break;
        }
        match fs::symlink_metadata(dir) {
            Ok(_) => {
                let meta = fs::metadata(dir)
                    .map_err(|e| AseptError::Io(format!("metadata {}: {e}", dir.display())))?;
                if !meta.is_dir() {
                    return Err(AseptError::Config(format!(
                        "global config parent path is not a directory: {}",
                        dir.display()
                    )));
                }
                break;
            }
            Err(e) if e.kind() == ErrorKind::NotFound => cur = dir.parent(),
            Err(e) => return Err(AseptError::Io(format!("metadata {}: {e}", dir.display()))),
        }
    }
    Ok(())
}

fn read_global_toml(path: &Path, required: bool) -> Result<GlobalConfigFile, AseptError> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if required {
                return Err(AseptError::Config(format!(
                    "ASEPT_CONFIG file does not exist: {}",
                    path.display()
                )));
            }
            check_global_ancestors(path)?;
            return Ok(GlobalConfigFile::default());
        }
        Err(e) => return Err(AseptError::Io(format!("metadata {}: {e}", path.display()))),
        Ok(_) => {}
    }
    let meta = fs::metadata(path)
        .map_err(|e| AseptError::Io(format!("metadata {}: {e}", path.display())))?;
    if !meta.is_file() {
        return Err(AseptError::Config(format!(
            "global config path is not a regular file: {}",
            path.display()
        )));
    }
    let raw = fs::read_to_string(path)
        .map_err(|e| AseptError::Io(format!("read {}: {e}", path.display())))?;
    toml::from_str(&raw).map_err(|e| AseptError::Config(format!("invalid {}: {e}", path.display())))
}

fn load_global_config() -> Result<GlobalConfigFile, AseptError> {
    if let Ok(explicit) = env::var("ASEPT_CONFIG") {
        if explicit.is_empty() {
            return Ok(GlobalConfigFile::default());
        }
        return read_global_toml(Path::new(&explicit), true);
    }

    let Some(path) = resolve_xdg_dir("", "XDG_CONFIG_HOME", &[".config", "asept"])
        .ok()
        .map(|d| d.join("policy.toml"))
    else {
        return Ok(GlobalConfigFile::default());
    };
    read_global_toml(&path, false)
}

fn load_local_config(repo_root: &Path) -> Result<LocalConfigFile, AseptError> {
    let path = repo_root.join(".asept.toml");
    let Some(raw) = read_regular_text_if_exists(&path)? else {
        return Ok(LocalConfigFile::default());
    };
    toml::from_str(&raw).map_err(|e| AseptError::Config(format!("invalid {}: {e}", path.display())))
}
