use crate::ir::{AseptError, Dependency, Ecosystem, Severity, Warning};
use crate::store::{atomic_write_cache, resolve_xdg_dir};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const DEFAULT_OSV_URL: &str = "https://api.osv.dev";
const BATCH_CHUNK_SIZE: usize = 1000;
const MAX_DETAIL_CONCURRENCY: usize = 4;
const DETAIL_THREAD_STACK_BYTES: usize = 2 * 1024 * 1024;
const MAX_RETRY_ATTEMPTS: usize = 3;
const MAX_QUERYBATCH_PAGES: usize = 100;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct QueryKey {
    pub ecosystem: Ecosystem,
    pub name: String,
    pub version: Option<String>,
    pub commit: Option<String>,
}

impl QueryKey {
    pub fn from_dep(dep: &Dependency) -> Self {
        Self {
            ecosystem: dep.ecosystem,
            name: dep.name.clone(),
            version: dep.version.clone(),
            commit: dep.commit.clone(),
        }
    }

    fn cache_filename(&self) -> String {
        let canonical = format!(
            "{}|{}|{}|{}",
            self.ecosystem.as_str(),
            self.name,
            self.version.as_deref().unwrap_or(""),
            self.commit.as_deref().unwrap_or("")
        );
        format!("{}.json", sha256_hex(canonical.as_bytes()))
    }

    fn to_osv_query(&self, page_token: Option<&str>) -> Value {
        let mut obj = if let Some(commit) = &self.commit {
            json!({ "commit": commit })
        } else {
            let mut o = json!({
                "package": {
                    "name": self.name,
                    "ecosystem": self.ecosystem.as_str(),
                }
            });
            if let Some(ver) = &self.version {
                o["version"] = json!(ver);
            }
            o
        };
        if let Some(tok) = page_token {
            obj["page_token"] = json!(tok);
        }
        obj
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Layer1Entry {
    fetched_at_unix: u64,
    vulns: Vec<Layer1VulnRef>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Layer1VulnRef {
    id: String,
    modified: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdvisoryDetail {
    pub id: String,
    pub modified: String,
    pub summary: String,
    pub severity: Severity,
    pub fixed_version: Option<String>,
    pub url: String,
}

#[derive(Debug, Default)]
pub struct OsvResult {
    pub advisories: HashMap<QueryKey, Vec<AdvisoryDetail>>,
    pub stale_ages: BTreeMap<QueryKey, u64>,
}

pub fn stale_warning_for_keys(
    keys: &[QueryKey],
    stale_ages: &BTreeMap<QueryKey, u64>,
) -> Option<Warning> {
    let mut stale_count = 0usize;
    let mut max_age_secs = 0u64;
    for key in keys {
        if let Some(&age) = stale_ages.get(key) {
            stale_count += 1;
            if age > max_age_secs {
                max_age_secs = age;
            }
        }
    }
    if stale_count == 0 {
        return None;
    }
    Some(Warning {
        code: "stale-cache".to_string(),
        message: format!(
            "Using stale OSV cache for {stale_count} package(s) (max age {max_age_secs}s)"
        ),
        stale_count,
        max_age_secs,
    })
}

enum FetchError {
    Protocol(String),
    Transport(String),
}

struct OsvClient {
    agent: ureq::Agent,
    base_url: String,
    user_agent: String,
    retry_base_ms: u64,
}

impl OsvClient {
    fn from_env() -> Self {
        let base_url = env::var("ASEPT_OSV_URL")
            .unwrap_or_else(|_| DEFAULT_OSV_URL.to_string())
            .trim_end_matches('/')
            .to_string();
        let retry_base_ms = env::var("ASEPT_OSV_RETRY_MS")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(50);
        let user_agent = format!(
            "asept/{} (+https://github.com/mertakinstd/asept)",
            env!("CARGO_PKG_VERSION")
        );
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .max_idle_connections_per_host(MAX_DETAIL_CONCURRENCY)
            .timeout_global(Some(Duration::from_secs(15)))
            .build()
            .new_agent();
        Self {
            agent,
            base_url,
            user_agent,
            retry_base_ms,
        }
    }
}

pub fn query_dependencies(
    keys: &[QueryKey],
    cache_ttl_hours: u64,
    offline: bool,
) -> Result<OsvResult, AseptError> {
    if keys.is_empty() {
        return Ok(OsvResult::default());
    }

    let cache_dirs = resolve_xdg_dir("ASEPT_CACHE_DIR", "XDG_CACHE_HOME", &[".cache", "asept"])
        .ok()
        .map(|root| (root.join("queries"), root.join("vulns")));
    let cache_dir_refs = cache_dirs.as_ref().map(|(q, v)| (q.as_path(), v.as_path()));
    let now = now_unix_secs();
    let ttl_secs = cache_ttl_hours.saturating_mul(3600);

    let mut cached_l1: HashMap<QueryKey, Layer1Entry> = HashMap::new();
    let mut cached_l2: HashMap<String, AdvisoryDetail> = HashMap::new();
    let mut needs_refresh: Vec<QueryKey> = Vec::new();
    let mut out = OsvResult::default();

    if let Some((queries_dir, vulns_dir)) = cache_dir_refs {
        for key in keys {
            if let Some(l1) = read_layer1(queries_dir, key) {
                let age = now.saturating_sub(l1.fetched_at_unix);
                let is_fresh = age < ttl_secs;
                let all_l2_match = l1.vulns.iter().all(|vref| {
                    get_or_read_l2(vulns_dir, &vref.id, &mut cached_l2).is_some_and(|detail| {
                        osv_modified_matches(&detail.modified, &vref.modified)
                    })
                });
                cached_l1.insert(key.clone(), l1);
                if !offline && is_fresh && all_l2_match {
                    let details = collect_l2(&cached_l1[key], &cached_l2);
                    out.advisories.insert(key.clone(), details);
                    continue;
                }
                if offline {
                    continue;
                }
            }
            needs_refresh.push(key.clone());
        }
        if offline {
            return resolve_from_stale_cache(
                keys,
                &cached_l1,
                vulns_dir,
                &mut cached_l2,
                now,
                ttl_secs,
                None,
            );
        }
    } else if offline {
        return Err(AseptError::OfflineUncached(
            "offline mode requires a cache directory (set ASEPT_CACHE_DIR, XDG_CACHE_HOME, or HOME/USERPROFILE)".to_string(),
        ));
    } else {
        needs_refresh.extend(keys.iter().cloned());
    }

    if needs_refresh.is_empty() {
        return Ok(out);
    }

    let client = OsvClient::from_env();

    match fetch_batch_and_details(&client, &needs_refresh, cache_dir_refs, &mut cached_l2, now) {
        Ok(fetched) => {
            out.advisories.extend(fetched);
            Ok(out)
        }
        Err(FetchError::Protocol(reason)) => Err(AseptError::Io(reason)),
        Err(FetchError::Transport(reason)) => {
            let Some((_, vulns_dir)) = cache_dir_refs else {
                return Err(AseptError::OfflineUncached(format!(
                    "no cache directory available for OSV fallback (upstream fetch failed: {reason})"
                )));
            };
            // Network/HTTP failed after retries: fall back to stale cache for needs_refresh,
            // failing closed with the underlying error context if any package lacks cache.
            let fallback = resolve_from_stale_cache(
                &needs_refresh,
                &cached_l1,
                vulns_dir,
                &mut cached_l2,
                now,
                ttl_secs,
                Some(&reason),
            )?;
            out.advisories.extend(fallback.advisories);
            out.stale_ages.extend(fallback.stale_ages);
            Ok(out)
        }
    }
}

fn fetch_batch_and_details(
    client: &OsvClient,
    keys: &[QueryKey],
    cache_dirs: Option<(&Path, &Path)>,
    cached_l2: &mut HashMap<String, AdvisoryDetail>,
    now: u64,
) -> Result<HashMap<QueryKey, Vec<AdvisoryDetail>>, FetchError> {
    let mut accumulated: HashMap<QueryKey, Vec<Layer1VulnRef>> =
        keys.iter().map(|k| (k.clone(), Vec::new())).collect();
    let mut missing_details: BTreeMap<String, String> = BTreeMap::new();

    // Follow per-query next_page_token across /v1/querybatch rounds until all pages are drained.
    let mut pending: Vec<(QueryKey, Option<String>)> =
        keys.iter().map(|k| (k.clone(), None)).collect();
    let mut pages = 0usize;

    while !pending.is_empty() {
        if pages >= MAX_QUERYBATCH_PAGES {
            return Err(FetchError::Protocol(format!(
                "OSV querybatch exceeded maximum pagination depth ({MAX_QUERYBATCH_PAGES})"
            )));
        }
        pages += 1;
        let mut next_pending: Vec<(QueryKey, Option<String>)> = Vec::new();
        for chunk in pending.chunks(BATCH_CHUNK_SIZE) {
            let queries: Vec<Value> = chunk
                .iter()
                .map(|(k, tok)| k.to_osv_query(tok.as_deref()))
                .collect();
            let payload = serde_json::to_string(&json!({ "queries": queries }))
                .map_err(|e| FetchError::Transport(format!("serialize querybatch: {e}")))?;
            let url = format!("{}/v1/querybatch", client.base_url);
            let resp_text = http_with_retry(client.retry_base_ms, &url, || {
                client
                    .agent
                    .post(&url)
                    .header("User-Agent", &client.user_agent)
                    .header("Content-Type", "application/json")
                    .send(payload.as_bytes())
            })?;
            let resp_val: Value = serde_json::from_str(&resp_text)
                .map_err(|e| FetchError::Transport(format!("parse querybatch: {e}")))?;
            let results = resp_val
                .get("results")
                .and_then(|v| v.as_array())
                .ok_or_else(|| {
                    FetchError::Transport("missing results array in querybatch response".into())
                })?;
            if results.len() != chunk.len() {
                return Err(FetchError::Transport(format!(
                    "querybatch result count {} != query count {}",
                    results.len(),
                    chunk.len()
                )));
            }

            for ((key, _), res) in chunk.iter().zip(results.iter()) {
                let (parsed_vrefs, next_token) = parse_querybatch_result(res)?;
                let vrefs = accumulated.entry(key.clone()).or_default();
                for vref in parsed_vrefs {
                    let l2_hit = cache_dirs
                        .and_then(|(_, vulns_dir)| get_or_read_l2(vulns_dir, &vref.id, cached_l2))
                        .is_some_and(|d| osv_modified_matches(&d.modified, &vref.modified));
                    if !l2_hit {
                        missing_details.insert(vref.id.clone(), vref.modified.clone());
                    }
                    vrefs.push(vref);
                }
                if let Some(tok) = next_token {
                    next_pending.push((key.clone(), Some(tok)));
                }
            }
        }
        pending = next_pending;
    }

    // Fetch and write ALL missing/updated Layer 2 advisory details BEFORE persisting Layer 1.
    let missing_ids: Vec<String> = missing_details.keys().cloned().collect();
    let fetched_details = fetch_missing_details(client, &missing_ids)?;
    let mut failed_l2: HashSet<String> = HashSet::new();
    for (id, detail) in fetched_details {
        if let Some((_, vulns_dir)) = cache_dirs
            && write_layer2(vulns_dir, &detail).is_err()
        {
            failed_l2.insert(id.clone());
        }
        cached_l2.insert(id, detail);
    }

    // Persist Layer 1 only when every referenced Layer 2 advisory is on disk;
    // cache write failures are best-effort so live runs still succeed on read-only cache dirs.
    let mut result = HashMap::new();
    for key in keys {
        let vrefs = accumulated.remove(key).unwrap_or_default();
        let all_l2_persisted = vrefs.iter().all(|v| !failed_l2.contains(&v.id));
        let entry = Layer1Entry {
            fetched_at_unix: now,
            vulns: vrefs,
        };
        if let Some((queries_dir, _)) = cache_dirs
            && all_l2_persisted
        {
            let _ = write_layer1(queries_dir, key, &entry);
        }
        result.insert(key.clone(), collect_l2(&entry, cached_l2));
    }
    Ok(result)
}

fn parse_querybatch_result(
    res: &Value,
) -> Result<(Vec<Layer1VulnRef>, Option<String>), FetchError> {
    let proto = |msg: &str| FetchError::Protocol(format!("OSV querybatch {msg}"));
    let res_obj = res
        .as_object()
        .ok_or_else(|| proto("result entry is not a JSON object"))?;
    let mut vrefs = Vec::new();
    match res_obj.get("vulns") {
        None | Some(Value::Null) => {}
        Some(Value::Array(vulns)) => {
            for v in vulns {
                let v_obj = v
                    .as_object()
                    .ok_or_else(|| proto("vuln entry is not a JSON object"))?;
                let id = v_obj
                    .get("id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| proto("vuln entry missing string id"))?;
                validate_advisory_id(id)?;
                let modified = match v_obj.get("modified") {
                    None | Some(Value::Null) => String::new(),
                    Some(Value::String(s)) => s.clone(),
                    Some(_) => return Err(proto("vuln entry has non-string modified")),
                };
                vrefs.push(Layer1VulnRef {
                    id: id.to_string(),
                    modified,
                });
            }
        }
        Some(_) => return Err(proto("result has non-array vulns")),
    }
    let next_token = match res_obj.get("next_page_token") {
        None | Some(Value::Null) => None,
        Some(Value::String(tok)) if tok.is_empty() => None,
        Some(Value::String(tok)) => Some(tok.clone()),
        Some(_) => return Err(proto("result has non-string next_page_token")),
    };
    Ok((vrefs, next_token))
}

fn fetch_one_detail(client: &OsvClient, id: &str) -> Result<(String, AdvisoryDetail), FetchError> {
    let url = format!("{}/v1/vulns/{id}", client.base_url);
    let resp_text = http_with_retry(client.retry_base_ms, &url, || {
        client
            .agent
            .get(&url)
            .header("User-Agent", &client.user_agent)
            .call()
    })?;
    let raw: Value = serde_json::from_str(&resp_text)
        .map_err(|e| FetchError::Transport(format!("parse vuln {id}: {e}")))?;
    Ok((id.to_string(), parse_advisory_detail(id, &raw)?))
}

fn fetch_missing_details(
    client: &OsvClient,
    ids: &[String],
) -> Result<Vec<(String, AdvisoryDetail)>, FetchError> {
    match ids {
        [] => return Ok(Vec::new()),
        [only] => return Ok(vec![fetch_one_detail(client, only)?]),
        _ => {}
    }

    let extra_workers = ids.len().min(MAX_DETAIL_CONCURRENCY).saturating_sub(1);
    let next_idx = AtomicUsize::new(0);
    let results: Mutex<Vec<Result<(String, AdvisoryDetail), FetchError>>> =
        Mutex::new(Vec::with_capacity(ids.len()));

    let run_worker = || loop {
        let idx = next_idx.fetch_add(1, Ordering::Relaxed);
        if idx >= ids.len() {
            break;
        }
        let item = fetch_one_detail(client, &ids[idx]);
        let failed = item.is_err();
        results.lock().unwrap_or_else(|e| e.into_inner()).push(item);
        if failed {
            next_idx.store(ids.len(), Ordering::Relaxed);
            break;
        }
    };

    thread::scope(|scope| {
        for _ in 0..extra_workers {
            if thread::Builder::new()
                .stack_size(DETAIL_THREAD_STACK_BYTES)
                .spawn_scoped(scope, run_worker)
                .is_err()
            {
                break;
            }
        }
        run_worker();
    });

    let mut fetched = Vec::with_capacity(ids.len());
    let mut first_err: Option<FetchError> = None;
    for res in results.into_inner().unwrap_or_else(|e| e.into_inner()) {
        match res {
            Ok(pair) => fetched.push(pair),
            Err(err) => match (&first_err, &err) {
                (None, _) | (Some(FetchError::Transport(_)), FetchError::Protocol(_)) => {
                    first_err = Some(err);
                }
                _ => {}
            },
        }
    }
    if let Some(err) = first_err {
        return Err(err);
    }
    fetched.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(fetched)
}

fn osv_modified_matches(a: &str, b: &str) -> bool {
    normalize_osv_timestamp(a) == normalize_osv_timestamp(b)
}

fn normalize_osv_timestamp(ts: &str) -> (&str, &str) {
    // Live OSV /v1/querybatch truncates `modified` to microseconds (6 digits) while
    // /v1/vulns/{id} returns nanoseconds (9 digits). Normalize UTC RFC 3339 timestamps
    // to microsecond precision with trailing fractional zeros trimmed.
    if ts.len() >= 20 && ts.ends_with('Z') && ts.is_ascii() {
        let body = &ts[..ts.len() - 1];
        let bytes = body.as_bytes();
        let valid_prefix = bytes[4] == b'-'
            && bytes[7] == b'-'
            && bytes[10] == b'T'
            && bytes[13] == b':'
            && bytes[16] == b':';
        if valid_prefix {
            if body.len() == 19 {
                return (body, "");
            }
            if bytes[19] == b'.' && body[20..].bytes().all(|b| b.is_ascii_digit()) {
                let frac = &body[20..body.len().min(26)];
                return (&body[..19], frac.trim_end_matches('0'));
            }
        }
    }
    (ts, "")
}

fn validate_advisory_id(id: &str) -> Result<(), FetchError> {
    if id.is_empty()
        || id.contains("..")
        || id
            .bytes()
            .any(|b| matches!(b, b'/' | b'\\' | b'?' | b'#' | b'%' | b' ') || b < 0x20 || b == 0x7f)
    {
        return Err(FetchError::Protocol(format!(
            "invalid OSV advisory id: {id:?}"
        )));
    }
    Ok(())
}

fn resolve_from_stale_cache(
    keys: &[QueryKey],
    cached_l1: &HashMap<QueryKey, Layer1Entry>,
    vulns_dir: &Path,
    cached_l2: &mut HashMap<String, AdvisoryDetail>,
    now: u64,
    ttl_secs: u64,
    fetch_err: Option<&str>,
) -> Result<OsvResult, AseptError> {
    let mut out = OsvResult::default();

    let err_suffix = fetch_err
        .map(|e| format!(" (upstream fetch failed: {e})"))
        .unwrap_or_default();

    for key in keys {
        let Some(l1) = cached_l1.get(key) else {
            return Err(AseptError::OfflineUncached(format!(
                "no cached OSV data for {} ({}){err_suffix}",
                key.name,
                key.ecosystem.as_str()
            )));
        };

        let mut details = Vec::new();
        let mut has_stale_l2 = false;
        for vref in &l1.vulns {
            let Some(detail) = get_or_read_l2(vulns_dir, &vref.id, cached_l2) else {
                return Err(AseptError::OfflineUncached(format!(
                    "missing cached OSV advisory detail for {}{err_suffix}",
                    vref.id
                )));
            };
            if !osv_modified_matches(&detail.modified, &vref.modified) {
                has_stale_l2 = true;
            }
            details.push(detail);
        }

        let age = now.saturating_sub(l1.fetched_at_unix);
        if age >= ttl_secs || has_stale_l2 {
            out.stale_ages.insert(key.clone(), age);
        }
        out.advisories.insert(key.clone(), details);
    }

    Ok(out)
}

fn collect_l2(
    l1: &Layer1Entry,
    cached_l2: &HashMap<String, AdvisoryDetail>,
) -> Vec<AdvisoryDetail> {
    l1.vulns
        .iter()
        .filter_map(|v| cached_l2.get(&v.id).cloned())
        .collect()
}

fn http_with_retry<F>(retry_base_ms: u64, url: &str, mut send_fn: F) -> Result<String, FetchError>
where
    F: FnMut() -> Result<ureq::http::Response<ureq::Body>, ureq::Error>,
{
    let mut attempt = 1usize;
    loop {
        match send_fn() {
            Ok(r) => {
                let status = r.status().as_u16();
                if (200..300).contains(&status) {
                    return r
                        .into_body()
                        .read_to_string()
                        .map_err(|e| FetchError::Transport(format!("read response: {e}")));
                }
                if (status == 429 || status >= 500) && attempt < MAX_RETRY_ATTEMPTS {
                    sleep_backoff(retry_base_ms, attempt);
                    attempt += 1;
                    continue;
                }
                if (400..500).contains(&status) && status != 429 {
                    return Err(FetchError::Protocol(format!("HTTP {status} from {url}")));
                }
                return Err(FetchError::Transport(format!("HTTP {status} from {url}")));
            }
            Err(e) => {
                if attempt < MAX_RETRY_ATTEMPTS {
                    sleep_backoff(retry_base_ms, attempt);
                    attempt += 1;
                    continue;
                }
                return Err(FetchError::Transport(format!("request {url} failed: {e}")));
            }
        }
    }
}

fn sleep_backoff(base_ms: u64, attempt: usize) {
    let shift = u32::try_from(attempt.saturating_sub(1)).unwrap_or(0);
    let delay = base_ms.saturating_mul(1u64 << shift);
    thread::sleep(Duration::from_millis(delay));
}

fn parse_advisory_detail(id: &str, raw: &Value) -> Result<AdvisoryDetail, FetchError> {
    if !raw.is_object() {
        return Err(FetchError::Protocol(format!(
            "OSV detail for {id} is not a JSON object"
        )));
    }
    Ok(AdvisoryDetail {
        id: id.to_string(),
        modified: raw
            .get("modified")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        summary: raw
            .get("summary")
            .and_then(Value::as_str)
            .or_else(|| raw.get("details").and_then(Value::as_str))
            .unwrap_or(id)
            .lines()
            .next()
            .unwrap_or(id)
            .to_string(),
        severity: extract_severity(raw),
        fixed_version: extract_fixed_version(raw),
        url: extract_advisory_url(id, raw),
    })
}

fn extract_advisory_url(id: &str, raw: &Value) -> String {
    if let Some(arr) = raw.get("references").and_then(Value::as_array) {
        for preferred_type in ["ADVISORY", "WEB"] {
            if let Some(u) = arr.iter().find_map(|item| {
                let ty = item.get("type")?.as_str()?;
                ty.eq_ignore_ascii_case(preferred_type)
                    .then(|| item.get("url")?.as_str())
                    .flatten()
            }) {
                return u.to_string();
            }
        }
        if let Some(u) = arr.iter().find_map(|item| item.get("url")?.as_str()) {
            return u.to_string();
        }
    }
    format!("https://osv.dev/vulnerability/{id}")
}

fn extract_severity(raw: &Value) -> Severity {
    if let Some(sev_str) = raw
        .get("database_specific")
        .and_then(|d| d.get("severity"))
        .and_then(|s| s.as_str())
        && let Some(sev) = parse_severity_label(sev_str)
    {
        return sev;
    }

    // Check RustSec / OSV informational field across both affected[*] and top-level objects.
    if let Some(sev) = extract_informational_severity(raw) {
        return sev;
    }

    if let Some(arr) = raw.get("severity").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(score_str) = item.get("score").and_then(|s| s.as_str()) {
                if let Ok(num) = score_str.parse::<f64>() {
                    return score_to_severity(num);
                }
                if let Some(sev) = score_cvss_vector(score_str) {
                    return sev;
                }
            }
        }
    }

    Severity::Medium
}

fn extract_informational_severity(raw: &Value) -> Option<Severity> {
    let mut best: Option<Severity> = None;
    let affected = raw
        .get("affected")
        .and_then(|a| a.as_array())
        .into_iter()
        .flatten();
    for obj in std::iter::once(raw).chain(affected) {
        for container in ["database_specific", "ecosystem_specific"] {
            if let Some(info) = obj
                .get(container)
                .and_then(|c| c.get("informational"))
                .and_then(|s| s.as_str())
            {
                let sev = match info.to_ascii_lowercase().as_str() {
                    "unsound" => Severity::High,
                    _ => Severity::Medium,
                };
                best = Some(best.map_or(sev, |prev| prev.max(sev)));
            }
        }
    }
    best
}

fn parse_severity_label(s: &str) -> Option<Severity> {
    match s.trim().to_ascii_uppercase().as_str() {
        "CRITICAL" => Some(Severity::Critical),
        "HIGH" => Some(Severity::High),
        "MODERATE" | "MEDIUM" => Some(Severity::Medium),
        "LOW" => Some(Severity::Low),
        "INFO" | "INFORMATIONAL" => Some(Severity::Info),
        _ => None,
    }
}

fn score_to_severity(score: f64) -> Severity {
    if score >= 9.0 {
        Severity::Critical
    } else if score >= 7.0 {
        Severity::High
    } else if score >= 4.0 {
        Severity::Medium
    } else if score > 0.0 {
        Severity::Low
    } else {
        Severity::Info
    }
}

fn score_cvss_vector(vector: &str) -> Option<Severity> {
    if vector.starts_with("CVSS:3.0/") || vector.starts_with("CVSS:3.1/") {
        return cvss_v3_base_score(vector).map(score_to_severity);
    }
    if vector.starts_with("CVSS:4.0/") {
        return cvss_v4_severity(vector);
    }
    None
}

fn parse_cvss_metrics(vector: &str) -> HashMap<&str, &str> {
    vector
        .split('/')
        .skip(1)
        .filter_map(|part| part.split_once(':'))
        .collect()
}

fn cvss_v3_base_score(vector: &str) -> Option<f64> {
    let metrics = parse_cvss_metrics(vector);

    let av = match *metrics.get("AV")? {
        "N" => 0.85,
        "A" => 0.62,
        "L" => 0.55,
        "P" => 0.20,
        _ => return None,
    };
    let ac = match *metrics.get("AC")? {
        "L" => 0.77,
        "H" => 0.44,
        _ => return None,
    };
    let scope_changed = match *metrics.get("S")? {
        "U" => false,
        "C" => true,
        _ => return None,
    };
    let pr = match (*metrics.get("PR")?, scope_changed) {
        ("N", _) => 0.85,
        ("L", false) => 0.62,
        ("L", true) => 0.68,
        ("H", false) => 0.27,
        ("H", true) => 0.50,
        _ => return None,
    };
    let ui = match *metrics.get("UI")? {
        "N" => 0.85,
        "R" => 0.62,
        _ => return None,
    };
    let cia_val = |k: &str| -> Option<f64> {
        match *metrics.get(k)? {
            "H" => Some(0.56),
            "L" => Some(0.22),
            "N" => Some(0.0),
            _ => None,
        }
    };
    let iss = 1.0 - ((1.0 - cia_val("C")?) * (1.0 - cia_val("I")?) * (1.0 - cia_val("A")?));
    if iss <= 0.0 {
        return Some(0.0);
    }
    let impact = if scope_changed {
        7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powf(15.0)
    } else {
        6.42 * iss
    };
    if impact <= 0.0 {
        return Some(0.0);
    }
    let exploitability = 8.22 * av * ac * pr * ui;
    let raw = if scope_changed {
        (1.08 * (impact + exploitability)).min(10.0)
    } else {
        (impact + exploitability).min(10.0)
    };
    Some(cvss_roundup(raw))
}

fn cvss_roundup(x: f64) -> f64 {
    let int_input = (x * 100_000.0).round() as i64;
    if int_input % 10_000 == 0 {
        (int_input as f64) / 100_000.0
    } else {
        (((int_input / 10_000) + 1) as f64) / 10.0
    }
}

fn cvss_v4_severity(vector: &str) -> Option<Severity> {
    let metrics = parse_cvss_metrics(vector);
    let get = |k, def| metrics.get(k).copied().unwrap_or(def);
    let impacts = [
        *metrics.get("VC")?,
        *metrics.get("VI")?,
        *metrics.get("VA")?,
        get("SC", "N"),
        get("SI", "N"),
        get("SA", "N"),
    ];
    let high_count = impacts.iter().filter(|&&m| m == "H").count();
    let low_count = impacts.iter().filter(|&&m| m == "L").count();
    if high_count == 0 && low_count == 0 {
        return Some(Severity::Info);
    }

    let (av, ac, pr, ui) = (
        get("AV", "L"),
        get("AC", "H"),
        get("PR", "H"),
        get("UI", "A"),
    );
    let easy_net = av == "N" && ac == "L" && pr == "N" && ui == "N";
    if high_count >= 2 && easy_net {
        Some(Severity::Critical)
    } else if high_count >= 1 {
        Some(if av == "P" && high_count == 1 {
            Severity::Medium
        } else {
            Severity::High
        })
    } else if easy_net && low_count >= 2 {
        Some(Severity::Medium)
    } else {
        Some(Severity::Low)
    }
}

fn extract_fixed_version(raw: &Value) -> Option<String> {
    raw.get("affected")?
        .as_array()?
        .iter()
        .filter_map(|a| a.get("ranges")?.as_array())
        .flatten()
        .filter_map(|r| r.get("events")?.as_array())
        .flatten()
        .find_map(|ev| ev.get("fixed")?.as_str().map(String::from))
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn encode_cache_id(id: &str) -> String {
    let mut out = String::with_capacity(id.len());
    for b in id.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-') {
            out.push(b as char);
        } else {
            let _ = write!(&mut out, "_{b:02x}");
        }
    }
    out
}

fn read_layer1(queries_dir: &Path, key: &QueryKey) -> Option<Layer1Entry> {
    let path = queries_dir.join(key.cache_filename());
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

fn write_layer1(queries_dir: &Path, key: &QueryKey, entry: &Layer1Entry) -> Result<(), AseptError> {
    let path = queries_dir.join(key.cache_filename());
    let data = serde_json::to_vec(entry).map_err(|e| AseptError::Io(format!("encode l1: {e}")))?;
    atomic_write_cache(&path, &data)
}

fn get_or_read_l2(
    vulns_dir: &Path,
    id: &str,
    memo: &mut HashMap<String, AdvisoryDetail>,
) -> Option<AdvisoryDetail> {
    if let Some(d) = memo.get(id) {
        return Some(d.clone());
    }
    let path = vulns_dir.join(format!("{}.json", encode_cache_id(id)));
    let raw = fs::read_to_string(path).ok()?;
    let detail: AdvisoryDetail = serde_json::from_str(&raw).ok()?;
    memo.insert(id.to_string(), detail.clone());
    Some(detail)
}

fn write_layer2(vulns_dir: &Path, detail: &AdvisoryDetail) -> Result<(), AseptError> {
    let path = vulns_dir.join(format!("{}.json", encode_cache_id(&detail.id)));
    let data = serde_json::to_vec(detail).map_err(|e| AseptError::Io(format!("encode l2: {e}")))?;
    atomic_write_cache(&path, &data)
}

fn sha256_hex(input: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut msg = input.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut hex = String::with_capacity(64);
    for word in h {
        let _ = write!(&mut hex, "{word:08x}");
    }
    hex
}
