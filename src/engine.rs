use crate::discover::{discover_fleet_repos, discover_repo_surface, resolve_repo_root};
use crate::ir::{
    AseptError, CheckReport, Ecosystem, Finding, FindingStatus, Fingerprint, RepoReport, RuleId,
    Scope, SealReport, Severity, UtcDate,
};
use crate::osv::{AdvisoryDetail, OsvResult, QueryKey, query_dependencies, stale_warning_for_keys};
use crate::parsers::{ParsedSurface, parse_surface};
use crate::policy::{GlobalPolicy, Policy, PolicyMode, WaiverTarget, WaiverVerdict, today_utc};
use crate::ratchet::{CentralRatchetCache, RatchetSet};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct CheckOptions {
    pub target: PathBuf,
    pub staged: bool,
    pub fleet: bool,
    pub offline: bool,
}

#[derive(Debug, Clone)]
pub struct SealOptions {
    pub target: PathBuf,
    pub local: bool,
}

struct PreparedRepo {
    root: PathBuf,
    policy: Policy,
    ratchet: RatchetSet,
    parsed: ParsedSurface,
    unique_keys: Vec<QueryKey>,
}

struct EvalCtx<'a> {
    policy: &'a Policy,
    mode: PolicyMode,
    ratchet: &'a RatchetSet,
    today: UtcDate,
}

struct RawFinding {
    rule: RuleId,
    ecosystem: Ecosystem,
    package: String,
    version: Option<String>,
    scope: Scope,
    manifest_path: String,
    advisory: String,
    raw_severity: Severity,
    summary: String,
    fixed_version: Option<String>,
    url: Option<String>,
}

pub fn run_check(opts: &CheckOptions) -> Result<CheckReport, AseptError> {
    let today = today_utc()?;
    let global = GlobalPolicy::load()?;
    let repo_entries = if opts.fleet {
        discover_fleet_repos(&opts.target, &global)?
    } else {
        let root = resolve_repo_root(&opts.target)?;
        let policy = global.resolve_for_repo(&root)?;
        vec![(root, policy)]
    };

    let mut central_ratchet = CentralRatchetCache::default();
    let mut prepared = Vec::with_capacity(repo_entries.len());
    let mut ttl_groups: BTreeMap<u64, BTreeSet<QueryKey>> = BTreeMap::new();

    for (root, policy) in repo_entries {
        let surface = discover_repo_surface(&root, opts.staged)?;
        let ratchet = if opts.staged
            && surface.files.is_empty()
            && surface.tracked_paths.is_empty()
            && surface.unreadable_paths.is_empty()
        {
            RatchetSet::default()
        } else {
            central_ratchet.load_for_repo(&root)?
        };
        let parsed = parse_surface(
            &surface.files,
            &surface.tracked_paths,
            &surface.scope_only_paths,
            &surface.unreadable_paths,
        );
        let unique_keys = unique_query_keys(&parsed);
        ttl_groups
            .entry(policy.cache_ttl_hours)
            .or_default()
            .extend(unique_keys.iter().cloned());
        prepared.push(PreparedRepo {
            root,
            policy,
            ratchet,
            parsed,
            unique_keys,
        });
    }

    let mut osv_by_ttl: HashMap<u64, OsvResult> = HashMap::with_capacity(ttl_groups.len());
    for (ttl_hours, key_set) in ttl_groups {
        let keys: Vec<QueryKey> = key_set.into_iter().collect();
        let res = query_dependencies(&keys, ttl_hours, opts.offline)?;
        osv_by_ttl.insert(ttl_hours, res);
    }

    let empty_osv = OsvResult::default();
    let mut repos = Vec::with_capacity(prepared.len());
    for item in prepared {
        let osv_res = osv_by_ttl
            .get(&item.policy.cache_ttl_hours)
            .unwrap_or(&empty_osv);
        let ctx = EvalCtx {
            policy: &item.policy,
            mode: item.policy.mode,
            ratchet: &item.ratchet,
            today,
        };
        let findings = evaluate_findings(&item.parsed, &osv_res.advisories, &ctx);
        let warnings = stale_warning_for_keys(&item.unique_keys, &osv_res.stale_ages)
            .into_iter()
            .collect();

        repos.push(RepoReport {
            root: item.root.to_string_lossy().into_owned(),
            deps_scanned: item.parsed.deps.len(),
            findings,
            warnings,
        });
    }

    Ok(CheckReport { schema: 1, repos })
}

pub fn run_seal(opts: &SealOptions) -> Result<SealReport, AseptError> {
    let today = today_utc()?;
    let repo_root = resolve_repo_root(&opts.target)?;
    let surface = discover_repo_surface(&repo_root, false)?;
    let policy = Policy::load_for_repo(&repo_root)?;
    let parsed = parse_surface(
        &surface.files,
        &surface.tracked_paths,
        &surface.scope_only_paths,
        &surface.unreadable_paths,
    );
    let unique_keys = unique_query_keys(&parsed);

    let osv_res = query_dependencies(&unique_keys, policy.cache_ttl_hours, false)?;
    let empty_ratchet = RatchetSet::default();
    let ctx = EvalCtx {
        policy: &policy,
        mode: PolicyMode::Block,
        ratchet: &empty_ratchet,
        today,
    };
    let findings = evaluate_findings(&parsed, &osv_res.advisories, &ctx);

    let mut to_seal = BTreeSet::new();
    let mut skipped_expired_waivers = 0usize;
    for f in findings {
        match f.status {
            FindingStatus::Blocking => {
                to_seal.insert(f.fingerprint.as_str().to_string());
            }
            FindingStatus::ExpiredWaiver => {
                skipped_expired_waivers += 1;
            }
            FindingStatus::Waived | FindingStatus::Ratcheted | FindingStatus::Observe => {}
        }
    }

    let outcome = RatchetSet::seal_repo(&repo_root, to_seal, opts.local)?;
    let warnings = stale_warning_for_keys(&unique_keys, &osv_res.stale_ages)
        .into_iter()
        .collect();

    Ok(SealReport {
        repo_root: repo_root.to_string_lossy().into_owned(),
        ratchet_path: outcome.ratchet_path.to_string_lossy().into_owned(),
        sealed_count: outcome.sealed_count,
        dropped_count: outcome.dropped_count,
        shadowed_by_local: outcome.shadowed_by_local,
        skipped_expired_waivers,
        warnings,
    })
}

fn evaluate_findings(
    parsed: &ParsedSurface,
    advisories_map: &HashMap<QueryKey, Vec<AdvisoryDetail>>,
    ctx: &EvalCtx<'_>,
) -> Vec<Finding> {
    let mut findings = Vec::new();

    for dep in &parsed.deps {
        let key = QueryKey::from_dep(dep);
        if let Some(advisories) = advisories_map.get(&key) {
            for adv in advisories {
                findings.push(build_finding(
                    ctx,
                    RawFinding {
                        rule: RuleId::D01,
                        ecosystem: dep.ecosystem,
                        package: dep.name.clone(),
                        version: dep.version.clone().or_else(|| dep.commit.clone()),
                        scope: dep.scope,
                        manifest_path: dep.manifest_path.clone(),
                        advisory: adv.id.clone(),
                        raw_severity: adv.severity,
                        summary: adv.summary.clone(),
                        fixed_version: adv.fixed_version.clone(),
                        url: Some(adv.url.clone()),
                    },
                ));
            }
        }
    }

    for local in &parsed.local_findings {
        findings.push(build_finding(
            ctx,
            RawFinding {
                rule: local.rule,
                ecosystem: local.ecosystem,
                package: local.package.clone(),
                version: local.version.clone(),
                scope: local.scope,
                manifest_path: local.manifest_path.clone(),
                advisory: local.advisory.clone(),
                raw_severity: local.severity,
                summary: local.summary.clone(),
                fixed_version: None,
                url: None,
            },
        ));
    }

    findings.sort_by(|a, b| {
        a.status
            .cmp(&b.status)
            .then_with(|| b.severity.cmp(&a.severity))
            .then_with(|| a.rule.cmp(&b.rule))
            .then_with(|| a.ecosystem.cmp(&b.ecosystem))
            .then_with(|| a.package.cmp(&b.package))
            .then_with(|| a.advisory.cmp(&b.advisory))
            .then_with(|| a.manifest_path.cmp(&b.manifest_path))
            .then_with(|| a.scope.cmp(&b.scope))
    });

    let mut seen_fps = BTreeSet::new();
    findings.retain(|f| seen_fps.insert(f.fingerprint.clone()));

    findings
}

fn unique_query_keys(parsed: &ParsedSurface) -> Vec<QueryKey> {
    parsed
        .deps
        .iter()
        .map(QueryKey::from_dep)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn build_finding(ctx: &EvalCtx<'_>, raw: RawFinding) -> Finding {
    let (severity, default_blocking) = match (raw.rule, raw.scope) {
        (RuleId::D01, Scope::Dev | Scope::Build) => {
            let eff = raw.raw_severity.downgrade_one();
            (eff, eff >= Severity::High)
        }
        _ => (raw.raw_severity, raw.raw_severity >= Severity::Medium),
    };
    let fingerprint = Fingerprint::new(
        raw.rule,
        raw.ecosystem,
        &raw.package,
        &raw.advisory,
        raw.scope,
    );
    let target = WaiverTarget {
        fingerprint: &fingerprint,
        rule: raw.rule,
        ecosystem: raw.ecosystem,
        package: &raw.package,
        advisory: &raw.advisory,
        scope: raw.scope,
    };
    let (status, waiver_reason, waiver_expires) =
        match ctx.policy.evaluate_waiver(&target, ctx.today) {
            WaiverVerdict::Active { reason, expires } => (
                FindingStatus::Waived,
                Some(reason),
                Some(expires.to_string()),
            ),
            WaiverVerdict::Expired { reason, expires } => (
                FindingStatus::ExpiredWaiver,
                Some(reason),
                Some(expires.to_string()),
            ),
            WaiverVerdict::None => {
                let status = if !default_blocking || ctx.mode == PolicyMode::Observe {
                    FindingStatus::Observe
                } else if ctx.mode == PolicyMode::Ratchet && ctx.ratchet.contains(&fingerprint) {
                    FindingStatus::Ratcheted
                } else {
                    FindingStatus::Blocking
                };
                (status, None, None)
            }
        };
    Finding {
        rule: raw.rule,
        ecosystem: raw.ecosystem,
        package: raw.package,
        version: raw.version,
        scope: raw.scope,
        manifest_path: raw.manifest_path,
        advisory: raw.advisory,
        raw_severity: raw.raw_severity,
        severity,
        status,
        fingerprint,
        summary: raw.summary,
        fixed_version: raw.fixed_version,
        url: raw.url,
        waiver_reason,
        waiver_expires,
    }
}
