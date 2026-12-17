use crate::ir::{CheckReport, FindingStatus, SealReport};
use std::io::{self, Write};

pub fn render_report<W1: Write, W2: Write>(
    report: &CheckReport,
    json: bool,
    stdout: &mut W1,
    stderr: &mut W2,
) -> io::Result<()> {
    let multi_repo = report.repos.len() > 1;
    for repo in &report.repos {
        for warn in &repo.warnings {
            if multi_repo {
                writeln!(
                    stderr,
                    "asept: warning [{}] ({}): {}",
                    warn.code, repo.root, warn.message
                )?;
            } else {
                writeln!(stderr, "asept: warning [{}]: {}", warn.code, warn.message)?;
            }
        }
    }

    if json {
        let serialized = serde_json::to_string_pretty(report).map_err(io::Error::other)?;
        writeln!(stdout, "{serialized}")?;
        return Ok(());
    }

    let total_findings: usize = report.repos.iter().map(|r| r.findings.len()).sum();
    if total_findings == 0 {
        return Ok(());
    }

    for repo in &report.repos {
        if repo.findings.is_empty() {
            continue;
        }
        if report.repos.len() > 1 {
            writeln!(stdout, "repo: {}", repo.root)?;
        }
        for f in &repo.findings {
            let ver = f.version.as_deref().unwrap_or("-");
            let suffix = match f.status {
                FindingStatus::ExpiredWaiver | FindingStatus::Waived => {
                    let verb = if f.status == FindingStatus::ExpiredWaiver {
                        "waiver expired"
                    } else {
                        "waived until"
                    };
                    format!(
                        " ({verb} {}: {})",
                        f.waiver_expires.as_deref().unwrap_or("-"),
                        f.waiver_reason.as_deref().unwrap_or("")
                    )
                }
                FindingStatus::Blocking | FindingStatus::Ratcheted | FindingStatus::Observe => {
                    String::new()
                }
            };
            writeln!(
                stdout,
                "[{}] {} {} {}@{} ({}) [{}]: {}{}",
                f.status.as_str(),
                f.rule.as_str(),
                f.severity.as_str(),
                f.package,
                ver,
                f.scope.as_str(),
                f.advisory,
                f.summary,
                suffix
            )?;
        }
    }
    Ok(())
}

pub fn render_seal_report<W1: Write, W2: Write>(
    report: &SealReport,
    stdout: &mut W1,
    stderr: &mut W2,
) -> io::Result<()> {
    for warn in &report.warnings {
        writeln!(stderr, "asept: warning [{}]: {}", warn.code, warn.message)?;
    }
    if report.shadowed_by_local {
        writeln!(
            stderr,
            "asept: warning: {}/.asept-ratchet.json takes precedence over central ratchet; re-run with --local to update it",
            report.repo_root
        )?;
    }
    if report.skipped_expired_waivers > 0 {
        writeln!(
            stderr,
            "asept: warning: skipped {} expired waiver(s); expired waivers are not sealed and continue to block until renewed or resolved",
            report.skipped_expired_waivers
        )?;
    }
    if report.dropped_count > 0 {
        writeln!(
            stdout,
            "sealed {} finding(s) -> {} (dropped {} resolved)",
            report.sealed_count, report.ratchet_path, report.dropped_count
        )?;
    } else {
        writeln!(
            stdout,
            "sealed {} finding(s) -> {}",
            report.sealed_count, report.ratchet_path
        )?;
    }
    Ok(())
}
