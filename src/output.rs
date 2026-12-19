use crate::ir::{
    CheckReport, Ecosystem, Finding, FindingStatus, RuleId, Scope, SealReport, Warning,
};
use std::cmp::Ordering;
use std::collections::HashMap;
use std::io::{self, Write};

const SUMMARY_MAX_CHARS: usize = 120;
const WORD_BACKOFF_CHARS: usize = 24;
const MAX_GROUP_ADVISORY_IDS: usize = 3;

type D01GroupKey<'a> = (Ecosystem, &'a str, &'a str, Option<&'a str>, Scope);

enum ActionItem<'a> {
    Single(&'a Finding),
    D01Group(Vec<&'a Finding>),
}

pub fn render_report<W1: Write, W2: Write>(
    report: &CheckReport,
    json: bool,
    all: bool,
    stdout: &mut W1,
    stderr: &mut W2,
) -> io::Result<()> {
    let multi_repo = report.repos.len() > 1;
    for repo in &report.repos {
        let root = multi_repo.then_some(repo.root.as_str());
        write_warnings(stderr, &repo.warnings, root)?;
    }

    if json {
        let serialized = serde_json::to_string(report).map_err(io::Error::other)?;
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
        if multi_repo {
            writeln!(stdout, "repo: {}", normalize_whitespace(&repo.root))?;
        }
        if all {
            for f in &repo.findings {
                write_single_finding(stdout, f)?;
            }
        } else {
            render_repo_default(stdout, &repo.findings)?;
        }
    }
    Ok(())
}

fn render_repo_default<W: Write>(stdout: &mut W, findings: &[Finding]) -> io::Result<()> {
    let mut items: Vec<ActionItem<'_>> = Vec::new();
    let mut d01_groups: HashMap<D01GroupKey<'_>, usize> = HashMap::new();
    let (mut ratcheted, mut waived, mut observe) = (0usize, 0usize, 0usize);

    for f in findings {
        match f.status {
            FindingStatus::Ratcheted => ratcheted += 1,
            FindingStatus::Waived => waived += 1,
            FindingStatus::Observe => observe += 1,
            FindingStatus::ExpiredWaiver => items.push(ActionItem::Single(f)),
            FindingStatus::Blocking => {
                if f.rule == RuleId::D01 {
                    let key: D01GroupKey<'_> = (
                        f.ecosystem,
                        f.manifest_path.as_str(),
                        f.package.as_str(),
                        f.version.as_deref(),
                        f.scope,
                    );
                    if let Some(&idx) = d01_groups.get(&key) {
                        if let Some(ActionItem::D01Group(group)) = items.get_mut(idx) {
                            group.push(f);
                        }
                    } else {
                        d01_groups.insert(key, items.len());
                        items.push(ActionItem::D01Group(vec![f]));
                    }
                } else {
                    items.push(ActionItem::Single(f));
                }
            }
        }
    }

    for item in items {
        match item {
            ActionItem::Single(f) => write_single_finding(stdout, f)?,
            ActionItem::D01Group(group) => match group.as_slice() {
                [] => {}
                [only] => write_single_finding(stdout, only)?,
                many => write_grouped_d01(stdout, many)?,
            },
        }
    }

    let mut summary_parts: Vec<String> = Vec::new();
    if ratcheted > 0 {
        summary_parts.push(format!("{ratcheted} ratcheted"));
    }
    if waived > 0 {
        summary_parts.push(format!("{waived} waived"));
    }
    if observe > 0 {
        summary_parts.push(format!("{observe} observe"));
    }
    if !summary_parts.is_empty() {
        writeln!(
            stdout,
            "# +{} (run with --all to list)",
            summary_parts.join(", ")
        )?;
    }

    Ok(())
}

fn normalized_fixed_version(f: &Finding) -> Option<String> {
    f.fixed_version
        .as_deref()
        .map(normalize_whitespace)
        .filter(|v| !v.is_empty())
}

fn write_single_finding<W: Write>(stdout: &mut W, f: &Finding) -> io::Result<()> {
    let package = normalize_whitespace(&f.package);
    let ver = f
        .version
        .as_deref()
        .map(normalize_whitespace)
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "-".to_string());
    let manifest_path = normalize_whitespace(&f.manifest_path);
    let advisory = normalize_whitespace(&f.advisory);
    let fix_part = match normalized_fixed_version(f) {
        Some(v) => format!(" (fix: {v})"),
        None => String::new(),
    };
    let summary = summarize_inline(&f.summary, SUMMARY_MAX_CHARS);
    let waiver_suffix = match f.status {
        FindingStatus::ExpiredWaiver => format!(
            " (waiver expired {}: {})",
            normalize_whitespace(f.waiver_expires.as_deref().unwrap_or("-")),
            normalize_whitespace(f.waiver_reason.as_deref().unwrap_or(""))
        ),
        FindingStatus::Waived => format!(
            " (waived until {}: {})",
            normalize_whitespace(f.waiver_expires.as_deref().unwrap_or("-")),
            normalize_whitespace(f.waiver_reason.as_deref().unwrap_or(""))
        ),
        FindingStatus::Blocking | FindingStatus::Ratcheted | FindingStatus::Observe => {
            String::new()
        }
    };
    writeln!(
        stdout,
        "[{}] {} {} {}@{} ({}) in {} [{}]{}: {}{}",
        f.status.as_str(),
        f.rule.as_str(),
        f.severity.as_str(),
        package,
        ver,
        f.scope.as_str(),
        manifest_path,
        advisory,
        fix_part,
        summary,
        waiver_suffix
    )
}

fn write_grouped_d01<W: Write>(stdout: &mut W, group: &[&Finding]) -> io::Result<()> {
    let Some(first) = group.first() else {
        return Ok(());
    };
    let package = normalize_whitespace(&first.package);
    let ver = first
        .version
        .as_deref()
        .map(normalize_whitespace)
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "-".to_string());
    let manifest_path = normalize_whitespace(&first.manifest_path);
    let max_severity = group
        .iter()
        .fold(first.severity, |acc, f| acc.max(f.severity));

    let mut ids: Vec<String> = group
        .iter()
        .take(MAX_GROUP_ADVISORY_IDS)
        .map(|f| normalize_whitespace(&f.advisory))
        .collect();
    let overflow = group.len().saturating_sub(MAX_GROUP_ADVISORY_IDS);
    if overflow > 0 {
        ids.push(format!("+{overflow}"));
    }

    let mut max_fix: Option<String> = None;
    let mut unfixed = 0usize;
    for f in group {
        match normalized_fixed_version(f) {
            Some(v) => {
                if max_fix
                    .as_deref()
                    .is_none_or(|cur| compare_versions(&v, cur) == Ordering::Greater)
                {
                    max_fix = Some(v);
                }
            }
            None => unfixed += 1,
        }
    }
    let group_fix_part = match (max_fix, unfixed) {
        (Some(v), 0) => format!(" (fix: {v})"),
        (Some(v), n) => format!(" (fix: {v}; {n} unfixed)"),
        (None, _) => String::new(),
    };

    writeln!(
        stdout,
        "[blocking] D01 {} {}@{} ({}) in {} [{} advisories: {}]{}",
        max_severity.as_str(),
        package,
        ver,
        first.scope.as_str(),
        manifest_path,
        group.len(),
        ids.join(", "),
        group_fix_part
    )
}

fn normalize_whitespace(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn summarize_inline(s: &str, max_chars: usize) -> String {
    let normalized = normalize_whitespace(s);
    if normalized.chars().count() <= max_chars {
        return normalized;
    }
    let limit = max_chars.saturating_sub(3);
    let mut cut_byte = normalized
        .char_indices()
        .nth(limit)
        .map_or(normalized.len(), |(idx, _)| idx);
    if !normalized[cut_byte..].starts_with(' ') {
        let prefix = &normalized[..cut_byte];
        if let Some(space_byte) = prefix.rfind(' ') {
            let chars_after_space = prefix[space_byte + 1..].chars().count();
            if space_byte > 0 && chars_after_space <= WORD_BACKOFF_CHARS {
                cut_byte = space_byte;
            }
        }
    }
    let trimmed = normalized[..cut_byte].trim_end();
    format!("{trimmed}...")
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum SuffixToken {
    Num(u128),
    Text(String),
}

struct VersionKey<'a> {
    trimmed_nums: Vec<u128>,
    suffix_rank: u8,
    suffix_tokens: Vec<SuffixToken>,
    raw_nums_len: usize,
    raw: &'a str,
}

fn parse_version_key(raw: &str) -> VersionKey<'_> {
    let s = raw.trim();
    let stripped_v = match s.as_bytes() {
        [b'v' | b'V', next, ..] if next.is_ascii_digit() => &s[1..],
        _ => s,
    };
    let core = stripped_v.split('+').next().unwrap_or(stripped_v);
    let (nums, suffix) = split_numeric_prefix(core);
    let raw_nums_len = nums.len();
    let mut trimmed_nums = nums;
    while trimmed_nums.len() > 1 && trimmed_nums.last() == Some(&0) {
        trimmed_nums.pop();
    }
    let suffix_rank = classify_suffix(suffix);
    let suffix_tokens = tokenize_suffix(suffix);
    VersionKey {
        trimmed_nums,
        suffix_rank,
        suffix_tokens,
        raw_nums_len,
        raw,
    }
}

fn split_numeric_prefix(core: &str) -> (Vec<u128>, &str) {
    let bytes = core.as_bytes();
    let mut nums = Vec::new();
    let mut pos = 0;
    loop {
        let start = pos;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() {
            pos += 1;
        }
        if pos == start {
            if start > 0 && bytes[start - 1] == b'.' {
                pos = start - 1;
            }
            break;
        }
        let Ok(val) = core[start..pos].parse::<u128>() else {
            pos = if start > 0 && bytes[start - 1] == b'.' {
                start - 1
            } else {
                start
            };
            break;
        };
        nums.push(val);
        if pos < bytes.len() && bytes[pos] == b'.' {
            pos += 1;
        } else {
            break;
        }
    }
    (nums, &core[pos..])
}

fn classify_suffix(suffix: &str) -> u8 {
    if suffix.is_empty() {
        return 1;
    }
    let trimmed = suffix.trim_start_matches(['.', '-', '_']);
    let b = trimmed.as_bytes();
    if b.get(..4).is_some_and(|p| p.eq_ignore_ascii_case(b"post"))
        && b.get(4).is_none_or(|c| !c.is_ascii_alphabetic())
    {
        2
    } else {
        0
    }
}

fn tokenize_suffix(suffix: &str) -> Vec<SuffixToken> {
    let mut tokens = Vec::new();
    let mut chars = suffix.chars().peekable();
    while let Some(&ch) = chars.peek() {
        if !ch.is_alphanumeric() {
            chars.next();
            continue;
        }
        if ch.is_ascii_digit() {
            let mut digits = String::new();
            while let Some(&d) = chars.peek() {
                if d.is_ascii_digit() {
                    digits.push(d);
                    chars.next();
                } else {
                    break;
                }
            }
            match digits.parse::<u128>() {
                Ok(n) => tokens.push(SuffixToken::Num(n)),
                Err(_) => tokens.push(SuffixToken::Text(digits)),
            }
        } else {
            let mut text = String::new();
            while let Some(&c) = chars.peek() {
                if c.is_alphanumeric() && !c.is_ascii_digit() {
                    text.extend(c.to_lowercase());
                    chars.next();
                } else {
                    break;
                }
            }
            tokens.push(SuffixToken::Text(text));
        }
    }
    tokens
}

fn compare_versions(a: &str, b: &str) -> Ordering {
    let ka = parse_version_key(a);
    let kb = parse_version_key(b);
    ka.trimmed_nums
        .cmp(&kb.trimmed_nums)
        .then_with(|| ka.suffix_rank.cmp(&kb.suffix_rank))
        .then_with(|| ka.suffix_tokens.cmp(&kb.suffix_tokens))
        .then_with(|| ka.raw_nums_len.cmp(&kb.raw_nums_len))
        .then_with(|| ka.raw.cmp(kb.raw))
}

fn write_warnings<W: Write>(
    stderr: &mut W,
    warnings: &[Warning],
    repo_root: Option<&str>,
) -> io::Result<()> {
    for warn in warnings {
        match repo_root {
            Some(root) => writeln!(
                stderr,
                "asept: warning [{}] ({}): {}",
                warn.code, root, warn.message
            )?,
            None => writeln!(stderr, "asept: warning [{}]: {}", warn.code, warn.message)?,
        }
    }
    Ok(())
}

pub fn render_seal_report<W1: Write, W2: Write>(
    report: &SealReport,
    stdout: &mut W1,
    stderr: &mut W2,
) -> io::Result<()> {
    write_warnings(stderr, &report.warnings, None)?;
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
