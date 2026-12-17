use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Ecosystem {
    #[serde(rename = "crates.io")]
    Cargo,
    #[serde(rename = "npm")]
    Npm,
    #[serde(rename = "PyPI")]
    PyPi,
    #[serde(rename = "Go")]
    Go,
    #[serde(rename = "GitHub Actions")]
    GitHubActions,
}

impl Ecosystem {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cargo => "crates.io",
            Self::Npm => "npm",
            Self::PyPi => "PyPI",
            Self::Go => "Go",
            Self::GitHubActions => "GitHub Actions",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    Runtime,
    Ci,
    Build,
    Dev,
}

impl Scope {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Runtime => "runtime",
            Self::Ci => "ci",
            Self::Build => "build",
            Self::Dev => "dev",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dependency {
    pub ecosystem: Ecosystem,
    pub name: String,
    pub version: Option<String>,
    pub commit: Option<String>,
    pub scope: Scope,
    pub manifest_path: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RuleId {
    D01,
    D02,
    D03,
    D04,
}

impl RuleId {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::D01 => "D01",
            Self::D02 => "D02",
            Self::D03 => "D03",
            Self::D04 => "D04",
        }
    }
}

pub const ACTIVE_RULE_IDS: &[&str] = &[
    RuleId::D01.as_str(),
    RuleId::D02.as_str(),
    RuleId::D03.as_str(),
    RuleId::D04.as_str(),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub const fn downgrade_one(self) -> Self {
        match self {
            Self::Critical => Self::High,
            Self::High => Self::Medium,
            Self::Medium => Self::Low,
            Self::Low | Self::Info => Self::Info,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UtcDate {
    pub year: u16,
    pub month: u8,
    pub day: u8,
}

impl UtcDate {
    pub fn parse(s: &str) -> Result<Self, String> {
        let b = s.as_bytes();
        if b.len() != 10
            || b[4] != b'-'
            || b[7] != b'-'
            || !b[0..4].iter().all(u8::is_ascii_digit)
            || !b[5..7].iter().all(u8::is_ascii_digit)
            || !b[8..10].iter().all(u8::is_ascii_digit)
        {
            return Err(format!("invalid UTC date '{s}' (expected YYYY-MM-DD)"));
        }
        let year = parse_ascii_u16(&b[0..4]);
        let month = parse_ascii_u16(&b[5..7]) as u8;
        let day = parse_ascii_u16(&b[8..10]) as u8;
        if !(1..=12).contains(&month) {
            return Err(format!("invalid month in UTC date '{s}'"));
        }
        if day < 1 || day > days_in_month(year, month) {
            return Err(format!("invalid calendar day in UTC date '{s}'"));
        }
        Ok(Self { year, month, day })
    }

    pub fn from_unix_secs(secs: u64) -> Self {
        let z = (secs / 86_400) as i64 + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097) as u64;
        let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
        let y = (yoe as i64) + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = if m <= 2 { y + 1 } else { y };
        Self {
            year: year as u16,
            month: m as u8,
            day: d as u8,
        }
    }
}

fn parse_ascii_u16(digits: &[u8]) -> u16 {
    digits
        .iter()
        .fold(0u16, |acc, &b| acc * 10 + u16::from(b - b'0'))
}

const fn is_leap_year(y: u16) -> bool {
    (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400)
}

const fn days_in_month(y: u16, m: u8) -> u8 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(y) => 29,
        2 => 28,
        _ => 0,
    }
}

impl fmt::Display for UtcDate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FindingStatus {
    Blocking,
    ExpiredWaiver,
    Ratcheted,
    Waived,
    Observe,
}

impl FindingStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Blocking => "blocking",
            Self::ExpiredWaiver => "expired-waiver",
            Self::Ratcheted => "ratcheted",
            Self::Waived => "waived",
            Self::Observe => "observe",
        }
    }

    pub const fn is_blocking(self) -> bool {
        matches!(self, Self::Blocking | Self::ExpiredWaiver)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Fingerprint(pub String);

impl Fingerprint {
    pub fn new(
        rule: RuleId,
        ecosystem: Ecosystem,
        package: &str,
        advisory: &str,
        scope: Scope,
    ) -> Self {
        Self(format!(
            "{}|{}|{}|{}|{}",
            rule.as_str(),
            ecosystem.as_str(),
            package,
            advisory,
            scope.as_str()
        ))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalFinding {
    pub rule: RuleId,
    pub ecosystem: Ecosystem,
    pub package: String,
    pub version: Option<String>,
    pub scope: Scope,
    pub manifest_path: String,
    pub advisory: String,
    pub severity: Severity,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub rule: RuleId,
    pub ecosystem: Ecosystem,
    pub package: String,
    pub version: Option<String>,
    pub scope: Scope,
    pub manifest_path: String,
    pub advisory: String,
    pub raw_severity: Severity,
    pub severity: Severity,
    pub status: FindingStatus,
    pub fingerprint: Fingerprint,
    pub summary: String,
    pub fixed_version: Option<String>,
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waiver_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waiver_expires: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Warning {
    pub code: String,
    pub message: String,
    pub stale_count: usize,
    pub max_age_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoReport {
    pub root: String,
    pub deps_scanned: usize,
    pub findings: Vec<Finding>,
    pub warnings: Vec<Warning>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckReport {
    pub schema: u32,
    pub repos: Vec<RepoReport>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealReport {
    pub repo_root: String,
    pub ratchet_path: String,
    pub sealed_count: usize,
    pub dropped_count: usize,
    pub shadowed_by_local: bool,
    pub skipped_expired_waivers: usize,
    pub warnings: Vec<Warning>,
}

#[derive(Debug)]
pub enum AseptError {
    Cli(String),
    Config(String),
    Git(String),
    Io(String),
    OfflineUncached(String),
}

impl fmt::Display for AseptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cli(m) => write!(f, "cli error: {m}"),
            Self::Config(m) => write!(f, "config error: {m}"),
            Self::Git(m) => write!(f, "git error: {m}"),
            Self::Io(m) => write!(f, "io error: {m}"),
            Self::OfflineUncached(m) => write!(f, "offline/uncached error: {m}"),
        }
    }
}

impl std::error::Error for AseptError {}
