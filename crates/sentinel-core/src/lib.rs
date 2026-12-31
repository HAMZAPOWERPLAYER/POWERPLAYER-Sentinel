//! Core domain types, shared helpers, and error definitions for POWERPLAYER Sentinel.
//!
//! This crate intentionally has no dependency on the desktop UI, database, or CLI.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

/// Canonical product name.
pub const PRODUCT_NAME: &str = "POWERPLAYER Sentinel";

/// Workspace product version.
pub const PRODUCT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Unified error type returned by Sentinel core libraries.
#[derive(Debug, Error)]
pub enum SentinelError {
    #[error("I/O error on {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("Invalid path: {0}")]
    InvalidPath(PathBuf),

    #[error("Parse error in {context}: {message}")]
    Parse { context: String, message: String },

    #[error("Rule compilation error for {rule_id}: {message}")]
    RuleCompile { rule_id: String, message: String },

    #[error("Database error: {0}")]
    Database(String),

    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("Scan cancelled by user")]
    Cancelled,
}

/// Severity levels for security findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Informational,
    Low,
    Medium,
    High,
    Critical,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Informational => "Informational",
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
            Self::Critical => "Critical",
        };
        f.write_str(s)
    }
}

impl FromStr for Severity {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "critical" | "crit" => Ok(Self::Critical),
            "high" => Ok(Self::High),
            "medium" | "med" => Ok(Self::Medium),
            "low" => Ok(Self::Low),
            "informational" | "info" => Ok(Self::Informational),
            other => Err(format!("unknown severity '{other}'")),
        }
    }
}

/// Confidence level of a detection result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

impl fmt::Display for Confidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
        };
        f.write_str(s)
    }
}

/// Broad classification of a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FindingCategory {
    Secret,
    Vulnerability,
    Dependency,
}

impl fmt::Display for FindingCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Secret => "Secret",
            Self::Vulnerability => "Vulnerability",
            Self::Dependency => "Dependency",
        };
        f.write_str(s)
    }
}

/// Review workflow status for a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus {
    #[default]
    Open,
    Confirmed,
    FalsePositive,
    AcceptedRisk,
    Resolved,
}

impl fmt::Display for FindingStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Open => "Open",
            Self::Confirmed => "Confirmed",
            Self::FalsePositive => "False Positive",
            Self::AcceptedRisk => "Accepted Risk",
            Self::Resolved => "Resolved",
        };
        f.write_str(s)
    }
}

impl FromStr for FindingStatus {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "open" => Ok(Self::Open),
            "confirmed" => Ok(Self::Confirmed),
            "false_positive" | "false positive" | "fp" => Ok(Self::FalsePositive),
            "accepted_risk" | "accepted risk" => Ok(Self::AcceptedRisk),
            "resolved" => Ok(Self::Resolved),
            other => Err(format!("unknown finding status '{other}'")),
        }
    }
}

/// Source code languages recognized by the scanner and rule engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    Rust,
    JavaScript,
    TypeScript,
    Python,
    Java,
    Kotlin,
    Go,
    Shell,
    Config,
    Unknown,
}

impl Language {
    /// Identifies a language from a file path extension or well-known filename.
    pub fn from_path(path: &Path) -> Self {
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();

        match file_name.as_str() {
            ".env" | "dockerfile" | "makefile" => return Self::Config,
            _ => {}
        }
        if file_name.starts_with(".env.") {
            return Self::Config;
        }

        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();

        match ext.as_str() {
            "rs" => Self::Rust,
            "js" | "mjs" | "cjs" | "jsx" => Self::JavaScript,
            "ts" | "mts" | "cts" | "tsx" => Self::TypeScript,
            "py" | "pyi" => Self::Python,
            "java" => Self::Java,
            "kt" | "kts" => Self::Kotlin,
            "go" => Self::Go,
            "sh" | "bash" | "zsh" => Self::Shell,
            "toml" | "yaml" | "yml" | "json" | "ini" | "cfg" | "conf" | "xml" | "properties"
            | "env" => Self::Config,
            _ => Self::Unknown,
        }
    }
}

impl fmt::Display for Language {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Rust => "Rust",
            Self::JavaScript => "JavaScript",
            Self::TypeScript => "TypeScript",
            Self::Python => "Python",
            Self::Java => "Java",
            Self::Kotlin => "Kotlin",
            Self::Go => "Go",
            Self::Shell => "Shell",
            Self::Config => "Config",
            Self::Unknown => "Unknown",
        };
        f.write_str(s)
    }
}

/// Software dependency ecosystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Ecosystem {
    Rust,
    Node,
    Python,
    Java,
}

impl fmt::Display for Ecosystem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Rust => "Rust (Cargo)",
            Self::Node => "Node.js (npm)",
            Self::Python => "Python (PyPI)",
            Self::Java => "Java/Kotlin (Maven/Gradle)",
        };
        f.write_str(s)
    }
}

impl FromStr for Ecosystem {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "rust" | "cargo" | "crates.io" => Ok(Self::Rust),
            "node" | "nodejs" | "npm" | "javascript" => Ok(Self::Node),
            "python" | "pypi" | "pip" => Ok(Self::Python),
            "java" | "kotlin" | "maven" | "gradle" => Ok(Self::Java),
            other => Err(format!("unknown ecosystem '{other}'")),
        }
    }
}

/// Metadata describing a detection rule (secret or static analysis).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleMetadata {
    pub id: String,
    pub name: String,
    pub description: String,
    pub category: FindingCategory,
    pub severity: Severity,
    pub confidence: Confidence,
    pub languages: Vec<Language>,
    pub explanation: String,
    pub remediation: String,
}

/// A single security finding emitted by Sentinel.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub rule_id: String,
    pub rule_name: String,
    pub category: FindingCategory,
    pub severity: Severity,
    pub confidence: Confidence,
    pub file_path: String,
    pub line: usize,
    pub column: usize,
    pub snippet: String,
    pub description: String,
    pub explanation: String,
    pub remediation: String,
    pub status: FindingStatus,
    pub language: Language,
}

/// A parsed dependency extracted from a manifest or lockfile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dependency {
    pub ecosystem: Ecosystem,
    pub name: String,
    pub version: String,
    pub manifest_path: String,
    pub is_dev: bool,
}

/// A vulnerability advisory record stored in the local offline database.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Advisory {
    pub id: String,
    pub ecosystem: Ecosystem,
    pub package: String,
    /// Comma-separated semver constraints, e.g. "<1.2.3" or ">=2.0.0, <2.1.4".
    pub affected_range: String,
    pub fixed_version: Option<String>,
    pub severity: Severity,
    pub title: String,
    pub description: String,
    /// Provenance (e.g. "RUSTSEC", "GHSA", "CVE", "NVD").
    pub source: String,
    /// True only when backed by a verified public advisory record.
    pub verified: bool,
}

/// Configuration options for a project scan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanConfig {
    pub target_path: PathBuf,
    pub max_file_size_bytes: u64,
    pub include_hidden: bool,
    pub follow_symlinks: bool,
    pub excluded_dirs: Vec<String>,
    pub enable_secrets: bool,
    pub enable_rules: bool,
    pub enable_dependencies: bool,
}

impl ScanConfig {
    /// Creates a safe, offline-first default scan configuration for `target_path`.
    pub fn new(target_path: impl Into<PathBuf>) -> Self {
        Self {
            target_path: target_path.into(),
            max_file_size_bytes: 2 * 1024 * 1024, // 2 MiB default cap
            include_hidden: true,
            follow_symlinks: false,
            excluded_dirs: default_excluded_dirs(),
            enable_secrets: true,
            enable_rules: true,
            enable_dependencies: true,
        }
    }
}

/// Directory names excluded by default during traversal.
pub fn default_excluded_dirs() -> Vec<String> {
    [
        ".git",
        ".hg",
        ".svn",
        "target",
        "node_modules",
        "dist",
        "build",
        "out",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".venv",
        "venv",
        ".gradle",
        ".idea",
        ".vscode",
        "vendor",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

/// Live progress snapshot reported while scanning.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanProgress {
    pub files_discovered: usize,
    pub files_scanned: usize,
    pub bytes_scanned: u64,
    pub findings_count: usize,
    pub current_file: String,
    pub cancelled: bool,
}

/// Counts of findings grouped by severity.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeveritySummary {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub informational: usize,
    pub total: usize,
}

impl SeveritySummary {
    /// Computes severity counts from a slice of findings.
    pub fn from_findings(findings: &[Finding]) -> Self {
        let mut s = Self::default();
        for f in findings {
            match f.severity {
                Severity::Critical => s.critical += 1,
                Severity::High => s.high += 1,
                Severity::Medium => s.medium += 1,
                Severity::Low => s.low += 1,
                Severity::Informational => s.informational += 1,
            }
            s.total += 1;
        }
        s
    }
}

/// Metadata recorded for a completed or cancelled scan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanMetadata {
    pub scan_id: String,
    pub target_path: String,
    pub started_at_unix: u64,
    pub duration_ms: u64,
    pub files_discovered: usize,
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub errors_count: usize,
    pub cancelled: bool,
    pub advisory_db_updated_at: Option<u64>,
}

/// Complete, serializable output of a Sentinel scan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub product: String,
    pub version: String,
    pub metadata: ScanMetadata,
    pub summary: SeveritySummary,
    pub findings: Vec<Finding>,
    pub dependencies: Vec<Dependency>,
    pub errors: Vec<String>,
}

impl ScanReport {
    /// Sorts findings deterministically by severity (highest first), then path and line.
    pub fn sort_findings(&mut self) {
        self.findings.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| a.file_path.cmp(&b.file_path))
                .then_with(|| a.line.cmp(&b.line))
                .then_with(|| a.rule_id.cmp(&b.rule_id))
        });
    }
}

/// Returns the current UNIX timestamp in seconds.
pub fn unix_timestamp_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Redacts a potential secret so full sensitive values are never written to logs or reports.
pub fn redact_secret(raw: &str) -> String {
    let trimmed = raw.trim();
    let len = trimmed.chars().count();
    if len <= 6 {
        return "[REDACTED]".to_string();
    }
    let prefix: String = trimmed.chars().take(4).collect();
    let suffix: String = trimmed
        .chars()
        .rev()
        .take(2)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("{prefix}…[REDACTED:{len} chars]…{suffix}")
}

/// Computes a deterministic, collision-resistant short identifier from key parts (FNV-1a 64-bit).
pub fn stable_finding_id(rule_id: &str, file_path: &str, line: usize, column: usize) -> String {
    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in rule_id
        .bytes()
        .chain([0])
        .chain(file_path.bytes())
        .chain([0])
        .chain(line.to_le_bytes())
        .chain(column.to_le_bytes())
    {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("F-{hash:016x}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_ordering_and_parsing() {
        assert!(Severity::Informational < Severity::Low);
        assert!(Severity::Low < Severity::Medium);
        assert!(Severity::Medium < Severity::High);
        assert!(Severity::High < Severity::Critical);
        assert_eq!("high".parse::<Severity>().unwrap(), Severity::High);
        assert_eq!("info".parse::<Severity>().unwrap(), Severity::Informational);
        assert!("bogus".parse::<Severity>().is_err());
    }

    #[test]
    fn language_detection_by_extension_and_name() {
        assert_eq!(
            Language::from_path(Path::new("src/main.rs")),
            Language::Rust
        );
        assert_eq!(
            Language::from_path(Path::new("app/index.tsx")),
            Language::TypeScript
        );
        assert_eq!(
            Language::from_path(Path::new(".env.local")),
            Language::Config
        );
        assert_eq!(Language::from_path(Path::new("Main.kt")), Language::Kotlin);
        assert_eq!(
            Language::from_path(Path::new("notes.txt")),
            Language::Unknown
        );
    }

    #[test]
    fn secret_redaction_hides_middle_and_short_values() {
        assert_eq!(redact_secret("short"), "[REDACTED]");
        let redacted = redact_secret("AKIAIOSFODNN7EXAMPLE");
        assert!(redacted.starts_with("AKIA"));
        assert!(redacted.ends_with("LE"));
        assert!(redacted.contains("REDACTED"));
        assert!(!redacted.contains("IOSFODNN7EXAMP"));
    }

    #[test]
    fn summary_counts_match_findings() {
        let findings = vec![
            Finding {
                id: "1".into(),
                rule_id: "R1".into(),
                rule_name: "Test".into(),
                category: FindingCategory::Secret,
                severity: Severity::Critical,
                confidence: Confidence::High,
                file_path: "a.rs".into(),
                line: 1,
                column: 1,
                snippet: "[REDACTED]".into(),
                description: "d".into(),
                explanation: "e".into(),
                remediation: "r".into(),
                status: FindingStatus::Open,
                language: Language::Rust,
            },
            Finding {
                id: "2".into(),
                rule_id: "R2".into(),
                rule_name: "Test 2".into(),
                category: FindingCategory::Vulnerability,
                severity: Severity::Medium,
                confidence: Confidence::Medium,
                file_path: "b.py".into(),
                line: 2,
                column: 1,
                snippet: "x".into(),
                description: "d".into(),
                explanation: "e".into(),
                remediation: "r".into(),
                status: FindingStatus::Open,
                language: Language::Python,
            },
        ];
        let summary = SeveritySummary::from_findings(&findings);
        assert_eq!(summary.critical, 1);
        assert_eq!(summary.medium, 1);
        assert_eq!(summary.total, 2);
    }
}
