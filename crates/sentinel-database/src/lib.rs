//! SQLite persistence layer using bundled SQLite (`rusqlite`).
//!
//! Stores:
//! - Scan history metadata
//! - Finding metadata & review status
//! - Application settings
//! - Cached offline vulnerability advisories + freshness timestamp

use rusqlite::{Connection, OptionalExtension, params};
use sentinel_core::{
    Advisory, Ecosystem, Finding, FindingStatus, ScanMetadata, ScanReport, SentinelError, Severity,
    SeveritySummary, unix_timestamp_now,
};
use serde::{Deserialize, Serialize};
use std::path::Path;

const SCHEMA_VERSION: &str = "1";

/// Summary row returned when listing historical scans.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanHistoryEntry {
    pub scan_id: String,
    pub target_path: String,
    pub started_at_unix: u64,
    pub duration_ms: u64,
    pub files_scanned: usize,
    pub summary: SeveritySummary,
    pub cancelled: bool,
}

/// Handle to the local Sentinel SQLite database.
pub struct SentinelDatabase {
    conn: Connection,
}

impl SentinelDatabase {
    /// Opens or creates a SQLite database at `path` and runs schema migrations.
    pub fn open(path: &Path) -> Result<Self, SentinelError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|source| SentinelError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        let conn = Connection::open(path).map_err(|e| SentinelError::Database(e.to_string()))?;
        let db = Self { conn };
        db.init_schema()?;
        Ok(db)
    }

    /// Opens an isolated in-memory SQLite database (useful for tests).
    pub fn open_in_memory() -> Result<Self, SentinelError> {
        let conn =
            Connection::open_in_memory().map_err(|e| SentinelError::Database(e.to_string()))?;
        let db = Self { conn };
        db.init_schema()?;
        Ok(db)
    }

    fn init_schema(&self) -> Result<(), SentinelError> {
        self.conn
            .execute_batch(
                "
                CREATE TABLE IF NOT EXISTS meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at_unix INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS scans (
                    scan_id TEXT PRIMARY KEY,
                    target_path TEXT NOT NULL,
                    started_at_unix INTEGER NOT NULL,
                    duration_ms INTEGER NOT NULL,
                    files_discovered INTEGER NOT NULL,
                    files_scanned INTEGER NOT NULL,
                    files_skipped INTEGER NOT NULL,
                    errors_count INTEGER NOT NULL,
                    cancelled INTEGER NOT NULL,
                    summary_json TEXT NOT NULL,
                    metadata_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS findings (
                    id TEXT NOT NULL,
                    scan_id TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    status TEXT NOT NULL,
                    file_path TEXT NOT NULL,
                    line INTEGER NOT NULL,
                    finding_json TEXT NOT NULL,
                    PRIMARY KEY (scan_id, id),
                    FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
                );
                CREATE TABLE IF NOT EXISTS advisories (
                    id TEXT PRIMARY KEY,
                    ecosystem TEXT NOT NULL,
                    package TEXT NOT NULL,
                    affected_range TEXT NOT NULL,
                    fixed_version TEXT,
                    severity TEXT NOT NULL,
                    title TEXT NOT NULL,
                    description TEXT NOT NULL,
                    source TEXT NOT NULL,
                    verified INTEGER NOT NULL,
                    updated_at_unix INTEGER NOT NULL
                );
                ",
            )
            .map_err(|e| SentinelError::Database(e.to_string()))?;

        self.set_meta("schema_version", SCHEMA_VERSION)?;
        Ok(())
    }

    /// Saves a completed scan report and all its findings in a single transaction.
    pub fn save_scan(&mut self, report: &ScanReport) -> Result<(), SentinelError> {
        let tx = self
            .conn
            .transaction()
            .map_err(|e| SentinelError::Database(e.to_string()))?;
        let summary_json = serde_json::to_string(&report.summary)?;
        let metadata_json = serde_json::to_string(&report.metadata)?;

        tx.execute(
            "INSERT OR REPLACE INTO scans (
                scan_id, target_path, started_at_unix, duration_ms,
                files_discovered, files_scanned, files_skipped, errors_count,
                cancelled, summary_json, metadata_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                report.metadata.scan_id,
                report.metadata.target_path,
                report.metadata.started_at_unix as i64,
                report.metadata.duration_ms as i64,
                report.metadata.files_discovered as i64,
                report.metadata.files_scanned as i64,
                report.metadata.files_skipped as i64,
                report.metadata.errors_count as i64,
                i32::from(report.metadata.cancelled),
                summary_json,
                metadata_json,
            ],
        )
        .map_err(|e| SentinelError::Database(e.to_string()))?;

        for f in &report.findings {
            let finding_json = serde_json::to_string(f)?;
            let severity = f.severity.to_string().to_ascii_lowercase();
            let status = format!("{:?}", f.status).to_ascii_lowercase();
            tx.execute(
                "INSERT OR REPLACE INTO findings (
                    id, scan_id, rule_id, severity, status, file_path, line, finding_json
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    f.id,
                    report.metadata.scan_id,
                    f.rule_id,
                    severity,
                    status,
                    f.file_path,
                    f.line as i64,
                    finding_json,
                ],
            )
            .map_err(|e| SentinelError::Database(e.to_string()))?;
        }

        tx.commit()
            .map_err(|e| SentinelError::Database(e.to_string()))?;
        Ok(())
    }

    /// Lists recent scans ordered newest first.
    pub fn list_scans(&self, limit: usize) -> Result<Vec<ScanHistoryEntry>, SentinelError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT scan_id, target_path, started_at_unix, duration_ms, files_scanned, summary_json, cancelled
                 FROM scans ORDER BY started_at_unix DESC LIMIT ?1",
            )
            .map_err(|e| SentinelError::Database(e.to_string()))?;

        let rows = stmt
            .query_map(params![limit as i64], |row| {
                let summary_json: String = row.get(5)?;
                let summary: SeveritySummary =
                    serde_json::from_str(&summary_json).unwrap_or_default();
                Ok(ScanHistoryEntry {
                    scan_id: row.get(0)?,
                    target_path: row.get(1)?,
                    started_at_unix: row.get::<_, i64>(2)? as u64,
                    duration_ms: row.get::<_, i64>(3)? as u64,
                    files_scanned: row.get::<_, i64>(4)? as usize,
                    summary,
                    cancelled: row.get::<_, i32>(6)? != 0,
                })
            })
            .map_err(|e| SentinelError::Database(e.to_string()))?;

        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| SentinelError::Database(e.to_string()))?);
        }
        Ok(out)
    }

    /// Loads scan metadata for a single scan ID.
    pub fn get_scan_metadata(&self, scan_id: &str) -> Result<Option<ScanMetadata>, SentinelError> {
        let json: Option<String> = self
            .conn
            .query_row(
                "SELECT metadata_json FROM scans WHERE scan_id = ?1",
                params![scan_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| SentinelError::Database(e.to_string()))?;
        match json {
            Some(j) => Ok(Some(serde_json::from_str(&j)?)),
            None => Ok(None),
        }
    }

    /// Loads all findings recorded for `scan_id`.
    pub fn get_findings_for_scan(&self, scan_id: &str) -> Result<Vec<Finding>, SentinelError> {
        let mut stmt = self
            .conn
            .prepare("SELECT finding_json FROM findings WHERE scan_id = ?1 ORDER BY line ASC")
            .map_err(|e| SentinelError::Database(e.to_string()))?;
        let rows = stmt
            .query_map(params![scan_id], |row| row.get::<_, String>(0))
            .map_err(|e| SentinelError::Database(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            let j = row.map_err(|e| SentinelError::Database(e.to_string()))?;
            out.push(serde_json::from_str(&j)?);
        }
        Ok(out)
    }

    /// Updates the workflow status of a finding.
    pub fn update_finding_status(
        &self,
        scan_id: &str,
        finding_id: &str,
        status: FindingStatus,
    ) -> Result<bool, SentinelError> {
        let current: Option<String> = self
            .conn
            .query_row(
                "SELECT finding_json FROM findings WHERE scan_id = ?1 AND id = ?2",
                params![scan_id, finding_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| SentinelError::Database(e.to_string()))?;
        let Some(json) = current else {
            return Ok(false);
        };
        let mut finding: Finding = serde_json::from_str(&json)?;
        finding.status = status;
        let updated = serde_json::to_string(&finding)?;
        self.conn
            .execute(
                "UPDATE findings SET status = ?1, finding_json = ?2 WHERE scan_id = ?3 AND id = ?4",
                params![
                    format!("{status:?}").to_ascii_lowercase(),
                    updated,
                    scan_id,
                    finding_id
                ],
            )
            .map_err(|e| SentinelError::Database(e.to_string()))?;
        Ok(true)
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<(), SentinelError> {
        self.conn
            .execute(
                "INSERT OR REPLACE INTO settings (key, value, updated_at_unix) VALUES (?1, ?2, ?3)",
                params![key, value, unix_timestamp_now() as i64],
            )
            .map_err(|e| SentinelError::Database(e.to_string()))?;
        Ok(())
    }

    pub fn get_setting(&self, key: &str) -> Result<Option<String>, SentinelError> {
        self.conn
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![key],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| SentinelError::Database(e.to_string()))
    }

    /// Inserts or updates offline vulnerability advisories and records freshness timestamp.
    pub fn upsert_advisories(&mut self, advisories: &[Advisory]) -> Result<usize, SentinelError> {
        let now = unix_timestamp_now();
        let tx = self
            .conn
            .transaction()
            .map_err(|e| SentinelError::Database(e.to_string()))?;
        for adv in advisories {
            let eco = serde_json::to_string(&adv.ecosystem)?
                .trim_matches('"')
                .to_string();
            let sev = adv.severity.to_string().to_ascii_lowercase();
            tx.execute(
                "INSERT OR REPLACE INTO advisories (
                    id, ecosystem, package, affected_range, fixed_version,
                    severity, title, description, source, verified, updated_at_unix
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    adv.id,
                    eco,
                    adv.package,
                    adv.affected_range,
                    adv.fixed_version,
                    sev,
                    adv.title,
                    adv.description,
                    adv.source,
                    i32::from(adv.verified),
                    now as i64,
                ],
            )
            .map_err(|e| SentinelError::Database(e.to_string()))?;
        }
        tx.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('advisory_db_updated_at', ?1)",
            params![now.to_string()],
        )
        .map_err(|e| SentinelError::Database(e.to_string()))?;
        tx.commit()
            .map_err(|e| SentinelError::Database(e.to_string()))?;
        Ok(advisories.len())
    }

    /// Loads all cached advisories from SQLite.
    pub fn all_advisories(&self) -> Result<Vec<Advisory>, SentinelError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, ecosystem, package, affected_range, fixed_version, severity, title, description, source, verified
                 FROM advisories ORDER BY id ASC",
            )
            .map_err(|e| SentinelError::Database(e.to_string()))?;

        let rows = stmt
            .query_map([], |row| {
                let eco_str: String = row.get(1)?;
                let sev_str: String = row.get(5)?;
                let ecosystem = eco_str.parse::<Ecosystem>().unwrap_or(Ecosystem::Node);
                let severity = sev_str.parse::<Severity>().unwrap_or(Severity::Medium);
                Ok(Advisory {
                    id: row.get(0)?,
                    ecosystem,
                    package: row.get(2)?,
                    affected_range: row.get(3)?,
                    fixed_version: row.get(4)?,
                    severity,
                    title: row.get(6)?,
                    description: row.get(7)?,
                    source: row.get(8)?,
                    verified: row.get::<_, i32>(9)? != 0,
                })
            })
            .map_err(|e| SentinelError::Database(e.to_string()))?;

        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| SentinelError::Database(e.to_string()))?);
        }
        Ok(out)
    }

    /// Returns the UNIX timestamp when the offline advisory cache was last updated.
    pub fn advisory_db_updated_at(&self) -> Result<Option<u64>, SentinelError> {
        let val = self.get_meta("advisory_db_updated_at")?;
        Ok(val.and_then(|s| s.parse::<u64>().ok()))
    }

    /// Returns total count of advisories currently cached offline.
    pub fn advisory_count(&self) -> Result<usize, SentinelError> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM advisories", [], |row| row.get(0))
            .map_err(|e| SentinelError::Database(e.to_string()))?;
        Ok(count as usize)
    }

    /// Seeds well-known, verified historical public advisories if the database is empty.
    pub fn seed_default_advisories_if_empty(&mut self) -> Result<usize, SentinelError> {
        if self.advisory_count()? > 0 {
            return Ok(0);
        }
        self.upsert_advisories(&seed_verified_advisories())
    }

    fn set_meta(&self, key: &str, value: &str) -> Result<(), SentinelError> {
        self.conn
            .execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES (?1, ?2)",
                params![key, value],
            )
            .map_err(|e| SentinelError::Database(e.to_string()))?;
        Ok(())
    }

    fn get_meta(&self, key: &str) -> Result<Option<String>, SentinelError> {
        self.conn
            .query_row(
                "SELECT value FROM meta WHERE key = ?1",
                params![key],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| SentinelError::Database(e.to_string()))
    }
}

/// Curated seed list of well-known, verified public vulnerability advisories.
pub fn seed_verified_advisories() -> Vec<Advisory> {
    vec![
        Advisory {
            id: "CVE-2021-23337".into(),
            ecosystem: Ecosystem::Node,
            package: "lodash".into(),
            affected_range: "<4.17.21".into(),
            fixed_version: Some("4.17.21".into()),
            severity: Severity::High,
            title: "Command injection in lodash template function".into(),
            description: "Lodash versions prior to 4.17.21 are vulnerable to command injection via the template function.".into(),
            source: "NVD/GHSA".into(),
            verified: true,
        },
        Advisory {
            id: "CVE-2021-44228".into(),
            ecosystem: Ecosystem::Java,
            package: "org.apache.logging.log4j:log4j-core".into(),
            affected_range: ">=2.0.0, <2.15.0".into(),
            fixed_version: Some("2.17.1".into()),
            severity: Severity::Critical,
            title: "Apache Log4j2 JNDI remote code execution (Log4Shell)".into(),
            description: "JNDI features used in configuration, log messages, and parameters do not protect against attacker-controlled LDAP endpoints.".into(),
            source: "NVD/GHSA".into(),
            verified: true,
        },
        Advisory {
            id: "CVE-2020-14343".into(),
            ecosystem: Ecosystem::Python,
            package: "PyYAML".into(),
            affected_range: "<5.4.0".into(),
            fixed_version: Some("5.4.0".into()),
            severity: Severity::Critical,
            title: "Arbitrary code execution in PyYAML full_load".into(),
            description: "PyYAML prior to 5.4 allows arbitrary code execution when processing untrusted YAML input with full_load/load.".into(),
            source: "NVD/GHSA".into(),
            verified: true,
        },
        Advisory {
            id: "CVE-2023-32681".into(),
            ecosystem: Ecosystem::Python,
            package: "requests".into(),
            affected_range: ">=2.3.0, <2.31.0".into(),
            fixed_version: Some("2.31.0".into()),
            severity: Severity::Medium,
            title: "Unintended leak of Proxy-Authorization header in requests".into(),
            description: "Requests leaked Proxy-Authorization headers to destination servers when redirected to an HTTPS endpoint.".into(),
            source: "NVD/GHSA".into(),
            verified: true,
        },
        Advisory {
            id: "RUSTSEC-2020-0071".into(),
            ecosystem: Ecosystem::Rust,
            package: "time".into(),
            affected_range: ">=0.2.7, <0.2.23".into(),
            fixed_version: Some("0.2.23".into()),
            severity: Severity::Medium,
            title: "Potential segfault in time::localtime_r on Unix".into(),
            description: "Calling localtime_r in multi-threaded processes can race with environment modifications (CVE-2020-26235).".into(),
            source: "RUSTSEC".into(),
            verified: true,
        },
        Advisory {
            id: "RUSTSEC-2021-0072".into(),
            ecosystem: Ecosystem::Rust,
            package: "chrono".into(),
            affected_range: "<0.4.20".into(),
            fixed_version: Some("0.4.20".into()),
            severity: Severity::Medium,
            title: "Potential segfault in chrono Local::now via time 0.1".into(),
            description: "Older chrono versions depend on time 0.1 localtime_r which can cause unsoundness in multi-threaded programs.".into(),
            source: "RUSTSEC".into(),
            verified: true,
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_core::{Confidence, FindingCategory, Language, PRODUCT_NAME, PRODUCT_VERSION};

    #[test]
    fn persists_scans_findings_settings_and_advisories() {
        let mut db = SentinelDatabase::open_in_memory().unwrap();
        let seeded = db.seed_default_advisories_if_empty().unwrap();
        assert!(seeded >= 6);
        assert!(db.advisory_db_updated_at().unwrap().is_some());

        db.set_setting("theme", "dark_charcoal").unwrap();
        assert_eq!(
            db.get_setting("theme").unwrap().as_deref(),
            Some("dark_charcoal")
        );

        let finding = Finding {
            id: "F-1".into(),
            rule_id: "SENTINEL-VULN-006".into(),
            rule_name: "Insecure TLS".into(),
            category: FindingCategory::Vulnerability,
            severity: Severity::High,
            confidence: Confidence::High,
            file_path: "client.rs".into(),
            line: 12,
            column: 1,
            snippet: "danger_accept_invalid_certs(true)".into(),
            description: "TLS disabled".into(),
            explanation: "MITM risk".into(),
            remediation: "Enable verification".into(),
            status: FindingStatus::Open,
            language: Language::Rust,
        };
        let report = ScanReport {
            product: PRODUCT_NAME.into(),
            version: PRODUCT_VERSION.into(),
            metadata: ScanMetadata {
                scan_id: "scan-test-1".into(),
                target_path: "/tmp/demo".into(),
                started_at_unix: 1_700_000_000,
                duration_ms: 42,
                files_discovered: 3,
                files_scanned: 3,
                files_skipped: 0,
                errors_count: 0,
                cancelled: false,
                advisory_db_updated_at: db.advisory_db_updated_at().unwrap(),
            },
            summary: SeveritySummary::from_findings(std::slice::from_ref(&finding)),
            findings: vec![finding],
            dependencies: Vec::new(),
            errors: Vec::new(),
        };

        db.save_scan(&report).unwrap();
        let history = db.list_scans(10).unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].summary.high, 1);

        assert!(
            db.update_finding_status("scan-test-1", "F-1", FindingStatus::Confirmed)
                .unwrap()
        );
        let findings = db.get_findings_for_scan("scan-test-1").unwrap();
        assert_eq!(findings[0].status, FindingStatus::Confirmed);
    }
}
