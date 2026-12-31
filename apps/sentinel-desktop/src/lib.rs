//! Testable controller and UI wiring for POWERPLAYER Sentinel Desktop.
//!
//! Keeps all business logic wired to the exact same `sentinel_cli::run_scan`
//! engine and `sentinel_database::SentinelDatabase` used by `sentinel-cli`.

use sentinel_cli::run_scan;
use sentinel_core::{
    Finding, FindingCategory, FindingStatus, PRODUCT_NAME, PRODUCT_VERSION, ScanConfig, ScanReport,
    SeveritySummary,
};
use sentinel_database::{ScanHistoryEntry, SentinelDatabase};
use sentinel_reporting::{ReportFormat, render_report};
use sentinel_scanner::CancellationToken;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Persisted desktop scan settings stored in SQLite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesktopSettings {
    pub enable_secrets: bool,
    pub enable_rules: bool,
    pub enable_dependencies: bool,
    pub max_file_mb: u64,
}

impl Default for DesktopSettings {
    fn default() -> Self {
        Self {
            enable_secrets: true,
            enable_rules: true,
            enable_dependencies: true,
            max_file_mb: 2,
        }
    }
}

/// Shared state backing all 10 desktop screens.
pub struct DesktopController {
    pub db: Arc<Mutex<SentinelDatabase>>,
    pub last_report: Arc<Mutex<Option<ScanReport>>>,
    pub active_findings: Arc<Mutex<Vec<Finding>>>,
    pub active_scan_id: Arc<Mutex<String>>,
    pub active_cancel: Arc<Mutex<Option<CancellationToken>>>,
    pub current_sort: Arc<Mutex<String>>,
}

impl DesktopController {
    /// Opens SQLite at `db_path`, seeds verified advisories if empty, and creates a controller.
    pub fn open(db_path: &Path) -> Result<Self, sentinel_core::SentinelError> {
        let mut db = SentinelDatabase::open(db_path)?;
        let _ = db.seed_default_advisories_if_empty()?;
        Ok(Self::from_db(db))
    }

    /// Creates a controller around an existing database handle (useful for in-memory tests).
    pub fn from_db(db: SentinelDatabase) -> Self {
        Self {
            db: Arc::new(Mutex::new(db)),
            last_report: Arc::new(Mutex::new(None)),
            active_findings: Arc::new(Mutex::new(Vec::new())),
            active_scan_id: Arc::new(Mutex::new(String::new())),
            active_cancel: Arc::new(Mutex::new(None)),
            current_sort: Arc::new(Mutex::new("severity".into())),
        }
    }

    pub fn advisory_info(&self) -> (usize, String) {
        let guard = self.db.lock().unwrap();
        let count = guard.advisory_count().unwrap_or(0);
        let freshness = guard
            .advisory_db_updated_at()
            .ok()
            .flatten()
            .map(|t| format!("UNIX {t}"))
            .unwrap_or_else(|| "Not set".into());
        (count, freshness)
    }

    pub fn load_settings(&self) -> DesktopSettings {
        let guard = self.db.lock().unwrap();
        let enable_secrets = guard
            .get_setting("enable_secrets")
            .ok()
            .flatten()
            .map(|v| v != "false")
            .unwrap_or(true);
        let enable_rules = guard
            .get_setting("enable_rules")
            .ok()
            .flatten()
            .map(|v| v != "false")
            .unwrap_or(true);
        let enable_dependencies = guard
            .get_setting("enable_dependencies")
            .ok()
            .flatten()
            .map(|v| v != "false")
            .unwrap_or(true);
        let max_file_mb = guard
            .get_setting("max_file_mb")
            .ok()
            .flatten()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|&n| n >= 1)
            .unwrap_or(2);
        DesktopSettings {
            enable_secrets,
            enable_rules,
            enable_dependencies,
            max_file_mb,
        }
    }

    /// Validates and persists desktop settings to SQLite. Returns the normalized `max_file_mb`.
    pub fn save_settings(&self, mut settings: DesktopSettings) -> Result<DesktopSettings, String> {
        if settings.max_file_mb == 0 {
            settings.max_file_mb = 2;
        }
        let guard = self.db.lock().unwrap();
        guard
            .set_setting("enable_secrets", &settings.enable_secrets.to_string())
            .map_err(|e| e.to_string())?;
        guard
            .set_setting("enable_rules", &settings.enable_rules.to_string())
            .map_err(|e| e.to_string())?;
        guard
            .set_setting(
                "enable_dependencies",
                &settings.enable_dependencies.to_string(),
            )
            .map_err(|e| e.to_string())?;
        guard
            .set_setting("max_file_mb", &settings.max_file_mb.to_string())
            .map_err(|e| e.to_string())?;
        Ok(settings)
    }

    /// Returns all real built-in rules from `sentinel-secrets` and `sentinel-rules`.
    pub fn all_rules(&self) -> Vec<(String, &'static str, String, String, String)> {
        sentinel_secrets::builtin_rules_metadata()
            .into_iter()
            .chain(sentinel_rules::all_rules())
            .map(|r| {
                let cat = match r.category {
                    FindingCategory::Secret => "SECRET",
                    FindingCategory::Vulnerability => "VULN",
                    FindingCategory::Dependency => "DEP",
                };
                (r.id, cat, r.severity.to_string(), r.name, r.description)
            })
            .collect()
    }

    /// Runs a scan synchronously using the shared `sentinel_cli::run_scan` engine.
    pub fn execute_scan(
        &self,
        target: &str,
        settings: &DesktopSettings,
        cancel: &CancellationToken,
        on_progress: Option<&mut (dyn FnMut(&sentinel_core::ScanProgress) + '_)>,
    ) -> Result<ScanReport, sentinel_core::SentinelError> {
        let mut config = ScanConfig::new(target);
        config.enable_secrets = settings.enable_secrets;
        config.enable_rules = settings.enable_rules;
        config.enable_dependencies = settings.enable_dependencies;
        config.max_file_size_bytes = settings.max_file_mb.max(1) * 1024 * 1024;

        let (advisories, updated_at) = {
            let guard = self.db.lock().unwrap();
            (
                guard.all_advisories().unwrap_or_default(),
                guard.advisory_db_updated_at().ok().flatten(),
            )
        };

        let report = run_scan(&config, &advisories, updated_at, Some(cancel), on_progress)?;
        if let Ok(mut guard) = self.db.lock() {
            let _ = guard.save_scan(&report);
        }
        *self.active_scan_id.lock().unwrap() = report.metadata.scan_id.clone();
        *self.active_findings.lock().unwrap() = report.findings.clone();
        *self.last_report.lock().unwrap() = Some(report.clone());
        Ok(report)
    }

    /// Filters and sorts active findings according to `query` and `sort_mode`.
    pub fn filtered_sorted_findings(&self, query: &str, sort_mode: &str) -> Vec<Finding> {
        let q = query.trim().to_ascii_lowercase();
        let mut list: Vec<Finding> = self
            .active_findings
            .lock()
            .unwrap()
            .iter()
            .filter(|f| {
                q.is_empty()
                    || f.rule_id.to_ascii_lowercase().contains(&q)
                    || f.rule_name.to_ascii_lowercase().contains(&q)
                    || f.file_path.to_ascii_lowercase().contains(&q)
                    || f.severity.to_string().to_ascii_lowercase().contains(&q)
            })
            .cloned()
            .collect();

        sort_finding_slice(&mut list, sort_mode);
        list
    }

    /// Updates a finding's status both in memory and in SQLite.
    pub fn set_finding_status(&self, finding_id: &str, status: FindingStatus) -> Option<Finding> {
        let scan_id = self.active_scan_id.lock().unwrap().clone();
        if !scan_id.is_empty()
            && let Ok(guard) = self.db.lock()
        {
            let _ = guard.update_finding_status(&scan_id, finding_id, status);
        }
        let mut list = self.active_findings.lock().unwrap();
        let updated = if let Some(f) = list.iter_mut().find(|f| f.id == finding_id) {
            f.status = status;
            Some(f.clone())
        } else {
            None
        };
        if let Some(ref u) = updated
            && let Some(ref mut report) = *self.last_report.lock().unwrap()
            && let Some(rf) = report.findings.iter_mut().find(|f| f.id == finding_id)
        {
            rf.status = u.status;
        }
        updated
    }

    pub fn list_history(&self, limit: usize) -> Vec<ScanHistoryEntry> {
        self.db
            .lock()
            .unwrap()
            .list_scans(limit)
            .unwrap_or_default()
    }

    /// Reopens a historical scan from SQLite, restoring both findings and exportable report state.
    pub fn open_history_scan(&self, scan_id: &str) -> Option<(Vec<Finding>, SeveritySummary)> {
        let (findings, meta) = {
            let guard = self.db.lock().unwrap();
            let findings = guard.get_findings_for_scan(scan_id).ok()?;
            let meta = guard.get_scan_metadata(scan_id).ok().flatten()?;
            (findings, meta)
        };
        let summary = SeveritySummary::from_findings(&findings);
        let report = ScanReport {
            product: PRODUCT_NAME.into(),
            version: PRODUCT_VERSION.into(),
            metadata: meta,
            summary,
            findings: findings.clone(),
            dependencies: Vec::new(),
            errors: Vec::new(),
        };
        *self.active_scan_id.lock().unwrap() = scan_id.to_string();
        *self.active_findings.lock().unwrap() = findings.clone();
        *self.last_report.lock().unwrap() = Some(report);
        Some((findings, summary))
    }

    /// Exports the currently loaded or most recent scan report to `out_path`.
    pub fn export_report_to(&self, fmt: &str, out_path: &Path) -> Result<String, String> {
        let report = self
            .last_report
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| "Run or open a scan before exporting.".to_string())?;
        let format: ReportFormat = fmt.parse().map_err(|e: String| e)?;
        let rendered = render_report(&report, format).map_err(|e| e.to_string())?;
        std::fs::write(out_path, &rendered).map_err(|e| e.to_string())?;
        Ok(rendered)
    }
}

pub fn sort_finding_slice(list: &mut [Finding], sort_mode: &str) {
    match sort_mode {
        "path" => list.sort_by(|a, b| {
            a.file_path
                .cmp(&b.file_path)
                .then_with(|| a.line.cmp(&b.line))
                .then_with(|| b.severity.cmp(&a.severity))
        }),
        "rule" => list.sort_by(|a, b| {
            a.rule_id
                .cmp(&b.rule_id)
                .then_with(|| a.file_path.cmp(&b.file_path))
                .then_with(|| a.line.cmp(&b.line))
        }),
        _ => list.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| a.file_path.cmp(&b.file_path))
                .then_with(|| a.line.cmp(&b.line))
        }),
    }
}

pub fn default_db_path() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME")
        && !xdg.is_empty()
    {
        return PathBuf::from(xdg)
            .join("powerplayer-sentinel")
            .join("sentinel.db");
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        return PathBuf::from(home)
            .join(".local")
            .join("share")
            .join("powerplayer-sentinel")
            .join("sentinel.db");
    }
    PathBuf::from("sentinel.db")
}
