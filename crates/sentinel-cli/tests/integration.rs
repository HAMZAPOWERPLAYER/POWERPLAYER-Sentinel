use sentinel_cli::run_scan_with_db;
use sentinel_core::{ScanConfig, Severity};
use sentinel_database::SentinelDatabase;
use sentinel_reporting::{ReportFormat, render_report};
use std::path::PathBuf;

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("fixtures")
        .join("sample-project")
}

#[test]
fn end_to_end_scan_finds_vulns_and_dependencies_and_saves_history() {
    let config = ScanConfig::new(fixture_dir());
    let mut db = SentinelDatabase::open_in_memory().unwrap();
    let report = run_scan_with_db(&config, &mut db, true).unwrap();

    assert!(report.metadata.files_scanned >= 5);
    assert!(report.dependencies.len() >= 3);
    assert!(report.summary.critical >= 2);
    assert!(report.summary.high >= 2);
    assert!(!report.metadata.cancelled);

    // Ensure expected rule categories triggered
    let ids: Vec<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&"SENTINEL-VULN-001")); // SQLi
    assert!(ids.contains(&"SENTINEL-VULN-002")); // Command injection
    assert!(ids.contains(&"SENTINEL-VULN-004")); // Unsafe YAML deserialization
    assert!(ids.contains(&"SENTINEL-VULN-006")); // Insecure TLS
    assert!(ids.contains(&"SENTINEL-VULN-009")); // chmod 777
    assert!(ids.contains(&"CVE-2021-23337")); // lodash
    assert!(ids.contains(&"CVE-2020-14343")); // PyYAML

    // Ensure history persisted in SQLite
    let history = db.list_scans(10).unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].scan_id, report.metadata.scan_id);

    // Ensure all 3 report formats render cleanly
    let json = render_report(&report, ReportFormat::Json).unwrap();
    let text = render_report(&report, ReportFormat::Text).unwrap();
    let html = render_report(&report, ReportFormat::Html).unwrap();
    assert!(json.contains("CVE-2021-23337"));
    assert!(text.contains("POWERPLAYER Sentinel"));
    assert!(html.contains("<!DOCTYPE html>"));
}

#[test]
fn report_filtering_by_severity_works() {
    let config = ScanConfig::new(fixture_dir());
    let mut db = SentinelDatabase::open_in_memory().unwrap();
    let report = run_scan_with_db(&config, &mut db, false).unwrap();
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.severity == Severity::Critical)
    );
}
