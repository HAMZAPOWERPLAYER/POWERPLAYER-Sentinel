use sentinel_core::FindingStatus;
use sentinel_desktop::{DesktopController, DesktopSettings};
use sentinel_scanner::CancellationToken;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_path(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("sentinel_desktop_qa_{label}_{nanos}"))
}

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("fixtures")
        .join("sample-project")
}

#[test]
fn qa_full_scan_progress_filter_sort_status_export_and_history_reopen() {
    let db_path = temp_path("full").with_extension("db");
    let out_dir = temp_path("exports");
    fs::create_dir_all(&out_dir).unwrap();

    // 1. Open controller & verify advisories + rules loaded
    let ctrl = DesktopController::open(&db_path).unwrap();
    let (adv_count, freshness) = ctrl.advisory_info();
    assert!(
        adv_count >= 6,
        "expected seeded advisories, got {adv_count}"
    );
    assert!(
        freshness.starts_with("UNIX "),
        "unexpected freshness: {freshness}"
    );
    assert_eq!(
        ctrl.all_rules().len(),
        19,
        "expected 9 secret + 10 vuln rules"
    );

    // 2. Execute scan with live progress callback
    let mut progress_events = 0usize;
    let mut last_scanned = 0usize;
    let cancel = CancellationToken::new();
    let settings = DesktopSettings::default();
    let report = ctrl
        .execute_scan(
            fixture_dir().to_str().unwrap(),
            &settings,
            &cancel,
            Some(&mut |p| {
                progress_events += 1;
                last_scanned = p.files_scanned;
            }),
        )
        .unwrap();

    assert!(progress_events > 0, "expected progress callbacks");
    assert_eq!(last_scanned, report.metadata.files_scanned);
    assert!(report.dependencies.len() >= 3);
    assert!(report.summary.total >= 10);
    assert!(!report.metadata.cancelled);

    // 3. Filter & sort findings
    let only_sql = ctrl.filtered_sorted_findings("SENTINEL-VULN-001", "severity");
    assert_eq!(only_sql.len(), 1);
    assert_eq!(only_sql[0].rule_id, "SENTINEL-VULN-001");

    let by_path = ctrl.filtered_sorted_findings("", "path");
    assert_eq!(by_path.len(), report.findings.len());
    for pair in by_path.windows(2) {
        assert!(pair[0].file_path <= pair[1].file_path);
    }

    let by_rule = ctrl.filtered_sorted_findings("", "rule");
    for pair in by_rule.windows(2) {
        assert!(pair[0].rule_id <= pair[1].rule_id);
    }

    // 4. Update finding status & verify persistence after reopening SQLite
    let target_id = report.findings[0].id.clone();
    let updated = ctrl
        .set_finding_status(&target_id, FindingStatus::Confirmed)
        .unwrap();
    assert_eq!(updated.status, FindingStatus::Confirmed);

    // 5. Export JSON, HTML, and text reports
    let json_path = out_dir.join("report.json");
    let html_path = out_dir.join("report.html");
    let txt_path = out_dir.join("report.txt");
    ctrl.export_report_to("json", &json_path).unwrap();
    ctrl.export_report_to("html", &html_path).unwrap();
    ctrl.export_report_to("text", &txt_path).unwrap();

    assert!(fs::read_to_string(&json_path).unwrap().contains(&target_id));
    assert!(
        fs::read_to_string(&html_path)
            .unwrap()
            .contains("<!DOCTYPE html>")
    );
    assert!(
        fs::read_to_string(&txt_path)
            .unwrap()
            .contains("POWERPLAYER Sentinel")
    );

    // 6. Simulate app restart & reopen history scan
    drop(ctrl);
    let restarted = DesktopController::open(&db_path).unwrap();
    let history = restarted.list_history(10);
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].scan_id, report.metadata.scan_id);

    let (reopened_findings, reopened_summary) = restarted
        .open_history_scan(&report.metadata.scan_id)
        .expect("historical scan should reopen cleanly");
    assert_eq!(reopened_summary.total, report.summary.total);
    let persisted = reopened_findings
        .iter()
        .find(|f| f.id == target_id)
        .unwrap();
    assert_eq!(persisted.status, FindingStatus::Confirmed);

    // Export should still work after reopening historical scan
    let reopened_json = out_dir.join("reopened.json");
    restarted.export_report_to("json", &reopened_json).unwrap();
    assert!(
        fs::read_to_string(&reopened_json)
            .unwrap()
            .contains("Confirmed")
            || fs::read_to_string(&reopened_json)
                .unwrap()
                .contains("confirmed")
    );

    let _ = fs::remove_file(&db_path);
    let _ = fs::remove_dir_all(&out_dir);
}

#[test]
fn qa_settings_persist_across_restart_and_normalize_invalid_max_size() {
    let db_path = temp_path("settings").with_extension("db");
    let ctrl = DesktopController::open(&db_path).unwrap();

    let saved = ctrl
        .save_settings(DesktopSettings {
            enable_secrets: false,
            enable_rules: true,
            enable_dependencies: false,
            max_file_mb: 0, // invalid -> normalized to 2
        })
        .unwrap();
    assert_eq!(saved.max_file_mb, 2);
    drop(ctrl);

    let restarted = DesktopController::open(&db_path).unwrap();
    let loaded = restarted.load_settings();
    assert!(!loaded.enable_secrets);
    assert!(loaded.enable_rules);
    assert!(!loaded.enable_dependencies);
    assert_eq!(loaded.max_file_mb, 2);

    let _ = fs::remove_file(&db_path);
}

#[test]
fn qa_cancellation_empty_dir_and_invalid_path() {
    let db_path = temp_path("edge").with_extension("db");
    let empty_dir = temp_path("empty");
    fs::create_dir_all(&empty_dir).unwrap();
    let ctrl = DesktopController::open(&db_path).unwrap();
    let settings = DesktopSettings::default();

    // Empty directory
    let report = ctrl
        .execute_scan(
            empty_dir.to_str().unwrap(),
            &settings,
            &CancellationToken::new(),
            None,
        )
        .unwrap();
    assert_eq!(report.metadata.files_scanned, 0);
    assert_eq!(report.summary.total, 0);
    assert!(!report.metadata.cancelled);

    // Pre-cancelled scan
    let cancel = CancellationToken::new();
    cancel.cancel();
    let cancelled = ctrl
        .execute_scan(fixture_dir().to_str().unwrap(), &settings, &cancel, None)
        .unwrap();
    assert!(cancelled.metadata.cancelled);

    // Invalid path returns error cleanly
    let err = ctrl.execute_scan(
        "/definitely/does/not/exist/sentinel",
        &settings,
        &CancellationToken::new(),
        None,
    );
    assert!(err.is_err());

    let _ = fs::remove_file(&db_path);
    let _ = fs::remove_dir_all(&empty_dir);
}

#[cfg(unix)]
#[test]
fn qa_unreadable_file_reports_error_without_crashing() {
    use std::os::unix::fs::PermissionsExt;

    let db_path = temp_path("unreadable").with_extension("db");
    let dir = temp_path("unreadable_dir");
    fs::create_dir_all(&dir).unwrap();
    let secret_file = dir.join("locked.py");
    fs::write(&secret_file, "import os\n").unwrap();
    fs::set_permissions(&secret_file, fs::Permissions::from_mode(0o000)).unwrap();

    let ctrl = DesktopController::open(&db_path).unwrap();
    let res = ctrl
        .execute_scan(
            dir.to_str().unwrap(),
            &DesktopSettings::default(),
            &CancellationToken::new(),
            None,
        )
        .unwrap();

    // Restore perms so cleanup succeeds
    fs::set_permissions(&secret_file, fs::Permissions::from_mode(0o644)).unwrap();

    // Non-root users must see a read error recorded cleanly without crashing
    if unsafe { libc_geteuid() } != 0 {
        assert!(
            !res.errors.is_empty(),
            "expected read error for chmod 000 file"
        );
    }

    let _ = fs::remove_file(&db_path);
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
unsafe extern "C" {
    #[link_name = "geteuid"]
    fn libc_geteuid() -> u32;
}
