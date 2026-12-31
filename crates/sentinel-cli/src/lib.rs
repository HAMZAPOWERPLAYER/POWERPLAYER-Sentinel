//! Reusable scan orchestrator shared between `sentinel-cli` and `sentinel-desktop`.

use sentinel_core::{
    Advisory, Dependency, Finding, PRODUCT_NAME, PRODUCT_VERSION, ScanConfig, ScanMetadata,
    ScanProgress, ScanReport, SentinelError, SeveritySummary, unix_timestamp_now,
};
use sentinel_database::SentinelDatabase;
use sentinel_dependencies::{is_supported_manifest, match_advisories, parse_manifest};
use sentinel_scanner::{CancellationToken, discover_files, read_file_lossy};
use sentinel_secrets::SecretScanner;
use std::time::Instant;

/// Executes a complete, offline-first security scan using the configured modules.
pub fn run_scan<'a, 'b>(
    config: &ScanConfig,
    advisories: &[Advisory],
    advisory_db_updated_at: Option<u64>,
    cancel: Option<&CancellationToken>,
    mut on_progress: Option<&'a mut (dyn FnMut(&ScanProgress) + 'b)>,
) -> Result<ScanReport, SentinelError> {
    let started_instant = Instant::now();
    let started_at_unix = unix_timestamp_now();

    let discovery = discover_files(config, cancel, on_progress.as_deref_mut())?;
    let mut errors = discovery.errors;
    let mut findings: Vec<Finding> = Vec::new();
    let mut dependencies: Vec<Dependency> = Vec::new();
    let secret_scanner = SecretScanner::new();

    let mut progress = ScanProgress {
        files_discovered: discovery.files.len(),
        ..ScanProgress::default()
    };
    let mut cancelled = discovery.cancelled;

    for file in &discovery.files {
        if cancel.is_some_and(CancellationToken::is_cancelled) {
            cancelled = true;
            progress.cancelled = true;
            if let Some(cb) = on_progress.as_deref_mut() {
                cb(&progress);
            }
            break;
        }

        progress.current_file = file.relative_path.clone();
        let content = match read_file_lossy(&file.path) {
            Ok(c) => c,
            Err(err) => {
                errors.push(err.to_string());
                continue;
            }
        };

        if config.enable_secrets {
            findings.extend(secret_scanner.scan_content(
                &file.relative_path,
                &content,
                file.language,
            ));
        }

        if config.enable_rules {
            findings.extend(sentinel_rules::scan_content(
                &file.relative_path,
                &content,
                file.language,
            ));
        }

        if config.enable_dependencies
            && let Some(file_name) = file.path.file_name().and_then(|n| n.to_str())
            && is_supported_manifest(file_name)
        {
            dependencies.extend(parse_manifest(file_name, &file.relative_path, &content));
        }

        progress.files_scanned += 1;
        progress.bytes_scanned += file.size_bytes;
        progress.findings_count = findings.len();
        if let Some(cb) = on_progress.as_deref_mut() {
            cb(&progress);
        }
    }

    if config.enable_dependencies && !dependencies.is_empty() && !advisories.is_empty() {
        findings.extend(match_advisories(&dependencies, advisories));
    }

    let summary = SeveritySummary::from_findings(&findings);
    let duration_ms = started_instant.elapsed().as_millis() as u64;
    let scan_id = format!("scan-{started_at_unix}-{duration_ms}");

    let mut report = ScanReport {
        product: PRODUCT_NAME.to_string(),
        version: PRODUCT_VERSION.to_string(),
        metadata: ScanMetadata {
            scan_id,
            target_path: config.target_path.to_string_lossy().into_owned(),
            started_at_unix,
            duration_ms,
            files_discovered: discovery.files.len(),
            files_scanned: progress.files_scanned,
            files_skipped: discovery.skipped,
            errors_count: errors.len(),
            cancelled,
            advisory_db_updated_at,
        },
        summary,
        findings,
        dependencies,
        errors,
    };
    report.sort_findings();
    Ok(report)
}

/// Convenience helper that opens SQLite, seeds default verified advisories if empty, and runs a scan.
pub fn run_scan_with_db(
    config: &ScanConfig,
    db: &mut SentinelDatabase,
    save_history: bool,
) -> Result<ScanReport, SentinelError> {
    db.seed_default_advisories_if_empty()?;
    let advisories = db.all_advisories()?;
    let updated_at = db.advisory_db_updated_at()?;
    let report = run_scan(config, &advisories, updated_at, None, None)?;
    if save_history {
        db.save_scan(&report)?;
    }
    Ok(report)
}
