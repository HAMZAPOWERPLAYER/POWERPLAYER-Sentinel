use sentinel_core::{Finding, FindingStatus, SeveritySummary};
use sentinel_desktop::{DesktopController, DesktopSettings, default_db_path};
use sentinel_scanner::CancellationToken;
use slint::{ModelRc, SharedString, VecModel};
use std::path::Path;
use std::sync::Arc;
use std::thread;

slint::include_modules!();

fn main() -> Result<(), slint::PlatformError> {
    let ui = MainWindow::new()?;
    let controller = Arc::new(
        DesktopController::open(&default_db_path()).expect("failed to open Sentinel SQLite DB"),
    );

    // Load persisted settings from SQLite
    let settings = controller.load_settings();
    ui.set_enable_secrets(settings.enable_secrets);
    ui.set_enable_rules(settings.enable_rules);
    ui.set_enable_dependencies(settings.enable_dependencies);
    ui.set_max_file_mb(settings.max_file_mb.to_string().into());

    // Load advisory DB info
    let (adv_count, freshness) = controller.advisory_info();
    ui.set_advisory_count(adv_count as i32);
    ui.set_db_freshness(SharedString::from(freshness));

    // Populate real rules from sentinel-secrets & sentinel-rules
    let rule_rows: Vec<RuleRow> = controller
        .all_rules()
        .into_iter()
        .map(|(id, cat, sev, name, desc)| RuleRow {
            id: id.into(),
            category: cat.into(),
            severity: sev.into(),
            name: name.into(),
            description: desc.into(),
        })
        .collect();
    ui.set_rules(ModelRc::new(VecModel::from(rule_rows)));

    // 1. Start scan on background thread with live progress & cooperative cancellation
    {
        let ui_handle = ui.as_weak();
        let ctrl = Arc::clone(&controller);
        ui.on_start_scan(move |target| {
            let Some(ui) = ui_handle.upgrade() else {
                return;
            };
            let max_file_mb = ui
                .get_max_file_mb()
                .trim()
                .parse::<u64>()
                .ok()
                .filter(|&n| n >= 1)
                .unwrap_or(2);
            let settings = DesktopSettings {
                enable_secrets: ui.get_enable_secrets(),
                enable_rules: ui.get_enable_rules(),
                enable_dependencies: ui.get_enable_dependencies(),
                max_file_mb,
            };

            let token = CancellationToken::new();
            *ctrl.active_cancel.lock().unwrap() = Some(token.clone());

            ui.set_scanning(true);
            ui.set_files_discovered(0);
            ui.set_files_scanned(0);
            ui.set_current_file("Discovering files...".into());
            ui.set_status_text("Scanning...".into());

            let ui_bg = ui_handle.clone();
            let ctrl_bg = Arc::clone(&ctrl);
            let target_str = target.to_string();

            thread::spawn(move || {
                let ui_prog = ui_bg.clone();
                let mut on_progress = |p: &sentinel_core::ScanProgress| {
                    let discovered = p.files_discovered as i32;
                    let scanned = p.files_scanned as i32;
                    let count = p.findings_count as i32;
                    let cur = p.current_file.clone();
                    let _ = slint::invoke_from_event_loop({
                        let ui_prog = ui_prog.clone();
                        move || {
                            if let Some(ui) = ui_prog.upgrade() {
                                ui.set_files_discovered(discovered);
                                ui.set_files_scanned(scanned);
                                ui.set_total_findings(count);
                                ui.set_current_file(cur.into());
                            }
                        }
                    });
                };

                let res =
                    ctrl_bg.execute_scan(&target_str, &settings, &token, Some(&mut on_progress));
                let _ = slint::invoke_from_event_loop(move || {
                    let Some(ui) = ui_bg.upgrade() else {
                        return;
                    };
                    ui.set_scanning(false);
                    match res {
                        Ok(report) => {
                            ui.set_active_scan_id(report.metadata.scan_id.clone().into());
                            ui.set_files_discovered(report.metadata.files_discovered as i32);
                            ui.set_files_scanned(report.metadata.files_scanned as i32);
                            apply_summary(&ui, &report.summary);
                            ui.set_findings(to_finding_model(&report.findings));
                            ui.set_dependencies(to_dep_model(&report.dependencies));

                            let status = if report.metadata.cancelled {
                                "Scan cancelled".into()
                            } else if !report.errors.is_empty() {
                                format!(
                                    "Complete with {} read error(s) ({} ms)",
                                    report.errors.len(),
                                    report.metadata.duration_ms
                                )
                            } else {
                                format!("Scan complete ({} ms)", report.metadata.duration_ms)
                            };
                            ui.set_status_text(status.into());
                        }
                        Err(err) => {
                            ui.set_status_text(format!("Scan error: {err}").into());
                        }
                    }
                });
            });
        });
    }

    // 2. Cancel active scan
    {
        let ctrl = Arc::clone(&controller);
        let ui_handle = ui.as_weak();
        ui.on_cancel_scan(move || {
            if let Some(token) = ctrl.active_cancel.lock().unwrap().as_ref() {
                token.cancel();
            }
            if let Some(ui) = ui_handle.upgrade() {
                ui.set_status_text("Cancellation requested...".into());
            }
        });
    }

    // 3. Real-time findings search/filter
    {
        let ui_handle = ui.as_weak();
        let ctrl = Arc::clone(&controller);
        ui.on_filter_findings(move |query| {
            let Some(ui) = ui_handle.upgrade() else {
                return;
            };
            let mode = ctrl.current_sort.lock().unwrap().clone();
            let list = ctrl.filtered_sorted_findings(query.as_str(), &mode);
            ui.set_findings(to_finding_model(&list));
        });
    }

    // 3b. Findings sort
    {
        let ui_handle = ui.as_weak();
        let ctrl = Arc::clone(&controller);
        ui.on_sort_findings(move |mode| {
            let Some(ui) = ui_handle.upgrade() else {
                return;
            };
            *ctrl.current_sort.lock().unwrap() = mode.to_string();
            let query = ui.get_search_query().to_string();
            let list = ctrl.filtered_sorted_findings(&query, mode.as_str());
            ui.set_findings(to_finding_model(&list));
            ui.set_status_text(format!("Sorted findings by {mode}").into());
        });
    }

    // 4. Select finding by stable ID
    {
        let ui_handle = ui.as_weak();
        let ctrl = Arc::clone(&controller);
        ui.on_select_finding(move |id| {
            let Some(ui) = ui_handle.upgrade() else {
                return;
            };
            if let Some(f) = ctrl
                .active_findings
                .lock()
                .unwrap()
                .iter()
                .find(|f| f.id == id.as_str())
            {
                ui.set_selected_finding(to_finding_row(f));
            }
        });
    }

    // 5. Update finding status in SQLite + UI
    {
        let ui_handle = ui.as_weak();
        let ctrl = Arc::clone(&controller);
        ui.on_update_finding_status(move |id, status_str| {
            let Some(ui) = ui_handle.upgrade() else {
                return;
            };
            let Ok(new_status) = status_str.parse::<FindingStatus>() else {
                return;
            };
            if let Some(updated) = ctrl.set_finding_status(id.as_str(), new_status) {
                ui.set_selected_finding(to_finding_row(&updated));
                let query = ui.get_search_query().to_string();
                let mode = ctrl.current_sort.lock().unwrap().clone();
                let list = ctrl.filtered_sorted_findings(&query, &mode);
                ui.set_findings(to_finding_model(&list));
                ui.set_status_text(
                    format!("Updated {} → {}", updated.rule_id, updated.status).into(),
                );
            }
        });
    }

    // 6. Refresh scan history from SQLite
    {
        let ui_handle = ui.as_weak();
        let ctrl = Arc::clone(&controller);
        ui.on_refresh_history(move || {
            let Some(ui) = ui_handle.upgrade() else {
                return;
            };
            let rows: Vec<HistoryRow> = ctrl
                .list_history(25)
                .into_iter()
                .map(|e| HistoryRow {
                    scan_id: e.scan_id.into(),
                    target: e.target_path.into(),
                    files: e.files_scanned as i32,
                    total: e.summary.total as i32,
                    duration_ms: e.duration_ms as i32,
                })
                .collect();
            ui.set_history(ModelRc::new(VecModel::from(rows)));
        });
    }

    // 7. Reopen a historical scan's findings + exportable report state from SQLite
    {
        let ui_handle = ui.as_weak();
        let ctrl = Arc::clone(&controller);
        ui.on_open_history_scan(move |scan_id| {
            let Some(ui) = ui_handle.upgrade() else {
                return;
            };
            if let Some((findings, summary)) = ctrl.open_history_scan(scan_id.as_str()) {
                ui.set_active_scan_id(scan_id);
                ui.set_search_query("".into());
                apply_summary(&ui, &summary);
                ui.set_findings(to_finding_model(&findings));
                ui.set_status_text("Loaded historical scan from SQLite".into());
            } else {
                ui.set_status_text("Failed to load historical scan".into());
            }
        });
    }

    // 8. Save settings to SQLite (with validation)
    {
        let ui_handle = ui.as_weak();
        let ctrl = Arc::clone(&controller);
        ui.on_save_settings(move || {
            let Some(ui) = ui_handle.upgrade() else {
                return;
            };
            let raw_mb = ui.get_max_file_mb().trim().to_string();
            let parsed_mb = raw_mb.parse::<u64>().ok().filter(|&n| n >= 1);
            let settings = DesktopSettings {
                enable_secrets: ui.get_enable_secrets(),
                enable_rules: ui.get_enable_rules(),
                enable_dependencies: ui.get_enable_dependencies(),
                max_file_mb: parsed_mb.unwrap_or(2),
            };
            match ctrl.save_settings(settings) {
                Ok(saved) => {
                    ui.set_max_file_mb(saved.max_file_mb.to_string().into());
                    let msg = if parsed_mb.is_none() {
                        "Invalid max size; reset to 2 MiB and saved"
                    } else {
                        "Settings saved to local SQLite"
                    };
                    ui.set_status_text(msg.into());
                }
                Err(err) => {
                    ui.set_status_text(format!("Settings error: {err}").into());
                }
            }
        });
    }

    // 9. Export report (HTML / JSON / Text)
    {
        let ui_handle = ui.as_weak();
        let ctrl = Arc::clone(&controller);
        ui.on_export_report(move |fmt| {
            let Some(ui) = ui_handle.upgrade() else {
                return;
            };
            let ext = match fmt.as_str() {
                "json" => "json",
                "html" => "html",
                _ => "txt",
            };
            let out_name = format!("sentinel-report.{ext}");
            match ctrl.export_report_to(fmt.as_str(), Path::new(&out_name)) {
                Ok(_) => ui.set_status_text(format!("Exported {out_name}").into()),
                Err(err) => ui.set_status_text(err.into()),
            }
        });
    }

    ui.run()
}

fn apply_summary(ui: &MainWindow, s: &SeveritySummary) {
    ui.set_total_findings(s.total as i32);
    ui.set_critical_count(s.critical as i32);
    ui.set_high_count(s.high as i32);
    ui.set_medium_count(s.medium as i32);
    ui.set_low_count(s.low as i32);
}

fn to_finding_row(f: &Finding) -> FindingRow {
    FindingRow {
        id: f.id.clone().into(),
        severity: f.severity.to_string().into(),
        rule_id: f.rule_id.clone().into(),
        title: f.rule_name.clone().into(),
        location: format!("{}:{}", f.file_path, f.line).into(),
        snippet: f.snippet.clone().into(),
        description: f.description.clone().into(),
        explanation: f.explanation.clone().into(),
        remediation: f.remediation.clone().into(),
        confidence: f.confidence.to_string().into(),
        status: f.status.to_string().into(),
    }
}

fn to_finding_model(list: &[Finding]) -> ModelRc<FindingRow> {
    let rows: Vec<FindingRow> = list.iter().map(to_finding_row).collect();
    ModelRc::new(VecModel::from(rows))
}

fn to_dep_model(list: &[sentinel_core::Dependency]) -> ModelRc<DepRow> {
    let rows: Vec<DepRow> = list
        .iter()
        .map(|d| DepRow {
            ecosystem: d.ecosystem.to_string().into(),
            name: d.name.clone().into(),
            version: d.version.clone().into(),
            manifest: d.manifest_path.clone().into(),
        })
        .collect();
    ModelRc::new(VecModel::from(rows))
}
