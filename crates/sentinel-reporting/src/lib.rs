//! Report generators (JSON, HTML, plain text) for POWERPLAYER Sentinel.
//!
//! All HTML output escapes untrusted content to prevent XSS.

use sentinel_core::{ScanReport, SentinelError, Severity};
use std::fmt::Write as _;
use std::str::FromStr;

/// Supported report output formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportFormat {
    Text,
    Json,
    Html,
}

impl FromStr for ReportFormat {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "text" | "txt" | "plain" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            "html" | "htm" => Ok(Self::Html),
            other => Err(format!(
                "unsupported report format '{other}' (expected text, json, or html)"
            )),
        }
    }
}

/// Renders a [`ScanReport`] in the requested format.
pub fn render_report(report: &ScanReport, format: ReportFormat) -> Result<String, SentinelError> {
    match format {
        ReportFormat::Json => Ok(serde_json::to_string_pretty(report)?),
        ReportFormat::Text => Ok(render_text(report)),
        ReportFormat::Html => Ok(render_html(report)),
    }
}

/// Renders a clean plain-text report suitable for terminals or log archives.
pub fn render_text(report: &ScanReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} v{} — Security Scan Report",
        report.product, report.version
    );
    let _ = writeln!(
        out,
        "============================================================"
    );
    let _ = writeln!(out, "Scan ID:        {}", report.metadata.scan_id);
    let _ = writeln!(out, "Target:         {}", report.metadata.target_path);
    let _ = writeln!(out, "Duration:       {} ms", report.metadata.duration_ms);
    let _ = writeln!(
        out,
        "Files:          {} scanned / {} discovered ({} skipped)",
        report.metadata.files_scanned,
        report.metadata.files_discovered,
        report.metadata.files_skipped
    );
    let _ = writeln!(
        out,
        "Dependencies:   {} discovered",
        report.dependencies.len()
    );
    let _ = writeln!(
        out,
        "Advisory DB:    {}",
        report
            .metadata
            .advisory_db_updated_at
            .map(|t| format!("UNIX {t}"))
            .unwrap_or_else(|| "not initialized".into())
    );
    if report.metadata.cancelled {
        let _ = writeln!(out, "Status:         CANCELLED");
    }
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "Summary: {} total | Critical: {} | High: {} | Medium: {} | Low: {} | Info: {}",
        report.summary.total,
        report.summary.critical,
        report.summary.high,
        report.summary.medium,
        report.summary.low,
        report.summary.informational
    );
    let _ = writeln!(
        out,
        "------------------------------------------------------------"
    );

    if report.findings.is_empty() {
        let _ = writeln!(out, "No security findings detected.");
    } else {
        for f in &report.findings {
            let _ = writeln!(
                out,
                "[{}] {} — {} ({}:{})",
                f.severity, f.rule_id, f.rule_name, f.file_path, f.line
            );
            let _ = writeln!(
                out,
                "  Category:    {} | Confidence: {} | Status: {}",
                f.category, f.confidence, f.status
            );
            let _ = writeln!(out, "  Evidence:    {}", f.snippet);
            let _ = writeln!(out, "  Description: {}", f.description);
            let _ = writeln!(out, "  Remediation: {}", f.remediation);
            let _ = writeln!(out);
        }
    }

    if !report.errors.is_empty() {
        let _ = writeln!(out, "Errors ({}):", report.errors.len());
        for err in &report.errors {
            let _ = writeln!(out, "  - {err}");
        }
    }

    out
}

/// Renders a self-contained, XSS-safe dark-charcoal HTML report.
pub fn render_html(report: &ScanReport) -> String {
    let mut rows = String::new();
    for f in &report.findings {
        let badge_class = match f.severity {
            Severity::Critical => "sev-critical",
            Severity::High => "sev-high",
            Severity::Medium => "sev-medium",
            Severity::Low => "sev-low",
            Severity::Informational => "sev-info",
        };
        let _ = write!(
            rows,
            r#"<tr>
<td><span class="badge {badge_class}">{sev}</span></td>
<td class="mono">{rule}</td>
<td class="mono">{path}:{line}</td>
<td><strong>{name}</strong><div class="muted">{desc}</div><code class="snippet">{snip}</code><div class="remed"><strong>Remediation:</strong> {remed}</div></td>
<td>{conf}</td>
</tr>
"#,
            sev = escape_html(&f.severity.to_string()),
            rule = escape_html(&f.rule_id),
            path = escape_html(&f.file_path),
            line = f.line,
            name = escape_html(&f.rule_name),
            desc = escape_html(&f.description),
            snip = escape_html(&f.snippet),
            remed = escape_html(&f.remediation),
            conf = escape_html(&f.confidence.to_string()),
        );
    }

    if rows.is_empty() {
        rows.push_str(
            r#"<tr><td colspan="5" class="muted">No security findings detected.</td></tr>"#,
        );
    }

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{product} — Scan Report</title>
<style>
  :root {{ color-scheme: dark; }}
  body {{ margin: 0; font-family: system-ui, -apple-system, sans-serif; background: #121417; color: #e6e9ef; }}
  .wrap {{ max-width: 1200px; margin: 0 auto; padding: 28px; }}
  header {{ display: flex; justify-content: space-between; align-items: baseline; border-bottom: 1px solid #2a2f37; padding-bottom: 16px; margin-bottom: 24px; }}
  h1 {{ margin: 0; font-size: 22px; letter-spacing: 0.04em; color: #e67e22; }}
  .meta {{ color: #9aa3b2; font-size: 13px; }}
  .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr)); gap: 12px; margin-bottom: 24px; }}
  .card {{ background: #1a1d22; border: 1px solid #2a2f37; border-radius: 8px; padding: 14px; }}
  .card .label {{ font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; color: #9aa3b2; }}
  .card .val {{ font-size: 24px; font-weight: 700; margin-top: 4px; }}
  .val.ok {{ color: #2ecc71; }}
  .val.crit {{ color: #ff6b6b; }}
  .val.high {{ color: #e67e22; }}
  table {{ width: 100%; border-collapse: collapse; background: #1a1d22; border: 1px solid #2a2f37; border-radius: 8px; overflow: hidden; }}
  th, td {{ text-align: left; vertical-align: top; padding: 12px; border-bottom: 1px solid #2a2f37; font-size: 13px; }}
  th {{ background: #15181c; color: #9aa3b2; font-weight: 600; text-transform: uppercase; font-size: 11px; letter-spacing: 0.05em; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, monospace; font-size: 12px; white-space: nowrap; }}
  .muted {{ color: #9aa3b2; margin-top: 4px; }}
  .snippet {{ display: block; margin-top: 6px; padding: 6px 8px; background: #121417; border: 1px solid #2a2f37; border-radius: 4px; font-size: 12px; color: #f5b971; word-break: break-all; }}
  .remed {{ margin-top: 6px; color: #b7d8c5; font-size: 12px; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: 700; text-transform: uppercase; }}
  .sev-critical {{ background: #4a1c1c; color: #ff8080; }}
  .sev-high {{ background: #472c12; color: #f5a65b; }}
  .sev-medium {{ background: #3f3616; color: #f0d264; }}
  .sev-low {{ background: #193829; color: #67d699; }}
  .sev-info {{ background: #1c2c3f; color: #7bb4f0; }}
  footer {{ margin-top: 24px; color: #7d8696; font-size: 12px; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>{product} v{version}</h1>
      <div class="meta">Target: {target} &bull; Scan ID: {scan_id} &bull; {files_scanned}/{files_discovered} files &bull; {duration} ms</div>
    </div>
    <div class="meta">Offline-First Static Analysis Report</div>
  </header>
  <section class="cards">
    <div class="card"><div class="label">Total</div><div class="val {total_cls}">{total}</div></div>
    <div class="card"><div class="label">Critical</div><div class="val crit">{critical}</div></div>
    <div class="card"><div class="label">High</div><div class="val high">{high}</div></div>
    <div class="card"><div class="label">Medium</div><div class="val">{medium}</div></div>
    <div class="card"><div class="label">Low</div><div class="val">{low}</div></div>
    <div class="card"><div class="label">Dependencies</div><div class="val">{deps}</div></div>
  </section>
  <table>
    <thead><tr><th>Severity</th><th>Rule ID</th><th>Location</th><th>Finding</th><th>Confidence</th></tr></thead>
    <tbody>
      {rows}
    </tbody>
  </table>
  <footer>Generated locally by {product}. Secrets are automatically redacted. No source code leaves your machine.</footer>
</div>
</body>
</html>
"#,
        product = escape_html(&report.product),
        version = escape_html(&report.version),
        target = escape_html(&report.metadata.target_path),
        scan_id = escape_html(&report.metadata.scan_id),
        files_scanned = report.metadata.files_scanned,
        files_discovered = report.metadata.files_discovered,
        duration = report.metadata.duration_ms,
        total_cls = if report.summary.total == 0 { "ok" } else { "" },
        total = report.summary.total,
        critical = report.summary.critical,
        high = report.summary.high,
        medium = report.summary.medium,
        low = report.summary.low,
        deps = report.dependencies.len(),
        rows = rows,
    )
}

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_core::{
        Confidence, Finding, FindingCategory, FindingStatus, Language, PRODUCT_NAME,
        PRODUCT_VERSION, ScanMetadata, SeveritySummary,
    };

    fn sample_report() -> ScanReport {
        let f = Finding {
            id: "F-1".into(),
            rule_id: "SENTINEL-SEC-001".into(),
            rule_name: "AWS Key".into(),
            category: FindingCategory::Secret,
            severity: Severity::Critical,
            confidence: Confidence::High,
            file_path: "src/<evil>.rs".into(),
            line: 5,
            column: 1,
            snippet: "Matched value: AKIA…[REDACTED:20 chars]…LE".into(),
            description: "Hardcoded <script>alert(1)</script>".into(),
            explanation: "e".into(),
            remediation: "Rotate key".into(),
            status: FindingStatus::Open,
            language: Language::Rust,
        };
        ScanReport {
            product: PRODUCT_NAME.into(),
            version: PRODUCT_VERSION.into(),
            metadata: ScanMetadata {
                scan_id: "scan-1".into(),
                target_path: "/demo".into(),
                started_at_unix: 100,
                duration_ms: 12,
                files_discovered: 1,
                files_scanned: 1,
                files_skipped: 0,
                errors_count: 0,
                cancelled: false,
                advisory_db_updated_at: Some(100),
            },
            summary: SeveritySummary::from_findings(std::slice::from_ref(&f)),
            findings: vec![f],
            dependencies: Vec::new(),
            errors: Vec::new(),
        }
    }

    #[test]
    fn renders_json_text_and_escaped_html() {
        let report = sample_report();
        let json = render_report(&report, ReportFormat::Json).unwrap();
        assert!(json.contains("SENTINEL-SEC-001"));

        let text = render_report(&report, ReportFormat::Text).unwrap();
        assert!(text.contains("Critical: 1"));

        let html = render_report(&report, ReportFormat::Html).unwrap();
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("REDACTED"));
    }
}
