use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use sentinel_cli::run_scan_with_db;
use sentinel_core::{
    Advisory, FindingCategory, PRODUCT_NAME, PRODUCT_VERSION, RuleMetadata, ScanConfig, Severity,
};
use sentinel_database::SentinelDatabase;
use sentinel_reporting::{ReportFormat, render_report};
use std::fs;
use std::path::{Path, PathBuf};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "sentinel",
    about = "POWERPLAYER Sentinel — Offline-first developer security analyzer",
    version = PRODUCT_VERSION
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Scan a local project directory for secrets, vulnerabilities, and vulnerable dependencies.
    Scan {
        /// Path to the project directory to analyze (read-only).
        path: PathBuf,
        /// Output format: text, json, or html.
        #[arg(short, long, default_value = "text")]
        format: ReportFormat,
        /// Write the report to a file instead of stdout.
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Path to local SQLite database for history and offline advisories.
        #[arg(long, default_value_os_t = default_db_path())]
        db: PathBuf,
        /// Disable secret detection.
        #[arg(long)]
        no_secrets: bool,
        /// Disable static vulnerability rules.
        #[arg(long)]
        no_rules: bool,
        /// Disable dependency auditing.
        #[arg(long)]
        no_deps: bool,
        /// Only include findings at or above this severity.
        #[arg(long)]
        min_severity: Option<Severity>,
        /// Do not record this scan in local SQLite history.
        #[arg(long)]
        no_history: bool,
    },
    /// Inspect built-in security detection rules.
    Rules {
        #[command(subcommand)]
        action: RulesAction,
    },
    /// Display POWERPLAYER Sentinel version information.
    Version,
    /// Inspect or update the local offline vulnerability advisory database.
    Database {
        #[command(subcommand)]
        action: DatabaseAction,
    },
    /// List previous scans saved in the local SQLite database.
    History {
        /// Path to local SQLite database.
        #[arg(long, default_value_os_t = default_db_path())]
        db: PathBuf,
        /// Maximum number of entries to show.
        #[arg(short, long, default_value_t = 20)]
        limit: usize,
    },
}

#[derive(Debug, Subcommand)]
enum RulesAction {
    /// List all built-in rules.
    List {
        /// Filter by category: all, secret, or vulnerability.
        #[arg(long, default_value = "all")]
        category: String,
        /// Output format: text or json.
        #[arg(short, long, default_value = "text")]
        format: String,
    },
}

#[derive(Debug, Subcommand)]
enum DatabaseAction {
    /// Show offline advisory database location, count, and freshness.
    Status {
        #[arg(long, default_value_os_t = default_db_path())]
        db: PathBuf,
    },
    /// Seed default verified advisories or import a local JSON advisory bundle (no hidden network calls).
    Update {
        #[arg(long, default_value_os_t = default_db_path())]
        db: PathBuf,
        /// Import advisories from a local JSON file containing an array of Advisory objects.
        #[arg(long)]
        import: Option<PathBuf>,
    },
}

fn default_db_path() -> PathBuf {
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

fn main() -> Result<()> {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let cli = Cli::parse();
    match cli.command {
        Commands::Scan {
            path,
            format,
            output,
            db,
            no_secrets,
            no_rules,
            no_deps,
            min_severity,
            no_history,
        } => {
            let mut config = ScanConfig::new(&path);
            config.enable_secrets = !no_secrets;
            config.enable_rules = !no_rules;
            config.enable_dependencies = !no_deps;

            let mut database = SentinelDatabase::open(&db)
                .with_context(|| format!("failed to open {}", db.display()))?;
            let mut report = run_scan_with_db(&config, &mut database, !no_history)
                .with_context(|| format!("scan failed for {}", path.display()))?;

            if let Some(min) = min_severity {
                report.findings.retain(|f| f.severity >= min);
                report.summary = sentinel_core::SeveritySummary::from_findings(&report.findings);
            }

            let rendered = render_report(&report, format)?;
            if let Some(out_path) = output {
                write_report_file(&out_path, &rendered)?;
                eprintln!("Report written to {}", out_path.display());
            } else {
                print!("{rendered}");
            }
        }
        Commands::Rules { action } => match action {
            RulesAction::List { category, format } => {
                let mut rules: Vec<RuleMetadata> = Vec::new();
                let cat = category.to_ascii_lowercase();
                if cat == "all" || cat == "secret" || cat == "secrets" {
                    rules.extend(sentinel_secrets::builtin_rules_metadata());
                }
                if cat == "all"
                    || cat == "vulnerability"
                    || cat == "vuln"
                    || cat == "vulnerabilities"
                {
                    rules.extend(sentinel_rules::all_rules());
                }
                if format.eq_ignore_ascii_case("json") {
                    println!("{}", serde_json::to_string_pretty(&rules)?);
                } else {
                    for r in rules {
                        let cat_label = match r.category {
                            FindingCategory::Secret => "SECRET",
                            FindingCategory::Vulnerability => "VULN",
                            FindingCategory::Dependency => "DEP",
                        };
                        println!(
                            "{:<18} [{:<6}] {:<13} {}",
                            r.id, cat_label, r.severity, r.name
                        );
                    }
                }
            }
        },
        Commands::Version => {
            println!("{PRODUCT_NAME} v{PRODUCT_VERSION}");
        }
        Commands::Database { action } => match action {
            DatabaseAction::Status { db } => {
                let mut database = SentinelDatabase::open(&db)?;
                database.seed_default_advisories_if_empty()?;
                let count = database.advisory_count()?;
                let updated = database.advisory_db_updated_at()?;
                println!("Database path:   {}", db.display());
                println!("Advisory count:  {count}");
                println!(
                    "Last updated:    {}",
                    updated
                        .map(|t| format!("UNIX {t}"))
                        .unwrap_or_else(|| "never".into())
                );
                println!("Mode:            offline-first (no background network access)");
            }
            DatabaseAction::Update { db, import } => {
                let mut database = SentinelDatabase::open(&db)?;
                if let Some(bundle_path) = import {
                    let raw = fs::read_to_string(&bundle_path)
                        .with_context(|| format!("failed to read {}", bundle_path.display()))?;
                    let advisories: Vec<Advisory> = serde_json::from_str(&raw).with_context(
                        || "advisory bundle must be a JSON array of Advisory objects",
                    )?;
                    let n = database.upsert_advisories(&advisories)?;
                    println!(
                        "Imported {n} advisories from {} into {}",
                        bundle_path.display(),
                        db.display()
                    );
                } else {
                    let n = database
                        .upsert_advisories(&sentinel_database::seed_verified_advisories())?;
                    println!(
                        "Refreshed local verified seed database ({n} advisories) at {}.",
                        db.display()
                    );
                    println!(
                        "Tip: to import newer offline advisories, pass `--import <advisories.json>`."
                    );
                }
            }
        },
        Commands::History { db, limit } => {
            let database = SentinelDatabase::open(&db)?;
            let scans = database.list_scans(limit)?;
            if scans.is_empty() {
                println!("No scan history recorded in {}.", db.display());
            } else {
                for s in scans {
                    println!(
                        "{} | {} | files: {} | total: {} (C:{} H:{} M:{} L:{}) | {} ms",
                        s.scan_id,
                        s.target_path,
                        s.files_scanned,
                        s.summary.total,
                        s.summary.critical,
                        s.summary.high,
                        s.summary.medium,
                        s.summary.low,
                        s.duration_ms
                    );
                }
            }
        }
    }

    Ok(())
}

fn write_report_file(path: &Path, contents: &str) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, contents)?;
    Ok(())
}
