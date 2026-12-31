# POWERPLAYER Sentinel

**Developer:** HAMZA POWERPLAYER  
**Primary language:** Rust (stable, Edition 2024)  
**Category:** Offline-first, privacy-focused developer security analysis

POWERPLAYER Sentinel scans local software projects **read-only** to detect exposed secrets, common security vulnerabilities, and vulnerable dependencies across Rust, Node.js, Python, and Java/Kotlin.

## Key Properties

- **Offline-first & private:** No account, no cloud upload, no telemetry, no hidden network requests.
- **Safe static analysis:** Never modifies scanned files and never executes scanned project code.
- **Automatic secret redaction:** Full secret values are never printed in logs or reports.
- **Bundled SQLite persistence:** Stores scan history, settings, finding statuses, and cached advisories locally.
- **Multi-format reporting:** JSON, XSS-safe dark-charcoal HTML, and plain text.

## Workspace Crates

| Crate | Purpose |
|---|---|
| `sentinel-core` | Shared types, severity/status enums, redaction helpers, errors |
| `sentinel-scanner` | Ignore-aware, read-only traversal, binary skipping, cancellation |
| `sentinel-secrets` | 9 built-in secret rules + custom JSON rules + redaction/entropy |
| `sentinel-rules` | 10 static-analysis vulnerability categories with comment/safe filtering |
| `sentinel-dependencies` | Rust, Node.js, Python, Java/Kotlin manifest/lockfile parsing & matching |
| `sentinel-database` | Bundled SQLite storage (history, settings, offline advisories) |
| `sentinel-reporting` | JSON, HTML, and plain-text report renderers |
| `sentinel-cli` | `sentinel` CLI binary and shared scan orchestrator |
| `apps/sentinel-desktop` | Slint desktop GUI (10 screens, excluded until `-dev` libs installed) |

## Quick Start (CLI)

```bash
cargo run --bin sentinel -- version
cargo run --bin sentinel -- rules list
cargo run --bin sentinel -- database status
cargo run --bin sentinel -- scan ./fixtures/sample-project
cargo run --bin sentinel -- scan ./fixtures/sample-project --format json
cargo run --bin sentinel -- scan ./fixtures/sample-project --format html --output report.html
```

## Desktop GUI (Slint)

See [apps/sentinel-desktop/README.md](apps/sentinel-desktop/README.md) for the Linux `-dev` packages required before compiling the desktop UI.

## Verification

```bash
cargo fmt --check
cargo check --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```
