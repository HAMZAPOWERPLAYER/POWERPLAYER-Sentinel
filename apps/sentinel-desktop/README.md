# POWERPLAYER Sentinel Desktop (Slint)

Standalone Slint `1.19` desktop GUI wired directly to the exact same `sentinel_cli::run_scan` engine and SQLite database used by the `sentinel` CLI.

## Zero-`sudo` Build on Linux Mint / Ubuntu

`apps/sentinel-desktop/Cargo.toml` enables `fontique`'s official `fontconfig-dlopen` feature:

```toml
fontique = { version = "0.12", features = ["fontconfig-dlopen"] }
```

This dynamically loads the system's existing `libfontconfig.so.1` (along with `x11-dl`, `xkbcommon-dl`, and `glutin`), so **no `sudo apt install` of `-dev` packages is required** on standard Linux desktop installs.

## Build & Run

Default OpenGL renderer (`femtovg`, Intel integrated graphics):
```bash
cargo build --manifest-path apps/sentinel-desktop/Cargo.toml
cargo run --manifest-path apps/sentinel-desktop/Cargo.toml
```

Software renderer fallback (CPU-only):
```bash
SLINT_BACKEND=winit-software cargo run --manifest-path apps/sentinel-desktop/Cargo.toml
```

## Wired Screens (10/10)

0. **Dashboard** — live severity counts, advisory count, files scanned, DB freshness, quick actions.
1. **New Scan** — local directory input wired to background `sentinel_cli::run_scan`.
2. **Scan Progress** — live discovered/scanned/findings counters, current file, cooperative `CancellationToken`.
3. **Security Findings** — live search/filter (`rule_id`, `title`, `file_path`, `severity`), JSON/Text/HTML export.
4. **Finding Details** — redacted evidence, explanation, remediation, and status updates (`Confirmed`, `False Positive`, `Resolved`) saved to SQLite.
5. **Dependency Audit** — parsed dependencies from Rust/Node/Python/Java/Kotlin manifests + advisory cache freshness.
6. **Security Rules** — loaded live from `sentinel-secrets` and `sentinel-rules`.
7. **Scan History** — loaded from SQLite with **Open** button to inspect historical scan findings.
8. **Settings** — interactive toggles (`enable_secrets`, `enable_rules`, `enable_dependencies`, `max_file_mb`) persisted to SQLite.
9. **About Sentinel** — developer, version, architecture, and Slint attribution.
