# Changelog

## 0.1.0 — 2026-12-30

### Added
- Phase 1 environment verification and documentation (`DEVELOPMENT.md`).
- Modular 8-crate Cargo workspace (`sentinel-core`, `sentinel-scanner`, `sentinel-secrets`, `sentinel-rules`, `sentinel-dependencies`, `sentinel-database`, `sentinel-reporting`, `sentinel-cli`).
- Ignore-aware, read-only project scanner with binary skipping, size limits, progress callbacks, and cooperative cancellation.
- 9 built-in secret detection rules with automatic redaction, entropy checks, placeholder filtering, `sentinel:ignore` / `nosecret` suppression, and custom JSON rule support.
- 10 static-analysis vulnerability detection rules with language scoping, comment filtering, safe-pattern suppression, and positive/negative tests for every rule.
- Dependency parsers for Rust (`Cargo.toml`, `Cargo.lock`), Node.js (`package.json`, `package-lock.json`), Python (`requirements.txt`, `pyproject.toml`), and Java/Kotlin (`pom.xml`, `build.gradle`, `build.gradle.kts`).
- Bundled SQLite persistence for scan history, findings & workflow status, settings, and verified seed offline advisories (`CVE-2021-23337`, `CVE-2021-44228`, `CVE-2020-14343`, `CVE-2023-32681`, `RUSTSEC-2020-0071`, `RUSTSEC-2021-0072`).
- JSON, XSS-safe dark-charcoal HTML, and plain-text reporters.
- `sentinel` CLI (`scan`, `rules list`, `version`, `database status`, `database update`, `history`).
- Standalone Slint desktop UI app (`apps/sentinel-desktop`) with all 10 required screens wired to the workspace engine.
- Safe test fixture project (`fixtures/sample-project`), integration tests, and full documentation set.
