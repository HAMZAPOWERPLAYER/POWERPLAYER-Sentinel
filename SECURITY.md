# Security & Privacy Policy

## Core Guarantees

- **Offline-first:** No mandatory account, no cloud dependency, no telemetry, no source-code uploads, and no background network requests.
- **Read-only scanning:** Sentinel opens files strictly read-only and never modifies scanned projects.
- **No code execution:** Sentinel never compiles, imports, or runs scanned project code.
- **Secret handling:** Detected secrets are redacted with `sentinel_core::redact_secret()` before entering findings, logs, SQLite storage, or reports.
- **HTML report safety:** All untrusted text (file paths, snippets, descriptions, errors) is HTML-escaped to prevent XSS.
- **Honest advisories:** Dependency auditing only flags versions that match explicit advisory records stored in SQLite (verified seed records or user-imported bundles). Sentinel never invents vulnerability matches.

## Reporting Vulnerabilities in Sentinel

If you discover a security flaw in POWERPLAYER Sentinel itself, please report it directly to HAMZA POWERPLAYER before public disclosure.
