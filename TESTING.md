# Testing Strategy

## Automated Test Suites

Run the full verification pipeline:

```bash
cargo fmt --check
cargo check --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

### Coverage by Crate

- `sentinel-core`: severity ordering/parsing, language detection, secret redaction, summary aggregation.
- `sentinel-scanner`: directory traversal, excluded directories, binary skipping, cancellation, invalid path error handling.
- `sentinel-secrets`: fake AWS/GitHub/PEM/DB-URL detection with redaction checks, placeholder/ignore suppression, custom rule compilation.
- `sentinel-rules`: positive **and** negative tests for all 10 vulnerability rules (`SENTINEL-VULN-001` through `SENTINEL-VULN-010`).
- `sentinel-dependencies`: `package.json`, `requirements.txt`, `Cargo.toml`, `pom.xml`, `build.gradle.kts` parsing, compound semver bounds, and advisory matching.
- `sentinel-database`: in-memory SQLite schema creation, advisory seeding & freshness, settings CRUD, scan history persistence, and finding status updates.
- `sentinel-reporting`: JSON, plain-text, and XSS-escaped HTML rendering.
- `sentinel-cli` integration test: end-to-end scan of `fixtures/sample-project/` confirming findings, dependencies, SQLite history, and all 3 report formats.

## Safe Test Fixtures

`fixtures/sample-project/` contains intentionally vulnerable code and **fake/placeholder** data only. Never execute files inside `fixtures/`.
