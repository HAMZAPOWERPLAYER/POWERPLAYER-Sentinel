# Architecture

POWERPLAYER Sentinel uses a modular Cargo workspace where the scanning and analysis engine is completely decoupled from both the CLI and the Slint desktop UI.

## Dependency Graph

```text
sentinel-core
  ├── sentinel-scanner
  ├── sentinel-secrets
  ├── sentinel-rules
  ├── sentinel-dependencies
  ├── sentinel-database  (rusqlite, bundled SQLite)
  └── sentinel-reporting
            │
            ▼
      sentinel-cli  (lib orchestrator + `sentinel` bin)
            │
            ▼
   apps/sentinel-desktop  (Slint GUI, standalone package)
```

## Design Decisions

1. **Bundled SQLite (`rusqlite` with `bundled` feature):** Compiles SQLite directly via `gcc` so Linux and future Windows builds behave identically without requiring `libsqlite3-dev`.
2. **Offline-first advisory updates:** `sentinel database update` refreshes the curated verified seed set or imports a user-supplied JSON advisory bundle (`--import`). No hidden background HTTP requests are ever made.
3. **Rule Engine Trade-off:** The initial release uses language-scoped, comment-aware, safe-pattern-filtered regex matching in `sentinel-rules` to keep compilation fast and memory usage low on modest hardware (Intel i3-4160, 7.7 GiB RAM). The crate boundary is designed so per-language `tree-sitter` AST analyzers can be added cleanly without changing downstream callers.
4. **Standalone Desktop Package:** `apps/sentinel-desktop` is excluded from the default workspace so headless/CI builds and machines lacking X11/xkbcommon/fontconfig `-dev` headers still compile and test all 8 core/CLI crates cleanly.
5. **Secret Redaction by Construction:** `sentinel-secrets` calls `sentinel_core::redact_secret` before creating any `Finding`, ensuring complete secret values never reach SQLite, stdout, logs, JSON, text, or HTML reports.
