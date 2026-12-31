# Roadmap

- [x] **Phase 1 — Environment:** Verified Linux Mint 27, Rust `1.100.1`, Cargo `1.100.1`, crates, and Slint requirements.
- [x] **Phase 2 — Architecture:** Created 8-crate Cargo workspace and `sentinel-core` domain model.
- [x] **Phase 3 — Scanner:** Implemented `sentinel-scanner` (read-only, `.gitignore`-aware, binary skip, cancellation).
- [x] **Phase 4 — Security Engine:** Implemented `sentinel-secrets` (9 rules + custom rules + redaction) and `sentinel-rules` (10 categories with positive/negative tests).
- [x] **Phase 5 — Dependency Auditing:** Implemented `sentinel-dependencies` (Rust, Node.js, Python, Java/Kotlin) and `sentinel-database` (bundled SQLite + verified seed advisories).
- [x] **Phase 6 — Desktop Interface:** Created `apps/sentinel-desktop` Slint app with all 10 screens wired to the real engine (compilation requires Linux `-dev` headers listed in `apps/sentinel-desktop/README.md`).
- [x] **Phase 7 — Reporting & CLI:** Implemented JSON/HTML/text reporters and `sentinel` CLI commands.
- [x] **Phase 8 — Hardening (Baseline):** Unit tests, integration tests against `fixtures/sample-project`, `clippy -D warnings`, and `rustfmt`.
- [ ] **Phase 9 — Packaging & Extensions:**
  - Install Linux `-dev` headers and visually verify/benchmark `apps/sentinel-desktop` on Intel Haswell graphics.
  - Add optional `tree-sitter` AST analyzers for higher-precision SQLi / path-traversal / auth rules.
  - Add opt-in OSV/RUSTSEC/GHSA offline bundle fetcher command.
  - Package `.deb` / AppImage for Linux and verify Windows MSVC build.
