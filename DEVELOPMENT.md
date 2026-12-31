# Development Environment — Phase 1 Verification

Verified on **2026-12-30** in `/home/hamzapowerplayer/Desktop/POWERPLAYER SENTINEL`.

## Host Hardware & OS

- **OS:** Linux Mint 27 (Adrien), Ubuntu resolute base, kernel `7.0.0-56-generic x86_64`
- **Display session:** X11 (`DISPLAY=:0.0`, `WAYLAND_DISPLAY` unset)
- **CPU:** Intel Core i3-4160 @ 3.60 GHz (2 cores / 4 threads)
- **GPU:** Intel 4th Gen Core Processor Integrated Graphics (Haswell)
- **Memory:** 7.7 GiB RAM (3.5 GiB available at inspection), 2.7 GiB swap
- **Disk:** 199 GiB available on `/`

## Verified Rust Toolchain

- `rustc`: `1.100.1 (20ddd0171 2026-11-25)`
- `cargo`: `1.100.1 (3acc79c0c 2026-11-05)`
- `rustup`: `1.29.4 (373310ae7 2026-12-15)`
- Active default toolchain: `stable-x86_64-unknown-linux-gnu`
- Installed components: `cargo`, `clippy`, `rustc`, `rustfmt`, plus Android `rust-std` targets
- C toolchain & utilities: `gcc 15.2.0`, `pkg-config 2.5.1`, `make`, `git`
- Not currently installed: `clang`, `cmake`, `cargo-audit`, `cargo-deny`

## System Library Readiness

Runtime shared libraries present (`ldconfig -p`):
- `libX11.so.6`, `libxcb.so.1`, `libxkbcommon.so.0`, `libwayland-client.so.0`
- `libfontconfig.so.1`, `libfreetype.so.6`, `libGL.so.1`
- `libsqlite3.so.0`

Development headers (`pkg-config`) currently **missing** for:
- `fontconfig`, `freetype2`, `xkbcommon`, `x11`, `xcb`, `wayland-client`, `gl`, `egl`
- `sqlite3`, `openssl`, `udev`, `dbus-1`, `libseat`, `gbm`, `libinput`

### Impact
- **SQLite (`rusqlite`):** Use `features = ["bundled"]` so SQLite compiles cleanly with `gcc` without requiring `libsqlite3-dev`, ensuring identical builds on Linux and future Windows.
- **Slint desktop UI:** Before Phase 6 (`apps/sentinel-desktop`), install the Linux development packages required to compile Slint's desktop backend:
  ```bash
  sudo apt install -y build-essential libx11-xcb1 libx11-dev libxcb1-dev libxkbcommon-dev \
    libfontconfig1-dev libfreetype-dev libgl1-mesa-dev libinput-dev libgbm-dev
  ```
- **GPU note:** Haswell integrated graphics supports OpenGL (Slint `femtovg` renderer) and software fallback (`renderer-software`). Measure actual CPU/RAM usage on this machine in Phase 6.

## Preferred Dependency Versions & Licenses (Researched via crates.io)

| Crate | Researched Version | License | Notes |
|---|---|---|---|
| `slint` | `1.19.0` | GPLv3 OR Royalty-free Desktop OR Commercial | MSRV `1.95.0` (satisfied by `1.100.1`). Royalty-free desktop requires attribution widget/badge. |
| `clap` | `4.6.10` | MIT OR Apache-2.0 | CLI parser |
| `rusqlite` | `0.44.0` | MIT | Enable `bundled` feature |
| `serde` | `1.0.230` | MIT OR Apache-2.0 | Serialization framework |
| `serde_json` | `1.0.157` | MIT OR Apache-2.0 | JSON output/parsing |
| `ignore` | `0.4.35` | Unlicense OR MIT | `.gitignore`-aware parallel traversal |
| `tree-sitter` | `0.27.3` | MIT | Incremental language-aware AST parsing |
| `regex` | `1.13.2` | MIT OR Apache-2.0 | Linear-time regex matching |
| `tracing` | `0.1.45` | MIT | Structured diagnostics |
| `anyhow` | `1.0.105` | MIT OR Apache-2.0 | Application error context |
| `thiserror` | `2.0.27` | MIT OR Apache-2.0 | Library typed errors |
| `tokio` | `1.55.1` | MIT | Only when async I/O is actually needed |

Note: Exact transitive licenses will be verified via `cargo metadata` / `cargo-deny` once the Phase 2 workspace crates are added.
