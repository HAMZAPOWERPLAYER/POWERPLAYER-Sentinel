# Installation Guide — POWERPLAYER Sentinel (Linux)

## 1. CLI (`sentinel`)

Build the optimized release binary:

```bash
cargo build --release --bin sentinel
```

Install locally for the current user (no `sudo` required):

```bash
mkdir -p ~/.local/bin
install -m 755 target/release/sentinel ~/.local/bin/sentinel
sentinel version
```

Make sure `~/.local/bin` is on your `PATH`.

## 2. Desktop GUI (`sentinel-desktop`)

`apps/sentinel-desktop/Cargo.toml` enables `fontique`'s `fontconfig-dlopen` feature, so no `sudo apt install` of `-dev` headers is required on standard Linux Mint / Ubuntu desktops.

Build and install locally:

```bash
cargo build --release --manifest-path apps/sentinel-desktop/Cargo.toml
mkdir -p ~/.local/bin
install -m 755 apps/sentinel-desktop/target/release/sentinel-desktop ~/.local/bin/sentinel-desktop
```

### Running on Intel Integrated Graphics

- **Default (OpenGL / `femtovg`):**
  ```bash
  sentinel-desktop
  ```
- **Software renderer fallback (CPU-only):**
  ```bash
  SLINT_BACKEND=winit-software sentinel-desktop
  ```

## 3. Data & Privacy

By default, Sentinel stores scan history, finding statuses, settings, and offline advisories locally at:

```text
${XDG_DATA_HOME:-~/.local/share}/powerplayer-sentinel/sentinel.db
```

No source code is uploaded, no telemetry is collected, and no background network requests are made.
