//! Read-only directory discovery and file filtering for POWERPLAYER Sentinel.
//!
//! Guarantees:
//! - Never modifies any scanned file.
//! - Never executes any scanned project code.
//! - Respects `.gitignore` / ignore files and configurable excluded directories.
//! - Supports safe cancellation via [`CancellationToken`].

use ignore::WalkBuilder;
use sentinel_core::{Language, ScanConfig, ScanProgress, SentinelError};
use std::collections::HashSet;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tracing::debug;

/// Metadata for a single discovered source or manifest file.
#[derive(Debug, Clone)]
pub struct DiscoveredFile {
    pub path: PathBuf,
    pub relative_path: String,
    pub size_bytes: u64,
    pub language: Language,
}

/// Result of running directory discovery.
#[derive(Debug, Clone, Default)]
pub struct DiscoveryResult {
    pub files: Vec<DiscoveredFile>,
    pub skipped: usize,
    pub errors: Vec<String>,
    pub cancelled: bool,
}

/// Cheaply cloneable token used to request cooperative scan cancellation.
#[derive(Debug, Clone, Default)]
pub struct CancellationToken {
    flag: Arc<AtomicBool>,
}

impl CancellationToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.flag.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.flag.load(Ordering::SeqCst)
    }
}

/// Walks `config.target_path` and discovers eligible text/manifest files.
pub fn discover_files<'a, 'b>(
    config: &ScanConfig,
    cancel: Option<&CancellationToken>,
    mut on_progress: Option<&'a mut (dyn FnMut(&ScanProgress) + 'b)>,
) -> Result<DiscoveryResult, SentinelError> {
    let root = &config.target_path;
    if !root.exists() {
        return Err(SentinelError::InvalidPath(root.clone()));
    }

    let excluded: HashSet<String> = config
        .excluded_dirs
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();

    let mut builder = WalkBuilder::new(root);
    builder
        .hidden(!config.include_hidden)
        .follow_links(config.follow_symlinks)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        .ignore(true)
        .filter_entry(move |entry| {
            if entry.depth() == 0 {
                return true;
            }
            if entry.file_type().is_some_and(|ft| ft.is_dir()) {
                let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if excluded.contains(&name) {
                    return false;
                }
            }
            true
        });

    let mut result = DiscoveryResult::default();
    let mut progress = ScanProgress::default();

    for entry in builder.build() {
        if cancel.is_some_and(CancellationToken::is_cancelled) {
            result.cancelled = true;
            progress.cancelled = true;
            if let Some(cb) = on_progress.as_deref_mut() {
                cb(&progress);
            }
            break;
        }

        let entry = match entry {
            Ok(e) => e,
            Err(err) => {
                result.errors.push(format!("walk error: {err}"));
                continue;
            }
        };

        if !entry.file_type().is_some_and(|ft| ft.is_file()) {
            continue;
        }

        let path = entry.path();
        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(err) => {
                result
                    .errors
                    .push(format!("metadata error on {}: {err}", path.display()));
                result.skipped += 1;
                continue;
            }
        };

        let size_bytes = meta.len();
        if size_bytes > config.max_file_size_bytes {
            debug!(path = %path.display(), size_bytes, "skipping oversized file");
            result.skipped += 1;
            continue;
        }

        if is_likely_binary_extension(path) || is_likely_binary_content(path) {
            debug!(path = %path.display(), "skipping binary file");
            result.skipped += 1;
            continue;
        }

        let relative_path = path
            .strip_prefix(root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");

        let language = Language::from_path(path);
        result.files.push(DiscoveredFile {
            path: path.to_path_buf(),
            relative_path: relative_path.clone(),
            size_bytes,
            language,
        });

        progress.files_discovered = result.files.len();
        progress.current_file = relative_path;
        if let Some(cb) = on_progress.as_deref_mut() {
            cb(&progress);
        }
    }

    Ok(result)
}

/// Reads a discovered file as lossy UTF-8 without modifying it.
pub fn read_file_lossy(path: &Path) -> Result<String, SentinelError> {
    let mut file = File::open(path).map_err(|source| SentinelError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|source| SentinelError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn is_likely_binary_extension(path: &Path) -> bool {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    matches!(
        ext.as_str(),
        "png"
            | "jpg"
            | "jpeg"
            | "gif"
            | "webp"
            | "ico"
            | "pdf"
            | "zip"
            | "tar"
            | "gz"
            | "xz"
            | "7z"
            | "so"
            | "dll"
            | "dylib"
            | "exe"
            | "bin"
            | "wasm"
            | "o"
            | "a"
            | "class"
            | "jar"
            | "db"
            | "sqlite"
            | "sqlite3"
            | "woff"
            | "woff2"
            | "ttf"
            | "otf"
            | "mp3"
            | "mp4"
            | "mov"
            | "avi"
    )
}

fn is_likely_binary_content(path: &Path) -> bool {
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let mut buf = [0u8; 512];
    let Ok(n) = file.read(&mut buf) else {
        return false;
    };
    buf[..n].contains(&0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("sentinel_scanner_{label}_{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn discovers_files_and_excludes_build_dirs_and_binary() {
        let dir = make_temp_dir("basic");
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::create_dir_all(dir.join("node_modules/pkg")).unwrap();
        fs::write(dir.join("src/app.js"), "console.log('hi');\n").unwrap();
        fs::write(dir.join("node_modules/pkg/index.js"), "ignored").unwrap();
        fs::write(dir.join("blob.bin"), [0u8, 1, 2, 3]).unwrap();

        let config = ScanConfig::new(&dir);
        let result = discover_files(&config, None, None).unwrap();

        assert_eq!(result.files.len(), 1);
        assert_eq!(result.files[0].relative_path, "src/app.js");
        assert!(result.skipped >= 1);
        assert!(!result.cancelled);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cancellation_stops_discovery() {
        let dir = make_temp_dir("cancel");
        for i in 0..5 {
            fs::write(dir.join(format!("f{i}.rs")), "fn main() {}\n").unwrap();
        }
        let token = CancellationToken::new();
        token.cancel();

        let config = ScanConfig::new(&dir);
        let result = discover_files(&config, Some(&token), None).unwrap();
        assert!(result.cancelled);
        assert_eq!(result.files.len(), 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_missing_directory() {
        let config = ScanConfig::new("/nonexistent/sentinel/path/12345");
        let err = discover_files(&config, None, None).unwrap_err();
        assert!(matches!(err, SentinelError::InvalidPath(_)));
    }
}
