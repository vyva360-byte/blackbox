// SPDX-License-Identifier: Apache-2.0
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use bbox_core::{sha256_file, sha256_hex, CoreError};
use ignore::WalkBuilder;

use crate::error::SnapshotError;
use crate::SnapshotConfig;

/// Directory names skipped by default during workspace scans.
pub const DEFAULT_SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "dist",
    "build",
    ".next",
    ".venv",
    "venv",
    "__pycache__",
    ".turbo",
    ".cache",
];

#[derive(Debug, Clone)]
pub struct ScannedFile {
    pub path: String,
    pub abs_path: PathBuf,
    pub sha256: String,
    pub mode: i64,
    pub size: u64,
}

#[derive(Debug, Clone, Default)]
pub struct ScanResult {
    pub files: BTreeMap<String, ScannedFile>,
    pub skipped_large: usize,
    pub skipped_large_paths: BTreeSet<String>,
}

/// Extract the file permission bits (unix mode & 0o7777) or 0 on non-unix platforms.
pub fn file_mode(meta: &std::fs::Metadata) -> i64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o7777) as i64
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        0
    }
}

/// Simple `*` / `?` wildcard matcher used for extra ignore patterns.
pub fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut mark = 0usize;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Convert an absolute path under `root` into a forward-slash relative path.
///
/// Returns `None` for paths outside `root`, non-UTF-8 names, or names that would
/// be unsafe to map back to a path on another platform (`\`, `:`).
pub fn relative_path(root: &Path, path: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).ok()?;
    let mut parts: Vec<&str> = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(os) => {
                let s = os.to_str()?;
                if s.contains('/') || s.contains('\\') || s.contains(':') || s == "." || s == ".." {
                    return None;
                }
                parts.push(s);
            }
            Component::CurDir => {}
            _ => return None,
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

/// Validate a stored relative path and convert it into a platform `PathBuf`.
pub fn rel_to_pathbuf(rel: &str) -> Result<PathBuf, SnapshotError> {
    if rel.is_empty() {
        return Err(SnapshotError::Invalid("empty relative path".to_string()));
    }
    let mut out = PathBuf::new();
    for comp in rel.split('/') {
        if comp.is_empty()
            || comp == "."
            || comp == ".."
            || comp.contains('\\')
            || comp.contains(':')
        {
            return Err(SnapshotError::Invalid(format!(
                "unsafe relative path `{rel}`"
            )));
        }
        out.push(comp);
    }
    Ok(out)
}

fn hash_one(path: &Path) -> Result<Option<String>, CoreError> {
    match sha256_file(path) {
        Ok(sha) => Ok(Some(sha)),
        Err(CoreError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Scan the workspace for snapshot-eligible files and hash them in parallel.
///
/// Respects `.gitignore` (even without a git repository), `.blackboxignore`, the
/// built-in skip list and `config.extra_ignore`. Symlinks are skipped, and files
/// larger than `config.max_file_bytes` are counted as skipped and not hashed.
pub fn scan_workspace(root: &Path, config: &SnapshotConfig) -> Result<ScanResult, SnapshotError> {
    if !root.exists() {
        return Err(SnapshotError::Invalid(format!(
            "workspace root does not exist: {}",
            root.display()
        )));
    }
    if !root.is_dir() {
        return Err(SnapshotError::Invalid(format!(
            "workspace root is not a directory: {}",
            root.display()
        )));
    }

    let extra: Vec<String> = config
        .extra_ignore
        .iter()
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty())
        .collect();
    let extra_for_filter = extra.clone();

    let mut builder = WalkBuilder::new(root);
    builder
        .hidden(false)
        .parents(false)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        .require_git(false)
        .follow_links(false)
        .add_custom_ignore_filename(".blackboxignore")
        .filter_entry(move |entry| {
            if entry.depth() == 0 {
                return true;
            }
            if entry.path_is_symlink() {
                return false;
            }
            let name_os = entry.file_name();
            let name = name_os.to_string_lossy();
            let is_dir = entry.file_type().is_some_and(|ft| ft.is_dir());
            if is_dir && DEFAULT_SKIP_DIRS.contains(&name.as_ref()) {
                return false;
            }
            !extra_for_filter
                .iter()
                .any(|pat| wildcard_match(pat, &name))
        });

    let mut result = ScanResult::default();
    let mut to_hash: Vec<(String, PathBuf, i64, u64)> = Vec::new();

    for entry in builder.build().flatten() {
        if entry.depth() == 0 || entry.path_is_symlink() {
            continue;
        }
        let Some(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_file() {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let abs_path = entry.path().to_path_buf();
        let Some(rel) = relative_path(root, &abs_path) else {
            continue;
        };
        if meta.len() > config.max_file_bytes {
            result.skipped_large += 1;
            result.skipped_large_paths.insert(rel);
            continue;
        }
        to_hash.push((rel, abs_path, file_mode(&meta), meta.len()));
    }

    if to_hash.is_empty() {
        return Ok(result);
    }

    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .clamp(1, 8);

    if threads <= 1 || to_hash.len() < 8 {
        for (rel, abs, mode, size) in to_hash {
            if let Some(sha256) = hash_one(&abs)? {
                result.files.insert(
                    rel.clone(),
                    ScannedFile {
                        path: rel,
                        abs_path: abs,
                        sha256,
                        mode,
                        size,
                    },
                );
            }
        }
        return Ok(result);
    }

    let chunk_size = to_hash.len().div_ceil(threads);
    let batches: Vec<Result<Vec<ScannedFile>, CoreError>> = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for chunk in to_hash.chunks(chunk_size) {
            handles.push(scope.spawn(move || {
                let mut out = Vec::with_capacity(chunk.len());
                for (rel, abs, mode, size) in chunk {
                    if let Some(sha256) = hash_one(abs)? {
                        out.push(ScannedFile {
                            path: rel.clone(),
                            abs_path: abs.clone(),
                            sha256,
                            mode: *mode,
                            size: *size,
                        });
                    }
                }
                Ok(out)
            }));
        }
        handles
            .into_iter()
            .map(|h| {
                h.join().unwrap_or_else(|_| {
                    Err(CoreError::Invalid(
                        "workspace scan worker thread panicked".to_string(),
                    ))
                })
            })
            .collect()
    });

    for batch in batches {
        for file in batch? {
            result.files.insert(file.path.clone(), file);
        }
    }
    Ok(result)
}

/// Path of a content-addressed blob: `<home>/blobs/<first2>/<sha256>`.
pub fn blob_path(home: &Path, sha256: &str) -> PathBuf {
    let prefix = sha256.get(..2).unwrap_or("xx");
    home.join("blobs").join(prefix).join(sha256)
}

/// Store bytes in the content-addressed blob store. Returns `(sha256, was_new)`.
pub fn store_blob_bytes(home: &Path, bytes: &[u8]) -> Result<(String, bool), SnapshotError> {
    let sha = sha256_hex(bytes);
    let path = blob_path(home, &sha);
    if path.exists() {
        return Ok((sha, false));
    }
    bbox_core::hash::write_atomic(&path, bytes)?;
    Ok((sha, true))
}

/// Read a workspace file and store its content in the blob store.
///
/// Returns `Ok(None)` when the file vanished before it could be read.
pub fn store_blob_from_file(
    home: &Path,
    abs_path: &Path,
) -> Result<Option<(String, bool)>, SnapshotError> {
    match std::fs::read(abs_path) {
        Ok(bytes) => Ok(Some(store_blob_bytes(home, &bytes)?)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(SnapshotError::Io(e)),
    }
}

/// Load a blob and verify its SHA-256 integrity.
pub fn read_blob(home: &Path, sha256: &str) -> Result<Vec<u8>, SnapshotError> {
    let path = blob_path(home, sha256);
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(SnapshotError::Invalid(format!(
                "snapshot blob {sha256} is missing from {}",
                path.display()
            )));
        }
        Err(e) => return Err(SnapshotError::Io(e)),
    };
    if sha256_hex(&bytes) != sha256 {
        return Err(SnapshotError::Invalid(format!(
            "snapshot blob {sha256} failed its SHA-256 integrity check"
        )));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relative_path_normalizes_separators() {
        let root = Path::new("/tmp/work");
        let got = relative_path(root, Path::new("/tmp/work/src/sub/lib.rs"));
        assert_eq!(got.as_deref(), Some("src/sub/lib.rs"));
        assert_eq!(relative_path(root, Path::new("/tmp/other/x")), None);
        assert_eq!(relative_path(root, root), None);
    }

    #[test]
    fn rel_to_pathbuf_rejects_traversal_and_absolute_paths() {
        assert_eq!(
            rel_to_pathbuf("a/b.txt").unwrap(),
            PathBuf::from("a").join("b.txt")
        );
        assert!(rel_to_pathbuf("../escape.txt").is_err());
        assert!(rel_to_pathbuf("/etc/passwd").is_err());
        assert!(rel_to_pathbuf("a//b").is_err());
        assert!(rel_to_pathbuf("C:/windows").is_err());
        assert!(rel_to_pathbuf("a\\b").is_err());
        assert!(rel_to_pathbuf("").is_err());
    }

    #[test]
    fn wildcard_matching_handles_stars_and_question_marks() {
        assert!(wildcard_match("*.log", "debug.log"));
        assert!(!wildcard_match("*.rsp", "debug.log"));
        assert!(wildcard_match("temp?", "temp1"));
        assert!(wildcard_match("*secret*", "my_secret_file.txt"));
        assert!(wildcard_match("exact", "exact"));
        assert!(!wildcard_match("exact", "exactly"));
    }
}
