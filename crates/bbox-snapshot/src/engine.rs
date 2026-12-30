// SPDX-License-Identifier: Apache-2.0
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use bbox_core::{gen_id, now_ms, sha256_file, sha256_hex, FileSnapshot, FileVersion, Ledger};
use notify::{RecursiveMode, Watcher};

use crate::diff::make_file_diff;
use crate::error::SnapshotError;
use crate::retry::{is_cross_device, lock_message, retry_io, DEFAULT_FS_ATTEMPTS};
use crate::scan::{
    file_mode, read_blob, rel_to_pathbuf, scan_workspace, store_blob_from_file, ScanResult,
    ScannedFile,
};
use crate::types::{
    BaselineReport, DiffStats, RefreshReport, RewindAction, RewindReport, SessionDiff,
};

// Acquired after the workspace operation lock; no code acquires these in
// reverse order. Also serializes archives shared by different workspaces.
static ARCHIVE_LOCK: Mutex<()> = Mutex::new(());

fn archive_link(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // Do not traverse NTFS junctions or other reparse points either.
        meta.file_attributes() & 0x400 != 0 || meta.file_type().is_symlink()
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

// Check every component, including BBOX_HOME itself. Create one component at
// a time only after checking its parent. No path-based check can prevent a
// noncooperating process from swapping a prefix between checks and an I/O.
// Callers hold ARCHIVE_LOCK and recheck immediately before publication.
fn archive_dirs(path: &Path, create: bool) -> Result<(), SnapshotError> {
    use std::path::Component;
    let absolute = std::path::absolute(path)?;
    let mut current = PathBuf::new();
    for part in absolute.components() {
        match part {
            Component::ParentDir => {
                return Err(SnapshotError::Invalid("unsafe archive path".into()))
            }
            Component::CurDir => continue,
            Component::Prefix(_) => {
                current.push(part);
                continue;
            }
            _ => current.push(part),
        }
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.is_dir() && !archive_link(&meta) => {}
            Ok(_) => {
                return Err(SnapshotError::Invalid(
                    "archive prefix is not a real directory".into(),
                ))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if !create {
                    return Ok(());
                }
                match fs::create_dir(&current) {
                    Ok(()) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(err) => return Err(err.into()),
                }
                let meta = fs::symlink_metadata(&current)?;
                if !meta.is_dir() || archive_link(&meta) {
                    return Err(SnapshotError::Invalid(
                        "archive prefix is not a real directory".into(),
                    ));
                }
            }
            Err(err) => return Err(err.into()),
        }
    }
    Ok(())
}

// Only regular prior archive files may participate in suffix selection.
// A dangling symlink is an existing object, never a vacant destination.
fn archive_occupied(path: &Path) -> Result<bool, SnapshotError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() && !archive_link(&meta) => Ok(true),
        Ok(_) => Err(SnapshotError::Invalid(
            "archive destination is not a regular file".into(),
        )),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err.into()),
    }
}

fn check_rewind_deadline(expires_at: Option<Instant>, now: Instant) -> Result<(), SnapshotError> {
    if expires_at.is_some_and(|deadline| now >= deadline) {
        return Err(SnapshotError::StalePlan);
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
enum TargetState {
    Present { sha256: String, mode: Option<i64> },
    Absent,
}

/// Configuration for the snapshot engine.
#[derive(Debug, Clone)]
pub struct SnapshotConfig {
    /// Files larger than this many bytes are skipped and never snapshotted.
    pub max_file_bytes: u64,
    /// Extra file/dir name patterns (supports `*` and `?`) ignored everywhere.
    pub extra_ignore: Vec<String>,
}

impl Default for SnapshotConfig {
    fn default() -> Self {
        Self {
            max_file_bytes: 50 * 1024 * 1024,
            extra_ignore: Vec::new(),
        }
    }
}

/// Handle to a running filesystem watcher thread. Stops and joins on drop.
pub struct WatcherHandle {
    stop: Arc<AtomicBool>,
    join: Mutex<Option<JoinHandle<()>>>,
}

impl WatcherHandle {
    /// Stop watching and wait for the watcher thread to exit.
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        let handle = self.join.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(handle) = handle {
            let _ = handle.join();
        }
    }
}

impl Drop for WatcherHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(unix)]
fn apply_mode(path: &Path, mode: Option<i64>) -> Result<(), SnapshotError> {
    use std::os::unix::fs::PermissionsExt;
    if let Some(m) = mode {
        fs::set_permissions(path, fs::Permissions::from_mode((m & 0o7777) as u32))?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn apply_mode(_path: &Path, _mode: Option<i64>) -> Result<(), SnapshotError> {
    Ok(())
}

#[cfg(unix)]
fn mode_matches(current: i64, target: Option<i64>) -> bool {
    match target {
        Some(m) => (current & 0o7777) == (m & 0o7777),
        None => true,
    }
}

#[cfg(not(unix))]
fn mode_matches(_current: i64, _target: Option<i64>) -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
struct DirectoryIdentity {
    device: u64,
    inode: u64,
}

#[cfg(unix)]
fn directory_identity(canonical: &Path) -> Result<DirectoryIdentity, SnapshotError> {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::symlink_metadata(canonical)?;
    // A canonical path may itself have been replaced since resolution.
    // Do not follow a replacement link, and do not accept missing inode ids.
    if !meta.is_dir() || meta.file_type().is_symlink() || meta.ino() == 0 {
        return Err(SnapshotError::RewindIdentityUnavailable);
    }
    Ok(DirectoryIdentity {
        device: meta.dev(),
        inode: meta.ino(),
    })
}

#[cfg(not(unix))]
fn directory_identity(_canonical: &Path) -> Result<DirectoryIdentity, SnapshotError> {
    // Stable Rust's Windows MetadataExt does not expose the required file id.
    // A path-only or creation-time fallback is not safe for guarded receipts.
    Err(SnapshotError::RewindIdentityUnavailable)
}

// All engines in this runtime that address the same canonical workspace use
// the same operation lock, including the watcher, diff and API rewind engines.
// This coordinates BLACKBOX operations in this process, not external editors
// or independent BLACKBOX processes.
fn workspace_lock(identity: &Path) -> Arc<Mutex<()>> {
    static LOCKS: OnceLock<Mutex<BTreeMap<PathBuf, Weak<Mutex<()>>>>> = OnceLock::new();
    let mut locks = LOCKS
        .get_or_init(|| Mutex::new(BTreeMap::new()))
        .lock()
        .unwrap_or_else(|err| err.into_inner());
    locks.retain(|_, lock| lock.strong_count() > 0);
    if let Some(lock) = locks.get(identity).and_then(Weak::upgrade) {
        return lock;
    }
    let lock = Arc::new(Mutex::new(()));
    locks.insert(identity.to_path_buf(), Arc::downgrade(&lock));
    lock
}

/// Content-addressed shadow filesystem engine for one session.
///
/// `begin_session` records a baseline manifest (with blobs), `refresh` captures
/// changes, `diff` compares the workspace against the baseline or a step, and
/// `rewind` restores files atomically while moving newly created files to a
/// recoverable trash folder under `<home>/rewound/<session-id>/`.
pub struct SnapshotEngine {
    home: PathBuf,
    workspace_root: PathBuf,
    ledger: Arc<Ledger>,
    session_id: String,
    config: SnapshotConfig,
    workspace_identity: PathBuf,
    physical_workspace_identity: Option<DirectoryIdentity>,
    op_lock: Arc<Mutex<()>>,
}

impl std::fmt::Debug for SnapshotEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SnapshotEngine")
            .field("home", &self.home)
            .field("workspace_root", &self.workspace_root)
            .field("session_id", &self.session_id)
            .finish()
    }
}

impl SnapshotEngine {
    /// Create an engine for `workspace_root` backed by the blob store under `home`.
    pub fn new(
        home: &Path,
        workspace_root: &Path,
        ledger: Arc<Ledger>,
        session_id: &str,
        config: SnapshotConfig,
    ) -> Result<Self, SnapshotError> {
        // Keep construction compatible for missing paths, which existing
        // operations reject. Guarded rewinds require a fresh canonical match.
        let identity =
            fs::canonicalize(workspace_root).unwrap_or_else(|_| workspace_root.to_path_buf());
        let physical_workspace_identity = directory_identity(&identity).ok();
        let op_lock = workspace_lock(&identity);
        Ok(Self {
            home: home.to_path_buf(),
            workspace_root: workspace_root.to_path_buf(),
            ledger,
            session_id: session_id.to_string(),
            config,
            workspace_identity: identity,
            physical_workspace_identity,
            op_lock,
        })
    }

    /// Create an engine with the default [`SnapshotConfig`].
    pub fn open(
        home: &Path,
        workspace_root: &Path,
        ledger: Arc<Ledger>,
        session_id: &str,
    ) -> Result<Self, SnapshotError> {
        Self::new(
            home,
            workspace_root,
            ledger,
            session_id,
            SnapshotConfig::default(),
        )
    }

    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    pub fn home(&self) -> &Path {
        &self.home
    }

    pub fn config(&self) -> &SnapshotConfig {
        &self.config
    }

    /// Content-addressed blob store: `<home>/blobs`.
    pub fn blobs_dir(&self) -> PathBuf {
        self.home.join("blobs")
    }

    /// Recoverable trash folder for this session: `<home>/rewound/<session-id>`.
    pub fn rewound_dir(&self) -> PathBuf {
        self.home.join("rewound").join(&self.session_id)
    }

    fn lock_op(&self) -> std::sync::MutexGuard<'_, ()> {
        self.op_lock.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn workspace_path(&self, rel: &str) -> Result<PathBuf, SnapshotError> {
        Ok(self.workspace_root.join(rel_to_pathbuf(rel)?))
    }

    /// Record the pre-session baseline manifest and store baseline blobs.
    ///
    /// Idempotent: calling it again after a baseline exists returns the existing
    /// tracked-file count without overwriting baseline rows or versions.
    pub fn begin_session(&self) -> Result<BaselineReport, SnapshotError> {
        let _guard = self.lock_op();
        let started = Instant::now();
        let scan = scan_workspace(&self.workspace_root, &self.config)?;
        let existing = self.ledger.list_file_snapshots(&self.session_id)?;
        if !existing.is_empty() {
            return Ok(BaselineReport {
                tracked_files: existing.len(),
                blobs_stored: 0,
                skipped_large: scan.skipped_large,
                duration_ms: started.elapsed().as_millis() as u64,
            });
        }

        let baseline_ts = now_ms();
        let mut blobs_new = 0usize;
        let mut tracked_files = 0usize;
        for file in scan.files.values() {
            let Some((actual_sha, stored)) = store_blob_from_file(&self.home, &file.abs_path)?
            else {
                continue;
            };
            if stored {
                blobs_new += 1;
            }
            let snap = FileSnapshot {
                session_id: self.session_id.clone(),
                path: file.path.clone(),
                state_before: "present".to_string(),
                sha256_before: Some(actual_sha.clone()),
                mode_before: Some(file.mode),
                state_after: None,
                sha256_after: None,
                captured_at: baseline_ts,
            };
            self.ledger.upsert_file_snapshot(&snap)?;
            let version = FileVersion {
                session_id: self.session_id.clone(),
                path: file.path.clone(),
                ts_ms: baseline_ts,
                state: "baseline".to_string(),
                sha256: Some(actual_sha),
                mode: Some(file.mode),
            };
            self.ledger.insert_file_version(&version)?;
            tracked_files += 1;
        }

        Ok(BaselineReport {
            tracked_files,
            blobs_stored: blobs_new,
            skipped_large: scan.skipped_large,
            duration_ms: started.elapsed().as_millis() as u64,
        })
    }

    /// Capture workspace changes since the last refresh / baseline.
    pub fn refresh(&self) -> Result<RefreshReport, SnapshotError> {
        let _guard = self.lock_op();
        let (report, _scan) = self.refresh_locked()?;
        Ok(report)
    }

    fn refresh_locked(&self) -> Result<(RefreshReport, ScanResult), SnapshotError> {
        let scan = scan_workspace(&self.workspace_root, &self.config)?;
        let snapshots: BTreeMap<String, FileSnapshot> = self
            .ledger
            .list_file_snapshots(&self.session_id)?
            .into_iter()
            .map(|s| (s.path.clone(), s))
            .collect();
        let mut latest: BTreeMap<String, FileVersion> = BTreeMap::new();
        for v in self.ledger.list_file_versions(&self.session_id)? {
            latest.insert(v.path.clone(), v);
        }

        let base_ts = now_ms();
        let mut report = RefreshReport::default();
        let mut paths: BTreeSet<String> = snapshots.keys().cloned().collect();
        paths.extend(scan.files.keys().cloned());

        for path in paths {
            // A tracked baseline path must not be treated as deleted just
            // because it grew past `max_file_bytes` (the scan cannot hash it).
            // Rewind still restores it from its baseline blob.
            if scan.skipped_large_paths.contains(&path) {
                continue;
            }
            let snap_opt = snapshots.get(&path);
            let latest_v = latest.get(&path);
            let current = scan.files.get(&path);

            match current {
                Some(cur) => {
                    let (prev_present, prev_sha): (bool, Option<&str>) = match latest_v {
                        Some(v) => match v.state.as_str() {
                            "baseline" | "present" => (true, v.sha256.as_deref()),
                            "absent" => (false, None),
                            _ => (false, None),
                        },
                        None => match snap_opt {
                            Some(s) => (
                                s.state_before == "present"
                                    || s.state_after.as_deref() == Some("present"),
                                s.sha256_after.as_deref().or(s.sha256_before.as_deref()),
                            ),
                            None => (false, None),
                        },
                    };

                    match snap_opt {
                        None => {
                            // File created during the session.
                            let Some((sha, _stored)) =
                                store_blob_from_file(&self.home, &cur.abs_path)?
                            else {
                                continue;
                            };
                            let snap = FileSnapshot {
                                session_id: self.session_id.clone(),
                                path: path.clone(),
                                state_before: "absent".to_string(),
                                sha256_before: None,
                                mode_before: None,
                                state_after: Some("present".to_string()),
                                sha256_after: Some(sha.clone()),
                                captured_at: base_ts,
                            };
                            self.ledger.upsert_file_snapshot(&snap)?;
                            let ts = latest_v
                                .map(|v| base_ts.max(v.ts_ms + 1))
                                .unwrap_or(base_ts);
                            let version = FileVersion {
                                session_id: self.session_id.clone(),
                                path: path.clone(),
                                ts_ms: ts,
                                state: "present".to_string(),
                                sha256: Some(sha),
                                mode: Some(cur.mode),
                            };
                            self.ledger.insert_file_version(&version)?;
                            report.added += 1;
                        }
                        Some(snap) => {
                            if prev_present && prev_sha == Some(cur.sha256.as_str()) {
                                if snap.state_after.as_deref() != Some("present")
                                    || snap.sha256_after.as_deref() != Some(cur.sha256.as_str())
                                {
                                    self.ledger.update_file_snapshot_after(
                                        &self.session_id,
                                        &path,
                                        "present",
                                        Some(&cur.sha256),
                                    )?;
                                }
                                report.unchanged += 1;
                            } else {
                                let Some((sha, _stored)) =
                                    store_blob_from_file(&self.home, &cur.abs_path)?
                                else {
                                    continue;
                                };
                                let ts = latest_v
                                    .map(|v| base_ts.max(v.ts_ms + 1))
                                    .unwrap_or(base_ts);
                                let version = FileVersion {
                                    session_id: self.session_id.clone(),
                                    path: path.clone(),
                                    ts_ms: ts,
                                    state: "present".to_string(),
                                    sha256: Some(sha.clone()),
                                    mode: Some(cur.mode),
                                };
                                self.ledger.insert_file_version(&version)?;
                                self.ledger.update_file_snapshot_after(
                                    &self.session_id,
                                    &path,
                                    "present",
                                    Some(&sha),
                                )?;
                                report.modified += 1;
                            }
                        }
                    }
                }
                None => {
                    let Some(snap) = snap_opt else {
                        continue;
                    };
                    let prev_absent = matches!(latest_v.map(|v| v.state.as_str()), Some("absent"));
                    if prev_absent {
                        if snap.state_after.as_deref() != Some("absent") {
                            self.ledger.update_file_snapshot_after(
                                &self.session_id,
                                &path,
                                "absent",
                                None,
                            )?;
                        }
                        report.unchanged += 1;
                    } else {
                        let ts = latest_v
                            .map(|v| base_ts.max(v.ts_ms + 1))
                            .unwrap_or(base_ts);
                        let version = FileVersion {
                            session_id: self.session_id.clone(),
                            path: path.clone(),
                            ts_ms: ts,
                            state: "absent".to_string(),
                            sha256: None,
                            mode: None,
                        };
                        self.ledger.insert_file_version(&version)?;
                        self.ledger.update_file_snapshot_after(
                            &self.session_id,
                            &path,
                            "absent",
                            None,
                        )?;
                        report.deleted += 1;
                    }
                }
            }
        }

        Ok((report, scan))
    }

    /// Start a debounced filesystem watcher that calls `refresh()` on changes.
    pub fn start_watcher(self: &Arc<Self>) -> Result<WatcherHandle, SnapshotError> {
        let root = self.workspace_root.clone();
        if !root.exists() {
            return Err(SnapshotError::Invalid(format!(
                "workspace root does not exist: {}",
                root.display()
            )));
        }
        let (tx, rx) = std::sync::mpsc::channel::<notify::Result<notify::Event>>();
        let mut watcher = notify::recommended_watcher(move |res| {
            let _ = tx.send(res);
        })
        .map_err(|e| SnapshotError::Notify(e.to_string()))?;
        watcher
            .watch(&root, RecursiveMode::Recursive)
            .map_err(|e| SnapshotError::Notify(e.to_string()))?;

        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);
        let engine = Arc::clone(self);
        let join = std::thread::Builder::new()
            .name("bbox-watcher".to_string())
            .spawn(move || {
                let _watcher = watcher;
                let quiet = Duration::from_millis(150);
                let max_wait = Duration::from_millis(600);
                loop {
                    if stop_thread.load(Ordering::SeqCst) {
                        break;
                    }
                    match rx.recv_timeout(Duration::from_millis(100)) {
                        Ok(_) => {
                            let first = Instant::now();
                            let mut deadline = Instant::now() + quiet;
                            loop {
                                if stop_thread.load(Ordering::SeqCst) {
                                    break;
                                }
                                let now = Instant::now();
                                let hard_stop = first + max_wait;
                                let end = if deadline < hard_stop {
                                    deadline
                                } else {
                                    hard_stop
                                };
                                if now >= end {
                                    break;
                                }
                                match rx.recv_timeout(end - now) {
                                    Ok(_) => deadline = Instant::now() + quiet,
                                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => break,
                                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                                }
                            }
                            if stop_thread.load(Ordering::SeqCst) {
                                break;
                            }
                            // Watcher errors are intentionally swallowed: a transient
                            // failure must never crash the wrapped agent or corrupt stdout.
                            let _ = engine.refresh();
                        }
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }
            })
            .map_err(|e| SnapshotError::Notify(e.to_string()))?;

        Ok(WatcherHandle {
            stop,
            join: Mutex::new(Some(join)),
        })
    }

    fn baseline_targets(&self) -> Result<BTreeMap<String, TargetState>, SnapshotError> {
        let mut map = BTreeMap::new();
        for snap in self.ledger.list_file_snapshots(&self.session_id)? {
            let state = if snap.state_before == "present" {
                let sha = snap.sha256_before.ok_or_else(|| {
                    SnapshotError::Invalid(format!(
                        "baseline snapshot for {} has no sha256",
                        snap.path
                    ))
                })?;
                TargetState::Present {
                    sha256: sha,
                    mode: snap.mode_before,
                }
            } else {
                TargetState::Absent
            };
            map.insert(snap.path, state);
        }
        Ok(map)
    }

    fn step_targets(&self, step: i64) -> Result<BTreeMap<String, TargetState>, SnapshotError> {
        let events = self.ledger.list_events(&self.session_id, None)?;
        let event = events.iter().find(|e| e.seq == step).ok_or_else(|| {
            SnapshotError::Invalid(format!(
                "event #{step} not found in session {}",
                self.session_id
            ))
        })?;
        let target_ts = event.ts_ms;

        let snapshots: BTreeMap<String, FileSnapshot> = self
            .ledger
            .list_file_snapshots(&self.session_id)?
            .into_iter()
            .map(|s| (s.path.clone(), s))
            .collect();
        let mut by_path: BTreeMap<String, Vec<FileVersion>> = BTreeMap::new();
        for v in self.ledger.list_file_versions(&self.session_id)? {
            by_path.entry(v.path.clone()).or_default().push(v);
        }
        let mut paths: BTreeSet<String> = snapshots.keys().cloned().collect();
        paths.extend(by_path.keys().cloned());

        let mut map = BTreeMap::new();
        for path in paths {
            let chosen = by_path
                .get(&path)
                .and_then(|versions| versions.iter().rev().find(|v| v.ts_ms <= target_ts));
            let state = match chosen {
                Some(v) => match v.state.as_str() {
                    "present" | "baseline" => {
                        let sha = v.sha256.clone().ok_or_else(|| {
                            SnapshotError::Invalid(format!(
                                "file version for {path} is missing its sha256"
                            ))
                        })?;
                        TargetState::Present {
                            sha256: sha,
                            mode: v.mode,
                        }
                    }
                    "absent" => TargetState::Absent,
                    other => {
                        return Err(SnapshotError::Invalid(format!(
                            "unknown file version state `{other}` for {path}"
                        )));
                    }
                },
                None => match snapshots.get(&path) {
                    Some(s) if s.state_before == "present" => {
                        let sha = s.sha256_before.clone().ok_or_else(|| {
                            SnapshotError::Invalid(format!(
                                "baseline snapshot for {path} has no sha256"
                            ))
                        })?;
                        TargetState::Present {
                            sha256: sha,
                            mode: s.mode_before,
                        }
                    }
                    _ => TargetState::Absent,
                },
            };
            map.insert(path, state);
        }
        Ok(map)
    }

    fn resolve_targets(
        &self,
        step: Option<i64>,
    ) -> Result<BTreeMap<String, TargetState>, SnapshotError> {
        match step {
            Some(seq) => self.step_targets(seq),
            None => self.baseline_targets(),
        }
    }

    /// Compare the current workspace against the baseline (`step = None`) or
    /// against the recorded state as of ledger event `seq == step`.
    pub fn diff(&self, step: Option<i64>) -> Result<SessionDiff, SnapshotError> {
        let _guard = self.lock_op();
        let (_report, scan) = self.refresh_locked()?;
        let targets = self.resolve_targets(step)?;

        let mut modified = Vec::new();
        let mut created = Vec::new();
        let mut deleted = Vec::new();

        let mut paths: BTreeSet<String> = targets.keys().cloned().collect();
        paths.extend(scan.files.keys().cloned());

        for path in paths {
            if scan.skipped_large_paths.contains(&path) && !targets.contains_key(&path) {
                continue;
            }
            let target = targets.get(&path).cloned().unwrap_or(TargetState::Absent);
            let current = scan.files.get(&path);
            match (target, current) {
                (
                    TargetState::Present {
                        sha256: target_sha, ..
                    },
                    Some(cur),
                ) => {
                    if cur.sha256 == target_sha {
                        continue;
                    }
                    let before = read_blob(&self.home, &target_sha)?;
                    let after = match fs::read(&cur.abs_path) {
                        Ok(b) => b,
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                        Err(e) => return Err(SnapshotError::Io(e)),
                    };
                    modified.push(make_file_diff(
                        &path,
                        "modified",
                        Some(&before),
                        Some(&after),
                        Some(target_sha),
                        Some(cur.sha256.clone()),
                    ));
                }
                (TargetState::Absent, Some(cur)) => {
                    let after = match fs::read(&cur.abs_path) {
                        Ok(b) => b,
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                        Err(e) => return Err(SnapshotError::Io(e)),
                    };
                    created.push(make_file_diff(
                        &path,
                        "created",
                        None,
                        Some(&after),
                        None,
                        Some(cur.sha256.clone()),
                    ));
                }
                (
                    TargetState::Present {
                        sha256: target_sha, ..
                    },
                    None,
                ) => {
                    let before = read_blob(&self.home, &target_sha)?;
                    deleted.push(make_file_diff(
                        &path,
                        "deleted",
                        Some(&before),
                        None,
                        Some(target_sha),
                        None,
                    ));
                }
                (TargetState::Absent, None) => {}
            }
        }

        let mut stats = DiffStats {
            modified: modified.len(),
            created: created.len(),
            deleted: deleted.len(),
            additions: 0,
            deletions: 0,
        };
        let mut unified = String::new();
        for file in modified.iter().chain(created.iter()).chain(deleted.iter()) {
            stats.additions += file.additions;
            stats.deletions += file.deletions;
            unified.push_str(&file.unified);
            if !file.unified.is_empty() && !file.unified.ends_with('\n') {
                unified.push('\n');
            }
        }

        Ok(SessionDiff {
            session_id: self.session_id.clone(),
            workspace_root: self.workspace_root.to_string_lossy().to_string(),
            modified,
            created,
            deleted,
            unified,
            stats,
        })
    }

    /// Restore the workspace to the baseline (`step = None`) or to the state as
    /// of ledger event `seq == step`.
    ///
    /// Newly created files are moved (never deleted) into the trash folder
    /// `<home>/rewound/<session-id>/`. With `dry_run = true` nothing is touched.
    pub fn rewind(&self, step: Option<i64>, dry_run: bool) -> Result<RewindReport, SnapshotError> {
        let _guard = self.lock_op();
        self.rewind_locked(step, dry_run, false, None, None)
            .map(|(report, _)| report)
    }

    /// Read a guarded plan plus a fingerprint of its current and target state.
    /// The receipt owner must keep the fingerprint server-side, never trust one
    /// supplied by a client. The snapshot/target identity is checked again
    /// under the same workspace operation lock before any rewind writes.
    pub fn preview_rewind(
        &self,
        step: Option<i64>,
    ) -> Result<(RewindReport, String), SnapshotError> {
        let _guard = self
            .op_lock
            .lock()
            .map_err(|_| SnapshotError::Lock("workspace operation lock poisoned".into()))?;
        let (report, fingerprint) = self.rewind_locked(step, true, true, None, None)?;
        let fingerprint =
            fingerprint.ok_or_else(|| SnapshotError::Invalid("missing guarded plan".into()))?;
        Ok((report, fingerprint))
    }

    /// Confirm only the exact fingerprint issued by a guarded preview. A new
    /// preview is required after any uncertainty. Direct CLI rewind remains an
    /// explicit, separate operator action and retains its old contract.
    pub fn confirm_rewind(
        &self,
        step: Option<i64>,
        fingerprint: &str,
        expires_at: Instant,
    ) -> Result<RewindReport, SnapshotError> {
        let _guard = self
            .op_lock
            .lock()
            .map_err(|_| SnapshotError::Lock("workspace operation lock poisoned".into()))?;
        self.rewind_locked(step, false, true, Some(fingerprint), Some(expires_at))
            .map(|(report, _)| report)
    }

    fn guard_workspace(&self) -> Result<(), SnapshotError> {
        let physical = self
            .physical_workspace_identity
            .ok_or(SnapshotError::RewindIdentityUnavailable)?;
        let canonical = fs::canonicalize(&self.workspace_root)?;
        if canonical != self.workspace_identity || directory_identity(&canonical)? != physical {
            return Err(SnapshotError::StalePlan);
        }
        Ok(())
    }

    // A skipped, symlinked, unreadable or non-file target must not be mistaken
    // for an absent file. Check each component before accessing target content.
    fn guard_current(
        &self,
        rel: &str,
        expected: Option<&ScannedFile>,
    ) -> Result<(), SnapshotError> {
        self.guard_workspace()?;
        let relative = rel_to_pathbuf(rel)?;
        let mut path = self.workspace_identity.clone();
        let mut parts = relative.components().peekable();
        while let Some(part) = parts.next() {
            path.push(part);
            let meta = match fs::symlink_metadata(&path) {
                Ok(meta) => meta,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    return if expected.is_none() {
                        Ok(())
                    } else {
                        Err(SnapshotError::StalePlan)
                    };
                }
                Err(err) => return Err(err.into()),
            };
            if meta.file_type().is_symlink() {
                return Err(SnapshotError::StalePlan);
            }
            if parts.peek().is_some() {
                if !meta.is_dir() {
                    return Err(SnapshotError::StalePlan);
                }
            } else {
                let Some(expected) = expected else {
                    return Err(SnapshotError::StalePlan);
                };
                if !meta.is_file()
                    || meta.len() != expected.size
                    || file_mode(&meta) != expected.mode
                    || sha256_file(&path)? != expected.sha256
                {
                    return Err(SnapshotError::StalePlan);
                }
            }
        }
        Ok(())
    }

    fn guarded_fingerprint(
        &self,
        step: Option<i64>,
        scan: &ScanResult,
        targets: &BTreeMap<String, TargetState>,
        archives: &BTreeMap<String, PathBuf>,
    ) -> Result<String, SnapshotError> {
        self.guard_workspace()?;
        let mut paths: BTreeSet<String> = targets.keys().cloned().collect();
        paths.extend(scan.files.keys().cloned());
        for path in &paths {
            // The legacy CLI may restore a tracked oversized file; a guarded
            // preview cannot compare its unseen hash and must fail closed.
            if scan.skipped_large_paths.contains(path) {
                return Err(SnapshotError::StalePlan);
            }
            let current = scan.files.get(path);
            self.guard_current(path, current)?;
            if let Some(TargetState::Present { sha256, .. }) = targets.get(path) {
                if current.map(|file| file.sha256.as_str()) != Some(sha256.as_str()) {
                    // Verify every required target blob before any planned
                    // write, not only when its turn is reached.
                    read_blob(&self.home, sha256)?;
                }
            }
        }
        let current: BTreeMap<_, _> = scan
            .files
            .iter()
            .map(|(path, file)| (path, (&file.sha256, file.mode, file.size)))
            .collect();
        let versions = self.ledger.list_file_versions(&self.session_id)?;
        let physical = self
            .physical_workspace_identity
            .ok_or(SnapshotError::RewindIdentityUnavailable)?;
        let bytes = serde_json::to_vec(&(
            &self.workspace_identity,
            physical,
            &self.session_id,
            step,
            targets,
            current,
            &scan.skipped_large_paths,
            versions,
            archives,
        ))
        .map_err(bbox_core::CoreError::from)?;
        self.guard_workspace()?;
        Ok(sha256_hex(&bytes))
    }

    fn rewind_locked(
        &self,
        step: Option<i64>,
        dry_run: bool,
        guarded: bool,
        expected: Option<&str>,
        expires_at: Option<Instant>,
    ) -> Result<(RewindReport, Option<String>), SnapshotError> {
        let started = Instant::now();
        if expires_at.is_some_and(|deadline| started >= deadline) {
            return Err(SnapshotError::StalePlan);
        }
        if guarded {
            self.guard_workspace()?;
        }
        let (_report, scan) = self.refresh_locked()?;
        let targets = self.resolve_targets(step)?;
        let _archive_guard = ARCHIVE_LOCK
            .lock()
            .map_err(|_| SnapshotError::Lock("archive operation lock poisoned".into()))?;
        let archives = self.plan_archives(&scan, &targets)?;
        let fingerprint = if guarded {
            Some(self.guarded_fingerprint(step, &scan, &targets, &archives)?)
        } else {
            None
        };
        if let Some(expected) = expected {
            if fingerprint.as_deref() != Some(expected)
                || expires_at.is_some_and(|deadline| Instant::now() >= deadline)
            {
                return Err(SnapshotError::StalePlan);
            }
        }

        // Repeat the complete read-only destination and source check just
        // before the first planned mutation (the guarded fingerprint can take
        // time). A late invalid destination must not permit earlier restores.
        for (rel, dest) in &archives {
            let parent = dest
                .parent()
                .ok_or_else(|| SnapshotError::Invalid("missing archive parent".into()))?;
            archive_dirs(parent, false)?;
            if archive_occupied(dest)? {
                return Err(SnapshotError::StalePlan);
            }
            let cur = scan.files.get(rel).ok_or(SnapshotError::StalePlan)?;
            let src = self.workspace_identity.join(rel_to_pathbuf(rel)?);
            self.archive_source_matches(&src, cur)?;
        }
        // Full archive revalidation can consume the remainder of the
        // receipt lifetime. Reject before any planned mutation.
        check_rewind_deadline(expires_at, Instant::now())?;

        let mut report = RewindReport {
            session_id: self.session_id.clone(),
            dry_run,
            step,
            restored: 0,
            recreated: 0,
            trashed: 0,
            unchanged: 0,
            duration_ms: 0,
            actions: Vec::new(),
            workspace_clean: false,
        };

        let mut paths: BTreeSet<String> = targets.keys().cloned().collect();
        paths.extend(scan.files.keys().cloned());

        for path in paths {
            // Skip oversized files only when they are NOT part of the
            // baseline. A tracked file that grows past `max_file_bytes` during
            // the session must still be restorable to its small baseline blob.
            if scan.skipped_large_paths.contains(&path) && !targets.contains_key(&path) {
                continue;
            }
            let target = targets.get(&path).cloned().unwrap_or(TargetState::Absent);
            let current = scan.files.get(&path);
            // An outside writer can still race a filesystem operation.
            // Recheck the planned path immediately before its mutation to
            // reduce that window; do not claim a filesystem transaction.
            if guarded && !dry_run {
                if let Err(error) = self.guard_current(&path, current) {
                    // A noncooperating writer may have changed a later path
                    // after earlier actions completed. Communicate uncertainty.
                    if report.restored + report.recreated + report.trashed > 0 {
                        return Err(SnapshotError::RewindInterrupted(error.to_string()));
                    }
                    return Err(error);
                }
            }
            // The first per-path guard may also be slow. Check the deadline
            // before commencing writes, but do not stop an already-started
            // rewind merely because its preview expires mid-operation.
            if report.restored + report.recreated + report.trashed == 0 {
                check_rewind_deadline(expires_at, Instant::now())?;
            }
            match (target, current) {
                (
                    TargetState::Present {
                        sha256: target_sha,
                        mode,
                    },
                    Some(cur),
                ) => {
                    let sha_ok = cur.sha256 == target_sha;
                    let mode_ok = mode_matches(cur.mode, mode);
                    if sha_ok && mode_ok {
                        report.unchanged += 1;
                        report.actions.push(RewindAction {
                            path: path.clone(),
                            action: "unchanged".to_string(),
                            detail: None,
                        });
                    } else {
                        if !dry_run {
                            let dest = self.workspace_path(&path)?;
                            if !sha_ok {
                                self.restore_file(&dest, &target_sha, mode)?;
                            } else {
                                apply_mode(&dest, mode)?;
                            }
                        }
                        report.restored += 1;
                        report.actions.push(RewindAction {
                            path: path.clone(),
                            action: "restore".to_string(),
                            detail: if dry_run {
                                Some("dry-run".to_string())
                            } else {
                                None
                            },
                        });
                    }
                }
                (
                    TargetState::Present {
                        sha256: target_sha,
                        mode,
                    },
                    None,
                ) => {
                    if !dry_run {
                        let dest = self.workspace_path(&path)?;
                        self.restore_file(&dest, &target_sha, mode)?;
                    }
                    report.recreated += 1;
                    report.actions.push(RewindAction {
                        path: path.clone(),
                        action: "recreate".to_string(),
                        detail: if dry_run {
                            Some("dry-run".to_string())
                        } else {
                            None
                        },
                    });
                }
                (TargetState::Absent, Some(cur)) => {
                    if !dry_run {
                        let dest = archives
                            .get(&path)
                            .ok_or_else(|| SnapshotError::Invalid("missing archive plan".into()))?;
                        if let Err(error) = self.trash_file(&path, dest, cur, guarded) {
                            if report.restored + report.recreated + report.trashed > 0 {
                                return Err(SnapshotError::RewindInterrupted(error.to_string()));
                            }
                            return Err(error);
                        }
                    }
                    report.trashed += 1;
                    report.actions.push(RewindAction {
                        path: path.clone(),
                        action: "trash".to_string(),
                        detail: if dry_run {
                            Some("dry-run".to_string())
                        } else {
                            None
                        },
                    });
                }
                (TargetState::Absent, None) => {
                    report.unchanged += 1;
                    report.actions.push(RewindAction {
                        path: path.clone(),
                        action: "unchanged".to_string(),
                        detail: Some("already absent".to_string()),
                    });
                }
            }
        }

        report.workspace_clean = self.verify_clean(&targets)?;
        report.duration_ms = started.elapsed().as_millis() as u64;
        Ok((report, fingerprint))
    }

    fn write_file_retry(&self, path: &Path, bytes: &[u8]) -> Result<(), SnapshotError> {
        let result = retry_io(
            || {
                let mut f = File::create(path)?;
                f.write_all(bytes)?;
                f.sync_all()?;
                Ok(())
            },
            DEFAULT_FS_ATTEMPTS,
        );
        result.map_err(|e| {
            SnapshotError::Lock(lock_message("write file", path, DEFAULT_FS_ATTEMPTS, &e))
        })
    }

    fn restore_file(
        &self,
        dest: &Path,
        sha256: &str,
        mode: Option<i64>,
    ) -> Result<(), SnapshotError> {
        let bytes = read_blob(&self.home, sha256)?;
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = dest.with_file_name(format!(".bbox-restore-{}.tmp", gen_id("r")));
        self.write_file_retry(&tmp, &bytes)?;
        if let Err(e) = apply_mode(&tmp, mode) {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        let rename_result = retry_io(|| fs::rename(&tmp, dest), DEFAULT_FS_ATTEMPTS);
        if let Err(e) = rename_result {
            let _ = fs::remove_file(&tmp);
            return Err(SnapshotError::Lock(lock_message(
                "replace",
                dest,
                DEFAULT_FS_ATTEMPTS,
                &e,
            )));
        }
        Ok(())
    }

    // All destinations are selected before the first workspace write.
    // Reserve planned names so suffixes cannot collide with other planned
    // files or directory prefixes. No directories are created during preview.
    fn plan_archives(
        &self,
        scan: &ScanResult,
        targets: &BTreeMap<String, TargetState>,
    ) -> Result<BTreeMap<String, PathBuf>, SnapshotError> {
        let mut result = BTreeMap::new();
        let mut files = BTreeSet::new();
        let mut parents = BTreeSet::new();
        let session = rel_to_pathbuf(&self.session_id)?;
        if session.components().count() != 1 {
            return Err(SnapshotError::Invalid("unsafe archive session".into()));
        }
        let root = std::path::absolute(self.rewound_dir())?;
        for rel in scan.files.keys() {
            if matches!(targets.get(rel), Some(TargetState::Present { .. })) {
                continue;
            }
            if root.starts_with(&self.workspace_identity) {
                return Err(SnapshotError::Invalid(
                    "archive must be outside the workspace".into(),
                ));
            }
            let path = root.join(rel_to_pathbuf(rel)?);
            let parent = path
                .parent()
                .ok_or_else(|| SnapshotError::Invalid("missing archive parent".into()))?;
            archive_dirs(parent, false)?;
            parents.extend(parent.ancestors().map(Path::to_path_buf));
        }
        for rel in scan.files.keys() {
            if matches!(targets.get(rel), Some(TargetState::Present { .. })) {
                continue;
            }
            let path = root.join(rel_to_pathbuf(rel)?);
            let base = path
                .file_name()
                .ok_or_else(|| SnapshotError::Invalid("missing archive file name".into()))?;
            let mut dest = None;
            for n in 0..=10_000 {
                let candidate = if n == 0 {
                    path.clone()
                } else {
                    let mut name = base.to_os_string();
                    name.push(format!(".{n}"));
                    path.with_file_name(name)
                };
                // The leaf may already be a real directory needed by another
                // action: reserve that name, but never traverse it as a file.
                if parents.contains(&candidate) || files.contains(&candidate) {
                    continue;
                }
                if !archive_occupied(&candidate)? {
                    dest = Some(candidate);
                    break;
                }
            }
            let dest = dest.ok_or_else(|| {
                SnapshotError::Lock("too many archived copies already exist".into())
            })?;
            files.insert(dest.clone());
            result.insert(rel.clone(), dest);
        }
        Ok(result)
    }

    fn archive_source_matches(&self, src: &Path, cur: &ScannedFile) -> Result<(), SnapshotError> {
        archive_dirs(
            src.parent()
                .ok_or_else(|| SnapshotError::Invalid("missing source parent".into()))?,
            false,
        )?;
        let meta = fs::symlink_metadata(src)?;
        if archive_link(&meta)
            || !meta.is_file()
            || meta.len() != cur.size
            || file_mode(&meta) != cur.mode
            || sha256_file(src)? != cur.sha256
        {
            return Err(SnapshotError::StalePlan);
        }
        Ok(())
    }

    fn trash_file(
        &self,
        rel: &str,
        dest: &Path,
        cur: &ScannedFile,
        guarded: bool,
    ) -> Result<PathBuf, SnapshotError> {
        let src = self.workspace_identity.join(rel_to_pathbuf(rel)?);
        self.archive_source_matches(&src, cur)?;
        let parent = dest
            .parent()
            .ok_or_else(|| SnapshotError::Invalid("missing archive parent".into()))?;
        archive_dirs(parent, true)?;
        if archive_occupied(dest)? {
            return Err(SnapshotError::StalePlan);
        }
        // Unlike rename, a hard link cannot overwrite an existing leaf.
        // Do not silently retry publication/removal after a path check:
        // errors leave source intact (or a verified copy) for operator review.
        // Delete the original only after publication and content recheck.
        if guarded {
            self.guard_workspace()?;
        }
        let link = fs::hard_link(&src, dest);
        match link {
            Ok(()) => {}
            Err(err) if is_cross_device(&err) => {
                // Cross-device publication uses a create-new private staging
                // leaf on the destination filesystem. The final link remains
                // create-only; copying directly to the final name is unsafe.
                archive_dirs(parent, false)?;
                let tmp = dest.with_file_name(format!(".bbox-trash-{}.tmp", gen_id("t")));
                let mut options = OpenOptions::new();
                options.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    options.mode(0o600);
                }
                let mut out = options.open(&tmp)?;
                let staged = (|| -> Result<(), SnapshotError> {
                    let mut input = File::open(&src)?;
                    std::io::copy(&mut input, &mut out)?;
                    out.set_permissions(input.metadata()?.permissions())?;
                    out.sync_all()?;
                    self.archive_source_matches(&src, cur)?;
                    archive_dirs(parent, false)?;
                    let meta = fs::symlink_metadata(&tmp)?;
                    if archive_link(&meta)
                        || !meta.is_file()
                        || meta.len() != cur.size
                        || sha256_file(&tmp)? != cur.sha256
                        || archive_occupied(dest)?
                    {
                        return Err(SnapshotError::StalePlan);
                    }
                    fs::hard_link(&tmp, dest)?;
                    Ok(())
                })();
                // A failed copy/publication never deletes the source. On
                // uncertainty retain the scratch copy rather than deleting a
                // path potentially replaced by another writer.
                #[cfg(unix)]
                let owned = {
                    use std::os::unix::fs::MetadataExt;
                    out.metadata()
                        .ok()
                        .zip(fs::symlink_metadata(&tmp).ok())
                        .is_some_and(|(a, b)| {
                            !archive_link(&b) && a.dev() == b.dev() && a.ino() == b.ino()
                        })
                };
                #[cfg(not(unix))]
                let owned = staged.is_ok();
                drop(out);
                if owned && archive_dirs(parent, false).is_ok() {
                    let _ = fs::remove_file(&tmp);
                }
                staged?;
            }
            Err(err) => return Err(err.into()),
        }
        archive_dirs(parent, false)?;
        let saved = fs::symlink_metadata(dest)?;
        if archive_link(&saved)
            || !saved.is_file()
            || saved.len() != cur.size
            || file_mode(&saved) != cur.mode
            || sha256_file(dest)? != cur.sha256
        {
            return Err(SnapshotError::StalePlan);
        }
        if guarded {
            self.guard_workspace()?;
        }
        self.archive_source_matches(&src, cur)?;
        fs::remove_file(&src)?;

        // Remove empty directories left behind (never removes workspace root).
        let mut current = src.parent().map(|p| p.to_path_buf());
        while let Some(dir) = current {
            if dir == self.workspace_identity || !dir.starts_with(&self.workspace_identity) {
                break;
            }
            match fs::remove_dir(&dir) {
                Ok(()) => current = dir.parent().map(|p| p.to_path_buf()),
                Err(_) => break,
            }
        }
        Ok(dest.to_path_buf())
    }

    fn verify_clean(&self, targets: &BTreeMap<String, TargetState>) -> Result<bool, SnapshotError> {
        let scan = scan_workspace(&self.workspace_root, &self.config)?;
        for (path, target) in targets {
            if scan.skipped_large_paths.contains(path) {
                // A tracked target that is now oversized must still match its
                // baseline; report it as clean only after verifying the hash.
                match target {
                    TargetState::Present { sha256, mode } => {
                        let abs = self.workspace_path(path)?;
                        let matches = std::fs::metadata(&abs)
                            .ok()
                            .filter(|m| m.len() <= self.config.max_file_bytes)
                            .and_then(|_| bbox_core::sha256_file(&abs).ok())
                            .is_some_and(|actual| &actual == sha256);
                        if !matches {
                            return Ok(false);
                        }
                        let _ = mode;
                    }
                    TargetState::Absent => return Ok(false),
                }
                continue;
            }
            match target {
                TargetState::Present { sha256, mode } => match scan.files.get(path) {
                    Some(file) if &file.sha256 == sha256 && mode_matches(file.mode, *mode) => {}
                    _ => return Ok(false),
                },
                TargetState::Absent => {
                    if scan.files.contains_key(path) {
                        return Ok(false);
                    }
                }
            }
        }
        for path in scan.files.keys() {
            if !targets.contains_key(path) {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

#[cfg(all(test, unix))]
mod archive_tests {
    use super::*;

    #[test]
    fn rewind_deadline_rejects_expiry_after_validation_at_exact_boundary() {
        let before = Instant::now();
        let deadline = before + Duration::from_secs(1);
        assert!(check_rewind_deadline(Some(deadline), before).is_ok());
        assert!(matches!(
            check_rewind_deadline(Some(deadline), deadline),
            Err(SnapshotError::StalePlan)
        ));
        let after = deadline + Duration::from_secs(1);
        assert!(matches!(
            check_rewind_deadline(Some(deadline), after),
            Err(SnapshotError::StalePlan)
        ));
        assert!(check_rewind_deadline(None, after).is_ok());
    }

    #[test]
    fn selected_destination_appearing_after_preflight_is_not_overwritten() {
        let home = tempfile::tempdir().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        let ledger = Arc::new(Ledger::open(home.path()).unwrap());
        let session = "s_archive_test";
        ledger
            .create_session(
                session,
                "mock",
                &workspace.path().to_string_lossy(),
                "policy",
                Some(now_ms()),
            )
            .unwrap();
        let engine = SnapshotEngine::open(home.path(), workspace.path(), ledger, session).unwrap();
        engine.begin_session().unwrap();
        fs::write(workspace.path().join("new.txt"), b"new").unwrap();
        let _guard = engine.lock_op();
        let (_report, scan) = engine.refresh_locked().unwrap();
        let targets = engine.resolve_targets(None).unwrap();
        let _archive_guard = ARCHIVE_LOCK.lock().unwrap();
        let dest = engine
            .plan_archives(&scan, &targets)
            .unwrap()
            .remove("new.txt")
            .unwrap();
        fs::create_dir_all(dest.parent().unwrap()).unwrap();
        fs::write(&dest, b"prior").unwrap();
        assert!(engine
            .trash_file("new.txt", &dest, scan.files.get("new.txt").unwrap(), true)
            .is_err());
        assert_eq!(fs::read(&dest).unwrap(), b"prior");
        assert_eq!(fs::read(workspace.path().join("new.txt")).unwrap(), b"new");
    }
}
