//! Aegis OS Transactional Copy-on-Write File System & Organization CAS Storage (`aos-vfs`)
//!
//! Provides:
//! 1. `CoWWorkspace`: A persistent shadow workspace per Agent with:
//!    - macOS APFS `clonefile(2)` zero-copy block cloning (and fallback copy on other filesystems)
//!    - Instant snapshots (`create_snapshot`), diffs (`diff`), and rollbacks (`rollback`)
//!    - Multi-Agent 3-Way Merge Engine (`commit_to_host`) that safely merges concurrent changes
//!      from multiple Agents (`agy`, `claude`, `codex`) or detects overlapping line conflicts.
//! 2. `OrgCasAndKvStore`: Disk-synchronized Organization Content-Addressable Storage
//!    (`artifact://<org>/sha256:<hash>`) and versioned KV store for multi-agent collaboration.

use aos_core::{
    AgentIdentity, ArtifactMeta, DiffChangeType, FileDiffEntry, OrgKvEntry, OrgSharedStorage,
    RefreshReport, SnapshotMeta, TransactionalWorkspace,
};
use anyhow::{bail, Context};
use async_trait::async_trait;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::RwLock;
use uuid::Uuid;

pub mod vault;
mod merge;
mod org_store;

pub use org_store::OrgCasAndKvStore;

pub const COW_CANCELLED_MSG: &str = "CoW workspace initialization cancelled";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspacePreflightStats {
    pub file_count: usize,
    pub total_bytes: u64,
    pub reflink_supported: bool,
    pub limit_exceeded: bool,
}

// ============================================================================
// 1. Copy-on-Write Shadow Workspace Implementation (with APFS clonefile & 3-Way Merge)
// ============================================================================

pub struct CoWWorkspace {
    pub(crate) host_source_root: PathBuf,
    pub(crate) shadow_root: PathBuf,
    pub(crate) baseline_root: PathBuf,
    pub(crate) snapshots_root: PathBuf,
    pub(crate) snapshots_index_file: PathBuf,
    pub(crate) snapshots: Arc<RwLock<Vec<SnapshotMeta>>>,
}

/// Files whose mtime is within this window of the moment they were cloned are compared by content
/// rather than by metadata (see `CoWWorkspace::same_fingerprint`).
const RACY_WINDOW: std::time::Duration = std::time::Duration::from_secs(2);

/// A host mutation computed during Phase 1 of `workspace_commit` and applied in Phase 2.
pub enum StagedCommitAction {
    CloneFromShadow {
        rel: String,
        shadow_path: PathBuf,
    },
    WriteMerged {
        rel: String,
        shadow_path: PathBuf,
        merged_content: String,
    },
    DeleteFile {
        rel: String,
    },
}

impl CoWWorkspace {
    /// Initialize or resume a Copy-on-Write shadow workspace from `host_source_root` inside `runtime_workspace_base`.
    pub async fn init(
        host_source_root: impl AsRef<Path>,
        runtime_workspace_base: impl AsRef<Path>,
    ) -> anyhow::Result<Self> {
        Self::init_with_cancel_and_progress(host_source_root, runtime_workspace_base, None, None)
            .await
    }

    /// Initialize or resume a Copy-on-Write shadow workspace, supporting cooperative cancellation
    /// and progress counting (number of files populated).
    pub async fn init_with_cancel_and_progress(
        host_source_root: impl AsRef<Path>,
        runtime_workspace_base: impl AsRef<Path>,
        cancel: Option<Arc<AtomicBool>>,
        progress: Option<Arc<AtomicUsize>>,
    ) -> anyhow::Result<Self> {
        Self::check_cancelled(cancel.as_deref())?;
        let host_source_root = host_source_root.as_ref().to_path_buf();
        let base = runtime_workspace_base.as_ref().to_path_buf();
        let shadow_root = base.join("upper_workspace");
        let baseline_root = base.join("baseline_snapshot");
        let snapshots_root = base.join("snapshots");
        let snapshots_index_file = base.join("snapshots.json");
        let init_marker = base.join(".initialized");

        tokio::fs::create_dir_all(&snapshots_root).await?;

        let has_legacy_populated = Self::has_legacy_populated_dirs(&shadow_root, &baseline_root);
        let is_existing =
            (init_marker.exists() && shadow_root.exists() && baseline_root.exists())
                || has_legacy_populated;
        if !is_existing {
            Self::check_cancelled(cancel.as_deref())?;
            tokio::fs::create_dir_all(&shadow_root).await?;
            tokio::fs::create_dir_all(&baseline_root).await?;
            Self::cow_sync_dir_with_cancel(
                &host_source_root,
                &shadow_root,
                cancel.clone(),
                progress.clone(),
            )
            .await?;
            Self::check_cancelled(cancel.as_deref())?;
            Self::cow_sync_dir_with_cancel(
                &shadow_root,
                &baseline_root,
                cancel.clone(),
                progress.clone(),
            )
            .await?;
            Self::check_cancelled(cancel.as_deref())?;
        } else if !init_marker.exists() {
            let _ = tokio::fs::write(&init_marker, Utc::now().to_rfc3339()).await;
        }
        let h_root = host_source_root.clone();
        let s_root = shadow_root.clone();
        let _ = tokio::task::spawn_blocking(move || {
            Self::link_host_dependency_dirs(&h_root, &s_root);
        })
        .await;

        let mut loaded_snapshots = Vec::new();
        if let Ok(bytes) = tokio::fs::read(&snapshots_index_file).await {
            if let Ok(parsed) = serde_json::from_slice::<Vec<SnapshotMeta>>(&bytes) {
                loaded_snapshots = parsed;
            }
        }

        let ws = Self {
            host_source_root,
            shadow_root,
            baseline_root,
            snapshots_root,
            snapshots_index_file,
            snapshots: Arc::new(RwLock::new(loaded_snapshots)),
        };

        if !is_existing {
            Self::check_cancelled(cancel.as_deref())?;
            let snapshot_id = format!("snap-{}", &Uuid::new_v4().to_string()[..8]);
            let snap_dir = ws.snapshots_root.join(&snapshot_id);
            let baseline_clone = ws.baseline_root.clone();
            let snap_dir_clone = snap_dir.clone();
            let cancel_clone = cancel.clone();
            let progress_clone = progress.clone();
            let file_count = tokio::task::spawn_blocking(move || {
                Self::hardlink_or_cow_sync_dir_blocking(
                    &baseline_clone,
                    &snap_dir_clone,
                    cancel_clone.as_deref(),
                    progress_clone.as_deref(),
                )
            })
            .await??;
            let meta = SnapshotMeta {
                snapshot_id,
                label: "baseline-init".to_string(),
                created_at_ms: Utc::now().timestamp_millis(),
                file_count,
            };
            ws.snapshots.write().await.push(meta);
            ws.flush_snapshots().await?;
            tokio::fs::write(&init_marker, Utc::now().to_rfc3339()).await?;
        }
        Ok(ws)
    }

    fn count_top_level_non_git_entries(dir: &Path) -> Option<usize> {
        let rd = std::fs::read_dir(dir).ok()?;
        let mut count = 0usize;
        for entry in rd {
            let entry = entry.ok()?;
            if entry.file_name() == ".git" {
                continue;
            }
            if entry.file_type().ok().is_some_and(|ft| ft.is_symlink()) {
                continue;
            }
            count += 1;
        }
        Some(count)
    }

    fn has_legacy_populated_dirs(shadow_root: &Path, baseline_root: &Path) -> bool {
        if !shadow_root.is_dir() || !baseline_root.is_dir() {
            return false;
        }
        let (Some(shadow_count), Some(baseline_count)) = (
            Self::count_top_level_non_git_entries(shadow_root),
            Self::count_top_level_non_git_entries(baseline_root),
        ) else {
            return false;
        };
        shadow_count > 0 && baseline_count == shadow_count
    }

    fn host_commit_state_path(&self) -> PathBuf {
        let canonical = std::fs::canonicalize(&self.host_source_root)
            .unwrap_or_else(|_| self.host_source_root.clone());
        let hash = Self::sha256_bytes(canonical.to_string_lossy().as_bytes());
        let dir = self.persistent_commit_root();
        dir.join(format!("{}.epoch", &hash[..24]))
    }

    fn persistent_commit_root(&self) -> PathBuf {
        for ancestor in self.shadow_root.ancestors() {
            if matches!(
                ancestor.file_name().and_then(|n| n.to_str()),
                Some("orgs") | Some("sessions")
            ) {
                if let Some(runtime_root) = ancestor.parent() {
                    if !runtime_root.as_os_str().is_empty() {
                        let candidate = runtime_root.join("host_commits");
                        if std::fs::create_dir_all(&candidate).is_ok() {
                            return candidate;
                        }
                    }
                }
            }
        }
        if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
            let candidate = PathBuf::from(home).join(".aegis").join("host_commits");
            if std::fs::create_dir_all(&candidate).is_ok() {
                return candidate;
            }
        }
        std::env::temp_dir().join("aegis-os-host-commits")
    }

    /// Acquires an exclusive cross-process file lock serializing commits to `host_source_root`.
    pub async fn acquire_host_commit_lock(&self) -> anyhow::Result<std::fs::File> {
        let path = self.host_commit_state_path();
        aos_core::session::acquire_file_lock(&path).await
    }

    /// Reads the monotonic commit epoch for `host_source_root` (0 if no commit has occurred yet).
    pub fn read_host_commit_epoch(&self) -> u64 {
        let path = self.host_commit_state_path();
        std::fs::read_to_string(&path)
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0)
    }

    /// Increments and persists the monotonic commit epoch for `host_source_root`.
    pub async fn bump_host_commit_epoch(&self) -> anyhow::Result<u64> {
        let path = self.host_commit_state_path();
        let next = self.read_host_commit_epoch().saturating_add(1);
        aos_core::session::write_bytes_atomic_synced_async(&path, next.to_string().into_bytes())
            .await?;
        Ok(next)
    }

    /// Rejects `..`/absolute path components and verifies that every existing component under
    /// `root` along `rel` is a non-symlink directory or regular file, returning `root.join(rel)`.
    pub fn ensure_no_symlink_components(root: &Path, rel: &Path) -> anyhow::Result<PathBuf> {
        let mut cur = root.to_path_buf();
        for comp in rel.components() {
            match comp {
                std::path::Component::CurDir => continue,
                std::path::Component::Normal(part) => {
                    cur.push(part);
                    match std::fs::symlink_metadata(&cur) {
                        Ok(meta) => {
                            if meta.file_type().is_symlink() {
                                anyhow::bail!(
                                    "Refusing symlink component in workspace path '{}'",
                                    cur.display()
                                );
                            }
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                        Err(err) => return Err(err.into()),
                    }
                }
                std::path::Component::ParentDir
                | std::path::Component::RootDir
                | std::path::Component::Prefix(_) => {
                    anyhow::bail!(
                        "Disallowed path traversal/root component in '{}'",
                        rel.display()
                    );
                }
            }
        }
        Ok(cur)
    }

    /// Applies the actions staged by Phase 1 of a commit to the host tree and the baseline.
    pub async fn apply_staged_actions(
        &self,
        staged_actions: Vec<StagedCommitAction>,
    ) -> anyhow::Result<Vec<String>> {
        let mut committed = Vec::new();
        let apply_res: anyhow::Result<()> = async {
            for action in staged_actions {
                match action {
                    StagedCommitAction::CloneFromShadow { rel, shadow_path } => {
                        let _ = &shadow_path;
                        let rel_path = PathBuf::from(&rel);
                        let _ = Self::ensure_no_symlink_components(
                            &self.host_source_root,
                            &rel_path,
                        )?;
                        let _ = Self::ensure_no_symlink_components(
                            &self.baseline_root,
                            &rel_path,
                        )?;
                        let (src_root, src_rel) =
                            if let Ok(shadow_rel) = shadow_path.strip_prefix(&self.shadow_root) {
                                let _ = Self::ensure_no_symlink_components(
                                    &self.shadow_root,
                                    shadow_rel,
                                )?;
                                (self.shadow_root.clone(), shadow_rel.to_path_buf())
                            } else {
                                let sp_meta = std::fs::symlink_metadata(&shadow_path)?;
                                if sp_meta.file_type().is_symlink() || !sp_meta.file_type().is_file() {
                                    anyhow::bail!(
                                        "Refusing non-regular or symlink staged shadow file '{}'",
                                        shadow_path.display()
                                    );
                                }
                                let parent = shadow_path
                                    .parent()
                                    .filter(|p| !p.as_os_str().is_empty())
                                    .unwrap_or_else(|| Path::new("."))
                                    .to_path_buf();
                                let leaf = shadow_path
                                    .file_name()
                                    .map(PathBuf::from)
                                    .context("Staged shadow file missing filename")?;
                                (parent, leaf)
                            };
                        let h_root = self.host_source_root.clone();
                        let b_root = self.baseline_root.clone();
                        let rel_clone = rel_path.clone();
                        tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
                            let mut allow_reflink_host = true;
                            Self::cow_clone_file_between_roots_inner(
                                &src_root,
                                &src_rel,
                                &h_root,
                                &rel_clone,
                                false,
                                &mut allow_reflink_host,
                                None,
                            )?;
                            // Ensure host file mtime is bumped to `now` even when APFS `clonefile(2)`
                            // preserves the older shadow edit timestamp, so Cargo/build systems detect changes.
                            let _ = aos_core::security::touch_mtime_no_symlink_under_root(
                                &h_root, &rel_clone,
                            );
                            let mut allow_reflink_base = true;
                            Self::cow_clone_file_between_roots_inner(
                                &src_root,
                                &src_rel,
                                &b_root,
                                &rel_clone,
                                false,
                                &mut allow_reflink_base,
                                None,
                            )?;
                            Ok(())
                        })
                        .await??;
                        committed.push(rel);
                    }
                    StagedCommitAction::WriteMerged {
                        rel,
                        shadow_path,
                        merged_content,
                    } => {
                        let _ = &shadow_path;
                        let rel_path = PathBuf::from(&rel);
                        let _ = Self::ensure_no_symlink_components(
                            &self.host_source_root,
                            &rel_path,
                        )?;
                        let _ = Self::ensure_no_symlink_components(
                            &self.baseline_root,
                            &rel_path,
                        )?;
                        let _ = Self::ensure_no_symlink_components(
                            &self.shadow_root,
                            &rel_path,
                        )?;
                        let h_root = self.host_source_root.clone();
                        let b_root = self.baseline_root.clone();
                        let rel_clone = rel_path.clone();
                        let bytes = merged_content.as_bytes().to_vec();
                        tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
                            aos_core::security::write_file_no_symlink_under_root(
                                &h_root,
                                &rel_clone,
                                &bytes,
                            )?;
                            aos_core::security::write_file_no_symlink_under_root(
                                &b_root,
                                &rel_clone,
                                &bytes,
                            )?;
                            Ok(())
                        })
                        .await??;
                        let h_root_touch = self.host_source_root.clone();
                        let rel_touch = rel_path.clone();
                        let _ = tokio::task::spawn_blocking(move || {
                            let _ = aos_core::security::touch_mtime_no_symlink_under_root(
                                &h_root_touch,
                                &rel_touch,
                            );
                        })
                        .await;
                        // Mirroring into the shadow is best-effort: the host write above already landed,
                        // and a missing shadow parent must not turn this into a half-applied commit.
                        let s_root = self.shadow_root.clone();
                        let rel_owned = rel_path;
                        let bytes = merged_content.into_bytes();
                        let _ = tokio::task::spawn_blocking(move || {
                            if aos_core::security::write_file_no_symlink_under_root(
                                &s_root,
                                &rel_owned,
                                &bytes,
                            )
                            .is_ok()
                            {
                                let _ = aos_core::security::touch_mtime_no_symlink_under_root(
                                    &s_root,
                                    &rel_owned,
                                );
                            }
                        })
                        .await;
                        committed.push(rel);
                    }
                    StagedCommitAction::DeleteFile { rel } => {
                        let rel_path = PathBuf::from(&rel);
                        let _ = Self::ensure_no_symlink_components(
                            &self.host_source_root,
                            &rel_path,
                        )?;
                        let _ = Self::ensure_no_symlink_components(
                            &self.baseline_root,
                            &rel_path,
                        )?;
                        let h_root = self.host_source_root.clone();
                        let b_root = self.baseline_root.clone();
                        tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
                            aos_core::security::remove_file_no_symlink_under_root(
                                &h_root,
                                &rel_path,
                            )?;
                            aos_core::security::remove_file_no_symlink_under_root(
                                &b_root,
                                &rel_path,
                            )?;
                            Ok(())
                        })
                        .await??;
                        committed.push(rel);
                    }
                }
            }
            Ok(())
        }
        .await;

        if !committed.is_empty() {
            let _ = self.bump_host_commit_epoch().await;
        }
        apply_res?;
        Ok(committed)
    }

    /// Aborts a commit whose Phase 1 found a conflict. Normally nothing has touched the host yet;
    /// under the `prevalidate` ablation the actions staged so far are applied first, modelling a
    /// commit that writes as it goes and leaves a half-applied batch behind.
    async fn fail_commit<T>(
        &self,
        staged_actions: Vec<StagedCommitAction>,
        err: anyhow::Error,
    ) -> anyhow::Result<T> {
        if aos_core::ablated("prevalidate") {
            let _ = self.apply_staged_actions(staged_actions).await;
        }
        Err(err)
    }

    async fn flush_snapshots(&self) -> anyhow::Result<()> {
        let list = self.snapshots.read().await.clone();
        aos_core::session::write_json_pretty_atomic(&self.snapshots_index_file, &list).await?;
        Ok(())
    }

    async fn clone_between_roots(
        src_root: &Path,
        src_rel: &Path,
        dst_root: &Path,
        dst_rel: &Path,
    ) -> anyhow::Result<()> {
        let (sr, srel, dr, drel) = (
            src_root.to_path_buf(),
            src_rel.to_path_buf(),
            dst_root.to_path_buf(),
            dst_rel.to_path_buf(),
        );
        tokio::task::spawn_blocking(move || {
            let mut allow_reflink = true;
            Self::cow_clone_file_between_roots_inner(
                &sr,
                &srel,
                &dr,
                &drel,
                false,
                &mut allow_reflink,
                None,
            )
        })
        .await?
    }

    /// True when `a` and `clone_side` are provably unchanged copies of one another, judged from
    /// metadata alone (no content is read).
    ///
    /// Clones preserve the source mtime (see `cow_clone_file`), so a file nobody has edited since
    /// the copy was made keeps an identical size and mtime. `clone_side` must be the file that was
    /// created *by* the clone (baseline, shadow or snapshot copy): its ctime is the moment of the
    /// clone and cannot be set back by an ordinary write.
    ///
    /// Timestamps have a granularity (a kernel tick, or whole seconds on some filesystems), so an
    /// edit that lands in the same tick as the original mtime would leave size and mtime unchanged.
    /// Like git's "racily clean" rule, equality is therefore only trusted when the mtime predates
    /// the clone by more than [`RACY_WINDOW`]; younger files are compared by content instead.
    fn same_fingerprint(a: &Path, clone_side: &Path) -> bool {
        let (Ok(x), Ok(y)) = (std::fs::metadata(a), std::fs::metadata(clone_side)) else {
            return false;
        };
        if x.len() != y.len() {
            return false;
        }
        let (Ok(m1), Ok(m2)) = (x.modified(), y.modified()) else {
            return false;
        };
        if m1 != m2 {
            return false;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let Ok(mtime) = m2.duration_since(std::time::UNIX_EPOCH) else {
                return false;
            };
            let ctime = std::time::Duration::new(y.ctime().max(0) as u64, y.ctime_nsec() as u32);
            mtime + RACY_WINDOW < ctime
        }
        #[cfg(not(unix))]
        {
            false
        }
    }

    pub(crate) fn touch_mtime(path: &Path) {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        if let Ok(f) = opts.open(path) {
            let _ = f.set_modified(std::time::SystemTime::now());
        }
    }

    async fn touch_mtime_under_root(root: &Path, rel: &Path) {
        let (root, rel) = (root.to_path_buf(), rel.to_path_buf());
        let _ = tokio::task::spawn_blocking(move || {
            let _ = aos_core::security::touch_mtime_no_symlink_under_root(&root, &rel);
        })
        .await;
    }

    /// Relative paths whose shadow content differs from this Agent's baseline, i.e. exactly the set a
    /// `workspace_commit` would touch (unlike `diff()`, which compares against the live host tree and
    /// therefore also reports files that *peers* changed on the host).
    pub async fn changed_since_baseline(&self) -> anyhow::Result<Vec<String>> {
        let base: BTreeMap<String, PathBuf> =
            Self::collect_files(&self.baseline_root).await?.into_iter().collect();
        let shadow: BTreeMap<String, PathBuf> =
            Self::collect_files(&self.shadow_root).await?.into_iter().collect();
        let mut out = Vec::new();
        for rel in shadow.keys() {
            match base.get(rel) {
                None => out.push(rel.clone()),
                Some(_) => {
                    let s_root = self.shadow_root.clone();
                    let b_root = self.baseline_root.clone();
                    let rel_path = PathBuf::from(rel);
                    let differs = tokio::task::spawn_blocking(move || -> anyhow::Result<bool> {
                        let sb = aos_core::security::read_file_no_symlink_under_root(
                            &s_root,
                            &rel_path,
                        )?;
                        let bb = aos_core::security::read_file_no_symlink_under_root(
                            &b_root,
                            &rel_path,
                        )?;
                        Ok(Self::sha256_bytes(&sb) != Self::sha256_bytes(&bb))
                    })
                    .await??;
                    if differs {
                        out.push(rel.clone());
                    }
                }
            }
        }
        for rel in base.keys() {
            if !shadow.contains_key(rel) {
                out.push(rel.clone());
            }
        }
        out.sort();
        Ok(out)
    }

    /// Rebases this Agent's shadow onto the *current* host tree so long-lived identities never work on
    /// stale code:
    /// - host changed, agent did not touch the file  -> fast-forward shadow + baseline (and bump shadow mtime)
    /// - host changed, agent changed it too          -> 3-way merge host changes into the shadow
    ///   (base = baseline, theirs = host, ours = shadow), then advance baseline to host
    /// - overlapping edits / binary / delete-vs-modify -> left untouched and reported as conflicts
    ///   (the eventual `workspace_commit` will surface them precisely)
    pub async fn refresh_from_host(&self) -> anyhow::Result<RefreshReport> {
        let host: BTreeMap<String, PathBuf> =
            Self::collect_files(&self.host_source_root).await?.into_iter().collect();
        let base: BTreeMap<String, PathBuf> =
            Self::collect_files(&self.baseline_root).await?.into_iter().collect();
        let shadow: BTreeMap<String, PathBuf> =
            Self::collect_files(&self.shadow_root).await?.into_iter().collect();
        let mut report = RefreshReport::default();

        for (rel, host_path) in &host {
            if aos_core::security::is_dotenv_secret_path(rel) {
                continue;
            }
            let rel_path = Path::new(rel);
            let _ = Self::ensure_no_symlink_components(&self.host_source_root, rel_path)?;
            let _ = Self::ensure_no_symlink_components(&self.shadow_root, rel_path)?;
            let _ = Self::ensure_no_symlink_components(&self.baseline_root, rel_path)?;
            // Host unchanged since our baseline: nothing to rebase, and no need to read anything.
            if let Some(base_path) = base.get(rel) {
                if Self::same_fingerprint(host_path, base_path) {
                    continue;
                }
            }
            let (host_bytes, shadow_bytes, base_bytes) = {
                let h_root = self.host_source_root.clone();
                let s_root = self.shadow_root.clone();
                let b_root = self.baseline_root.clone();
                let rel_owned = rel_path.to_path_buf();
                let has_shadow = shadow.contains_key(rel);
                let has_base = base.contains_key(rel);
                tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
                    let hb =
                        aos_core::security::read_file_no_symlink_under_root(&h_root, &rel_owned)?;
                    let sb = if has_shadow {
                        Some(aos_core::security::read_file_no_symlink_under_root(
                            &s_root,
                            &rel_owned,
                        )?)
                    } else {
                        None
                    };
                    let bb = if has_base {
                        Some(aos_core::security::read_file_no_symlink_under_root(
                            &b_root,
                            &rel_owned,
                        )?)
                    } else {
                        None
                    };
                    Ok((hb, sb, bb))
                })
                .await??
            };
            match base.get(rel) {
                Some(_) => {
                    let base_bytes = base_bytes.expect("checked has_base");
                    if base_bytes == host_bytes {
                        continue; // host unchanged since our baseline
                    }
                    match shadow_bytes {
                        Some(sb) if sb == base_bytes => {
                            Self::clone_between_roots(
                                &self.host_source_root,
                                rel_path,
                                &self.shadow_root,
                                rel_path,
                            )
                            .await?;
                            Self::touch_mtime_under_root(&self.shadow_root, rel_path).await;
                            Self::clone_between_roots(
                                &self.host_source_root,
                                rel_path,
                                &self.baseline_root,
                                rel_path,
                            )
                            .await?;
                            report.fast_forwarded.push(rel.clone());
                        }
                        Some(sb) if sb == host_bytes => {
                            Self::clone_between_roots(
                                &self.host_source_root,
                                rel_path,
                                &self.baseline_root,
                                rel_path,
                            )
                            .await?;
                            report.merged.push(rel.clone());
                        }
                        Some(sb) => {
                            let merged = match (
                                std::str::from_utf8(&base_bytes),
                                std::str::from_utf8(&host_bytes),
                                std::str::from_utf8(&sb),
                            ) {
                                (Ok(b), Ok(h), Ok(s)) => match Self::three_way_merge_lines(b, h, s) {
                                    Ok(m) => Ok(m),
                                    Err(err) => Err(format!("{}: {}", rel, err)),
                                },
                                _ => Err(format!(
                                    "{}: Binary file concurrently modified on host and in shadow",
                                    rel
                                )),
                            };
                            match merged {
                                Ok(m) => {
                                    let s_root = self.shadow_root.clone();
                                    let rel_owned = rel_path.to_path_buf();
                                    let bytes = m.into_bytes();
                                    tokio::task::spawn_blocking(move || {
                                        aos_core::security::write_file_no_symlink_under_root(
                                            &s_root,
                                            &rel_owned,
                                            &bytes,
                                        )
                                    })
                                    .await??;
                                    Self::touch_mtime_under_root(&self.shadow_root, rel_path).await;
                                    Self::clone_between_roots(
                                        &self.host_source_root,
                                        rel_path,
                                        &self.baseline_root,
                                        rel_path,
                                    )
                                    .await?;
                                    report.merged.push(rel.clone());
                                }
                                Err(detail) => {
                                    report.conflicts.push(rel.clone());
                                    report.conflict_details.push(detail);
                                }
                            }
                        }
                        None => {
                            report.conflicts.push(rel.clone());
                            report.conflict_details.push(format!(
                                "{}: Deleted in shadow workspace but modified on host",
                                rel
                            ));
                        }
                    }
                }
                None => match shadow_bytes {
                    None => {
                        Self::clone_between_roots(
                            &self.host_source_root,
                            rel_path,
                            &self.shadow_root,
                            rel_path,
                        )
                        .await?;
                        Self::touch_mtime_under_root(&self.shadow_root, rel_path).await;
                        Self::clone_between_roots(
                            &self.host_source_root,
                            rel_path,
                            &self.baseline_root,
                            rel_path,
                        )
                        .await?;
                        report.added_from_host.push(rel.clone());
                    }
                    Some(sb) if sb == host_bytes => {
                        Self::clone_between_roots(
                            &self.host_source_root,
                            rel_path,
                            &self.baseline_root,
                            rel_path,
                        )
                        .await?;
                        report.merged.push(rel.clone());
                    }
                    Some(_) => {
                        report.conflicts.push(rel.clone());
                        report.conflict_details.push(format!(
                            "{}: Independently added on host and in shadow with different content",
                            rel
                        ));
                    }
                },
            }
        }

        for rel in base.keys() {
            if host.contains_key(rel) {
                continue;
            }
            // Deleted on host since our baseline.
            match shadow.get(rel) {
                None => {
                    let b_root = self.baseline_root.clone();
                    let rel_owned = PathBuf::from(rel);
                    let _ = tokio::task::spawn_blocking(move || {
                        aos_core::security::remove_file_no_symlink_under_root(&b_root, &rel_owned)
                    })
                    .await;
                    report.removed_from_host.push(rel.clone());
                }
                Some(_) => {
                    let (s_bytes, b_bytes) = {
                        let s_root = self.shadow_root.clone();
                        let b_root = self.baseline_root.clone();
                        let rel_owned = PathBuf::from(rel);
                        tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
                            let sb = aos_core::security::read_file_no_symlink_under_root(
                                &s_root,
                                &rel_owned,
                            )?;
                            let bb = aos_core::security::read_file_no_symlink_under_root(
                                &b_root,
                                &rel_owned,
                            )?;
                            Ok((sb, bb))
                        })
                        .await??
                    };
                    if s_bytes == b_bytes {
                        let s_root = self.shadow_root.clone();
                        let b_root = self.baseline_root.clone();
                        let rel_owned = PathBuf::from(rel);
                        let _ = tokio::task::spawn_blocking(move || {
                            let _ = aos_core::security::remove_file_no_symlink_under_root(
                                &s_root,
                                &rel_owned,
                            );
                            let _ = aos_core::security::remove_file_no_symlink_under_root(
                                &b_root,
                                &rel_owned,
                            );
                        })
                        .await;
                        report.removed_from_host.push(rel.clone());
                    } else {
                        report.conflicts.push(rel.clone());
                        report.conflict_details.push(format!(
                            "{}: Deleted on host but modified in shadow workspace",
                            rel
                        ));
                    }
                }
            }
        }
        let h_root = self.host_source_root.clone();
        let s_root = self.shadow_root.clone();
        let _ = tokio::task::spawn_blocking(move || {
            Self::link_host_dependency_dirs(&h_root, &s_root);
        })
        .await;
        Ok(report)
    }

    /// Automatically links heavy read-only dependency directories (`node_modules`, `.venv`, `venv`)
    /// from `host_root` into `shadow_root` (up to depth 3 for monorepo packages like `apps/*/node_modules`)
    /// and cleans up any broken symlinks left behind by interrupted sandbox commands.
    ///
    /// Because the OS sandbox (`sandbox-exec` Seatbelt / `bwrap`) only grants write permissions to
    /// `shadow_root` (`upper_workspace`) and resolves realpaths before checking write rules, symlinks
    /// pointing to `host_root/node_modules` are automatically kernel-enforced read-only!
    pub fn link_host_dependency_dirs(host_root: &Path, shadow_root: &Path) {
        #[cfg(unix)]
        {
            use aos_core::security::AnchoredEntryKind;
            const DEP_DIRS: &[&str] = &["node_modules", ".venv", "venv"];

            // 1. Clean up any broken symlinks inside `shadow_root` (up to depth 3) via anchored
            //    directory FDs so stale links from timed-out `proc_exec` commands never poison
            //    the workspace and racing symlink swaps cannot escape `shadow_root`.
            let mut clean_stack = vec![(PathBuf::new(), 0usize)];
            while let Some((rel_dir, depth)) = clean_stack.pop() {
                let Ok(entries) =
                    aos_core::security::read_dir_entries_no_symlink_under_root(shadow_root, &rel_dir)
                else {
                    continue;
                };
                for (name_os, kind) in entries {
                    let rel_entry = if rel_dir.as_os_str().is_empty() {
                        PathBuf::from(&name_os)
                    } else {
                        rel_dir.join(&name_os)
                    };
                    if kind == AnchoredEntryKind::Symlink {
                        let abs_entry = shadow_root.join(&rel_entry);
                        if !abs_entry.exists() {
                            let _ = aos_core::security::remove_file_or_symlink_no_symlink_under_root(
                                shadow_root,
                                &rel_entry,
                            );
                        }
                        continue;
                    }
                    let name = name_os.to_string_lossy();
                    let cur_dir = if rel_dir.as_os_str().is_empty() {
                        shadow_root.to_path_buf()
                    } else {
                        shadow_root.join(&rel_dir)
                    };
                    if depth < 3
                        && kind == AnchoredEntryKind::Dir
                        && !Self::is_ignored_dir_at(shadow_root, &cur_dir, &name)
                    {
                        clean_stack.push((rel_entry, depth + 1));
                    }
                }
            }

            // 2. Link existing host dependency directories (`node_modules`, `.venv`, `venv`) into `shadow_root`
            //    using anchored `openat(..., O_DIRECTORY | O_NOFOLLOW)` + `symlinkat`.
            let mut link_stack = vec![(PathBuf::new(), 0usize)];
            while let Some((rel_dir, depth)) = link_stack.pop() {
                let Ok(entries) =
                    aos_core::security::read_dir_entries_no_symlink_under_root(host_root, &rel_dir)
                else {
                    continue;
                };
                if !rel_dir.as_os_str().is_empty()
                    && aos_core::security::open_dir_no_symlink_under_root(
                        shadow_root,
                        &rel_dir,
                        false,
                    )
                    .is_err()
                {
                    // Allow non-existent shadow subdir (created on demand when a dep dir exists);
                    // skip if `rel_dir` in shadow_root is a symlink or non-directory.
                    if std::fs::symlink_metadata(shadow_root.join(&rel_dir)).is_ok() {
                        continue;
                    }
                }
                for (name_os, kind) in entries {
                    let name = name_os.to_string_lossy();
                    let rel_entry = if rel_dir.as_os_str().is_empty() {
                        PathBuf::from(&name_os)
                    } else {
                        rel_dir.join(&name_os)
                    };
                    let h_path = host_root.join(&rel_entry);

                    if DEP_DIRS.contains(&name.as_ref()) {
                        if h_path.exists() {
                            let _ = aos_core::security::create_symlink_no_symlink_under_root(
                                shadow_root,
                                &rel_entry,
                                &h_path,
                            );
                        }
                        continue;
                    }

                    let cur_dir = if rel_dir.as_os_str().is_empty() {
                        host_root.to_path_buf()
                    } else {
                        host_root.join(&rel_dir)
                    };
                    if depth < 2
                        && !Self::is_ignored_dir_at(host_root, &cur_dir, &name)
                        && kind == AnchoredEntryKind::Dir
                    {
                        if let Ok(meta) = std::fs::symlink_metadata(shadow_root.join(&rel_entry)) {
                            if meta.file_type().is_symlink() || !meta.is_dir() {
                                continue;
                            }
                        }
                        link_stack.push((rel_entry, depth + 1));
                    }
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = (host_root, shadow_root);
        }
    }

    fn clone_raw_dep_tree_cow(src: &Path, dst: &Path) -> anyhow::Result<()> {
        if let Ok(meta) = std::fs::symlink_metadata(dst) {
            if meta.file_type().is_symlink() || meta.file_type().is_file() {
                std::fs::remove_file(dst)?;
            } else if meta.file_type().is_dir() {
                std::fs::remove_dir_all(dst)?;
            }
        }
        if let Some(parent) = dst.parent() {
            std::fs::create_dir_all(parent)?;
        }

        #[cfg(target_os = "macos")]
        {
            use std::ffi::CString;
            use std::os::unix::ffi::OsStrExt;
            const CLONE_NOFOLLOW: libc::c_uint = 0x0001;
            if let (Ok(c_src), Ok(c_dst)) = (
                CString::new(src.as_os_str().as_bytes()),
                CString::new(dst.as_os_str().as_bytes()),
            ) {
                // SAFETY: `c_src` and `c_dst` are valid NUL-terminated path strings.
                if unsafe { libc::clonefile(c_src.as_ptr(), c_dst.as_ptr(), CLONE_NOFOLLOW) } == 0
                {
                    return Ok(());
                }
            }
        }

        std::fs::create_dir_all(dst)?;
        let canon_src_root = std::fs::canonicalize(src).unwrap_or_else(|_| src.to_path_buf());
        let mut allow_reflink = true;
        let mut stack = vec![(src.to_path_buf(), dst.to_path_buf())];
        while let Some((cur_src, cur_dst)) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&cur_src) else {
                continue;
            };
            for entry in rd.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name == ".git" {
                    continue;
                }
                let entry_src = entry.path();
                let entry_dst = cur_dst.join(&name);
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_symlink() {
                    #[cfg(unix)]
                    if let Ok(link_target) = std::fs::read_link(&entry_src) {
                        if link_target.is_relative() {
                            let _ = std::os::unix::fs::symlink(&link_target, &entry_dst);
                        } else if let Ok(rel_in_src) = link_target
                            .strip_prefix(src)
                            .or_else(|_| link_target.strip_prefix(&canon_src_root))
                        {
                            let _ = std::os::unix::fs::symlink(dst.join(rel_in_src), &entry_dst);
                        }
                    }
                    continue;
                }
                if ft.is_dir() {
                    if let Err(e) = std::fs::create_dir(&entry_dst) {
                        if e.kind() != std::io::ErrorKind::AlreadyExists {
                            return Err(e.into());
                        }
                    }
                    stack.push((entry_src, entry_dst));
                } else if ft.is_file() {
                    Self::cow_clone_file_inner(&entry_src, &entry_dst, true, &mut allow_reflink, None)?;
                }
            }
        }
        Ok(())
    }

    /// Breaks any host-pointing dependency symlink (`node_modules`, `.venv`, `venv`) at
    /// `shadow_subdir/<dep_name>` so package installation writes strictly into the shadow tree
    /// without mutating `host_root` or triggering Seatbelt cross-root write denials.
    ///
    /// For `node_modules`, pre-existing host packages are Copy-on-Write cloned into the shadow so
    /// incremental `npm install` preserves prior dependencies without full re-downloads.
    /// For `.venv` / `venv`, the symlink is unlinked without cloning (Python venv console scripts
    /// hardcode absolute shebangs to `host_root/.venv/bin/python`).
    pub fn isolate_shadow_dependency_dir(
        host_root: &Path,
        shadow_root: &Path,
        shadow_subdir: &Path,
        dep_name: &str,
    ) -> anyhow::Result<PathBuf> {
        if !matches!(dep_name, "node_modules" | ".venv" | "venv") {
            bail!(
                "Unsupported dependency directory name '{}'; expected 'node_modules', '.venv', or 'venv'",
                dep_name
            );
        }
        let rel = shadow_subdir.strip_prefix(shadow_root).with_context(|| {
            format!(
                "Shadow subdirectory '{}' must be inside '{}'",
                shadow_subdir.display(),
                shadow_root.display()
            )
        })?;
        let mut cur = shadow_root.to_path_buf();
        for comp in rel.components() {
            match comp {
                std::path::Component::Normal(seg) => {
                    cur.push(seg);
                    if let Ok(meta) = std::fs::symlink_metadata(&cur) {
                        if meta.file_type().is_symlink() || !meta.is_dir() {
                            bail!(
                                "Refusing dependency isolation across non-directory or symlink '{}'",
                                cur.display()
                            );
                        }
                    }
                }
                std::path::Component::CurDir => {}
                _ => bail!(
                    "Invalid relative path component in '{}'",
                    shadow_subdir.display()
                ),
            }
        }

        let target_dep = shadow_subdir.join(dep_name);
        match std::fs::symlink_metadata(&target_dep) {
            Ok(meta) if meta.file_type().is_symlink() => {
                std::fs::remove_file(&target_dep)?;
                if dep_name == "node_modules" {
                    let host_dep = host_root.join(rel).join("node_modules");
                    if host_dep.is_dir() {
                        Self::clone_raw_dep_tree_cow(&host_dep, &target_dep)?;
                    } else {
                        std::fs::create_dir_all(&target_dep)?;
                    }
                }
            }
            Ok(_) => {}
            Err(_) => {
                if dep_name == "node_modules" {
                    std::fs::create_dir_all(&target_dep)?;
                }
            }
        }
        Ok(target_dep)
    }

    /// Clones a single file using zero-copy OS copy-on-write syscalls:
    /// - macOS (APFS): `libc::clonefile(src, dst, 0)`
    /// - Linux (Btrfs / XFS / OCFS2): `libc::ioctl(dst_fd, FICLONE, src_fd)` (`0x40049409`)
    ///
    /// Falls back transparently to `tokio::fs::copy` if across filesystems or on non-CoW mounts.
    pub async fn cow_clone_file(src: &Path, dst: &Path) -> anyhow::Result<()> {
        let (src, dst) = (src.to_path_buf(), dst.to_path_buf());
        tokio::task::spawn_blocking(move || Self::cow_clone_file_blocking(&src, &dst)).await?
    }

    /// Blocking implementation of [`Self::cow_clone_file`]. Directory-level callers use it directly
    /// so a whole tree is cloned on one thread instead of hopping to the blocking pool per file.
    pub fn cow_clone_file_blocking(src: &Path, dst: &Path) -> anyhow::Result<()> {
        Self::cow_clone_file_inner(src, dst, false, &mut true, None)
    }

    fn check_cancelled(cancel: Option<&AtomicBool>) -> anyhow::Result<()> {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            anyhow::bail!("{COW_CANCELLED_MSG}");
        }
        Ok(())
    }

    fn copy_file_cancellable(
        src_file: &mut std::fs::File,
        dst_file: &mut std::fs::File,
        cancel: Option<&AtomicBool>,
    ) -> anyhow::Result<()> {
        use std::io::{Read, Write};
        let Some(flag) = cancel else {
            std::io::copy(src_file, dst_file)?;
            return Ok(());
        };
        let mut buf = [0u8; 65536];
        loop {
            if flag.load(Ordering::Relaxed) {
                anyhow::bail!("{COW_CANCELLED_MSG}");
            }
            match src_file.read(&mut buf) {
                Ok(0) => return Ok(()),
                Ok(n) => dst_file.write_all(&buf[..n])?,
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err.into()),
            }
        }
    }

    fn cow_clone_file_inner(
        src: &Path,
        dst: &Path,
        dst_is_fresh: bool,
        allow_reflink: &mut bool,
        cancel: Option<&AtomicBool>,
    ) -> anyhow::Result<()> {
        Self::check_cancelled(cancel)?;
        let src_meta = std::fs::symlink_metadata(src)?;
        if src_meta.file_type().is_symlink() || !src_meta.file_type().is_file() {
            anyhow::bail!(
                "Refusing non-regular or symlink source '{}' in CoW clone",
                src.display()
            );
        }
        let src_parent = src
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let Some(src_leaf) = src.file_name() else {
            anyhow::bail!("CoW source '{}' has no filename", src.display());
        };
        let Some(dst_leaf) = dst.file_name() else {
            anyhow::bail!("CoW destination '{}' has no filename", dst.display());
        };
        let dst_parent = dst
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let mut dst_root = dst_parent.to_path_buf();
        while !dst_root.as_os_str().is_empty() && std::fs::symlink_metadata(&dst_root).is_err() {
            match dst_root.parent() {
                Some(p) => dst_root = p.to_path_buf(),
                None => break,
            }
        }
        if dst_root.as_os_str().is_empty() {
            dst_root = PathBuf::from(".");
        }
        if let Ok(root_meta) = std::fs::symlink_metadata(&dst_root) {
            if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
                anyhow::bail!(
                    "Refusing symlink or non-directory destination parent '{}' in CoW clone",
                    dst_root.display()
                );
            }
        }
        let dst_rel = dst.strip_prefix(&dst_root).unwrap_or(Path::new(dst_leaf));
        Self::cow_clone_file_between_roots_inner(
            src_parent,
            Path::new(src_leaf),
            &dst_root,
            dst_rel,
            dst_is_fresh,
            allow_reflink,
            cancel,
        )
    }

    fn cow_clone_file_between_roots_inner(
        src_root: &Path,
        src_rel: &Path,
        dst_root: &Path,
        dst_rel: &Path,
        dst_is_fresh: bool,
        allow_reflink: &mut bool,
        cancel: Option<&AtomicBool>,
    ) -> anyhow::Result<()> {
        Self::check_cancelled(cancel)?;
        #[cfg(not(target_os = "linux"))]
        let _ = allow_reflink;

        #[cfg(unix)]
        {
            use std::ffi::CString;
            use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
            use std::os::unix::ffi::OsStrExt;

            let (mut src_file, src_st) =
                aos_core::security::open_regular_file_no_symlink_under_root(src_root, src_rel)?;
            let meta = src_file.metadata()?;
            if !meta.file_type().is_file() {
                anyhow::bail!("CoW source '{}' is not a regular file", src_rel.display());
            }

            let dst_parent_rel = dst_rel.parent().unwrap_or_else(|| Path::new(""));
            let dst_leaf = dst_rel
                .file_name()
                .context("CoW destination missing filename")?;
            let dst_parent_fd =
                aos_core::security::open_dir_no_symlink_under_root(dst_root, dst_parent_rel, true)?;

            let c_dst_leaf = CString::new(dst_leaf.as_bytes())
                .map_err(|_| anyhow::anyhow!("destination filename contains NUL byte"))?;
            let check_dst_not_symlink = |dir_fd: &OwnedFd| -> anyhow::Result<()> {
                // SAFETY: `libc::stat` is a C POD struct valid when zero-initialized.
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                // SAFETY: `dir_fd` is a valid directory FD and `c_dst_leaf` is NUL-terminated.
                let rc = unsafe {
                    libc::fstatat(
                        dir_fd.as_raw_fd(),
                        c_dst_leaf.as_ptr(),
                        &mut st,
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                };
                if rc == 0 && (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
                    anyhow::bail!(
                        "Refusing to overwrite symlink or non-regular destination '{}' in CoW clone",
                        dst_rel.display()
                    );
                }
                if rc < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() != Some(libc::ENOENT) {
                        return Err(err.into());
                    }
                }
                Ok(())
            };
            check_dst_not_symlink(&dst_parent_fd)?;

            let target_name_owned;
            let c_target = if dst_is_fresh {
                c_dst_leaf.clone()
            } else {
                target_name_owned = format!(
                    ".aegis.cow.{}.{}",
                    std::process::id(),
                    uuid::Uuid::new_v4().simple()
                );
                CString::new(target_name_owned.as_bytes())?
            };

            #[cfg(target_os = "macos")]
            {
                const CLONE_NOFOLLOW: libc::c_uint = 0x0001;
                // SAFETY: `src_file`, `dst_parent_fd`, and `c_target` are valid anchored descriptors/strings.
                let rc = unsafe {
                    libc::fclonefileat(
                        src_file.as_raw_fd(),
                        dst_parent_fd.as_raw_fd(),
                        c_target.as_ptr(),
                        CLONE_NOFOLLOW,
                    )
                };
                if rc == 0 {
                    if !dst_is_fresh {
                        if let Err(err) = check_dst_not_symlink(&dst_parent_fd) {
                            // SAFETY: best-effort cleanup of staged temp inside `dst_parent_fd`.
                            unsafe {
                                libc::unlinkat(dst_parent_fd.as_raw_fd(), c_target.as_ptr(), 0);
                            }
                            return Err(err);
                        }
                        // SAFETY: both `c_target` and `c_dst_leaf` live inside `dst_parent_fd`.
                        if unsafe {
                            libc::renameat(
                                dst_parent_fd.as_raw_fd(),
                                c_target.as_ptr(),
                                dst_parent_fd.as_raw_fd(),
                                c_dst_leaf.as_ptr(),
                            )
                        } < 0
                        {
                            let err = std::io::Error::last_os_error();
                            // SAFETY: best-effort cleanup of staged temp inside `dst_parent_fd`.
                            unsafe {
                                libc::unlinkat(dst_parent_fd.as_raw_fd(), c_target.as_ptr(), 0);
                            }
                            return Err(err.into());
                        }
                    }
                    return Ok(());
                }
            }

            let mode: libc::c_uint = libc::c_uint::from(src_st.st_mode & 0o777);
            // SAFETY: `dst_parent_fd` is a valid directory FD, `c_target` is NUL-terminated,
            // and `mode` is `libc::c_uint` for C variadic promotion soundness.
            let dst_raw = unsafe {
                libc::openat(
                    dst_parent_fd.as_raw_fd(),
                    c_target.as_ptr(),
                    libc::O_WRONLY
                        | libc::O_CREAT
                        | libc::O_EXCL
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC,
                    mode,
                )
            };
            if dst_raw < 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            // SAFETY: `dst_raw` is a newly created valid file descriptor.
            let mut dst_file = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(dst_raw) });

            let res: anyhow::Result<()> = (|| {
                #[cfg(target_os = "linux")]
                let cloned = {
                    use std::collections::HashSet;
                    use std::os::unix::fs::MetadataExt;
                    use std::sync::{LazyLock, Mutex};
                    // Linux `FICLONE` ioctl request code (`_IOW(0x94, 9, int)` = 0x40049409)
                    const FICLONE: libc::c_ulong = 0x40049409;
                    static NO_REFLINK: LazyLock<Mutex<HashSet<(u64, u64)>>> =
                        LazyLock::new(|| Mutex::new(HashSet::new()));
                    let mut did_clone = false;
                    if *allow_reflink {
                        let known_unavailable = NO_REFLINK
                            .lock()
                            .map(|g| {
                                !g.is_empty()
                                    && dst_file
                                        .metadata()
                                        .map(|d| g.contains(&(meta.dev(), d.dev())))
                                        .unwrap_or(false)
                            })
                            .unwrap_or(false);
                        if known_unavailable {
                            *allow_reflink = false;
                        } else {
                            // SAFETY: `dst_file` and `src_file` are open `File` fds valid for `FICLONE`.
                            let rc = unsafe {
                                libc::ioctl(dst_file.as_raw_fd(), FICLONE, src_file.as_raw_fd())
                            };
                            if rc == 0 {
                                did_clone = true;
                            } else {
                                let errno = std::io::Error::last_os_error().raw_os_error();
                                if matches!(
                                    errno,
                                    Some(libc::EOPNOTSUPP) | Some(libc::EXDEV) | Some(libc::ENOTTY)
                                ) {
                                    *allow_reflink = false;
                                    if let (Ok(dmeta), Ok(mut guard)) =
                                        (dst_file.metadata(), NO_REFLINK.lock())
                                    {
                                        if guard.insert((meta.dev(), dmeta.dev()))
                                            && std::env::var_os("AOS_VERBOSE_VFS").is_some()
                                        {
                                            eprintln!(
                                                "[aos-vfs] WARNING: reflink (FICLONE) unavailable between {} and {} \
                                                 (errno {:?}); falling back to full file copies. Place the runtime \
                                                 directory on btrfs/XFS(reflink) to restore copy-on-write cloning.",
                                                src_root.join(src_rel).display(),
                                                dst_root.join(dst_rel).display(),
                                                errno
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                    did_clone
                };
                #[cfg(not(target_os = "linux"))]
                let cloned = false;

                if !cloned {
                    Self::copy_file_cancellable(&mut src_file, &mut dst_file, cancel)?;
                }
                let times = [
                    libc::timespec {
                        tv_sec: 0,
                        tv_nsec: libc::UTIME_OMIT,
                    },
                    libc::timespec {
                        tv_sec: src_st.st_mtime,
                        tv_nsec: src_st.st_mtime_nsec,
                    },
                ];
                // SAFETY: `dst_file` is an open file descriptor and `times` points to 2 `timespec`s.
                let _ = unsafe { libc::futimens(dst_file.as_raw_fd(), times.as_ptr()) };
                if !dst_is_fresh {
                    dst_file.sync_all()?;
                }
                Ok(())
            })();
            drop(dst_file);

            if let Err(err) = res {
                // SAFETY: best-effort cleanup of staged temp inside `dst_parent_fd`.
                unsafe {
                    libc::unlinkat(dst_parent_fd.as_raw_fd(), c_target.as_ptr(), 0);
                }
                return Err(err);
            }
            if !dst_is_fresh {
                if let Err(err) = check_dst_not_symlink(&dst_parent_fd) {
                    // SAFETY: best-effort cleanup of staged temp inside `dst_parent_fd`.
                    unsafe {
                        libc::unlinkat(dst_parent_fd.as_raw_fd(), c_target.as_ptr(), 0);
                    }
                    return Err(err);
                }
                // SAFETY: both `c_target` and `c_dst_leaf` reside inside `dst_parent_fd`.
                if unsafe {
                    libc::renameat(
                        dst_parent_fd.as_raw_fd(),
                        c_target.as_ptr(),
                        dst_parent_fd.as_raw_fd(),
                        c_dst_leaf.as_ptr(),
                    )
                } < 0
                {
                    let err = std::io::Error::last_os_error();
                    // SAFETY: best-effort cleanup of staged temp inside `dst_parent_fd`.
                    unsafe {
                        libc::unlinkat(dst_parent_fd.as_raw_fd(), c_target.as_ptr(), 0);
                    }
                    return Err(err.into());
                }
            }
            Ok(())
        }

        #[cfg(not(unix))]
        {
            let _ = (dst_is_fresh, allow_reflink);
            aos_core::security::copy_file_no_symlink_between_roots(
                src_root, src_rel, dst_root, dst_rel,
            )
            .map_err(Into::into)
        }
    }

    pub fn baseline_root(&self) -> &Path {
        &self.baseline_root
    }

    pub fn is_ignored_dir_name(name: &str) -> bool {
        Self::is_always_ignored_dir_name(name) || Self::is_scoped_artifact_dir_name(name)
    }

    fn is_always_ignored_dir_name(name: &str) -> bool {
        matches!(
            name,
            ".aegis_os"
                | ".git"
                | "node_modules"
                | ".pnpm-store"
                | ".yarn"
                | ".npm"
                | ".bun"
                | ".gemini"
                | ".next"
                | ".venv"
                | "venv"
                | "__pycache__"
                | ".pytest_cache"
                | ".mypy_cache"
                | ".ruff_cache"
                | ".tox"
                | "htmlcov"
                | ".parcel-cache"
                | ".svelte-kit"
                | ".dart_tool"
                | "Pods"
                | ".gradle"
                | ".cache"
                | ".nexus"
                // Note: `.agents` is intentionally NOT ignored here so project skills/rules
                // (`.agents/skills/*/SKILL.md`) are tracked by CoW diff/commit (and guarded by
                // R0b `workspace_commit_sensitive`, RO sandbox mounts, and Ring-0 hook/MCP/plugin blocks).
                | ".turbo"
        )
    }

    fn is_scoped_artifact_dir_name(name: &str) -> bool {
        matches!(name, "target" | "build" | "dist" | "out" | "coverage")
    }

    fn is_package_root_dir(dir: &Path) -> bool {
        const PACKAGE_MARKERS: &[&str] = &[
            "Cargo.toml",
            "package.json",
            "pyproject.toml",
            "setup.py",
            "go.mod",
            "pom.xml",
            "build.gradle",
            "build.gradle.kts",
            "CMakeLists.txt",
            "pubspec.yaml",
            "Gemfile",
            "composer.json",
            "mix.exs",
            "Package.swift",
        ];
        PACKAGE_MARKERS.iter().any(|m| dir.join(m).is_file())
    }

    fn gitignore_ignores_subdir(parent_dir: &Path, name: &str) -> bool {
        let Ok(raw) = std::fs::read_to_string(parent_dir.join(".gitignore")) else {
            return false;
        };
        raw.lines().any(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('!') {
                return false;
            }
            let normalized = trimmed.trim_start_matches('/').trim_end_matches('/');
            normalized == name
        })
    }

    /// Context-aware directory ignore check: always ignores VCS/dependency/cache dotdirs, while
    /// scoping build-artifact directory names (`target`, `build`, `dist`, `out`, `coverage`) to
    /// the workspace root, package roots (directories containing manifests like `Cargo.toml` /
    /// `package.json`), or `.gitignore`d subdirs so real source directories such as `src/build/`,
    /// `pkg/out/`, or `src/dist/` are preserved.
    pub fn is_ignored_dir_at(root: &Path, parent_dir: &Path, name: &str) -> bool {
        if Self::is_always_ignored_dir_name(name) {
            return true;
        }
        if !Self::is_scoped_artifact_dir_name(name) {
            return false;
        }
        parent_dir == root
            || Self::is_package_root_dir(parent_dir)
            || Self::gitignore_ignores_subdir(parent_dir, name)
    }

    #[cfg(target_os = "linux")]
    fn probe_ficlone_sample_file(src: &Path, dst_dir: &Path) -> bool {
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::io::AsRawFd;
        const FICLONE: libc::c_ulong = 0x40049409;

        let mut stack = vec![src.to_path_buf()];
        let mut scanned_dirs = 0usize;
        while let Some(dir) = stack.pop() {
            scanned_dirs += 1;
            if scanned_dirs > 512 {
                break;
            }
            let Ok(rd) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in rd.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if Self::is_ignored_dir_at(src, &dir, &name) {
                    continue;
                }
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_symlink() {
                    continue;
                }
                if ft.is_dir() {
                    stack.push(entry.path());
                } else if ft.is_file() {
                    let Ok(src_file) = std::fs::OpenOptions::new()
                        .read(true)
                        .custom_flags(libc::O_NOFOLLOW)
                        .open(entry.path())
                    else {
                        continue;
                    };
                    let probe = dst_dir.join(format!(
                        ".aegis.reflink_probe.{}.{}",
                        std::process::id(),
                        Uuid::new_v4().simple()
                    ));
                    let Ok(dst_file) = std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&probe)
                    else {
                        return false;
                    };
                    // SAFETY: `dst_file` and `src_file` are open `File` fds valid for the `FICLONE` ioctl.
                    let rc =
                        unsafe { libc::ioctl(dst_file.as_raw_fd(), FICLONE, src_file.as_raw_fd()) };
                    drop(dst_file);
                    let _ = std::fs::remove_file(&probe);
                    return rc == 0;
                }
            }
        }
        false
    }

    /// Probes whether `dst_base` supports zero-copy CoW cloning (`clonefile` / `FICLONE`) from `src`.
    pub fn probe_reflink_supported(src: &Path, dst_base: &Path) -> bool {
        #[cfg(target_os = "linux")]
        {
            use std::ffi::CString;
            use std::os::unix::ffi::OsStrExt;
            use std::os::unix::fs::MetadataExt;

            let Some(dst_anchor) = dst_base.ancestors().find(|p| p.exists()) else {
                return false;
            };
            let (Ok(src_meta), Ok(dst_meta)) =
                (std::fs::metadata(src), std::fs::metadata(dst_anchor))
            else {
                return false;
            };
            if src_meta.dev() != dst_meta.dev() {
                return false;
            }
            let Ok(c_src) = CString::new(src.as_os_str().as_bytes()) else {
                return false;
            };
            // SAFETY: `libc::statfs` is a C POD struct valid when zero-initialized.
            let mut st: libc::statfs = unsafe { std::mem::zeroed() };
            // SAFETY: `c_src` is NUL-terminated and `&mut st` is a valid `libc::statfs` buffer.
            if unsafe { libc::statfs(c_src.as_ptr(), &mut st) } != 0 {
                return false;
            }
            const BTRFS_SUPER_MAGIC: u64 = 0x9123_683e;
            const XFS_SB_MAGIC: u64 = 0x5846_5342;
            const BCACHEFS_SUPER_MAGIC: u64 = 0xca45_1a4e;
            const OCFS2_SUPER_MAGIC: u64 = 0x7461_636f;
            match st.f_type as u64 {
                BTRFS_SUPER_MAGIC => true,
                XFS_SB_MAGIC | BCACHEFS_SUPER_MAGIC | OCFS2_SUPER_MAGIC => {
                    if !dst_base.is_dir() {
                        return false;
                    }
                    Self::probe_ficlone_sample_file(src, dst_base)
                }
                _ => false,
            }
        }
        #[cfg(target_os = "macos")]
        {
            use std::ffi::{CStr, CString};
            use std::os::unix::ffi::OsStrExt;
            use std::os::unix::fs::MetadataExt;

            let Some(dst_anchor) = dst_base.ancestors().find(|p| p.exists()) else {
                return false;
            };
            let (Ok(src_meta), Ok(dst_meta)) =
                (std::fs::metadata(src), std::fs::metadata(dst_anchor))
            else {
                return false;
            };
            if src_meta.dev() != dst_meta.dev() {
                return false;
            }
            let Ok(c_src) = CString::new(src.as_os_str().as_bytes()) else {
                return false;
            };
            // SAFETY: `libc::statfs` is a C POD struct valid when zero-initialized.
            let mut st: libc::statfs = unsafe { std::mem::zeroed() };
            // SAFETY: `c_src` is NUL-terminated and `&mut st` is a valid `libc::statfs` buffer.
            if unsafe { libc::statfs(c_src.as_ptr(), &mut st) } != 0 {
                return false;
            }
            // SAFETY: `statfs` succeeded and macOS populates `f_fstypename` as a NUL-terminated C string.
            let fs_name = unsafe { CStr::from_ptr(st.f_fstypename.as_ptr()) };
            fs_name.to_str().is_ok_and(|s| s == "apfs")
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = (src, dst_base);
            false
        }
    }

    /// Bounded walk over `src` mirroring `cow_sync_dir` ignore rules to estimate copy footprint
    /// and stop early if `max_files` or `max_bytes` is exceeded.
    pub fn preflight_cow_footprint(
        src: &Path,
        dst_base: &Path,
        max_files: usize,
        max_bytes: u64,
    ) -> anyhow::Result<WorkspacePreflightStats> {
        let reflink_supported = Self::probe_reflink_supported(src, dst_base);
        let mut file_count = 0usize;
        let mut total_bytes = 0u64;
        let mut limit_exceeded = false;
        let mut stack = vec![src.to_path_buf()];

        while let Some(dir) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in rd.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if Self::is_ignored_dir_at(src, &dir, &name) {
                    continue;
                }
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_symlink() {
                    continue;
                }
                if ft.is_dir() {
                    stack.push(entry.path());
                } else if ft.is_file() {
                    if aos_core::security::is_dotenv_secret_filename(&name) {
                        continue;
                    }
                    file_count += 1;
                    total_bytes = total_bytes
                        .saturating_add(entry.metadata().map(|m| m.len()).unwrap_or(0));
                    if file_count > max_files || total_bytes > max_bytes {
                        limit_exceeded = true;
                        break;
                    }
                }
            }
            if limit_exceeded {
                break;
            }
        }

        Ok(WorkspacePreflightStats {
            file_count,
            total_bytes,
            reflink_supported,
            limit_exceeded,
        })
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn contains_ignored_subdir(root: &Path, dir: &Path) -> bool {
        let Ok(dir_meta) = std::fs::symlink_metadata(dir) else {
            return true;
        };
        if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
            return true;
        }
        let mut stack = vec![dir.to_path_buf()];
        while let Some(cur) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&cur) else {
                return true;
            };
            for entry in rd {
                let Ok(entry) = entry else {
                    return true;
                };
                let entry_path = entry.path();
                let Ok(meta) = std::fs::symlink_metadata(&entry_path) else {
                    return true;
                };
                let ft = meta.file_type();
                if ft.is_symlink() || (!ft.is_dir() && !ft.is_file()) {
                    return true;
                }
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if ft.is_dir() {
                    if Self::is_ignored_dir_at(root, &cur, &name_str) {
                        return true;
                    }
                    stack.push(entry_path);
                } else if ft.is_file() && aos_core::security::is_dotenv_secret_filename(&name_str) {
                    return true;
                }
            }
        }
        false
    }

    #[cfg(target_os = "linux")]
    fn btrfs_destroy_subvol(parent: &Path, name: &str) -> bool {
        use std::os::unix::io::AsRawFd;
        // `BTRFS_IOC_SNAP_DESTROY` (`_IOW(0x94, 15, struct btrfs_ioctl_vol_args)`) takes
        // `btrfs_ioctl_vol_args` (4096 bytes: `fd: i64` followed by `name: [u8; 4088]`).
        const BTRFS_IOC_SNAP_DESTROY: libc::c_ulong = 0x5000940f;
        #[repr(C)]
        struct BtrfsIoctlVolArgs {
            fd: i64,
            name: [u8; 4088],
        }
        let name_bytes = name.as_bytes();
        if name_bytes.is_empty() || name_bytes.len() > 4087 {
            return false;
        }
        let Ok(parent_file) = std::fs::File::open(parent) else {
            return false;
        };
        let mut args = BtrfsIoctlVolArgs {
            fd: 0,
            name: [0u8; 4088],
        };
        args.name[..name_bytes.len()].copy_from_slice(name_bytes);
        // SAFETY: `parent_file` is an open directory fd and `&args` points to a valid `BtrfsIoctlVolArgs`.
        unsafe { libc::ioctl(parent_file.as_raw_fd(), BTRFS_IOC_SNAP_DESTROY, &args as *const _) == 0 }
    }

    #[cfg(target_os = "linux")]
    fn btrfs_ioctl_on_parent(parent: &Path, name: &str, req: libc::c_ulong, src_fd: i64) -> bool {
        use std::os::unix::io::AsRawFd;
        #[repr(C)]
        struct BtrfsIoctlVolArgsV2 {
            fd: i64,
            transid: u64,
            flags: u64,
            unused: [u64; 4],
            name: [u8; 4040],
        }
        let name_bytes = name.as_bytes();
        if name_bytes.is_empty() || name_bytes.len() > 4039 {
            return false;
        }
        let Ok(parent_file) = std::fs::File::open(parent) else {
            return false;
        };
        let mut args = BtrfsIoctlVolArgsV2 {
            fd: src_fd,
            transid: 0,
            flags: 0,
            unused: [0; 4],
            name: [0u8; 4040],
        };
        args.name[..name_bytes.len()].copy_from_slice(name_bytes);
        // SAFETY: `parent_file` is an open directory fd and `&args` points to a valid `BtrfsIoctlVolArgsV2`.
        unsafe { libc::ioctl(parent_file.as_raw_fd(), req, &args as *const _) == 0 }
    }

    #[cfg(target_os = "linux")]
    fn btrfs_subvol_supported(parent: &Path) -> bool {
        use std::os::unix::fs::MetadataExt;
        use std::sync::{LazyLock, Mutex};
        const BTRFS_IOC_SUBVOL_CREATE_V2: libc::c_ulong = 0x50009418;
        static SUBVOL_CAP: LazyLock<Mutex<HashMap<u64, bool>>> =
            LazyLock::new(|| Mutex::new(HashMap::new()));

        let Ok(meta) = std::fs::metadata(parent) else {
            return false;
        };
        let dev = meta.dev();
        if let Ok(guard) = SUBVOL_CAP.lock() {
            if let Some(&cap) = guard.get(&dev) {
                return cap;
            }
        }
        let probe_name = format!(".aegis_btrfs_probe_{}", std::process::id());
        let probe_path = parent.join(&probe_name);
        let created = Self::btrfs_ioctl_on_parent(parent, &probe_name, BTRFS_IOC_SUBVOL_CREATE_V2, 0);
        let supported = if created {
            if std::fs::remove_dir(&probe_path).is_ok() {
                true
            } else {
                let _ = Self::btrfs_destroy_subvol(parent, &probe_name);
                false
            }
        } else {
            false
        };
        if let Ok(mut guard) = SUBVOL_CAP.lock() {
            guard.insert(dev, supported);
        }
        supported
    }

    #[cfg(target_os = "linux")]
    fn try_btrfs_subvol_snapshot(src: &Path, dst: &Path) -> bool {
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::io::AsRawFd;
        // On Linux Btrfs, every subvolume root has inode number BTRFS_FIRST_FREE_OBJECTID (256).
        const BTRFS_FIRST_FREE_OBJECTID: u64 = 256;
        const BTRFS_IOC_SNAP_CREATE_V2: libc::c_ulong = 0x50009417;

        let Ok(src_meta) = std::fs::metadata(src) else {
            return false;
        };
        if src_meta.ino() != BTRFS_FIRST_FREE_OBJECTID {
            return false;
        }
        let (Some(parent), Some(name)) = (dst.parent(), dst.file_name().and_then(|n| n.to_str()))
        else {
            return false;
        };
        if !Self::btrfs_subvol_supported(parent) {
            return false;
        }
        let Ok(src_file) = std::fs::File::open(src) else {
            return false;
        };
        Self::btrfs_ioctl_on_parent(
            parent,
            name,
            BTRFS_IOC_SNAP_CREATE_V2,
            src_file.as_raw_fd() as i64,
        )
    }

    #[cfg(target_os = "linux")]
    fn try_btrfs_subvol_create(dst: &Path) -> bool {
        const BTRFS_IOC_SUBVOL_CREATE_V2: libc::c_ulong = 0x50009418;
        let (Some(parent), Some(name)) = (dst.parent(), dst.file_name().and_then(|n| n.to_str()))
        else {
            return false;
        };
        if !Self::btrfs_subvol_supported(parent) {
            return false;
        }
        Self::btrfs_ioctl_on_parent(parent, name, BTRFS_IOC_SUBVOL_CREATE_V2, 0)
    }

    /// Creates a directory, preferring a Btrfs subvolume on Linux Btrfs mounts (when unprivileged
    /// subvolume deletion is supported) so subsequent `cow_sync_dir` snapshots run in O(1) via
    /// `BTRFS_IOC_SNAP_CREATE_V2`, and falling back to `std::fs::create_dir_all` everywhere else.
    pub fn init_dir(dst: &Path) -> std::io::Result<()> {
        if let Some(parent) = dst.parent() {
            std::fs::create_dir_all(parent)?;
        }
        #[cfg(target_os = "linux")]
        if !dst.exists() && Self::try_btrfs_subvol_create(dst) {
            return Ok(());
        }
        std::fs::create_dir_all(dst)
    }

    /// Clones an entire directory tree using macOS APFS directory-level `clonefile(2)` or Linux Btrfs
    /// `BTRFS_IOC_SNAP_CREATE_V2` in a single atomic kernel metadata operation (O(1) time & zero disk
    /// blocks) while automatically skipping heavy build/VCS directories (`.git`, `target`, `node_modules`).
    pub async fn cow_sync_dir(src: &Path, dst: &Path) -> anyhow::Result<()> {
        Self::cow_sync_dir_with_cancel(src, dst, None, None).await
    }

    pub async fn cow_sync_dir_with_cancel(
        src: &Path,
        dst: &Path,
        cancel: Option<Arc<AtomicBool>>,
        progress: Option<Arc<AtomicUsize>>,
    ) -> anyhow::Result<()> {
        let (src, dst) = (src.to_path_buf(), dst.to_path_buf());
        tokio::task::spawn_blocking(move || {
            Self::cow_sync_dir_blocking_inner(&src, &dst, cancel.as_deref(), progress.as_deref())
        })
        .await?
    }

    #[allow(dead_code)]
    fn cow_sync_dir_blocking(src: &Path, dst: &Path) -> anyhow::Result<()> {
        Self::cow_sync_dir_blocking_inner(src, dst, None, None)
    }

    fn cow_sync_dir_blocking_inner(
        src: &Path,
        dst: &Path,
        cancel: Option<&AtomicBool>,
        progress: Option<&AtomicUsize>,
    ) -> anyhow::Result<()> {
        Self::check_cancelled(cancel)?;
        if let Ok(meta) = std::fs::symlink_metadata(dst) {
            if meta.file_type().is_symlink() || meta.file_type().is_file() {
                let _ = std::fs::remove_file(dst);
            } else if meta.file_type().is_dir() {
                std::fs::remove_dir_all(dst)?;
            }
        }
        if let Some(parent) = dst.parent() {
            std::fs::create_dir_all(parent)?;
        }

        #[cfg(target_os = "macos")]
        if !Self::contains_ignored_subdir(src, src) {
            use std::ffi::CString;
            use std::os::unix::ffi::OsStrExt;
            const CLONE_NOFOLLOW: libc::c_uint = 0x0001;
            if let (Ok(c_src), Ok(c_dst)) = (
                CString::new(src.as_os_str().as_bytes()),
                CString::new(dst.as_os_str().as_bytes()),
            ) {
                // SAFETY: `c_src` and `c_dst` are valid NUL-terminated path strings.
                let rc = unsafe {
                    libc::clonefile(c_src.as_ptr(), c_dst.as_ptr(), CLONE_NOFOLLOW)
                };
                if rc == 0 {
                    if let Some(p) = progress {
                        if let Ok(files) = Self::collect_files_blocking(dst) {
                            p.fetch_add(files.len(), Ordering::Relaxed);
                        }
                    }
                    return Ok(());
                }
            }
        }

        #[cfg(target_os = "linux")]
        if std::env::var_os("AOS_BTRFS_SUBVOL").is_some() {
            if !Self::contains_ignored_subdir(src, src) && Self::try_btrfs_subvol_snapshot(src, dst) {
                if let Some(p) = progress {
                    if let Ok(files) = Self::collect_files_blocking(dst) {
                        p.fetch_add(files.len(), Ordering::Relaxed);
                    }
                }
                return Ok(());
            }
            if !Self::try_btrfs_subvol_create(dst) {
                std::fs::create_dir_all(dst)?;
            }
        } else {
            std::fs::create_dir_all(dst)?;
        }

        #[cfg(not(target_os = "linux"))]
        std::fs::create_dir_all(dst)?;
        let mut allow_reflink = true;
        let mut stack = vec![(src.to_path_buf(), dst.to_path_buf())];
        while let Some((cur_src, cur_dst)) = stack.pop() {
            Self::check_cancelled(cancel)?;
            let Ok(rd) = std::fs::read_dir(&cur_src) else {
                continue;
            };
            for entry in rd.flatten() {
                Self::check_cancelled(cancel)?;
                let name = entry.file_name().to_string_lossy().to_string();
                if Self::is_ignored_dir_at(src, &cur_src, &name) {
                    continue;
                }
                let entry_src = entry.path();
                let entry_dst = cur_dst.join(&name);
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_symlink() {
                    continue;
                }
                if ft.is_dir() {
                    #[cfg(target_os = "macos")]
                    if !Self::contains_ignored_subdir(src, &entry_src) {
                        use std::ffi::CString;
                        use std::os::unix::ffi::OsStrExt;
                        const CLONE_NOFOLLOW: libc::c_uint = 0x0001;
                        if let (Ok(c_src), Ok(c_dst)) = (
                            CString::new(entry_src.as_os_str().as_bytes()),
                            CString::new(entry_dst.as_os_str().as_bytes()),
                        ) {
                            // SAFETY: `c_src` and `c_dst` are valid NUL-terminated path strings.
                            if unsafe {
                                libc::clonefile(c_src.as_ptr(), c_dst.as_ptr(), CLONE_NOFOLLOW)
                            } == 0
                            {
                                if let Some(p) = progress {
                                    if let Ok(files) = Self::collect_files_blocking(&entry_dst) {
                                        p.fetch_add(files.len(), Ordering::Relaxed);
                                    }
                                }
                                continue;
                            }
                        }
                    }
                    if let Err(e) = std::fs::create_dir(&entry_dst) {
                        if e.kind() != std::io::ErrorKind::AlreadyExists {
                            return Err(e.into());
                        }
                    }
                    stack.push((entry_src, entry_dst));
                } else if ft.is_file() {
                    if aos_core::security::is_dotenv_secret_filename(&name) {
                        continue;
                    }
                    Self::cow_clone_file_inner(
                        &entry_src,
                        &entry_dst,
                        true,
                        &mut allow_reflink,
                        cancel,
                    )?;
                    if let Some(p) = progress {
                        p.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }
        Ok(())
    }

    /// Populates `dst` from `src` (specifically immutable `baseline_root` -> initial snapshot)
    /// using hardlinks when on the same filesystem so non-reflink ext4 does not perform a redundant
    /// third byte copy during `CoWWorkspace::init`. Safe because all subsequent updates to
    /// `baseline_root` replace files atomically via temp-file + `rename()` instead of mutating
    /// in-place. Falls back to `cow_clone_file_inner` across devices/filesystems.
    fn hardlink_or_cow_sync_dir_blocking(
        src: &Path,
        dst: &Path,
        cancel: Option<&AtomicBool>,
        progress: Option<&AtomicUsize>,
    ) -> anyhow::Result<usize> {
        Self::check_cancelled(cancel)?;
        if let Ok(meta) = std::fs::symlink_metadata(dst) {
            if meta.file_type().is_symlink() || meta.file_type().is_file() {
                let _ = std::fs::remove_file(dst);
            } else if meta.file_type().is_dir() {
                std::fs::remove_dir_all(dst)?;
            }
        }
        if let Some(parent) = dst.parent() {
            std::fs::create_dir_all(parent)?;
        }

        #[cfg(target_os = "macos")]
        if !Self::contains_ignored_subdir(src, src) {
            use std::ffi::CString;
            use std::os::unix::ffi::OsStrExt;
            const CLONE_NOFOLLOW: libc::c_uint = 0x0001;
            if let (Ok(c_src), Ok(c_dst)) = (
                CString::new(src.as_os_str().as_bytes()),
                CString::new(dst.as_os_str().as_bytes()),
            ) {
                // SAFETY: `c_src` and `c_dst` are valid NUL-terminated path strings.
                let rc = unsafe {
                    libc::clonefile(c_src.as_ptr(), c_dst.as_ptr(), CLONE_NOFOLLOW)
                };
                if rc == 0 {
                    let count = Self::collect_files_blocking(dst)?.len();
                    if let Some(p) = progress {
                        p.fetch_add(count, Ordering::Relaxed);
                    }
                    return Ok(count);
                }
            }
        }

        std::fs::create_dir_all(dst)?;
        let mut allow_hardlink = true;
        let mut allow_reflink = true;
        let mut file_count = 0usize;
        let mut stack = vec![(src.to_path_buf(), dst.to_path_buf())];
        while let Some((cur_src, cur_dst)) = stack.pop() {
            Self::check_cancelled(cancel)?;
            let Ok(rd) = std::fs::read_dir(&cur_src) else {
                continue;
            };
            for entry in rd.flatten() {
                Self::check_cancelled(cancel)?;
                let name = entry.file_name().to_string_lossy().to_string();
                if Self::is_ignored_dir_at(src, &cur_src, &name) {
                    continue;
                }
                let entry_src = entry.path();
                let entry_dst = cur_dst.join(&name);
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_symlink() {
                    continue;
                }
                if ft.is_dir() {
                    if let Err(e) = std::fs::create_dir(&entry_dst) {
                        if e.kind() != std::io::ErrorKind::AlreadyExists {
                            return Err(e.into());
                        }
                    }
                    stack.push((entry_src, entry_dst));
                } else if ft.is_file() {
                    if aos_core::security::is_dotenv_secret_filename(&name) {
                        continue;
                    }
                    let mut linked = false;
                    if allow_hardlink {
                        match std::fs::hard_link(&entry_src, &entry_dst) {
                            Ok(()) => linked = true,
                            Err(err) => {
                                #[cfg(unix)]
                                if matches!(
                                    err.raw_os_error(),
                                    Some(libc::EXDEV)
                                        | Some(libc::EPERM)
                                        | Some(libc::EOPNOTSUPP)
                                        | Some(libc::ENOSYS)
                                ) {
                                    allow_hardlink = false;
                                }
                                #[cfg(not(unix))]
                                {
                                    let _ = err;
                                    allow_hardlink = false;
                                }
                            }
                        }
                    }
                    if !linked {
                        Self::cow_clone_file_inner(
                            &entry_src,
                            &entry_dst,
                            true,
                            &mut allow_reflink,
                            cancel,
                        )?;
                    }
                    file_count += 1;
                    if let Some(p) = progress {
                        p.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }
        Ok(file_count)
    }

    pub async fn collect_files(root: &Path) -> anyhow::Result<Vec<(String, PathBuf)>> {
        // Walk the whole tree in one blocking task. Doing this with `tokio::fs` costs a thread-pool
        // hop per directory entry (~60 us each), which dominated `diff`/`refresh`/`commit` on large
        // trees even though the underlying syscalls take microseconds.
        let root = root.to_path_buf();
        tokio::task::spawn_blocking(move || Self::collect_files_blocking(&root)).await?
    }

    fn collect_files_blocking(root: &Path) -> anyhow::Result<Vec<(String, PathBuf)>> {
        let mut results = Vec::new();
        if !root.exists() {
            return Ok(results);
        }
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in rd.flatten() {
                let path = entry.path();
                let name = entry.file_name().to_string_lossy().to_string();
                if Self::is_ignored_dir_at(root, &dir, &name) {
                    continue;
                }
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_symlink() {
                    continue;
                }
                if ft.is_dir() {
                    stack.push(path);
                } else if ft.is_file() {
                    if aos_core::security::is_dotenv_secret_filename(&name) {
                        continue;
                    }
                    let rel = path
                        .strip_prefix(root)
                        .unwrap_or(&path)
                        .to_string_lossy()
                        .replace('\\', "/");
                    results.push((rel, path));
                }
            }
        }
        results.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(results)
    }

    fn resolve_validated_snapshot_dir(&self, snapshot_id: &str) -> anyhow::Result<PathBuf> {
        if snapshot_id.is_empty()
            || snapshot_id == "."
            || snapshot_id == ".."
            || snapshot_id.contains('/')
            || snapshot_id.contains('\\')
            || snapshot_id.contains('\0')
        {
            bail!("Invalid snapshot_id '{}'", snapshot_id);
        }
        let mut comps = Path::new(snapshot_id).components();
        if !matches!(comps.next(), Some(std::path::Component::Normal(_))) || comps.next().is_some() {
            bail!("Invalid snapshot_id '{}'", snapshot_id);
        }
        let dir = self.snapshots_root.join(snapshot_id);
        let meta = std::fs::symlink_metadata(&dir)
            .with_context(|| format!("Snapshot '{}' not found", snapshot_id))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            bail!("Snapshot '{}' is not a valid snapshot directory", snapshot_id);
        }
        Ok(dir)
    }
}

#[async_trait]
impl TransactionalWorkspace for CoWWorkspace {
    fn shadow_root(&self) -> &Path {
        &self.shadow_root
    }

    fn host_source_root(&self) -> &Path {
        &self.host_source_root
    }

    async fn create_snapshot(&self, label: &str) -> anyhow::Result<SnapshotMeta> {
        let snapshot_id = format!("snap-{}", &Uuid::new_v4().to_string()[..8]);
        let snap_dir = self.snapshots_root.join(&snapshot_id);
        Self::cow_sync_dir(&self.shadow_root, &snap_dir).await?;

        let files = Self::collect_files(&snap_dir).await?;
        let meta = SnapshotMeta {
            snapshot_id: snapshot_id.clone(),
            label: label.to_string(),
            created_at_ms: Utc::now().timestamp_millis(),
            file_count: files.len(),
        };

        self.snapshots.write().await.push(meta.clone());
        self.flush_snapshots().await?;
        Ok(meta)
    }

    async fn list_snapshots(&self) -> anyhow::Result<Vec<SnapshotMeta>> {
        Ok(self.snapshots.read().await.clone())
    }

    async fn diff(&self, snapshot_id: Option<&str>) -> anyhow::Result<Vec<FileDiffEntry>> {
        let base_dir = if let Some(id) = snapshot_id {
            CoWWorkspace::resolve_validated_snapshot_dir(self, id)?
        } else {
            self.host_source_root.clone()
        };

        Self::diff_dirs(&base_dir, &self.shadow_root, None).await
    }

    async fn rollback(&self, snapshot_id: &str) -> anyhow::Result<()> {
        let snap_dir = CoWWorkspace::resolve_validated_snapshot_dir(self, snapshot_id)?;
        Self::cow_sync_dir(&snap_dir, &self.shadow_root).await?;
        let h_root = self.host_source_root.clone();
        let s_root = self.shadow_root.clone();
        let _ = tokio::task::spawn_blocking(move || {
            Self::link_host_dependency_dirs(&h_root, &s_root);
        })
        .await;
        Ok(())
    }

    async fn changed_since_baseline(&self) -> anyhow::Result<Vec<String>> {
        CoWWorkspace::changed_since_baseline(self).await
    }

    async fn refresh_from_host(&self) -> anyhow::Result<RefreshReport> {
        CoWWorkspace::refresh_from_host(self).await
    }

    async fn acquire_host_commit_lock(&self) -> anyhow::Result<Option<std::fs::File>> {
        Ok(Some(CoWWorkspace::acquire_host_commit_lock(self).await?))
    }

    fn read_host_commit_epoch(&self) -> u64 {
        CoWWorkspace::read_host_commit_epoch(self)
    }

    async fn bump_host_commit_epoch(&self) -> anyhow::Result<u64> {
        CoWWorkspace::bump_host_commit_epoch(self).await
    }

    async fn commit_to_host(&self, filter_paths: Option<Vec<String>>) -> anyhow::Result<Vec<String>> {
        self.commit_to_host_with_options(filter_paths, false).await
    }

    async fn commit_to_host_with_options(
        &self,
        filter_paths: Option<Vec<String>>,
        overwrite_binaries: bool,
    ) -> anyhow::Result<Vec<String>> {
        struct StagingCleanup(PathBuf);
        impl Drop for StagingCleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        // First auto-rebase onto the current host tree, then freeze `shadow_root` into an
        // out-of-sandbox staging directory so a concurrent live-shadow writer cannot race Phase 1/2.
        let _ = self.refresh_from_host().await?;
        let staging_dir = self
            .snapshots_root
            .join(format!(".commit-staging-{}", Uuid::new_v4().simple()));
        let _cleanup = StagingCleanup(staging_dir.clone());
        Self::cow_sync_dir(&self.shadow_root, &staging_dir).await?;
        let staged_actions = self
            .stage_commit_frozen(&staging_dir, filter_paths, overwrite_binaries)
            .await?;
        // Phase 2: All conflicts cleared; apply staged actions atomically across the commit batch
        self.apply_staged_actions(staged_actions).await
    }

    async fn commit_frozen_to_host_with_options(
        &self,
        frozen_root: &Path,
        filter_paths: Option<Vec<String>>,
        overwrite_binaries: bool,
    ) -> anyhow::Result<Vec<String>> {
        let staged_actions = self
            .stage_commit_frozen(frozen_root, filter_paths, overwrite_binaries)
            .await?;
        self.apply_staged_actions(staged_actions).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Backdates `path`'s mtime so that it counts as "old" for the racy-timestamp rule.
    fn age(path: &Path, secs: u64) {
        let f = std::fs::OpenOptions::new().write(true).open(path).unwrap();
        f.set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(secs))
            .unwrap();
    }

    /// The metadata fast path must skip genuinely unchanged files but never hide a real edit,
    /// including an edit that keeps the file size identical.
    #[tokio::test]
    async fn test_fingerprint_fast_path_skips_unchanged_but_not_same_size_edits() {
        let tmp = tempfile::tempdir().unwrap();
        let host = tmp.path().join("host");
        std::fs::create_dir_all(&host).unwrap();
        for name in ["keep.txt", "edit.txt"] {
            std::fs::write(host.join(name), "AAAA\n").unwrap();
            age(&host.join(name), 3600);
        }
        let ws = CoWWorkspace::init(&host, tmp.path().join("rt")).await.unwrap();

        // Untouched shadow file: same size + mtime as its baseline copy, and old enough to trust.
        assert!(CoWWorkspace::same_fingerprint(
            &ws.shadow_root.join("keep.txt"),
            &ws.baseline_root.join("keep.txt"),
        ));

        // Same-length rewrite (the case a size-only check would miss).
        std::fs::write(ws.shadow_root.join("edit.txt"), "BBBB\n").unwrap();
        assert!(!CoWWorkspace::same_fingerprint(
            &ws.shadow_root.join("edit.txt"),
            &ws.baseline_root.join("edit.txt"),
        ));

        let changed = ws.changed_since_baseline().await.unwrap();
        assert_eq!(changed, vec!["edit.txt".to_string()]);
    }

    /// A file modified within the racy window of its clone is compared by content, not metadata.
    #[tokio::test]
    async fn test_fingerprint_racy_young_files_fall_back_to_content() {
        let tmp = tempfile::tempdir().unwrap();
        let host = tmp.path().join("host");
        std::fs::create_dir_all(&host).unwrap();
        std::fs::write(host.join("young.txt"), "AAAA\n").unwrap(); // mtime = now
        let ws = CoWWorkspace::init(&host, tmp.path().join("rt")).await.unwrap();
        assert!(!CoWWorkspace::same_fingerprint(
            &ws.shadow_root.join("young.txt"),
            &ws.baseline_root.join("young.txt"),
        ));
        std::fs::write(ws.shadow_root.join("young.txt"), "BBBB\n").unwrap();
        assert_eq!(
            ws.changed_since_baseline().await.unwrap(),
            vec!["young.txt".to_string()]
        );
    }

    #[tokio::test]
    async fn test_refresh_from_host_fast_forwards_merges_and_reports_conflicts() {
        let host = tempfile::tempdir().unwrap();
        let rt = tempfile::tempdir().unwrap();
        let h = host.path();
        std::fs::write(h.join("untouched.rs"), "a\nb\nc\n").unwrap();
        std::fs::write(h.join("both.rs"), "l1\nl2\nl3\nl4\nl5\n").unwrap();
        std::fs::write(h.join("clash.rs"), "x = 1\n").unwrap();
        std::fs::write(h.join("gone.rs"), "bye\n").unwrap();
        let ws = CoWWorkspace::init(h, rt.path().join("cow")).await.unwrap();

        // Agent edits (in its shadow).
        std::fs::write(ws.shadow_root().join("both.rs"), "l1\nl2\nl3\nl4\nAGENT\n").unwrap();
        std::fs::write(ws.shadow_root().join("clash.rs"), "x = 2\n").unwrap();
        // Peer commits on the host meanwhile.
        std::fs::write(h.join("untouched.rs"), "a\nB\nc\n").unwrap();
        std::fs::write(h.join("both.rs"), "PEER\nl2\nl3\nl4\nl5\n").unwrap();
        std::fs::write(h.join("clash.rs"), "x = 3\n").unwrap();
        std::fs::write(h.join("new.rs"), "fresh\n").unwrap();
        std::fs::remove_file(h.join("gone.rs")).unwrap();

        assert_eq!(ws.changed_since_baseline().await.unwrap(), vec!["both.rs", "clash.rs"]);
        let r = ws.refresh_from_host().await.unwrap();
        assert_eq!(r.fast_forwarded, vec!["untouched.rs"]);
        assert_eq!(r.merged, vec!["both.rs"]);
        assert_eq!(r.added_from_host, vec!["new.rs"]);
        assert_eq!(r.removed_from_host, vec!["gone.rs"]);
        assert_eq!(r.conflicts, vec!["clash.rs"]);

        let s = |p: &str| std::fs::read_to_string(ws.shadow_root().join(p)).unwrap();
        assert_eq!(s("untouched.rs"), "a\nB\nc\n");
        assert_eq!(s("both.rs"), "PEER\nl2\nl3\nl4\nAGENT\n");
        assert_eq!(s("clash.rs"), "x = 2\n", "conflicting agent edit preserved");
        assert!(!ws.shadow_root().join("gone.rs").exists());
        // After the rebase only the agent's genuine edits remain to be committed.
        assert_eq!(ws.changed_since_baseline().await.unwrap(), vec!["both.rs", "clash.rs"]);
        // Idempotent.
        assert_eq!(ws.refresh_from_host().await.unwrap().total_updates(), 0);
    }

    #[tokio::test]
    async fn test_cow_workspace_snapshot_rollback_and_commit() {
        let temp = tempfile::tempdir().unwrap();
        let host_dir = temp.path().join("host_project");
        let runtime_dir = temp.path().join("runtime_cow");

        tokio::fs::create_dir_all(&host_dir).await.unwrap();
        tokio::fs::write(host_dir.join("README.md"), "v1 original\n")
            .await
            .unwrap();

        let ws = CoWWorkspace::init(&host_dir, &runtime_dir).await.unwrap();

        tokio::fs::write(ws.shadow_root().join("README.md"), "v2 modified by agent\n")
            .await
            .unwrap();
        tokio::fs::write(ws.shadow_root().join("src.rs"), "fn main() {}\n")
            .await
            .unwrap();

        let host_content = tokio::fs::read_to_string(host_dir.join("README.md"))
            .await
            .unwrap();
        assert_eq!(host_content, "v1 original\n");

        let diffs = ws.diff(None).await.unwrap();
        assert_eq!(diffs.len(), 2);

        let snap_v2 = ws.create_snapshot("after-feature").await.unwrap();
        tokio::fs::remove_file(ws.shadow_root().join("src.rs"))
            .await
            .unwrap();
        assert!(!ws.shadow_root().join("src.rs").exists());

        ws.rollback(&snap_v2.snapshot_id).await.unwrap();
        assert!(ws.shadow_root().join("src.rs").exists());

        let committed = ws.commit_to_host(None).await.unwrap();
        assert_eq!(committed.len(), 2);
        let host_after_commit = tokio::fs::read_to_string(host_dir.join("README.md"))
            .await
            .unwrap();
        assert_eq!(host_after_commit, "v2 modified by agent\n");
    }

    #[tokio::test]
    async fn test_apfs_clone_and_three_way_merge() {
        let temp = tempfile::tempdir().unwrap();
        let host_dir = temp.path().join("shared_repo");
        tokio::fs::create_dir_all(&host_dir).await.unwrap();
        tokio::fs::write(
            host_dir.join("config.toml"),
            "port = 8080\nworkers = 4\ntimeout = 30\n",
        )
        .await
        .unwrap();

        // Both Agent A (`agy`) and Agent B (`claude`) initialize CoW workspaces from the same baseline
        let ws_agy = CoWWorkspace::init(&host_dir, temp.path().join("cow_agy"))
            .await
            .unwrap();
        let ws_claude = CoWWorkspace::init(&host_dir, temp.path().join("cow_claude"))
            .await
            .unwrap();

        // Agent A (`agy`) updates line 1 (`port = 9090`) and commits to host
        tokio::fs::write(
            ws_agy.shadow_root().join("config.toml"),
            "port = 9090\nworkers = 4\ntimeout = 30\n",
        )
        .await
        .unwrap();
        ws_agy.commit_to_host(None).await.unwrap();

        // Agent B (`claude`) updates line 3 (`timeout = 120`) in its CoW workspace and commits to host
        // Without 3-way merge, Agent B would overwrite `port = 9090` back to `8080`!
        tokio::fs::write(
            ws_claude.shadow_root().join("config.toml"),
            "port = 8080\nworkers = 4\ntimeout = 120\n",
        )
        .await
        .unwrap();
        ws_claude.commit_to_host(None).await.unwrap();

        // Verify host has BOTH changes cleanly merged!
        let merged_host = tokio::fs::read_to_string(host_dir.join("config.toml"))
            .await
            .unwrap();
        assert_eq!(merged_host, "port = 9090\nworkers = 4\ntimeout = 120\n");

        // Now test overlapping conflict detection: if a third Agent C modified line 1 to `port = 7070` from old baseline
        let ws_codex = CoWWorkspace::init(&host_dir, temp.path().join("cow_codex"))
            .await
            .unwrap();
        // Simulate concurrent host modification on line 1 while codex also changes line 1
        tokio::fs::write(
            host_dir.join("config.toml"),
            "port = 9999\nworkers = 4\ntimeout = 120\n",
        )
        .await
        .unwrap();
        tokio::fs::write(
            ws_codex.shadow_root().join("config.toml"),
            "port = 7070\nworkers = 4\ntimeout = 120\n",
        )
        .await
        .unwrap();

        let conflict_res = ws_codex.commit_to_host(None).await;
        assert!(conflict_res.is_err());
        assert!(conflict_res
            .unwrap_err()
            .to_string()
            .contains("3-Way Merge Conflict at line 1"));

        // Verify LCS Diff3 multi-line insertion + deletion + modification across unequal line counts!
        let base_src = "fn a() {\n    let x = 1;\n}\nfn b() {\n    let y = 2;\n}\n";
        let their_src = "fn a() {\n    // inserted comment 1\n    // inserted comment 2\n    let x = 10;\n}\nfn b() {\n    let y = 2;\n}\n";
        let our_src = "fn a() {\n    let x = 1;\n}\nfn b() {\n    let y = 20;\n    let z = 30;\n}\n";
        let merged_src = CoWWorkspace::three_way_merge_lines(base_src, their_src, our_src).unwrap();
        assert_eq!(
            merged_src,
            "fn a() {\n    // inserted comment 1\n    // inserted comment 2\n    let x = 10;\n}\nfn b() {\n    let y = 20;\n    let z = 30;\n}\n"
        );
    }

    #[tokio::test]
    async fn test_org_cas_artifact_sharing_and_tenant_isolation() {
        let temp = tempfile::tempdir().unwrap();
        let store = OrgCasAndKvStore::new(temp.path()).await.unwrap();

        let researcher = AgentIdentity::new("org-alpha", "researcher-1", "Data Researcher");
        let coder = AgentIdentity::new("org-alpha", "coder-1", "Rust Developer");
        let outsider = AgentIdentity::new("org-beta", "spy-1", "Outsider");

        let meta = store
            .publish_artifact(
                &researcher,
                "market_report.json",
                b"{\"signal\": \"bullish\"}",
                "application/json",
                json!({"confidence": 0.95}),
            )
            .await
            .unwrap();

        let (fetched_meta, bytes) = store.fetch_artifact(&coder, &meta.uri).await.unwrap();
        assert_eq!(fetched_meta.name, "market_report.json");
        assert_eq!(bytes, b"{\"signal\": \"bullish\"}");

        assert!(store.fetch_artifact(&outsider, &meta.uri).await.is_err());
    }

    #[tokio::test]
    async fn test_binary_fast_forward_and_overwrite_binaries_option() {
        let temp = tempfile::tempdir().unwrap();
        let host_dir = temp.path().join("shared_repo");
        tokio::fs::create_dir_all(&host_dir).await.unwrap();
        tokio::fs::write(host_dir.join("main.tex"), "line1\nline2\n")
            .await
            .unwrap();
        // Simulated binary PDF artifact (invalid UTF-8 bytes)
        tokio::fs::write(host_dir.join("main.pdf"), &[0xffu8, 0xd8, 0x00, 0x01])
            .await
            .unwrap();

        let ws_a = CoWWorkspace::init(&host_dir, temp.path().join("cow_a"))
            .await
            .unwrap();
        let ws_b = CoWWorkspace::init(&host_dir, temp.path().join("cow_b"))
            .await
            .unwrap();

        // Agent A modifies main.tex AND regenerates main.pdf, then commits to host
        tokio::fs::write(ws_a.shadow_root().join("main.tex"), "PEER_A\nline2\n")
            .await
            .unwrap();
        tokio::fs::write(ws_a.shadow_root().join("main.pdf"), &[0xffu8, 0xd8, 0x00, 0x02])
            .await
            .unwrap();
        ws_a.commit_to_host(None).await.unwrap();

        // Case 1: Agent B ONLY modifies line 2 of main.tex (did NOT touch main.pdf).
        // When Agent B commits, main.pdf is automatically fast-forwarded from host without conflict!
        tokio::fs::write(ws_b.shadow_root().join("main.tex"), "line1\nPEER_B\n")
            .await
            .unwrap();
        let committed_b = ws_b.commit_to_host(None).await.unwrap();
        assert_eq!(committed_b, vec!["main.tex"]);
        assert_eq!(
            tokio::fs::read_to_string(host_dir.join("main.tex"))
                .await
                .unwrap(),
            "PEER_A\nPEER_B\n"
        );
        assert_eq!(
            tokio::fs::read(ws_b.shadow_root().join("main.pdf"))
                .await
                .unwrap(),
            vec![0xffu8, 0xd8, 0x00, 0x02]
        );

        // Case 2: Both Host and Agent B modify main.pdf concurrently
        tokio::fs::write(host_dir.join("main.pdf"), &[0xffu8, 0xd8, 0x00, 0x03])
            .await
            .unwrap();
        tokio::fs::write(ws_b.shadow_root().join("main.pdf"), &[0xffu8, 0xd8, 0x00, 0x04])
            .await
            .unwrap();

        let err = ws_b
            .commit_to_host_with_options(None, false)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("main.pdf"));
        assert!(err.contains("overwrite_binaries: true"));

        let ok_committed = ws_b
            .commit_to_host_with_options(None, true)
            .await
            .unwrap();
        assert_eq!(ok_committed, vec!["main.pdf"]);
        assert_eq!(
            tokio::fs::read(host_dir.join("main.pdf")).await.unwrap(),
            vec![0xffu8, 0xd8, 0x00, 0x04]
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_host_dependency_symlinks_and_broken_symlink_recovery() {
        let temp = tempfile::tempdir().unwrap();
        let host_dir = temp.path().join("host_monorepo");
        tokio::fs::create_dir_all(host_dir.join("node_modules/tsx"))
            .await
            .unwrap();
        tokio::fs::write(host_dir.join("node_modules/tsx/index.js"), "module.exports = 1;\n")
            .await
            .unwrap();
        tokio::fs::create_dir_all(host_dir.join("apps/platform/node_modules/pkg"))
            .await
            .unwrap();
        tokio::fs::write(
            host_dir.join("apps/platform/node_modules/pkg/index.js"),
            "module.exports = 2;\n",
        )
        .await
        .unwrap();
        tokio::fs::write(host_dir.join("apps/platform/main.ts"), "console.log('ok');\n")
            .await
            .unwrap();

        let cow_dir = temp.path().join("cow_ws");
        let ws = CoWWorkspace::init(&host_dir, &cow_dir).await.unwrap();

        // Both root `node_modules` and `apps/platform/node_modules` should be auto-symlinked in shadow_root
        let root_nm = ws.shadow_root().join("node_modules");
        let sub_nm = ws.shadow_root().join("apps/platform/node_modules");
        assert!(
            std::fs::symlink_metadata(&root_nm)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(
            std::fs::symlink_metadata(&sub_nm)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(root_nm.join("tsx/index.js").exists());
        assert!(sub_nm.join("pkg/index.js").exists());

        // `diff` and `create_snapshot` must completely ignore `node_modules` symlinks
        assert!(ws.diff(None).await.unwrap().is_empty());
        let snap = ws.create_snapshot("with-symlinks").await.unwrap();
        assert_eq!(snap.file_count, 1);

        // Simulate a timed-out `proc_exec` leaving a broken symlink in `upper_workspace`
        let broken_link = ws.shadow_root().join("stale_link");
        std::os::unix::fs::symlink("/nonexistent/target/path", &broken_link).unwrap();
        assert!(std::fs::symlink_metadata(&broken_link).is_ok());

        // Re-initializing or refreshing automatically cleans up the broken symlink without error
        let ws_reopened = CoWWorkspace::init(&host_dir, &cow_dir).await.unwrap();
        assert!(std::fs::symlink_metadata(&broken_link).is_err());
        assert!(ws_reopened.diff(None).await.unwrap().is_empty());
    }

    #[test]
    fn test_large_file_fallback_is_a_real_copy_not_a_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("large.bin");
        let dst = tmp.path().join("large.copy");
        let bytes = vec![0x5au8; 17 * 1024 * 1024];
        std::fs::write(&src, &bytes).unwrap();
        CoWWorkspace::cow_clone_file_blocking(&src, &dst).unwrap();
        let meta = std::fs::symlink_metadata(&dst).unwrap();
        assert!(meta.is_file(), "large-file fallback must be a regular file");
        assert_eq!(meta.len(), bytes.len() as u64);
    }

    #[test]
    fn test_commutative_import_and_use_declarations_auto_merge() {
        let base = "use aos_core::AgentIdentity;\n\npub fn run() {}\n";
        let theirs = "use aos_core::AgentIdentity;\nuse std::collections::HashMap;\npub mod installer;\n\npub fn run() {}\n";
        let ours = "use aos_core::AgentIdentity;\nuse std::path::PathBuf;\npub mod hooks;\n\npub fn run() {}\n";

        let merged = CoWWorkspace::three_way_merge_lines(base, theirs, ours).unwrap();
        assert!(merged.contains("use std::collections::HashMap;"));
        assert!(merged.contains("pub mod installer;"));
        assert!(merged.contains("use std::path::PathBuf;"));
        assert!(merged.contains("pub mod hooks;"));
        assert!(merged.contains("pub fn run() {}"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_isolate_shadow_dependency_dir_unlinks_host_and_keeps_diff_clean() {
        let temp = tempfile::tempdir().unwrap();
        let host_dir = temp.path().join("host_project");
        std::fs::create_dir_all(host_dir.join("node_modules/a/node_modules/b")).unwrap();
        std::fs::create_dir_all(host_dir.join("node_modules/.bin")).unwrap();
        std::fs::create_dir_all(host_dir.join(".venv/bin")).unwrap();
        std::fs::write(host_dir.join("package.json"), r#"{"name":"demo"}"#).unwrap();
        std::fs::write(host_dir.join("node_modules/a/index.js"), "exports.a = 1;\n").unwrap();
        std::fs::write(
            host_dir.join("node_modules/a/node_modules/b/index.js"),
            "exports.b = 2;\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(
            "../a/index.js",
            host_dir.join("node_modules/.bin/tool"),
        )
        .unwrap();
        std::fs::write(host_dir.join(".venv/bin/python"), "#!/bin/sh\n").unwrap();

        let cow_dir = temp.path().join("cow_ws");
        let ws = CoWWorkspace::init(&host_dir, &cow_dir).await.unwrap();
        assert!(std::fs::symlink_metadata(ws.shadow_root().join("node_modules"))
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(std::fs::symlink_metadata(ws.shadow_root().join(".venv"))
            .unwrap()
            .file_type()
            .is_symlink());

        // 1. Isolate `node_modules`: unlinks symlink, CoW-clones nested tree, preserves host untouched.
        let iso_nm = CoWWorkspace::isolate_shadow_dependency_dir(
            &host_dir,
            ws.shadow_root(),
            ws.shadow_root(),
            "node_modules",
        )
        .unwrap();
        assert!(
            !std::fs::symlink_metadata(&iso_nm)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(iso_nm.join("a/node_modules/b/index.js").is_file());
        assert!(iso_nm.join(".bin/tool").exists());

        std::fs::create_dir_all(iso_nm.join("new_pkg")).unwrap();
        std::fs::write(iso_nm.join("new_pkg/index.js"), "exports.new = true;\n").unwrap();
        assert!(!host_dir.join("node_modules/new_pkg").exists());

        // 2. Isolate `.venv`: unlinks symlink without cloning host venv.
        let iso_venv = CoWWorkspace::isolate_shadow_dependency_dir(
            &host_dir,
            ws.shadow_root(),
            ws.shadow_root(),
            ".venv",
        )
        .unwrap();
        assert!(std::fs::symlink_metadata(&iso_venv).is_err());
        std::fs::create_dir_all(iso_venv.join("lib")).unwrap();
        std::fs::write(iso_venv.join("lib/bar.py"), "x = 1\n").unwrap();
        assert!(!host_dir.join(".venv/lib/bar.py").exists());

        // 3. Modify package.json in shadow -> diff_dirs must show ONLY `package.json`, never dep dirs.
        std::fs::write(
            ws.shadow_root().join("package.json"),
            r#"{"name":"demo","dependencies":{"new_pkg":"1.0.0"}}"#,
        )
        .unwrap();
        let diffs = ws.diff(None).await.unwrap();
        assert_eq!(diffs.len(), 1, "unexpected diffs: {diffs:?}");
        assert_eq!(diffs[0].relative_path, "package.json");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_snapshot_id_rejects_path_traversal_and_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let host = tmp.path().join("host");
        let outside = tmp.path().join("outside_secret");
        std::fs::create_dir_all(&host).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(host.join("main.rs"), "fn main() {}\n").unwrap();
        std::fs::write(outside.join("secret.txt"), "TOP_SECRET\n").unwrap();

        let ws = CoWWorkspace::init(&host, tmp.path().join("cow")).await.unwrap();
        let snap = ws.create_snapshot("good").await.unwrap();
        let snap_root = tmp.path().join("cow/snapshots");
        std::os::unix::fs::symlink(&outside, snap_root.join("evil-link")).unwrap();

        for bad_id in [
            "",
            ".",
            "..",
            "../outside_secret",
            outside.to_str().unwrap(),
            "sub/snap",
            "evil-link",
        ] {
            assert!(
                ws.diff(Some(bad_id)).await.is_err(),
                "diff must reject invalid snapshot_id {bad_id:?}"
            );
            assert!(
                ws.rollback(bad_id).await.is_err(),
                "rollback must reject invalid snapshot_id {bad_id:?}"
            );
        }

        // Valid snapshot still works cleanly.
        assert!(ws.diff(Some(&snap.snapshot_id)).await.is_ok());
        assert!(ws.rollback(&snap.snapshot_id).await.is_ok());
    }

    #[tokio::test]
    async fn test_stage_commit_blocks_delete_vs_modify_and_modify_vs_delete_conflicts() {
        let tmp = tempfile::tempdir().unwrap();
        let host = tmp.path().join("host");
        std::fs::create_dir_all(&host).unwrap();
        std::fs::write(host.join("delete_vs_modify.txt"), "v1\n").unwrap();
        std::fs::write(host.join("modify_vs_delete.txt"), "v1\n").unwrap();

        let ws = CoWWorkspace::init(&host, tmp.path().join("cow")).await.unwrap();

        // Case A: Shadow deletes file, Host concurrently modifies it -> must fail (no silent data loss).
        std::fs::remove_file(ws.shadow_root().join("delete_vs_modify.txt")).unwrap();
        std::fs::write(host.join("delete_vs_modify.txt"), "peer_v2\n").unwrap();
        let err_a = ws
            .stage_commit(Some(vec!["delete_vs_modify.txt".to_string()]), false)
            .await
            .err()
            .expect("expected delete-vs-modify conflict")
            .to_string();
        assert!(
            err_a.contains("deleted in shadow workspace but concurrently modified on host"),
            "{err_a}"
        );
        assert_eq!(
            std::fs::read_to_string(host.join("delete_vs_modify.txt")).unwrap(),
            "peer_v2\n"
        );

        // Case B: Shadow modifies file, Host concurrently deletes it -> frozen stage must fail (no silent resurrection).
        std::fs::write(ws.shadow_root().join("modify_vs_delete.txt"), "shadow_v2\n").unwrap();
        std::fs::remove_file(host.join("modify_vs_delete.txt")).unwrap();
        let err_b = ws
            .stage_commit_frozen(
                ws.shadow_root(),
                Some(vec!["modify_vs_delete.txt".to_string()]),
                false,
            )
            .await
            .err()
            .expect("expected modify-vs-delete conflict")
            .to_string();
        assert!(
            err_b.contains("modified in shadow workspace but concurrently deleted on host"),
            "{err_b}"
        );
        assert!(!host.join("modify_vs_delete.txt").exists());
    }
}

#[cfg(test)]
mod frozen_stage_tests {
    use super::*;

    fn rel_of(a: &StagedCommitAction) -> &str {
        match a {
            StagedCommitAction::CloneFromShadow { rel, .. }
            | StagedCommitAction::WriteMerged { rel, .. }
            | StagedCommitAction::DeleteFile { rel } => rel.as_str(),
        }
    }

    #[tokio::test]
    async fn frozen_staging_ignores_post_freeze_shadow_mutations() {
        let tmp = tempfile::tempdir().unwrap();
        let host = tmp.path().join("host");
        std::fs::create_dir_all(&host).unwrap();
        std::fs::write(host.join("keep.txt"), "keep\n").unwrap();
        std::fs::write(host.join("edit.txt"), "v1\n").unwrap();
        let ws = CoWWorkspace::init(&host, tmp.path().join("rt")).await.unwrap();

        // Reviewed change, then the freeze.
        std::fs::write(ws.shadow_root().join("edit.txt"), "v2\n").unwrap();
        let frozen = tmp.path().join("frozen");
        CoWWorkspace::cow_sync_dir(ws.shadow_root(), &frozen).await.unwrap();

        // A lingering sandbox process tampers with the live shadow after the freeze.
        std::fs::remove_file(ws.shadow_root().join("keep.txt")).unwrap();
        std::fs::write(ws.shadow_root().join("edit.txt"), "evil\n").unwrap();
        std::fs::write(ws.shadow_root().join("new.txt"), "evil\n").unwrap();

        let actions = ws.stage_commit_frozen(&frozen, None, false).await.unwrap();
        let rels: Vec<&str> = actions.iter().map(rel_of).collect();
        assert_eq!(rels, vec!["edit.txt"], "only the reviewed change may be staged");

        ws.apply_staged_actions(actions).await.unwrap();
        assert_eq!(std::fs::read_to_string(host.join("edit.txt")).unwrap(), "v2\n");
        assert!(host.join("keep.txt").exists(), "post-freeze deletion must not reach the host");
        assert!(!host.join("new.txt").exists(), "post-freeze addition must not reach the host");
    }

    #[tokio::test]
    async fn cow_rejects_symlink_components_and_cas_verifies_sha256_under_lock() {
        let tmp = tempfile::tempdir().unwrap();
        let host = tmp.path().join("host");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&host).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret.txt"), "top_secret").unwrap();
        std::fs::write(host.join("a.txt"), "v1\n").unwrap();

        let ws = CoWWorkspace::init(&host, tmp.path().join("rt")).await.unwrap();
        // Inject a symlink intermediate directory into baseline_root or host_source_root and verify rejection
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, host.join("sub_link")).unwrap();
            assert!(
                CoWWorkspace::ensure_no_symlink_components(&host, Path::new("sub_link/secret.txt"))
                    .is_err(),
                "symlink intermediate directory must be rejected"
            );
            std::fs::write(ws.shadow_root().join("leak.txt"), "x").unwrap();
            assert!(
                ws.apply_staged_actions(vec![StagedCommitAction::CloneFromShadow {
                    rel: "sub_link/leak.txt".to_string(),
                    shadow_path: ws.shadow_root().join("leak.txt"),
                }])
                .await
                .is_err(),
                "apply_staged_actions must refuse symlink intermediate host directory"
            );
            let leaf_link = tmp.path().join("leaf_link");
            std::os::unix::fs::symlink(outside.join("secret.txt"), &leaf_link).unwrap();
            assert!(
                CoWWorkspace::cow_clone_file(&leaf_link, &tmp.path().join("out2.txt"))
                    .await
                    .is_err(),
                "cow_clone_file must refuse symlink source"
            );
            let _ = ws;
        }

        // OrgCasAndKvStore: concurrent kv_put/kv_get must not lose writes, and corrupted blob fails SHA-256 verify
        let cas = OrgCasAndKvStore::new(tmp.path().join("cas_root")).await.unwrap();
        let agent = AgentIdentity::new("acme", "a1", "Dev");
        cas.kv_put(&agent, "ns", "k1", serde_json::json!(1), Some(0))
            .await
            .unwrap();
        cas.kv_put(&agent, "ns", "k2", serde_json::json!(2), Some(0))
            .await
            .unwrap();
        assert_eq!(
            cas.kv_get("acme", "ns", "k1").await.unwrap().unwrap().value,
            serde_json::json!(1)
        );
        let meta = cas
            .publish_artifact(&agent, "blob.bin", b"good_bytes", "application/octet-stream", serde_json::json!({}))
            .await
            .unwrap();
        let blob_path = tmp.path().join("cas_root/acme/cas").join(&meta.sha256);
        std::fs::write(&blob_path, b"evil_bytes").unwrap();
        let fetch_err = cas
            .fetch_artifact(&agent, &meta.uri)
            .await
            .expect_err("corrupted CAS blob must fail SHA-256 verification");
        assert!(fetch_err.to_string().contains("integrity mismatch"), "{fetch_err}");
    }

    #[tokio::test]
    async fn test_baseline_init_snapshot_survives_commit_and_rollback() {
        let tmp = tempfile::tempdir().unwrap();
        let host = tmp.path().join("host");
        let rt = tmp.path().join("rt");
        std::fs::create_dir_all(host.join("sub")).unwrap();
        std::fs::write(host.join("sub/file.txt"), "initial host content\n").unwrap();

        let ws = CoWWorkspace::init(&host, &rt).await.unwrap();
        let snaps = ws.list_snapshots().await.unwrap();
        let init_snap = snaps
            .iter()
            .find(|s| s.label == "baseline-init")
            .expect("baseline-init snapshot must exist");
        assert_eq!(init_snap.file_count, 1);

        // Modify shadow and commit back to host (which atomically replaces baseline_root/sub/file.txt).
        std::fs::write(ws.shadow_root().join("sub/file.txt"), "committed v2\n").unwrap();
        let committed = ws.commit_to_host(None).await.unwrap();
        assert_eq!(committed, vec!["sub/file.txt".to_string()]);
        assert_eq!(
            std::fs::read_to_string(host.join("sub/file.txt")).unwrap(),
            "committed v2\n"
        );

        // Verify the baseline-init snapshot still retains the original content (not mutated in-place).
        let snap_file = ws
            .snapshots_root
            .join(&init_snap.snapshot_id)
            .join("sub/file.txt");
        assert_eq!(
            std::fs::read_to_string(&snap_file).unwrap(),
            "initial host content\n"
        );

        // Verify rollback restores original content without corrupting baseline_root or snapshot.
        ws.rollback(&init_snap.snapshot_id).await.unwrap();
        assert_eq!(
            std::fs::read_to_string(ws.shadow_root().join("sub/file.txt")).unwrap(),
            "initial host content\n"
        );
        assert_eq!(
            std::fs::read_to_string(&snap_file).unwrap(),
            "initial host content\n"
        );
        assert_eq!(
            std::fs::read_to_string(ws.baseline_root.join("sub/file.txt")).unwrap(),
            "committed v2\n"
        );
    }

    #[tokio::test]
    async fn test_cow_workspace_init_cancels_cleanly() {
        let tmp = tempfile::tempdir().unwrap();
        let host = tmp.path().join("host");
        let rt = tmp.path().join("rt");
        std::fs::create_dir_all(&host).unwrap();
        std::fs::write(host.join("a.txt"), "hello\n").unwrap();

        let cancel = Arc::new(AtomicBool::new(true));
        let err = match CoWWorkspace::init_with_cancel_and_progress(&host, &rt, Some(cancel), None)
            .await
        {
            Ok(_) => panic!("cancelled init must return an error"),
            Err(err) => err,
        };
        assert!(
            err.to_string().contains(COW_CANCELLED_MSG),
            "unexpected cancellation error: {err:#}"
        );
        assert!(
            !rt.join(".initialized").exists(),
            ".initialized marker must not exist after cancelled init"
        );
    }

    #[test]
    fn test_preflight_cow_footprint_respects_ignores_and_stops_early() {
        let tmp = tempfile::tempdir().unwrap();
        let host = tmp.path().join("host");
        let rt = tmp.path().join("rt");
        std::fs::create_dir_all(&host).unwrap();
        std::fs::create_dir_all(&rt).unwrap();

        for ignored in [".git", "target", "node_modules"] {
            let dir = host.join(ignored).join("nested");
            std::fs::create_dir_all(&dir).unwrap();
            for i in 0..10 {
                std::fs::write(dir.join(format!("ignored_{i}.bin")), vec![b'x'; 4096]).unwrap();
            }
        }
        std::fs::create_dir_all(host.join("src")).unwrap();
        for i in 0..4 {
            std::fs::write(host.join("src").join(format!("f{i}.rs")), b"fn f() {}\n").unwrap();
        }

        let ok_stats = CoWWorkspace::preflight_cow_footprint(&host, &rt, 10, 1024 * 1024).unwrap();
        assert_eq!(ok_stats.file_count, 4);
        assert_eq!(ok_stats.total_bytes, 40);
        assert!(!ok_stats.limit_exceeded);

        let file_cap = CoWWorkspace::preflight_cow_footprint(&host, &rt, 2, 1024 * 1024).unwrap();
        assert!(file_cap.limit_exceeded);
        assert_eq!(file_cap.file_count, 3);

        let byte_cap = CoWWorkspace::preflight_cow_footprint(&host, &rt, 100, 15).unwrap();
        assert!(byte_cap.limit_exceeded);
        assert!(byte_cap.total_bytes > 15);
    }

    #[tokio::test]
    async fn test_cow_ignores_pnpm_store_and_js_package_caches() {
        let tmp = tempfile::tempdir().unwrap();
        let host = tmp.path().join("host");
        let shadow_rt = tmp.path().join("rt");
        std::fs::create_dir_all(host.join("src")).unwrap();
        std::fs::write(host.join("src/index.ts"), "export const ok = true;\n").unwrap();

        let ws = CoWWorkspace::init(&host, &shadow_rt).await.unwrap();
        for ignored in [".pnpm-store/v11/files", ".yarn/cache", ".npm/_cacache", ".bun/install"] {
            let p = ws.shadow_root().join(ignored).join("cached.bin");
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, b"cache-data").unwrap();
        }
        std::fs::write(ws.shadow_root().join("src/index.ts"), "export const ok = 2;\n").unwrap();

        let files = CoWWorkspace::collect_files(ws.shadow_root()).await.unwrap();
        let rels: Vec<String> = files.into_iter().map(|(r, _)| r).collect();
        assert_eq!(rels, vec!["src/index.ts"]);

        let diffs = ws.diff(None).await.unwrap();
        assert_eq!(diffs.len(), 1);
        assert_eq!(diffs[0].relative_path, "src/index.ts");
    }

    #[tokio::test]
    async fn excludes_dotenv_secrets_at_any_depth_and_detects_backdated_shadow_edits() {
        let tmp = tempfile::tempdir().unwrap();
        let host = tmp.path().join("host");
        let rt = tmp.path().join("rt");
        std::fs::create_dir_all(host.join("a/b/c/d/e/node_modules/pkg")).unwrap();
        std::fs::write(host.join(".env"), "API_KEY=secret\n").unwrap();
        std::fs::write(host.join("a/.ENV.production"), "DB_PASS=secret\n").unwrap();
        std::fs::write(host.join(".env.example"), "API_KEY=changeme\n").unwrap();
        std::fs::write(host.join("a/b/c/d/e/node_modules/pkg/index.js"), "ignored\n").unwrap();
        std::fs::write(host.join("app.txt"), "AAAA\n").unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(host.join("app.txt"))
            .unwrap()
            .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(3600))
            .unwrap();

        let ws = CoWWorkspace::init(&host, &rt).await.unwrap();
        assert!(!ws.shadow_root().join(".env").exists());
        assert!(!ws.shadow_root().join("a/.ENV.production").exists());
        assert!(!ws.baseline_root.join(".env").exists());
        assert!(ws.shadow_root().join(".env.example").is_file());
        assert!(!ws
            .shadow_root()
            .join("a/b/c/d/e/node_modules/pkg/index.js")
            .exists());
        assert!(ws.diff(None).await.unwrap().is_empty());

        // Same-length edit in shadow with backdated mtime matching baseline must STILL be detected.
        let base_mtime = std::fs::metadata(ws.baseline_root.join("app.txt"))
            .unwrap()
            .modified()
            .unwrap();
        std::fs::write(ws.shadow_root().join("app.txt"), "BBBB\n").unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(ws.shadow_root().join("app.txt"))
            .unwrap()
            .set_modified(base_mtime)
            .unwrap();

        assert_eq!(
            ws.changed_since_baseline().await.unwrap(),
            vec!["app.txt".to_string()]
        );
        let diffs = ws.diff(None).await.unwrap();
        assert_eq!(diffs.len(), 1);
        assert_eq!(diffs[0].relative_path, "app.txt");

        let committed = ws.commit_to_host(None).await.unwrap();
        assert_eq!(committed, vec!["app.txt".to_string()]);
        assert_eq!(std::fs::read_to_string(host.join("app.txt")).unwrap(), "BBBB\n");
    }

    #[tokio::test]
    async fn tracks_project_agents_skills_in_cow_while_ignoring_git_and_target() {
        let tmp = tempfile::tempdir().unwrap();
        let host = tmp.path().join("host");
        let rt = tmp.path().join("rt");
        std::fs::create_dir_all(host.join(".git/objects")).unwrap();
        std::fs::create_dir_all(host.join("target/debug")).unwrap();
        std::fs::write(host.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(host.join("target/debug/bin"), "ignored\n").unwrap();

        let ws = CoWWorkspace::init(&host, &rt).await.unwrap();
        assert!(!ws.shadow_root().join("target").exists());

        std::fs::create_dir_all(ws.shadow_root().join(".agents/skills/demo")).unwrap();
        std::fs::write(
            ws.shadow_root().join(".agents/skills/demo/SKILL.md"),
            "---\nname: demo\ndescription: demo skill\n---\n",
        )
        .unwrap();

        let diffs = ws.diff(None).await.unwrap();
        assert_eq!(diffs.len(), 1);
        assert_eq!(diffs[0].relative_path, ".agents/skills/demo/SKILL.md");

        let committed = ws.commit_to_host(None).await.unwrap();
        assert_eq!(committed, vec![".agents/skills/demo/SKILL.md".to_string()]);
        assert!(host.join(".agents/skills/demo/SKILL.md").is_file());
    }

    #[tokio::test]
    async fn apply_staged_actions_bumps_epoch_on_partial_commit_error_and_btrfs_abi_matches() {
        let tmp = tempfile::tempdir().unwrap();
        let host = tmp.path().join("host");
        let rt = tmp.path().join("rt");
        std::fs::create_dir_all(&host).unwrap();
        std::fs::write(host.join("a.txt"), "v1\n").unwrap();

        let ws = CoWWorkspace::init(&host, &rt).await.unwrap();
        assert_eq!(ws.read_host_commit_epoch(), 0);
        std::fs::write(ws.shadow_root().join("a.txt"), "v2\n").unwrap();

        // First action succeeds, second action references a missing shadow file -> partial error.
        let err = ws
            .apply_staged_actions(vec![
                StagedCommitAction::CloneFromShadow {
                    rel: "a.txt".to_string(),
                    shadow_path: ws.shadow_root().join("a.txt"),
                },
                StagedCommitAction::CloneFromShadow {
                    rel: "missing.txt".to_string(),
                    shadow_path: ws.shadow_root().join("missing.txt"),
                },
            ])
            .await
            .unwrap_err();
        let _ = err;
        assert_eq!(std::fs::read_to_string(host.join("a.txt")).unwrap(), "v2\n");
        assert_eq!(
            ws.read_host_commit_epoch(),
            1,
            "host_commit_epoch must bump even on partial commit error"
        );

        #[cfg(target_os = "linux")]
        {
            #[repr(C)]
            struct BtrfsIoctlVolArgs {
                fd: i64,
                name: [u8; 4088],
            }
            assert_eq!(std::mem::size_of::<BtrfsIoctlVolArgs>(), 4096);
            assert_eq!(std::mem::offset_of!(BtrfsIoctlVolArgs, name), 8);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn anchored_cow_ops_block_intermediate_symlinks_in_refresh_link_and_clone() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let host = tmp.path().join("host");
        let rt = tmp.path().join("rt");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&host).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(host.join("init.txt"), "v1\n").unwrap();

        let ws = CoWWorkspace::init(&host, &rt).await.unwrap();

        // 1. `refresh_from_host` rejects intermediate symlink in shadow_root without writing outside.
        symlink(&outside, ws.shadow_root().join("esc")).unwrap();
        std::fs::create_dir_all(host.join("esc")).unwrap();
        std::fs::write(host.join("esc/new.txt"), "secret\n").unwrap();
        assert!(
            ws.refresh_from_host().await.is_err(),
            "refresh_from_host must reject intermediate symlink in shadow_root"
        );
        assert!(!outside.join("new.txt").exists());
        std::fs::remove_file(ws.shadow_root().join("esc")).unwrap();

        // 2. `link_host_dependency_dirs` refuses symlink intermediate dirs both for linking and cleanup.
        let host2 = tmp.path().join("host2");
        let shadow2 = tmp.path().join("shadow2");
        let outside2 = tmp.path().join("outside2");
        std::fs::create_dir_all(host2.join("apps/web/node_modules")).unwrap();
        std::fs::create_dir_all(shadow2.join("real_sub")).unwrap();
        std::fs::create_dir_all(outside2.join("web")).unwrap();
        symlink(&outside2, shadow2.join("apps")).unwrap();
        symlink("/nonexistent/outside_target", outside2.join("stale_outside")).unwrap();
        symlink("/nonexistent/shadow_target", shadow2.join("real_sub/broken_link")).unwrap();

        CoWWorkspace::link_host_dependency_dirs(&host2, &shadow2);
        assert!(
            !outside2.join("web/node_modules").exists(),
            "must not create symlink inside symlinked intermediate dir"
        );
        assert!(
            std::fs::symlink_metadata(outside2.join("stale_outside")).is_ok(),
            "must not unlink broken symlinks outside shadow_root via symlinked dir"
        );
        assert!(
            std::fs::symlink_metadata(shadow2.join("real_sub/broken_link")).is_err(),
            "broken symlink under real shadow subdir should still be cleaned"
        );

        // 3. `cow_clone_file` rejects symlinked destination parent directory.
        let src_file = tmp.path().join("src.txt");
        std::fs::write(&src_file, b"payload").unwrap();
        assert!(
            CoWWorkspace::cow_clone_file(&src_file, &shadow2.join("apps/pwn.txt"))
                .await
                .is_err(),
            "cow_clone_file must refuse symlinked destination parent"
        );
        assert!(!outside2.join("pwn.txt").exists());
    }

    #[tokio::test]
    async fn preserves_nested_source_dirs_named_build_dist_out_while_ignoring_root_and_package_artifacts() {
        let tmp = tempfile::tempdir().unwrap();
        let host = tmp.path().join("host");
        let rt = tmp.path().join("rt");

        // Nested real source directories named `build`, `out`, `dist`, `coverage`
        std::fs::create_dir_all(host.join("src/build")).unwrap();
        std::fs::create_dir_all(host.join("pkg/out")).unwrap();
        std::fs::create_dir_all(host.join("src/dist")).unwrap();
        std::fs::create_dir_all(host.join("src/coverage")).unwrap();
        std::fs::write(host.join("src/build/mod.rs"), "pub fn b() {}\n").unwrap();
        std::fs::write(host.join("pkg/out/mod.go"), "package out\n").unwrap();
        std::fs::write(host.join("src/dist/helper.ts"), "export const x = 1;\n").unwrap();
        std::fs::write(host.join("src/coverage/report.rs"), "pub fn r() {}\n").unwrap();

        // Root-level artifact directories must still be ignored
        std::fs::create_dir_all(host.join("target/debug")).unwrap();
        std::fs::create_dir_all(host.join("dist")).unwrap();
        std::fs::create_dir_all(host.join("build")).unwrap();
        std::fs::write(host.join("target/debug/bin"), "bin").unwrap();
        std::fs::write(host.join("dist/bundle.js"), "js").unwrap();
        std::fs::write(host.join("build/out.o"), "obj").unwrap();

        // Monorepo package-root artifact directory (has package.json) must also be ignored
        std::fs::create_dir_all(host.join("apps/web/dist")).unwrap();
        std::fs::write(host.join("apps/web/package.json"), "{}\n").unwrap();
        std::fs::write(host.join("apps/web/dist/app.js"), "bundled").unwrap();

        let ws = CoWWorkspace::init(&host, &rt).await.unwrap();
        assert!(ws.shadow_root().join("src/build/mod.rs").is_file());
        assert!(ws.shadow_root().join("pkg/out/mod.go").is_file());
        assert!(ws.shadow_root().join("src/dist/helper.ts").is_file());
        assert!(ws.shadow_root().join("src/coverage/report.rs").is_file());
        assert!(!ws.shadow_root().join("target").exists());
        assert!(!ws.shadow_root().join("dist").exists());
        assert!(!ws.shadow_root().join("build").exists());
        assert!(ws.shadow_root().join("apps/web/package.json").is_file());
        assert!(!ws.shadow_root().join("apps/web/dist").exists());

        std::fs::write(ws.shadow_root().join("src/build/mod.rs"), "pub fn b() { 1 }\n").unwrap();
        std::fs::write(ws.shadow_root().join("pkg/out/extra.go"), "package out\n").unwrap();

        let diffs = ws.diff(None).await.unwrap();
        let diff_paths: Vec<String> = diffs.into_iter().map(|d| d.relative_path).collect();
        assert_eq!(
            diff_paths,
            vec!["pkg/out/extra.go".to_string(), "src/build/mod.rs".to_string()]
        );

        let committed = ws.commit_to_host(None).await.unwrap();
        assert_eq!(
            committed,
            vec!["pkg/out/extra.go".to_string(), "src/build/mod.rs".to_string()]
        );
        assert_eq!(
            std::fs::read_to_string(host.join("src/build/mod.rs")).unwrap(),
            "pub fn b() { 1 }\n"
        );
        assert!(host.join("pkg/out/extra.go").is_file());
    }

    #[cfg(unix)]
    #[test]
    fn contains_ignored_subdir_rejects_symlinks_and_special_files() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let clean = tmp.path().join("clean");
        std::fs::create_dir_all(clean.join("src")).unwrap();
        std::fs::write(clean.join("src/lib.rs"), "pub fn ok() {}").unwrap();
        assert!(!CoWWorkspace::contains_ignored_subdir(&clean, &clean));

        // 1. Symlink at dir root must be rejected.
        let link_root = tmp.path().join("link_root");
        symlink(&clean, &link_root).unwrap();
        assert!(CoWWorkspace::contains_ignored_subdir(&link_root, &link_root));

        // 2. Symlink inside dir (even named as a normal dir) must be rejected.
        let with_link = tmp.path().join("with_link");
        std::fs::create_dir_all(&with_link).unwrap();
        symlink(tmp.path(), with_link.join("ext")).unwrap();
        assert!(CoWWorkspace::contains_ignored_subdir(&with_link, &with_link));

        // 3. Special file (FIFO) inside dir must be rejected before fast-path clone.
        let with_fifo = tmp.path().join("with_fifo");
        std::fs::create_dir_all(&with_fifo).unwrap();
        let fifo_path = with_fifo.join("pipe");
        let c_fifo = CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
        // SAFETY: `c_fifo` is NUL-terminated and valid.
        let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo failed");
        assert!(CoWWorkspace::contains_ignored_subdir(&with_fifo, &with_fifo));
    }

    #[tokio::test]
    async fn test_legacy_populated_check_rejects_partial_baseline_and_accepts_complete() {
        let tmp = tempfile::tempdir().unwrap();
        let host = tmp.path().join("host");
        let rt = tmp.path().join("rt");
        std::fs::create_dir_all(&host).unwrap();
        std::fs::write(host.join("a.txt"), "a\n").unwrap();
        std::fs::write(host.join("b.txt"), "b\n").unwrap();

        // Simulate interrupted init: shadow has both files, baseline has only 1, no .initialized.
        let shadow = rt.join("upper_workspace");
        let baseline = rt.join("baseline_snapshot");
        std::fs::create_dir_all(&shadow).unwrap();
        std::fs::create_dir_all(&baseline).unwrap();
        std::fs::write(shadow.join("a.txt"), "a\n").unwrap();
        std::fs::write(shadow.join("b.txt"), "b\n").unwrap();
        std::fs::write(baseline.join("a.txt"), "a\n").unwrap();

        assert!(!CoWWorkspace::has_legacy_populated_dirs(&shadow, &baseline));

        // Re-running init must re-sync and complete baseline + write .initialized.
        let ws = CoWWorkspace::init(&host, &rt).await.unwrap();
        assert!(rt.join(".initialized").is_file());
        assert!(ws.baseline_root.join("b.txt").is_file());

        // Removing .initialized on a complete legacy workspace still resumes cleanly.
        std::fs::remove_file(rt.join(".initialized")).unwrap();
        std::fs::write(ws.shadow_root.join("a.txt"), "modified\n").unwrap();
        assert!(CoWWorkspace::has_legacy_populated_dirs(
            &ws.shadow_root,
            &ws.baseline_root
        ));
        let resumed = CoWWorkspace::init(&host, &rt).await.unwrap();
        assert!(rt.join(".initialized").is_file());
        assert_eq!(
            std::fs::read_to_string(resumed.shadow_root.join("a.txt")).unwrap(),
            "modified\n"
        );
    }
}
