//! Reusable file-backed JSON state store with atomic writes, advisory `flock`, and
//! fail-closed deserialization.

use anyhow::{Context, Result};
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::marker::PhantomData;
use std::path::{Path, PathBuf};

/// RAII guard holding an exclusive advisory lock (`flock` on Unix) for a [`FileBackedStore`].
#[derive(Debug)]
pub struct StoreLockGuard {
    _file: File,
}

/// Generic file-backed JSON store with atomic temp+`fsync`+rename writes (`0o600` on Unix),
/// advisory cross-process lockfile support (`<path>.lock`), symlink rejection, and fail-closed
/// deserialization.
#[derive(Debug, Clone)]
pub struct FileBackedStore<T> {
    path: PathBuf,
    _marker: PhantomData<fn() -> T>,
}

impl<T> FileBackedStore<T> {
    /// Creates a store backed by `path`.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            _marker: PhantomData,
        }
    }

    /// Returns the backing JSON file path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the advisory lockfile path (`<path>.lock`).
    pub fn lock_path(&self) -> PathBuf {
        lock_path_for(&self.path)
    }

    /// Checks whether the backing file exists as a regular file, rejecting symlinks.
    pub fn exists(&self) -> Result<bool> {
        match std::fs::symlink_metadata(&self.path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    anyhow::bail!(
                        "refusing to access symlinked store file '{}'",
                        self.path.display()
                    );
                }
                if !meta.is_file() {
                    anyhow::bail!(
                        "store path '{}' exists and is not a regular file",
                        self.path.display()
                    );
                }
                Ok(true)
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(err).with_context(|| {
                format!("failed to inspect store path '{}'", self.path.display())
            }),
        }
    }

    /// Acquires an exclusive advisory `flock` on `<path>.lock` synchronously.
    pub fn lock(&self) -> Result<StoreLockGuard> {
        lock_at_path(&self.path)
    }

    /// Async wrapper around [`Self::lock`].
    pub async fn lock_async(&self) -> Result<StoreLockGuard> {
        let path = self.path.clone();
        tokio::task::spawn_blocking(move || lock_at_path(&path)).await?
    }
}

fn lock_path_for(path: &Path) -> PathBuf {
    let mut lock_os = path.as_os_str().to_os_string();
    lock_os.push(".lock");
    PathBuf::from(lock_os)
}

fn lock_at_path(path: &Path) -> Result<StoreLockGuard> {
    let lock_path = lock_path_for(path);
    reject_symlink_target_and_ancestors(&lock_path)?;
    ensure_parent_dir(&lock_path)?;

    let mut opts = OpenOptions::new();
    opts.create(true).truncate(false).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(&lock_path).with_context(|| {
        format!("failed to open store lockfile '{}'", lock_path.display())
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            // SAFETY: `file` is an open file whose descriptor remains valid during `flock`.
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc == 0 {
                break;
            }
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            if error.kind() == std::io::ErrorKind::WouldBlock
                && std::time::Instant::now() < deadline
            {
                std::thread::sleep(std::time::Duration::from_millis(15));
                continue;
            }
            anyhow::bail!(
                "timed out waiting for store lock '{}': {}",
                lock_path.display(),
                error
            );
        }
    }

    Ok(StoreLockGuard { _file: file })
}

impl<T: DeserializeOwned> FileBackedStore<T> {
    /// Loads and deserializes the stored JSON value.
    ///
    /// Fail-closed semantics:
    /// - Returns `Ok(None)` ONLY when the backing file does not exist (`NotFound`).
    /// - Returns `Err(...)` if the target or parent is a symlink, if I/O fails, or if the
    ///   existing file contains invalid/unparseable JSON (never resets to a default).
    pub fn load(&self) -> Result<Option<T>> {
        reject_symlink_ancestors(&self.path)?;
        match std::fs::symlink_metadata(&self.path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    anyhow::bail!(
                        "refusing to read symlinked store file '{}'",
                        self.path.display()
                    );
                }
                if !meta.is_file() {
                    anyhow::bail!(
                        "store path '{}' is not a regular file",
                        self.path.display()
                    );
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("failed to stat store file '{}'", self.path.display())
                });
            }
        }

        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let mut file = match opts.open(&self.path) {
            Ok(f) => f,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("failed to open store file '{}'", self.path.display())
                });
            }
        };
        #[cfg(unix)]
        {
            let meta = file.metadata().with_context(|| {
                format!("failed to fstat store file '{}'", self.path.display())
            })?;
            if !meta.file_type().is_file() {
                anyhow::bail!(
                    "store path '{}' is not a regular file",
                    self.path.display()
                );
            }
        }

        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).with_context(|| {
            format!("failed to read store file '{}'", self.path.display())
        })?;

        let value = serde_json::from_slice::<T>(&bytes).with_context(|| {
            format!(
                "corrupt or invalid JSON in store file '{}'",
                self.path.display()
            )
        })?;
        Ok(Some(value))
    }

    /// Async wrapper around [`Self::load`].
    pub async fn load_async(&self) -> Result<Option<T>>
    where
        T: Send + 'static,
    {
        let clone = Self::new(self.path.clone());
        tokio::task::spawn_blocking(move || clone.load()).await?
    }
}

impl<T: Serialize> FileBackedStore<T> {
    /// Atomically writes `value` as pretty-printed JSON (`0o600` on Unix) via a sibling temp file,
    /// `sync_all()`, and atomic `rename`, without acquiring the advisory lockfile.
    ///
    /// Callers should hold [`Self::lock`] or use [`Self::save`] instead.
    pub fn save_unlocked(&self, value: &T) -> Result<()> {
        reject_symlink_target_and_ancestors(&self.path)?;
        let bytes = serde_json::to_vec_pretty(value).with_context(|| {
            format!("failed to serialize store state for '{}'", self.path.display())
        })?;
        write_bytes_atomic_0600(&self.path, &bytes).with_context(|| {
            format!("failed to atomically write store file '{}'", self.path.display())
        })?;
        Ok(())
    }

    /// Acquires [`Self::lock`] and atomically persists `value` via [`Self::save_unlocked`].
    pub fn save(&self, value: &T) -> Result<()> {
        let _guard = self.lock()?;
        self.save_unlocked(value)
    }

    /// Async variant of [`Self::save`].
    pub async fn save_async(&self, value: &T) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(value).with_context(|| {
            format!("failed to serialize store state for '{}'", self.path.display())
        })?;
        let path = self.path.clone();
        tokio::task::spawn_blocking(move || {
            let _guard = lock_at_path(&path)?;
            reject_symlink_target_and_ancestors(&path)?;
            write_bytes_atomic_0600(&path, &bytes).with_context(|| {
                format!("failed to atomically write store file '{}'", path.display())
            })
        })
        .await?
    }
}

impl<T: Serialize + DeserializeOwned> FileBackedStore<T> {
    /// Atomically reads, transforms, and persists state under an exclusive advisory lock.
    ///
    /// If the existing file is corrupt or unreadable, `load()` fails closed before `f` runs.
    pub fn update<R>(&self, f: impl FnOnce(Option<T>) -> Result<(T, R)>) -> Result<R> {
        let _guard = self.lock()?;
        let current = self.load()?;
        let (next, result) = f(current)?;
        self.save_unlocked(&next)?;
        Ok(result)
    }
}

fn ensure_parent_dir(path: &Path) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    Ok(())
}

/// Rejects symlinks at every ancestor component from `path.parent()` up to `/`.
///
/// On macOS, OS-managed root symlinks (`/var` -> `private/var`, `/tmp` -> `private/tmp`,
/// `/etc` -> `private/etc`) are exempted so `tempfile::tempdir()` and system paths do not false-positive.
fn reject_symlink_ancestors(path: &Path) -> Result<()> {
    let mut cur = path.parent();
    while let Some(dir) = cur {
        if dir.as_os_str().is_empty() {
            break;
        }
        match std::fs::symlink_metadata(dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    #[cfg(target_os = "macos")]
                    {
                        let is_macos_system_link = matches!(
                            dir.to_str(),
                            Some("/var") | Some("/tmp") | Some("/etc")
                        ) && std::fs::read_link(dir).is_ok_and(|target| {
                            let expected = dir.file_name().map(|n| Path::new("private").join(n));
                            Some(target.as_path()) == expected.as_deref()
                        });
                        if is_macos_system_link {
                            cur = dir.parent();
                            continue;
                        }
                    }
                    anyhow::bail!(
                        "refusing to traverse symlinked store ancestor '{}'",
                        dir.display()
                    );
                }
                if !meta.is_dir() {
                    anyhow::bail!(
                        "store ancestor '{}' is not a directory",
                        dir.display()
                    );
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("failed to inspect store ancestor '{}'", dir.display())
                });
            }
        }
        cur = dir.parent();
    }
    Ok(())
}

fn reject_symlink_target_and_ancestors(path: &Path) -> Result<()> {
    reject_symlink_ancestors(path)?;
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                anyhow::bail!(
                    "refusing to overwrite symlinked store path '{}'",
                    path.display()
                );
            }
            if !meta.is_file() {
                anyhow::bail!(
                    "store path '{}' exists and is not a regular file",
                    path.display()
                );
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err)
            .with_context(|| format!("failed to inspect store path '{}'", path.display())),
    }
}

fn write_bytes_atomic_0600(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    ensure_parent_dir(path)?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .unwrap_or("store");
    let tmp = path.with_file_name(format!(
        ".{}.aegis-tmp-{}-{}",
        file_name,
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));

    let write_res = (|| -> std::io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        f.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }

    if let Err(err) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }

    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        let dir_path = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        if let Ok(dir) = File::open(dir_path) {
            if let Err(err) = dir.sync_all() {
                if !matches!(
                    err.raw_os_error(),
                    Some(libc::EINVAL) | Some(libc::EPERM) | Some(libc::EROFS)
                ) && err.kind() != std::io::ErrorKind::Unsupported
                {
                    return Err(err);
                }
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct SampleState {
        counter: u64,
        label: String,
    }

    #[test]
    fn load_missing_returns_none() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileBackedStore::<SampleState>::new(dir.path().join("missing.json"));
        assert!(!store.exists().unwrap());
        assert_eq!(store.load().unwrap(), None);
    }

    #[test]
    fn save_and_load_roundtrip_sets_0600_mode() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join("state.json");
        let store = FileBackedStore::<SampleState>::new(&path);

        let initial = SampleState {
            counter: 42,
            label: "alpha".to_string(),
        };
        store.save(&initial).unwrap();
        assert!(store.exists().unwrap());
        assert_eq!(store.load().unwrap(), Some(initial));

        let updated = SampleState {
            counter: 99,
            label: "beta".to_string(),
        };
        store.save(&updated).unwrap();
        assert_eq!(store.load().unwrap(), Some(updated));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
            let lock_mode = std::fs::metadata(store.lock_path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(lock_mode, 0o600);
        }
    }

    #[test]
    fn load_corrupt_json_fails_closed_without_modifying_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("corrupt.json");
        std::fs::write(&path, b"{not valid json").unwrap();

        let store = FileBackedStore::<SampleState>::new(&path);
        let err = store.load().unwrap_err();
        assert!(err.to_string().contains("corrupt or invalid JSON"));
        assert_eq!(std::fs::read(&path).unwrap(), b"{not valid json");
    }

    #[test]
    fn load_wrong_schema_json_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("schema_mismatch.json");
        std::fs::write(&path, br#"{"counter":"wrong-type"}"#).unwrap();

        let store = FileBackedStore::<SampleState>::new(&path);
        assert!(store.load().is_err());
    }

    #[test]
    fn update_creates_mutates_and_fails_closed_on_corrupt() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("counter.json");
        let store = FileBackedStore::<SampleState>::new(&path);

        let first = store
            .update(|cur| {
                assert!(cur.is_none());
                let next = SampleState {
                    counter: 1,
                    label: "init".to_string(),
                };
                Ok((next.clone(), next))
            })
            .unwrap();
        assert_eq!(first.counter, 1);

        let second = store
            .update(|cur| {
                let mut state = cur.expect("existing state");
                state.counter += 1;
                Ok((state.clone(), state))
            })
            .unwrap();
        assert_eq!(second.counter, 2);

        std::fs::write(&path, b"corrupt").unwrap();
        let mut callback_called = false;
        let err = store
            .update(|_| -> Result<(SampleState, ())> {
                callback_called = true;
                Ok((
                    SampleState {
                        counter: 0,
                        label: String::new(),
                    },
                    (),
                ))
            })
            .unwrap_err();
        assert!(!callback_called);
        assert!(err.to_string().contains("corrupt or invalid JSON"));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_target_ancestor_and_lockfile() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let real_file = dir.path().join("real.json");
        std::fs::write(&real_file, br#"{"counter":1,"label":"real"}"#).unwrap();

        let link_file = dir.path().join("link.json");
        symlink(&real_file, &link_file).unwrap();
        let link_store = FileBackedStore::<SampleState>::new(&link_file);
        assert!(link_store.exists().is_err());
        assert!(link_store.load().is_err());
        assert!(link_store
            .save(&SampleState {
                counter: 2,
                label: "overwrite".to_string()
            })
            .is_err());

        let real_dir = dir.path().join("real_dir");
        std::fs::create_dir(&real_dir).unwrap();
        let link_dir = dir.path().join("link_dir");
        symlink(&real_dir, &link_dir).unwrap();
        let dir_link_store = FileBackedStore::<SampleState>::new(link_dir.join("nested/state.json"));
        assert!(dir_link_store
            .save(&SampleState {
                counter: 3,
                label: "dir".to_string()
            })
            .is_err());

        let locked_path = dir.path().join("locked.json");
        let lock_store = FileBackedStore::<SampleState>::new(&locked_path);
        symlink(&real_file, lock_store.lock_path()).unwrap();
        assert!(lock_store.lock().is_err());
    }

    #[cfg(unix)]
    #[test]
    fn advisory_lock_is_exclusive_across_file_descriptors() {
        use std::os::unix::io::AsRawFd;

        let dir = tempfile::tempdir().unwrap();
        let store = FileBackedStore::<SampleState>::new(dir.path().join("state.json"));
        let guard = store.lock().unwrap();

        let lock_file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(store.lock_path())
            .unwrap();
        // SAFETY: `lock_file` is an open file whose descriptor remains valid during `flock`.
        let rc = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        assert_ne!(rc, 0, "second non-blocking flock must fail while guard is held");
        assert_eq!(
            std::io::Error::last_os_error().kind(),
            std::io::ErrorKind::WouldBlock
        );

        drop(guard);
        let rc_after =
            // SAFETY: `lock_file` is still open and valid for the non-blocking `flock` check.
            unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        assert_eq!(rc_after, 0, "flock must succeed after guard drops");
    }

    #[tokio::test]
    async fn async_save_and_load_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileBackedStore::<SampleState>::new(dir.path().join("async.json"));
        let state = SampleState {
            counter: 7,
            label: "async".to_string(),
        };
        store.save_async(&state).await.unwrap();
        assert_eq!(store.load_async().await.unwrap(), Some(state));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_ancestor_behind_existing_subdirectory() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let real_base = dir.path().join("real_base");
        let existing_sub = real_base.join("existing_subdir");
        std::fs::create_dir_all(&existing_sub).unwrap();
        std::fs::write(
            existing_sub.join("state.json"),
            br#"{"counter":5,"label":"via-link"}"#,
        )
        .unwrap();

        let symlink_dir = dir.path().join("symlink_dir");
        symlink(&real_base, &symlink_dir).unwrap();

        let nested_via_symlink = symlink_dir.join("existing_subdir").join("state.json");
        let store = FileBackedStore::<SampleState>::new(&nested_via_symlink);
        assert!(store.load().is_err(), "load must reject symlink ancestor");
        assert!(
            store
                .save(&SampleState {
                    counter: 9,
                    label: "overwrite".to_string()
                })
                .is_err(),
            "save must reject symlink ancestor"
        );
        assert!(store.lock().is_err(), "lock must reject symlink ancestor");
    }

    #[cfg(unix)]
    #[test]
    fn load_rejects_fifo_without_blocking() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let dir = tempfile::tempdir().unwrap();
        let fifo_path = dir.path().join("state.fifo");
        let c_fifo = CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
        // SAFETY: `c_fifo` is a valid NUL-terminated path string in the temp directory.
        let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo failed: {}", std::io::Error::last_os_error());

        let store = FileBackedStore::<SampleState>::new(&fifo_path);
        let err = store.load().unwrap_err();
        assert!(
            err.to_string().contains("not a regular file"),
            "unexpected fifo load error: {err}"
        );
    }
}
