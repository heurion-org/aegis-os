//! Per-client-session identity resolution shared by hook processes and the MCP server.
//!
//! Problem: with `--agent auto`, every `agy` window used to resolve to the same constant principal
//! (`agy-agent`). Two sessions in the same repository therefore shared one mailbox and one CoW shadow,
//! and topic broadcasts (which exclude the sender) reached nobody.
//!
//! Solution: both the MCP server (`aegis-os mcp-stdio`, spawned directly by the client) and lifecycle
//! hooks (`sh -c "aegis-os agy-hook ..."`, spawned by the same client) walk their parent chain, skip
//! shells/wrappers, and arrive at the same client process. Its `(pid, start_time)` is the [`SessionKey`].
//! Hooks additionally bind the client's `conversationId` to the derived agent id so that a resumed
//! conversation (new client process) keeps its previous principal.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Stable key for "this agent client process". `start_time` defeats PID reuse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SessionKey {
    pub pid: u32,
    pub start_time: u64,
}

impl SessionKey {
    pub fn file_stem(&self) -> String {
        format!("{}-{}", self.pid, self.start_time)
    }
}

/// Minimal process table entry used for ancestry walks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcInfo {
    pub pid: u32,
    pub ppid: u32,
    pub comm: String,
    pub start_time: u64,
}

/// Process names that are never "the client": shells, launch wrappers, and Aegis itself.
pub const WRAPPER_COMMS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "fish",
    "env",
    "timeout",
    "nice",
    "nohup",
    "login",
    "sandbox-exec",
    "aegis-os",
];

fn is_wrapper(comm: &str) -> bool {
    let base = comm.rsplit('/').next().unwrap_or(comm).trim_start_matches('-');
    WRAPPER_COMMS.contains(&base)
}

/// Walks up from `start_pid` (inclusive) and returns the first non-wrapper process.
/// Pure function over a `lookup` so it can be unit-tested without a real process table.
pub fn find_client_ancestor(
    start_pid: u32,
    lookup: impl Fn(u32) -> Option<ProcInfo>,
) -> Option<ProcInfo> {
    let mut pid = start_pid;
    for _ in 0..32 {
        if pid <= 1 {
            return None;
        }
        let info = lookup(pid)?;
        if !is_wrapper(&info.comm) {
            return Some(info);
        }
        if info.ppid == pid {
            return None;
        }
        pid = info.ppid;
    }
    None
}

#[cfg(target_os = "macos")]
pub fn proc_info(pid: u32) -> Option<ProcInfo> {
    // SAFETY: `libc::proc_bsdinfo` is a C POD struct valid when zero-initialized.
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    // SAFETY: `&mut info` is a valid writable `libc::proc_bsdinfo` buffer of `size` bytes.
    let n = unsafe {
        libc::proc_pidinfo(
            pid as libc::c_int,
            libc::PROC_PIDTBSDINFO,
            0,
            &mut info as *mut _ as *mut libc::c_void,
            size,
        )
    };
    if n != size {
        return None;
    }
    let comm_bytes: Vec<u8> = info
        .pbi_comm
        .iter()
        .take_while(|c| **c != 0)
        .map(|c| *c as u8)
        .collect();
    Some(ProcInfo {
        pid,
        ppid: info.pbi_ppid,
        comm: String::from_utf8_lossy(&comm_bytes).to_string(),
        start_time: info.pbi_start_tvsec,
    })
}

#[cfg(target_os = "linux")]
pub fn proc_info(pid: u32) -> Option<ProcInfo> {
    let stat = std::fs::read_to_string(format!("/proc/{}/stat", pid)).ok()?;
    // Format: pid (comm) state ppid ... field 22 = starttime. `comm` may contain spaces/parens.
    let open = stat.find('(')?;
    let close = stat.rfind(')')?;
    let comm = stat[open + 1..close].to_string();
    let rest: Vec<&str> = stat[close + 1..].split_whitespace().collect();
    let ppid = rest.get(1)?.parse().ok()?;
    let start_time = rest.get(19)?.parse().ok()?;
    Some(ProcInfo {
        pid,
        ppid,
        comm,
        start_time,
    })
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn proc_info(_pid: u32) -> Option<ProcInfo> {
    None
}

/// Session key of the client process that (transitively) launched the current process.
pub fn client_session_key() -> Option<SessionKey> {
    let ppid = std::os::unix::process::parent_id();
    find_client_ancestor(ppid, proc_info).map(|p| SessionKey {
        pid: p.pid,
        start_time: p.start_time,
    })
}

/// Checks whether a client process `pid` (and optional `expected_start_time` to guard against PID
/// reuse) is still alive in the OS process table. Used to auto-prune zombie peers when a client
/// window is closed.
pub fn is_pid_alive(pid: u32, expected_start_time: Option<u64>) -> bool {
    if pid <= 1 {
        return false;
    }
    match proc_info(pid) {
        Some(info) => expected_start_time.is_none_or(|st| st == 0 || info.start_time == st),
        None => false,
    }
}

/// `agy` -> `agy`, `claude` -> `claude`, `codex` -> `codex`, anything else verbatim.
pub fn client_prefix(client: &str) -> &str {
    match client {
        "" => "agent",
        other => other,
    }
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in bytes {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// Deterministic, human-readable principal for a client session, e.g. `agy-3f2a9c`.
pub fn derive_agent_id(client: &str, key: &SessionKey) -> String {
    let h = fnv1a64(format!("{}:{}:{}", client, key.pid, key.start_time).as_bytes());
    format!("{}-{:06x}", client_prefix(client), h & 0xff_ffff)
}

fn workspace_slug(workspace: &Path) -> String {
    let name = workspace
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let mut out = String::new();
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if matches!(ch, '-' | '_' | '.' | ' ') {
            if !out.is_empty() && !out.ends_with('-') {
                out.push('-');
            }
        }
        if out.len() >= 16 {
            break;
        }
    }
    out.trim_matches('-').to_string()
}

/// Workspace-scoped principal for concurrent multi-repo sessions sharing the same client/terminal
/// ancestor, e.g. `agy-aegis-os-3f1c8a` vs `agy-aegis-team-8d2e90`.
pub fn derive_workspace_agent_id(client: &str, key: &SessionKey, workspace: &Path) -> String {
    let ws_canon = std::fs::canonicalize(workspace).unwrap_or_else(|_| workspace.to_path_buf());
    let h = fnv1a64(
        format!(
            "{}:{}:{}:{}",
            client,
            key.pid,
            key.start_time,
            ws_canon.display()
        )
        .as_bytes(),
    );
    let prefix = client_prefix(client);
    let slug = workspace_slug(&ws_canon);
    if slug.is_empty() {
        format!("{prefix}-{:06x}", h & 0xff_ffff)
    } else {
        format!("{prefix}-{slug}-{:06x}", h & 0xff_ffff)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionBinding {
    pub client: String,
    pub agent_id: String,
    pub key: SessionKey,
    #[serde(default)]
    pub conversation_id: Option<String>,
    #[serde(default)]
    pub workspace_root: Option<String>,
    #[serde(default)]
    pub umbrella_root: Option<String>,
    #[serde(default)]
    pub workspace_switched: bool,
    pub bound_at_ms: i64,
}

fn sessions_dir(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join("sessions")
}

fn by_key_path(runtime_dir: &Path, key: &SessionKey) -> PathBuf {
    sessions_dir(runtime_dir)
        .join("by-key")
        .join(format!("{}.json", key.file_stem()))
}

fn sanitize(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .take(128)
        .collect()
}

fn by_conversation_path(runtime_dir: &Path, conversation_id: &str) -> PathBuf {
    sessions_dir(runtime_dir)
        .join("by-conversation")
        .join(format!("{}.json", sanitize(conversation_id)))
}

fn read_binding(path: &Path) -> Option<SessionBinding> {
    let bytes = std::fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn write_bytes_atomic_with_mode(
    path: &Path,
    bytes: &[u8],
    mode_override: Option<u32>,
) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    #[cfg(unix)]
    let preserved_mode = if mode_override.is_none() {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path)
            .ok()
            .map(|m| m.permissions().mode() & 0o7777)
    } else {
        None
    };

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .unwrap_or("file");
    let tmp = path.with_file_name(format!(
        ".{}.aegis-tmp-{}-{}",
        file_name,
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));

    let write_res = (|| -> std::io::Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(mode_override.or(preserved_mode).unwrap_or(0o600));
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        #[cfg(unix)]
        if let Some(mode) = mode_override.or(preserved_mode) {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(mode))?;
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
        if let Ok(dir) = std::fs::File::open(dir_path) {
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

/// Atomically writes `bytes` to `path` via a sibling temporary file, calling `sync_all()`
/// on the temporary file before renaming and syncing the parent directory afterwards.
/// Preserves existing file mode bits on Unix when overwriting an existing file.
pub fn write_bytes_atomic_synced(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    write_bytes_atomic_with_mode(path, bytes, None)
}

/// Async variant of [`write_bytes_atomic_synced`].
pub async fn write_bytes_atomic_synced_async(path: &Path, bytes: Vec<u8>) -> anyhow::Result<()> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || write_bytes_atomic_synced(&path, &bytes)).await??;
    Ok(())
}

fn write_json_atomic(path: &Path, value: &impl Serialize) -> std::io::Result<()> {
    let bytes = serde_json::to_vec_pretty(value)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    write_bytes_atomic_with_mode(path, &bytes, Some(0o600))
}

/// Platform `O_NOFOLLOW` flag from `libc` for downstream crates that avoid direct `libc` linkage.
#[cfg(unix)]
pub const UNIX_O_NOFOLLOW: i32 = libc::O_NOFOLLOW;

/// Acquires an exclusive cross-process `flock` synchronously for a persisted JSON state file (`<path>.lock`).
pub fn acquire_file_lock_sync(path: &Path) -> anyhow::Result<std::fs::File> {
    let mut lock_os = path.as_os_str().to_os_string();
    lock_os.push(".lock");
    let lock_path = PathBuf::from(lock_os);
    if let Some(parent) = lock_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).truncate(false).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(&lock_path)?;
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
            if error.kind() == std::io::ErrorKind::WouldBlock
                && std::time::Instant::now() < deadline
            {
                std::thread::sleep(std::time::Duration::from_millis(15));
                continue;
            }
            anyhow::bail!(
                "timed out waiting for state lock '{}': {}",
                lock_path.display(),
                error
            );
        }
    }
    Ok(file)
}

/// Acquires an exclusive cross-process `flock` for a persisted JSON state file (`<path>.lock`).
pub async fn acquire_file_lock(path: &Path) -> anyhow::Result<std::fs::File> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || acquire_file_lock_sync(&path)).await?
}

/// Synchronously writes `value` as pretty-printed JSON (owner-only `0o600` on Unix) to a unique
/// sibling temporary file, fsyncs it, and atomically renames it onto `path` when the caller ALREADY
/// holds `acquire_file_lock_sync(path)`.
pub fn write_json_pretty_unlocked_sync<T: Serialize>(path: &Path, value: &T) -> anyhow::Result<()> {
    let bytes = serde_json::to_vec_pretty(value)?;
    write_bytes_atomic_with_mode(path, &bytes, Some(0o600))?;
    Ok(())
}

/// Synchronously writes `value` as pretty-printed JSON (owner-only `0o600` on Unix) to a unique
/// sibling temporary file and atomically renames it onto `path` while holding a cross-process file lock.
pub fn write_json_pretty_atomic_sync<T: Serialize>(path: &Path, value: &T) -> anyhow::Result<()> {
    let _lock = acquire_file_lock_sync(path)?;
    write_json_pretty_unlocked_sync(path, value)
}

/// Writes `value` as pretty-printed JSON to a unique sibling temporary file, fsyncs it, and
/// atomically renames it onto `path` when the caller ALREADY holds `acquire_file_lock(path)`.
pub async fn write_json_pretty_unlocked<T: Serialize + Sync>(
    path: &Path,
    value: &T,
) -> anyhow::Result<()> {
    let bytes = serde_json::to_vec_pretty(value)?;
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || write_bytes_atomic_with_mode(&path, &bytes, Some(0o600)))
        .await??;
    Ok(())
}

/// Writes `value` as pretty-printed JSON to a unique sibling temporary file and atomically
/// renames it onto `path` while holding a cross-process file lock.
pub async fn write_json_pretty_atomic<T: Serialize + Sync>(
    path: &Path,
    value: &T,
) -> anyhow::Result<()> {
    let _lock = acquire_file_lock(path).await?;
    write_json_pretty_unlocked(path, value).await
}

/// Resolve the agent id for `key` without side effects: hook-written binding first, else derived.
pub fn resolve_agent_id_for_key(runtime_dir: &Path, client: &str, key: &SessionKey) -> String {
    read_binding(&by_key_path(runtime_dir, key))
        .map(|b| b.agent_id)
        .unwrap_or_else(|| derive_agent_id(client, key))
}

/// Resolution used for `--agent auto` (MCP server and CLI). Returns `None` when no client ancestor
/// can be found (e.g. launched directly from a terminal), in which case callers keep their legacy id.
pub fn resolve_session_agent_id(runtime_dir: &Path, client: &str) -> Option<String> {
    let key = client_session_key()?;
    Some(resolve_agent_id_for_key(runtime_dir, client, &key))
}

/// Workspace-scoped resolver taking an explicit `SessionKey`. Preserves an existing hook binding
/// only when it targets the same canonical workspace; otherwise derives a distinct ID per repo so
/// concurrent sessions under the same terminal/IDE process never overwrite each other's IPC slot.
pub fn resolve_agent_id_for_key_and_workspace(
    runtime_dir: &Path,
    client: &str,
    key: &SessionKey,
    workspace: &Path,
) -> String {
    let ws_canon = std::fs::canonicalize(workspace).unwrap_or_else(|_| workspace.to_path_buf());
    if let Some(binding) = read_binding(&by_key_path(runtime_dir, key)) {
        if let Some(ref bound_ws) = binding.workspace_root {
            let bound_canon =
                std::fs::canonicalize(Path::new(bound_ws)).unwrap_or_else(|_| PathBuf::from(bound_ws));
            if bound_canon == ws_canon {
                return binding.agent_id;
            }
        }
    }
    derive_workspace_agent_id(client, key, &ws_canon)
}

/// Workspace-scoped variant of [`resolve_session_agent_id`]. Preserves an existing hook binding
/// only when it targets the same canonical workspace; otherwise derives a distinct ID per repo so
/// concurrent sessions under the same terminal/IDE process never overwrite each other's IPC slot.
pub fn resolve_session_agent_id_for_workspace(
    runtime_dir: &Path,
    client: &str,
    workspace: &Path,
) -> Option<String> {
    let key = client_session_key()?;
    Some(resolve_agent_id_for_key_and_workspace(
        runtime_dir,
        client,
        &key,
        workspace,
    ))
}

/// Hook side: bind `conversation_id` <-> session key <-> agent id. A resumed conversation (new client
/// process) keeps the agent id it had before, so its CoW shadow and mailbox survive restarts.
pub fn bind_conversation_for_key(
    runtime_dir: &Path,
    client: &str,
    key: &SessionKey,
    conversation_id: Option<&str>,
) -> String {
    let _lock = acquire_file_lock_sync(&sessions_dir(runtime_dir).join("bindings")).ok();
    let previous_for_conversation = conversation_id
        .filter(|c| !c.is_empty())
        .and_then(|c| read_binding(&by_conversation_path(runtime_dir, c)));
    let existing_for_key = read_binding(&by_key_path(runtime_dir, key));

    let agent_id = previous_for_conversation
        .as_ref()
        .map(|b| b.agent_id.clone())
        .or_else(|| existing_for_key.as_ref().map(|b| b.agent_id.clone()))
        .unwrap_or_else(|| derive_agent_id(client, key));

    let workspace_root = existing_for_key
        .as_ref()
        .and_then(|b| b.workspace_root.clone())
        .or_else(|| {
            previous_for_conversation
                .as_ref()
                .and_then(|b| b.workspace_root.clone())
        });
    let umbrella_root = existing_for_key
        .as_ref()
        .and_then(|b| b.umbrella_root.clone())
        .or_else(|| {
            previous_for_conversation
                .as_ref()
                .and_then(|b| b.umbrella_root.clone())
        });
    let workspace_switched = existing_for_key
        .as_ref()
        .map(|b| b.workspace_switched)
        .filter(|&s| s)
        .unwrap_or_else(|| {
            previous_for_conversation
                .as_ref()
                .is_some_and(|b| b.workspace_switched)
        });

    let unchanged = existing_for_key.as_ref().is_some_and(|b| {
        b.agent_id == agent_id
            && b.conversation_id.as_deref() == conversation_id
            && b.workspace_root == workspace_root
            && b.umbrella_root == umbrella_root
            && b.workspace_switched == workspace_switched
    });
    if !unchanged {
        let binding = SessionBinding {
            client: client.to_string(),
            agent_id: agent_id.clone(),
            key: *key,
            conversation_id: conversation_id.map(|s| s.to_string()),
            workspace_root,
            umbrella_root,
            workspace_switched,
            bound_at_ms: chrono::Utc::now().timestamp_millis(),
        };
        let _ = write_json_atomic(&by_key_path(runtime_dir, key), &binding);
        if let Some(c) = conversation_id.filter(|c| !c.is_empty()) {
            let _ = write_json_atomic(&by_conversation_path(runtime_dir, c), &binding);
        }
    }
    agent_id
}

/// Convenience wrapper using the real process table.
pub fn bind_conversation(
    runtime_dir: &Path,
    client: &str,
    conversation_id: Option<&str>,
) -> Option<String> {
    let key = client_session_key()?;
    Some(bind_conversation_for_key(runtime_dir, client, &key, conversation_id))
}

/// Bind the active workspace root (and optional umbrella container) strictly to `key`
/// so concurrent client windows never overwrite each other through a global singleton file.
pub fn bind_workspace_for_key(
    runtime_dir: &Path,
    client: &str,
    key: &SessionKey,
    conversation_id: Option<&str>,
    workspace_root: &Path,
    umbrella_root: Option<&Path>,
    switched: bool,
) -> String {
    let _lock = acquire_file_lock_sync(&sessions_dir(runtime_dir).join("bindings")).ok();
    let previous_for_conversation = conversation_id
        .filter(|c| !c.is_empty())
        .and_then(|c| read_binding(&by_conversation_path(runtime_dir, c)));
    let existing_for_key = read_binding(&by_key_path(runtime_dir, key));

    let ws_canon =
        std::fs::canonicalize(workspace_root).unwrap_or_else(|_| workspace_root.to_path_buf());
    let matching_existing = existing_for_key.as_ref().filter(|b| {
        switched
            || b.workspace_root.as_deref().is_none_or(|bound_ws| {
                let bound_canon = std::fs::canonicalize(Path::new(bound_ws))
                    .unwrap_or_else(|_| PathBuf::from(bound_ws));
                bound_canon == ws_canon
            })
    });
    let agent_id = previous_for_conversation
        .as_ref()
        .map(|b| b.agent_id.clone())
        .or_else(|| matching_existing.map(|b| b.agent_id.clone()))
        .unwrap_or_else(|| derive_workspace_agent_id(client, key, &ws_canon));

    let effective_client = if client.is_empty() || client == "auto" {
        existing_for_key
            .as_ref()
            .map(|b| b.client.clone())
            .or_else(|| previous_for_conversation.as_ref().map(|b| b.client.clone()))
            .unwrap_or_else(|| client.to_string())
    } else {
        client.to_string()
    };

    let effective_conv_id = conversation_id
        .filter(|c| !c.is_empty())
        .map(str::to_string)
        .or_else(|| {
            existing_for_key
                .as_ref()
                .and_then(|b| b.conversation_id.clone())
        });

    let ws_str = workspace_root.display().to_string();
    let preserved_umbrella = existing_for_key
        .as_ref()
        .and_then(|b| b.umbrella_root.clone())
        .or_else(|| {
            previous_for_conversation
                .as_ref()
                .and_then(|b| b.umbrella_root.clone())
        })
        .filter(|u| workspace_root.starts_with(Path::new(u)));
    let effective_umbrella = umbrella_root
        .map(|u| u.display().to_string())
        .or(preserved_umbrella);

    let unchanged = existing_for_key.as_ref().is_some_and(|b| {
        b.agent_id == agent_id
            && b.conversation_id == effective_conv_id
            && b.workspace_root.as_deref() == Some(ws_str.as_str())
            && b.umbrella_root == effective_umbrella
            && b.workspace_switched == switched
    });
    if !unchanged {
        let binding = SessionBinding {
            client: effective_client,
            agent_id: agent_id.clone(),
            key: *key,
            conversation_id: effective_conv_id.clone(),
            workspace_root: Some(ws_str),
            umbrella_root: effective_umbrella,
            workspace_switched: switched,
            bound_at_ms: chrono::Utc::now().timestamp_millis(),
        };
        let _ = write_json_atomic(&by_key_path(runtime_dir, key), &binding);
        if let Some(ref c) = effective_conv_id {
            let _ = write_json_atomic(&by_conversation_path(runtime_dir, c), &binding);
        }
    }
    agent_id
}

/// Default personal tenant/organization identifier used when no explicit `--org`,
/// project config, or Cloud binding is configured.
pub const DEFAULT_PERSONAL_ORG_ID: &str = "personal";

/// Compute a collision-resistant, deterministic workspace ID (`ws_<12hex>`) from a
/// canonicalized host workspace path so distinct directories with the same folder name never share
/// CoW shadows or IPC channels.
pub fn workspace_id_for_path(path: &Path) -> String {
    let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let norm = canon.to_string_lossy();
    // Dual FNV-1a 64-bit hashes seeded differently for 128 bits of stable entropy with zero extra deps.
    let mut h1: u64 = 0xcbf29ce484222325;
    let mut h2: u64 = 0x9e3779b97f4a7c15;
    for &b in norm.as_bytes() {
        h1 ^= b as u64;
        h1 = h1.wrapping_mul(0x100000001b3);
        h2 ^= b as u64;
        h2 = h2.wrapping_mul(0xbf58476d1ce4e5b9);
    }
    format!("ws_{:012x}", (h1 ^ h2) & 0xffff_ffff_ffff)
}

fn read_toml_org_id(toml_path: &Path) -> Option<String> {
    let raw = std::fs::read_to_string(toml_path).ok()?;
    for line in raw.lines() {
        let no_comment = line.split('#').next().unwrap_or("").trim();
        let Some((k, v)) = no_comment.split_once('=') else {
            continue;
        };
        if k.trim() != "org_id" {
            continue;
        }
        let val = v.trim().trim_matches('"').trim_matches('\'').trim();
        if !val.is_empty()
            && val != "auto"
            && val.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Some(val.to_string());
        }
    }
    None
}

fn read_toml_bool_flag(toml_path: &Path, key: &str) -> Option<bool> {
    let raw = std::fs::read_to_string(toml_path).ok()?;
    for line in raw.lines() {
        let no_comment = line.split('#').next().unwrap_or("").trim();
        let Some((k, v)) = no_comment.split_once('=') else {
            continue;
        };
        if k.trim() != key {
            continue;
        }
        let val = v.trim().trim_matches('"').trim_matches('\'').trim();
        if val.eq_ignore_ascii_case("true") || val == "1" {
            return Some(true);
        }
        if val.eq_ignore_ascii_case("false") || val == "0" {
            return Some(false);
        }
    }
    None
}

fn workspace_matches_binding(canon_ws: &Path, local_workspace: &str) -> bool {
    let trimmed = local_workspace.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lw_path = Path::new(trimmed);
    let canon_lw = std::fs::canonicalize(lw_path).unwrap_or_else(|_| lw_path.to_path_buf());
    if canon_lw.components().next().is_none() {
        return false;
    }
    canon_ws.starts_with(&canon_lw)
}

fn find_project_toml_org(canon_ws: &Path) -> Option<(PathBuf, String)> {
    let mut probe = Some(canon_ws);
    for _ in 0..=2 {
        let Some(dir) = probe else {
            break;
        };
        let path = dir.join(".aegis/project.toml");
        if let Some(org) = read_toml_org_id(&path) {
            return Some((path, org));
        }
        probe = dir.parent();
    }
    None
}

/// Detailed result from resolving `--org auto` without coupling to `cwd` basename.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedOrgInfo {
    pub org_id: String,
    pub source: String,
    pub untrusted_project_toml: Option<PathBuf>,
    pub project_toml_path: Option<PathBuf>,
    pub host_config_path: PathBuf,
    pub cloud_bindings_path: PathBuf,
}

fn resolve_env_org_override(
    env_org: Option<&str>,
    env_org_id: Option<&str>,
) -> Option<(&'static str, String)> {
    for (name, val) in [("env:AOS_ORG", env_org), ("env:AOS_ORG_ID", env_org_id)] {
        if let Some(trimmed) = val.map(str::trim) {
            if !trimmed.is_empty() && trimmed != "auto" {
                return Some((name, trimmed.to_string()));
            }
        }
    }
    None
}

fn resolve_auto_org_detailed_with_env(
    runtime_dir: &Path,
    workspace: &Path,
    env_org: Option<&str>,
    env_org_id: Option<&str>,
    trust_project_org_env: Option<&str>,
) -> ResolvedOrgInfo {
    let canon_ws = std::fs::canonicalize(workspace).unwrap_or_else(|_| workspace.to_path_buf());
    let host_config_path = runtime_dir.join("config.toml");
    let cloud_bindings_path = runtime_dir.join("cloud_bindings.json");

    let trust_project_org = trust_project_org_env.is_some_and(|v| {
        let t = v.trim();
        t == "1" || t.eq_ignore_ascii_case("true")
    }) || read_toml_bool_flag(&host_config_path, "trust_project_org")
        == Some(true);

    let project_toml_candidate = find_project_toml_org(&canon_ws);
    let untrusted_project_toml = if !trust_project_org {
        project_toml_candidate.as_ref().map(|(p, _)| p.clone())
    } else {
        None
    };

    if let Some((source, org_id)) = resolve_env_org_override(env_org, env_org_id) {
        return ResolvedOrgInfo {
            org_id,
            source: source.to_string(),
            untrusted_project_toml,
            project_toml_path: None,
            host_config_path,
            cloud_bindings_path,
        };
    }

    let cloud_json = std::fs::read(&cloud_bindings_path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok());

    if let Some(ref val) = cloud_json {
        if let Some(bindings) = val.get("bindings").and_then(|v| v.as_array()) {
            if let Some(matched) = bindings.iter().find(|b| {
                b.get("enabled").and_then(|v| v.as_bool()) == Some(true)
                    && b.get("local_workspace")
                        .and_then(|v| v.as_str())
                        .is_some_and(|lw| workspace_matches_binding(&canon_ws, lw))
            }) {
                if let Some(org) = matched
                    .get("org_id")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    return ResolvedOrgInfo {
                        org_id: org.to_string(),
                        source: "cloud_bindings.json:workspace_binding".to_string(),
                        untrusted_project_toml,
                        project_toml_path: None,
                        host_config_path,
                        cloud_bindings_path,
                    };
                }
            }
        }
    }

    if let Some(org) = read_toml_org_id(&host_config_path) {
        return ResolvedOrgInfo {
            org_id: org,
            source: "config.toml".to_string(),
            untrusted_project_toml,
            project_toml_path: None,
            host_config_path,
            cloud_bindings_path,
        };
    }

    if let Some(ref val) = cloud_json {
        if let Some(org) = val
            .get("auth")
            .and_then(|a| a.get("org_id"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return ResolvedOrgInfo {
                org_id: org.to_string(),
                source: "cloud_bindings.json:auth".to_string(),
                untrusted_project_toml,
                project_toml_path: None,
                host_config_path,
                cloud_bindings_path,
            };
        }
    }

    if trust_project_org {
        if let Some((path, org)) = project_toml_candidate {
            return ResolvedOrgInfo {
                org_id: org,
                source: "project.toml".to_string(),
                untrusted_project_toml: None,
                project_toml_path: Some(path),
                host_config_path,
                cloud_bindings_path,
            };
        }
    }

    ResolvedOrgInfo {
        org_id: DEFAULT_PERSONAL_ORG_ID.to_string(),
        source: "default".to_string(),
        untrusted_project_toml,
        project_toml_path: None,
        host_config_path,
        cloud_bindings_path,
    }
}

#[cfg(test)]
fn resolve_auto_org_id_with_env(
    runtime_dir: &Path,
    workspace: &Path,
    env_org: Option<&str>,
    trust_project_org_env: Option<&str>,
) -> String {
    resolve_auto_org_detailed_with_env(
        runtime_dir,
        workspace,
        env_org,
        None,
        trust_project_org_env,
    )
    .org_id
}

/// Resolve the automatic `org_id` and its resolution source without coupling to `cwd` basename.
///
/// Precedence:
/// 1. `AOS_ORG` (then `AOS_ORG_ID`) env var (when non-empty and not `"auto"`).
/// 2. Enabled Cloud binding matching `workspace` in `<runtime_dir>/cloud_bindings.json`.
/// 3. Global host `<runtime_dir>/config.toml` (`org_id = "..."`).
/// 4. Logged-in Cloud fallback `auth.org_id` in `<runtime_dir>/cloud_bindings.json`.
/// 5. Repo `.aegis/project.toml` (`org_id = "..."`) in `workspace` or up to 2 ancestor dirs,
///    only when opted in via `AOS_TRUST_PROJECT_ORG=1` (or `trust_project_org = true` in `<runtime_dir>/config.toml`).
/// 6. [`DEFAULT_PERSONAL_ORG_ID`] (`"personal"`).
pub fn resolve_auto_org_detailed(runtime_dir: &Path, workspace: &Path) -> ResolvedOrgInfo {
    let env_org = std::env::var("AOS_ORG").ok();
    let env_org_id = std::env::var("AOS_ORG_ID").ok();
    let trust_env = std::env::var("AOS_TRUST_PROJECT_ORG").ok();
    resolve_auto_org_detailed_with_env(
        runtime_dir,
        workspace,
        env_org.as_deref(),
        env_org_id.as_deref(),
        trust_env.as_deref(),
    )
}

/// Resolve the automatic `org_id` without coupling to the terminal `cwd` directory basename.
pub fn resolve_auto_org_id(runtime_dir: &Path, workspace: &Path) -> String {
    resolve_auto_org_detailed(runtime_dir, workspace).org_id
}

/// Bind the current client process session's active workspace root (and optional umbrella parent).
pub fn bind_session_workspace(
    runtime_dir: &Path,
    client: &str,
    conversation_id: Option<&str>,
    workspace_root: &Path,
    umbrella_root: Option<&Path>,
    switched: bool,
) -> Option<String> {
    let key = client_session_key()?;
    Some(bind_workspace_for_key(
        runtime_dir,
        client,
        &key,
        conversation_id,
        workspace_root,
        umbrella_root,
        switched,
    ))
}

/// Resolve `(workspace_root, umbrella_root, workspace_switched)` bound to `key` if the bound directory exists.
pub fn resolve_workspace_binding_for_key(
    runtime_dir: &Path,
    key: &SessionKey,
) -> Option<(PathBuf, Option<PathBuf>, bool)> {
    let binding = read_binding(&by_key_path(runtime_dir, key))?;
    let ws_str = binding
        .workspace_root
        .as_deref()
        .filter(|s| !s.trim().is_empty())?;
    let ws_path = PathBuf::from(ws_str);
    if !ws_path.is_dir() {
        return None;
    }
    let umbrella_path = binding
        .umbrella_root
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_dir());
    Some((ws_path, umbrella_path, binding.workspace_switched))
}

/// Resolve `(workspace_root, umbrella_root, workspace_switched)` for the current client process session.
pub fn resolve_session_workspace_binding(
    runtime_dir: &Path,
) -> Option<(PathBuf, Option<PathBuf>, bool)> {
    let key = client_session_key()?;
    resolve_workspace_binding_for_key(runtime_dir, &key)
}

/// Returns `true` exactly once per `key` across processes. Used to de-duplicate hooks that are
/// registered both globally (`~/.gemini/config/hooks.json`) and per-repo (`.agents/hooks.json`).
pub fn once_guard(runtime_dir: &Path, key: &str) -> bool {
    let dir = sessions_dir(runtime_dir).join("once");
    if std::fs::create_dir_all(&dir).is_err() {
        return true;
    }
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dir.join(sanitize(key)))
    {
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => false,
        Err(_) => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn table(entries: &[(u32, u32, &str, u64)]) -> HashMap<u32, ProcInfo> {
        entries
            .iter()
            .map(|(pid, ppid, comm, st)| {
                (
                    *pid,
                    ProcInfo {
                        pid: *pid,
                        ppid: *ppid,
                        comm: comm.to_string(),
                        start_time: *st,
                    },
                )
            })
            .collect()
    }

    #[test]
    fn hook_and_mcp_server_resolve_same_client() {
        // zsh(59720) -> agy(92429) -> aegis-os mcp-stdio(92477)
        //                          -> sh(93000) -> aegis-os agy-hook(93001)
        let t = table(&[
            (59720, 59715, "zsh", 100),
            (92429, 59720, "agy", 200),
            (92477, 92429, "aegis-os", 201),
            (93000, 92429, "sh", 300),
            (93001, 93000, "aegis-os", 301),
        ]);
        let look = |p: u32| t.get(&p).cloned();
        // MCP server starts from its parent pid; hook starts from its parent (sh).
        let from_mcp = find_client_ancestor(92429, look).unwrap();
        let from_hook = find_client_ancestor(93000, look).unwrap();
        assert_eq!(from_mcp.pid, 92429);
        assert_eq!(from_hook.pid, 92429);
        assert_eq!(from_mcp.start_time, from_hook.start_time);
    }

    #[test]
    fn two_windows_get_distinct_ids() {
        let a = SessionKey { pid: 92429, start_time: 200 };
        let b = SessionKey { pid: 88001, start_time: 150 };
        let ia = derive_agent_id("agy", &a);
        let ib = derive_agent_id("agy", &b);
        assert!(ia.starts_with("agy-") && ia.len() == 10, "{ia}");
        assert_ne!(ia, ib);
        assert_eq!(ia, derive_agent_id("agy", &a), "deterministic");
    }

    #[test]
    fn wrapper_detection_handles_login_shells_and_paths() {
        assert!(is_wrapper("-zsh"));
        assert!(is_wrapper("/bin/sh"));
        assert!(!is_wrapper("agy"));
        assert!(!is_wrapper("node"));
    }

    #[test]
    fn resumed_conversation_keeps_agent_id_and_mcp_side_sees_binding() {
        let dir = tempfile::tempdir().unwrap();
        let rt = dir.path();
        let first = SessionKey { pid: 1000, start_time: 1 };
        let id1 = bind_conversation_for_key(rt, "agy", &first, Some("conv-abc"));
        assert_eq!(id1, derive_agent_id("agy", &first));

        // Client restarted (new pid) but resumed the same conversation.
        let second = SessionKey { pid: 2000, start_time: 9 };
        let id2 = bind_conversation_for_key(rt, "agy", &second, Some("conv-abc"));
        assert_eq!(id2, id1);
        // MCP server of the new process resolves through the hook-written binding.
        assert_eq!(resolve_agent_id_for_key(rt, "agy", &second), id1);

        // A different conversation in a third window gets its own id.
        let third = SessionKey { pid: 3000, start_time: 5 };
        let id3 = bind_conversation_for_key(rt, "agy", &third, Some("conv-xyz"));
        assert_ne!(id3, id1);
    }

    #[test]
    fn once_guard_fires_once() {
        let dir = tempfile::tempdir().unwrap();
        assert!(once_guard(dir.path(), "conv-1:PreInvocation:3"));
        assert!(!once_guard(dir.path(), "conv-1:PreInvocation:3"));
        assert!(once_guard(dir.path(), "conv-1:PreInvocation:4"));
    }

    #[test]
    fn concurrent_sessions_isolate_workspace_roots_and_preserve_switch() {
        let dir = tempfile::tempdir().unwrap();
        let rt = dir.path();
        let ws_root = dir.path().join("workspace");
        let repo_a = ws_root.join("aegis-os");
        let repo_b = ws_root.join("SYLVA");
        std::fs::create_dir_all(&repo_a).unwrap();
        std::fs::create_dir_all(&repo_b).unwrap();

        let key_a = SessionKey { pid: 1010, start_time: 100 };
        let key_b = SessionKey { pid: 2020, start_time: 200 };

        let id_a = bind_workspace_for_key(
            rt,
            "agy",
            &key_a,
            Some("conv-a"),
            &repo_a,
            Some(&ws_root),
            false,
        );
        let id_b = bind_workspace_for_key(
            rt,
            "agy",
            &key_b,
            Some("conv-b"),
            &repo_b,
            Some(&ws_root),
            false,
        );
        assert_ne!(id_a, id_b);

        // Two windows never clobber each other's workspace_root.
        assert_eq!(
            resolve_workspace_binding_for_key(rt, &key_a),
            Some((repo_a.clone(), Some(ws_root.clone()), false))
        );
        assert_eq!(
            resolve_workspace_binding_for_key(rt, &key_b),
            Some((repo_b.clone(), Some(ws_root.clone()), false))
        );

        // Explicit workspace_switch on session A updates only session A, keeping umbrella_root & agent_id.
        let id_a_switched =
            bind_workspace_for_key(rt, "auto", &key_a, None, &repo_b, None, true);
        assert_eq!(id_a_switched, id_a);
        assert_eq!(
            resolve_workspace_binding_for_key(rt, &key_a),
            Some((repo_b.clone(), Some(ws_root.clone()), true))
        );

        // Re-binding conversation on a restarted client process preserves workspace_switched + umbrella_root.
        let key_a_restarted = SessionKey { pid: 3030, start_time: 300 };
        let id_a_resumed =
            bind_conversation_for_key(rt, "agy", &key_a_restarted, Some("conv-a"));
        assert_eq!(id_a_resumed, id_a);
        assert_eq!(
            resolve_workspace_binding_for_key(rt, &key_a_restarted),
            Some((repo_b, Some(ws_root), true))
        );
    }

    #[test]
    fn workspace_id_and_auto_org_decouple_from_directory_basename() {
        let tmp = tempfile::tempdir().unwrap();
        let rt = tmp.path().join("rt");
        let dir_a = tmp.path().join("work/api");
        let dir_b = tmp.path().join("personal/api");
        std::fs::create_dir_all(&rt).unwrap();
        std::fs::create_dir_all(&dir_a).unwrap();
        std::fs::create_dir_all(&dir_b).unwrap();

        // Same basename in different parent folders must get distinct workspace IDs.
        let ws_a = workspace_id_for_path(&dir_a);
        let ws_b = workspace_id_for_path(&dir_b);
        assert!(ws_a.starts_with("ws_"));
        assert_ne!(ws_a, ws_b);
        assert_eq!(ws_a, workspace_id_for_path(&dir_a));

        // Without config or cloud binding, auto_org defaults to "personal" (not directory name "api").
        assert_eq!(resolve_auto_org_id_with_env(&rt, &dir_a, None, None), DEFAULT_PERSONAL_ORG_ID);
        assert_eq!(resolve_auto_org_id_with_env(&rt, &dir_b, None, None), DEFAULT_PERSONAL_ORG_ID);

        // Untrusted repo `.aegis/project.toml` MUST NOT silently switch org_id by default.
        std::fs::create_dir_all(dir_a.join(".aegis")).unwrap();
        std::fs::write(dir_a.join(".aegis/project.toml"), "org_id = \"acme-team\"\n").unwrap();
        let sub_a = dir_a.join("crates/core");
        std::fs::create_dir_all(&sub_a).unwrap();
        assert_eq!(
            resolve_auto_org_id_with_env(&rt, &dir_a, None, None),
            DEFAULT_PERSONAL_ORG_ID
        );
        assert_eq!(
            resolve_auto_org_id_with_env(&rt, &sub_a, None, None),
            DEFAULT_PERSONAL_ORG_ID
        );

        // With explicit AOS_TRUST_PROJECT_ORG=1, `.aegis/project.toml` applies to project & subdirs.
        assert_eq!(
            resolve_auto_org_id_with_env(&rt, &dir_a, None, Some("1")),
            "acme-team"
        );
        assert_eq!(
            resolve_auto_org_id_with_env(&rt, &sub_a, None, Some("1")),
            "acme-team"
        );

        // Host `<runtime_dir>/config.toml` ranks AHEAD of `.aegis/project.toml`, even when trusted.
        std::fs::write(rt.join("config.toml"), "org_id = \"host-org\"\n").unwrap();
        assert_eq!(
            resolve_auto_org_id_with_env(&rt, &dir_a, None, Some("1")),
            "host-org"
        );

        // Host `config.toml` `trust_project_org = true` without `org_id` also opts into `.aegis/project.toml`.
        std::fs::write(rt.join("config.toml"), "trust_project_org = true\n").unwrap();
        assert_eq!(
            resolve_auto_org_id_with_env(&rt, &dir_a, None, None),
            "acme-team"
        );
        std::fs::remove_file(rt.join("config.toml")).unwrap();

        // Cloud binding in runtime_dir overrides config.toml and `.aegis/project.toml`,
        // and component-wise `Path::starts_with` handles trailing slashes without matching siblings.
        let canon_b = std::fs::canonicalize(&dir_b).unwrap();
        let dir_b_sibling = tmp.path().join("personal/api_v2");
        let dir_b_sub = dir_b.join("sub");
        std::fs::create_dir_all(&dir_b_sibling).unwrap();
        std::fs::create_dir_all(&dir_b_sub).unwrap();
        std::fs::write(
            rt.join("cloud_bindings.json"),
            serde_json::json!({
                "auth": { "org_id": "cloud-auth-org" },
                "bindings": [{
                    "enabled": true,
                    "local_workspace": format!("{}/", canon_b.to_string_lossy()),
                    "org_id": "cloud-ws-org"
                }]
            })
            .to_string(),
        )
        .unwrap();
        assert_eq!(resolve_auto_org_id_with_env(&rt, &dir_b, None, None), "cloud-ws-org");
        assert_eq!(resolve_auto_org_id_with_env(&rt, &dir_b_sub, None, None), "cloud-ws-org");
        assert_eq!(
            resolve_auto_org_id_with_env(&rt, &dir_b_sibling, None, None),
            "cloud-auth-org"
        );
        assert_eq!(resolve_auto_org_id_with_env(&rt, &dir_a, None, Some("1")), "cloud-auth-org");

        // Explicit `config.toml` org_id ranks AHEAD of `cloud_bindings.json` `auth.org_id`,
        // while matched workspace binding still applies to `dir_b`.
        std::fs::write(rt.join("config.toml"), "org_id = \"host-org\"\n").unwrap();
        let host_over_auth =
            resolve_auto_org_detailed_with_env(&rt, &dir_a, None, None, None);
        assert_eq!(host_over_auth.org_id, "host-org");
        assert_eq!(host_over_auth.source, "config.toml");
        assert_eq!(
            host_over_auth.untrusted_project_toml,
            Some(std::fs::canonicalize(&dir_a).unwrap().join(".aegis/project.toml"))
        );
        assert_eq!(
            resolve_auto_org_id_with_env(&rt, &dir_b, None, None),
            "cloud-ws-org"
        );

        // `AOS_ORG_ID` acts as env fallback when `AOS_ORG` is unset or "auto", and `AOS_ORG` wins over `AOS_ORG_ID`.
        let from_org_id =
            resolve_auto_org_detailed_with_env(&rt, &dir_a, Some("auto"), Some("env-org-id"), None);
        assert_eq!(from_org_id.org_id, "env-org-id");
        assert_eq!(from_org_id.source, "env:AOS_ORG_ID");
        let from_aos_org = resolve_auto_org_detailed_with_env(
            &rt,
            &dir_a,
            Some("env-org"),
            Some("env-org-id"),
            None,
        );
        assert_eq!(from_aos_org.org_id, "env-org");
        assert_eq!(from_aos_org.source, "env:AOS_ORG");
    }

    #[test]
    fn toml_org_id_rejects_unsafe_chars_and_lock_appends_extension() {
        let tmp = tempfile::tempdir().unwrap();
        let toml_path = tmp.path().join("project.toml");
        for bad in ["*", "a/b", "a\\b", "..", "org..id", "auto", "org:id"] {
            std::fs::write(&toml_path, format!("org_id = \"{bad}\"\n")).unwrap();
            assert_eq!(read_toml_org_id(&toml_path), None, "should reject {bad:?}");
        }
        std::fs::write(&toml_path, "org_id = \"acme_team-1\"\n").unwrap();
        assert_eq!(read_toml_org_id(&toml_path).as_deref(), Some("acme_team-1"));

        let state_a = tmp.path().join("state.json");
        let state_b = tmp.path().join("state.toml");
        let _la = acquire_file_lock_sync(&state_a).unwrap();
        let _lb = acquire_file_lock_sync(&state_b).unwrap();
        assert!(tmp.path().join("state.json.lock").exists());
        assert!(tmp.path().join("state.toml.lock").exists());
    }

    #[test]
    fn derive_workspace_agent_id_separates_concurrent_repos_under_same_terminal() {
        let tmp = tempfile::tempdir().unwrap();
        let ws_a = tmp.path().join("aegis-os");
        let ws_b = tmp.path().join("aegis-team");
        std::fs::create_dir_all(&ws_a).unwrap();
        std::fs::create_dir_all(&ws_b).unwrap();

        let key = SessionKey {
            pid: 4242,
            start_time: 99999,
        };
        let id_a = derive_workspace_agent_id("agy", &key, &ws_a);
        let id_a_again = derive_workspace_agent_id("agy", &key, &ws_a);
        let id_b = derive_workspace_agent_id("agy", &key, &ws_b);

        assert!(id_a.starts_with("agy-"), "unexpected id_a: {id_a}");
        assert!(id_b.starts_with("agy-"), "unexpected id_b: {id_b}");
        assert!(id_a.contains("aegis-os"), "unexpected id_a: {id_a}");
        assert!(id_b.contains("aegis-team"), "unexpected id_b: {id_b}");
        assert_ne!(id_a, id_b);
        assert_eq!(id_a, id_a_again);
    }

    #[test]
    fn resolve_agent_id_for_key_and_workspace_separates_repos_under_same_key() {
        let tmp = tempfile::tempdir().unwrap();
        let rt = tmp.path().join("rt");
        let ws_a = tmp.path().join("aegis-os");
        let ws_b = tmp.path().join("aegis-team");
        std::fs::create_dir_all(&rt).unwrap();
        std::fs::create_dir_all(&ws_a).unwrap();
        std::fs::create_dir_all(&ws_b).unwrap();

        let key = SessionKey {
            pid: 5150,
            start_time: 123456,
        };
        let id_a = resolve_agent_id_for_key_and_workspace(&rt, "agy", &key, &ws_a);
        let id_b = resolve_agent_id_for_key_and_workspace(&rt, "agy", &key, &ws_b);
        assert!(id_a.contains("agy-aegis-os-"), "unexpected id_a: {id_a}");
        assert!(id_b.contains("agy-aegis-team-"), "unexpected id_b: {id_b}");
        assert_ne!(id_a, id_b);

        // When a hook binding exists for repo A under that key, repo A keeps the bound ID
        // while repo B still resolves to its own workspace-scoped ID.
        let bound_a = bind_workspace_for_key(
            &rt,
            "agy",
            &key,
            Some("conv-a"),
            &ws_a,
            None,
            false,
        );
        assert_eq!(
            resolve_agent_id_for_key_and_workspace(&rt, "agy", &key, &ws_a),
            bound_a
        );
        let id_b_after = resolve_agent_id_for_key_and_workspace(&rt, "agy", &key, &ws_b);
        assert!(id_b_after.contains("agy-aegis-team-"), "unexpected id_b_after: {id_b_after}");
        assert_ne!(id_b_after, bound_a);
    }
}
