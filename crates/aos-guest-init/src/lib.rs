//! Aegis OS MicroVM Guest PID-1 Init & Vsock Control/Egress Daemon (`aos-guest-init`).
//!
//! Runs inside the hardware-isolated Linux MicroVM guest (`--pid1`) or as a
//! local Unix-socket guest harness for testing:
//! - Mounts `/proc`, `/sys`, `/dev`, `/tmp`, `/run` and brings up `lo` (`127.0.0.1`)
//! - Mounts `virtiofs` shares (`aegis_ws` -> exact host project path, `aegis_home`, `aegis_ro`, `aegis_pub`)
//! - Serves authenticated JSONL RPC (`Ping` / `Exec` / `KillPgid` / `Shutdown`) on `AF_VSOCK` port `10700`
//! - Bridges guest `127.0.0.1:<proxy_port>` TCP traffic over `AF_VSOCK` port `18080` to the host
//!   `AegisEgressGateway` with 32-byte per-instance `bridge_token` framing (zero virtual NICs!).

use anyhow::Context;
use base64::{engine::general_purpose::STANDARD as B64_STD, engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UnixListener, UnixStream};
use tokio::process::Command;
use tokio::sync::{Notify, Semaphore};

pub const GUEST_CONTROL_VSOCK_PORT: u32 = 10700;
pub const GUEST_EGRESS_VSOCK_PORT: u32 = 18080;
pub const DEFAULT_GUEST_PROXY_PORT: u16 = 18080;
pub const VMADDR_CID_HOST: u32 = 2;

const PIPE_DRAIN_GRACE: Duration = Duration::from_secs(2);
pub const MAX_RPC_LINE_BYTES: usize = 8 * 1024 * 1024;
const MAX_PIPE_CAPTURE_BYTES: usize = 4 * 1024 * 1024;
const PIPE_TRUNCATION_MARKER: &[u8] = b"\n...[output truncated after 4 MiB]";
const MAX_GUEST_ACCEPT_CONNS: usize = 64;
const TIMEOUT_TAIL_BYTES: usize = 4096;

/// Reads a single newline-delimited line bounded to `max_bytes` using `.take(...)` so an
/// untrusted peer cannot trigger unbounded memory allocation by omitting `\n`.
pub async fn read_bounded_line<R>(
    reader: &mut R,
    max_bytes: usize,
) -> anyhow::Result<Option<String>>
where
    R: tokio::io::AsyncBufRead + Unpin,
{
    let mut raw = Vec::new();
    let n = (&mut *reader)
        .take(max_bytes.saturating_add(1) as u64)
        .read_until(b'\n', &mut raw)
        .await?;
    if n == 0 {
        return Ok(None);
    }
    if raw.len() > max_bytes {
        anyhow::bail!("RPC line exceeded {max_bytes} byte limit");
    }
    let s = String::from_utf8(raw).context("RPC line is not valid UTF-8")?;
    Ok(Some(s))
}

/// Cancellation-safe bounded `read_until(b'\n', raw)` helper for `tokio::select!`.
async fn read_bounded_line_into<R>(
    reader: &mut R,
    raw: &mut Vec<u8>,
    max_bytes: usize,
) -> std::io::Result<usize>
where
    R: tokio::io::AsyncBufRead + Unpin,
{
    let remaining = max_bytes.saturating_add(1).saturating_sub(raw.len());
    if remaining == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("RPC line exceeded {max_bytes} byte limit"),
        ));
    }
    (&mut *reader).take(remaining as u64).read_until(b'\n', raw).await
}

fn set_fd_cloexec(fd: libc::c_int) {
    // SAFETY: `fd` is a newly opened descriptor; `fcntl` returns `-1` if invalid.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD);
        if flags != -1 {
            let _ = libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
        }
    }
}

async fn should_continue_after_accept_error(err: &std::io::Error) -> bool {
    if matches!(
        err.raw_os_error(),
        Some(libc::EBADF) | Some(libc::EINVAL) | Some(libc::ENOTSOCK) | Some(libc::EOPNOTSUPP)
    ) {
        return false;
    }
    if !matches!(
        err.kind(),
        std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::WouldBlock
    ) {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestBootConfig {
    pub ws_dest: PathBuf,
    pub home_dest: PathBuf,
    pub ro_dest: PathBuf,
    pub pub_dest: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_ro_dest: Option<PathBuf>,
    pub auth_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bridge_token: Option<String>,
    #[serde(default = "default_proxy_port")]
    pub proxy_port: u16,
}

fn default_proxy_port() -> u16 {
    DEFAULT_GUEST_PROXY_PORT
}

impl GuestBootConfig {
    /// Encodes all boot parameters into whitespace-safe kernel cmdline tokens
    /// (`URL_SAFE_NO_PAD` base64 for arbitrary Unicode/space paths).
    pub fn to_kernel_cmdline_args(&self) -> String {
        let mut parts = vec![
            format!("aegis.ws_b64={}", encode_path_b64(&self.ws_dest)),
            format!("aegis.home_b64={}", encode_path_b64(&self.home_dest)),
            format!("aegis.ro_b64={}", encode_path_b64(&self.ro_dest)),
            format!("aegis.pub_b64={}", encode_path_b64(&self.pub_dest)),
            format!("aegis.auth={}", self.auth_token),
            format!("aegis.proxy_port={}", self.proxy_port),
        ];
        if let Some(ref host_ro) = self.host_ro_dest {
            parts.push(format!("aegis.host_ro_b64={}", encode_path_b64(host_ro)));
        }
        if let Some(ref bt) = self.bridge_token {
            parts.push(format!("aegis.bridge={bt}"));
        }
        parts.join(" ")
    }

    pub fn from_kernel_cmdline(cmdline: &str) -> anyhow::Result<Self> {
        let mut ws_dest = None;
        let mut home_dest = None;
        let mut ro_dest = None;
        let mut pub_dest = None;
        let mut host_ro_dest = None;
        let mut auth_token = None;
        let mut bridge_token = None;
        let mut proxy_port = DEFAULT_GUEST_PROXY_PORT;

        for token in cmdline.split_whitespace() {
            if let Some(val) = token.strip_prefix("aegis.ws_b64=") {
                ws_dest = Some(decode_path_b64(val).context("decoding aegis.ws_b64")?);
            } else if let Some(val) = token.strip_prefix("aegis.home_b64=") {
                home_dest = Some(decode_path_b64(val).context("decoding aegis.home_b64")?);
            } else if let Some(val) = token.strip_prefix("aegis.ro_b64=") {
                ro_dest = Some(decode_path_b64(val).context("decoding aegis.ro_b64")?);
            } else if let Some(val) = token.strip_prefix("aegis.pub_b64=") {
                pub_dest = Some(decode_path_b64(val).context("decoding aegis.pub_b64")?);
            } else if let Some(val) = token.strip_prefix("aegis.host_ro_b64=") {
                host_ro_dest = Some(decode_path_b64(val).context("decoding aegis.host_ro_b64")?);
            } else if let Some(val) = token.strip_prefix("aegis.auth=") {
                if !val.trim().is_empty() {
                    auth_token = Some(val.trim().to_string());
                }
            } else if let Some(val) = token.strip_prefix("aegis.bridge=") {
                if !val.trim().is_empty() {
                    bridge_token = Some(val.trim().to_string());
                }
            } else if let Some(val) = token.strip_prefix("aegis.proxy_port=") {
                proxy_port = val
                    .parse::<u16>()
                    .with_context(|| format!("invalid aegis.proxy_port '{val}'"))?;
            }
        }

        Ok(Self {
            ws_dest: ws_dest.context("kernel cmdline missing aegis.ws_b64")?,
            home_dest: home_dest.context("kernel cmdline missing aegis.home_b64")?,
            ro_dest: ro_dest.context("kernel cmdline missing aegis.ro_b64")?,
            pub_dest: pub_dest.context("kernel cmdline missing aegis.pub_b64")?,
            host_ro_dest,
            auth_token: auth_token.context("kernel cmdline missing aegis.auth")?,
            bridge_token,
            proxy_port,
        })
    }
}

fn encode_path_b64(path: &Path) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        URL_SAFE_NO_PAD.encode(path.as_os_str().as_bytes())
    }
    #[cfg(not(unix))]
    {
        URL_SAFE_NO_PAD.encode(path.to_string_lossy().as_bytes())
    }
}

fn decode_path_b64(encoded: &str) -> anyhow::Result<PathBuf> {
    let raw = URL_SAFE_NO_PAD
        .decode(encoded.as_bytes())
        .with_context(|| format!("invalid base64 path token '{encoded}'"))?;
    #[cfg(unix)]
    {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;
        Ok(PathBuf::from(OsString::from_vec(raw)))
    }
    #[cfg(not(unix))]
    {
        Ok(PathBuf::from(String::from_utf8(raw)?))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum GuestRpcRequest {
    Ping {
        auth_token: String,
    },
    Exec {
        auth_token: String,
        command: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<String>,
        #[serde(default)]
        env: BTreeMap<String, String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u64>,
        #[serde(default)]
        background: bool,
    },
    ExecPty {
        auth_token: String,
        command: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<String>,
        #[serde(default)]
        env: BTreeMap<String, String>,
        cols: u16,
        rows: u16,
    },
    KillPgid {
        auth_token: String,
        pgid: u32,
        signal: i32,
    },
    Shutdown {
        auth_token: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum GuestRpcResponse {
    Pong {
        guest_version: String,
        workspace_mount: String,
        proxy_port: u16,
    },
    ExecResult {
        pid: u32,
        exit_code: Option<i32>,
        stdout_b64: String,
        stderr_b64: String,
        duration_ms: u64,
        timed_out: bool,
    },
    PtyStarted {
        pid: u32,
    },
    Ack {
        ok: bool,
        detail: String,
    },
    Error {
        message: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum GuestPtyClientFrame {
    Stdin { data_b64: String },
    Resize { cols: u16, rows: u16 },
    Signal { signal: i32 },
    Eof,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum GuestPtyServerFrame {
    Output { data_b64: String },
    Exited { exit_code: i32 },
    Error { message: String },
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    ab.len() == bb.len() && ab.iter().zip(bb).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn is_scrubbed_guest_env_key(k: &str) -> bool {
    let ku = k.to_ascii_uppercase();
    matches!(
        ku.as_str(),
        "HOME"
            | "TMPDIR"
            | "AOS_ADMIN_SECRET"
            | "SSH_AUTH_SOCK"
            | "SSH_AGENT_PID"
            | "LD_PRELOAD"
            | "LD_LIBRARY_PATH"
            | "DYLD_INSERT_LIBRARIES"
            | "DYLD_LIBRARY_PATH"
            | "DYLD_FRAMEWORK_PATH"
    )
}

#[cfg(unix)]
fn signal_pgid(pgid: u32, sig: libc::c_int) {
    let Ok(pid) = i32::try_from(pgid) else {
        return;
    };
    if pid <= 0 {
        return;
    }
    let pid = pid as libc::pid_t;
    // SAFETY: `pid > 0` is verified above, so `kill(-pid, sig)` and `kill(pid, sig)` target a valid PID/process group.
    unsafe {
        libc::kill(-pid, sig);
        libc::kill(pid, sig);
    }
}

#[cfg(not(unix))]
fn signal_pgid(_pgid: u32, _sig: i32) {}

static DIRECT_CHILD_PIDS: OnceLock<Mutex<HashSet<u32>>> = OnceLock::new();

fn direct_child_pids() -> &'static Mutex<HashSet<u32>> {
    DIRECT_CHILD_PIDS.get_or_init(|| Mutex::new(HashSet::new()))
}

/// Serializes `spawn()` + PID registration against `has_active_direct_children` /
/// `is_direct_child_pid` so the PID 1 `SIGCHLD` reaper cannot observe or reap a fast-exiting
/// direct child before its PID is registered.
fn spawn_and_register_direct_child<T>(
    spawn: impl FnOnce() -> std::io::Result<T>,
    pid_of: impl FnOnce(&T) -> u32,
) -> std::io::Result<(T, u32)> {
    let mut guard = direct_child_pids()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let child = spawn()?;
    let pid = pid_of(&child);
    if pid > 0 {
        guard.insert(pid);
    }
    Ok((child, pid))
}

fn unregister_direct_child(pid: u32) {
    if pid > 0 {
        direct_child_pids()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&pid);
    }
}

pub fn has_active_direct_children() -> bool {
    !direct_child_pids()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .is_empty()
}

pub fn is_direct_child_pid(pid: u32) -> bool {
    direct_child_pids()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains(&pid)
}

#[cfg(target_os = "linux")]
unsafe fn drop_linux_root_privileges_in_pre_exec() -> std::io::Result<()> {
    if libc::geteuid() == 0 {
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if libc::setgroups(0, std::ptr::null()) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if libc::setgid(65534) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if libc::setuid(65534) != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

struct ActivePgidGuard {
    pgid: u32,
    registry: Arc<Mutex<HashSet<u32>>>,
}

impl Drop for ActivePgidGuard {
    fn drop(&mut self) {
        if self.pgid > 0 {
            unregister_direct_child(self.pgid);
            if let Ok(mut guard) = self.registry.lock() {
                guard.remove(&self.pgid);
            }
        }
    }
}

fn spawn_pipe_reader<R>(pipe: Option<R>) -> (Arc<Mutex<Vec<u8>>>, tokio::task::JoinHandle<()>)
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
{
    let buf = Arc::new(Mutex::new(Vec::new()));
    let sink = buf.clone();
    let handle = tokio::spawn(async move {
        let Some(mut pipe) = pipe else { return };
        let mut chunk = [0u8; 8192];
        let mut truncated = false;
        while let Ok(n) = pipe.read(&mut chunk).await {
            if n == 0 {
                break;
            }
            if !truncated {
                let mut guard = sink.lock().unwrap_or_else(|e| e.into_inner());
                let remaining = MAX_PIPE_CAPTURE_BYTES.saturating_sub(guard.len());
                if n <= remaining {
                    guard.extend_from_slice(&chunk[..n]);
                } else {
                    if remaining > 0 {
                        guard.extend_from_slice(&chunk[..remaining]);
                    }
                    guard.extend_from_slice(PIPE_TRUNCATION_MARKER);
                    truncated = true;
                }
            }
        }
    });
    (buf, handle)
}

fn tail_utf8_safe(buf: &Mutex<Vec<u8>>) -> String {
    let buf = buf.lock().unwrap_or_else(|e| e.into_inner());
    let mut start = buf.len().saturating_sub(TIMEOUT_TAIL_BYTES);
    while start < buf.len() && (buf[start] & 0xC0) == 0x80 {
        start += 1;
    }
    String::from_utf8_lossy(&buf[start..]).trim_end().to_string()
}

#[derive(Clone)]
struct GuestRuntimeState {
    cfg: GuestBootConfig,
    bound_proxy_port: u16,
    active_pgids: Arc<Mutex<HashSet<u32>>>,
    shutdown: Arc<Notify>,
}

struct PreparedBgJobLogs {
    out_file: std::fs::File,
    err_file: std::fs::File,
    bg_dir: PathBuf,
    tmp_out_name: String,
    tmp_err_name: String,
    #[cfg(unix)]
    bg_dir_fd: std::os::fd::OwnedFd,
}

impl PreparedBgJobLogs {
    #[cfg(unix)]
    fn open_anchored(home_dir: &Path, tag: &str) -> std::io::Result<Self> {
        use std::ffi::CString;
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        use std::os::unix::ffi::OsStrExt;

        let bg_dir = home_dir.join("bg_jobs");
        let c_home = CString::new(home_dir.as_os_str().as_bytes()).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "home_dest contains interior NUL byte",
            )
        })?;
        // SAFETY: `c_home` is a valid NUL-terminated path string.
        let home_raw = unsafe {
            libc::open(
                c_home.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if home_raw < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `home_raw` is a newly opened valid directory fd.
        let home_fd = unsafe { OwnedFd::from_raw_fd(home_raw) };

        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // SAFETY: `home_fd` is a valid directory fd and `c"bg_jobs"` is a NUL-terminated literal.
        let mut bg_raw = unsafe { libc::openat(home_fd.as_raw_fd(), c"bg_jobs".as_ptr(), flags) };
        if bg_raw < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                // SAFETY: `home_fd` is a valid directory fd and `c"bg_jobs"` is a NUL-terminated literal.
                let mk = unsafe { libc::mkdirat(home_fd.as_raw_fd(), c"bg_jobs".as_ptr(), 0o700) };
                if mk < 0 {
                    let mk_err = std::io::Error::last_os_error();
                    if mk_err.raw_os_error() != Some(libc::EEXIST) {
                        return Err(mk_err);
                    }
                }
                // SAFETY: `home_fd` is a valid directory fd and `c"bg_jobs"` is a NUL-terminated literal.
                bg_raw = unsafe { libc::openat(home_fd.as_raw_fd(), c"bg_jobs".as_ptr(), flags) };
            }
        }
        if bg_raw < 0 {
            let err = std::io::Error::last_os_error();
            if matches!(err.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR)) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("refusing symlink or non-directory at '{}'", bg_dir.display()),
                ));
            }
            return Err(err);
        }
        // SAFETY: `bg_raw` is a newly opened valid directory fd.
        let bg_dir_fd = unsafe { OwnedFd::from_raw_fd(bg_raw) };

        let tmp_out_name = format!("job-{tag}.stdout.log");
        let tmp_err_name = format!("job-{tag}.stderr.log");
        let c_out = CString::new(tmp_out_name.as_bytes()).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid stdout log name")
        })?;
        let c_err = CString::new(tmp_err_name.as_bytes()).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid stderr log name")
        })?;
        let open_flags =
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        let mode: libc::c_uint = 0o600;
        // SAFETY: `bg_dir_fd` is valid, `c_out` is NUL-terminated, and `mode` is `libc::c_uint`.
        let out_raw = unsafe { libc::openat(bg_dir_fd.as_raw_fd(), c_out.as_ptr(), open_flags, mode) };
        if out_raw < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `out_raw` is a newly created valid file descriptor.
        let out_file = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(out_raw) });
        // SAFETY: `bg_dir_fd` is valid, `c_err` is NUL-terminated, and `mode` is `libc::c_uint`.
        let err_raw = unsafe { libc::openat(bg_dir_fd.as_raw_fd(), c_err.as_ptr(), open_flags, mode) };
        if err_raw < 0 {
            let err = std::io::Error::last_os_error();
            // SAFETY: best-effort cleanup of staged stdout temp file inside `bg_dir_fd`.
            unsafe {
                libc::unlinkat(bg_dir_fd.as_raw_fd(), c_out.as_ptr(), 0);
            }
            return Err(err);
        }
        // SAFETY: `err_raw` is a newly created valid file descriptor.
        let err_file = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(err_raw) });

        Ok(Self {
            out_file,
            err_file,
            bg_dir,
            tmp_out_name,
            tmp_err_name,
            bg_dir_fd,
        })
    }

    #[cfg(not(unix))]
    fn open_anchored(home_dir: &Path, tag: &str) -> std::io::Result<Self> {
        let bg_dir = home_dir.join("bg_jobs");
        if let Ok(meta) = std::fs::symlink_metadata(&bg_dir) {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("refusing symlink or non-directory at '{}'", bg_dir.display()),
                ));
            }
        } else {
            std::fs::create_dir_all(&bg_dir)?;
        }
        let tmp_out_name = format!("job-{tag}.stdout.log");
        let tmp_err_name = format!("job-{tag}.stderr.log");
        let out_file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(bg_dir.join(&tmp_out_name))?;
        let err_file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(bg_dir.join(&tmp_err_name))?;
        Ok(Self {
            out_file,
            err_file,
            bg_dir,
            tmp_out_name,
            tmp_err_name,
        })
    }

    #[cfg(unix)]
    fn finalize_for_pid(self, pid: u32) -> (PathBuf, PathBuf, std::os::fd::OwnedFd) {
        use std::ffi::CString;
        use std::os::fd::AsRawFd;

        let dst_out_name = format!("{pid}.stdout.log");
        let dst_err_name = format!("{pid}.stderr.log");
        let pid_out = self.bg_dir.join(&dst_out_name);
        let pid_err = self.bg_dir.join(&dst_err_name);
        for (tmp_name, dst_name) in [
            (&self.tmp_out_name, &dst_out_name),
            (&self.tmp_err_name, &dst_err_name),
        ] {
            if let (Ok(c_tmp), Ok(c_dst)) = (
                CString::new(tmp_name.as_bytes()),
                CString::new(dst_name.as_bytes()),
            ) {
                // SAFETY: `libc::stat` is a C POD struct valid when zero-initialized.
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                // SAFETY: `self.bg_dir_fd` is valid, `c_dst` is NUL-terminated, and `&mut st` is writable.
                let rc = unsafe {
                    libc::fstatat(
                        self.bg_dir_fd.as_raw_fd(),
                        c_dst.as_ptr(),
                        &mut st,
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                };
                let safe_dst = rc != 0 || (st.st_mode & libc::S_IFMT) == libc::S_IFREG;
                if safe_dst {
                    // SAFETY: `self.bg_dir_fd` is valid and both `c_tmp` and `c_dst` are NUL-terminated.
                    let r_rc = unsafe {
                        libc::renameat(
                            self.bg_dir_fd.as_raw_fd(),
                            c_tmp.as_ptr(),
                            self.bg_dir_fd.as_raw_fd(),
                            c_dst.as_ptr(),
                        )
                    };
                    if r_rc == 0 {
                        continue;
                    }
                }
                // SAFETY: best-effort cleanup of temp log inside `self.bg_dir_fd`.
                unsafe {
                    libc::unlinkat(self.bg_dir_fd.as_raw_fd(), c_tmp.as_ptr(), 0);
                }
            }
        }
        (pid_out, pid_err, self.bg_dir_fd)
    }

    #[cfg(not(unix))]
    fn finalize_for_pid(self, pid: u32) -> (PathBuf, PathBuf, PathBuf) {
        let dst_out_name = format!("{pid}.stdout.log");
        let dst_err_name = format!("{pid}.stderr.log");
        let pid_out = self.bg_dir.join(&dst_out_name);
        let pid_err = self.bg_dir.join(&dst_err_name);
        for (tmp_name, dst_path) in [
            (&self.tmp_out_name, &pid_out),
            (&self.tmp_err_name, &pid_err),
        ] {
            let tmp_path = self.bg_dir.join(tmp_name);
            let safe_dst = match std::fs::symlink_metadata(dst_path) {
                Ok(m) => !m.file_type().is_symlink() && m.is_file(),
                Err(_) => true,
            };
            if !safe_dst || std::fs::rename(&tmp_path, dst_path).is_err() {
                let _ = std::fs::remove_file(&tmp_path);
            }
        }
        (pid_out, pid_err, self.bg_dir)
    }

    fn cleanup_tmp(self) {
        #[cfg(unix)]
        {
            use std::ffi::CString;
            use std::os::fd::AsRawFd;
            for tmp_name in [&self.tmp_out_name, &self.tmp_err_name] {
                if let Ok(c_tmp) = CString::new(tmp_name.as_bytes()) {
                    // SAFETY: `self.bg_dir_fd` is valid and `c_tmp` is NUL-terminated.
                    unsafe {
                        libc::unlinkat(self.bg_dir_fd.as_raw_fd(), c_tmp.as_ptr(), 0);
                    }
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = std::fs::remove_file(self.bg_dir.join(&self.tmp_out_name));
            let _ = std::fs::remove_file(self.bg_dir.join(&self.tmp_err_name));
        }
    }
}

#[cfg(unix)]
fn write_bg_exit_anchored(
    bg_dir_fd: &std::os::fd::OwnedFd,
    tag: &str,
    pid: u32,
    exit_code: i32,
) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::io::Write;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    let tmp_name = format!("job-{tag}.{pid}.exit.tmp");
    let dst_name = format!("{pid}.exit");
    let c_tmp = CString::new(tmp_name.as_bytes()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid exit temp name")
    })?;
    let c_dst = CString::new(dst_name.as_bytes()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid exit file name")
    })?;

    let open_flags =
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let mode: libc::c_uint = 0o600;
    // SAFETY: `bg_dir_fd` is valid, `c_tmp` is NUL-terminated, and `mode` is `libc::c_uint`.
    let raw = unsafe { libc::openat(bg_dir_fd.as_raw_fd(), c_tmp.as_ptr(), open_flags, mode) };
    if raw < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `raw` is a newly created valid file descriptor.
    let mut f = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(raw) });
    if let Err(err) = f.write_all(exit_code.to_string().as_bytes()) {
        drop(f);
        // SAFETY: best-effort cleanup of staged exit temp file inside `bg_dir_fd`.
        unsafe {
            libc::unlinkat(bg_dir_fd.as_raw_fd(), c_tmp.as_ptr(), 0);
        }
        return Err(err);
    }
    drop(f);

    // SAFETY: `libc::stat` is a C POD struct valid when zero-initialized.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `bg_dir_fd` is valid, `c_dst` is NUL-terminated, and `&mut st` is writable.
    let stat_rc = unsafe {
        libc::fstatat(
            bg_dir_fd.as_raw_fd(),
            c_dst.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if stat_rc == 0 {
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            // SAFETY: cleanup staged exit temp sibling inside `bg_dir_fd`.
            unsafe {
                libc::unlinkat(bg_dir_fd.as_raw_fd(), c_tmp.as_ptr(), 0);
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "refusing to overwrite symlink or non-regular exit file",
            ));
        }
    } else {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ENOENT) {
            // SAFETY: cleanup staged exit temp sibling inside `bg_dir_fd`.
            unsafe {
                libc::unlinkat(bg_dir_fd.as_raw_fd(), c_tmp.as_ptr(), 0);
            }
            return Err(err);
        }
    }

    // SAFETY: both `c_tmp` and `c_dst` reside inside the anchored `bg_dir_fd`.
    if unsafe {
        libc::renameat(
            bg_dir_fd.as_raw_fd(),
            c_tmp.as_ptr(),
            bg_dir_fd.as_raw_fd(),
            c_dst.as_ptr(),
        )
    } < 0
    {
        let err = std::io::Error::last_os_error();
        // SAFETY: cleanup staged exit temp sibling inside `bg_dir_fd`.
        unsafe {
            libc::unlinkat(bg_dir_fd.as_raw_fd(), c_tmp.as_ptr(), 0);
        }
        return Err(err);
    }
    Ok(())
}

impl GuestRuntimeState {
    fn build_guest_env(
        &self,
        raw_env: BTreeMap<String, String>,
        default_term: Option<&str>,
    ) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        out.insert(
            "PATH".to_string(),
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string(),
        );
        out.insert("HOME".to_string(), self.cfg.home_dest.display().to_string());
        out.insert("TMPDIR".to_string(), "/tmp".to_string());
        out.insert(
            "AOS_WORKSPACE".to_string(),
            self.cfg.ws_dest.display().to_string(),
        );
        out.insert(
            "AOS_ORG_SHARED_RO".to_string(),
            self.cfg.ro_dest.display().to_string(),
        );
        out.insert(
            "AOS_ORG_AGENT_PUB".to_string(),
            self.cfg.pub_dest.display().to_string(),
        );
        if let Some(term) = default_term {
            out.insert("TERM".to_string(), term.to_string());
        }
        if self.bound_proxy_port > 0 {
            let proxy_url = format!("http://127.0.0.1:{}", self.bound_proxy_port);
            out.insert("HTTP_PROXY".to_string(), proxy_url.clone());
            out.insert("HTTPS_PROXY".to_string(), proxy_url.clone());
            out.insert("http_proxy".to_string(), proxy_url.clone());
            out.insert("https_proxy".to_string(), proxy_url);
            out.insert("NO_PROXY".to_string(), "127.0.0.1,localhost".to_string());
            out.insert("no_proxy".to_string(), "127.0.0.1,localhost".to_string());
        }
        for (k, v) in raw_env {
            if is_scrubbed_guest_env_key(&k) {
                continue;
            }
            out.insert(k, v);
        }
        out
    }

    async fn handle_request(&self, req: GuestRpcRequest) -> (GuestRpcResponse, bool) {
        let presented = match &req {
            GuestRpcRequest::Ping { auth_token }
            | GuestRpcRequest::Exec { auth_token, .. }
            | GuestRpcRequest::ExecPty { auth_token, .. }
            | GuestRpcRequest::KillPgid { auth_token, .. }
            | GuestRpcRequest::Shutdown { auth_token } => auth_token.as_str(),
        };
        if !constant_time_eq(presented, &self.cfg.auth_token) {
            return (
                GuestRpcResponse::Error {
                    message: "unauthorized guest RPC token".to_string(),
                },
                false,
            );
        }

        match req {
            GuestRpcRequest::Ping { .. } => (
                GuestRpcResponse::Pong {
                    guest_version: env!("CARGO_PKG_VERSION").to_string(),
                    workspace_mount: self.cfg.ws_dest.display().to_string(),
                    proxy_port: self.bound_proxy_port,
                },
                false,
            ),
            GuestRpcRequest::KillPgid { pgid, signal, .. } => {
                if pgid == 0 || i32::try_from(pgid).is_err() {
                    return (
                        GuestRpcResponse::Error {
                            message: format!("invalid pgid {pgid}: must be in 1..={}", i32::MAX),
                        },
                        false,
                    );
                }
                signal_pgid(pgid, signal);
                (
                    GuestRpcResponse::Ack {
                        ok: true,
                        detail: format!("sent signal {signal} to pgid {pgid}"),
                    },
                    false,
                )
            }
            GuestRpcRequest::Shutdown { .. } => {
                let pgids: Vec<u32> = self
                    .active_pgids
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .iter()
                    .copied()
                    .collect();
                for pgid in pgids {
                    signal_pgid(pgid, libc::SIGKILL);
                }
                (
                    GuestRpcResponse::Ack {
                        ok: true,
                        detail: "guest init shutting down".to_string(),
                    },
                    true,
                )
            }
            GuestRpcRequest::Exec {
                command,
                args,
                cwd,
                env,
                timeout_ms,
                background,
                ..
            } => (
                self.execute_command(command, args, cwd, env, timeout_ms, background)
                    .await,
                false,
            ),
            GuestRpcRequest::ExecPty { .. } => (
                GuestRpcResponse::Error {
                    message: "ExecPty must use streaming RPC entrypoint".to_string(),
                },
                false,
            ),
        }
    }

    async fn execute_command(
        &self,
        command: String,
        args: Vec<String>,
        cwd: Option<String>,
        env: BTreeMap<String, String>,
        timeout_ms: Option<u64>,
        background: bool,
    ) -> GuestRpcResponse {
        if let Err(err) = tokio::fs::create_dir_all(&self.cfg.home_dest).await {
            return GuestRpcResponse::Error {
                message: format!("preparing guest home {}: {err}", self.cfg.home_dest.display()),
            };
        }

        let work_dir = cwd
            .map(PathBuf::from)
            .unwrap_or_else(|| self.cfg.ws_dest.clone());

        let mut cmd = Command::new(&command);
        cmd.args(&args).current_dir(&work_dir).env_clear();
        for (k, v) in self.build_guest_env(env, None) {
            cmd.env(k, v);
        }

        #[cfg(unix)]
        cmd.process_group(0);
        #[cfg(target_os = "linux")]
        // SAFETY: `drop_linux_root_privileges_in_pre_exec` only invokes async-signal-safe syscalls.
        unsafe {
            cmd.pre_exec(|| drop_linux_root_privileges_in_pre_exec());
        }

        if background {
            let tag = uuid::Uuid::new_v4().to_string();
            let bg_logs = match PreparedBgJobLogs::open_anchored(&self.cfg.home_dest, &tag) {
                Ok(logs) => logs,
                Err(err) => {
                    return GuestRpcResponse::Error {
                        message: format!("preparing bg_jobs logs: {err}"),
                    };
                }
            };
            let out_f = match bg_logs.out_file.try_clone() {
                Ok(f) => f,
                Err(err) => {
                    bg_logs.cleanup_tmp();
                    return GuestRpcResponse::Error {
                        message: format!("cloning background stdout log fd: {err}"),
                    };
                }
            };
            let err_f = match bg_logs.err_file.try_clone() {
                Ok(f) => f,
                Err(err) => {
                    bg_logs.cleanup_tmp();
                    return GuestRpcResponse::Error {
                        message: format!("cloning background stderr log fd: {err}"),
                    };
                }
            };
            cmd.stdin(Stdio::null())
                .stdout(Stdio::from(out_f))
                .stderr(Stdio::from(err_f))
                .kill_on_drop(false);
            let (mut child, pid) = match spawn_and_register_direct_child(
                || cmd.spawn(),
                |c| c.id().unwrap_or(0),
            ) {
                Ok(pair) => pair,
                Err(err) => {
                    bg_logs.cleanup_tmp();
                    return GuestRpcResponse::Error {
                        message: format!("spawning '{command}': {err}"),
                    };
                }
            };
            if pid > 0 {
                self.active_pgids
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(pid);
            }
            let (pid_out, pid_err, exit_anchor) = bg_logs.finalize_for_pid(pid);
            let active = self.active_pgids.clone();
            tokio::spawn(async move {
                if let Ok(st) = child.wait().await {
                    let code = st.code().unwrap_or(-1);
                    #[cfg(unix)]
                    let _ = write_bg_exit_anchored(&exit_anchor, &tag, pid, code);
                    #[cfg(not(unix))]
                    {
                        let pid_exit = exit_anchor.join(format!("{pid}.exit"));
                        let safe = match std::fs::symlink_metadata(&pid_exit) {
                            Ok(m) => !m.file_type().is_symlink() && m.is_file(),
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
                            Err(_) => false,
                        };
                        if safe {
                            let _ = tokio::fs::write(&pid_exit, code.to_string()).await;
                        }
                    }
                }
                if pid > 0 {
                    unregister_direct_child(pid);
                    active.lock().unwrap_or_else(|e| e.into_inner()).remove(&pid);
                }
            });
            let info = serde_json::json!({
                "status": "running_in_background",
                "pid": pid,
                "stdout_log": pid_out.display().to_string(),
                "stderr_log": pid_err.display().to_string(),
            })
            .to_string();
            return GuestRpcResponse::ExecResult {
                pid,
                exit_code: None,
                stdout_b64: B64_STD.encode(info.as_bytes()),
                stderr_b64: String::new(),
                duration_ms: 0,
                timed_out: false,
            };
        }

        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let start = Instant::now();
        let (mut child, pid) = match spawn_and_register_direct_child(
            || cmd.spawn(),
            |c| c.id().unwrap_or(0),
        ) {
            Ok(pair) => pair,
            Err(err) => {
                return GuestRpcResponse::Error {
                    message: format!("spawning '{command}': {err}"),
                };
            }
        };
        if pid > 0 {
            self.active_pgids
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(pid);
        }
        let _pgid_guard = ActivePgidGuard {
            pgid: pid,
            registry: self.active_pgids.clone(),
        };
        let (out_buf, mut out_task) = spawn_pipe_reader(child.stdout.take());
        let (err_buf, mut err_task) = spawn_pipe_reader(child.stderr.take());
        let timeout = Duration::from_millis(timeout_ms.unwrap_or(30_000));

        async fn drain(out: &mut tokio::task::JoinHandle<()>, err: &mut tokio::task::JoinHandle<()>) {
            let _ = out.await;
            let _ = err.await;
        }

        match tokio::time::timeout(timeout, child.wait()).await {
            Ok(Ok(status)) => {
                let pipes_held = tokio::time::timeout(
                    PIPE_DRAIN_GRACE,
                    drain(&mut out_task, &mut err_task),
                )
                .await
                .is_err();
                if pipes_held {
                    signal_pgid(pid, libc::SIGKILL);
                    let _ = tokio::time::timeout(
                        Duration::from_millis(500),
                        drain(&mut out_task, &mut err_task),
                    )
                    .await;
                    out_task.abort();
                    err_task.abort();
                }
                let stdout = std::mem::take(&mut *out_buf.lock().unwrap_or_else(|e| e.into_inner()));
                let stderr = std::mem::take(&mut *err_buf.lock().unwrap_or_else(|e| e.into_inner()));
                GuestRpcResponse::ExecResult {
                    pid,
                    exit_code: status.code(),
                    stdout_b64: B64_STD.encode(&stdout),
                    stderr_b64: B64_STD.encode(&stderr),
                    duration_ms: start.elapsed().as_millis() as u64,
                    timed_out: false,
                }
            }
            Ok(Err(err)) => {
                signal_pgid(pid, libc::SIGKILL);
                out_task.abort();
                err_task.abort();
                GuestRpcResponse::Error {
                    message: format!("waiting for '{command}': {err}"),
                }
            }
            Err(_) => {
                signal_pgid(pid, libc::SIGKILL);
                let _ = tokio::time::timeout(
                    Duration::from_millis(200),
                    drain(&mut out_task, &mut err_task),
                )
                .await;
                out_task.abort();
                err_task.abort();
                let mut err_msg = format!(
                    "Command timed out after {}ms (process group {} killed).",
                    timeout.as_millis(),
                    pid
                );
                let out_tail = tail_utf8_safe(&out_buf);
                if !out_tail.is_empty() {
                    err_msg.push_str(&format!("\n--- last stdout ---\n{out_tail}"));
                }
                let err_tail = tail_utf8_safe(&err_buf);
                if !err_tail.is_empty() {
                    err_msg.push_str(&format!("\n--- last stderr ---\n{err_tail}"));
                }
                GuestRpcResponse::ExecResult {
                    pid,
                    exit_code: None,
                    stdout_b64: String::new(),
                    stderr_b64: B64_STD.encode(err_msg.as_bytes()),
                    duration_ms: start.elapsed().as_millis() as u64,
                    timed_out: true,
                }
            }
        }
    }
}

async fn write_json_line<W, T>(wr: &mut W, msg: &T) -> bool
where
    W: tokio::io::AsyncWrite + Unpin,
    T: Serialize,
{
    let Ok(mut raw) = serde_json::to_vec(msg) else {
        return false;
    };
    raw.push(b'\n');
    if wr.write_all(&raw).await.is_err() {
        return false;
    }
    wr.flush().await.is_ok()
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
async fn handle_exec_pty_session<R, W>(
    reader: &mut BufReader<R>,
    wr: &mut W,
    state: &GuestRuntimeState,
    auth_token: String,
    command: String,
    args: Vec<String>,
    cwd: Option<String>,
    env: BTreeMap<String, String>,
    cols: u16,
    rows: u16,
) where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::process::CommandExt;

    if !constant_time_eq(&auth_token, &state.cfg.auth_token) {
        let _ = write_json_line(
            wr,
            &GuestRpcResponse::Error {
                message: "unauthorized guest RPC token".to_string(),
            },
        )
        .await;
        return;
    }
    if let Err(err) = tokio::fs::create_dir_all(&state.cfg.home_dest).await {
        let _ = write_json_line(
            wr,
            &GuestRpcResponse::Error {
                message: format!("preparing guest home {}: {err}", state.cfg.home_dest.display()),
            },
        )
        .await;
        return;
    }

    let mut master_fd: libc::c_int = -1;
    let mut slave_fd: libc::c_int = -1;
    let mut winsize = libc::winsize {
        ws_row: rows.max(1),
        ws_col: cols.max(1),
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    #[allow(clippy::unnecessary_mut_passed)]
    // SAFETY: `&mut master_fd`, `&mut slave_fd`, and `&mut winsize` are valid aligned pointers; NULL name/termios are allowed by `openpty`.
    let openpty_rc = unsafe {
        libc::openpty(
            &mut master_fd,
            &mut slave_fd,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut winsize,
        )
    };
    if openpty_rc != 0 {
        let err = std::io::Error::last_os_error();
        let _ = write_json_line(
            wr,
            &GuestRpcResponse::Error {
                message: format!("allocating guest PTY failed: {err}"),
            },
        )
        .await;
        return;
    }

    set_fd_cloexec(master_fd);
    set_fd_cloexec(slave_fd);

    // SAFETY: `openpty` succeeded and returned newly opened, uniquely owned `master_fd` and `slave_fd`.
    let master_file = unsafe { std::fs::File::from_raw_fd(master_fd) };
    // SAFETY: `slave_fd` is newly opened by `openpty` and owned exclusively here.
    let slave_file = unsafe { std::fs::File::from_raw_fd(slave_fd) };
    let Ok((master_reader_f, master_writer_f)) =
        master_file.try_clone().and_then(|r| Ok((r, master_file.try_clone()?)))
    else {
        let _ = write_json_line(
            wr,
            &GuestRpcResponse::Error {
                message: "cloning guest PTY master fd failed".to_string(),
            },
        )
        .await;
        return;
    };
    drop(master_file);

    let Ok((stdin_f, stdout_f, stderr_f)) = slave_file
        .try_clone()
        .and_then(|i| Ok((i, slave_file.try_clone()?, slave_file.try_clone()?)))
    else {
        let _ = write_json_line(
            wr,
            &GuestRpcResponse::Error {
                message: "cloning guest PTY slave fd failed".to_string(),
            },
        )
        .await;
        return;
    };
    drop(slave_file);

    let work_dir = cwd
        .map(PathBuf::from)
        .unwrap_or_else(|| state.cfg.ws_dest.clone());
    let mut cmd = std::process::Command::new(&command);
    cmd.args(&args)
        .current_dir(&work_dir)
        .env_clear()
        .stdin(Stdio::from(stdin_f))
        .stdout(Stdio::from(stdout_f))
        .stderr(Stdio::from(stderr_f));
    for (k, v) in state.build_guest_env(env, Some("xterm-256color")) {
        cmd.env(k, v);
    }
    // SAFETY: `pre_exec` closure only calls async-signal-safe functions (`setsid`, `ioctl`, `signal`, and privilege-drop syscalls).
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::ioctl(0, libc::TIOCSCTTY as _, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            for sig in [
                libc::SIGCHLD,
                libc::SIGHUP,
                libc::SIGINT,
                libc::SIGQUIT,
                libc::SIGTERM,
                libc::SIGALRM,
            ] {
                libc::signal(sig, libc::SIG_DFL);
            }
            #[cfg(target_os = "linux")]
            drop_linux_root_privileges_in_pre_exec()?;
            Ok(())
        });
    }

    let (mut child, pid) = match spawn_and_register_direct_child(|| cmd.spawn(), |c| c.id()) {
        Ok(pair) => pair,
        Err(err) => {
            let _ = write_json_line(
                wr,
                &GuestRpcResponse::Error {
                    message: format!("spawning PTY command '{command}': {err}"),
                },
            )
            .await;
            return;
        }
    };
    drop(cmd);

    if pid > 0 {
        state
            .active_pgids
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(pid);
    }
    let _pgid_guard = ActivePgidGuard {
        pgid: pid,
        registry: state.active_pgids.clone(),
    };

    if !write_json_line(wr, &GuestRpcResponse::PtyStarted { pid }).await {
        signal_pgid(pid, libc::SIGKILL);
        let _ = tokio::task::spawn_blocking(move || child.wait()).await;
        return;
    }

    enum PtyWriterMsg {
        Stdin(Vec<u8>),
        Resize { cols: u16, rows: u16 },
    }
    let (pty_in_tx, mut pty_in_rx) = tokio::sync::mpsc::channel::<PtyWriterMsg>(64);
    let _in_writer_task = tokio::task::spawn_blocking(move || {
        let mut w = master_writer_f;
        while let Some(msg) = pty_in_rx.blocking_recv() {
            match msg {
                PtyWriterMsg::Stdin(bytes) => {
                    if w.write_all(&bytes).is_err() {
                        break;
                    }
                    let _ = w.flush();
                }
                PtyWriterMsg::Resize { cols, rows } => {
                    let ws = libc::winsize {
                        ws_row: rows.max(1),
                        ws_col: cols.max(1),
                        ws_xpixel: 0,
                        ws_ypixel: 0,
                    };
                    // SAFETY: `w` is an open PTY master fd and `&ws` is a valid `libc::winsize` struct.
                    unsafe {
                        libc::ioctl(w.as_raw_fd(), libc::TIOCSWINSZ as _, &ws);
                    }
                }
            }
        }
    });

    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
    let _out_reader_task = tokio::task::spawn_blocking(move || {
        let mut r = master_reader_f;
        let mut buf = [0u8; 8192];
        loop {
            match r.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if tx.blocking_send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
    });

    let mut wait_handle = tokio::task::spawn_blocking(move || child.wait());
    let mut raw_line = Vec::new();
    loop {
        tokio::select! {
            chunk = rx.recv() => {
                match chunk {
                    Some(bytes) => {
                        let frame = GuestPtyServerFrame::Output {
                            data_b64: B64_STD.encode(&bytes),
                        };
                        if !write_json_line(wr, &frame).await {
                            signal_pgid(pid, libc::SIGHUP);
                            signal_pgid(pid, libc::SIGKILL);
                            break;
                        }
                    }
                    None => {
                        let exit_code = match (&mut wait_handle).await {
                            Ok(Ok(status)) => status.code().unwrap_or(1),
                            _ => 1,
                        };
                        let _ = write_json_line(wr, &GuestPtyServerFrame::Exited { exit_code }).await;
                        return;
                    }
                }
            }
            read_res = read_bounded_line_into(reader, &mut raw_line, MAX_RPC_LINE_BYTES) => {
                match read_res {
                    Ok(0) if raw_line.is_empty() => {
                        signal_pgid(pid, libc::SIGHUP);
                        signal_pgid(pid, libc::SIGKILL);
                        break;
                    }
                    Err(_) => {
                        if raw_line.len() > MAX_RPC_LINE_BYTES {
                            let _ = write_json_line(
                                wr,
                                &GuestPtyServerFrame::Error {
                                    message: "PTY client frame exceeded 8 MiB limit".to_string(),
                                },
                            )
                            .await;
                        }
                        signal_pgid(pid, libc::SIGHUP);
                        signal_pgid(pid, libc::SIGKILL);
                        break;
                    }
                    Ok(n) => {
                        if raw_line.len() > MAX_RPC_LINE_BYTES {
                            let _ = write_json_line(
                                wr,
                                &GuestPtyServerFrame::Error {
                                    message: "PTY client frame exceeded 8 MiB limit".to_string(),
                                },
                            )
                            .await;
                            signal_pgid(pid, libc::SIGHUP);
                            signal_pgid(pid, libc::SIGKILL);
                            break;
                        }
                        let eof_after_line = n == 0;
                        match std::str::from_utf8(&raw_line) {
                            Ok(line_str) => {
                                let trimmed = line_str.trim();
                                if !trimmed.is_empty() {
                                    match serde_json::from_str::<GuestPtyClientFrame>(trimmed) {
                                        Ok(GuestPtyClientFrame::Stdin { data_b64 }) => {
                                            if let Ok(bytes) = B64_STD.decode(data_b64.as_bytes()) {
                                                let _ = pty_in_tx
                                                    .send(PtyWriterMsg::Stdin(bytes))
                                                    .await;
                                            }
                                        }
                                        Ok(GuestPtyClientFrame::Resize { cols, rows }) => {
                                            let _ = pty_in_tx
                                                .send(PtyWriterMsg::Resize { cols, rows })
                                                .await;
                                        }
                                        Ok(GuestPtyClientFrame::Signal { signal }) => {
                                            signal_pgid(pid, signal);
                                        }
                                        Ok(GuestPtyClientFrame::Eof) => {}
                                        Err(err) => {
                                            let _ = write_json_line(
                                                wr,
                                                &GuestPtyServerFrame::Error {
                                                    message: format!("malformed PTY client frame: {err}"),
                                                },
                                            )
                                            .await;
                                        }
                                    }
                                }
                            }
                            Err(err) => {
                                let _ = write_json_line(
                                    wr,
                                    &GuestPtyServerFrame::Error {
                                        message: format!("invalid UTF-8 in PTY client frame: {err}"),
                                    },
                                )
                                .await;
                            }
                        }
                        raw_line.clear();
                        if eof_after_line {
                            signal_pgid(pid, libc::SIGHUP);
                            signal_pgid(pid, libc::SIGKILL);
                            break;
                        }
                    }
                }
            }
        }
    }
    drop(pty_in_tx);
    let _ = wait_handle.await;
}

async fn handle_rpc_stream<S>(stream: S, state: GuestRuntimeState)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (rd, mut wr) = tokio::io::split(stream);
    let mut reader = BufReader::new(rd);
    loop {
        let line = match read_bounded_line(&mut reader, MAX_RPC_LINE_BYTES).await {
            Ok(Some(line)) => line,
            Ok(None) => break,
            Err(err) => {
                let err_resp = GuestRpcResponse::Error {
                    message: format!("{err}"),
                };
                let _ = write_json_line(&mut wr, &err_resp).await;
                break;
            }
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match serde_json::from_str::<GuestRpcRequest>(trimmed) {
            Ok(GuestRpcRequest::ExecPty {
                auth_token,
                command,
                args,
                cwd,
                env,
                cols,
                rows,
            }) => {
                #[cfg(unix)]
                {
                    handle_exec_pty_session(
                        &mut reader,
                        &mut wr,
                        &state,
                        auth_token,
                        command,
                        args,
                        cwd,
                        env,
                        cols,
                        rows,
                    )
                    .await;
                }
                #[cfg(not(unix))]
                {
                    let _ = (auth_token, command, args, cwd, env, cols, rows);
                    let _ = write_json_line(
                        &mut wr,
                        &GuestRpcResponse::Error {
                            message: "ExecPty is only supported on Unix guests".to_string(),
                        },
                    )
                    .await;
                }
                break;
            }
            Ok(req) => {
                let (resp, should_shutdown) = state.handle_request(req).await;
                if !write_json_line(&mut wr, &resp).await {
                    break;
                }
                if should_shutdown {
                    state.shutdown.notify_waiters();
                    break;
                }
            }
            Err(err) => {
                let resp = GuestRpcResponse::Error {
                    message: format!("malformed guest RPC JSON: {err}"),
                };
                if !write_json_line(&mut wr, &resp).await {
                    break;
                }
            }
        }
    }
}

/// Starts the guest daemon over Unix domain sockets (used on macOS `vfkit`/`krunkit` where virtio-vsock
/// maps guest ports onto host Unix domain sockets, and in local integration harnesses).
pub async fn serve_guest_unix(
    exec_sock: &Path,
    egress_target_sock: Option<PathBuf>,
    proxy_bind_addr: &str,
    cfg: GuestBootConfig,
) -> anyhow::Result<(std::net::SocketAddr, tokio::task::JoinHandle<()>)> {
    if let Some(parent) = exec_sock.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let _ = std::fs::remove_file(exec_sock);
    let exec_listener = UnixListener::bind(exec_sock)
        .with_context(|| format!("binding guest RPC unix socket {}", exec_sock.display()))?;

    let mut proxy_handle = None;
    let bound_proxy_addr = if let (Some(target_sock), Some(bridge_tok)) =
        (egress_target_sock, cfg.bridge_token.clone())
    {
        let tcp_listener = TcpListener::bind(proxy_bind_addr)
            .await
            .with_context(|| format!("binding guest egress listener {proxy_bind_addr}"))?;
        let local_addr = tcp_listener.local_addr()?;
        let proxy_sem = Arc::new(Semaphore::new(MAX_GUEST_ACCEPT_CONNS));
        proxy_handle = Some(tokio::spawn(async move {
            loop {
                let Ok(permit) = proxy_sem.clone().acquire_owned().await else {
                    break;
                };
                let (mut tcp, _) = match tcp_listener.accept().await {
                    Ok(v) => v,
                    Err(err) => {
                        drop(permit);
                        if should_continue_after_accept_error(&err).await {
                            continue;
                        }
                        break;
                    }
                };
                let target = target_sock.clone();
                let tok = bridge_tok.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Ok(mut unix) = UnixStream::connect(&target).await {
                        if unix.write_all(tok.as_bytes()).await.is_ok() {
                            let _ = tokio::io::copy_bidirectional(&mut tcp, &mut unix).await;
                        }
                    }
                });
            }
        }));
        local_addr
    } else {
        std::net::SocketAddr::from(([127, 0, 0, 1], 0))
    };

    let shutdown = Arc::new(Notify::new());
    let state = GuestRuntimeState {
        cfg,
        bound_proxy_port: bound_proxy_addr.port(),
        active_pgids: Arc::new(Mutex::new(HashSet::new())),
        shutdown: shutdown.clone(),
    };

    let rpc_sem = Arc::new(Semaphore::new(MAX_GUEST_ACCEPT_CONNS));
    let handle = tokio::spawn(async move {
        let _proxy_keep = proxy_handle;
        loop {
            let permit = tokio::select! {
                _ = shutdown.notified() => break,
                p = rpc_sem.clone().acquire_owned() => match p {
                    Ok(p) => p,
                    Err(_) => break,
                }
            };
            tokio::select! {
                _ = shutdown.notified() => break,
                accepted = exec_listener.accept() => {
                    match accepted {
                        Ok((stream, _)) => {
                            let st = state.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                handle_rpc_stream(stream, st).await;
                            });
                        }
                        Err(err) => {
                            drop(permit);
                            if should_continue_after_accept_error(&err).await {
                                continue;
                            }
                            break;
                        }
                    }
                }
            }
        }
        if let Some(h) = _proxy_keep {
            h.abort();
        }
    });

    Ok((bound_proxy_addr, handle))
}

#[cfg(target_os = "linux")]
fn mount_ignore_ebusy(
    source: &str,
    target: &Path,
    fstype: &str,
    flags: libc::c_ulong,
) -> anyhow::Result<()> {
    use std::ffi::CString;

    std::fs::create_dir_all(target)
        .with_context(|| format!("creating mountpoint {}", target.display()))?;
    let c_src = CString::new(source)?;
    let c_tgt = CString::new(target.to_string_lossy().as_bytes())?;
    let c_fs = CString::new(fstype)?;
    // SAFETY: `c_src`, `c_tgt`, and `c_fs` are valid NUL-terminated strings; NULL mount data is valid.
    let rc = unsafe {
        libc::mount(
            c_src.as_ptr(),
            c_tgt.as_ptr(),
            c_fs.as_ptr(),
            flags,
            std::ptr::null(),
        )
    };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EBUSY) {
            anyhow::bail!(
                "mount({source} -> {}, {fstype}) failed: {err}",
                target.display()
            );
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn load_kernel_modules_early() {
    use std::os::fd::AsRawFd;

    let mod_dir = Path::new("/lib/aegis-modules");
    if let Ok(entries) = std::fs::read_dir(mod_dir) {
        let mut ko_paths: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("ko"))
            .collect();
        ko_paths.sort();
        for path in ko_paths {
            if let Ok(file) = std::fs::File::open(&path) {
                // SAFETY: `file` is an open `.ko` fd and `c""` is a static NUL-terminated string.
                let rc = unsafe {
                    libc::syscall(
                        libc::SYS_finit_module,
                        file.as_raw_fd() as libc::c_long,
                        c"".as_ptr(),
                        0 as libc::c_int,
                    )
                };
                if rc != 0 {
                    let err = std::io::Error::last_os_error();
                    if !matches!(
                        err.raw_os_error(),
                        Some(libc::EEXIST | libc::EBUSY | libc::EINVAL | libc::ENODEV)
                    ) {
                        eprintln!(
                            "aegis-guest-init: finit_module {} warning: {err}",
                            path.display()
                        );
                    }
                }
            }
        }
    }

    if Path::new("/lib/modules").is_dir() && Path::new("/sbin/modprobe").is_file() {
        for m in [
            "virtio_pci",
            "virtio_mmio",
            "virtio_rng",
            "fuse",
            "virtiofs",
            "vsock",
            "vmw_vsock_virtio_transport",
        ] {
            let _ = std::process::Command::new("/sbin/modprobe")
                .args(["-q", m])
                .status();
        }
    }
}

/// Performs early PID-1 Linux init before `/proc/cmdline` or `virtio-fs` mounts:
/// mounts virtual filesystems (`/proc`, `/sys`, `/dev`, `/dev/pts`, `/dev/shm`, `/tmp`, `/run`),
/// loads bundled virtio/vsock/virtiofs kernel modules, and brings up `lo`.
#[cfg(target_os = "linux")]
pub fn bootstrap_linux_early() -> anyhow::Result<()> {
    mount_ignore_ebusy("proc", Path::new("/proc"), "proc", 0)?;
    mount_ignore_ebusy("sysfs", Path::new("/sys"), "sysfs", 0)?;
    mount_ignore_ebusy("devtmpfs", Path::new("/dev"), "devtmpfs", 0)?;
    mount_ignore_ebusy("devpts", Path::new("/dev/pts"), "devpts", 0)?;
    mount_ignore_ebusy("tmpfs", Path::new("/dev/shm"), "tmpfs", 0)?;
    mount_ignore_ebusy("tmpfs", Path::new("/tmp"), "tmpfs", 0)?;
    mount_ignore_ebusy("tmpfs", Path::new("/run"), "tmpfs", 0)?;

    load_kernel_modules_early();
    bring_up_loopback()?;
    Ok(())
}

/// Mounts the 4 host `virtio-fs` shares into the guest filesystem tree.
#[cfg(target_os = "linux")]
pub fn mount_linux_virtiofs_shares(cfg: &GuestBootConfig) -> anyhow::Result<()> {
    let rw_flags = libc::MS_NODEV | libc::MS_NOSUID;
    let ro_flags = libc::MS_RDONLY | rw_flags;
    mount_ignore_ebusy("aegis_ws", &cfg.ws_dest, "virtiofs", rw_flags)?;
    mount_ignore_ebusy("aegis_home", &cfg.home_dest, "virtiofs", rw_flags)?;
    mount_ignore_ebusy("aegis_ro", &cfg.ro_dest, "virtiofs", ro_flags)?;
    mount_ignore_ebusy("aegis_pub", &cfg.pub_dest, "virtiofs", rw_flags)?;
    if let Some(ref host_ro) = cfg.host_ro_dest {
        mount_ignore_ebusy("aegis_host_ro", host_ro, "virtiofs", ro_flags)?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn bootstrap_linux_pid1(cfg: &GuestBootConfig) -> anyhow::Result<()> {
    bootstrap_linux_early()?;
    mount_linux_virtiofs_shares(cfg)?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn bring_up_loopback() -> anyhow::Result<()> {
    // SAFETY: `socket(AF_INET, SOCK_DGRAM, 0)` has no pointer arguments.
    let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if sock < 0 {
        anyhow::bail!(
            "creating AF_INET socket for loopback setup failed: {}",
            std::io::Error::last_os_error()
        );
    }
    // SAFETY: `libc::ifreq` is a C union/POD struct valid when zero-initialized.
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    ifr.ifr_name[0] = b'l' as libc::c_char;
    ifr.ifr_name[1] = b'o' as libc::c_char;
    // SAFETY: `sock` is an open socket fd and `&mut ifr` is a valid `libc::ifreq` buffer.
    let rc_get = unsafe { libc::ioctl(sock, 0x8913 as _, &mut ifr) }; // SIOCGIFFLAGS
    if rc_get == 0 {
        // SAFETY: `SIOCGIFFLAGS` initialized the `ifru_flags` union field on success.
        unsafe {
            ifr.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
        }
        // SAFETY: `sock` is an open socket fd and `&mut ifr` holds the updated flags.
        let rc_set = unsafe { libc::ioctl(sock, 0x8914 as _, &mut ifr) }; // SIOCSIFFLAGS
        if rc_set != 0 {
            let err = std::io::Error::last_os_error();
            // SAFETY: `sock` is an open file descriptor owned exclusively by this function.
            unsafe { libc::close(sock) };
            anyhow::bail!("bringing up loopback interface `lo` failed: {err}");
        }
    }
    // SAFETY: `sock` is an open file descriptor owned exclusively by this function.
    unsafe { libc::close(sock) };
    Ok(())
}

#[cfg(target_os = "linux")]
mod vsock_io {
    use super::*;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::pin::Pin;
    use std::task::{Context as TaskContext, Poll};
    use tokio::io::unix::AsyncFd;

    pub struct VsockStream {
        inner: AsyncFd<OwnedFd>,
    }

    impl VsockStream {
        pub fn from_nonblocking_fd(fd: OwnedFd) -> io::Result<Self> {
            #[allow(deprecated)]
            let inner = AsyncFd::new(fd)?;
            Ok(Self { inner })
        }

        pub async fn connect_host(port: u32) -> io::Result<Self> {
            // SAFETY: `socket(AF_VSOCK, ...)` takes only integer flags.
            let raw = unsafe {
                libc::socket(
                    libc::AF_VSOCK,
                    libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                    0,
                )
            };
            if raw < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `raw` is a newly created valid socket descriptor.
            let fd = unsafe { OwnedFd::from_raw_fd(raw) };
            // SAFETY: `libc::sockaddr_vm` is a C POD struct valid when zero-initialized.
            let mut addr: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
            addr.svm_family = libc::AF_VSOCK as libc::sa_family_t;
            addr.svm_cid = VMADDR_CID_HOST;
            addr.svm_port = port;
            // SAFETY: `fd` is a valid socket fd and `&addr` points to `size_of::<sockaddr_vm>()` bytes.
            let rc = unsafe {
                libc::connect(
                    fd.as_raw_fd(),
                    (&addr as *const libc::sockaddr_vm).cast::<libc::sockaddr>(),
                    std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
                )
            };
            let in_progress = if rc != 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::EINPROGRESS) {
                    return Err(err);
                }
                true
            } else {
                false
            };
            let stream = Self::from_nonblocking_fd(fd)?;
            if in_progress {
                let _guard = stream.inner.writable().await?;
                // Do not call `clear_ready()` after connect completes: edge-triggered epoll
                // will not re-emit EPOLLOUT unless a subsequent write hits EWOULDBLOCK.
                let mut so_err: libc::c_int = 0;
                let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
                // SAFETY: `stream.inner` is a valid socket fd and `so_err`/`len` match `c_int`.
                let g_rc = unsafe {
                    libc::getsockopt(
                        stream.inner.as_raw_fd(),
                        libc::SOL_SOCKET,
                        libc::SO_ERROR,
                        (&mut so_err as *mut libc::c_int).cast(),
                        &mut len,
                    )
                };
                if g_rc != 0 {
                    return Err(io::Error::last_os_error());
                }
                if so_err != 0 {
                    return Err(io::Error::from_raw_os_error(so_err));
                }
            }
            Ok(stream)
        }
    }

    impl tokio::io::AsyncRead for VsockStream {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            loop {
                let mut guard = match self.inner.poll_read_ready(cx) {
                    Poll::Ready(Ok(g)) => g,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                };
                let dst = buf.initialize_unfilled();
                // SAFETY: `self.inner` is an open socket fd and `dst` is a valid mutable slice of `dst.len()` bytes.
                let res = unsafe {
                    libc::read(
                        self.inner.as_raw_fd(),
                        dst.as_mut_ptr().cast(),
                        dst.len(),
                    )
                };
                if res >= 0 {
                    buf.advance(res as usize);
                    return Poll::Ready(Ok(()));
                }
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock {
                    guard.clear_ready();
                    continue;
                }
                return Poll::Ready(Err(err));
            }
        }
    }

    impl tokio::io::AsyncWrite for VsockStream {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            loop {
                let mut guard = match self.inner.poll_write_ready(cx) {
                    Poll::Ready(Ok(g)) => g,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                };
                // SAFETY: `self.inner` is an open socket fd and `buf` is a valid readable slice of `buf.len()` bytes.
                let res = unsafe {
                    libc::write(self.inner.as_raw_fd(), buf.as_ptr().cast(), buf.len())
                };
                if res >= 0 {
                    return Poll::Ready(Ok(res as usize));
                }
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock {
                    guard.clear_ready();
                    continue;
                }
                return Poll::Ready(Err(err));
            }
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            // SAFETY: `self.inner` is an open socket fd valid for `shutdown`.
            let rc = unsafe { libc::shutdown(self.inner.as_raw_fd(), libc::SHUT_WR) };
            if rc != 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::ENOTCONN) {
                    return Poll::Ready(Err(err));
                }
            }
            Poll::Ready(Ok(()))
        }
    }

    pub struct VsockListener {
        inner: AsyncFd<OwnedFd>,
    }

    impl VsockListener {
        pub fn bind_any(port: u32) -> io::Result<Self> {
            // SAFETY: `socket(AF_VSOCK, ...)` takes only integer flags.
            let raw = unsafe {
                libc::socket(
                    libc::AF_VSOCK,
                    libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                    0,
                )
            };
            if raw < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `raw` is a newly created valid socket descriptor.
            let fd = unsafe { OwnedFd::from_raw_fd(raw) };
            // SAFETY: `libc::sockaddr_vm` is a C POD struct valid when zero-initialized.
            let mut addr: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
            addr.svm_family = libc::AF_VSOCK as libc::sa_family_t;
            addr.svm_cid = libc::VMADDR_CID_ANY;
            addr.svm_port = port;
            // SAFETY: `fd` is a valid socket fd and `&addr` points to `size_of::<sockaddr_vm>()` bytes.
            let rc = unsafe {
                libc::bind(
                    fd.as_raw_fd(),
                    (&addr as *const libc::sockaddr_vm).cast::<libc::sockaddr>(),
                    std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
                )
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `fd` is a valid bound socket descriptor.
            let l_rc = unsafe { libc::listen(fd.as_raw_fd(), 64) };
            if l_rc != 0 {
                return Err(io::Error::last_os_error());
            }
            #[allow(deprecated)]
            let inner = AsyncFd::new(fd)?;
            Ok(Self { inner })
        }

        pub async fn accept(&self) -> io::Result<VsockStream> {
            loop {
                let mut guard = self.inner.readable().await?;
                // SAFETY: `libc::sockaddr_vm` is a C POD struct valid when zero-initialized.
                let mut peer: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
                let mut peer_len = std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t;
                // SAFETY: `self.inner` is a listening socket fd and `peer`/`peer_len` match `sockaddr_vm`.
                let conn_raw = unsafe {
                    libc::accept4(
                        self.inner.as_raw_fd(),
                        (&mut peer as *mut libc::sockaddr_vm).cast::<libc::sockaddr>(),
                        &mut peer_len,
                        libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                    )
                };
                if conn_raw >= 0 {
                    // SAFETY: `conn_raw` is a newly accepted valid socket descriptor.
                    let fd = unsafe { OwnedFd::from_raw_fd(conn_raw) };
                    if peer.svm_family != libc::AF_VSOCK as libc::sa_family_t
                        || peer.svm_cid != VMADDR_CID_HOST
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!(
                                "rejected vsock connection from non-host CID {}",
                                peer.svm_cid
                            ),
                        ));
                    }
                    return VsockStream::from_nonblocking_fd(fd);
                }
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock {
                    guard.clear_ready();
                    continue;
                }
                return Err(err);
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub async fn serve_guest_vsock(cfg: GuestBootConfig) -> anyhow::Result<()> {
    let listener = vsock_io::VsockListener::bind_any(GUEST_CONTROL_VSOCK_PORT)
        .context("binding AF_VSOCK control port 10700")?;

    let mut proxy_handle = None;
    let bound_port = if let Some(ref bt) = cfg.bridge_token {
        let tcp_listener = TcpListener::bind(("127.0.0.1", cfg.proxy_port))
            .await
            .with_context(|| format!("binding guest TCP proxy 127.0.0.1:{}", cfg.proxy_port))?;
        let local_port = tcp_listener.local_addr()?.port();
        let tok = bt.clone();
        let proxy_sem = Arc::new(Semaphore::new(MAX_GUEST_ACCEPT_CONNS));
        proxy_handle = Some(tokio::spawn(async move {
            loop {
                let Ok(permit) = proxy_sem.clone().acquire_owned().await else {
                    break;
                };
                let (mut tcp, _) = match tcp_listener.accept().await {
                    Ok(v) => v,
                    Err(err) => {
                        drop(permit);
                        if should_continue_after_accept_error(&err).await {
                            continue;
                        }
                        break;
                    }
                };
                let tok = tok.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Ok(mut vsock) =
                        vsock_io::VsockStream::connect_host(GUEST_EGRESS_VSOCK_PORT).await
                    {
                        if vsock.write_all(tok.as_bytes()).await.is_ok() {
                            let _ = tokio::io::copy_bidirectional(&mut tcp, &mut vsock).await;
                        }
                    }
                });
            }
        }));
        local_port
    } else {
        0
    };

    let shutdown = Arc::new(Notify::new());
    let state = GuestRuntimeState {
        cfg,
        bound_proxy_port: bound_port,
        active_pgids: Arc::new(Mutex::new(HashSet::new())),
        shutdown: shutdown.clone(),
    };

    let rpc_sem = Arc::new(Semaphore::new(MAX_GUEST_ACCEPT_CONNS));
    loop {
        let permit = tokio::select! {
            _ = shutdown.notified() => break,
            p = rpc_sem.clone().acquire_owned() => match p {
                Ok(p) => p,
                Err(_) => break,
            }
        };
        tokio::select! {
            _ = shutdown.notified() => break,
            accepted = listener.accept() => {
                match accepted {
                    Ok(stream) => {
                        let st = state.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            handle_rpc_stream(stream, st).await;
                        });
                    }
                    Err(err) => {
                        drop(permit);
                        if err.kind() == std::io::ErrorKind::PermissionDenied
                            || should_continue_after_accept_error(&err).await
                        {
                            continue;
                        }
                        break;
                    }
                }
            }
        }
    }
    if let Some(h) = proxy_handle {
        h.abort();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UnixStream;

    #[test]
    fn kernel_cmdline_roundtrips_spaces_and_unicode_paths() {
        let cfg = GuestBootConfig {
            ws_dest: PathBuf::from("/Users/Alice Bob/workspace/项目 one"),
            home_dest: PathBuf::from("/Users/Alice Bob/.aegis/ses 1/agent_home"),
            ro_dest: PathBuf::from("/org/shared/ro"),
            pub_dest: PathBuf::from("/org/shared/pub/agent-1"),
            host_ro_dest: Some(PathBuf::from("/host/source dir")),
            auth_token: "tok_abc123".to_string(),
            bridge_token: Some("0123456789abcdef0123456789abcdef".to_string()),
            proxy_port: 18080,
        };
        let encoded = format!("console=hvc0 quiet {}", cfg.to_kernel_cmdline_args());
        let parsed = GuestBootConfig::from_kernel_cmdline(&encoded).unwrap();
        assert_eq!(parsed, cfg);
    }

    async fn roundtrip_rpc(
        sock: &Path,
        req: &GuestRpcRequest,
    ) -> anyhow::Result<GuestRpcResponse> {
        let stream = UnixStream::connect(sock).await?;
        let (rd, mut wr) = tokio::io::split(stream);
        let mut line = serde_json::to_vec(req)?;
        line.push(b'\n');
        wr.write_all(&line).await?;
        wr.flush().await?;
        let mut reader = BufReader::new(rd);
        let mut resp_line = String::new();
        reader.read_line(&mut resp_line).await?;
        Ok(serde_json::from_str(resp_line.trim())?)
    }

    #[tokio::test]
    async fn unix_guest_rpc_auth_exec_timeout_and_egress_relay() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        let home = tmp.path().join("home");
        let ro = tmp.path().join("ro");
        let pub_dir = tmp.path().join("pub");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&ro).unwrap();
        std::fs::create_dir_all(&pub_dir).unwrap();

        let exec_sock = tmp.path().join("guest_exec.sock");
        let egress_sock = tmp.path().join("host_egress.sock");
        let bridge_token = "0123456789abcdef0123456789abcdef".to_string();

        // Mock host egress server that checks 32-byte token then echoes upper-cased bytes.
        let egress_listener = UnixListener::bind(&egress_sock).unwrap();
        let expected_tok = bridge_token.clone();
        let egress_srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = egress_listener.accept().await {
                let exp = expected_tok.clone();
                tokio::spawn(async move {
                    let mut presented = vec![0u8; 32];
                    if s.read_exact(&mut presented).await.is_ok() && presented == exp.as_bytes() {
                        let _ = s.write_all(b"BRIDGE_OK\n").await;
                    }
                });
            }
        });

        let cfg = GuestBootConfig {
            ws_dest: ws.clone(),
            home_dest: home.clone(),
            ro_dest: ro,
            pub_dest: pub_dir,
            host_ro_dest: None,
            auth_token: "secret-rpc-token".to_string(),
            bridge_token: Some(bridge_token),
            proxy_port: 0,
        };
        let (proxy_addr, guest_handle) =
            serve_guest_unix(&exec_sock, Some(egress_sock), "127.0.0.1:0", cfg)
                .await
                .unwrap();

        // 1. Unauthorized token must be rejected.
        let bad = roundtrip_rpc(
            &exec_sock,
            &GuestRpcRequest::Ping {
                auth_token: "wrong-token".to_string(),
            },
        )
        .await
        .unwrap();
        assert!(matches!(bad, GuestRpcResponse::Error { .. }));

        // 2. Valid Ping returns bound proxy_port & workspace path.
        let pong = roundtrip_rpc(
            &exec_sock,
            &GuestRpcRequest::Ping {
                auth_token: "secret-rpc-token".to_string(),
            },
        )
        .await
        .unwrap();
        match pong {
            GuestRpcResponse::Pong {
                workspace_mount,
                proxy_port,
                ..
            } => {
                assert_eq!(workspace_mount, ws.display().to_string());
                assert_eq!(proxy_port, proxy_addr.port());
            }
            other => panic!("expected Pong, got {other:?}"),
        }

        // 3. Exec scrubs LD_PRELOAD/DYLD_INSERT_LIBRARIES/AOS_ADMIN_SECRET and exposes HTTP_PROXY.
        let mut env = BTreeMap::new();
        env.insert("LD_PRELOAD".to_string(), "/evil.so".to_string());
        env.insert("DYLD_INSERT_LIBRARIES".to_string(), "/evil.dylib".to_string());
        env.insert("AOS_ADMIN_SECRET".to_string(), "topsecret".to_string());
        env.insert("CUSTOM_OK".to_string(), "yes".to_string());
        let exec_res = roundtrip_rpc(
            &exec_sock,
            &GuestRpcRequest::Exec {
                auth_token: "secret-rpc-token".to_string(),
                command: "sh".to_string(),
                args: vec![
                    "-c".to_string(),
                    "printf '%s|%s|%s|%s|%s' \"$HTTP_PROXY\" \"$CUSTOM_OK\" \"${LD_PRELOAD:-}\" \"${DYLD_INSERT_LIBRARIES:-}\" \"${AOS_ADMIN_SECRET:-}\""
                        .to_string(),
                ],
                cwd: None,
                env,
                timeout_ms: Some(5000),
                background: false,
            },
        )
        .await
        .unwrap();
        match exec_res {
            GuestRpcResponse::ExecResult {
                exit_code,
                stdout_b64,
                timed_out,
                ..
            } => {
                assert_eq!(exit_code, Some(0));
                assert!(!timed_out);
                let out = String::from_utf8(B64_STD.decode(stdout_b64).unwrap()).unwrap();
                assert_eq!(out, format!("http://127.0.0.1:{}|yes|||", proxy_addr.port()));
            }
            other => panic!("expected ExecResult, got {other:?}"),
        }

        // 4. Local TCP proxy relays through egress unix socket with bridge_token.
        let mut tcp = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        let mut buf = [0u8; 32];
        let n = tcp.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"BRIDGE_OK\n");

        // 5. Timeout kills sleeping process group cleanly.
        let timeout_res = roundtrip_rpc(
            &exec_sock,
            &GuestRpcRequest::Exec {
                auth_token: "secret-rpc-token".to_string(),
                command: "sh".to_string(),
                args: vec!["-c".to_string(), "sleep 5".to_string()],
                cwd: None,
                env: BTreeMap::new(),
                timeout_ms: Some(150),
                background: false,
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            timeout_res,
            GuestRpcResponse::ExecResult { timed_out: true, .. }
        ));

        // 6. Shutdown exits daemon cleanly.
        let sd = roundtrip_rpc(
            &exec_sock,
            &GuestRpcRequest::Shutdown {
                auth_token: "secret-rpc-token".to_string(),
            },
        )
        .await
        .unwrap();
        assert!(matches!(sd, GuestRpcResponse::Ack { ok: true, .. }));
        let _ = tokio::time::timeout(Duration::from_secs(2), guest_handle).await;
        egress_srv.abort();
    }

    #[tokio::test]
    async fn unix_guest_pty_interactive_echo_resize_and_exit() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        let home = tmp.path().join("home");
        let ro = tmp.path().join("ro");
        let pub_dir = tmp.path().join("pub");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&ro).unwrap();
        std::fs::create_dir_all(&pub_dir).unwrap();

        let exec_sock = tmp.path().join("guest_pty.sock");
        let cfg = GuestBootConfig {
            ws_dest: ws.clone(),
            home_dest: home,
            ro_dest: ro,
            pub_dest: pub_dir,
            host_ro_dest: None,
            auth_token: "pty-secret".to_string(),
            bridge_token: None,
            proxy_port: 0,
        };
        let (_proxy_addr, guest_handle) =
            serve_guest_unix(&exec_sock, None, "127.0.0.1:0", cfg)
                .await
                .unwrap();

        let stream = UnixStream::connect(&exec_sock).await.unwrap();
        let (rd, mut wr) = tokio::io::split(stream);
        let mut reader = BufReader::new(rd);

        let py_script = concat!(
            "import sys, fcntl, termios, struct; ",
            "sys.stdout.write('READY\\n'); sys.stdout.flush(); ",
            "line = sys.stdin.readline().strip(); ",
            "s = fcntl.ioctl(sys.stdout.fileno(), termios.TIOCGWINSZ, b'\\x00'*8); ",
            "r, c, _, _ = struct.unpack('HHHH', s); ",
            "print(f'ECHO={line}|SZ={r}x{c}', flush=True)"
        );
        let start_req = GuestRpcRequest::ExecPty {
            auth_token: "pty-secret".to_string(),
            command: "python3".to_string(),
            args: vec!["-u".to_string(), "-c".to_string(), py_script.to_string()],
            cwd: Some(ws.display().to_string()),
            env: BTreeMap::new(),
            cols: 80,
            rows: 24,
        };
        let mut start_line = serde_json::to_vec(&start_req).unwrap();
        start_line.push(b'\n');
        wr.write_all(&start_line).await.unwrap();
        wr.flush().await.unwrap();

        let mut resp_line = String::new();
        reader.read_line(&mut resp_line).await.unwrap();
        let started: GuestRpcResponse = serde_json::from_str(resp_line.trim()).unwrap();
        assert!(matches!(started, GuestRpcResponse::PtyStarted { pid } if pid > 0));

        // Wait until READY marker appears on PTY output so python3 has started and waits on stdin.
        let mut collected = String::new();
        let mut exited_code = None;
        while !collected.contains("READY") {
            resp_line.clear();
            let n = reader.read_line(&mut resp_line).await.unwrap();
            assert!(n > 0);
            match serde_json::from_str::<GuestPtyServerFrame>(resp_line.trim()).unwrap() {
                GuestPtyServerFrame::Output { data_b64 } => {
                    let bytes = B64_STD.decode(data_b64).unwrap();
                    collected.push_str(&String::from_utf8_lossy(&bytes));
                }
                GuestPtyServerFrame::Exited { exit_code } => {
                    exited_code = Some(exit_code);
                    break;
                }
                GuestPtyServerFrame::Error { message } => panic!("unexpected PTY error: {message}"),
            }
        }
        assert!(exited_code.is_none(), "child exited before resize: {collected}");

        // Send Resize (132x43) and Stdin line.
        let resize = GuestPtyClientFrame::Resize {
            cols: 132,
            rows: 43,
        };
        let mut f1 = serde_json::to_vec(&resize).unwrap();
        f1.push(b'\n');
        wr.write_all(&f1).await.unwrap();
        let stdin_frame = GuestPtyClientFrame::Stdin {
            data_b64: B64_STD.encode(b"ping-pty\n"),
        };
        let mut f2 = serde_json::to_vec(&stdin_frame).unwrap();
        f2.push(b'\n');
        wr.write_all(&f2).await.unwrap();
        wr.flush().await.unwrap();

        loop {
            resp_line.clear();
            let n = reader.read_line(&mut resp_line).await.unwrap();
            if n == 0 {
                break;
            }
            match serde_json::from_str::<GuestPtyServerFrame>(resp_line.trim()).unwrap() {
                GuestPtyServerFrame::Output { data_b64 } => {
                    let bytes = B64_STD.decode(data_b64).unwrap();
                    collected.push_str(&String::from_utf8_lossy(&bytes));
                }
                GuestPtyServerFrame::Exited { exit_code } => {
                    exited_code = Some(exit_code);
                    break;
                }
                GuestPtyServerFrame::Error { message } => panic!("unexpected PTY error: {message}"),
            }
        }

        assert_eq!(exited_code, Some(0));
        assert!(
            collected.contains("ECHO=ping-pty|SZ=43x132"),
            "unexpected PTY transcript: {collected:?}"
        );

        let _ = roundtrip_rpc(
            &exec_sock,
            &GuestRpcRequest::Shutdown {
                auth_token: "pty-secret".to_string(),
            },
        )
        .await;
        let _ = tokio::time::timeout(Duration::from_secs(2), guest_handle).await;
    }

    #[tokio::test]
    async fn kill_pgid_rejects_zero_and_overflow_and_read_bounded_line_caps_memory() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        let home = tmp.path().join("home");
        let ro = tmp.path().join("ro");
        let pub_dir = tmp.path().join("pub");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&ro).unwrap();
        std::fs::create_dir_all(&pub_dir).unwrap();

        let exec_sock = tmp.path().join("guard.sock");
        let cfg = GuestBootConfig {
            ws_dest: ws,
            home_dest: home,
            ro_dest: ro,
            pub_dest: pub_dir,
            host_ro_dest: None,
            auth_token: "guard-tok".to_string(),
            bridge_token: None,
            proxy_port: 0,
        };
        let (_addr, guest_handle) =
            serve_guest_unix(&exec_sock, None, "127.0.0.1:0", cfg)
                .await
                .unwrap();

        // u32::MAX (would wrap to -1 in i32) and 0 must be rejected and never call kill(-1, ...).
        for bad_pgid in [0u32, (i32::MAX as u32) + 1, u32::MAX] {
            signal_pgid(bad_pgid, libc::SIGKILL);
            let resp = roundtrip_rpc(
                &exec_sock,
                &GuestRpcRequest::KillPgid {
                    auth_token: "guard-tok".to_string(),
                    pgid: bad_pgid,
                    signal: libc::SIGTERM,
                },
            )
            .await
            .unwrap();
            assert!(
                matches!(resp, GuestRpcResponse::Error { ref message } if message.contains("invalid pgid")),
                "expected invalid pgid error for {bad_pgid}, got {resp:?}"
            );
        }

        // Oversized line exceeding MAX_RPC_LINE_BYTES must fail cleanly without OOM.
        let mut raw_stream = UnixStream::connect(&exec_sock).await.unwrap();
        let huge = vec![b'x'; MAX_RPC_LINE_BYTES + 128];
        raw_stream.write_all(&huge).await.unwrap();
        raw_stream.write_all(b"\n").await.unwrap();
        raw_stream.flush().await.unwrap();
        let mut reader = BufReader::new(raw_stream);
        let resp_line = read_bounded_line(&mut reader, MAX_RPC_LINE_BYTES)
            .await
            .unwrap()
            .expect("expected error JSON line");
        let resp: GuestRpcResponse = serde_json::from_str(resp_line.trim()).unwrap();
        assert!(
            matches!(resp, GuestRpcResponse::Error { ref message } if message.contains("byte limit")),
            "got {resp:?}"
        );

        let _ = roundtrip_rpc(
            &exec_sock,
            &GuestRpcRequest::Shutdown {
                auth_token: "guard-tok".to_string(),
            },
        )
        .await;
        let _ = tokio::time::timeout(Duration::from_secs(2), guest_handle).await;
    }

    #[tokio::test]
    async fn guest_spawn_pipe_reader_caps_at_4mib_and_drains() {
        let (mut writer, reader) = tokio::io::duplex(64 * 1024);
        let (buf, task) = spawn_pipe_reader(Some(reader));

        let total = MAX_PIPE_CAPTURE_BYTES + 16 * 1024;
        let write_task = tokio::spawn(async move {
            let block = vec![b'G'; 8192];
            let mut written = 0;
            while written < total {
                let take = (total - written).min(block.len());
                writer.write_all(&block[..take]).await.unwrap();
                written += take;
            }
            writer.shutdown().await.unwrap();
        });

        write_task.await.unwrap();
        task.await.unwrap();
        let captured = buf.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(
            captured.len(),
            MAX_PIPE_CAPTURE_BYTES + PIPE_TRUNCATION_MARKER.len()
        );
        assert!(captured.ends_with(PIPE_TRUNCATION_MARKER));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn bg_jobs_symlink_and_pid_exit_symlink_are_refused() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        let home = tmp.path().join("home");
        let ro = tmp.path().join("ro");
        let pub_dir = tmp.path().join("pub");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&ro).unwrap();
        std::fs::create_dir_all(&pub_dir).unwrap();
        std::fs::create_dir_all(&outside).unwrap();

        // 1. Symlinked `bg_jobs` directory must fail cleanly via RPC without touching `outside`.
        symlink(&outside, home.join("bg_jobs")).unwrap();
        let exec_sock = tmp.path().join("bg.sock");
        let cfg = GuestBootConfig {
            ws_dest: ws,
            home_dest: home.clone(),
            ro_dest: ro,
            pub_dest: pub_dir,
            host_ro_dest: None,
            auth_token: "bg-tok".to_string(),
            bridge_token: None,
            proxy_port: 0,
        };
        let (_addr, guest_handle) =
            serve_guest_unix(&exec_sock, None, "127.0.0.1:0", cfg)
                .await
                .unwrap();

        let resp = roundtrip_rpc(
            &exec_sock,
            &GuestRpcRequest::Exec {
                auth_token: "bg-tok".to_string(),
                command: "/bin/sh".to_string(),
                args: vec!["-c".to_string(), "echo hi".to_string()],
                cwd: None,
                env: BTreeMap::new(),
                timeout_ms: None,
                background: true,
            },
        )
        .await
        .unwrap();
        assert!(
            matches!(resp, GuestRpcResponse::Error { ref message } if message.contains("preparing bg_jobs logs")),
            "expected symlinked bg_jobs error, got {resp:?}"
        );
        assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0);

        let _ = roundtrip_rpc(
            &exec_sock,
            &GuestRpcRequest::Shutdown {
                auth_token: "bg-tok".to_string(),
            },
        )
        .await;
        let _ = tokio::time::timeout(Duration::from_secs(2), guest_handle).await;

        // 2. Symlinked `<pid>.exit` inside real `bg_jobs` must be refused without overwriting target.
        std::fs::remove_file(home.join("bg_jobs")).unwrap();
        let logs = PreparedBgJobLogs::open_anchored(&home, "tag-exit").unwrap();
        let (_, _, bg_dir_fd) = logs.finalize_for_pid(424242);
        let victim = outside.join("victim.txt");
        std::fs::write(&victim, b"keep-me").unwrap();
        symlink(&victim, home.join("bg_jobs/424242.exit")).unwrap();

        let err = write_bg_exit_anchored(&bg_dir_fd, "tag-exit", 424242, 0).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep-me");

        // Normal `<pid>.exit` write succeeds.
        write_bg_exit_anchored(&bg_dir_fd, "tag-exit", 424243, 0).unwrap();
        assert_eq!(
            std::fs::read_to_string(home.join("bg_jobs/424243.exit")).unwrap(),
            "0"
        );
    }

    #[test]
    fn spawn_and_register_serializes_with_reaper_queries() {
        let synth_pid = u32::MAX - 7;
        unregister_direct_child(synth_pid);

        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let spawn_thread = std::thread::spawn(move || {
            spawn_and_register_direct_child(
                || {
                    entered_tx.send(()).unwrap();
                    std::thread::sleep(Duration::from_millis(30));
                    Ok(())
                },
                |_| synth_pid,
            )
            .unwrap()
        });

        entered_rx.recv().unwrap();
        assert!(
            is_direct_child_pid(synth_pid),
            "reaper query must block until spawn + registration completes"
        );
        assert!(has_active_direct_children());

        let (_, registered_pid) = spawn_thread.join().unwrap();
        assert_eq!(registered_pid, synth_pid);
        unregister_direct_child(synth_pid);
        assert!(!is_direct_child_pid(synth_pid));

        let err = spawn_and_register_direct_child::<()>(
            || Err(std::io::Error::other("boom")),
            |_| synth_pid,
        )
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::Other);
        assert!(!is_direct_child_pid(synth_pid));
    }
}
