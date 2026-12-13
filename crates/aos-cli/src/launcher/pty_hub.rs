use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{broadcast, mpsc, watch, Semaphore};

pub const PTY_RING_CAPACITY: usize = 256 * 1024;
const BROADCAST_CAPACITY: usize = 512;
const PTY_WRITER_QUEUE_CAP: usize = 256;
const MAX_PTY_UNIX_CLIENTS: usize = 16;
const MAX_PTY_CLIENT_LINE_BYTES: usize = 64 * 1024;

struct SpawnChildGuard(Option<std::process::Child>);

impl SpawnChildGuard {
    fn take(&mut self) -> Option<std::process::Child> {
        self.0.take()
    }
}

impl Drop for SpawnChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let pid = child.id() as libc::pid_t;
            if pid > 0 {
                // SAFETY: `pid > 0` and `child` has not been reaped yet; child is its own process group leader.
                unsafe {
                    if libc::kill(-pid, libc::SIGKILL) != 0 {
                        let _ = child.kill();
                    }
                }
            } else {
                let _ = child.kill();
            }
            let _ = child.wait();
        }
    }
}

pub(crate) fn is_allowed_client_signal(sig: libc::c_int) -> bool {
    matches!(
        sig,
        libc::SIGINT | libc::SIGTERM | libc::SIGKILL | libc::SIGWINCH | libc::SIGHUP
    )
}

async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<String>> {
    let mut buf = Vec::new();
    let n = AsyncReadExt::take(reader, (max_bytes + 1) as u64)
        .read_until(b'\n', &mut buf)
        .await?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > max_bytes {
        bail!("PTY client line exceeded {max_bytes} byte limit");
    }
    if buf.ends_with(b"\n") {
        buf.pop();
        if buf.ends_with(b"\r") {
            buf.pop();
        }
    }
    let s = String::from_utf8(buf).context("PTY client line is not valid UTF-8")?;
    Ok(Some(s))
}

#[derive(Debug, Clone)]
pub enum PtyAction {
    WriteInput(Vec<u8>),
    Resize { cols: u16, rows: u16 },
    Signal(libc::c_int),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum LocalPtyServerMsg {
    Replay {
        cols: u16,
        rows: u16,
        data_b64: String,
    },
    Out {
        data_b64: String,
    },
    Exited {
        code: i32,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum LocalPtyClientMsg {
    Input { data_b64: String },
    Resize { cols: u16, rows: u16 },
    Signal { signal: i32 },
    Detach,
}

/// Filters stdin bytes for the `Ctrl-] d` (`0x1d`, `b'd'`) detach escape sequence.
#[derive(Debug, Default)]
pub struct DetachEscapeFilter {
    pending_ctrl_bracket: bool,
    pending_since: Option<std::time::Instant>,
}

impl DetachEscapeFilter {
    pub fn new() -> Self {
        Self::default()
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn has_pending(&self) -> bool {
        self.pending_ctrl_bracket
    }

    pub fn remaining_timeout(&self, timeout: std::time::Duration) -> Option<std::time::Duration> {
        if !self.pending_ctrl_bracket {
            return None;
        }
        let elapsed = self
            .pending_since
            .map(|t| t.elapsed())
            .unwrap_or_default();
        Some(timeout.saturating_sub(elapsed))
    }

    pub fn flush_if_expired(&mut self, timeout: std::time::Duration) -> Option<u8> {
        if self.pending_ctrl_bracket
            && self
                .pending_since
                .is_some_and(|t| t.elapsed() >= timeout)
        {
            self.pending_ctrl_bracket = false;
            self.pending_since = None;
            Some(0x1d)
        } else {
            None
        }
    }

    /// Scans `input`, returning forwarded bytes and whether `Ctrl-] d` was triggered.
    pub fn feed(&mut self, input: &[u8]) -> (Vec<u8>, bool) {
        let mut out = Vec::with_capacity(input.len() + 1);
        for &b in input {
            if self.pending_ctrl_bracket {
                self.pending_ctrl_bracket = false;
                self.pending_since = None;
                if b == b'd' || b == 0x04 {
                    return (out, true);
                }
                out.push(0x1d);
                if b == 0x1d {
                    self.pending_ctrl_bracket = true;
                    self.pending_since = Some(std::time::Instant::now());
                } else {
                    out.push(b);
                }
            } else if b == 0x1d {
                self.pending_ctrl_bracket = true;
                self.pending_since = Some(std::time::Instant::now());
            } else {
                out.push(b);
            }
        }
        (out, false)
    }

    /// Flushes any trailing buffered `0x1d` byte (e.g. if a lone `Ctrl-]` was sent before timeout).
    pub fn flush_pending(&mut self) -> Option<u8> {
        if self.pending_ctrl_bracket {
            self.pending_ctrl_bracket = false;
            self.pending_since = None;
            Some(0x1d)
        } else {
            None
        }
    }
}

pub(super) fn resolve_pty_socket_paths(
    session_dir: Option<&Path>,
) -> (Option<PathBuf>, Option<PathBuf>) {
    resolve_pty_socket_paths_with_env(
        session_dir,
        std::env::var_os("XDG_RUNTIME_DIR").as_deref(),
        std::env::var_os("HOME").as_deref(),
    )
}

fn resolve_pty_socket_paths_with_env(
    session_dir: Option<&Path>,
    xdg_runtime: Option<&std::ffi::OsStr>,
    home: Option<&std::ffi::OsStr>,
) -> (Option<PathBuf>, Option<PathBuf>) {
    let Some(dir) = session_dir else {
        return (None, None);
    };
    let link_path = dir.join("pty.sock");
    if link_path.as_os_str().len() < 103 {
        return (Some(link_path.clone()), Some(link_path));
    }
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(link_path.to_string_lossy().as_bytes());
    let digest = hex::encode(hasher.finalize());
    let sock_name = format!("aos-pty-{}.sock", &digest[..12]);

    let mut candidates = Vec::new();
    if let Some(xdg) = xdg_runtime.filter(|v| !v.is_empty()) {
        candidates.push(PathBuf::from(xdg).join("aegis-os").join("pty").join(&sock_name));
    }
    if let Some(h) = home.filter(|v| !v.is_empty()) {
        candidates.push(PathBuf::from(h).join(".aegis").join("run").join("pty").join(&sock_name));
    }
    #[cfg(unix)]
    // SAFETY: `geteuid()` is a thread-safe syscall with no pointer arguments.
    let uid = unsafe { libc::geteuid() };
    #[cfg(not(unix))]
    let uid = 0u32;
    candidates.push(
        std::env::temp_dir()
            .join(format!("aos-pty-{uid}"))
            .join(&sock_name),
    );

    let short_path = candidates
        .iter()
        .find(|p| p.as_os_str().len() < 103)
        .cloned()
        .unwrap_or_else(|| candidates.pop().unwrap());
    (Some(link_path), Some(short_path))
}

pub(super) fn resolve_connectable_pty_socket(sock_path: &Path) -> PathBuf {
    if let Ok(meta) = std::fs::symlink_metadata(sock_path) {
        if meta.file_type().is_symlink() {
            if let Ok(target) = std::fs::read_link(sock_path) {
                if target.is_relative() {
                    if let Some(parent) = sock_path.parent() {
                        return parent.join(target);
                    }
                }
                return target;
            }
        }
    }
    sock_path.to_path_buf()
}

fn unix_peer_matches_euid(stream: &tokio::net::UnixStream) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        let mut cred = libc::ucred {
            pid: 0,
            uid: libc::uid_t::MAX,
            gid: libc::gid_t::MAX,
        };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: `stream.as_raw_fd()` is a live AF_UNIX socket fd and `cred`/`len` point to
        // properly aligned writable stack storage of `sizeof(libc::ucred)`.
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast::<libc::c_void>(),
                &mut len,
            )
        };
        // SAFETY: `geteuid()` is a thread-safe syscall with no pointer arguments.
        let euid = unsafe { libc::geteuid() };
        rc == 0 && (len as usize) >= std::mem::size_of::<libc::ucred>() && cred.uid == euid
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::io::AsRawFd;
        let mut uid: libc::uid_t = libc::uid_t::MAX;
        let mut gid: libc::gid_t = libc::gid_t::MAX;
        // SAFETY: `stream.as_raw_fd()` is a live AF_UNIX socket fd and `uid`/`gid` are valid
        // writable pointers.
        let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) };
        // SAFETY: `geteuid()` is a thread-safe syscall with no pointer arguments.
        let euid = unsafe { libc::geteuid() };
        rc == 0 && uid == euid
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = stream;
        false
    }
}

pub struct PtyHub {
    pid: libc::pid_t,
    master_file: Option<Arc<File>>,
    child: Arc<Mutex<Option<std::process::Child>>>,
    reaped_status: Arc<Mutex<Option<ExitStatus>>>,
    ring: Arc<Mutex<VecDeque<u8>>>,
    winsize: Arc<Mutex<(u16, u16)>>,
    out_tx: broadcast::Sender<Vec<u8>>,
    action_tx: mpsc::Sender<PtyAction>,
    alive: Arc<AtomicBool>,
    exit_rx: watch::Receiver<Option<i32>>,
    exit_tx: watch::Sender<Option<i32>>,
    sock_path: Option<PathBuf>,
    bind_sock_path: Option<PathBuf>,
}

impl PtyHub {
    pub fn spawn(
        program: &str,
        args: &[String],
        cwd: &Path,
        envs: &[(String, String)],
        inherit_fds: &[libc::c_int],
        initial_winsize: libc::winsize,
        session_dir: Option<&Path>,
    ) -> Result<(Arc<Self>, tokio::task::JoinHandle<std::io::Result<ExitStatus>>)> {
        let mut master: libc::c_int = -1;
        let mut slave: libc::c_int = -1;
        #[cfg(target_os = "macos")]
        let mut ws = initial_winsize;
        #[cfg(not(target_os = "macos"))]
        let ws = initial_winsize;
        // SAFETY: `&mut master`, `&mut slave`, and `&ws` are valid pointers; NULL name/termios are allowed by `openpty`.
        if unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                #[cfg(target_os = "macos")]
                &mut ws,
                #[cfg(not(target_os = "macos"))]
                &ws,
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error()).context("allocating a PTY");
        }
        super::set_fd_cloexec(master);
        super::set_fd_cloexec(slave);

        // SAFETY: `libc::termios` is a C POD struct valid when zero-initialized.
        let mut term: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: `STDIN_FILENO` is standard FD 0 and `&mut term` is a valid `libc::termios` buffer.
        if unsafe { libc::tcgetattr(libc::STDIN_FILENO, &mut term) } == 0 {
            // SAFETY: `slave` is an open PTY slave fd and `&term` was initialized by `tcgetattr`.
            let _ = unsafe { libc::tcsetattr(slave, libc::TCSANOW, &term) };
        }

        // SAFETY: `openpty` succeeded and returned newly opened, uniquely owned `master` and `slave` fds.
        let master_file = Arc::new(unsafe { File::from_raw_fd(master) });
        // SAFETY: `slave` is newly opened by `openpty` and owned exclusively here.
        let slave_file = unsafe { File::from_raw_fd(slave) };
        let mut reader = master_file.try_clone()?;
        let mut writer = master_file.try_clone()?;
        let stdin = slave_file.try_clone()?;
        let stdout = slave_file.try_clone()?;
        let stderr = slave_file.try_clone()?;

        let mut cmd = std::process::Command::new(program);
        cmd.args(args)
            .current_dir(cwd)
            .env_clear()
            .stdin(Stdio::from(stdin))
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::from(stderr));
        for (key, value) in envs {
            cmd.env(key, value);
        }
        let fds_to_inherit = inherit_fds.to_vec();
        // SAFETY: `pre_exec` closure only calls async-signal-safe functions (`setsid`, `ioctl`, `signal`, `fcntl`).
        unsafe {
            cmd.pre_exec(move || {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::ioctl(0, libc::TIOCSCTTY as libc::c_ulong, 0) == -1 {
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
                for &fd in &fds_to_inherit {
                    if libc::fcntl(fd, libc::F_SETFD, 0) == -1 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        let child = cmd
            .spawn()
            .with_context(|| format!("spawning '{}' under a PTY", program))?;
        drop(slave_file);
        let mut child_guard = SpawnChildGuard(Some(child));

        let pid = child_guard
            .0
            .as_ref()
            .expect("child just spawned")
            .id() as libc::pid_t;
        let ring = Arc::new(Mutex::new(VecDeque::with_capacity(8192)));
        let (out_tx, _) = broadcast::channel::<Vec<u8>>(BROADCAST_CAPACITY);
        let (action_tx, mut action_rx) = mpsc::channel::<PtyAction>(256);
        let alive = Arc::new(AtomicBool::new(true));
        let (exit_tx, exit_rx) = watch::channel(None);
        let cols = if initial_winsize.ws_col == 0 {
            80
        } else {
            initial_winsize.ws_col
        };
        let rows = if initial_winsize.ws_row == 0 {
            24
        } else {
            initial_winsize.ws_row
        };
        let winsize = Arc::new(Mutex::new((cols, rows)));
        let (sock_path, bind_sock_path) = resolve_pty_socket_paths(session_dir);

        let child_arc = Arc::new(Mutex::new(child_guard.take()));
        let reaped_status = Arc::new(Mutex::new(None));
        let hub = Arc::new(Self {
            pid,
            master_file: Some(master_file.clone()),
            child: child_arc,
            reaped_status,
            ring: ring.clone(),
            winsize: winsize.clone(),
            out_tx: out_tx.clone(),
            action_tx,
            alive: alive.clone(),
            exit_rx,
            exit_tx,
            sock_path: sock_path.clone(),
            bind_sock_path: bind_sock_path.clone(),
        });

        // Reader thread: reads master PTY output -> ring buffer + broadcast channel.
        // Hold `ring_reader` across ring append + `out_tx.send` so `subscribe_and_snapshot`
        // never misses or duplicates bytes across the replay/live boundary.
        let ring_reader = ring;
        let out_tx_reader = out_tx;
        std::thread::spawn(move || {
            let mut buf = [0u8; 8192];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        let chunk = buf[..n].to_vec();
                        if let Ok(mut guard) = ring_reader.lock() {
                            for &b in &chunk {
                                if guard.len() >= PTY_RING_CAPACITY {
                                    guard.pop_front();
                                }
                                guard.push_back(b);
                            }
                            let _ = out_tx_reader.send(chunk);
                        } else {
                            let _ = out_tx_reader.send(chunk);
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        });

        // Dedicated writer thread + bounded sync_channel so blocking PTY writes never stall Tokio workers.
        let (write_tx, write_rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(PTY_WRITER_QUEUE_CAP);
        std::thread::spawn(move || {
            while let Ok(data) = write_rx.recv() {
                if writer.write_all(&data).is_err() {
                    break;
                }
                let _ = writer.flush();
            }
        });

        // Action task: serializes PTY input forwarding, resizes, and signal delivery.
        // Uses `Weak<PtyHub>` + `exit_rx` so the task never pins an `Arc<PtyHub>` reference cycle.
        let hub_for_act: Weak<Self> = Arc::downgrade(&hub);
        let mut exit_rx_act = hub.subscribe_exit();
        let master_for_resize = master_file;
        let alive_for_act = alive;
        let winsize_for_act = winsize;
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = exit_rx_act.changed() => {
                        if exit_rx_act.borrow().is_some() {
                            break;
                        }
                    }
                    maybe_action = action_rx.recv() => {
                        let Some(action) = maybe_action else {
                            break;
                        };
                        if !alive_for_act.load(Ordering::Acquire) {
                            break;
                        }
                        match action {
                            PtyAction::WriteInput(data) => match write_tx.try_send(data) {
                                Ok(()) => {}
                                Err(std::sync::mpsc::TrySendError::Full(data)) => {
                                    let tx = write_tx.clone();
                                    let res = tokio::task::spawn_blocking(move || tx.send(data)).await;
                                    if !matches!(res, Ok(Ok(()))) {
                                        break;
                                    }
                                }
                                Err(std::sync::mpsc::TrySendError::Disconnected(_)) => break,
                            },
                            PtyAction::Resize { cols, rows } => {
                                if let Ok(mut guard) = winsize_for_act.lock() {
                                    *guard = (cols, rows);
                                }
                                let ws = libc::winsize {
                                    ws_row: rows,
                                    ws_col: cols,
                                    ws_xpixel: 0,
                                    ws_ypixel: 0,
                                };
                                // SAFETY: `master_for_resize` is an open PTY master fd and `&ws` is a valid `libc::winsize`.
                                unsafe {
                                    libc::ioctl(
                                        master_for_resize.as_raw_fd(),
                                        libc::TIOCSWINSZ as libc::c_ulong,
                                        &ws,
                                    );
                                }
                                if let Some(h) = hub_for_act.upgrade() {
                                    h.send_signal(libc::SIGWINCH);
                                }
                            }
                            PtyAction::Signal(sig) => {
                                if let Some(h) = hub_for_act.upgrade() {
                                    h.send_signal(sig);
                                }
                            }
                        }
                    }
                }
            }
        });

        if let (Some(link_p), Some(bind_p)) = (sock_path, bind_sock_path) {
            if let Err(err) = hub.clone().spawn_unix_socket_server(link_p, bind_p) {
                hub.shutdown();
                return Err(err);
            }
        }

        // Child wait task waits without reaping (WNOWAIT) then reaps under the `child` mutex
        // so `kill()` can never race with PID reuse after `wait()`.
        let hub_for_wait = hub.clone();
        let wait_handle = tokio::task::spawn_blocking(move || hub_for_wait.wait_and_reap());

        Ok((hub, wait_handle))
    }

    /// Pipe-backed [`PtyHub`] constructor for headless environments where `/dev/ptmx` (`openpty`)
    /// is restricted (e.g., inside Seatbelt sandboxes during tests).
    #[cfg(test)]
    pub fn spawn_piped(
        program: &str,
        args: &[String],
        cwd: &Path,
        envs: &[(String, String)],
        initial_winsize: libc::winsize,
        session_dir: Option<&Path>,
    ) -> Result<(Arc<Self>, tokio::task::JoinHandle<std::io::Result<ExitStatus>>)> {
        let mut cmd = std::process::Command::new(program);
        cmd.args(args)
            .current_dir(cwd)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0);
        for (key, value) in envs {
            cmd.env(key, value);
        }
        let child = cmd
            .spawn()
            .with_context(|| format!("spawning '{}' piped", program))?;
        let mut child_guard = SpawnChildGuard(Some(child));
        let mut stdin = child_guard
            .0
            .as_mut()
            .and_then(|c| c.stdin.take())
            .context("missing piped stdin")?;
        let stdout = child_guard
            .0
            .as_mut()
            .and_then(|c| c.stdout.take())
            .context("missing piped stdout")?;
        let stderr = child_guard
            .0
            .as_mut()
            .and_then(|c| c.stderr.take())
            .context("missing piped stderr")?;

        let pid = child_guard
            .0
            .as_ref()
            .expect("child just spawned")
            .id() as libc::pid_t;
        let ring = Arc::new(Mutex::new(VecDeque::with_capacity(8192)));
        let (out_tx, _) = broadcast::channel::<Vec<u8>>(BROADCAST_CAPACITY);
        let (action_tx, mut action_rx) = mpsc::channel::<PtyAction>(256);
        let alive = Arc::new(AtomicBool::new(true));
        let (exit_tx, exit_rx) = watch::channel(None);
        let cols = if initial_winsize.ws_col == 0 {
            80
        } else {
            initial_winsize.ws_col
        };
        let rows = if initial_winsize.ws_row == 0 {
            24
        } else {
            initial_winsize.ws_row
        };
        let winsize = Arc::new(Mutex::new((cols, rows)));
        let (sock_path, bind_sock_path) = resolve_pty_socket_paths(session_dir);

        let child_arc = Arc::new(Mutex::new(child_guard.take()));
        let reaped_status = Arc::new(Mutex::new(None));
        let hub = Arc::new(Self {
            pid,
            master_file: None,
            child: child_arc,
            reaped_status,
            ring: ring.clone(),
            winsize: winsize.clone(),
            out_tx: out_tx.clone(),
            action_tx,
            alive: alive.clone(),
            exit_rx,
            exit_tx,
            sock_path: sock_path.clone(),
            bind_sock_path: bind_sock_path.clone(),
        });

        let spawn_pipe_reader = |mut reader: Box<dyn Read + Send>,
                                 ring_r: Arc<Mutex<VecDeque<u8>>>,
                                 tx_r: broadcast::Sender<Vec<u8>>| {
            std::thread::spawn(move || {
                let mut buf = [0u8; 8192];
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            let chunk = buf[..n].to_vec();
                            if let Ok(mut guard) = ring_r.lock() {
                                for &b in &chunk {
                                    if guard.len() >= PTY_RING_CAPACITY {
                                        guard.pop_front();
                                    }
                                    guard.push_back(b);
                                }
                                let _ = tx_r.send(chunk);
                            } else {
                                let _ = tx_r.send(chunk);
                            }
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
            });
        };
        spawn_pipe_reader(Box::new(stdout), ring.clone(), out_tx.clone());
        spawn_pipe_reader(Box::new(stderr), ring, out_tx);

        let (write_tx, write_rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(PTY_WRITER_QUEUE_CAP);
        std::thread::spawn(move || {
            while let Ok(data) = write_rx.recv() {
                if stdin.write_all(&data).is_err() {
                    break;
                }
                let _ = stdin.flush();
            }
        });

        let hub_for_act: Weak<Self> = Arc::downgrade(&hub);
        let mut exit_rx_act = hub.subscribe_exit();
        let alive_for_act = alive;
        let winsize_for_act = winsize;
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = exit_rx_act.changed() => {
                        if exit_rx_act.borrow().is_some() {
                            break;
                        }
                    }
                    maybe_action = action_rx.recv() => {
                        let Some(action) = maybe_action else {
                            break;
                        };
                        if !alive_for_act.load(Ordering::Acquire) {
                            break;
                        }
                        match action {
                            PtyAction::WriteInput(data) => match write_tx.try_send(data) {
                                Ok(()) => {}
                                Err(std::sync::mpsc::TrySendError::Full(data)) => {
                                    let tx = write_tx.clone();
                                    let res = tokio::task::spawn_blocking(move || tx.send(data)).await;
                                    if !matches!(res, Ok(Ok(()))) {
                                        break;
                                    }
                                }
                                Err(std::sync::mpsc::TrySendError::Disconnected(_)) => break,
                            },
                            PtyAction::Resize { cols, rows } => {
                                if let Ok(mut guard) = winsize_for_act.lock() {
                                    *guard = (cols, rows);
                                }
                            }
                            PtyAction::Signal(sig) => {
                                if let Some(h) = hub_for_act.upgrade() {
                                    h.send_signal(sig);
                                }
                            }
                        }
                    }
                }
            }
        });

        if let (Some(link_p), Some(bind_p)) = (sock_path, bind_sock_path) {
            if link_p == bind_p || !cfg!(target_os = "macos") {
                if let Err(err) = hub.clone().spawn_unix_socket_server(link_p, bind_p) {
                    hub.shutdown();
                    return Err(err);
                }
            } else {
                let _ = hub.clone().spawn_unix_socket_server(link_p, bind_p);
            }
        }

        let hub_for_wait = hub.clone();
        let wait_handle = tokio::task::spawn_blocking(move || hub_for_wait.wait_and_reap());

        Ok((hub, wait_handle))
    }

    fn send_signal(&self, sig: libc::c_int) {
        let guard = self.child.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_none() || self.pid <= 0 {
            return;
        }
        // SAFETY: `self.pid > 0` and `guard` still holds the unreaped `Child`.
        unsafe {
            libc::kill(self.pid, sig);
        }
    }

    fn wait_and_reap(&self) -> std::io::Result<ExitStatus> {
        if self.pid > 0 {
            loop {
                // SAFETY: `libc::siginfo_t` is a C POD struct valid when zero-initialized.
                let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
                // SAFETY: `self.pid > 0` and `&mut info` is a valid writable `siginfo_t` buffer.
                let rc = unsafe {
                    libc::waitid(
                        libc::P_PID,
                        self.pid as libc::id_t,
                        &mut info,
                        libc::WEXITED | libc::WNOWAIT,
                    )
                };
                if rc == -1
                    && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
                {
                    continue;
                }
                break;
            }
        }
        let res = {
            let mut guard = self.child.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(mut child) = guard.take() {
                let wait_res = child.wait();
                if let Ok(st) = wait_res {
                    *self.reaped_status.lock().unwrap_or_else(|e| e.into_inner()) = Some(st);
                }
                wait_res
            } else if let Some(st) = *self.reaped_status.lock().unwrap_or_else(|e| e.into_inner()) {
                Ok(st)
            } else {
                Err(std::io::Error::other(
                    "PTY child already reaped during shutdown",
                ))
            }
        };
        self.alive.store(false, Ordering::Release);
        let code = match &res {
            Ok(st) => super::pty::exit_code(*st),
            Err(_) => 1,
        };
        let _ = self.exit_tx.send(Some(code));
        res
    }

    #[allow(dead_code)]
    pub fn pid(&self) -> libc::pid_t {
        self.pid
    }

    #[allow(dead_code)]
    pub fn snapshot_ring(&self) -> (u16, u16, Vec<u8>) {
        let (cols, rows) = self.winsize.lock().map(|g| *g).unwrap_or((80, 24));
        let bytes = self
            .ring
            .lock()
            .map(|g| g.iter().copied().collect())
            .unwrap_or_default();
        (cols, rows, bytes)
    }

    #[allow(dead_code)]
    pub fn subscribe_output(&self) -> broadcast::Receiver<Vec<u8>> {
        self.out_tx.subscribe()
    }

    pub fn subscribe_and_snapshot(&self) -> (u16, u16, Vec<u8>, broadcast::Receiver<Vec<u8>>) {
        let (cols, rows) = self.winsize.lock().map(|g| *g).unwrap_or((80, 24));
        let guard = self.ring.lock().unwrap_or_else(|e| e.into_inner());
        let rx = self.out_tx.subscribe();
        let bytes = guard.iter().copied().collect();
        (cols, rows, bytes, rx)
    }

    pub fn subscribe_exit(&self) -> watch::Receiver<Option<i32>> {
        self.exit_rx.clone()
    }

    pub async fn send_input(&self, data: Vec<u8>) -> Result<()> {
        if !self.alive.load(Ordering::Acquire) {
            bail!("PTY session has exited");
        }
        self.action_tx
            .send(PtyAction::WriteInput(data))
            .await
            .map_err(|_| anyhow::anyhow!("PTY writer closed"))
    }

    pub async fn resize(&self, cols: u16, rows: u16) -> Result<()> {
        if !self.alive.load(Ordering::Acquire) {
            return Ok(());
        }
        self.action_tx
            .send(PtyAction::Resize { cols, rows })
            .await
            .map_err(|_| anyhow::anyhow!("PTY control closed"))
    }

    pub async fn signal(&self, sig: libc::c_int) -> Result<()> {
        if !self.alive.load(Ordering::Acquire) {
            return Ok(());
        }
        self.action_tx
            .send(PtyAction::Signal(sig))
            .await
            .map_err(|_| anyhow::anyhow!("PTY control closed"))
    }

    pub fn signal_sync(&self, sig: libc::c_int) {
        if self.alive.load(Ordering::Acquire) {
            self.send_signal(sig);
        }
    }

    pub fn resize_sync(&self, ws: libc::winsize) {
        if let Ok(mut guard) = self.winsize.lock() {
            *guard = (ws.ws_col, ws.ws_row);
        }
        if let Some(ref master) = self.master_file {
            // SAFETY: `master` is an open PTY master fd and `&ws` is a valid `libc::winsize`.
            unsafe {
                libc::ioctl(
                    master.as_raw_fd(),
                    libc::TIOCSWINSZ as libc::c_ulong,
                    &ws,
                );
            }
        }
        self.signal_sync(libc::SIGWINCH);
    }

    pub fn shutdown(&self) {
        self.alive.store(false, Ordering::Release);
        if let Some(ref sp) = self.sock_path {
            let _ = std::fs::remove_file(sp);
        }
        if let Some(ref bp) = self.bind_sock_path {
            let _ = std::fs::remove_file(bp);
        }
        let mut guard = self.child.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(mut child) = guard.take() {
            match child.try_wait() {
                Ok(Some(st)) => {
                    *self.reaped_status.lock().unwrap_or_else(|e| e.into_inner()) = Some(st);
                    let _ = self.exit_tx.send(Some(super::pty::exit_code(st)));
                }
                _ => {
                    if self.pid > 0 {
                        // SAFETY: `self.pid > 0` and `child` has not been reaped yet; send to its process group (`-pid`).
                        unsafe {
                            if libc::kill(-self.pid, libc::SIGTERM) != 0 {
                                libc::kill(self.pid, libc::SIGTERM);
                            }
                        }
                    }
                    let deadline =
                        std::time::Instant::now() + std::time::Duration::from_millis(100);
                    let mut reaped = None;
                    while std::time::Instant::now() < deadline {
                        if let Ok(Some(st)) = child.try_wait() {
                            reaped = Some(st);
                            break;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    let final_st = match reaped {
                        Some(st) => Ok(st),
                        None => {
                            if self.pid > 0 {
                                // SAFETY: `self.pid > 0` and `child` has not been reaped yet; kill process group (`-pid`).
                                unsafe {
                                    if libc::kill(-self.pid, libc::SIGKILL) != 0 {
                                        let _ = child.kill();
                                    }
                                }
                            } else {
                                let _ = child.kill();
                            }
                            child.wait()
                        }
                    };
                    if let Ok(st) = final_st {
                        *self.reaped_status.lock().unwrap_or_else(|e| e.into_inner()) = Some(st);
                        let _ = self.exit_tx.send(Some(super::pty::exit_code(st)));
                    } else {
                        let _ = self.exit_tx.send(Some(1));
                    }
                }
            }
        }
    }

    pub async fn shutdown_async(self: &Arc<Self>) {
        let this = Arc::clone(self);
        let _ = tokio::task::spawn_blocking(move || this.shutdown()).await;
    }

    fn spawn_unix_socket_server(
        self: Arc<Self>,
        sock_link_path: PathBuf,
        bind_path: PathBuf,
    ) -> Result<()> {
        let _ = std::fs::remove_file(&bind_path);
        if bind_path != sock_link_path {
            let _ = std::fs::remove_file(&sock_link_path);
        }
        if let Some(parent) = sock_link_path.parent() {
            aos_core::security::create_private_dir_0700(parent)?;
        }
        if let Some(bind_parent) = bind_path.parent() {
            aos_core::security::create_private_dir_0700(bind_parent)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let meta = std::fs::symlink_metadata(bind_parent)?;
                // SAFETY: `geteuid()` is a thread-safe syscall with no pointer arguments.
                if meta.uid() != unsafe { libc::geteuid() } {
                    anyhow::bail!(
                        "PTY socket directory {} is not owned by current user",
                        bind_parent.display()
                    );
                }
            }
        }
        let listener = UnixListener::bind(&bind_path).with_context(|| {
            format!("binding local PTY attach socket at {}", bind_path.display())
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&bind_path, std::fs::Permissions::from_mode(0o600));
            if bind_path != sock_link_path {
                std::os::unix::fs::symlink(&bind_path, &sock_link_path).with_context(|| {
                    format!(
                        "symlinking {} -> {}",
                        sock_link_path.display(),
                        bind_path.display()
                    )
                })?;
            }
        }

        let client_semaphore = Arc::new(Semaphore::new(MAX_PTY_UNIX_CLIENTS));
        let mut exit_rx = self.subscribe_exit();
        let hub_weak: Weak<Self> = Arc::downgrade(&self);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = exit_rx.changed() => {
                        if exit_rx.borrow().is_some() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, _)) => {
                                if !unix_peer_matches_euid(&stream) {
                                    drop(stream);
                                    continue;
                                }
                                let Some(hub) = hub_weak.upgrade() else {
                                    drop(stream);
                                    break;
                                };
                                let Ok(permit) = client_semaphore.clone().try_acquire_owned() else {
                                    drop(stream);
                                    continue;
                                };
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    let _ = hub.handle_unix_client(stream).await;
                                });
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
            let _ = std::fs::remove_file(&bind_path);
            if bind_path != sock_link_path {
                let _ = std::fs::remove_file(&sock_link_path);
            }
        });
        Ok(())
    }

    async fn handle_unix_client(self: Arc<Self>, stream: UnixStream) -> Result<()> {
        let (read_half, mut write_half) = stream.into_split();
        let (cols, rows, replay, mut out_rx) = self.subscribe_and_snapshot();
        let mut exit_rx = self.subscribe_exit();

        let replay_line = serde_json::to_string(&LocalPtyServerMsg::Replay {
            cols,
            rows,
            data_b64: B64.encode(&replay),
        })? + "\n";
        write_half.write_all(replay_line.as_bytes()).await?;
        write_half.flush().await?;

        let (writer_tx, mut writer_rx) = mpsc::channel::<String>(256);
        let write_task = tokio::spawn(async move {
            while let Some(line) = writer_rx.recv().await {
                if write_half.write_all(line.as_bytes()).await.is_err() {
                    break;
                }
                let _ = write_half.flush().await;
            }
        });

        let mut reader = BufReader::new(read_half);
        loop {
            tokio::select! {
                chunk = out_rx.recv() => {
                    match chunk {
                        Ok(bytes) => {
                            let line = serde_json::to_string(&LocalPtyServerMsg::Out {
                                data_b64: B64.encode(bytes),
                            })? + "\n";
                            let _ = writer_tx.try_send(line);
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
                _ = exit_rx.changed() => {
                    let exited_code = *exit_rx.borrow();
                    if let Some(code) = exited_code {
                        while let Ok(bytes) = out_rx.try_recv() {
                            let out_line = serde_json::to_string(&LocalPtyServerMsg::Out {
                                data_b64: B64.encode(bytes),
                            })? + "\n";
                            let _ = writer_tx.send(out_line).await;
                        }
                        let line = serde_json::to_string(&LocalPtyServerMsg::Exited { code })? + "\n";
                        let _ = writer_tx.send(line).await;
                        break;
                    }
                }
                line_res = read_bounded_line(&mut reader, MAX_PTY_CLIENT_LINE_BYTES) => {
                    match line_res {
                        Ok(Some(line)) => {
                            let Ok(msg) = serde_json::from_str::<LocalPtyClientMsg>(&line) else {
                                continue;
                            };
                            match msg {
                                LocalPtyClientMsg::Input { data_b64 } => {
                                    if let Ok(bytes) = B64.decode(data_b64.trim()) {
                                        let _ = self.send_input(bytes).await;
                                    }
                                }
                                LocalPtyClientMsg::Resize { cols, rows } => {
                                    let _ = self.resize(cols, rows).await;
                                }
                                LocalPtyClientMsg::Signal { signal } => {
                                    if is_allowed_client_signal(signal) {
                                        let _ = self.signal(signal).await;
                                    }
                                }
                                LocalPtyClientMsg::Detach => break,
                            }
                        }
                        Ok(None) | Err(_) => break,
                    }
                }
            }
        }
        drop(writer_tx);
        let _ = write_task.await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    #[test]
    fn test_detach_escape_filter() {
        let mut f = DetachEscapeFilter::new();

        // Ctrl-] x passes both through
        let (out, det) = f.feed(&[0x1d, b'x', b'a']);
        assert!(!det);
        assert_eq!(out, vec![0x1d, b'x', b'a']);

        // Split across two reads: [0x1d] then [b'd'] triggers detach
        let (out1, det1) = f.feed(&[b'h', b'i', 0x1d]);
        assert!(!det1);
        assert_eq!(out1, b"hi");

        let (out2, det2) = f.feed(b"dz");
        assert!(det2);
        assert!(out2.is_empty());

        // Lone Ctrl-] flushes after timeout
        let mut f2 = DetachEscapeFilter::new();
        let (out3, det3) = f2.feed(&[0x1d]);
        assert!(!det3);
        assert!(out3.is_empty());
        assert!(f2.has_pending());
        assert!(f2.flush_if_expired(std::time::Duration::from_secs(60)).is_none());
        std::thread::sleep(std::time::Duration::from_millis(20));
        assert_eq!(
            f2.flush_if_expired(std::time::Duration::from_millis(10)),
            Some(0x1d)
        );
        assert!(!f2.has_pending());
    }

    #[test]
    fn test_resolve_pty_socket_paths_uses_short_tmp_fallback_when_long() {
        let short_dir = PathBuf::from("/tmp/s");
        let (link_s, bind_s) = resolve_pty_socket_paths(Some(&short_dir));
        assert_eq!(link_s, Some(short_dir.join("pty.sock")));
        assert_eq!(bind_s, Some(short_dir.join("pty.sock")));

        let deep_dir = PathBuf::from("/tmp/".to_string() + &"a".repeat(110));
        let (link_xdg, bind_xdg) = resolve_pty_socket_paths_with_env(
            Some(&deep_dir),
            Some(std::ffi::OsStr::new("/run/user/1000")),
            Some(std::ffi::OsStr::new("/home/alice")),
        );
        assert_eq!(link_xdg, Some(deep_dir.join("pty.sock")));
        let bp_xdg = bind_xdg.unwrap();
        let bp_xdg_s = bp_xdg.to_string_lossy();
        assert!(bp_xdg_s.starts_with("/run/user/1000/aegis-os/pty/aos-pty-"), "{bp_xdg_s}");
        assert!(bp_xdg_s.ends_with(".sock") && bp_xdg_s.len() < 103);

        let (_, bind_home) = resolve_pty_socket_paths_with_env(
            Some(&deep_dir),
            None,
            Some(std::ffi::OsStr::new("/Users/alice")),
        );
        let bp_home = bind_home.unwrap();
        let bp_home_s = bp_home.to_string_lossy();
        assert!(bp_home_s.starts_with("/Users/alice/.aegis/run/pty/aos-pty-"), "{bp_home_s}");
        assert!(bp_home_s.ends_with(".sock") && bp_home_s.len() < 103);
    }

    #[tokio::test]
    async fn test_unix_peer_matches_euid_accepts_same_user() {
        let dir = tempfile::Builder::new().prefix("u").tempdir().unwrap();
        let sock = dir.path().join("p.sock");
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        let connect_fut = tokio::net::UnixStream::connect(&sock);
        let accept_fut = listener.accept();
        let (c_res, a_res) = tokio::join!(connect_fut, accept_fut);
        let _client = c_res.unwrap();
        let (server_stream, _) = a_res.unwrap();
        assert!(unix_peer_matches_euid(&server_stream));
    }

    #[tokio::test]
    async fn test_pty_hub_ring_replay_and_unix_socket() {
        // Keep path short enough for macOS 104-byte sockaddr_un limit inside Seatbelt TMPDIR.
        let dir = tempfile::Builder::new().prefix("p").tempdir().unwrap();
        let sock_len = dir.path().join("pty.sock").to_string_lossy().len();
        let ws = libc::winsize {
            ws_row: 24,
            ws_col: 80,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let session_dir = if sock_len < 103 {
            Some(dir.path())
        } else {
            None
        };
        let (hub, wait_handle) = PtyHub::spawn_piped(
            "/bin/sh",
            &[],
            dir.path(),
            &[("PATH".to_string(), "/bin:/usr/bin".to_string())],
            ws,
            session_dir,
        )
        .unwrap();

        hub.send_input(b"echo RING_REPLAY_CHECK\n".to_vec())
            .await
            .unwrap();

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        let mut saw_ring = false;
        while tokio::time::Instant::now() < deadline {
            let (_, _, snap) = hub.snapshot_ring();
            if String::from_utf8_lossy(&snap).contains("RING_REPLAY_CHECK") {
                saw_ring = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert!(saw_ring, "ring buffer did not capture early PTY output");

        if let Some(sdir) = session_dir {
            let sock = sdir.join("pty.sock");
            let stream = UnixStream::connect(&sock).await.unwrap();
            let (rx, mut tx) = stream.into_split();
            let mut lines = BufReader::new(rx).lines();

            let first = lines.next_line().await.unwrap().unwrap();
            let replay_msg: LocalPtyServerMsg = serde_json::from_str(&first).unwrap();
            match replay_msg {
                LocalPtyServerMsg::Replay { data_b64, .. } => {
                    let bytes = B64.decode(data_b64).unwrap();
                    assert!(String::from_utf8_lossy(&bytes).contains("RING_REPLAY_CHECK"));
                }
                other => panic!("expected Replay first, got {:?}", other),
            }

            let cmd_line = serde_json::to_string(&LocalPtyClientMsg::Input {
                data_b64: B64.encode(b"echo UNIX_SOCK_OK\n"),
            })
            .unwrap()
                + "\n";
            tx.write_all(cmd_line.as_bytes()).await.unwrap();

            let mut saw_unix_ok = false;
            let read_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
            while tokio::time::Instant::now() < read_deadline {
                match tokio::time::timeout(std::time::Duration::from_secs(1), lines.next_line())
                    .await
                {
                    Ok(Ok(Some(line))) => {
                        if let Ok(LocalPtyServerMsg::Out { data_b64 }) =
                            serde_json::from_str(&line)
                        {
                            let bytes = B64.decode(data_b64).unwrap_or_default();
                            if String::from_utf8_lossy(&bytes).contains("UNIX_SOCK_OK") {
                                saw_unix_ok = true;
                                break;
                            }
                        }
                    }
                    _ => break,
                }
            }
            assert!(saw_unix_ok, "unix socket client did not receive echoed output");
            let exit_line = serde_json::to_string(&LocalPtyClientMsg::Input {
                data_b64: B64.encode(b"exit\n"),
            })
            .unwrap()
                + "\n";
            let _ = tx.write_all(exit_line.as_bytes()).await;
        } else {
            hub.send_input(b"exit\n".to_vec()).await.unwrap();
        }

        let _ = tokio::time::timeout(std::time::Duration::from_secs(3), wait_handle).await;
        hub.shutdown_async().await;
    }

    #[tokio::test]
    async fn test_pty_hub_real_openpty_when_permitted() {
        let dir = tempfile::Builder::new().prefix("p").tempdir().unwrap();
        let ws = libc::winsize {
            ws_row: 24,
            ws_col: 80,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let spawned = PtyHub::spawn(
            "/bin/sh",
            &["-c".to_string(), "echo REAL_PTY_OK".to_string()],
            dir.path(),
            &[("PATH".to_string(), "/bin:/usr/bin".to_string())],
            &[],
            ws,
            None,
        );
        let (hub, wait_handle) = match spawned {
            Ok(pair) => pair,
            Err(err) => {
                // Inside macOS Seatbelt sandboxes `/dev/ptmx` returns EPERM (`Operation not permitted`).
                let is_perm = err.chain().any(|e| {
                    e.downcast_ref::<std::io::Error>().is_some_and(|ioe| {
                        ioe.kind() == std::io::ErrorKind::PermissionDenied
                            || ioe.raw_os_error() == Some(libc::EPERM)
                    })
                });
                if is_perm {
                    return;
                }
                panic!("unexpected PtyHub::spawn failure: {:?}", err);
            }
        };
        let _ = tokio::time::timeout(std::time::Duration::from_secs(3), wait_handle).await;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        let mut snap = Vec::new();
        while tokio::time::Instant::now() < deadline {
            let (_, _, cur) = hub.snapshot_ring();
            snap = cur;
            if String::from_utf8_lossy(&snap).contains("REAL_PTY_OK") {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(
            String::from_utf8_lossy(&snap).contains("REAL_PTY_OK"),
            "expected REAL_PTY_OK in PTY ring snapshot, got: {:?}",
            String::from_utf8_lossy(&snap)
        );
        hub.shutdown_async().await;
    }

    #[test]
    fn client_signal_allowlist_restricts_signals() {
        for sig in [
            libc::SIGINT,
            libc::SIGTERM,
            libc::SIGKILL,
            libc::SIGWINCH,
            libc::SIGHUP,
        ] {
            assert!(is_allowed_client_signal(sig));
        }
        assert!(!is_allowed_client_signal(libc::SIGSTOP));
        assert!(!is_allowed_client_signal(libc::SIGUSR1));
        assert!(!is_allowed_client_signal(libc::SIGSEGV));
        assert!(!is_allowed_client_signal(0));
    }

    #[tokio::test]
    async fn read_bounded_line_rejects_oversized_lines() {
        let mut ok_reader = BufReader::new(std::io::Cursor::new(b"hello\n".to_vec()));
        assert_eq!(
            read_bounded_line(&mut ok_reader, 16).await.unwrap(),
            Some("hello".to_string())
        );

        let oversized = vec![b'a'; MAX_PTY_CLIENT_LINE_BYTES + 10];
        let mut bad_reader = BufReader::new(std::io::Cursor::new(oversized));
        assert!(read_bounded_line(&mut bad_reader, MAX_PTY_CLIENT_LINE_BYTES)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn shutdown_terminates_and_reaps_child_and_enforces_0700_sock_dir() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::Builder::new().prefix("p").tempdir().unwrap();
        let sock_dir = dir.path().join("ses");
        std::fs::create_dir_all(&sock_dir).unwrap();
        std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o755)).unwrap();

        let ws = libc::winsize {
            ws_row: 24,
            ws_col: 80,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let (hub, wait_handle) = PtyHub::spawn_piped(
            "/bin/sh",
            &["-c".to_string(), "sleep 30".to_string()],
            dir.path(),
            &[("PATH".to_string(), "/bin:/usr/bin".to_string())],
            ws,
            Some(&sock_dir),
        )
        .unwrap();

        let dir_mode = std::fs::metadata(&sock_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);

        hub.shutdown_async().await;
        let wait_res = tokio::time::timeout(std::time::Duration::from_secs(3), wait_handle)
            .await
            .expect("wait_handle should resolve promptly after shutdown")
            .unwrap();
        assert!(wait_res.is_ok());
        // Subsequent signal_sync after reap must be a safe no-op.
        hub.signal_sync(libc::SIGTERM);

        // Verify no Arc reference cycle prevents PtyHub from dropping once external Arc is released.
        let weak = Arc::downgrade(&hub);
        drop(hub);
        tokio::task::yield_now().await;
        assert!(
            weak.upgrade().is_none(),
            "PtyHub Arc leaked via reference cycle after shutdown"
        );
    }
}
