use super::*;
use super::pty_hub::{
    resolve_connectable_pty_socket, DetachEscapeFilter, LocalPtyClientMsg, LocalPtyServerMsg, PtyHub,
};
use crate::cloud::client::load_cloud_auth;
use crate::relay::host::RelayHostHandle;
use aos_mcp_gateway::relay::SessionMode;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

const DETACH_PREFIX_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(300);

#[derive(Debug, Clone)]
pub(super) struct PtyShareOptions {
    pub runtime_dir: PathBuf,
    pub session_id: String,
    pub project_name: String,
    pub agent_kind: String,
    pub share: bool,
    pub local_only: bool,
    pub headless_detached: bool,
}

pub(super) struct CommandLaunchContext<'a> {
    pub program: &'a str,
    pub args: &'a [String],
    pub cwd: &'a Path,
    pub envs: &'a [(String, String)],
    pub inherit_fds: &'a [libc::c_int],
    pub session_dir: &'a Path,
    pub agent_home: &'a Path,
    pub host_home: &'a Path,
    pub orig_command: &'a [String],
    pub host_project: &'a Path,
    pub shadow: &'a Path,
    pub telemetry: Option<&'a ExitTelemetryContext>,
    pub exit_code_on_changes: bool,
}

pub(super) struct CommandExitContext<'a> {
    pub session_dir: &'a Path,
    pub agent_home: &'a Path,
    pub host_home: &'a Path,
    pub orig_command: &'a [String],
    pub host_project: &'a Path,
    pub shadow: &'a Path,
    pub telemetry: Option<&'a ExitTelemetryContext>,
    pub exit_code_on_changes: bool,
}

pub(super) async fn finalize_command_exit(code: i32, ctx: &CommandExitContext<'_>) -> i32 {
    sync_credentials(ctx.agent_home, ctx.host_home, ctx.orig_command);
    let started_at_ms = read_session_created_at_ms(ctx.session_dir);
    let detected_conv = detect_session_conversation_id(
        ctx.orig_command,
        ctx.agent_home,
        ctx.host_home,
        started_at_ms,
    );
    let pending = print_exit_summary(
        ctx.session_dir,
        ctx.host_project,
        ctx.shadow,
        ctx.telemetry,
        detected_conv.as_deref(),
    )
    .await;
    let effective = if code == 0 && pending > 0 && ctx.exit_code_on_changes {
        10
    } else {
        code
    };
    update_session_state_with_conversation(
        ctx.session_dir,
        "exited",
        Some(effective),
        detected_conv.as_deref(),
    );
    effective
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(super) async fn run_plain_command(ctx: CommandLaunchContext<'_>) -> anyhow::Result<i32> {
    let mut cmd = Command::new(ctx.program);
    cmd.args(ctx.args)
        .current_dir(ctx.cwd)
        .env_clear()
        .kill_on_drop(true);
    #[cfg(unix)]
    cmd.process_group(0);
    for (key, value) in ctx.envs {
        cmd.env(key, value);
    }
    let mut child = cmd.spawn()?;
    let pid = child.id().unwrap_or(0);
    let mut wait = Box::pin(child.wait());
    let status = loop {
        tokio::select! {
            status = &mut wait => {
                break status?;
            }
            signal = tokio::signal::ctrl_c() => {
                if signal.is_err() {
                    if pid > 0 {
                        // SAFETY: `pid > 0` is verified and `child` is its own process group leader.
                        unsafe {
                            if libc::kill(-(pid as libc::pid_t), libc::SIGKILL) != 0 {
                                libc::kill(pid as libc::pid_t, libc::SIGKILL);
                            }
                        }
                    }
                    break wait.await?;
                }
                if pid > 0 {
                    // SAFETY: `pid > 0` is verified and `child` has not been reaped yet.
                    unsafe {
                        if libc::kill(-(pid as libc::pid_t), libc::SIGINT) != 0 {
                            libc::kill(pid as libc::pid_t, libc::SIGINT);
                        }
                    }
                }
            }
        }
    };
    let code = exit_code(status);
    Ok(finalize_command_exit(
        code,
        &CommandExitContext {
            session_dir: ctx.session_dir,
            agent_home: ctx.agent_home,
            host_home: ctx.host_home,
            orig_command: ctx.orig_command,
            host_project: ctx.host_project,
            shadow: ctx.shadow,
            telemetry: ctx.telemetry,
            exit_code_on_changes: ctx.exit_code_on_changes,
        },
    )
    .await)
}

fn spawn_stdin_reader(
    in_tx: tokio::sync::mpsc::Sender<Vec<u8>>,
    detach_tx: tokio::sync::oneshot::Sender<()>,
) {
    std::thread::spawn(move || {
        use std::io::Read;
        let mut input = std::io::stdin();
        let mut buf = [0u8; 1024];
        let mut filter = DetachEscapeFilter::new();
        loop {
            if let Some(rem) = filter.remaining_timeout(DETACH_PREFIX_TIMEOUT) {
                let ms = rem.as_millis().min(i32::MAX as u128) as libc::c_int;
                let mut pfd = libc::pollfd {
                    fd: libc::STDIN_FILENO,
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: `&mut pfd` points to a valid `pollfd` struct of length 1.
                let rc = unsafe { libc::poll(&mut pfd, 1, ms) };
                if rc == 0 {
                    if let Some(b) = filter.flush_if_expired(DETACH_PREFIX_TIMEOUT) {
                        if in_tx.blocking_send(vec![b]).is_err() {
                            break;
                        }
                    }
                    continue;
                }
                if rc < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        if let Some(b) = filter.flush_if_expired(DETACH_PREFIX_TIMEOUT) {
                            if in_tx.blocking_send(vec![b]).is_err() {
                                break;
                            }
                        }
                        continue;
                    }
                    break;
                }
            }
            match input.read(&mut buf) {
                Ok(0) => {
                    if let Some(b) = filter.flush_pending() {
                        let _ = in_tx.blocking_send(vec![b]);
                    }
                    break;
                }
                Ok(n) => {
                    let (forward, detached) = filter.feed(&buf[..n]);
                    if !forward.is_empty() && in_tx.blocking_send(forward).is_err() {
                        break;
                    }
                    if detached {
                        let _ = detach_tx.send(());
                        break;
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
    });
}

pub(super) enum LocalPtyClientOutcome {
    Detached,
    Exited(Option<i32>),
}

pub(super) async fn run_local_pty_socket_client(
    session_id: &str,
    sock_path: &Path,
) -> anyhow::Result<LocalPtyClientOutcome> {
    let target = resolve_connectable_pty_socket(sock_path);
    let stream = tokio::net::UnixStream::connect(&target)
        .await
        .with_context(|| format!("connecting to local PTY socket {}", target.display()))?;
    let (read_half, mut write_half) = stream.into_split();

    let mut raw_guard = Some(RawTerminalGuard::enter(libc::STDIN_FILENO));
    let ws = terminal_size();
    let init_resize = serde_json::to_string(&LocalPtyClientMsg::Resize {
        cols: ws.ws_col,
        rows: ws.ws_row,
    })? + "\n";
    let _ = write_half.write_all(init_resize.as_bytes()).await;
    let _ = write_half.flush().await;

    let (in_tx, mut in_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(128);
    let (detach_tx, mut detach_rx) = tokio::sync::oneshot::channel::<()>();
    spawn_stdin_reader(in_tx, detach_tx);

    let mut reader = BufReader::new(read_half);
    let mut sigwinch =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::window_change())?;
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut stdout = std::io::stdout();
    let mut line = String::new();

    loop {
        line.clear();
        tokio::select! {
            read_res = reader.read_line(&mut line) => {
                match read_res {
                    Ok(0) => {
                        drop(raw_guard.take());
                        return Ok(LocalPtyClientOutcome::Exited(None));
                    }
                    Ok(_) => {
                        let Ok(msg) = serde_json::from_str::<LocalPtyServerMsg>(line.trim()) else {
                            continue;
                        };
                        match msg {
                            LocalPtyServerMsg::Replay { data_b64, .. }
                            | LocalPtyServerMsg::Out { data_b64 } => {
                                if let Ok(bytes) = B64.decode(data_b64.trim()) {
                                    use std::io::Write;
                                    let _ = stdout.write_all(&bytes);
                                    let _ = stdout.flush();
                                }
                            }
                            LocalPtyServerMsg::Exited { code } => {
                                drop(raw_guard.take());
                                return Ok(LocalPtyClientOutcome::Exited(Some(code)));
                            }
                        }
                    }
                    Err(_) => {
                        drop(raw_guard.take());
                        return Ok(LocalPtyClientOutcome::Exited(None));
                    }
                }
            }
            _ = &mut detach_rx => {
                let detach_line = serde_json::to_string(&LocalPtyClientMsg::Detach)? + "\n";
                let _ = write_half.write_all(detach_line.as_bytes()).await;
                let _ = write_half.flush().await;
                drop(raw_guard.take());
                eprintln!(
                    "\r\n[Aegis local terminal detached; session '{}' continues running — reattach with `aegis-os attach {}`]",
                    session_id, session_id
                );
                return Ok(LocalPtyClientOutcome::Detached);
            }
            Some(bytes) = in_rx.recv() => {
                let msg_line = serde_json::to_string(&LocalPtyClientMsg::Input {
                    data_b64: B64.encode(bytes),
                })? + "\n";
                if write_half.write_all(msg_line.as_bytes()).await.is_err() {
                    drop(raw_guard.take());
                    return Ok(LocalPtyClientOutcome::Exited(None));
                }
                let _ = write_half.flush().await;
            }
            _ = sigwinch.recv() => {
                let ws = terminal_size();
                let msg_line = serde_json::to_string(&LocalPtyClientMsg::Resize {
                    cols: ws.ws_col,
                    rows: ws.ws_row,
                })? + "\n";
                let _ = write_half.write_all(msg_line.as_bytes()).await;
                let _ = write_half.flush().await;
            }
            _ = tokio::signal::ctrl_c() => {
                let msg_line = serde_json::to_string(&LocalPtyClientMsg::Signal {
                    signal: libc::SIGINT,
                })? + "\n";
                let _ = write_half.write_all(msg_line.as_bytes()).await;
                let _ = write_half.flush().await;
            }
            _ = sigterm.recv() => {
                let msg_line = serde_json::to_string(&LocalPtyClientMsg::Signal {
                    signal: libc::SIGTERM,
                })? + "\n";
                let _ = write_half.write_all(msg_line.as_bytes()).await;
                let _ = write_half.flush().await;
            }
        }
    }
}

pub(crate) struct RawTerminalGuard {
    pub(crate) fd: libc::c_int,
    pub(crate) orig: Option<libc::termios>,
}

impl RawTerminalGuard {
    pub(crate) fn enter(fd: libc::c_int) -> Self {
        // SAFETY: `libc::termios` is a C POD struct valid when zero-initialized.
        let mut orig: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: `&mut orig` is a valid `libc::termios` buffer; `tcgetattr` fails cleanly if `fd` is not a TTY.
        if unsafe { libc::tcgetattr(fd, &mut orig) } != 0 {
            return Self { fd, orig: None };
        }
        let mut raw = orig;
        // SAFETY: `fd` was verified as a TTY by `tcgetattr` and `raw` is a valid initialized `termios`.
        unsafe {
            libc::cfmakeraw(&mut raw);
            let _ = libc::tcsetattr(fd, libc::TCSANOW, &raw);
        }
        Self {
            fd,
            orig: Some(orig),
        }
    }
}

impl Drop for RawTerminalGuard {
    fn drop(&mut self) {
        if let Some(ref orig) = self.orig.take() {
            // SAFETY: `self.fd` was a valid TTY when `orig` was captured by `tcgetattr`.
            unsafe {
                let _ = libc::tcsetattr(self.fd, libc::TCSADRAIN, orig);
            }
        }
    }
}

pub(super) async fn run_pty_command(
    ctx: CommandLaunchContext<'_>,
    share_opts: &PtyShareOptions,
) -> anyhow::Result<i32> {
    let winsize = terminal_size();
    let (hub, mut wait_handle) = PtyHub::spawn(
        ctx.program,
        ctx.args,
        ctx.cwd,
        ctx.envs,
        ctx.inherit_fds,
        winsize,
        Some(ctx.session_dir),
    )?;

    let relay_handle: Option<RelayHostHandle> = if share_opts.local_only {
        None
    } else if let Some(auth) = load_cloud_auth(&share_opts.runtime_dir) {
        match RelayHostHandle::start(
            &share_opts.runtime_dir,
            auth,
            hub.clone(),
            share_opts.session_id.clone(),
            share_opts.agent_kind.clone(),
            share_opts.project_name.clone(),
            None,
            SessionMode::Pty,
        )
        .await
        {
            Ok(h) => {
                let web_app_url = load_cloud_auth(&share_opts.runtime_dir)
                    .map(|a| format!("{}/app", crate::cloud::client::api_base(&a.endpoint)));
                eprintln!(
                    "  relay:   E2EE shared session ready (`aegis-os attach {}`)",
                    share_opts.session_id
                );
                if let Some(url) = web_app_url {
                    let has_paired_client = crate::relay::device::load_local_device_store(&share_opts.runtime_dir)
                        .is_some_and(|s| s.trusted_peers.iter().any(|p| !p.is_root && !p.revoked));
                    if has_paired_client {
                        eprintln!("  console: {url}");
                    } else {
                        eprintln!("  console: {url} (run `aegis-os devices pair` for a 1-click phone/browser QR link)");
                    }
                }
                Some(h)
            }
            Err(err) if share_opts.share => {
                hub.shutdown_async().await;
                return Err(err).context("starting E2EE cloud relay for --share");
            }
            Err(err) => {
                eprintln!("  relay:   disabled ({})", err);
                None
            }
        }
    } else if share_opts.share {
        hub.shutdown_async().await;
        anyhow::bail!(
            "aos run --share requires cloud login (`aegis-os cloud login` or `aegis-os cloud subscribe`)"
        );
    } else {
        None
    };

    let mut local_attached = !share_opts.headless_detached;
    let stdin_is_tty = std::io::stdin().is_terminal();
    let mut raw_guard = if local_attached && stdin_is_tty {
        Some(RawTerminalGuard::enter(libc::STDIN_FILENO))
    } else {
        None
    };

    let (_, _, initial_replay, mut out_rx) = hub.subscribe_and_snapshot();
    if local_attached && !initial_replay.is_empty() {
        use std::io::Write;
        let mut out = std::io::stdout();
        let _ = out.write_all(&initial_replay);
        let _ = out.flush();
    }
    let (in_tx, mut in_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(128);
    let (detach_tx, mut detach_rx) = tokio::sync::oneshot::channel::<()>();
    let mut detach_enabled = local_attached && stdin_is_tty;
    let mut stdin_open = local_attached && stdin_is_tty;

    if local_attached && stdin_is_tty {
        spawn_stdin_reader(in_tx, detach_tx);
    } else {
        drop(in_tx);
        drop(detach_tx);
    }

    let mut first_interrupt = true;
    let mut sigwinch =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::window_change())?;
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut stdout = std::io::stdout();

    let status = loop {
        tokio::select! {
            res = &mut wait_handle => {
                break res??;
            }
            res = &mut detach_rx, if local_attached && detach_enabled => {
                detach_enabled = false;
                if res.is_ok() {
                    local_attached = false;
                    drop(raw_guard.take());
                    eprintln!(
                        "\r\n[Aegis local terminal detached; session '{}' continues running — reattach with `aegis-os attach {}`]",
                        share_opts.session_id, share_opts.session_id
                    );
                }
            }
            chunk = out_rx.recv(), if local_attached => {
                match chunk {
                    Ok(bytes) => {
                        use std::io::Write;
                        if stdout.write_all(&bytes).is_err() {
                            local_attached = false;
                            drop(raw_guard.take());
                        }
                        let _ = stdout.flush();
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        local_attached = false;
                    }
                }
            }
            maybe_bytes = in_rx.recv(), if local_attached && stdin_open => {
                match maybe_bytes {
                    Some(bytes) => {
                        let _ = hub.send_input(bytes).await;
                    }
                    None => {
                        stdin_open = false;
                    }
                }
            }
            signal = tokio::signal::ctrl_c(), if local_attached => {
                if signal.is_err() {
                    break wait_handle.await??;
                }
                let sig = if first_interrupt { libc::SIGINT } else { libc::SIGKILL };
                first_interrupt = false;
                hub.signal_sync(sig);
            }
            _ = sigwinch.recv(), if local_attached && stdin_is_tty => {
                hub.resize_sync(terminal_size());
            }
            _ = sigterm.recv() => {
                hub.signal_sync(libc::SIGTERM);
            }
        }
    };

    drop(raw_guard.take());
    if let Some(rh) = relay_handle {
        rh.shutdown().await;
    }
    hub.shutdown_async().await;

    let code = exit_code(status);
    Ok(finalize_command_exit(
        code,
        &CommandExitContext {
            session_dir: ctx.session_dir,
            agent_home: ctx.agent_home,
            host_home: ctx.host_home,
            orig_command: ctx.orig_command,
            host_project: ctx.host_project,
            shadow: ctx.shadow,
            telemetry: ctx.telemetry,
            exit_code_on_changes: ctx.exit_code_on_changes,
        },
    )
    .await)
}

pub(super) fn exit_code(status: ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return 128 + signal;
        }
    }
    1
}
