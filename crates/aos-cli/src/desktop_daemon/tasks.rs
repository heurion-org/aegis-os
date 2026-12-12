use super::handlers::{find_pending_cow_session, resolve_repo_root_async};
use super::*;
use crate::adapter_manifest::resolve_agent_for_role;
use std::process::Stdio;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::OwnedSemaphorePermit;
use uuid::Uuid;

const MAX_TASK_PIPE_LINE_BYTES: usize = 64 * 1024;

pub(super) async fn read_bounded_pipe_lines<R: tokio::io::AsyncRead + Unpin>(
    reader: R,
    is_stderr: bool,
    tx: tokio::sync::mpsc::Sender<(bool, String)>,
) {
    let mut reader = BufReader::new(reader);
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let mut read_any = false;
        let mut truncated = false;
        loop {
            let avail = match reader.fill_buf().await {
                Ok(b) => b,
                Err(_) => return,
            };
            if avail.is_empty() {
                if !read_any {
                    return;
                }
                break;
            }
            if let Some(nl) = avail.iter().position(|&b| b == b'\n') {
                let take_len = nl.min(MAX_TASK_PIPE_LINE_BYTES.saturating_sub(buf.len()));
                buf.extend_from_slice(&avail[..take_len]);
                if nl > take_len {
                    truncated = true;
                }
                reader.consume(nl + 1);
                break;
            } else {
                let len = avail.len();
                let take_len = len.min(MAX_TASK_PIPE_LINE_BYTES.saturating_sub(buf.len()));
                buf.extend_from_slice(&avail[..take_len]);
                if len > take_len {
                    truncated = true;
                }
                read_any = true;
                reader.consume(len);
            }
        }
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
        let mut line = String::from_utf8_lossy(&buf).into_owned();
        if truncated {
            line.push_str("...[truncated]");
        }
        if tx.send((is_stderr, line)).await.is_err() {
            return;
        }
    }
}

pub(super) struct DesktopTaskParams {
    pub(super) task_id: String,
    pub(super) workspace_id: String,
    pub(super) target_dir: PathBuf,
    pub(super) org_id: String,
    pub(super) role: String,
    pub(super) enforcement: String,
    pub(super) repo_label: Option<String>,
    pub(super) resolved_agent: String,
    pub(super) prompt: String,
    pub(super) doc_refs: Vec<String>,
}

#[derive(Deserialize)]
pub(super) struct CreateTaskRequest {
    #[serde(default = "default_role")]
    role: String,
    agent_override: Option<String>,
    repo: Option<String>,
    prompt: String,
    #[serde(default)]
    doc_refs: Vec<String>,
    #[serde(default)]
    enforcement: Option<String>,
}

fn default_role() -> String {
    "writer".to_string()
}

fn truncate_log(raw: &str, max_bytes: usize) -> String {
    if raw.len() <= max_bytes {
        return raw.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…\n[truncated {} bytes]", &raw[..end], raw.len() - end)
}

pub(super) fn normalize_task_enforcement(raw: Option<&str>) -> String {
    match raw.map(str::trim).map(str::to_ascii_lowercase).as_deref() {
        Some("isolated") => "isolated".to_string(),
        Some("direct") | Some("unsandboxed") => "direct".to_string(),
        _ => "enforced".to_string(),
    }
}

fn resolve_aegis_binary(override_bin: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = override_bin.filter(|p| p.is_file()) {
        return Some(p.to_path_buf());
    }
    if let Ok(exe) = std::env::current_exe() {
        let is_cli = exe
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|name| {
                matches!(name, "aegis-os" | "aos" | "aegis-os.exe") || name.starts_with("aegis-os-")
            });
        if is_cli && exe.is_file() {
            return Some(exe);
        }
    }
    if let Some(env_bin) = std::env::var_os("AOS_BIN") {
        let p = PathBuf::from(env_bin);
        if p.is_file() {
            return Some(p);
        }
    }
    crate::launcher::find_in_path("aegis-os")
}

fn format_prompt_with_doc_refs(prompt: &str, doc_refs: &[String]) -> String {
    let trimmed = prompt.trim();
    if trimmed.is_empty()
        || doc_refs.is_empty()
        || trimmed.starts_with("[Workspace context files:")
    {
        return prompt.to_string();
    }
    let refs = doc_refs
        .iter()
        .map(|r| {
            let t = r.trim();
            if t.starts_with('@') {
                t.to_string()
            } else {
                format!("@{t}")
            }
        })
        .collect::<Vec<_>>()
        .join(", ");
    format!("[Workspace context files: {refs}]\n\n{trimmed}")
}

fn build_headless_agent_args(agent_id: &str, prompt: &str) -> Vec<String> {
    match agent_id {
        "claude" => vec!["-p".into(), prompt.into()],
        "opencode" => vec!["run".into(), prompt.into()],
        "codex" => vec!["exec".into(), prompt.into()],
        "gemini" => vec!["-p".into(), prompt.into()],
        _ => vec!["--headless".into(), prompt.into()],
    }
}

pub(super) fn build_desktop_task_command(
    aegis_bin: Option<&Path>,
    runtime_dir: &Path,
    params: &DesktopTaskParams,
    agent_binary: &str,
    prompt: &str,
) -> std::result::Result<(String, Vec<String>), String> {
    let agent_args = build_headless_agent_args(&params.resolved_agent, prompt);
    if params.enforcement == "direct" {
        return Ok((agent_binary.to_string(), agent_args));
    }
    let Some(aegis_exe) = resolve_aegis_binary(aegis_bin) else {
        return Err(
            "unable to locate `aegis-os` executable to launch task in CoW + OS sandbox"
                .to_string(),
        );
    };
    let mut args = vec![
        "--org".to_string(),
        params.org_id.clone(),
        "--agent".to_string(),
        params.resolved_agent.clone(),
        "--client".to_string(),
        params.resolved_agent.clone(),
        "--role".to_string(),
        params.role.clone(),
        "--workspace".to_string(),
        params.target_dir.display().to_string(),
        "--runtime-dir".to_string(),
        runtime_dir.display().to_string(),
        "run".to_string(),
        "--mode".to_string(),
        "implement".to_string(),
    ];
    if params.enforcement == "isolated" {
        args.push("--isolated".to_string());
    } else {
        args.push("--enforcement".to_string());
        args.push(params.enforcement.clone());
    }
    args.push("--".to_string());
    args.push(agent_binary.to_string());
    args.extend(agent_args);
    Ok((aegis_exe.display().to_string(), args))
}

pub(super) fn extract_session_id_from_stderr_line(line: &str) -> Option<String> {
    let trimmed = line.trim();
    let rest = trimmed.strip_prefix("session:")?.trim();
    let token = rest.split_whitespace().next()?;
    if token.starts_with("ses_") && token.len() > 4 {
        Some(token.to_string())
    } else {
        None
    }
}

pub(super) fn is_aegis_launcher_banner_line(line: &str) -> bool {
    let trimmed = line.trim_start();
    line.starts_with("Aegis · ")
        || [
            "session:",
            "project:",
            "shadow:",
            "git:",
            "network:",
            "profile:",
            "mode:",
            "broker:",
            "mcp:",
            "approvals:",
        ]
        .iter()
        .any(|prefix| trimmed.starts_with(prefix))
}

async fn append_task_step(
    state: &DesktopDaemonState,
    task_id: &str,
    status: Option<&str>,
    kind: &str,
    summary: String,
    detail: Option<String>,
    raw_log: Option<String>,
) {
    let mut guard = state.tasks.write().await;
    if let Some(task) = guard.get_mut(task_id) {
        if let Some(st) = status {
            task.status = st.to_string();
        }
        let seq = task.steps.last().map(|s| s.seq + 1).unwrap_or(1);
        task.steps.push(DesktopTaskStep {
            seq,
            kind: kind.to_string(),
            summary,
            detail,
            raw_log,
            timestamp: Utc::now().to_rfc3339(),
        });
    }
    drop(guard);
    state.task_notify.notify_waiters();
}

async fn attach_session_to_task(
    state: &DesktopDaemonState,
    task_id: &str,
    target_dir: &Path,
    session_id: &str,
) {
    let tdir = target_dir.to_path_buf();
    let canon = tokio::task::spawn_blocking(move || {
        std::fs::canonicalize(&tdir).unwrap_or(tdir)
    })
    .await
    .unwrap_or_else(|_| target_dir.to_path_buf());
    state
        .workspace_sessions
        .write()
        .await
        .insert(canon, session_id.to_string());
    let mut guard = state.tasks.write().await;
    if let Some(task) = guard.get_mut(task_id) {
        task.session_id = Some(session_id.to_string());
    }
    drop(guard);
    state.task_notify.notify_waiters();
}

fn first_line_preview(raw: &str, max_bytes: usize) -> String {
    raw.lines()
        .find(|l| !l.trim().is_empty())
        .map(|l| truncate_log(l.trim(), max_bytes))
        .unwrap_or_else(|| "Received streamed output".to_string())
}

async fn terminate_task_child(child: &mut tokio::process::Child, child_pid: Option<u32>) {
    #[cfg(unix)]
    if let Some(pid) = child_pid {
        if pid > 1 {
            // SAFETY: `child` was spawned with `.process_group(0)` and `pid > 1`, so
            // negating `pid` targets only the child's dedicated process group for SIGKILL.
            unsafe {
                libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
            }
        }
    }
    let _ = child.kill().await;
    let _ = child.wait().await;
}

struct TaskCancelGuard {
    state: DesktopDaemonState,
    task_id: String,
}

impl Drop for TaskCancelGuard {
    fn drop(&mut self) {
        let state = self.state.clone();
        let task_id = self.task_id.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                state.task_cancels.write().await.remove(&task_id);
            });
        }
    }
}

fn append_capped(buf: &mut String, line: &str, cap_bytes: usize) {
    if !buf.is_empty() {
        buf.push('\n');
    }
    if buf.len() + line.len() <= cap_bytes {
        buf.push_str(line);
    } else {
        let remaining = cap_bytes.saturating_sub(buf.len());
        let mut end = remaining;
        while end > 0 && !line.is_char_boundary(end) {
            end -= 1;
        }
        buf.push_str(&line[..end]);
    }
}

pub(super) async fn execute_desktop_task(
    state: DesktopDaemonState,
    _task_permit: OwnedSemaphorePermit,
    params: DesktopTaskParams,
    mut cancel_rx: tokio::sync::watch::Receiver<bool>,
) {
    let _cancel_guard = TaskCancelGuard {
        state: state.clone(),
        task_id: params.task_id.clone(),
    };
    if *cancel_rx.borrow() {
        return;
    }

    let task_started_ms = Utc::now().timestamp_millis();
    let scope_desc = params
        .repo_label
        .as_deref()
        .map(|r| format!("child repo `{r}`"))
        .unwrap_or_else(|| "workspace root".to_string());
    let refs_desc = if params.doc_refs.is_empty() {
        scope_desc.clone()
    } else {
        format!("{scope_desc} · {}", params.doc_refs.join(", "))
    };
    append_task_step(
        &state,
        &params.task_id,
        Some("running"),
        "file_read",
        format!(
            "Preparing {} CoW sandbox context in {refs_desc}",
            params.enforcement
        ),
        Some(params.target_dir.display().to_string()),
        None,
    )
    .await;

    if *cancel_rx.borrow() {
        return;
    }

    if state.simulate_tasks {
        append_task_step(
            &state,
            &params.task_id,
            Some("completed"),
            "completed",
            format!("`{}` completed task (dry-run mode)", params.resolved_agent),
            Some(params.prompt),
            None,
        )
        .await;
        return;
    }

    let ws_opt = {
        let guard = state.workspaces.read().await;
        guard.get(&params.workspace_id).cloned()
    };
    if let Some(ws) = ws_opt.filter(|w| w.mode == "cloud") {
        if let Some(binding) = resolve_cloud_binding_for_workspace(&state.runtime_dir, &ws.path) {
            match sync_workspace_bundle_to_cloud(&ws, &binding).await {
                Ok(outcome) => {
                    append_task_step(
                        &state,
                        &params.task_id,
                        None,
                        "cloud_sync",
                        format!(
                            "Pre-synced {} file(s) to cloud workspace `{}` per sync policy (CRDT: {}, Blob: {}, skipped LocalOnly: {})",
                            outcome.uploaded_files_count,
                            binding.workspace_id,
                            outcome.stats.cloud_crdt,
                            outcome.stats.cloud_blob,
                            outcome.stats.skipped_local_only,
                        ),
                        Some(format!(
                            "endpoint={} org_id={} workspace_id={}",
                            binding.endpoint, binding.org_id, binding.workspace_id
                        )),
                        None,
                    )
                    .await;
                }
                Err(err) => {
                    append_task_step(
                        &state,
                        &params.task_id,
                        None,
                        "cloud_sync",
                        format!("Cloud pre-sync failed (degraded to local execution): {err}"),
                        Some(format!(
                            "endpoint={} org_id={} workspace_id={}",
                            binding.endpoint, binding.org_id, binding.workspace_id
                        )),
                        None,
                    )
                    .await;
                }
            }
        }
    }

    if *cancel_rx.borrow() {
        return;
    }

    let home_dir = state.home_dir.clone();
    let statuses = tokio::task::spawn_blocking(move || probe_desktop_agents_with(&home_dir, false))
        .await
        .unwrap_or_default();
    let agent_status = statuses
        .into_iter()
        .find(|s| s.id == params.resolved_agent)
        .filter(|s| s.installed);

    let agent_binary = match agent_status {
        Some(st) => st
            .binary_path
            .unwrap_or_else(|| params.resolved_agent.clone()),
        None if state.aegis_bin.is_some() => params.resolved_agent.clone(),
        None => {
            let install_hint = builtin_desktop_agents()
                .into_iter()
                .find(|s| s.id == params.resolved_agent)
                .map(|s| {
                    let cmd = if cfg!(target_os = "macos") {
                        s.install_recipe.macos.join(" ")
                    } else {
                        s.install_recipe.linux.join(" ")
                    };
                    format!("Install `{}` first: `{cmd}`", params.resolved_agent)
                })
                .unwrap_or_else(|| format!("Local `{}` executable not found", params.resolved_agent));
            append_task_step(
                &state,
                &params.task_id,
                Some("failed"),
                "failed",
                format!("Unable to start `{}`: agent not installed", params.resolved_agent),
                Some(install_hint),
                None,
            )
            .await;
            return;
        }
    };

    let effective_prompt = format_prompt_with_doc_refs(&params.prompt, &params.doc_refs);
    let (program, args) = match build_desktop_task_command(
        state.aegis_bin.as_deref(),
        &state.runtime_dir,
        &params,
        &agent_binary,
        &effective_prompt,
    ) {
        Ok(pair) => pair,
        Err(msg) => {
            append_task_step(
                &state,
                &params.task_id,
                Some("failed"),
                "failed",
                format!("Unable to build launch command for `{}`", params.resolved_agent),
                Some(msg),
                None,
            )
            .await;
            return;
        }
    };

    let DesktopTaskParams {
        task_id,
        target_dir,
        enforcement,
        repo_label,
        resolved_agent,
        ..
    } = params;

    let mut cmd = tokio::process::Command::new(&program);
    cmd.args(&args)
        .current_dir(&target_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    cmd.process_group(0);
    if state.aegis_bin.is_some() && enforcement != "direct" && repo_label.is_none() {
        let tdir_umbrella = target_dir.clone();
        let is_umbrella = tokio::task::spawn_blocking(move || {
            crate::launcher::detect_umbrella_workspace(&tdir_umbrella).is_some()
        })
        .await
        .unwrap_or(false);
        if is_umbrella {
            cmd.env("AOS_ALLOW_UMBRELLA_WORKSPACE", "1");
        }
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            append_task_step(
                &state,
                &task_id,
                Some("failed"),
                "failed",
                format!("Failed to start `{resolved_agent}`"),
                Some(err.to_string()),
                None,
            )
            .await;
            return;
        }
    };

    let child_pid = child.id();
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let (tx, mut rx) = tokio::sync::mpsc::channel::<(bool, String)>(256);

    if let Some(out) = stdout_pipe {
        let tx_out = tx.clone();
        tokio::spawn(read_bounded_pipe_lines(out, false, tx_out));
    }
    if let Some(err) = stderr_pipe {
        let tx_err = tx.clone();
        tokio::spawn(read_bounded_pipe_lines(err, true, tx_err));
    }
    drop(tx);

    let timeout_secs: u64 = std::env::var("AOS_DESKTOP_TASK_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|&s| s > 0)
        .unwrap_or(300);

    let mut captured_session_id: Option<String> = None;
    let mut full_stdout = String::new();
    let mut full_stderr = String::new();
    let mut pending_stdout = String::new();
    let mut pending_stderr = String::new();
    let mut streamed_chunks = false;

    let flush_stdout = |pending: &mut String, streamed: &mut bool| -> Option<String> {
        if pending.trim().is_empty() {
            pending.clear();
            return None;
        }
        *streamed = true;
        Some(std::mem::take(pending))
    };

    let flush_stderr = |pending: &mut String| -> Option<String> {
        if pending.trim().is_empty() {
            pending.clear();
            return None;
        }
        Some(std::mem::take(pending))
    };

    enum StreamWaitOutcome {
        Exited(std::io::Result<std::process::ExitStatus>),
        Cancelled,
    }

    let stream_res = tokio::time::timeout(Duration::from_secs(timeout_secs), async {
        let mut tick = tokio::time::interval(Duration::from_millis(350));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut cancelled = *cancel_rx.borrow();
        loop {
            if cancelled {
                break;
            }
            tokio::select! {
                _ = cancel_rx.changed() => {
                    if *cancel_rx.borrow() {
                        cancelled = true;
                        break;
                    }
                }
                msg = rx.recv() => {
                    match msg {
                        Some((is_stderr, line)) => {
                            if is_stderr {
                                if captured_session_id.is_none() {
                                    if let Some(sid) = extract_session_id_from_stderr_line(&line) {
                                        captured_session_id = Some(sid.clone());
                                        attach_session_to_task(&state, &task_id, &target_dir, &sid).await;
                                        append_task_step(
                                            &state,
                                            &task_id,
                                            None,
                                            "session_started",
                                            format!("CoW sandbox session started ({sid})"),
                                            Some(format!("enforcement={enforcement}")),
                                            None,
                                        )
                                        .await;
                                        continue;
                                    }
                                }
                                if !is_aegis_launcher_banner_line(&line) {
                                    append_capped(&mut full_stderr, &line, 16 * 1024);
                                    append_capped(&mut pending_stderr, &line, 4096);
                                }
                            } else {
                                append_capped(&mut full_stdout, &line, 64 * 1024);
                                append_capped(&mut pending_stdout, &line, 4096);
                                if pending_stdout.len() >= 1024 {
                                    if let Some(chunk) = flush_stdout(&mut pending_stdout, &mut streamed_chunks) {
                                        append_task_step(
                                            &state,
                                            &task_id,
                                            None,
                                            "output",
                                            first_line_preview(&chunk, 120),
                                            None,
                                            Some(chunk),
                                        )
                                        .await;
                                    }
                                }
                            }
                        }
                        None => break,
                    }
                }
                _ = tick.tick() => {
                    if let Some(chunk) = flush_stdout(&mut pending_stdout, &mut streamed_chunks) {
                        append_task_step(
                            &state,
                            &task_id,
                            None,
                            "output",
                            first_line_preview(&chunk, 120),
                            None,
                            Some(chunk),
                        )
                        .await;
                    }
                    if let Some(err_chunk) = flush_stderr(&mut pending_stderr) {
                        append_task_step(
                            &state,
                            &task_id,
                            None,
                            "stderr",
                            first_line_preview(&err_chunk, 120),
                            None,
                            Some(err_chunk),
                        )
                        .await;
                    }
                }
            }
        }

        if cancelled {
            return StreamWaitOutcome::Cancelled;
        }

        if let Some(chunk) = flush_stdout(&mut pending_stdout, &mut streamed_chunks) {
            append_task_step(
                &state,
                &task_id,
                None,
                "output",
                first_line_preview(&chunk, 120),
                None,
                Some(chunk),
            )
            .await;
        }
        if let Some(err_chunk) = flush_stderr(&mut pending_stderr) {
            append_task_step(
                &state,
                &task_id,
                None,
                "stderr",
                first_line_preview(&err_chunk, 120),
                None,
                Some(err_chunk),
            )
            .await;
        }

        tokio::select! {
            _ = cancel_rx.changed(), if !*cancel_rx.borrow() => StreamWaitOutcome::Cancelled,
            res = child.wait() => {
                if *cancel_rx.borrow() {
                    StreamWaitOutcome::Cancelled
                } else {
                    StreamWaitOutcome::Exited(res)
                }
            }
        }
    })
    .await;

    if captured_session_id.is_none() && enforcement != "direct" {
        let rt_dir = state.runtime_dir.clone();
        let tdir = target_dir.clone();
        let sessions = tokio::task::spawn_blocking(move || {
            crate::launcher::list_sessions_for_workspace(&rt_dir, &tdir)
        })
        .await
        .unwrap_or_default();
        for (_dir, val) in sessions {
            let created_ms = val
                .get("created_at_ms")
                .and_then(|v| v.as_i64())
                .unwrap_or(0);
            if created_ms >= task_started_ms - 1000 {
                if let Some(sid) = val.get("session_id").and_then(|v| v.as_str()) {
                    captured_session_id = Some(sid.to_string());
                    attach_session_to_task(&state, &task_id, &target_dir, sid).await;
                    break;
                }
            }
        }
    }

    match stream_res {
        Ok(StreamWaitOutcome::Cancelled) => {
            terminate_task_child(&mut child, child_pid).await;
        }
        Ok(StreamWaitOutcome::Exited(Ok(exit_status))) => {
            if *cancel_rx.borrow() {
                return;
            }
            let combined = if full_stderr.trim().is_empty() {
                full_stdout.clone()
            } else if full_stdout.trim().is_empty() {
                full_stderr.clone()
            } else if streamed_chunks {
                full_stdout.clone()
            } else {
                format!("{full_stdout}\n--- stderr ---\n{full_stderr}")
            };
            let raw_log = (!combined.trim().is_empty()).then(|| truncate_log(&combined, 32 * 1024));
            if exit_status.success() {
                let mut shadow_count = 0usize;
                if let Some(ref sid) = captured_session_id {
                    if let Some((_, _, diffs, _)) =
                        find_pending_cow_session(&state, &target_dir, Some(sid)).await
                    {
                        shadow_count = diffs.len();
                    }
                }
                let summary = match (captured_session_id.as_deref(), shadow_count) {
                    (Some(sid), n) if n > 0 => {
                        format!("`{resolved_agent}` finished · CoW sandbox produced {n} pending change(s) ({sid})")
                    }
                    (Some(sid), _) => format!("`{resolved_agent}` finished ({sid})"),
                    _ => format!("`{resolved_agent}` task finished"),
                };
                let preview = full_stdout
                    .lines()
                    .find(|l| !l.trim().is_empty())
                    .map(|l| truncate_log(l.trim(), 200));
                append_task_step(
                    &state,
                    &task_id,
                    Some("completed"),
                    "completed",
                    summary,
                    preview,
                    raw_log,
                )
                .await;
            } else {
                append_task_step(
                    &state,
                    &task_id,
                    Some("failed"),
                    "failed",
                    format!("`{resolved_agent}` exited with non-zero status ({:?})", exit_status.code()),
                    full_stderr
                        .lines()
                        .find(|l| !l.trim().is_empty())
                        .map(|l| truncate_log(l.trim(), 200)),
                    raw_log,
                )
                .await;
            }
        }
        Ok(StreamWaitOutcome::Exited(Err(err))) => {
            if *cancel_rx.borrow() {
                return;
            }
            append_task_step(
                &state,
                &task_id,
                Some("failed"),
                "failed",
                format!("Failed waiting for `{resolved_agent}` to exit"),
                Some(err.to_string()),
                None,
            )
            .await;
        }
        Err(_) => {
            terminate_task_child(&mut child, child_pid).await;
            if *cancel_rx.borrow() {
                return;
            }
            append_task_step(
                &state,
                &task_id,
                Some("failed"),
                "failed",
                format!("`{resolved_agent}` timed out after {timeout_secs}s"),
                Some(format!("Task terminated after exceeding {timeout_secs}s timeout")),
                (!full_stdout.trim().is_empty()).then(|| truncate_log(&full_stdout, 16 * 1024)),
            )
            .await;
        }
    }
}

pub(super) fn infer_single_child_repo_for_refs(
    ws: &DesktopWorkspace,
    doc_refs: &[String],
) -> Option<(String, Vec<String>)> {
    if ws.is_git_repo || ws.child_repos.is_empty() {
        return None;
    }
    let mut normalized_repos: Vec<String> = ws
        .child_repos
        .iter()
        .map(|r| {
            r.rel_path
                .trim()
                .trim_start_matches("./")
                .trim_matches('/')
                .to_string()
        })
        .filter(|s| !s.is_empty())
        .collect();
    normalized_repos.sort_by_key(|a| std::cmp::Reverse(a.len()));
    normalized_repos.dedup();
    if normalized_repos.is_empty() {
        return None;
    }

    let cleaned_refs: Vec<String> = doc_refs
        .iter()
        .map(|r| {
            r.trim()
                .trim_start_matches('@')
                .trim_start_matches("./")
                .trim_start_matches('/')
                .to_string()
        })
        .filter(|s| !s.is_empty())
        .collect();

    if cleaned_refs.is_empty() {
        if normalized_repos.len() == 1 {
            return Some((normalized_repos.remove(0), Vec::new()));
        }
        return None;
    }

    let mut matched_repo: Option<String> = None;
    let mut stripped_refs = Vec::with_capacity(cleaned_refs.len());
    for raw_ref in &cleaned_refs {
        let found = normalized_repos.iter().find(|rel| {
            raw_ref == *rel || raw_ref.starts_with(&format!("{rel}/"))
        })?;
        match &matched_repo {
            Some(prev) if prev != found => return None,
            None => matched_repo = Some(found.clone()),
            Some(_) => {}
        }
        let stripped = raw_ref
            .strip_prefix(&format!("{found}/"))
            .map(str::to_string)
            .unwrap_or_else(|| ".".to_string());
        stripped_refs.push(stripped);
    }

    matched_repo.map(|repo| (repo, stripped_refs))
}

pub(super) fn evict_oldest_completed_tasks(tasks: &mut HashMap<String, DesktopTaskRecord>, cap: usize) {
    while tasks.len() >= cap {
        let oldest_completed_id = tasks
            .iter()
            .filter(|(_, record)| {
                matches!(
                    record.status.as_str(),
                    "completed" | "failed" | "cancelled"
                )
            })
            .min_by(|(id_a, a), (id_b, b)| {
                a.created_at
                    .cmp(&b.created_at)
                    .then_with(|| id_a.cmp(id_b))
            })
            .map(|(id, _)| id.clone());
        let Some(id) = oldest_completed_id else {
            break;
        };
        tasks.remove(&id);
    }
}

pub(super) async fn list_workspace_tasks_handler(
    State(state): State<DesktopDaemonState>,
    AxumPath(ws_id): AxumPath<String>,
) -> impl IntoResponse {
    let exists = state.workspaces.read().await.contains_key(&ws_id);
    if !exists {
        return error_response(
            StatusCode::NOT_FOUND,
            "WORKSPACE_NOT_FOUND",
            "workspace not found",
        )
        .into_response();
    }
    let guard = state.tasks.read().await;
    let mut tasks: Vec<DesktopTaskRecord> = guard
        .values()
        .filter(|t| t.workspace_id == ws_id)
        .cloned()
        .collect();
    tasks.sort_by(|a, b| {
        b.created_at
            .cmp(&a.created_at)
            .then_with(|| a.task_id.cmp(&b.task_id))
    });
    Json(json!({
        "workspace_id": ws_id,
        "tasks": tasks,
    }))
    .into_response()
}

pub(super) async fn cancel_task_handler(
    State(state): State<DesktopDaemonState>,
    AxumPath(task_id): AxumPath<String>,
) -> impl IntoResponse {
    {
        let mut guard = state.tasks.write().await;
        let Some(task) = guard.get_mut(&task_id) else {
            return error_response(StatusCode::NOT_FOUND, "TASK_NOT_FOUND", "task not found")
                .into_response();
        };
        if matches!(
            task.status.as_str(),
            "completed" | "failed" | "cancelled"
        ) {
            return error_response(
                StatusCode::CONFLICT,
                "TASK_NOT_CANCELLABLE",
                format!("task '{}' is already {}", task.task_id, task.status),
            )
            .into_response();
        }
        task.status = "cancelled".to_string();
        let seq = task.steps.last().map(|s| s.seq + 1).unwrap_or(1);
        task.steps.push(DesktopTaskStep {
            seq,
            kind: "cancelled".to_string(),
            summary: "Task cancelled by user".to_string(),
            detail: None,
            raw_log: None,
            timestamp: Utc::now().to_rfc3339(),
        });
    }
    state.task_notify.notify_waiters();
    if let Some(tx) = state.task_cancels.write().await.remove(&task_id) {
        let _ = tx.send(true);
    }
    Json(json!({
        "ok": true,
        "task_id": task_id,
        "status": "cancelled",
    }))
    .into_response()
}

pub(super) async fn create_task_handler(
    State(state): State<DesktopDaemonState>,
    AxumPath(ws_id): AxumPath<String>,
    Json(req): Json<CreateTaskRequest>,
) -> impl IntoResponse {
    let Ok(task_permit) = state.task_semaphore.clone().try_acquire_owned() else {
        return error_response(
            StatusCode::TOO_MANY_REQUESTS,
            "TOO_MANY_TASKS",
            "too many concurrent desktop tasks",
        )
        .into_response();
    };
    let ws = {
        let guard = state.workspaces.read().await;
        guard.get(&ws_id).cloned()
    };
    let Some(ws) = ws else {
        return error_response(
            StatusCode::NOT_FOUND,
            "WORKSPACE_NOT_FOUND",
            "workspace not found",
        )
        .into_response();
    };
    let explicit_repo = req.repo.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let (resolved_req_repo, effective_doc_refs) = if let Some(explicit) = explicit_repo {
        (Some(explicit.to_string()), req.doc_refs.clone())
    } else if let Some((inferred, stripped)) = infer_single_child_repo_for_refs(&ws, &req.doc_refs)
    {
        (Some(inferred), stripped)
    } else {
        (None, req.doc_refs.clone())
    };
    let (target_dir, repo_label) =
        match resolve_repo_root_async(&ws, resolved_req_repo.as_deref()).await {
            Ok(res) => res,
            Err(resp) => return resp.into_response(),
        };

    let enforcement = if state.simulate_tasks {
        "dry_run".to_string()
    } else {
        normalize_task_enforcement(req.enforcement.as_deref())
    };
    let home_dir = state.home_dir.clone();
    let statuses = tokio::task::spawn_blocking(move || probe_desktop_agents_with(&home_dir, false))
        .await
        .unwrap_or_default();
    let resolved_agent =
        resolve_agent_for_role(&req.role, req.agent_override.as_deref(), &statuses)
            .or_else(|| req.agent_override.clone().filter(|s| s != "auto"))
            .unwrap_or_else(|| "claude".to_string());
    let task_id = format!("tsk_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let now = Utc::now().to_rfc3339();
    let scope_desc = if !effective_doc_refs.is_empty() {
        if let Some(ref repo) = repo_label {
            format!("child repo {repo} · {}", effective_doc_refs.join(", "))
        } else {
            effective_doc_refs.join(", ")
        }
    } else if let Some(ref repo) = repo_label {
        format!("child repo {repo}")
    } else {
        "workspace root".to_string()
    };
    let step = DesktopTaskStep {
        seq: 1,
        kind: "started".to_string(),
        summary: format!(
            "Assigned to `{}` (role: {}, mode: {}, scope: {})",
            resolved_agent, req.role, enforcement, scope_desc
        ),
        detail: Some(req.prompt.clone()),
        raw_log: None,
        timestamp: now.clone(),
    };
    let task = DesktopTaskRecord {
        task_id: task_id.clone(),
        workspace_id: ws_id.clone(),
        role: req.role.clone(),
        resolved_agent: resolved_agent.clone(),
        prompt: req.prompt.clone(),
        status: "queued".to_string(),
        enforcement: enforcement.clone(),
        session_id: None,
        steps: vec![step],
        created_at: now,
    };
    let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    {
        let mut guard = state.tasks.write().await;
        evict_oldest_completed_tasks(&mut guard, MAX_TRACKED_DESKTOP_TASKS);
        guard.insert(task_id.clone(), task.clone());
    }
    state
        .task_cancels
        .write()
        .await
        .insert(task_id.clone(), cancel_tx);
    state.task_notify.notify_waiters();

    tokio::spawn(execute_desktop_task(
        state,
        task_permit,
        DesktopTaskParams {
            task_id,
            workspace_id: ws_id,
            target_dir,
            org_id: ws.org_id,
            role: req.role,
            enforcement,
            repo_label,
            resolved_agent,
            prompt: req.prompt,
            doc_refs: effective_doc_refs,
        },
        cancel_rx,
    ));

    (StatusCode::CREATED, Json(json!({ "task": task }))).into_response()
}

#[derive(Deserialize)]
pub(super) struct EventsQuery {
    #[serde(default)]
    after: usize,
    #[serde(default)]
    wait_ms: u64,
}

pub(super) async fn task_events_handler(
    State(state): State<DesktopDaemonState>,
    AxumPath(task_id): AxumPath<String>,
    Query(q): Query<EventsQuery>,
) -> impl IntoResponse {
    let wait_ms = q.wait_ms.min(25_000);
    if wait_ms > 0 {
        let notified = state.task_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let should_wait = {
            let guard = state.tasks.read().await;
            guard.get(&task_id).is_some_and(|t| {
                t.steps.last().map(|s| s.seq).unwrap_or(0) <= q.after
                    && !matches!(t.status.as_str(), "completed" | "failed" | "cancelled")
            })
        };
        if should_wait {
            let _ = tokio::time::timeout(Duration::from_millis(wait_ms), notified).await;
        }
    }
    let guard = state.tasks.read().await;
    let Some(task) = guard.get(&task_id) else {
        return error_response(StatusCode::NOT_FOUND, "TASK_NOT_FOUND", "task not found")
            .into_response();
    };
    let sliced: Vec<&DesktopTaskStep> = task.steps.iter().filter(|s| s.seq > q.after).collect();
    (
        StatusCode::OK,
        Json(json!({
            "task_id": task.task_id,
            "status": task.status,
            "events": sliced,
            "next_after": task.steps.last().map(|s| s.seq).unwrap_or(q.after),
        })),
    )
        .into_response()
}
