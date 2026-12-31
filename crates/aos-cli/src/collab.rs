//! Cross-Repo Multi-Agent / Multi-Session Collaboration (`aegis-os collab`).
//!
//! Keeps every session strictly confined to its own repository's OS kernel sandbox and
//! CoW shadow workspace while bridging collaboration across repos via `aos-ipc`:
//! - `status`: unified board of all cross-repo sessions, online IPC peers & A2A tasks
//! - `send`:   send cross-org messages or tracked A2A tasks with optional SHA-256 artifacts
//! - `spawn`:  spawn a sandboxed sibling session in another repo with an A2A task handoff
//! - `diff`:   unified CoW diffs & deterministic bundle SHA-256 across multiple repo sessions
//! - `commit`: atomic all-or-nothing preflight + multi-repo host landing

use anyhow::{bail, Context};
use aos_core::{
    A2ATask, AgentIdentity, IpcEnvelope, IpcKind, MessageDeliveryStatus, PeerInfo,
};
use aos_mcp_gateway::AegisRuntimeKernel;
use aos_vfs::CoWWorkspace;
use clap::Subcommand;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use uuid::Uuid;

const MAX_INLINE_ARTIFACT_BYTES: usize = 64 * 1024;

#[derive(Subcommand)]
pub(crate) enum CollabAction {
    /// Unified board of all active cross-repo sessions, online IPC peers, and A2A tasks
    Status {
        /// Include compacted/clean historical sessions
        #[arg(long, default_value_t = false)]
        all: bool,
        /// Output machine-readable JSON
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Send a cross-repo IPC message or A2A task to another session (`<org>/<agent>`)
    Send {
        /// Target address `<org_id>/<agent_id>` (or `<agent_id>` in same org)
        to: String,
        /// Message body or task brief
        message: String,
        /// Optional subject
        #[arg(long)]
        subject: Option<String>,
        /// Create a tracked cross-repo A2A task in addition to enqueuing an inbox message
        #[arg(long, default_value_t = false)]
        task: bool,
        /// Optional local file (e.g., API contract/spec) whose excerpt & SHA-256 are attached
        #[arg(long)]
        artifact: Option<PathBuf>,
        /// Output machine-readable JSON
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Spawn an isolated sandboxed sibling session in another repo with a tracked A2A task
    Spawn {
        /// Target repository/workspace path for the sibling sandboxed session
        #[arg(long)]
        workspace: PathBuf,
        /// Task brief delivered to the sibling session via A2A IPC
        #[arg(long)]
        task: String,
        /// Short task subject (defaults to first line of `--task`)
        #[arg(long)]
        subject: Option<String>,
        /// Target org_id (defaults to target workspace directory name)
        #[arg(long)]
        org: Option<String>,
        /// Target agent_id (defaults to `<cmd>-<short-id>`)
        #[arg(long)]
        agent: Option<String>,
        /// Optional contract/spec file to attach (SHA-256 + content up to 64 KiB)
        #[arg(long)]
        artifact: Option<PathBuf>,
        /// Explicitly allow outbound connections from the spawned sibling sandbox to specific host 127.0.0.1 port(s)
        #[arg(long = "allow-host-port", value_delimiter = ',')]
        allow_host_ports: Vec<u16>,
        /// Spawn the sibling session detached in the background
        #[arg(long, default_value_t = false)]
        detach: bool,
        /// Create the A2A task & inbox handoff without launching the child process
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        /// Output machine-readable JSON
        #[arg(long, default_value_t = false)]
        json: bool,
        /// Command to run inside the sibling repo's sandbox (e.g., `-- claude ...`)
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Inspect unified CoW diffs and SHA-256 evidence hashes across multiple repo sessions
    Diff {
        /// Optional comma-separated session IDs (defaults to all sessions with pending CoW changes)
        #[arg(long, value_delimiter = ',')]
        sessions: Vec<String>,
        /// Output machine-readable JSON
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Preflight-verify and atomically land CoW changes across multiple repo sessions
    Commit {
        /// Optional comma-separated session IDs (defaults to all sessions with pending CoW changes)
        #[arg(long, value_delimiter = ',')]
        sessions: Vec<String>,
        /// Skip interactive confirmation prompts
        #[arg(short = 'y', long, default_value_t = false)]
        yes: bool,
        /// Keep CoW shadows after commit instead of compacting
        #[arg(long, default_value_t = false)]
        keep_shadow: bool,
        /// Allow sensitive paths during commit
        #[arg(long, default_value_t = false)]
        allow_sensitive: bool,
        /// Output machine-readable JSON
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct CollabSessionSummary {
    pub session_id: String,
    pub org_id: String,
    pub agent_id: String,
    pub workspace: String,
    pub shadow: String,
    pub mode: String,
    pub created_at_ms: i64,
    pub alive: bool,
    pub compacted: bool,
    pub changed_count: usize,
    pub diff_hash: String,
    #[serde(default)]
    pub changed_paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct CollabStatusReport {
    pub sessions: Vec<CollabSessionSummary>,
    pub peers: Vec<PeerInfo>,
    pub active_tasks: Vec<A2ATask>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct CollabDiffReport {
    pub sessions: Vec<CollabSessionSummary>,
    pub total_changed_files: usize,
    pub bundle_diff_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct CollabCommitOutcome {
    pub session_id: String,
    pub workspace: String,
    pub changed_count: usize,
    pub diff_hash: String,
    pub committed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct CollabSpawnOutcome {
    pub task_id: String,
    pub msg_id: String,
    pub target_org: String,
    pub target_agent: String,
    pub target_workspace: String,
    pub dry_run: bool,
    pub detached: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
}

fn sanitize_slug(raw: &str, fallback: &str) -> String {
    let mut out = String::new();
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch.to_ascii_lowercase());
        } else if (ch == ' ' || ch == '.' || ch == '/') && !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
    }
    let clean = out.trim_matches('-').to_string();
    if clean.is_empty() {
        fallback.to_string()
    } else {
        clean
    }
}

fn parse_target_address(default_org: &str, raw: &str) -> anyhow::Result<(String, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("target address cannot be empty");
    }
    if let Some((org, agent)) = trimmed.split_once('/') {
        let o = org.trim();
        let a = agent.trim();
        if o.is_empty() || a.is_empty() {
            bail!("invalid target address '{raw}'; expected '<org_id>/<agent_id>'");
        }
        Ok((o.to_string(), a.to_string()))
    } else {
        Ok((default_org.to_string(), trimmed.to_string()))
    }
}

fn load_artifact_payload(artifact_path: Option<&Path>) -> anyhow::Result<(Option<String>, Option<Value>)> {
    let Some(path) = artifact_path else {
        return Ok((None, None));
    };
    let bytes = std::fs::read(path)
        .with_context(|| format!("reading artifact '{}'", path.display()))?;
    let sha = hex::encode(Sha256::digest(&bytes));
    let truncated = bytes.len() > MAX_INLINE_ARTIFACT_BYTES;
    let slice = if truncated {
        &bytes[..MAX_INLINE_ARTIFACT_BYTES]
    } else {
        &bytes[..]
    };
    let excerpt = String::from_utf8_lossy(slice).to_string();
    let meta = json!({
        "path": path.display().to_string(),
        "sha256": sha,
        "bytes": bytes.len(),
        "truncated": truncated,
        "excerpt": excerpt,
    });
    Ok((Some(sha), Some(meta)))
}

fn compute_bundle_diff_hash(sessions: &[CollabSessionSummary]) -> String {
    let mut lines: Vec<String> = sessions
        .iter()
        .map(|s| format!("{}:{}\n", s.session_id, s.diff_hash))
        .collect();
    lines.sort();
    let mut hasher = Sha256::new();
    for line in lines {
        hasher.update(line.as_bytes());
    }
    hex::encode(hasher.finalize())
}

async fn register_workstation_peer(
    kernel: &AegisRuntimeKernel,
    id: &AgentIdentity,
    pid: u32,
    workspace_root: Option<&Path>,
) -> anyhow::Result<()> {
    kernel.ipc.register_peer(id, vec!["*".to_string()]).await?;
    kernel
        .ipc
        .update_peer_metadata(
            id,
            Some("aegis-collab".to_string()),
            Some(pid),
            aos_core::session::proc_info(pid).map(|p| p.start_time),
            workspace_root.map(|p| p.display().to_string()),
        )
        .await?;
    Ok(())
}

pub(crate) async fn scan_all_sessions(
    runtime_dir: &Path,
) -> anyhow::Result<Vec<CollabSessionSummary>> {
    let sessions_dir = runtime_dir.join("sessions");
    let Ok(entries) = std::fs::read_dir(&sessions_dir) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        let meta_path = dir.join("session.json");
        let Ok(raw) = std::fs::read_to_string(&meta_path) else {
            continue;
        };
        let Ok(value) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };
        let Some(session_id) = value.get("session_id").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(workspace) = value.get("workspace").and_then(|v| v.as_str()) else {
            continue;
        };
        let shadow = value
            .get("shadow")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let org_id = value
            .get("org_id")
            .and_then(|v| v.as_str())
            .unwrap_or("personal")
            .to_string();
        let agent_id = value
            .get("agent_id")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_string();
        let mode = value
            .get("mode")
            .and_then(|v| v.as_str())
            .unwrap_or("implement")
            .to_string();
        let created_at_ms = value
            .get("created_at_ms")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let (alive, _stale) = crate::launcher::session_running_liveness(&value);
        let compacted = value
            .get("compacted")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
            || shadow.is_empty()
            || !Path::new(&shadow).exists();

        let (changed_count, diff_hash, changed_paths) = if compacted {
            (0, String::new(), Vec::new())
        } else {
            let base_dir = crate::launcher::session_cow_dir_for_diff(runtime_dir, &dir)
                .map(|cow| cow.join("baseline_snapshot"))
                .filter(|b| b.is_dir())
                .unwrap_or_else(|| PathBuf::from(workspace));
            match CoWWorkspace::diff_dirs(&base_dir, Path::new(&shadow), None).await {
                Ok(changes) => {
                    let (_ev, hash) = crate::launcher::approval_evidence(&changes)
                        .unwrap_or_else(|_| (json!([]), String::new()));
                    let paths = changes
                        .iter()
                        .map(|c| c.relative_path.clone())
                        .collect::<Vec<_>>();
                    (changes.len(), hash, paths)
                }
                Err(_) => (0, String::new(), Vec::new()),
            }
        };

        out.push(CollabSessionSummary {
            session_id: session_id.to_string(),
            org_id,
            agent_id,
            workspace: workspace.to_string(),
            shadow,
            mode,
            created_at_ms,
            alive,
            compacted,
            changed_count,
            diff_hash,
            changed_paths,
        });
    }
    out.sort_by_key(|s| std::cmp::Reverse(s.created_at_ms));
    Ok(out)
}

pub(crate) async fn collect_collab_status(
    runtime_dir: &Path,
    include_all: bool,
) -> anyhow::Result<CollabStatusReport> {
    let mut sessions = scan_all_sessions(runtime_dir).await?;
    if !include_all {
        sessions.retain(|s| s.alive || (!s.compacted && s.changed_count > 0));
    }
    let kernel = AegisRuntimeKernel::new(runtime_dir).await?;
    let peers = kernel.ipc.list_all_peers().await.unwrap_or_default();
    let active_tasks = kernel
        .ipc
        .list_tasks(None, None)
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|t| !t.state.is_terminal())
        .collect();
    Ok(CollabStatusReport {
        sessions,
        peers,
        active_tasks,
    })
}

pub(crate) async fn send_collab_message(
    runtime_dir: &Path,
    identity: &AgentIdentity,
    to: &str,
    message: &str,
    subject: Option<&str>,
    as_task: bool,
    artifact: Option<&Path>,
) -> anyhow::Result<IpcEnvelope> {
    let (dest_org, dest_agent) = parse_target_address(&identity.org_id, to)?;
    let (artifact_sha, artifact_meta) = load_artifact_payload(artifact)?;
    let from_agent = if dest_org != identity.org_id {
        format!("{}/{}", identity.org_id, identity.agent_id)
    } else {
        identity.agent_id.clone()
    };
    let clean_subject = subject
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| {
            message
                .lines()
                .next()
                .unwrap_or("collab message")
                .chars()
                .take(80)
                .collect()
        });
    let mut payload = json!({
        "message": message,
        "from_org": identity.org_id,
        "from_agent": identity.agent_id,
    });
    if let Some(meta) = artifact_meta {
        payload["artifact"] = meta;
    }
    let attachments = artifact_sha
        .map(|sha| vec![format!("artifact://{dest_org}/{sha}")])
        .unwrap_or_default();
    let kind = if as_task {
        IpcKind::TaskRequest { timeout_secs: None }
    } else {
        IpcKind::DirectMessage
    };
    let kernel = AegisRuntimeKernel::new(runtime_dir).await?;
    if dest_org != identity.org_id {
        register_workstation_peer(&kernel, identity, std::process::id(), None).await?;
    }
    kernel
        .ipc
        .send(IpcEnvelope {
            msg_id: String::new(),
            org_id: dest_org,
            from_agent,
            to_target: dest_agent,
            kind,
            subject: clean_subject,
            payload,
            attachments,
            status: MessageDeliveryStatus::Unread,
            created_at_ms: 0,
        })
        .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn spawn_collab_session(
    runtime_dir: &Path,
    caller: &AgentIdentity,
    target_workspace: &Path,
    task: &str,
    subject: Option<&str>,
    org_override: Option<&str>,
    agent_override: Option<&str>,
    artifact: Option<&Path>,
    allow_host_ports: &[u16],
    detach: bool,
    dry_run: bool,
    command: &[String],
) -> anyhow::Result<CollabSpawnOutcome> {
    if command.is_empty() {
        bail!("collab spawn requires a command after `--`");
    }
    let canon_ws = std::fs::canonicalize(target_workspace)
        .with_context(|| format!("resolving target workspace '{}'", target_workspace.display()))?;
    if !canon_ws.is_dir() {
        bail!("target workspace '{}' is not a directory", canon_ws.display());
    }
    let dir_name = canon_ws
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("workspace");
    let target_org = org_override
        .map(|s| sanitize_slug(s, dir_name))
        .unwrap_or_else(|| sanitize_slug(dir_name, "workspace"));
    let cmd_bin = Path::new(&command[0])
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("agent");
    let short_id = &Uuid::new_v4().simple().to_string()[..6];
    let target_agent = agent_override
        .map(|s| sanitize_slug(s, cmd_bin))
        .unwrap_or_else(|| format!("{}-{short_id}", sanitize_slug(cmd_bin, "agent")));

    let (artifact_sha, artifact_meta) = load_artifact_payload(artifact)?;
    let clean_subject = subject
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| {
            task.lines()
                .next()
                .unwrap_or("cross-repo task")
                .chars()
                .take(80)
                .collect()
        });
    let mut payload = json!({
        "brief": task,
        "target_workspace": canon_ws.display().to_string(),
        "parent_address": format!("{}/{}", caller.org_id, caller.agent_id),
    });
    if let Some(meta) = artifact_meta {
        payload["artifact"] = meta;
    }
    let attachments = artifact_sha
        .as_ref()
        .map(|sha| vec![format!("artifact://{target_org}/{sha}")])
        .unwrap_or_default();

    let kernel = AegisRuntimeKernel::new(runtime_dir).await?;
    let target_id = AgentIdentity::new(&target_org, &target_agent, "Cross-Repo Sibling Agent");
    register_workstation_peer(&kernel, caller, std::process::id(), None).await?;
    register_workstation_peer(&kernel, &target_id, std::process::id(), Some(&canon_ws)).await?;
    let sent = kernel
        .ipc
        .send(IpcEnvelope {
            msg_id: String::new(),
            org_id: target_org.clone(),
            from_agent: format!("{}/{}", caller.org_id, caller.agent_id),
            to_target: target_agent.clone(),
            kind: IpcKind::TaskRequest { timeout_secs: None },
            subject: clean_subject,
            payload,
            attachments,
            status: MessageDeliveryStatus::Unread,
            created_at_ms: 0,
        })
        .await?;
    let task_id = sent.msg_id.clone();

    if dry_run {
        return Ok(CollabSpawnOutcome {
            task_id,
            msg_id: sent.msg_id,
            target_org,
            target_agent,
            target_workspace: canon_ws.display().to_string(),
            dry_run: true,
            detached: detach,
            artifact_sha256: artifact_sha,
            child_pid: None,
            exit_code: None,
        });
    }

    let exe = std::env::current_exe().context("locating current aegis-os executable")?;
    let mut cmd = tokio::process::Command::new(exe);
    cmd.args([
        "--org",
        &target_org,
        "--agent",
        &target_agent,
        "--workspace",
        &canon_ws.to_string_lossy(),
        "--runtime-dir",
        &runtime_dir.to_string_lossy(),
        "run",
    ]);
    if detach {
        cmd.arg("--detach");
    }
    for &port in allow_host_ports {
        cmd.arg("--allow-host-port").arg(port.to_string());
    }
    cmd.arg("--");
    cmd.args(command);
    cmd.env("AOS_COLLAB_ACTIVE", "1")
        .env("AOS_COLLAB_TASK_ID", &task_id)
        .env(
            "AOS_COLLAB_PARENT_ADDR",
            format!("{}/{}", caller.org_id, caller.agent_id),
        );

    if detach {
        let child = cmd.spawn().context("spawning detached sibling session")?;
        let pid = child.id();
        if let Some(child_pid) = pid {
            let _ = register_workstation_peer(&kernel, &target_id, child_pid, Some(&canon_ws)).await;
        }
        Ok(CollabSpawnOutcome {
            task_id,
            msg_id: sent.msg_id,
            target_org,
            target_agent,
            target_workspace: canon_ws.display().to_string(),
            dry_run: false,
            detached: true,
            artifact_sha256: artifact_sha,
            child_pid: pid,
            exit_code: None,
        })
    } else {
        let status = cmd.status().await.context("running sibling session")?;
        Ok(CollabSpawnOutcome {
            task_id,
            msg_id: sent.msg_id,
            target_org,
            target_agent,
            target_workspace: canon_ws.display().to_string(),
            dry_run: false,
            detached: false,
            artifact_sha256: artifact_sha,
            child_pid: None,
            exit_code: status.code(),
        })
    }
}

fn select_sessions(
    all: Vec<CollabSessionSummary>,
    requested_ids: &[String],
    require_non_empty_changes: bool,
) -> anyhow::Result<Vec<CollabSessionSummary>> {
    if requested_ids.is_empty() {
        let selected: Vec<CollabSessionSummary> = all
            .into_iter()
            .filter(|s| !s.compacted && (!require_non_empty_changes || s.changed_count > 0))
            .collect();
        return Ok(selected);
    }
    let want: BTreeSet<String> = requested_ids
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let mut selected = Vec::new();
    let mut found = BTreeSet::new();
    for s in all {
        if want.contains(&s.session_id) {
            found.insert(s.session_id.clone());
            selected.push(s);
        }
    }
    let missing: Vec<&String> = want.iter().filter(|id| !found.contains(*id)).collect();
    if !missing.is_empty() {
        bail!(
            "collab session(s) not found: {}",
            missing
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    selected.sort_by(|a, b| a.session_id.cmp(&b.session_id));
    Ok(selected)
}

pub(crate) async fn collect_collab_diffs(
    runtime_dir: &Path,
    requested_ids: &[String],
) -> anyhow::Result<CollabDiffReport> {
    let all = scan_all_sessions(runtime_dir).await?;
    let mut sessions = select_sessions(all, requested_ids, true)?;
    sessions.sort_by(|a, b| a.session_id.cmp(&b.session_id));
    let total_changed_files = sessions.iter().map(|s| s.changed_count).sum();
    let bundle_diff_hash = compute_bundle_diff_hash(&sessions);
    Ok(CollabDiffReport {
        sessions,
        total_changed_files,
        bundle_diff_hash,
    })
}

/// Validates every target session BEFORE landing any session so a preflight failure
/// leaves all host repositories completely untouched.
pub(crate) async fn collab_commit_sessions(
    runtime_dir: &Path,
    requested_ids: &[String],
    allow_sensitive: bool,
    yes: bool,
    keep_shadow: bool,
) -> anyhow::Result<Vec<CollabCommitOutcome>> {
    let all = scan_all_sessions(runtime_dir).await?;
    let mut selected = select_sessions(all, requested_ids, true)?;
    if selected.is_empty() {
        return Ok(Vec::new());
    }
    selected.sort_by(|a, b| a.session_id.cmp(&b.session_id));

    // Phase 1: atomic preflight across ALL selected sessions.
    for s in &selected {
        if s.compacted {
            bail!(
                "collab commit preflight failed: session '{}' is already compacted",
                s.session_id
            );
        }
        if s.mode == "observe" {
            bail!(
                "collab commit preflight failed: session '{}' ({}) is in observe mode; no host repos were modified",
                s.session_id,
                s.workspace
            );
        }
        if s.changed_count == 0 {
            bail!(
                "collab commit preflight failed: session '{}' has no pending CoW changes",
                s.session_id
            );
        }
        if !Path::new(&s.shadow).is_dir() {
            bail!(
                "collab commit preflight failed: shadow dir missing for session '{}'",
                s.session_id
            );
        }
        if !Path::new(&s.workspace).is_dir() {
            bail!(
                "collab commit preflight failed: workspace dir '{}' missing for session '{}'",
                s.workspace,
                s.session_id
            );
        }
    }

    // Phase 2: land each validated session pinned to its preflight SHA-256 diff hash.
    let mut outcomes = Vec::with_capacity(selected.len());
    for s in selected {
        crate::launcher::commit_with_full_options(
            runtime_dir,
            Some(&s.session_id),
            None,
            allow_sensitive,
            yes,
            Some(&s.diff_hash),
            keep_shadow,
            false,
        )
        .await
        .with_context(|| {
            format!(
                "committing session '{}' ({})",
                s.session_id, s.workspace
            )
        })?;
        outcomes.push(CollabCommitOutcome {
            session_id: s.session_id,
            workspace: s.workspace,
            changed_count: s.changed_count,
            diff_hash: s.diff_hash,
            committed: true,
        });
    }
    Ok(outcomes)
}

pub(crate) async fn handle_collab_command(
    action: CollabAction,
    identity: &AgentIdentity,
    _workspace: &Path,
    runtime_dir: &Path,
) -> anyhow::Result<()> {
    match action {
        CollabAction::Status { all, json } => {
            let report = collect_collab_status(runtime_dir, all).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Cross-Repo Sessions ({}) | Online Peers ({}) | Active Tasks ({})",
                    report.sessions.len(),
                    report.peers.iter().filter(|p| p.online).count(),
                    report.active_tasks.len()
                );
                if !report.sessions.is_empty() {
                    println!("\nSessions:");
                    for s in &report.sessions {
                        let state = if s.alive { "alive" } else if s.compacted { "compacted" } else { "idle" };
                        println!(
                            "  - {}  {}/{}  [{} | {} | {} file(s)]  {}",
                            s.session_id, s.org_id, s.agent_id, state, s.mode, s.changed_count, s.workspace
                        );
                    }
                }
                if !report.peers.is_empty() {
                    println!("\nPeers:");
                    for p in &report.peers {
                        if !p.online {
                            continue;
                        }
                        let ws = p.workspace_root.as_deref().unwrap_or("-");
                        println!("  - {}  ({} | {})", p.address(), p.role, ws);
                    }
                }
                if !report.active_tasks.is_empty() {
                    println!("\nActive Tasks:");
                    for t in &report.active_tasks {
                        println!(
                            "  - {}  [{:?}]  {} -> {}: {}",
                            t.id, t.state, t.from_agent, t.to_agent, t.subject
                        );
                    }
                }
            }
        }
        CollabAction::Send {
            to,
            message,
            subject,
            task,
            artifact,
            json,
        } => {
            let sent = send_collab_message(
                runtime_dir,
                identity,
                &to,
                &message,
                subject.as_deref(),
                task,
                artifact.as_deref(),
            )
            .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&sent)?);
            } else {
                println!(
                    "Sent {} to {}/{} (id={}): {}",
                    if task { "A2A task" } else { "IPC message" },
                    sent.org_id,
                    sent.to_target,
                    sent.msg_id,
                    sent.subject
                );
            }
        }
        CollabAction::Spawn {
            workspace,
            task,
            subject,
            org,
            agent,
            artifact,
            allow_host_ports,
            detach,
            dry_run,
            json,
            command,
        } => {
            let out = spawn_collab_session(
                runtime_dir,
                identity,
                &workspace,
                &task,
                subject.as_deref(),
                org.as_deref(),
                agent.as_deref(),
                artifact.as_deref(),
                &allow_host_ports,
                detach,
                dry_run,
                &command,
            )
            .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                println!(
                    "{} sibling session {}/{} (task={}, workspace={})",
                    if out.dry_run {
                        "Staged (dry-run)"
                    } else if out.detached {
                        "Spawned detached"
                    } else {
                        "Completed"
                    },
                    out.target_org,
                    out.target_agent,
                    out.task_id,
                    out.target_workspace
                );
            }
        }
        CollabAction::Diff { sessions, json } => {
            let report = collect_collab_diffs(runtime_dir, &sessions).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else if report.sessions.is_empty() {
                println!("No cross-repo sessions with pending CoW changes.");
            } else {
                println!(
                    "Cross-Repo Diff: {} session(s), {} file(s), bundle_sha256={}",
                    report.sessions.len(),
                    report.total_changed_files,
                    report.bundle_diff_hash
                );
                for s in &report.sessions {
                    println!(
                        "  - {}  {} ({} file(s), sha256={})",
                        s.session_id,
                        s.workspace,
                        s.changed_count,
                        &s.diff_hash[..s.diff_hash.len().min(12)]
                    );
                    for p in &s.changed_paths {
                        println!("      * {p}");
                    }
                }
            }
        }
        CollabAction::Commit {
            sessions,
            yes,
            keep_shadow,
            allow_sensitive,
            json,
        } => {
            let outcomes =
                collab_commit_sessions(runtime_dir, &sessions, allow_sensitive, yes, keep_shadow)
                    .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&outcomes)?);
            } else if outcomes.is_empty() {
                println!("No cross-repo sessions with pending CoW changes to commit.");
            } else {
                println!("Committed {} cross-repo session(s):", outcomes.len());
                for o in &outcomes {
                    println!(
                        "  - {}  {} ({} file(s))",
                        o.session_id, o.workspace, o.changed_count
                    );
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use tempfile::tempdir;

    #[allow(clippy::too_many_arguments)]
    fn seed_cow_session(
        runtime_dir: &Path,
        session_id: &str,
        org_id: &str,
        agent_id: &str,
        host_repo: &Path,
        mode: &str,
        rel_file: &str,
        base_content: &str,
        new_content: &str,
    ) {
        std::fs::create_dir_all(host_repo).unwrap();
        let host_file = host_repo.join(rel_file);
        if let Some(p) = host_file.parent() {
            std::fs::create_dir_all(p).unwrap();
        }
        std::fs::write(&host_file, base_content).unwrap();

        let ses_dir = runtime_dir.join("sessions").join(session_id);
        let base_dir = ses_dir.join("cow_workspace").join("baseline_snapshot");
        let upper_dir = ses_dir.join("cow_workspace").join("upper_workspace");
        std::fs::create_dir_all(&base_dir).unwrap();
        std::fs::create_dir_all(&upper_dir).unwrap();

        let base_file = base_dir.join(rel_file);
        if let Some(p) = base_file.parent() {
            std::fs::create_dir_all(p).unwrap();
        }
        std::fs::write(&base_file, base_content).unwrap();

        let upper_file = upper_dir.join(rel_file);
        if let Some(p) = upper_file.parent() {
            std::fs::create_dir_all(p).unwrap();
        }
        std::fs::write(&upper_file, new_content).unwrap();

        let meta = json!({
            "session_id": session_id,
            "org_id": org_id,
            "agent_id": agent_id,
            "workspace": host_repo.display().to_string(),
            "shadow": upper_dir.display().to_string(),
            "mode": mode,
            "created_at_ms": Utc::now().timestamp_millis(),
        });
        std::fs::write(
            ses_dir.join("session.json"),
            serde_json::to_vec_pretty(&meta).unwrap(),
        )
        .unwrap();
    }

    #[tokio::test]
    async fn collab_cross_repo_e2e_status_spawn_diff_and_commit() {
        let rt_tmp = tempdir().unwrap();
        let repo_a = tempdir().unwrap();
        let repo_b = tempdir().unwrap();
        let spec_file = repo_a.path().join("contract.md");

        seed_cow_session(
            rt_tmp.path(),
            "ses_repo_a",
            "aegis-os",
            "cli-1",
            repo_a.path(),
            "implement",
            "client.rs",
            "fn v() -> u8 { 1 }\n",
            "fn v() -> u8 { 2 }\n",
        );
        seed_cow_session(
            rt_tmp.path(),
            "ses_repo_b",
            "aegis-team",
            "srv-1",
            repo_b.path(),
            "implement",
            "server.rs",
            "fn port() -> u16 { 8080 }\n",
            "fn port() -> u16 { 9090 }\n",
        );
        std::fs::write(&spec_file, "# v1 Contract\nPOST /v1/team/join\n").unwrap();

        let kernel = AegisRuntimeKernel::new(rt_tmp.path()).await.unwrap();
        let caller = AgentIdentity::new("aegis-os", "cli-1", "CLI Lead");
        let sibling = AgentIdentity::new("aegis-team", "srv-1", "Server Lead");
        let my_pid = std::process::id();
        let my_start = aos_core::session::proc_info(my_pid).map(|p| p.start_time);
        kernel.ipc.register_peer(&caller, vec![]).await.unwrap();
        kernel
            .ipc
            .update_peer_metadata(
                &caller,
                Some("agy".to_string()),
                Some(my_pid),
                my_start,
                Some(repo_a.path().display().to_string()),
            )
            .await
            .unwrap();
        kernel.ipc.register_peer(&sibling, vec![]).await.unwrap();
        kernel
            .ipc
            .update_peer_metadata(
                &sibling,
                Some("claude".to_string()),
                Some(my_pid),
                my_start,
                Some(repo_b.path().display().to_string()),
            )
            .await
            .unwrap();

        // 1. Dry-run cross-repo spawn stages an A2A task + artifact SHA-256 without touching repo_b host.
        let spawned = spawn_collab_session(
            rt_tmp.path(),
            &caller,
            repo_b.path(),
            "Implement POST /v1/team/join",
            Some("Team Join Endpoint"),
            Some("aegis-team"),
            Some("srv-1"),
            Some(&spec_file),
            &[],
            false,
            true,
            &["claude".to_string()],
        )
        .await
        .expect("dry-run spawn succeeds");
        assert!(spawned.dry_run);
        assert!(spawned.artifact_sha256.is_some());
        assert_eq!(
            std::fs::read_to_string(repo_b.path().join("server.rs")).unwrap(),
            "fn port() -> u16 { 8080 }\n"
        );

        // 2. Unified status board sees both sessions, both cross-org peers & the active task.
        let status = collect_collab_status(rt_tmp.path(), false).await.unwrap();
        assert_eq!(status.sessions.len(), 2);
        assert!(status.peers.iter().any(|p| p.address() == "aegis-os/cli-1"));
        assert!(status.peers.iter().any(|p| p.address() == "aegis-team/srv-1"));
        assert!(status.active_tasks.iter().any(|t| t.id == spawned.task_id));

        // 3. Unified diff returns both repos and deterministic bundle hash.
        let diffs = collect_collab_diffs(rt_tmp.path(), &[]).await.unwrap();
        assert_eq!(diffs.sessions.len(), 2);
        assert_eq!(diffs.total_changed_files, 2);
        assert_eq!(diffs.bundle_diff_hash.len(), 64);

        // 4. Atomic multi-repo commit lands BOTH repos cleanly.
        let outcomes = collab_commit_sessions(rt_tmp.path(), &[], false, true, false)
            .await
            .expect("multi-repo commit succeeds");
        assert_eq!(outcomes.len(), 2);
        assert_eq!(
            std::fs::read_to_string(repo_a.path().join("client.rs")).unwrap(),
            "fn v() -> u8 { 2 }\n"
        );
        assert_eq!(
            std::fs::read_to_string(repo_b.path().join("server.rs")).unwrap(),
            "fn port() -> u16 { 9090 }\n"
        );
    }

    #[tokio::test]
    async fn collab_commit_preflight_aborts_atomically_on_observe_session() {
        let rt_tmp = tempdir().unwrap();
        let repo_a = tempdir().unwrap();
        let repo_b = tempdir().unwrap();

        seed_cow_session(
            rt_tmp.path(),
            "ses_repo_a",
            "aegis-os",
            "cli-1",
            repo_a.path(),
            "implement",
            "a.txt",
            "old-a\n",
            "new-a\n",
        );
        seed_cow_session(
            rt_tmp.path(),
            "ses_repo_b",
            "aegis-team",
            "srv-1",
            repo_b.path(),
            "observe",
            "b.txt",
            "old-b\n",
            "new-b\n",
        );

        let err = collab_commit_sessions(rt_tmp.path(), &[], false, true, false)
            .await
            .expect_err("observe session must fail preflight");
        assert!(err.to_string().contains("observe"));
        // Preflight must abort BEFORE touching repo_a!
        assert_eq!(
            std::fs::read_to_string(repo_a.path().join("a.txt")).unwrap(),
            "old-a\n"
        );
        assert_eq!(
            std::fs::read_to_string(repo_b.path().join("b.txt")).unwrap(),
            "old-b\n"
        );
    }
}
