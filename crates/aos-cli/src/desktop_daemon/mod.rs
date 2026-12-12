//! Local authenticated HTTP control plane for Aegis Desktop (`aegis-os desktop-daemon`).
//!
//! Spawns on `127.0.0.1:0` (ephemeral port), prints a one-shot JSON handshake containing
//! `{ protocol, port, base_url, human_token }` to stdout, and serves all `/v1/*` routes behind
//! `Authorization: Bearer <human_token>`. Never exposes host privileges to sandboxed agents.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use aos_core::session::{resolve_auto_org_id, workspace_id_for_path, DEFAULT_PERSONAL_ORG_ID};
use aos_core::{DomainProfile, EscalationStatus, PendingEscalation};
use aos_mcp_gateway::AegisRuntimeKernel;
use aos_vfs::CoWWorkspace;
use axum::body::Bytes;
use axum::extract::{Path as AxumPath, Query, Request, State};
use axum::http::{header, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{Notify, RwLock, Semaphore};

const MAX_CONCURRENT_DESKTOP_TASKS: usize = 16;
const MAX_TRACKED_DESKTOP_TASKS: usize = 256;

use crate::adapter_manifest::{builtin_desktop_agents, probe_desktop_agents_with};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SyncMode {
    #[default]
    LocalOnly,
    CloudCrdt,
    CloudBlob,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncRule {
    pub path_prefix: String,
    pub mode: SyncMode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SyncPolicy {
    #[serde(default)]
    pub default_mode: SyncMode,
    #[serde(default)]
    pub rules: Vec<SyncRule>,
}

impl SyncPolicy {
    pub fn mode_for_path(&self, rel_path: &str) -> SyncMode {
        let norm = rel_path.trim_start_matches('/').trim_start_matches("./");
        let mut best: Option<(usize, SyncMode)> = None;
        for rule in &self.rules {
            let pat = rule
                .path_prefix
                .trim_start_matches('/')
                .trim_start_matches("./")
                .trim_end_matches("/**")
                .trim_end_matches('/');
            if pat.is_empty() {
                continue;
            }
            let matched = norm == pat
                || norm
                    .strip_prefix(pat)
                    .is_some_and(|rest| rest.starts_with('/'));
            if matched {
                let len = pat.len();
                if best.map(|(b_len, _)| len >= b_len).unwrap_or(true) {
                    best = Some((len, rule.mode));
                }
            }
        }
        best.map(|(_, m)| m).unwrap_or(self.default_mode)
    }

    #[allow(dead_code)]
    pub fn should_sync_path(&self, rel_path: &str) -> bool {
        self.mode_for_path(rel_path) != SyncMode::LocalOnly
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncFilterStats {
    pub cloud_crdt: usize,
    pub cloud_blob: usize,
    pub skipped_local_only: usize,
}

/// Filters collected source files according to `policy`, skipping `SyncMode::LocalOnly` paths.
pub fn filter_bundle_by_sync_policy(
    files: Vec<aos_mcp_gateway::paas::SourceFileEntry>,
    policy: &SyncPolicy,
) -> (Vec<aos_mcp_gateway::paas::SourceFileEntry>, SyncFilterStats) {
    let mut filtered = Vec::with_capacity(files.len());
    let mut stats = SyncFilterStats::default();
    for entry in files {
        let norm_path = entry.path.replace('\\', "/");
        match policy.mode_for_path(&norm_path) {
            SyncMode::LocalOnly => {
                stats.skipped_local_only += 1;
            }
            SyncMode::CloudCrdt => {
                stats.cloud_crdt += 1;
                filtered.push(entry);
            }
            SyncMode::CloudBlob => {
                stats.cloud_blob += 1;
                filtered.push(entry);
            }
        }
    }
    (filtered, stats)
}

/// Resolves an active Aegis Cloud binding for `ws_path`, canonicalizing stored paths for comparison.
pub fn resolve_cloud_binding_for_workspace(
    runtime_dir: &Path,
    ws_path: &Path,
) -> Option<crate::cloud::client::CloudWorkspaceBinding> {
    if let Some(binding) =
        crate::cloud::client::resolve_active_cloud_binding(runtime_dir, ws_path)
    {
        return Some(binding);
    }
    let canon_ws = std::fs::canonicalize(ws_path).unwrap_or_else(|_| ws_path.to_path_buf());
    crate::cloud::client::load_store(runtime_dir)
        .bindings
        .into_iter()
        .find(|b| {
            b.enabled
                && std::fs::canonicalize(&b.local_workspace)
                    .unwrap_or_else(|_| PathBuf::from(&b.local_workspace))
                    == canon_ws
        })
}

struct CloudSyncOutcome {
    uploaded_files_count: usize,
    stats: SyncFilterStats,
    remote: Value,
}

async fn sync_workspace_bundle_to_cloud(
    ws: &DesktopWorkspace,
    binding: &crate::cloud::client::CloudWorkspaceBinding,
) -> Result<CloudSyncOutcome> {
    let files = crate::cloud::client::collect_local_source_bundle(&ws.path).await?;
    let (filtered, stats) = filter_bundle_by_sync_policy(files, &ws.sync_policy);
    let uploaded_files_count = filtered.len();
    let remote = crate::cloud::client::sync_up_files_chunked(
        &binding.endpoint,
        &binding.api_key,
        &binding.org_id,
        &binding.workspace_id,
        &filtered,
    )
    .await?;
    if let Some(err_msg) = remote.get("error").and_then(|v| v.as_str()) {
        if let Some(code) = remote.get("code").and_then(|v| v.as_str()) {
            anyhow::bail!("{code}: {err_msg}");
        }
        anyhow::bail!("{err_msg}");
    }
    Ok(CloudSyncOutcome {
        uploaded_files_count,
        stats,
        remote,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChildRepoSummary {
    pub name: String,
    pub rel_path: String,
    pub path: PathBuf,
    pub branch: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesktopWorkspace {
    pub id: String,
    pub name: String,
    pub org_id: String,
    pub path: PathBuf,
    pub mode: String, // "local" | "cloud"
    pub is_git_repo: bool,
    pub child_repos: Vec<ChildRepoSummary>,
    pub sync_policy: SyncPolicy,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedWorkspaceEntry {
    id: String,
    name: String,
    org_id: String,
    path: PathBuf,
    mode: String,
    created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesktopTaskStep {
    pub seq: usize,
    pub kind: String, // "started" | "file_read" | "cloud_sync" | "block_patched" | "artifact_created" | "completed" | "failed"
    pub summary: String,
    pub detail: Option<String>,
    pub raw_log: Option<String>,
    pub timestamp: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesktopTaskRecord {
    pub task_id: String,
    pub workspace_id: String,
    pub role: String,
    pub resolved_agent: String,
    pub prompt: String,
    pub status: String, // "queued" | "running" | "completed" | "failed"
    pub enforcement: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    pub steps: Vec<DesktopTaskStep>,
    pub created_at: String,
}

pub(super) fn error_response(
    status: StatusCode,
    code: &str,
    message: impl Into<String>,
) -> (StatusCode, Json<Value>) {
    (
        status,
        Json(json!({
            "error": message.into(),
            "code": code,
        })),
    )
}

#[derive(Clone)]
pub struct DesktopDaemonState {
    pub runtime_dir: PathBuf,
    pub home_dir: PathBuf,
    pub human_token: String,
    pub simulate_tasks: bool,
    pub aegis_bin: Option<PathBuf>,
    pub workspaces: Arc<RwLock<BTreeMap<String, DesktopWorkspace>>>,
    pub workspace_sessions: Arc<RwLock<HashMap<PathBuf, String>>>,
    pub tasks: Arc<RwLock<HashMap<String, DesktopTaskRecord>>>,
    pub task_cancels: Arc<RwLock<HashMap<String, tokio::sync::watch::Sender<bool>>>>,
    pub task_notify: Arc<Notify>,
    pub task_semaphore: Arc<Semaphore>,
    pub kernel: Arc<AegisRuntimeKernel>,
}

fn is_unsafe_workspace_root(path: &Path, home_dir: &Path) -> bool {
    let canon_path = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if canon_path.parent().is_none() {
        return true;
    }
    let canon_home = std::fs::canonicalize(home_dir).unwrap_or_else(|_| home_dir.to_path_buf());
    canon_path == canon_home
}

fn is_ignored_dir_name(name: &str) -> bool {
    name.starts_with('.')
        || name == "node_modules"
        || name == "target"
        || name == "dist"
        || name == "build"
}

fn git_branch_for_dir(dir: &Path) -> Option<String> {
    let out = std::process::Command::new("git")
        .args(["rev-parse", "--abbrev-ref", "HEAD"])
        .current_dir(dir)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let branch = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!branch.is_empty()).then_some(branch)
}

pub fn discover_child_repos(root: &Path) -> Vec<ChildRepoSummary> {
    let Ok(rd) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    let mut repos = Vec::new();
    for ent in rd.flatten() {
        let name = ent.file_name().to_string_lossy().to_string();
        if is_ignored_dir_name(&name) {
            continue;
        }
        let path = ent.path();
        if !path.is_dir() || !path.join(".git").exists() {
            continue;
        }
        let canon = std::fs::canonicalize(&path).unwrap_or(path);
        repos.push(ChildRepoSummary {
            name: name.clone(),
            rel_path: name,
            branch: git_branch_for_dir(&canon),
            path: canon,
        });
    }
    repos.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    repos
}

impl DesktopDaemonState {
    fn sync_policy_path(&self, workspace_id: &str) -> PathBuf {
        self.runtime_dir
            .join("desktop_workspaces")
            .join(workspace_id)
            .join("sync_policy.json")
    }

    fn registry_path(&self) -> PathBuf {
        self.runtime_dir
            .join("desktop_workspaces")
            .join("registry.json")
    }

    fn load_sync_policy(&self, workspace_id: &str) -> SyncPolicy {
        std::fs::read(self.sync_policy_path(workspace_id))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    fn save_sync_policy(&self, workspace_id: &str, policy: &SyncPolicy) -> Result<()> {
        let p = self.sync_policy_path(workspace_id);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&p, serde_json::to_vec_pretty(policy)?)?;
        Ok(())
    }

    fn build_workspace(
        &self,
        path: &Path,
        name: Option<String>,
        org_override: Option<String>,
        mode: String,
        created_at: Option<String>,
    ) -> DesktopWorkspace {
        let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let id = workspace_id_for_path(&canon);
        let org_id = org_override
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && s != "auto" && !s.contains('/') && !s.contains(".."))
            .unwrap_or_else(|| resolve_auto_org_id(&self.runtime_dir, &canon));
        let resolved_name = name
            .filter(|n| !n.trim().is_empty())
            .or_else(|| canon.file_name().map(|s| s.to_string_lossy().to_string()))
            .unwrap_or_else(|| "Workspace".to_string());
        let sync_policy = self.load_sync_policy(&id);
        DesktopWorkspace {
            id,
            name: resolved_name,
            org_id,
            is_git_repo: canon.join(".git").exists(),
            child_repos: discover_child_repos(&canon),
            path: canon,
            mode: if mode == "cloud" {
                "cloud".to_string()
            } else {
                "local".to_string()
            },
            sync_policy,
            created_at: created_at.unwrap_or_else(|| Utc::now().to_rfc3339()),
        }
    }

    async fn build_workspace_async(
        &self,
        path: PathBuf,
        name: Option<String>,
        org_override: Option<String>,
        mode: String,
        created_at: Option<String>,
    ) -> Result<DesktopWorkspace> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || {
            this.build_workspace(&path, name, org_override, mode, created_at)
        })
        .await
        .context("building workspace metadata")
    }

    async fn save_workspace_registry(&self) -> Result<()> {
        let entries: Vec<PersistedWorkspaceEntry> = {
            let guard = self.workspaces.read().await;
            guard
                .values()
                .map(|w| PersistedWorkspaceEntry {
                    id: w.id.clone(),
                    name: w.name.clone(),
                    org_id: w.org_id.clone(),
                    path: w.path.clone(),
                    mode: w.mode.clone(),
                    created_at: w.created_at.clone(),
                })
                .collect()
        };
        let p = self.registry_path();
        aos_core::session::write_bytes_atomic_synced_async(&p, serde_json::to_vec_pretty(&entries)?)
            .await?;
        Ok(())
    }

    async fn load_workspace_registry(&self) -> Result<()> {
        let reg_path = self.registry_path();
        let bytes = match tokio::task::spawn_blocking(move || std::fs::read(&reg_path)).await? {
            Ok(b) => b,
            Err(_) => return Ok(()),
        };
        let entries: Vec<PersistedWorkspaceEntry> = serde_json::from_slice(&bytes)?;
        let mut pruned = false;
        let mut loaded = Vec::new();
        for entry in entries {
            let home_dir = self.home_dir.clone();
            let entry_path = entry.path.clone();
            let valid = tokio::task::spawn_blocking(move || {
                entry_path.is_dir() && !is_unsafe_workspace_root(&entry_path, &home_dir)
            })
            .await
            .unwrap_or(false);
            if !valid {
                pruned = true;
                continue;
            }
            let ws = self
                .build_workspace_async(
                    entry.path,
                    Some(entry.name),
                    Some(entry.org_id),
                    entry.mode,
                    Some(entry.created_at),
                )
                .await?;
            loaded.push(ws);
        }
        {
            let mut guard = self.workspaces.write().await;
            for ws in loaded {
                guard.insert(ws.id.clone(), ws);
            }
        }
        if pruned {
            let _ = self.save_workspace_registry().await;
        }
        Ok(())
    }
}

async fn drain_tiny_rejected_body(req: Request) {
    let small_body = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
        .is_some_and(|len| (1..=4096).contains(&len));
    if small_body {
        let _ = tokio::time::timeout(
            Duration::from_millis(50),
            axum::body::to_bytes(req.into_body(), 4096),
        )
        .await;
    }
}


mod handlers;
mod tasks;
#[cfg(test)]
mod tests;

use handlers::*;
use tasks::*;

pub fn build_desktop_router(state: DesktopDaemonState) -> Router {
    Router::new()
        .route("/v1/health", get(health_handler))
        .route("/v1/health/sandbox", get(sandbox_health_handler))
        .route("/v1/agents", get(list_agents_handler))
        .route("/v1/agents/:id/install", post(install_agent_handler))
        .route(
            "/v1/workspaces",
            get(list_workspaces_handler).post(create_workspace_handler),
        )
        .route("/v1/workspaces/:id", delete(delete_workspace_handler))
        .route("/v1/workspaces/:id/tree", get(workspace_tree_handler))
        .route(
            "/v1/workspaces/:id/file",
            get(read_workspace_file_handler).put(write_workspace_file_handler),
        )
        .route("/v1/workspaces/:id/diff", get(workspace_diff_handler))
        .route("/v1/workspaces/:id/commit", post(workspace_commit_handler))
        .route(
            "/v1/workspaces/:id/rollback",
            post(workspace_rollback_handler),
        )
        .route(
            "/v1/workspaces/:id/sync-policy",
            get(get_sync_policy_handler).patch(patch_sync_policy_handler),
        )
        .route(
            "/v1/workspaces/:id/cloud-status",
            get(workspace_cloud_status_handler),
        )
        .route(
            "/v1/workspaces/:id/cloud-sync",
            post(workspace_cloud_sync_handler),
        )
        .route("/v1/workspaces/:id/sessions", get(workspace_sessions_handler))
        .route(
            "/v1/workspaces/:id/tasks",
            get(list_workspace_tasks_handler).post(create_task_handler),
        )
        .route("/v1/tasks/:task_id/events", get(task_events_handler))
        .route("/v1/tasks/:task_id/cancel", post(cancel_task_handler))
        .route("/v1/approvals", get(approvals_handler))
        .route("/v1/approvals/:id/decide", post(decide_approval_handler))
        .route("/v1/mcp/inventory", get(mcp_inventory_handler))
        .route("/v1/disk", get(disk_report_handler))
        .route("/v1/disk/gc", post(disk_gc_handler))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            require_human_token,
        ))
        .with_state(state)
}

fn is_loopback_listen_addr(listen: &str) -> bool {
    let trimmed = listen.trim();
    if let Ok(addr) = trimmed.parse::<std::net::SocketAddr>() {
        return addr.ip().is_loopback();
    }
    aos_core::security::is_loopback_host_header(trimmed)
}

fn allow_non_loopback_listen() -> bool {
    std::env::var("AOS_DESKTOP_ALLOW_NON_LOOPBACK")
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

pub async fn run_desktop_daemon(
    listen: &str,
    runtime_dir: &Path,
    home_dir: &Path,
    default_workspace: Option<&Path>,
) -> Result<()> {
    if !is_loopback_listen_addr(listen) && !allow_non_loopback_listen() {
        anyhow::bail!(
            "refusing non-loopback desktop-daemon listen address '{listen}'; set AOS_DESKTOP_ALLOW_NON_LOOPBACK=1 to override"
        );
    }
    let kernel = Arc::new(AegisRuntimeKernel::new(runtime_dir).await?);
    let human_token = format!("aht_{}", aos_sandbox::bridge::new_secret_token()?);
    let simulate_tasks = std::env::var("AOS_DESKTOP_TASK_DRY_RUN")
        .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let state = DesktopDaemonState {
        runtime_dir: runtime_dir.to_path_buf(),
        home_dir: home_dir.to_path_buf(),
        human_token: human_token.clone(),
        simulate_tasks,
        aegis_bin: None,
        workspaces: Arc::new(RwLock::new(BTreeMap::new())),
        workspace_sessions: Arc::new(RwLock::new(HashMap::new())),
        tasks: Arc::new(RwLock::new(HashMap::new())),
        task_cancels: Arc::new(RwLock::new(HashMap::new())),
        task_notify: Arc::new(Notify::new()),
        task_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_DESKTOP_TASKS)),
        kernel,
    };

    let _ = state.load_workspace_registry().await;

    if let Some(ws_dir) = default_workspace {
        let ws_owned = ws_dir.to_path_buf();
        let home_owned = home_dir.to_path_buf();
        let valid_ws = tokio::task::spawn_blocking(move || {
            ws_owned.is_dir() && !is_unsafe_workspace_root(&ws_owned, &home_owned)
        })
        .await
        .unwrap_or(false);
        if valid_ws {
            if let Ok(ws) = state
                .build_workspace_async(ws_dir.to_path_buf(), None, None, "local".to_string(), None)
                .await
            {
                let mut guard = state.workspaces.write().await;
                guard.entry(ws.id.clone()).or_insert(ws);
                drop(guard);
                let _ = state.save_workspace_registry().await;
            }
        }
    }

    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .with_context(|| format!("binding desktop-daemon on {listen}"))?;
    let addr = listener.local_addr()?;

    println!(
        "{}",
        serde_json::to_string(&json!({
            "protocol": "aos-desktop/v1",
            "port": addr.port(),
            "base_url": format!("http://127.0.0.1:{}", addr.port()),
            "human_token": human_token,
        }))?
    );

    axum::serve(listener, build_desktop_router(state)).await?;
    Ok(())
}

