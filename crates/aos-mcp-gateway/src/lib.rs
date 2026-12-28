//! Aegis OS MCP Gateway & Kernel Router (`aos-mcp-gateway`)
//!
//! Unifies all Aegis OS subsystems (`aos-policy`, `aos-vfs`, `aos-ipc`, `aos-sandbox`,
//! `aos-egress`, `aos-recorder`) behind a single MCP-compliant interface.
//! Supports both Stdio MCP transport and cross-process disk-synchronized state
//! for multi-agent AGY workflows.

#![recursion_limit = "512"]

use aos_core::{
    claims, A2AArtifact, A2ATaskState, AgentIdentity, AgentSkill, AuditEvent, DiffChangeType,
    ExecSpec, FlightRecorder, IpcBus, IpcEnvelope, IpcKind, IsolationTier, LeaseGrant, LeaseKind,
    MessageDeliveryStatus, OrgSharedStorage, PolicyContext, PolicyDecision, PolicyEngine,
    ResourceLimits, SandboxConfig, SandboxDriver, SandboxInstance, SnapshotMeta,
    TransactionalWorkspace,
};
use aos_egress::{detect_dlp_patterns, redact_dlp_secrets, AegisEgressGateway, SecretVaultEntry};
use aos_ipc::AegisIpcBus;
use aos_memory::MemoryAction;
use aos_policy::AegisPolicyKernel;
use aos_recorder::AegisFlightRecorder;
use aos_sandbox::{MicroVmSandboxDriver, NativeOsSandboxDriver};
use aos_vfs::vault::{OrgVaultManager, VaultStatus};
use aos_vfs::{CoWWorkspace, OrgCasAndKvStore};
use anyhow::{bail, Context};
use base64::Engine as _;
use chrono::Utc;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::RwLock;
use uuid::Uuid;

pub mod approver;
pub mod error;
pub mod mcp_bundle;
pub mod mcp_firewall;
pub mod mcp_http;
pub mod mcp_mcpb;
pub mod mcp_oauth;
pub mod mcp_registry;
pub mod paas;
pub mod relay;
mod git;
mod github;
mod host_exec;
mod http_daemon;
mod pkg;
mod external_mcp;
mod fs_transfer;
mod plans;
mod tool_dispatch;
mod tool_schema;
pub use error::GatewayError;
pub use external_mcp::OperatorMcpInstallRequest;
pub use host_exec::HostExecBrokerConfig;

/// Request payload handed to the host `SessionBroker`'s cross-repo `collab_spawn` handler
/// strictly after one-shot SHA-256-pinned human approval.
#[derive(Debug, Clone)]
pub struct CollabSpawnRequest {
    pub caller: AgentIdentity,
    pub target_workspace: PathBuf,
    pub command: Vec<String>,
    pub task: String,
    pub subject: Option<String>,
    pub target_org: Option<String>,
    pub target_agent: Option<String>,
    pub allow_host_ports: Vec<u16>,
    pub detach: bool,
}

/// Host callback invoked by `AegisRuntimeKernel` when an approved `collab_spawn` call executes.
pub type CollabSpawnHandler = Arc<
    dyn Fn(
            CollabSpawnRequest,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<Value>> + Send>>
        + Send
        + Sync,
>;
pub use http_daemon::DaemonAuth;
pub use tool_schema::{DynamicToolCapabilities, GatewayToolProfile, HUMAN_ONLY_TOOLS, TOOL_ANNOTATIONS};
use git::*;
use github::*;
use host_exec::*;
use http_daemon::MAX_TOOL_LEASE_TTL_SECS;
#[cfg(test)]
use http_daemon::MAX_HTTP_BODY_BYTES;
use pkg::*;
use mcp_bundle::{BundleInstallOptions, McpBundleManager};
use mcp_firewall::{
    sanitize_server_id, McpProxySessionPool, McpServerPolicy, McpToolRiskClass, McpTrustLevel,
    OutboxStatus, UpstreamTransportSpec,
};
use mcp_oauth::{AuthorizeUrlCallback, DevicePromptCallback, RealmUpsertSpec};
use mcp_registry::{
    derive_exact_allowed_hosts, McpRegistryClient, ResolvedInstallTarget,
};
use mcp_firewall::McpFirewallRegistry;
use mcp_oauth::McpOAuthManager;
use paas::PaasControlPlane;
use fs_transfer::*;


pub struct AgentEnvironment {
    pub identity: AgentIdentity,
    pub workspace: Arc<dyn TransactionalWorkspace>,
    pub sandbox: Box<dyn SandboxInstance>,
    pub registry_proxy_addr: Option<String>,
    pub registry_mode: aos_egress::RegistryMode,
    pub registry_git_config: Option<PathBuf>,
    pub registry_proxy_task: Option<tokio::task::AbortHandle>,
    pub bg_pids: RwLock<std::collections::HashSet<u32>>,
}

impl Drop for AgentEnvironment {
    fn drop(&mut self) {
        if let Some(handle) = self.registry_proxy_task.take() {
            handle.abort();
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct InlineMcpApprovalCreds {
    pub(crate) static_token: Option<String>,
    pub(crate) env_secrets: BTreeMap<String, String>,
    pub(crate) trust_override: Option<McpTrustLevel>,
    pub(crate) expires_at_ms: i64,
    pub(crate) paired_key: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ScopedMcpNotification {
    pub org_id: Option<String>,
    pub agent_id: Option<String>,
    pub payload: Value,
}

impl ScopedMcpNotification {
    pub fn matches_identity(&self, org_id: &str, agent_id: &str) -> bool {
        self.org_id.as_deref().is_none_or(|o| o == org_id)
            && self.agent_id.as_deref().is_none_or(|a| a == agent_id)
    }
}

pub type PostInstallHookFn = Arc<
    dyn Fn(
            String,
            String,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>
        + Send
        + Sync,
>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpWebOAuthSession {
    pub session_id: String,
    pub org_id: String,
    pub realm_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_id: Option<String>,
    pub flow: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorize_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

type HotBridgedMcpMap = HashMap<(String, String), BTreeSet<String>>;

pub struct AegisRuntimeKernel {
    pub(crate) runtime_data_root: PathBuf,
    pub policy: Arc<dyn PolicyEngine>,
    pub ipc: Arc<dyn IpcBus>,
    pub org_storage: Arc<dyn OrgSharedStorage>,
    pub egress: Arc<AegisEgressGateway>,
    pub recorder: Arc<dyn FlightRecorder>,
    pub paas: Arc<PaasControlPlane>,
    pub relay: Arc<relay::RelayState>,
    pub mcp_firewall: Arc<McpFirewallRegistry>,
    pub mcp_proxy_pool: Arc<McpProxySessionPool>,
    pub mcp_oauth: Arc<McpOAuthManager>,
    pub mcp_bundles: Arc<McpBundleManager>,
    pub mcp_registry: Arc<McpRegistryClient>,
    pub vault: Arc<OrgVaultManager>,
    pub(crate) memory_url: Option<String>,
    pub(crate) memory_bridge_token: Option<String>,
    pub(crate) memory_task_secret: Option<String>,
    pub(crate) agents: Arc<RwLock<HashMap<String, Arc<AgentEnvironment>>>>,
    pub(crate) hot_bridged_mcp_servers: Arc<RwLock<HotBridgedMcpMap>>,
    pub(crate) pending_mcp_inline_creds: Arc<RwLock<HashMap<String, InlineMcpApprovalCreds>>>,
    pub(crate) mcp_oauth_sessions: Arc<RwLock<HashMap<String, McpWebOAuthSession>>>,
    pub(crate) mcp_ui_bootstrap_codes: Arc<RwLock<HashMap<String, i64>>>,
    pub(crate) mcp_ui_sessions: Arc<RwLock<HashMap<String, i64>>>,
    pub(crate) mcp_post_install_hook: Arc<RwLock<Option<PostInstallHookFn>>>,
    pub(crate) mcp_notifications_tx: tokio::sync::broadcast::Sender<ScopedMcpNotification>,
    pub(crate) allow_agent_local_http: Arc<std::sync::atomic::AtomicBool>,
    pub(crate) active_host_exec_runs: Arc<std::sync::atomic::AtomicUsize>,
    pub(crate) host_exec_config: RwLock<Option<HostExecBrokerConfig>>,
    pub(crate) collab_spawn_handler: RwLock<Option<CollabSpawnHandler>>,
    /// Per-(agent_id, cmd_bucket) failure streak counter for LoopThrash friction detection.
    pub(crate) friction_streaks: RwLock<HashMap<(String, String), u32>>,
}

fn identify_loopback_listener_hint(port: u16) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let port_hex = format!("{port:04X}");
        let mut target_inode: Option<String> = None;
        for proc_net in ["/proc/net/tcp", "/proc/net/tcp6"] {
            let Ok(contents) = std::fs::read_to_string(proc_net) else {
                continue;
            };
            for line in contents.lines().skip(1) {
                let mut cols = line.split_whitespace();
                let _sl = cols.next()?;
                let local_addr = cols.next()?;
                let _rem_addr = cols.next()?;
                let state = cols.next()?;
                if state != "0A" {
                    continue;
                }
                let Some((addr_hex, p_hex)) = local_addr.split_once(':') else {
                    continue;
                };
                if !p_hex.eq_ignore_ascii_case(&port_hex) {
                    continue;
                }
                let is_loopback_or_any = matches!(
                    addr_hex.to_ascii_uppercase().as_str(),
                    "0100007F"
                        | "00000000"
                        | "00000000000000000000000001000000"
                        | "00000000000000000000000000000000"
                );
                if !is_loopback_or_any {
                    continue;
                }
                // Skip tx/rx queue, tr/tm->when, retrnsmt, uid, timeout to reach inode (col 9).
                if let Some(inode) = cols.nth(5) {
                    if inode != "0" {
                        target_inode = Some(inode.to_string());
                        break;
                    }
                }
            }
            if target_inode.is_some() {
                break;
            }
        }
        let inode = target_inode?;
        let needle = format!("socket:[{inode}]");
        let Ok(proc_entries) = std::fs::read_dir("/proc") else {
            return None;
        };
        for entry in proc_entries.flatten() {
            let name = entry.file_name();
            let Some(pid_str) = name.to_str() else {
                continue;
            };
            if !pid_str.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let Ok(fds) = std::fs::read_dir(entry.path().join("fd")) else {
                continue;
            };
            for fd in fds.flatten() {
                if let Ok(link) = std::fs::read_link(fd.path()) {
                    if link.to_string_lossy() == needle {
                        if let Ok(comm) = std::fs::read_to_string(entry.path().join("comm")) {
                            let clean = comm.trim().to_string();
                            if !clean.is_empty() {
                                return Some(clean);
                            }
                        }
                        return None;
                    }
                }
            }
        }
        None
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = port;
        None
    }
}

fn extract_port_from_addr_or_url(raw: &str) -> Option<u16> {
    let trimmed = raw.trim();
    let without_scheme = trimmed
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(trimmed);
    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    let port_str = if let Some(after_bracket) = authority.strip_prefix('[') {
        after_bracket.split_once("]:")?.1
    } else {
        authority.rsplit_once(':')?.1
    };
    port_str.parse::<u16>().ok()
}

impl AegisRuntimeKernel {
    pub async fn new(runtime_data_root: impl AsRef<Path>) -> anyhow::Result<Self> {
        let raw_root = runtime_data_root.as_ref().to_path_buf();
        tokio::fs::create_dir_all(&raw_root).await?;
        let root = std::fs::canonicalize(&raw_root).unwrap_or(raw_root);
        let vault = Arc::new(OrgVaultManager::new(&root));
        Self::new_with_vault(&root, vault).await
    }

    pub async fn new_with_vault(
        runtime_data_root: impl AsRef<Path>,
        vault: Arc<OrgVaultManager>,
    ) -> anyhow::Result<Self> {
        let raw_root = runtime_data_root.as_ref().to_path_buf();
        tokio::fs::create_dir_all(&raw_root).await?;
        let root = std::fs::canonicalize(&raw_root).unwrap_or(raw_root);

        let policy = Arc::new(AegisPolicyKernel::with_state_file(Some(
            root.join("policy_state.json"),
        )));
        let ipc = Arc::new(AegisIpcBus::with_state_file(Some(
            root.join("ipc_state.json"),
        )));
        let org_storage = Arc::new(OrgCasAndKvStore::new(root.join("orgs")).await?);
        let audit_path = root.join("audit").join("flight_recorder.jsonl");
        let recorder = Arc::new(AegisFlightRecorder::new(Some(audit_path)));
        let paas = Arc::new(PaasControlPlane::new(&root));
        let relay = Arc::new(relay::RelayState::new(root.join("paas_data")));
        let mcp_firewall = Arc::new(McpFirewallRegistry::new(
            &root,
            policy.clone(),
            recorder.clone(),
        ));
        let mcp_proxy_pool = Arc::new(McpProxySessionPool::new(mcp_firewall.clone()));
        let mcp_oauth = mcp_firewall.oauth().clone();
        let mcp_bundles = Arc::new(McpBundleManager::new(
            &root,
            mcp_firewall.clone(),
            mcp_oauth.clone(),
        ));
        let mcp_registry = Arc::new(McpRegistryClient::new(&root));

        Ok(Self {
            runtime_data_root: root,
            policy,
            ipc,
            org_storage,
            egress: Arc::new(AegisEgressGateway::new()),
            recorder,
            paas,
            relay,
            mcp_firewall,
            mcp_proxy_pool,
            mcp_oauth,
            mcp_bundles,
            mcp_registry,
            vault,
            memory_url: std::env::var("AOS_MEMORY_URL")
                .ok()
                .filter(|value| !value.is_empty()),
            memory_bridge_token: std::env::var("AOS_MEMORY_BRIDGE_TOKEN")
                .ok()
                .filter(|value| !value.is_empty()),
            memory_task_secret: std::env::var("AOS_MEMORY_TASK_SECRET")
                .ok()
                .filter(|value| !value.is_empty()),
            agents: Arc::new(RwLock::new(HashMap::new())),
            hot_bridged_mcp_servers: Arc::new(RwLock::new(HashMap::new())),
            pending_mcp_inline_creds: Arc::new(RwLock::new(HashMap::new())),
            mcp_oauth_sessions: Arc::new(RwLock::new(HashMap::new())),
            mcp_ui_bootstrap_codes: Arc::new(RwLock::new(HashMap::new())),
            mcp_ui_sessions: Arc::new(RwLock::new(HashMap::new())),
            mcp_post_install_hook: Arc::new(RwLock::new(None)),
            mcp_notifications_tx: tokio::sync::broadcast::channel(64).0,
            allow_agent_local_http: Arc::new(std::sync::atomic::AtomicBool::new(
                crate::mcp_http::local_http_env_enabled(),
            )),
            active_host_exec_runs: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            host_exec_config: RwLock::new(None),
            collab_spawn_handler: RwLock::new(None),
            friction_streaks: RwLock::new(HashMap::new()),
        })
    }

    pub fn set_allow_agent_local_http(&self, allow: bool) {
        self.allow_agent_local_http
            .store(allow, std::sync::atomic::Ordering::Release);
    }

    /// Issues a short-lived single-use bootstrap code (`uic_...`) for `/mcp-ui/session` so the
    /// long-lived `aop_` operator token never appears in browser launch command-line arguments.
    pub async fn issue_mcp_ui_bootstrap_code(&self, ttl_secs: i64) -> String {
        let now_ms = Utc::now().timestamp_millis();
        let exp_ms = now_ms + ttl_secs.clamp(10, 600) * 1000;
        let code = format!("uic_{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
        let mut guard = self.mcp_ui_bootstrap_codes.write().await;
        guard.retain(|_, exp| *exp > now_ms);
        while guard.len() >= 32 {
            if let Some(oldest_k) = guard
                .iter()
                .min_by_key(|(_, exp)| **exp)
                .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest_k);
            } else {
                break;
            }
        }
        guard.insert(code.clone(), exp_ms);
        code
    }

    /// Atomically consumes a single-use bootstrap code and mints a least-privilege `/v1/mcp/*`
    /// browser session cookie (`uis_...`).
    pub async fn redeem_mcp_ui_bootstrap_code(&self, code: &str) -> Option<String> {
        let trimmed = code.trim();
        if trimmed.is_empty() {
            return None;
        }
        let now_ms = Utc::now().timestamp_millis();
        let exp_ms = self.mcp_ui_bootstrap_codes.write().await.remove(trimmed)?;
        if exp_ms <= now_ms {
            return None;
        }
        let sid = format!("uis_{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
        let sess_exp_ms = now_ms + 12 * 3600 * 1000;
        let mut sessions = self.mcp_ui_sessions.write().await;
        sessions.retain(|_, exp| *exp > now_ms);
        while sessions.len() >= 64 {
            if let Some(oldest_k) = sessions
                .iter()
                .min_by_key(|(_, exp)| **exp)
                .map(|(k, _)| k.clone())
            {
                sessions.remove(&oldest_k);
            } else {
                break;
            }
        }
        sessions.insert(sid.clone(), sess_exp_ms);
        Some(sid)
    }

    /// Validates a least-privilege `/v1/mcp/*` browser session ID (`uis_...`).
    pub async fn validate_mcp_ui_session(&self, session_id: &str) -> bool {
        let trimmed = session_id.trim();
        if !trimmed.starts_with("uis_") {
            return false;
        }
        let now_ms = Utc::now().timestamp_millis();
        self.mcp_ui_sessions
            .read()
            .await
            .get(trimmed)
            .is_some_and(|exp| *exp > now_ms)
    }

    /// Location of the local zero-PII friction log for this gateway runtime root.
    pub fn friction_log_path(&self) -> PathBuf {
        aos_core::friction::default_friction_log_path(&self.runtime_data_root)
    }

    /// Persist a single zero-PII [`aos_core::friction::FrictionEvent`] under `runtime_data_root`.
    pub fn record_kernel_friction(
        &self,
        category: aos_core::friction::FrictionCategory,
        cmd_bucket: aos_core::friction::CmdBucket,
        client: Option<&str>,
        exit_code: Option<i32>,
        streak_len: u32,
        recovered: bool,
    ) {
        let ev = aos_core::friction::new_friction_event(
            category,
            cmd_bucket,
            client,
            exit_code,
            streak_len,
            recovered,
        );
        let _ = aos_core::friction::append_friction_event(&self.friction_log_path(), &ev);
    }

    #[allow(clippy::too_many_arguments)]
    async fn update_proc_exec_friction(
        &self,
        agent_id: &str,
        command: &str,
        cmd_args: &[String],
        exit_code: Option<i32>,
        timed_out: bool,
        stdout: &str,
        stderr: &str,
    ) -> Option<(aos_core::friction::FrictionCategory, String, u32)> {
        let bucket = aos_core::friction::classify_cmd_bucket(command, cmd_args);
        let streak_key = (agent_id.to_string(), bucket.as_str().to_string());

        if !timed_out && exit_code == Some(0) {
            let prev = self.friction_streaks.write().await.remove(&streak_key);
            if let Some(prev_streak) = prev {
                if prev_streak >= 2 {
                    self.record_kernel_friction(
                        aos_core::friction::FrictionCategory::LoopThrash,
                        bucket,
                        Some("mcp_gateway"),
                        Some(0),
                        prev_streak,
                        true,
                    );
                }
            }
            return None;
        }

        let streak = {
            let mut streaks = self.friction_streaks.write().await;
            let entry = streaks.entry(streak_key).or_insert(0);
            *entry = entry.saturating_add(1);
            *entry
        };

        if let Some(mut diag) = aos_core::friction::diagnose_proc_exec_friction(
            command, cmd_args, exit_code, timed_out, stdout, stderr,
        ) {
            self.record_kernel_friction(
                diag.category,
                diag.cmd_bucket,
                Some("mcp_gateway"),
                exit_code,
                streak,
                false,
            );
            if streak >= 3 {
                diag.hint.push_str(
                    " [Loop guard: repeated consecutive failures in this category — switch approach or use Aegis MCP tools.]",
                );
            }
            return Some((diag.category, diag.hint, streak));
        }

        if streak >= 3 {
            self.record_kernel_friction(
                aos_core::friction::FrictionCategory::LoopThrash,
                bucket,
                Some("mcp_gateway"),
                exit_code,
                streak,
                false,
            );
            return Some((
                aos_core::friction::FrictionCategory::LoopThrash,
                format!(
                    "Detected {streak} consecutive failing `{}` commands in proc_exec. Pause and fix the root cause (or switch to `egress_http_request`, `pkg_install`, or `$TMPDIR`) rather than retrying blindly.",
                    bucket.as_str()
                ),
                streak,
            ));
        }

        None
    }

    async fn record_tool_streak_failure(
        &self,
        agent_id: &str,
        streak_name: &str,
        category: aos_core::friction::FrictionCategory,
        bucket: aos_core::friction::CmdBucket,
    ) -> u32 {
        let streak_key = (agent_id.to_string(), streak_name.to_string());
        let streak = {
            let mut streaks = self.friction_streaks.write().await;
            let entry = streaks.entry(streak_key).or_insert(0);
            *entry = entry.saturating_add(1);
            *entry
        };
        self.record_kernel_friction(category, bucket, Some("mcp_gateway"), None, streak, false);
        if streak >= 3 {
            self.record_kernel_friction(
                aos_core::friction::FrictionCategory::LoopThrash,
                bucket,
                Some("mcp_gateway"),
                None,
                streak,
                false,
            );
        }
        streak
    }

    async fn reset_tool_streak_on_success(
        &self,
        agent_id: &str,
        streak_name: &str,
        bucket: aos_core::friction::CmdBucket,
    ) {
        let streak_key = (agent_id.to_string(), streak_name.to_string());
        let prev = self.friction_streaks.write().await.remove(&streak_key);
        if let Some(prev_streak) = prev {
            if prev_streak >= 2 {
                self.record_kernel_friction(
                    aos_core::friction::FrictionCategory::LoopThrash,
                    bucket,
                    Some("mcp_gateway"),
                    Some(0),
                    prev_streak,
                    true,
                );
            }
        }
    }

    #[allow(dead_code)]
    fn slice_poll_log_bytes(
        bytes: &[u8],
        offset: Option<usize>,
        tail_bytes: usize,
    ) -> (String, usize, bool, usize) {
        let total = bytes.len();
        let (start, end, truncated) = match offset {
            Some(req_off) => {
                let start = req_off.min(total);
                let end = start.saturating_add(tail_bytes).min(total);
                (start, end, end < total)
            }
            None => {
                let start = total.saturating_sub(tail_bytes);
                (start, total, start > 0)
            }
        };
        let text = String::from_utf8_lossy(&bytes[start..end]).into_owned();
        (text, total, truncated, start)
    }

    pub(crate) fn format_escalation_hint(escalation_id: &str, org_id: &str) -> String {
        format!(
            "Approve in the auto-opened Web Approval Console (/approve?id={0}&org={1} or /dashboard) where you can inspect the Unified Diff and click Approve Once (SHA-256 pinned) or Approve 1h, run `aegis-os approve {0}` in a headless/SSH terminal, or in Cloud Mode provide your 6-digit Authenticator TOTP code in chat and pass `totp` on retry (escalation: {0}). Agents cannot self-approve without human action.",
            escalation_id,
            org_id
        )
    }

    fn diagnose_fs_edit_miss(original: &str, target: &str) -> String {
        let orig_lf = original.replace("\r\n", "\n");
        let target_lf = target.replace("\r\n", "\n");
        if let Some(byte_idx) = orig_lf.find(&target_lf) {
            let line = orig_lf[..byte_idx].bytes().filter(|&b| b == b'\n').count() + 1;
            return format!(
                ". Hint: line-ending mismatch (CRLF vs LF) near line {line}; normalize '\\r\\n' vs '\\n' or re-read with fs_read."
            );
        }
        let first_needle = target
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .unwrap_or("");
        if !first_needle.is_empty() {
            let truncate_preview = |s: &str| -> String {
                let cleaned = s.trim();
                let mut end = cleaned.len().min(80);
                while end > 0 && !cleaned.is_char_boundary(end) {
                    end -= 1;
                }
                if end < cleaned.len() {
                    format!("{}...", &cleaned[..end])
                } else {
                    cleaned.to_string()
                }
            };
            for (idx, line) in original.lines().enumerate() {
                if line.trim() == first_needle {
                    return format!(
                        ". Hint: line {} matches after trimming whitespace (`{}`), check indentation or surrounding context.",
                        idx + 1,
                        truncate_preview(line)
                    );
                }
            }
            let needle_low = first_needle.to_ascii_lowercase();
            if needle_low.len() >= 4 {
                for (idx, line) in original.lines().enumerate() {
                    if line.to_ascii_lowercase().contains(&needle_low) {
                        return format!(
                            ". Hint: closest match at line {} (`{}`).",
                            idx + 1,
                            truncate_preview(line)
                        );
                    }
                }
            }
        }
        let total_lines = original.lines().count();
        format!(
            ". Hint: file has {total_lines} line(s); re-read the file with fs_read before retrying."
        )
    }

    async fn execute_fs_edit(env: &AgentEnvironment, args: &Value) -> anyhow::Result<Value> {
        const MAX_FS_EDIT_BYTES: usize = 4 * 1024 * 1024;
        let rel_path = args
            .get("path")
            .and_then(|v| v.as_str())
            .context("Missing 'path'")?;
        let target = args
            .get("target")
            .and_then(|v| v.as_str())
            .context("Missing 'target'")?;
        if target.is_empty() {
            bail!("Target snippet in fs_edit must not be empty");
        }
        let replacement = args
            .get("replacement")
            .and_then(|v| v.as_str())
            .context("Missing 'replacement'")?;
        let replace_all = args
            .get("replace_all")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let (scope, clean, full_path) = resolve_fs_path_for_write(
            env.workspace.shadow_root(),
            &env.sandbox.config().agent_home_dir,
            rel_path,
        )?;
        let (base_root, rel_in_base) = anchored_root_and_rel(
            scope,
            &clean,
            env.workspace.shadow_root(),
            &env.sandbox.config().agent_home_dir,
        )?;
        if let Ok(meta) = std::fs::symlink_metadata(&full_path) {
            if meta.file_type().is_file() && meta.len() > MAX_FS_EDIT_BYTES as u64 {
                bail!(
                    "File '{}' ({} bytes) exceeds maximum fs_edit size limit ({} bytes); edit smaller files or use proc_exec",
                    clean,
                    meta.len(),
                    MAX_FS_EDIT_BYTES
                );
            }
        }
        let read_root = base_root.clone();
        let read_rel = rel_in_base.clone();
        let raw_bytes = tokio::task::spawn_blocking(move || {
            aos_core::security::read_file_no_symlink_under_root(&read_root, &read_rel)
        })
        .await
        .context("fs_edit read task failed")?
        .map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                anyhow::anyhow!("File '{}' not found", clean)
            } else {
                anyhow::Error::new(err)
            }
        })?;
        if raw_bytes.len() > MAX_FS_EDIT_BYTES {
            bail!(
                "File '{}' ({} bytes) exceeds maximum fs_edit size limit ({} bytes); edit smaller files or use proc_exec",
                clean,
                raw_bytes.len(),
                MAX_FS_EDIT_BYTES
            );
        }
        let original = String::from_utf8(raw_bytes)
            .with_context(|| format!("File '{}' is not valid UTF-8", clean))?;
        let match_offsets: Vec<usize> = original.match_indices(target).map(|(idx, _)| idx).collect();
        if match_offsets.is_empty() {
            let scope_label = match scope {
                FsScope::Shadow => "CoW shadow workspace",
                FsScope::TmpDir => "$TMPDIR",
                FsScope::AgentArtifact => "agent artifact directory",
            };
            let diag = Self::diagnose_fs_edit_miss(&original, target);
            bail!(
                "Target snippet not found in '{}' inside {}{}",
                clean,
                scope_label,
                diag
            );
        }
        let line_of = |byte_idx: usize| -> usize {
            original[..byte_idx].bytes().filter(|&b| b == b'\n').count() + 1
        };
        if match_offsets.len() > 1 && !replace_all {
            let line_nums: Vec<usize> = match_offsets.iter().map(|&idx| line_of(idx)).collect();
            bail!(
                "Target snippet matched {} occurrences in '{}' (at lines {:?}); pass more surrounding context to uniquely identify one match, or set `replace_all: true` to replace all occurrences",
                match_offsets.len(),
                clean,
                line_nums
            );
        }

        let orig_newlines = target.bytes().filter(|&b| b == b'\n').count() as isize;
        let repl_newlines = replacement.bytes().filter(|&b| b == b'\n').count() as isize;
        let mut delta_lines: isize = 0;
        let mut affected_start_line = 0usize;
        let mut affected_end_line = 0usize;
        for (i, &idx) in match_offsets.iter().enumerate() {
            let new_start = (line_of(idx) as isize + delta_lines).max(1) as usize;
            let new_end = new_start + repl_newlines as usize;
            if i == 0 {
                affected_start_line = new_start;
            }
            affected_end_line = new_end;
            delta_lines += repl_newlines - orig_newlines;
        }
        let replacements_count = match_offsets.len();
        let updated = original.replace(target, replacement).into_bytes();
        tokio::task::spawn_blocking(move || {
            aos_core::security::write_file_no_symlink_under_root(
                &base_root,
                &rel_in_base,
                &updated,
            )
        })
        .await
        .context("fs_edit write task failed")??;
        let status = match scope {
            FsScope::Shadow => "edited_in_cow_shadow",
            FsScope::TmpDir => "edited_in_agent_tmp",
            FsScope::AgentArtifact => {
                bail!("Refusing fs_edit on read-only agent artifact scope")
            }
        };
        Ok(json!({
            "status": status,
            "path": clean,
            "replacements_count": replacements_count,
            "start_line": affected_start_line,
            "end_line": affected_end_line,
            "affected_line_range": {
                "start_line": affected_start_line,
                "end_line": affected_end_line
            },
            "host_modified": false
        }))
    }

    async fn execute_egress_http_request(
        &self,
        env: &AgentEnvironment,
        identity: &AgentIdentity,
        args: &Value,
    ) -> anyhow::Result<Value> {
        const EGRESS_INLINE_BODY_CAP_BYTES: usize = 32 * 1024;
        const EGRESS_PREVIEW_BYTES: usize = 4 * 1024;
        const MAX_EGRESS_SAVED_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
        let raw_url = args
            .get("url")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let requested_save_to = args
            .get("save_to")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let pre_resolved_save = if let Some(raw_save) = requested_save_to {
            let (scope, clean, _full_path) = fs_transfer::resolve_fs_path_for_write(
                env.workspace.shadow_root(),
                &env.sandbox.config().agent_home_dir,
                raw_save,
            )?;
            if scope == fs_transfer::FsScope::Shadow {
                if let Some(msg) = self
                    .claim_conflict_for_paths(identity, std::slice::from_ref(&clean))
                    .await?
                {
                    bail!("{msg}");
                }
            }
            let (base_root, rel_in_base) = fs_transfer::anchored_root_and_rel(
                scope,
                &clean,
                env.workspace.shadow_root(),
                &env.sandbox.config().agent_home_dir,
            )?;
            Some((clean, base_root, rel_in_base))
        } else {
            None
        };
        let method = args
            .get("method")
            .and_then(|v| v.as_str())
            .unwrap_or("GET")
            .trim()
            .to_ascii_uppercase();
        if !matches!(
            method.as_str(),
            "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
        ) {
            bail!("Unsupported HTTP method '{}' in egress_http_request", method);
        }
        let allow_local_http = self
            .allow_agent_local_http
            .load(std::sync::atomic::Ordering::Relaxed);
        let mut loopback_port_approved = false;

        let (target_domain, path, parsed_port, parsed_is_https, execute_default) =
            if let Some(u) = raw_url {
                match crate::mcp_http::parse_validated_url_parts(u, allow_local_http) {
                    Ok((is_https, host, port, pq)) => (host, pq, Some(port), is_https, true),
                    Err(strict_err) if !allow_local_http => {
                        match crate::mcp_http::parse_validated_url_parts(u, true) {
                            Ok((is_https, host, port, pq))
                                if matches!(
                                    host.to_ascii_lowercase().as_str(),
                                    "127.0.0.1" | "localhost" | "::1"
                                ) =>
                            {
                                if let Some(proxy_port) = env
                                    .sandbox
                                    .config()
                                    .egress_proxy_addr
                                    .as_deref()
                                    .and_then(extract_port_from_addr_or_url)
                                {
                                    if port == proxy_port {
                                        bail!(
                                            "Refusing egress_host_port to internal Aegis proxy port {port}"
                                        );
                                    }
                                }
                                if let Some(mem_port) = self
                                    .memory_url
                                    .as_deref()
                                    .and_then(extract_port_from_addr_or_url)
                                {
                                    if port == mem_port {
                                        bail!(
                                            "Refusing egress_host_port to internal Aegis memory server port {port}"
                                        );
                                    }
                                }
                                let port_resource = format!("127.0.0.1:{port}");
                                let listener = identify_loopback_listener_hint(port);
                                let canonical = serde_json::to_vec(&json!({
                                    "host_port": port,
                                    "method": method,
                                    "path": pq,
                                }))?;
                                let evidence_hash = hex::encode(Sha256::digest(&canonical));
                                let esc_decision = self
                                    .authorize_and_audit(
                                        identity,
                                        "egress_host_port",
                                        &identity.org_id,
                                        &port_resource,
                                        json!({
                                            "host": host,
                                            "port": port,
                                            "listener": listener,
                                            "method": method,
                                            "path": pq,
                                            "evidence_hash": evidence_hash,
                                            "evidence": {
                                                "host_port": port_resource,
                                                "listener": listener,
                                                "method": method,
                                                "path": pq,
                                                "evidence_hash": evidence_hash,
                                            }
                                        }),
                                    )
                                    .await?;
                                match esc_decision {
                                    PolicyDecision::Allow { .. } => {
                                        loopback_port_approved = true;
                                        (host, pq, Some(port), is_https, true)
                                    }
                                    PolicyDecision::Ask {
                                        escalation_id,
                                        reason: esc_reason,
                                        suggested_lease_scope,
                                    } => {
                                        let approval_ticket = self
                                            .paas
                                            .issue_escalation_ticket(
                                                &identity.org_id,
                                                &escalation_id,
                                                1_800_000,
                                            )
                                            .await;
                                        return Ok(json!({
                                            "status": "approval_required",
                                            "escalation_id": escalation_id,
                                            "approval_ticket": approval_ticket,
                                            "reason": esc_reason,
                                            "suggested_lease_scope": suggested_lease_scope,
                                            "host_port": port,
                                            "listener": listener,
                                            "evidence_hash": evidence_hash,
                                            "hint": Self::format_escalation_hint(
                                                &escalation_id,
                                                &identity.org_id
                                            ),
                                        }));
                                    }
                                    PolicyDecision::Deny { reason: deny_reason } => {
                                        bail!(
                                            "Policy Denied local host port 127.0.0.1:{port}: {deny_reason}"
                                        );
                                    }
                                }
                            }
                            _ => return Err(strict_err),
                        }
                    }
                    Err(strict_err) => return Err(strict_err),
                }
            } else {
                let dom = args
                    .get("target_domain")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .context("Missing 'url' or 'target_domain'")?
                    .to_string();
                let raw_path = args
                    .get("path")
                    .and_then(|v| v.as_str())
                    .unwrap_or("/");
                let normalized_path = if raw_path.starts_with('/') {
                    raw_path.to_string()
                } else {
                    format!("/{raw_path}")
                };
                (dom, normalized_path, None, true, false)
            };
        let execute = args
            .get("execute")
            .and_then(|v| v.as_bool())
            .unwrap_or(execute_default);
        let timeout_ms = args
            .get("timeout_ms")
            .and_then(|v| v.as_u64())
            .unwrap_or(15_000)
            .clamp(1_000, 60_000);
        let headers: HashMap<String, String> = match args.get("headers") {
            Some(v) if !v.is_null() => serde_json::from_value(v.clone()).context(
                "Invalid 'headers' in egress_http_request: expected an object mapping header names to string values",
            )?,
            _ => HashMap::new(),
        };
        let body = args.get("body").and_then(|v| v.as_str());

        let spec = aos_egress::OutboundRequestSpec {
            target_domain: target_domain.clone(),
            method: method.clone(),
            path: path.clone(),
            headers: headers.clone(),
        };
        let verdict = self
            .egress
            .inspect_and_inject_with_body(identity, &spec, body)
            .await?;
        let (injected_headers, injected_path, secrets_injected) = match &verdict {
            aos_egress::EgressVerdict::RequiresEscalation { .. } if loopback_port_approved => {
                (headers, path, Vec::new())
            }
            aos_egress::EgressVerdict::RequiresEscalation { domain, reason } => {
                let canonical_egress = serde_json::to_vec(&json!({
                    "domain": domain,
                    "method": method,
                    "path": path,
                }))?;
                let evidence_hash = hex::encode(Sha256::digest(&canonical_egress));
                let esc_decision = self
                    .authorize_and_audit(
                        identity,
                        "egress_unlisted_domain",
                        &identity.org_id,
                        domain,
                        json!({
                            "target_domain": domain,
                            "method": method,
                            "path": path,
                            "reason": reason,
                            "evidence_hash": evidence_hash,
                            "evidence": {
                                "domain": domain,
                                "method": method,
                                "path": path,
                                "evidence_hash": evidence_hash,
                            }
                        }),
                    )
                    .await?;
                match esc_decision {
                    PolicyDecision::Allow { .. } => (headers, path, Vec::new()),
                    PolicyDecision::Ask {
                        escalation_id,
                        reason: esc_reason,
                        suggested_lease_scope,
                    } => {
                        let approval_ticket = self
                            .paas
                            .issue_escalation_ticket(&identity.org_id, &escalation_id, 1_800_000)
                            .await;
                        let mut out = serde_json::to_value(&verdict)?;
                        if let Some(obj) = out.as_object_mut() {
                            obj.insert("status".to_string(), json!("approval_required"));
                            obj.insert("escalation_id".to_string(), json!(escalation_id));
                            obj.insert("approval_ticket".to_string(), json!(approval_ticket));
                            obj.insert("reason".to_string(), json!(esc_reason));
                            obj.insert(
                                "suggested_lease_scope".to_string(),
                                json!(suggested_lease_scope),
                            );
                            obj.insert("evidence_hash".to_string(), json!(evidence_hash));
                            obj.insert(
                                "hint".to_string(),
                                json!(Self::format_escalation_hint(
                                    &escalation_id,
                                    &identity.org_id
                                )),
                            );
                        }
                        return Ok(out);
                    }
                    PolicyDecision::Deny { reason: deny_reason } => {
                        bail!("Policy Denied egress to '{}': {}", domain, deny_reason);
                    }
                }
            }
            aos_egress::EgressVerdict::BlockedSecretExfiltration {
                placeholder,
                unauthorized_domain,
            } => {
                let _ = self
                    .recorder
                    .record(AuditEvent {
                        event_id: format!("evt-{}", &Uuid::new_v4().to_string()[..8]),
                        timestamp_ms: Utc::now().timestamp_millis(),
                        org_id: identity.org_id.clone(),
                        agent_id: identity.agent_id.clone(),
                        action: "egress_dlp_block".to_string(),
                        resource: target_domain.clone(),
                        policy_decision: format!("deny:dlp:{placeholder}"),
                        snapshot_id: None,
                        details: json!({
                            "target_domain": target_domain,
                            "method": method,
                            "path": path,
                            "placeholder": placeholder,
                            "unauthorized_domain": unauthorized_domain,
                        }),
                        task_id: self.active_task_id(identity).await,
                        prev_hash: None,
                        event_hash: None,
                    })
                    .await;
                if execute {
                    bail!(
                        "Blocked potential secret exfiltration ({placeholder}) to unauthorized domain '{unauthorized_domain}'"
                    );
                }
                self.record_kernel_friction(
                    aos_core::friction::FrictionCategory::EgressDenied,
                    aos_core::friction::CmdBucket::Egress,
                    Some("mcp_gateway"),
                    None,
                    1,
                    false,
                );
                return Ok(serde_json::to_value(verdict)?);
            }
            aos_egress::EgressVerdict::AllowedAndSanitized {
                injected_headers,
                injected_path,
                secrets_injected,
            } => (
                injected_headers.clone(),
                injected_path.clone(),
                secrets_injected.clone(),
            ),
        };

        if !execute {
            return Ok(serde_json::to_value(
                aos_egress::EgressVerdict::AllowedAndSanitized {
                    injected_headers,
                    injected_path,
                    secrets_injected,
                },
            )?);
        }

        let mut explicit_content_type: Option<String> = None;
        let mut outbound_headers: Vec<(String, String)> = Vec::new();
        for (k, v) in injected_headers {
            if k.contains(['\r', '\n']) || v.contains(['\r', '\n']) || k.trim().is_empty() {
                bail!("Invalid CR/LF or empty HTTP header name in egress_http_request");
            }
            let kl = k.trim().to_ascii_lowercase();
            if matches!(
                kl.as_str(),
                "host" | "content-length" | "transfer-encoding" | "connection"
            ) {
                continue;
            }
            if kl == "content-type" && body.is_some() {
                explicit_content_type = Some(v);
                continue;
            }
            outbound_headers.push((k, v));
        }

        let inferred_ct = explicit_content_type.unwrap_or_else(|| {
            let b_trimmed = body.unwrap_or("").trim_start();
            if b_trimmed.starts_with('{') || b_trimmed.starts_with('[') {
                "application/json".to_string()
            } else {
                "text/plain; charset=utf-8".to_string()
            }
        });

        let (forward_url, forward_allow_local) = if let Some((override_addr, override_tls)) =
            self.egress.upstream_override(&target_domain).await
        {
            let scheme = if override_tls { "https" } else { "http" };
            (
                format!("{scheme}://{override_addr}{injected_path}"),
                allow_local_http || !override_tls,
            )
        } else {
            let scheme = if parsed_is_https { "https" } else { "http" };
            let port_suffix = match (parsed_is_https, parsed_port) {
                (true, Some(p)) if p != 443 => format!(":{p}"),
                (false, Some(p)) if p != 80 => format!(":{p}"),
                _ => String::new(),
            };
            (
                format!("{scheme}://{target_domain}{port_suffix}{injected_path}"),
                allow_local_http || loopback_port_approved,
            )
        };

        let body_param = body.map(|b| (inferred_ct.as_str(), b.as_bytes()));
        let (status_code, resp_headers, resp_bytes) = crate::mcp_http::simple_http_request(
            &method,
            &forward_url,
            &outbound_headers,
            body_param,
            forward_allow_local,
            timeout_ms,
        )
        .await?;

        let truncated = resp_bytes.len() > MAX_EGRESS_SAVED_RESPONSE_BYTES;
        let capped = &resp_bytes[..resp_bytes.len().min(MAX_EGRESS_SAVED_RESPONSE_BYTES)];
        let utf8_text_opt = std::str::from_utf8(capped).ok();
        let is_binary_payload = utf8_text_opt.is_none();
        let (redacted_body, body_dlp) = if let Some(utf8_text) = utf8_text_opt {
            aos_egress::redact_dlp_secrets(utf8_text)
        } else if pre_resolved_save.is_some() {
            (String::new(), Vec::new())
        } else {
            let raw_body = String::from_utf8_lossy(capped);
            aos_egress::redact_dlp_secrets(&raw_body)
        };

        let mut sanitized_headers = serde_json::Map::new();
        for (hk, hv) in resp_headers {
            if matches!(
                hk.to_ascii_lowercase().as_str(),
                "set-cookie" | "authorization" | "proxy-authorization"
            ) {
                continue;
            }
            let (hv_clean, _) = aos_egress::redact_dlp_secrets(&hv);
            sanitized_headers.insert(hk, json!(hv_clean));
        }

        let spill_target = if let Some((clean, base_root, rel_in_base)) = pre_resolved_save {
            Some((clean, base_root, rel_in_base, false))
        } else if redacted_body.len() > EGRESS_INLINE_BODY_CAP_BYTES {
            let spill_raw = format!("$TMPDIR/egress-{}.txt", &Uuid::new_v4().to_string()[..12]);
            let (scope, clean, _full_path) = fs_transfer::resolve_fs_path_for_write(
                env.workspace.shadow_root(),
                &env.sandbox.config().agent_home_dir,
                &spill_raw,
            )?;
            let (base_root, rel_in_base) = fs_transfer::anchored_root_and_rel(
                scope,
                &clean,
                env.workspace.shadow_root(),
                &env.sandbox.config().agent_home_dir,
            )?;
            Some((clean, base_root, rel_in_base, true))
        } else {
            None
        };

        let saved_meta = if let Some((clean, base_root, rel_in_base, spilled_to_file)) = spill_target
        {
            let write_raw_binary = !spilled_to_file && is_binary_payload;
            let body_bytes = if write_raw_binary {
                capped.to_vec()
            } else {
                redacted_body.as_bytes().to_vec()
            };
            let saved_bytes = body_bytes.len();
            let saved_sha256 = hex::encode(Sha256::digest(&body_bytes));
            tokio::task::spawn_blocking(move || {
                aos_core::security::write_file_no_symlink_under_root(
                    &base_root,
                    &rel_in_base,
                    &body_bytes,
                )
            })
            .await
            .context("egress_http_request save_to write task failed")??;

            let inline_body = if write_raw_binary {
                format!(
                    "[saved raw binary response ({} bytes) to {}; inspect with proc_exec or fs_read]",
                    saved_bytes, clean
                )
            } else if redacted_body.len() > EGRESS_PREVIEW_BYTES {
                let mut end = EGRESS_PREVIEW_BYTES;
                while end > 0 && !redacted_body.is_char_boundary(end) {
                    end -= 1;
                }
                format!(
                    "{}\n...[saved full {} bytes to {}; read directly in proc_exec or fs_read without fs_import_file]",
                    &redacted_body[..end],
                    saved_bytes,
                    clean
                )
            } else {
                redacted_body.clone()
            };
            Some((clean, saved_bytes, saved_sha256, spilled_to_file, inline_body))
        } else {
            None
        };

        let _ = self
            .recorder
            .record(AuditEvent {
                event_id: format!("evt-{}", &Uuid::new_v4().to_string()[..8]),
                timestamp_ms: Utc::now().timestamp_millis(),
                org_id: identity.org_id.clone(),
                agent_id: identity.agent_id.clone(),
                action: "egress_http_forward".to_string(),
                resource: target_domain.clone(),
                policy_decision: format!("allow:{status_code}"),
                snapshot_id: None,
                details: json!({
                    "target_domain": target_domain,
                    "method": method,
                    "status_code": status_code,
                    "truncated": truncated,
                    "secrets_injected_count": secrets_injected.len(),
                    "saved_to": saved_meta.as_ref().map(|m| m.0.as_str()),
                    "spilled_to_file": saved_meta.as_ref().map(|m| m.3),
                    "saved_bytes": saved_meta.as_ref().map(|m| m.1),
                }),
                task_id: self.active_task_id(identity).await,
                prev_hash: None,
                event_hash: None,
            })
            .await;

        if let Some((clean, saved_bytes, saved_sha256, spilled_to_file, inline_body)) = saved_meta {
            return Ok(json!({
                "executed": true,
                "status_code": status_code,
                "target_domain": target_domain,
                "path": injected_path,
                "headers": sanitized_headers,
                "body": inline_body,
                "truncated": truncated,
                "dlp_redacted_types": body_dlp,
                "secrets_injected": secrets_injected,
                "saved_to": clean,
                "saved_bytes": saved_bytes,
                "saved_sha256": format!("sha256:{saved_sha256}"),
                "spilled_to_file": spilled_to_file,
                "hint": format!(
                    "Full DLP-redacted response ({} bytes) saved to '{}'. Read it directly with proc_exec ($TMPDIR/...) or fs_read — do NOT use fs_import_file.",
                    saved_bytes, clean
                ),
            }));
        }

        Ok(json!({
            "executed": true,
            "status_code": status_code,
            "target_domain": target_domain,
            "path": injected_path,
            "headers": sanitized_headers,
            "body": redacted_body,
            "truncated": truncated,
            "dlp_redacted_types": body_dlp,
            "secrets_injected": secrets_injected
        }))
    }

    pub fn subscribe_mcp_notifications(
        &self,
    ) -> tokio::sync::broadcast::Receiver<ScopedMcpNotification> {
        self.mcp_notifications_tx.subscribe()
    }

    pub fn emit_mcp_notification_scoped(
        &self,
        org_id: Option<&str>,
        agent_id: Option<&str>,
        method: &str,
        params: Option<Value>,
    ) {
        let mut msg = json!({
            "jsonrpc": "2.0",
            "method": method,
        });
        if let Some(p) = params {
            if let Some(obj) = msg.as_object_mut() {
                obj.insert("params".to_string(), p);
            }
        }
        let _ = self.mcp_notifications_tx.send(ScopedMcpNotification {
            org_id: org_id.map(str::to_string),
            agent_id: agent_id.map(str::to_string),
            payload: msg,
        });
    }

    pub fn emit_mcp_notification(&self, method: &str, params: Option<Value>) {
        self.emit_mcp_notification_scoped(None, None, method, params);
    }

    pub async fn get_web_mcp_oauth_session(&self, session_id: &str) -> Option<McpWebOAuthSession> {
        let now_ms = Utc::now().timestamp_millis();
        let mut guard = self.mcp_oauth_sessions.write().await;
        guard.retain(|_, s| now_ms.saturating_sub(s.created_at_ms) <= 900_000);
        guard.get(session_id.trim()).cloned()
    }

    fn redact_outbox_ticket_json(t: &mcp_firewall::McpOutboxTicket) -> Value {
        json!({
            "ticket_id": t.ticket_id,
            "org_id": t.org_id,
            "agent_id": t.agent_id,
            "session_id": t.session_id,
            "server_id": t.server_id,
            "tool_name": t.tool_name,
            "risk_class": t.risk_class,
            "preview_arguments": t.preview_arguments,
            "payload_sha256": t.payload_sha256,
            "tainted": t.taint_snapshot.is_some(),
            "taint_snapshot": t.taint_snapshot,
            "dry_run_only": t.dry_run_only,
            "status": t.status,
            "dispatch_result": t.dispatch_result,
            "dispatch_error": t.dispatch_error,
            "created_at_ms": t.created_at_ms,
            "decided_at_ms": t.decided_at_ms,
            "decided_by": t.decided_by,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn start_web_mcp_oauth_session(
        self: &Arc<Self>,
        org_id: &str,
        server_id: Option<&str>,
        realm_id: Option<&str>,
        remote_url: Option<&str>,
        issuer_url: Option<&str>,
        client_id: Option<&str>,
        allowed_hosts: Vec<String>,
        scopes: Vec<String>,
        flow_mode: &str,
        allow_local_http: bool,
    ) -> anyhow::Result<McpWebOAuthSession> {
        let srv_opt = if let Some(sid) = server_id.map(str::trim).filter(|s| !s.is_empty()) {
            self.mcp_firewall.get_server(org_id, sid).await
        } else {
            None
        };

        let mut eff_remote_url = remote_url
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let mut eff_local = allow_local_http;
        let mut srv_realm: Option<String> = None;
        let resolved_server_id = srv_opt
            .as_ref()
            .map(|s| s.server_id.clone())
            .or_else(|| {
                server_id
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(sanitize_server_id)
            });

        if let Some(ref srv) = srv_opt {
            eff_local |= srv.allow_local_http;
            srv_realm = srv.auth_realm.clone();
            match &srv.transport {
                UpstreamTransportSpec::Http { url, .. } => {
                    if eff_remote_url.is_none() {
                        eff_remote_url = Some(url.clone());
                    }
                }
                UpstreamTransportSpec::Stdio { .. } => {
                    bail!(
                        "MCP server '{}' uses stdio transport and does not support OAuth 2.1",
                        srv.server_id
                    );
                }
            }
        }

        let raw_realm = realm_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or(srv_realm.as_deref())
            .or(resolved_server_id.as_deref())
            .context("Missing `server_id` or `realm_id` for OAuth flow")?;
        let clean_realm = mcp_oauth::sanitize_realm_id(raw_realm)?;

        let mut hosts = allowed_hosts;
        if hosts.is_empty() {
            if let Some(ref u) = eff_remote_url {
                hosts.extend(derive_exact_allowed_hosts(u));
            }
            if let Some(iss) = issuer_url.map(str::trim).filter(|s| !s.is_empty()) {
                for h in derive_exact_allowed_hosts(iss) {
                    if !hosts.contains(&h) {
                        hosts.push(h);
                    }
                }
            }
        }

        let clean_issuer = issuer_url
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let clean_client = client_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let existing = self.mcp_oauth.get_realm(org_id, &clean_realm).await;
        if existing.is_none() && eff_remote_url.is_none() && clean_issuer.is_none() {
            bail!(
                "OAuth realm '{}' has no endpoint metadata or remote_url",
                clean_realm
            );
        }

        self.mcp_oauth
            .upsert_realm_config(
                org_id,
                &clean_realm,
                RealmUpsertSpec {
                    allowed_hosts: hosts.clone(),
                    issuer_url: clean_issuer.clone().or_else(|| {
                        existing
                            .as_ref()
                            .and_then(|r| r.issuer_url.clone())
                            .or_else(|| eff_remote_url.clone())
                    }),
                    client_id: clean_client.clone(),
                    scopes: scopes.clone(),
                    allow_local_http: eff_local,
                    ..Default::default()
                },
            )
            .await?;

        let realm = self
            .mcp_oauth
            .get_realm(org_id, &clean_realm)
            .await
            .context("loading updated OAuth realm")?;
        eff_local |= realm.allow_local_http;
        let issuer_hint = clean_issuer
            .or_else(|| realm.issuer_url.clone())
            .or_else(|| eff_remote_url.clone());

        let chosen_flow = match flow_mode.trim().to_ascii_lowercase().as_str() {
            "pkce" => "pkce".to_string(),
            "device" | "device_code" => "device_code".to_string(),
            _ => {
                if realm.authorization_endpoint.is_some() {
                    "pkce".to_string()
                } else if realm.device_authorization_endpoint.is_some() {
                    "device_code".to_string()
                } else if let Some(ref target) = issuer_hint {
                    let meta =
                        McpOAuthManager::discover_oauth_metadata(target, eff_local).await?;
                    if meta.authorization_endpoint.is_some() {
                        "pkce".to_string()
                    } else if meta.device_authorization_endpoint.is_some() {
                        "device_code".to_string()
                    } else {
                        bail!("Discovered OAuth metadata exposes neither authorization_endpoint nor device_authorization_endpoint");
                    }
                } else {
                    bail!("OAuth endpoints missing for realm '{}'", clean_realm);
                }
            }
        };

        let now_ms = Utc::now().timestamp_millis();
        let session_id = format!("oauth-{}", Uuid::new_v4().simple());
        let init_session = McpWebOAuthSession {
            session_id: session_id.clone(),
            org_id: org_id.to_string(),
            realm_id: clean_realm.clone(),
            server_id: resolved_server_id.clone(),
            flow: chosen_flow.clone(),
            status: "starting".to_string(),
            authorize_url: None,
            verification_uri: None,
            user_code: None,
            error: None,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
        };
        {
            let mut guard = self.mcp_oauth_sessions.write().await;
            guard.retain(|_, s| now_ms.saturating_sub(s.created_at_ms) <= 900_000);
            guard.insert(session_id.clone(), init_session.clone());
        }

        let kernel = Arc::clone(self);
        let sid_task = session_id.clone();
        let org_task = org_id.to_string();
        let realm_task = clean_realm.clone();
        let srv_task = resolved_server_id.clone();

        if chosen_flow == "device_code" {
            let (prompt_tx, prompt_rx) = tokio::sync::oneshot::channel::<(String, String)>();
            let prompt_cb: DevicePromptCallback = Box::new(move |uri, code| {
                let _ = prompt_tx.send((uri.to_string(), code.to_string()));
            });
            tokio::spawn(async move {
                let res = kernel
                    .mcp_oauth
                    .login_device_code(
                        &org_task,
                        &realm_task,
                        issuer_hint.as_deref(),
                        clean_client.as_deref(),
                        hosts,
                        scopes,
                        eff_local,
                        300,
                        Some(prompt_cb),
                    )
                    .await;
                let done_ms = Utc::now().timestamp_millis();
                match res {
                    Ok(_) => {
                        if let Some(ref srv_id) = srv_task {
                            let _ = kernel
                                .mcp_firewall
                                .update_server_config(&org_task, srv_id, |rec| {
                                    if rec.auth_realm.is_none() {
                                        rec.auth_realm = Some(realm_task.clone());
                                    }
                                })
                                .await;
                        }
                        if let Some(s) = kernel.mcp_oauth_sessions.write().await.get_mut(&sid_task) {
                            s.status = "completed".to_string();
                            s.updated_at_ms = done_ms;
                        }
                    }
                    Err(e) => {
                        let (redacted, _) = aos_egress::redact_dlp_secrets(&e.to_string());
                        if let Some(s) = kernel.mcp_oauth_sessions.write().await.get_mut(&sid_task) {
                            s.status = "failed".to_string();
                            s.error = Some(redacted);
                            s.updated_at_ms = done_ms;
                        }
                    }
                }
            });
            if let Ok(Ok((uri, code))) =
                tokio::time::timeout(std::time::Duration::from_secs(8), prompt_rx).await
            {
                let mut guard = self.mcp_oauth_sessions.write().await;
                if let Some(s) = guard.get_mut(&session_id) {
                    s.verification_uri = Some(uri);
                    s.user_code = Some(code);
                    if s.status == "starting" {
                        s.status = "awaiting_user".to_string();
                    }
                    s.updated_at_ms = Utc::now().timestamp_millis();
                }
            }
        } else {
            let (url_tx, url_rx) = tokio::sync::oneshot::channel::<String>();
            let url_cb: AuthorizeUrlCallback = Box::new(move |url| {
                let _ = url_tx.send(url.to_string());
            });
            tokio::spawn(async move {
                let res = kernel
                    .mcp_oauth
                    .login_pkce_loopback(
                        &org_task,
                        &realm_task,
                        issuer_hint.as_deref(),
                        clean_client.as_deref(),
                        hosts,
                        scopes,
                        eff_local,
                        false,
                        300,
                        Some(url_cb),
                    )
                    .await;
                let done_ms = Utc::now().timestamp_millis();
                match res {
                    Ok(_) => {
                        if let Some(ref srv_id) = srv_task {
                            let _ = kernel
                                .mcp_firewall
                                .update_server_config(&org_task, srv_id, |rec| {
                                    if rec.auth_realm.is_none() {
                                        rec.auth_realm = Some(realm_task.clone());
                                    }
                                })
                                .await;
                        }
                        if let Some(s) = kernel.mcp_oauth_sessions.write().await.get_mut(&sid_task) {
                            s.status = "completed".to_string();
                            s.updated_at_ms = done_ms;
                        }
                    }
                    Err(e) => {
                        let (redacted, _) = aos_egress::redact_dlp_secrets(&e.to_string());
                        if let Some(s) = kernel.mcp_oauth_sessions.write().await.get_mut(&sid_task) {
                            s.status = "failed".to_string();
                            s.error = Some(redacted);
                            s.updated_at_ms = done_ms;
                        }
                    }
                }
            });
            if let Ok(Ok(auth_url)) =
                tokio::time::timeout(std::time::Duration::from_secs(8), url_rx).await
            {
                let mut guard = self.mcp_oauth_sessions.write().await;
                if let Some(s) = guard.get_mut(&session_id) {
                    s.authorize_url = Some(auth_url);
                    if s.status == "starting" {
                        s.status = "awaiting_user".to_string();
                    }
                    s.updated_at_ms = Utc::now().timestamp_millis();
                }
            }
        }

        tokio::task::yield_now().await;
        Ok(self
            .mcp_oauth_sessions
            .read()
            .await
            .get(&session_id)
            .cloned()
            .unwrap_or(init_session))
    }

    pub fn active_host_exec_runs(&self) -> usize {
        self.active_host_exec_runs
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    pub async fn set_host_exec_config(&self, cfg: HostExecBrokerConfig) {
        *self.host_exec_config.write().await = Some(cfg);
    }

    pub async fn set_collab_spawn_handler(&self, handler: CollabSpawnHandler) {
        *self.collab_spawn_handler.write().await = Some(handler);
    }

    pub fn rotate_operator_token(&self) -> String {
        let fresh = format!("aop_{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
        self.paas.set_secrets(&fresh, &self.paas.webhook_secret());
        fresh
    }

    pub async fn ensure_org_vault(&self, org_id: &str) -> anyhow::Result<VaultStatus> {
        let vault = self.vault.clone();
        let org = org_id.to_string();
        tokio::task::spawn_blocking(move || vault.ensure_org_unlocked(&org)).await?
    }

    async fn is_agent_live(
        &self,
        org_id: &str,
        agent_id: &str,
        peers: &[aos_core::PeerInfo],
    ) -> bool {
        if let Some(peer) = peers.iter().find(|p| p.agent_id == agent_id) {
            if let Some(pid) = peer.pid {
                return aos_core::session::is_pid_alive(pid, peer.start_time);
            }
            if peer.online {
                return true;
            }
        }
        self.agents
            .read()
            .await
            .contains_key(&Self::agent_key(org_id, agent_id))
    }

    pub async fn detect_orphaned_shadows(
        &self,
        identity: &AgentIdentity,
        host_source_root: &Path,
    ) -> Vec<Value> {
        let agents_dir = self
            .runtime_data_root
            .join("orgs")
            .join(&identity.org_id)
            .join("agents");
        let Ok(mut rd) = tokio::fs::read_dir(&agents_dir).await else {
            return Vec::new();
        };
        let peers = self.ipc.list_peers(&identity.org_id).await.unwrap_or_default();
        let mut orphaned = Vec::new();
        while let Ok(Some(entry)) = rd.next_entry().await {
            let other_id = entry.file_name().to_string_lossy().to_string();
            if other_id == identity.agent_id || other_id.starts_with('.') {
                continue;
            }
            if self.is_agent_live(&identity.org_id, &other_id, &peers).await {
                continue;
            }
            let cow_base = entry.path().join("cow_workspace");
            let orphan_upper = cow_base.join("upper_workspace");
            if !orphan_upper.is_dir() {
                continue;
            }
            let Ok(diffs) = CoWWorkspace::diff_dirs(host_source_root, &orphan_upper, None).await
            else {
                continue;
            };
            if diffs.is_empty() {
                continue;
            }
            let snapshots_count = tokio::fs::read(cow_base.join("snapshots.json"))
                .await
                .ok()
                .and_then(|b| serde_json::from_slice::<Vec<SnapshotMeta>>(&b).ok())
                .map(|s| s.len())
                .unwrap_or(0);
            let changed_paths_total = diffs.len();
            let changed_paths: Vec<String> = diffs
                .iter()
                .take(20)
                .map(|d| d.relative_path.clone())
                .collect();
            orphaned.push(json!({
                "agent_id": other_id,
                "uncommitted_changes_count": changed_paths_total,
                "changed_paths": changed_paths,
                "changed_paths_total": changed_paths_total,
                "snapshots_count": snapshots_count,
            }));
        }
        orphaned
    }

    pub async fn recover_orphaned_agent_shadow(
        &self,
        identity: &AgentIdentity,
        from_agent_id: &str,
    ) -> anyhow::Result<Value> {
        if from_agent_id.is_empty()
            || from_agent_id == "."
            || from_agent_id == ".."
            || from_agent_id.contains('/')
            || from_agent_id.contains('\\')
            || from_agent_id.contains("..")
            || from_agent_id.contains('*')
        {
            bail!("Invalid orphaned agent id '{}'", from_agent_id);
        }
        if from_agent_id == identity.agent_id {
            bail!("Cannot adopt shadow workspace from self ('{}')", from_agent_id);
        }
        self.ensure_org_vault(&identity.org_id).await?;
        let env = self.get_agent_environment(identity).await?;
        let peers = self.ipc.list_peers(&identity.org_id).await.unwrap_or_default();
        if self
            .is_agent_live(&identity.org_id, from_agent_id, &peers)
            .await
        {
            bail!(
                "Agent '{}' is still alive; cannot adopt an active shadow workspace",
                from_agent_id
            );
        }
        let orphan_upper = self
            .runtime_data_root
            .join("orgs")
            .join(&identity.org_id)
            .join("agents")
            .join(from_agent_id)
            .join("cow_workspace")
            .join("upper_workspace");
        let orphan_meta = std::fs::symlink_metadata(&orphan_upper).with_context(|| {
            format!(
                "Orphaned shadow workspace for agent '{}' not found",
                from_agent_id
            )
        })?;
        if orphan_meta.file_type().is_symlink() || !orphan_meta.is_dir() {
            bail!(
                "Orphaned shadow workspace for agent '{}' must be a real non-symlink directory",
                from_agent_id
            );
        }

        let diffs =
            CoWWorkspace::diff_dirs(env.workspace.host_source_root(), &orphan_upper, None).await?;
        let pre_snap = env.workspace.create_snapshot("pre-orphan-recovery").await?;
        let mut recovered_paths = Vec::new();
        for entry in diffs {
            let (clean, _dst_path) =
                shadow_path_for_write(env.workspace.shadow_root(), &entry.relative_path)?;
            let rel_clean = PathBuf::from(&clean);
            let shadow_root = env.workspace.shadow_root().to_path_buf();
            match entry.change_type {
                DiffChangeType::Added | DiffChangeType::Modified => {
                    let orphan_root = orphan_upper.clone();
                    let rel_for_io = rel_clean.clone();
                    tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
                        let bytes = aos_core::security::read_file_no_symlink_under_root(
                            &orphan_root,
                            &rel_for_io,
                        )
                        .with_context(|| {
                            format!(
                                "reading orphaned shadow file '{}'",
                                rel_for_io.display()
                            )
                        })?;
                        aos_core::security::write_file_no_symlink_under_root(
                            &shadow_root,
                            &rel_for_io,
                            &bytes,
                        )?;
                        Ok(())
                    })
                    .await
                    .context("recover_orphaned_agent_shadow copy task failed")??;
                    recovered_paths.push(clean);
                }
                DiffChangeType::Deleted => {
                    let rel_for_io = rel_clean.clone();
                    let removed = tokio::task::spawn_blocking(move || {
                        aos_core::security::remove_file_no_symlink_under_root(
                            &shadow_root,
                            &rel_for_io,
                        )
                    })
                    .await
                    .context("recover_orphaned_agent_shadow delete task failed")??;
                    if removed {
                        recovered_paths.push(clean);
                    }
                }
            }
        }

        Ok(json!({
            "status": "recovered_orphaned_shadow",
            "from_agent_id": from_agent_id,
            "pre_recovery_snapshot_id": pre_snap.snapshot_id,
            "recovered_paths_count": recovered_paths.len(),
            "recovered_paths": recovered_paths,
        }))
    }

    /// Attach an already-created workspace/sandbox environment to this kernel. The launcher uses
    /// this so MCP tools operate on the same CoW shadow as the agent's native tools instead of
    /// creating a second shadow under `runtime/orgs/...`.
    pub async fn attach_agent_environment(&self, identity: &AgentIdentity, env: AgentEnvironment) {
        let key = Self::agent_key(&identity.org_id, &identity.agent_id);
        self.agents.write().await.insert(key, Arc::new(env));
    }

    pub async fn get_agent_environment(
        &self,
        identity: &AgentIdentity,
    ) -> anyhow::Result<Arc<AgentEnvironment>> {
        let key = Self::agent_key(&identity.org_id, &identity.agent_id);
        self.agents
            .read()
            .await
            .get(&key)
            .cloned()
            .with_context(|| format!("Agent environment '{}' is not initialized", key))
    }

    fn agent_key(org_id: &str, agent_id: &str) -> String {
        format!("{}::{}", org_id, agent_id)
    }

    /// Agent ids whose heartbeat is Active or Idle in `org_id`.
    async fn live_peer_ids(&self, org_id: &str) -> std::collections::HashSet<String> {
        self.ipc
            .list_peers(org_id)
            .await
            .unwrap_or_default()
            .into_iter()
            .filter(|p| p.online)
            .map(|p| p.agent_id)
            .collect()
    }

    /// If the agent has an unambiguous active A2A task where it is the **assignee** (`to_agent`),
    /// treat that task as the trusted task context for task-scoped leases, claims, and child
    /// task delegation (`parent_task_id`).
    async fn active_task_id(&self, identity: &AgentIdentity) -> Option<String> {
        let tasks = self
            .ipc
            .list_tasks(Some(&identity.org_id), Some(&identity.agent_id))
            .await
            .ok()?;
        let active_assigned: Vec<_> = tasks
            .into_iter()
            .filter(|task| {
                task.is_assignee(&identity.org_id, &identity.agent_id)
                    && !task.state.is_terminal()
                    && !task.stale
            })
            .collect();
        if active_assigned.len() == 1 {
            return Some(active_assigned[0].id.clone());
        }
        let working: Vec<_> = active_assigned
            .iter()
            .filter(|task| task.state == A2ATaskState::Working)
            .collect();
        if working.len() == 1 {
            return Some(working[0].id.clone());
        }
        None
    }

    /// Releases any claims bound to the specified `task_ids` and broadcasts a coordination release event.
    async fn release_claims_for_tasks(
        &self,
        identity: &AgentIdentity,
        task_ids: &[String],
    ) -> Vec<String> {
        if task_ids.is_empty() {
            return Vec::new();
        }
        for _attempt in 0..5 {
            let Ok((mut table, version)) = self.load_claims(&identity.org_id).await else {
                return Vec::new();
            };
            let mut released_globs = Vec::new();
            for tid in task_ids {
                let rel = claims::release_claims_for_task(&mut table, tid);
                if !rel.is_empty() {
                    let globs: Vec<String> = rel.into_iter().map(|(g, _)| g).collect();
                    let _ = self.ipc.record_task_claims(tid, &globs, true).await;
                    released_globs.extend(globs);
                }
            }
            if released_globs.is_empty() {
                return Vec::new();
            }
            let Ok(value) = serde_json::to_value(&table) else {
                return Vec::new();
            };
            match self
                .org_storage
                .kv_put(
                    identity,
                    claims::CLAIMS_NAMESPACE,
                    claims::CLAIMS_KEY,
                    value,
                    version,
                )
                .await
            {
                Ok(_) => {
                    self.announce_coordination(
                        identity,
                        format!(
                            "[coord] {} auto-released {} (task completed/canceled)",
                            identity.agent_id,
                            released_globs.join(", ")
                        ),
                        json!({
                            "event": "released",
                            "owner": identity.agent_id,
                            "paths": released_globs,
                            "task_ids": task_ids
                        }),
                    )
                    .await;
                    return released_globs;
                }
                Err(e) if e.to_string().contains("version mismatch") => continue,
                Err(_) => return Vec::new(),
            }
        }
        Vec::new()
    }

    /// Releases claims owned by `identity.agent_id` that cover `committed_paths`.
    pub async fn release_claims_matching_committed_paths(
        &self,
        identity: &AgentIdentity,
        committed_paths: &[String],
    ) -> Vec<String> {
        if committed_paths.is_empty() {
            return Vec::new();
        }
        for _attempt in 0..5 {
            let Ok((mut table, version)) = self.load_claims(&identity.org_id).await else {
                return Vec::new();
            };
            let released =
                claims::release_claims_matching_paths(&mut table, &identity.agent_id, committed_paths);
            if released.is_empty() {
                return Vec::new();
            }
            let Ok(value) = serde_json::to_value(&table) else {
                return Vec::new();
            };
            match self
                .org_storage
                .kv_put(
                    identity,
                    claims::CLAIMS_NAMESPACE,
                    claims::CLAIMS_KEY,
                    value,
                    version,
                )
                .await
            {
                Ok(_) => {
                    if let Some(tid) = self.active_task_id(identity).await {
                        let _ = self.ipc.record_task_claims(&tid, &released, true).await;
                    }
                    self.announce_coordination(
                        identity,
                        format!(
                            "[coord] {} auto-released {} on workspace_commit",
                            identity.agent_id,
                            released.join(", ")
                        ),
                        json!({
                            "event": "released",
                            "owner": identity.agent_id,
                            "paths": released,
                            "committed_paths": committed_paths
                        }),
                    )
                    .await;
                    return released;
                }
                Err(e) if e.to_string().contains("version mismatch") => continue,
                Err(_) => return Vec::new(),
            }
        }
        Vec::new()
    }

    /// Cleans up all resources (`TaskScoped` leases, UOMP memory sessions, and bound file claims)
    /// for a terminal task and any of its subtasks that have also reached a terminal state.
    async fn cleanup_terminal_task(&self, identity: &AgentIdentity, root_task_id: &str) {
        let mut terminal_ids = vec![root_task_id.to_string()];
        if let Ok(subtasks) = self.ipc.list_subtasks(root_task_id).await {
            for sub in subtasks {
                if sub.visible_to_org(&identity.org_id)
                    && sub.state.is_terminal()
                    && !terminal_ids.contains(&sub.id)
                {
                    terminal_ids.push(sub.id);
                }
            }
        }
        for tid in &terminal_ids {
            let _ = self.policy.revoke_leases_for_task(tid).await;
            self.revoke_memory_for_task(tid).await;
        }
        let _ = self.release_claims_for_tasks(identity, &terminal_ids).await;
    }

    /// Best-effort reverse propagation: when an A2A task reaches a terminal state, ask the local
    /// UOMP memory server to revoke sessions bound to that task. Configure with
    /// `AOS_MEMORY_URL` + `AOS_MEMORY_BRIDGE_TOKEN`.
    async fn revoke_memory_for_task(&self, task_id: &str) {
        let Some(url) = self.memory_url.clone() else {
            return;
        };
        let task_token = self.memory_task_secret.as_ref().and_then(|secret| {
            let timestamp = Utc::now().timestamp();
            let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(secret.as_bytes()).ok()?;
            mac.update(format!("{task_id}:{timestamp}").as_bytes());
            Some(format!(
                "{task_id}:{timestamp}:{}",
                hex::encode(mac.finalize().into_bytes())
            ))
        });
        let bridge_token = self.memory_bridge_token.clone();
        if task_token.is_none() && bridge_token.is_none() {
            return;
        }
        let endpoint = format!("{url}/v1/sessions/revoke-by-task");
        let body = json!({ "task_id": task_id });
        let _ = tokio::task::spawn_blocking(move || {
            let mut request = ureq::post(&endpoint);
            if let Some(token) = task_token {
                request = request.set("x-aegis-task-token", &token);
            } else if let Some(token) = bridge_token {
                request = request.set("x-uomp-bridge-token", &token);
            }
            let _ = request.send_json(body);
        })
        .await;
    }

    /// Current claim table and its KV version (None if the key does not exist yet).
    pub async fn load_claims(&self, org_id: &str) -> anyhow::Result<(claims::ClaimTable, Option<u64>)> {
        let entry = self
            .org_storage
            .kv_get(org_id, claims::CLAIMS_NAMESPACE, claims::CLAIMS_KEY)
            .await?;
        Ok(match entry {
            Some(e) => (claims::parse_claims(&e.value), Some(e.version)),
            None => (claims::ClaimTable::new(), None),
        })
    }

    /// First conflict message for any of `paths` claimed by another live principal.
    pub async fn claim_conflict_for_paths(
        &self,
        identity: &AgentIdentity,
        paths: &[String],
    ) -> anyhow::Result<Option<String>> {
        if paths.is_empty() {
            return Ok(None);
        }
        let (table, _) = self.load_claims(&identity.org_id).await?;
        if table.is_empty() {
            return Ok(None);
        }
        let live = self.live_peer_ids(&identity.org_id).await;
        let now_ms = Utc::now().timestamp_millis();
        for p in paths {
            if let Some((glob, claim)) =
                claims::find_conflict(&table, p, &identity.agent_id, now_ms, |o| live.contains(o))
            {
                return Ok(Some(claims::conflict_message(glob, claim, p, now_ms)));
            }
        }
        Ok(None)
    }

    async fn announce_coordination(&self, identity: &AgentIdentity, subject: String, payload: Value) {
        let _ = self
            .ipc
            .send(IpcEnvelope {
                msg_id: String::new(),
                org_id: identity.org_id.clone(),
                from_agent: identity.agent_id.clone(),
                to_target: "topic:topic://coordination".to_string(),
                kind: IpcKind::TopicBroadcast {
                    topic: "topic://coordination".to_string(),
                },
                subject,
                payload,
                attachments: vec![],
                status: MessageDeliveryStatus::Unread,
                created_at_ms: 0,
            })
            .await;
    }

    /// `coord_claim` / `coord_release`: CAS read-modify-write of `coordination/claims` with retries,
    /// plus an automatic `topic://coordination` broadcast so peers learn about it via push hooks.
    async fn coord_claims_tool(
        &self,
        identity: &AgentIdentity,
        tool_name: &str,
        args: &Value,
    ) -> anyhow::Result<Value> {
        let paths: Vec<String> = args
            .get("paths")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        let ttl_secs = args
            .get("ttl_secs")
            .and_then(|v| v.as_i64())
            .filter(|t| *t > 0)
            .unwrap_or(claims::DEFAULT_CLAIM_TTL_SECS)
            .min(24 * 3600);
        let note = args.get("note").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let claim_mode = args
            .get("mode")
            .and_then(|v| v.as_str())
            .map(|mode| {
                claims::ClaimMode::from_name(mode)
                    .ok_or_else(|| anyhow::anyhow!("coord_claim mode must be 'read' or 'write'"))
            })
            .transpose()?
            .unwrap_or(claims::ClaimMode::Write);
        if tool_name == "coord_claim" && paths.is_empty() {
            bail!("coord_claim requires a non-empty 'paths' array (globs relative to the repo root)");
        }
        let bound_task_id: Option<String> = args
            .get("task_id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or(self.active_task_id(identity).await);
        let workspace_files: Vec<String> = {
            let key = Self::agent_key(&identity.org_id, &identity.agent_id);
            let env_opt = self.agents.read().await.get(&key).cloned();
            if let Some(env) = env_opt {
                CoWWorkspace::collect_files(env.workspace.shadow_root())
                    .await
                    .unwrap_or_default()
                    .into_iter()
                    .map(|(rel, _)| rel)
                    .collect()
            } else {
                Vec::new()
            }
        };

        for _attempt in 0..8 {
            let (mut table, version) = self.load_claims(&identity.org_id).await?;
            let now_ms = Utc::now().timestamp_millis();
            claims::prune_expired(&mut table, now_ms);
            let live = self.live_peer_ids(&identity.org_id).await;
            let mut changed = Vec::new();
            let mut rejected = Vec::new();
            let expires_at_ms = now_ms + ttl_secs * 1000;

            if tool_name == "coord_claim" {
                for glob in &paths {
                    let clash = table.iter().find(|(g, c)| {
                        c.owner != identity.agent_id
                            && live.contains(&c.owner)
                            && (claim_mode == claims::ClaimMode::Write
                                || c.mode == claims::ClaimMode::Write)
                            && claims::globs_may_overlap(g, glob, &workspace_files)
                    });
                    match clash {
                        Some((g, c)) => rejected.push(json!({
                            "path": glob,
                            "held_by": c.owner,
                            "pattern": claims::claim_glob(g),
                            "mode": c.mode,
                            "expires_at_ms": c.expires_at_ms
                        })),
                        None => {
                            let key = claims::claim_key(glob, &identity.agent_id, claim_mode);
                            table.insert(
                                key,
                                claims::Claim {
                                    owner: identity.agent_id.clone(),
                                    expires_at_ms,
                                    note: note.clone(),
                                    task_id: bound_task_id.clone(),
                                    mode: claim_mode,
                                },
                            );
                            changed.push(glob.clone());
                        }
                    }
                }
            } else {
                let mine: Vec<String> = table
                    .iter()
                    .filter(|(g, c)| {
                        c.owner == identity.agent_id
                            && (paths.is_empty()
                                || paths.contains(g)
                                || paths.iter().any(|p| p == claims::claim_glob(g)))
                    })
                    .map(|(g, _)| g.clone())
                    .collect();
                for g in mine {
                    table.remove(&g);
                    changed.push(claims::claim_glob(&g).to_string());
                }
            }

            let value = serde_json::to_value(&table)?;
            match self
                .org_storage
                .kv_put(identity, claims::CLAIMS_NAMESPACE, claims::CLAIMS_KEY, value, version)
                .await
            {
                Ok(entry) => {
                    if !changed.is_empty() {
                        if let Some(ref tid) = bound_task_id {
                            let _ = self
                                .ipc
                                .record_task_claims(tid, &changed, tool_name != "coord_claim")
                                .await;
                        }
                        let verb = if tool_name == "coord_claim" { "claimed" } else { "released" };
                        if tool_name == "coord_claim" {
                            let claim_summary = if note.is_empty() {
                                format!("Owns {}", changed.join(", "))
                            } else {
                                format!("Owns {} ({})", changed.join(", "), note)
                            };
                            let claim_skills: Vec<AgentSkill> = changed
                                .iter()
                                .map(|g| AgentSkill {
                                    id: format!("claim:{}", g),
                                    name: format!("Claimed {}", g),
                                    description: claim_summary.clone(),
                                    tags: vec![
                                        "claimed".to_string(),
                                        identity.org_id.clone(),
                                        g.clone(),
                                    ],
                                })
                                .collect();
                            let _ = self
                                .ipc
                                .update_agent_card(identity, Some(claim_summary), claim_skills)
                                .await;
                        }
                        self.announce_coordination(
                            identity,
                            format!("[coord] {} {} {}", identity.agent_id, verb, changed.join(", ")),
                            json!({ "event": verb, "owner": identity.agent_id, "paths": changed, "expires_at_ms": expires_at_ms, "note": note }),
                        )
                        .await;
                    }
                    return Ok(json!({
                        "status": if rejected.is_empty() { "ok" } else { "partial" },
                        "agent_id": identity.agent_id,
                        "changed": changed,
                        "rejected": rejected,
                        "expires_at_ms": if tool_name == "coord_claim" { json!(expires_at_ms) } else { Value::Null },
                        "claims_version": entry.version
                    }));
                }
                Err(e) if e.to_string().contains("version mismatch") => continue,
                Err(e) => return Err(e),
            }
        }
        bail!("coord: could not update claims after 5 concurrent-modification retries")
    }

    /// Compact unread-mail summary piggybacked on every `tools/call` result, so clients without push
    /// hooks (e.g. Codex) still learn about peer messages on their next tool call.
    pub async fn inbox_summary(&self, identity: &AgentIdentity) -> Option<Value> {
        let msgs = self
            .ipc
            .peek_inbox(&identity.org_id, &identity.agent_id, 20)
            .await
            .ok()?;
        if msgs.is_empty() {
            return None;
        }
        let subjects: Vec<String> = msgs
            .iter()
            .take(3)
            .map(|m| format!("{} from {}: {}", m.msg_id, m.from_agent, m.subject))
            .collect();
        Some(json!({
            "unread": msgs.len(),
            "latest": subjects,
            "hint": "Read with ipc_inbox (action='recv'), answer with ipc_send, then ack with ipc_inbox (action='ack')."
        }))
    }

    pub async fn ensure_agent_environment(
        &self,
        identity: AgentIdentity,
        host_project_source: impl AsRef<Path>,
        tier: IsolationTier,
        subscribed_topics: Vec<String>,
    ) -> anyhow::Result<Arc<AgentEnvironment>> {
        self.ensure_org_vault(&identity.org_id).await?;
        let canon_host = std::fs::canonicalize(host_project_source.as_ref())
            .unwrap_or_else(|_| host_project_source.as_ref().to_path_buf());
        let key = Self::agent_key(&identity.org_id, &identity.agent_id);
        if let Some(existing) = self.agents.read().await.get(&key) {
            if existing.workspace.host_source_root() == canon_host.as_path()
                && (existing.workspace.shadow_root().join(".initialized").exists()
                    || (existing.workspace.shadow_root().exists()
                        && existing
                            .workspace
                            .shadow_root()
                            .parent()
                            .is_some_and(|p| p.join(".initialized").exists())))
            {
                return Ok(existing.clone());
            }
        }

        let agent_root = self
            .runtime_data_root
            .join("orgs")
            .join(&identity.org_id)
            .join("agents")
            .join(&identity.agent_id);

        let default_cow_base = agent_root.join("cow_workspace");
        let marker_host = std::fs::read_to_string(default_cow_base.join(".host_source_root"))
            .ok()
            .map(|s| PathBuf::from(s.trim()));
        let cow_base = if identity.org_id == aos_core::session::DEFAULT_PERSONAL_ORG_ID
            || marker_host.as_ref().is_some_and(|h| h != &canon_host)
        {
            let ws_id = aos_core::session::workspace_id_for_path(&canon_host);
            agent_root.join("workspaces").join(ws_id).join("cow_workspace")
        } else {
            default_cow_base
        };
        let agent_home = if cow_base == agent_root.join("cow_workspace") {
            agent_root.join("home")
        } else {
            cow_base.parent().unwrap_or(&agent_root).join("home")
        };
        let org_shared_ro = self
            .runtime_data_root
            .join("orgs")
            .join(&identity.org_id)
            .join("shared_ro");
        let org_agent_pub = self
            .runtime_data_root
            .join("orgs")
            .join(&identity.org_id)
            .join("pub")
            .join(&identity.agent_id);

        tokio::fs::create_dir_all(&agent_home).await?;
        tokio::fs::create_dir_all(&cow_base).await?;
        tokio::fs::create_dir_all(&org_shared_ro).await?;
        tokio::fs::create_dir_all(&org_agent_pub).await?;

        let ws = Arc::new(CoWWorkspace::init(&canon_host, &cow_base).await?);
        let _ = tokio::fs::write(
            cow_base.join(".host_source_root"),
            canon_host.to_string_lossy().as_bytes(),
        )
        .await;

        let proc_reg_mode = std::env::var("AOS_PROC_EXEC_REGISTRY_MODE")
            .ok()
            .and_then(|s| aos_egress::RegistryMode::parse(&s))
            .unwrap_or(aos_egress::RegistryMode::Lockfile);
        let (registry_proxy_addr, registry_mode, registry_git_config, registry_proxy_task) =
            if proc_reg_mode != aos_egress::RegistryMode::Off {
                let mut reg_cfg = aos_egress::RegistryProxyConfig {
                    mode: proc_reg_mode,
                    cache_dir: Some(self.runtime_data_root.join("cache").join("reg")),
                    lockfiles: aos_egress::LockfileAllowlist::from_workspace_root(
                        ws.host_source_root(),
                    ),
                    ..Default::default()
                };
                let _ = reg_cfg.merge_project_file(ws.host_source_root());
                let extra_git_hosts: Vec<String> =
                    reg_cfg.extra_git_hosts.iter().cloned().collect();
                let effective_mode = reg_cfg.mode;
                if effective_mode == aos_egress::RegistryMode::Off {
                    (None, aos_egress::RegistryMode::Off, None, None)
                } else {
                    let gw = Arc::new(aos_egress::AegisEgressGateway::new());
                    // Zero-CONNECT mode: do NOT call `allow_domains`; only `/__aegis/reg/<eco>/...`
                    // read-only routes are served on this loopback listener.
                    gw.set_registry_engine(Some(Arc::new(
                        aos_egress::RegistryProxyEngine::new(reg_cfg),
                    )))
                    .await;
                    match gw
                        .start_local_proxy_abortable("127.0.0.1:0", Some(identity.clone()))
                        .await
                    {
                        Ok((addr, handle)) => {
                            let addr_str = addr.to_string();
                            let git_cfg = aos_egress::stage_readonly_registry_configs(
                                &agent_home,
                                &addr_str,
                                &extra_git_hosts,
                            )
                            .ok();
                            (
                                Some(addr_str),
                                effective_mode,
                                git_cfg,
                                Some(handle.abort_handle()),
                            )
                        }
                        Err(_) => (None, effective_mode, None, None),
                    }
                }
            } else {
                (None, aos_egress::RegistryMode::Off, None, None)
            };

        let exclude_ports: Vec<u16> = registry_proxy_addr
            .as_deref()
            .and_then(|s| s.rsplit(':').next())
            .and_then(|p| p.parse::<u16>().ok())
            .into_iter()
            .collect();
        let sbx_config = SandboxConfig {
            identity: identity.clone(),
            tier,
            limits: ResourceLimits::default(),
            workspace_dir: ws.shadow_root().to_path_buf(),
            agent_home_dir: agent_home,
            org_shared_ro_dir: org_shared_ro,
            org_agent_pub_dir: org_agent_pub,
            egress_proxy_addr: registry_proxy_addr.clone(),
            host_source_dir: Some(ws.host_source_root().to_path_buf()),
            tighten_home_read: true,
            allowed_loopback_ports: aos_sandbox::allocate_loopback_ports(2, &exclude_ports),
            isolate_loopback_only: true,
        };

        let driver: Box<dyn SandboxDriver> = match tier {
            IsolationTier::NativeOsSandbox => Box::new(NativeOsSandboxDriver),
            IsolationTier::MicroVm => Box::new(MicroVmSandboxDriver),
        };
        let sandbox = driver.create_sandbox(sbx_config).await?;

        self.ipc
            .register_peer(&identity, subscribed_topics)
            .await?;
        let _ = self
            .ipc
            .update_peer_metadata(
                &identity,
                None,
                None,
                None,
                Some(host_project_source.as_ref().display().to_string()),
            )
            .await;

        let env = Arc::new(AgentEnvironment {
            identity,
            workspace: ws,
            sandbox,
            registry_proxy_addr,
            registry_mode,
            registry_git_config,
            registry_proxy_task,
            bg_pids: RwLock::new(std::collections::HashSet::new()),
        });

        self.agents.write().await.insert(key, env.clone());
        Ok(env)
    }

    /// Triggers an automatic CoW rebase (`refresh_from_host`) for an already-initialized Agent environment.
    pub async fn refresh_agent_workspace(
        &self,
        identity: &AgentIdentity,
    ) -> anyhow::Result<aos_core::RefreshReport> {
        let key = Self::agent_key(&identity.org_id, &identity.agent_id);
        let Some(env) = self.agents.read().await.get(&key).cloned() else {
            return Ok(aos_core::RefreshReport::default());
        };
        env.workspace.refresh_from_host().await
    }

    /// Evicts in-memory sandbox handles for the specified agents when a Cloud Workspace transitions
    /// to Scale-to-Zero (`Hibernated`), while preserving CoW shadow directories on disk.
    pub async fn evict_agent_environments(&self, org_id: &str, agents: &[String]) -> usize {
        let mut guard = self.agents.write().await;
        let mut evicted = 0;
        for agent_id in agents {
            let key = Self::agent_key(org_id, agent_id);
            if guard.remove(&key).is_some() {
                evicted += 1;
            }
        }
        evicted
    }

    pub(crate) async fn authorize_and_audit(
        &self,
        identity: &AgentIdentity,
        action: &str,
        target_org_id: &str,
        target_resource: &str,
        mut metadata: Value,
    ) -> anyhow::Result<PolicyDecision> {
        if let Some(task_id) = self.active_task_id(identity).await {
            if let Some(object) = metadata.as_object_mut() {
                object.insert("task_id".to_string(), json!(task_id));
            }
        }
        let ctx = PolicyContext {
            principal: identity.clone(),
            action: action.to_string(),
            target_org_id: target_org_id.to_string(),
            target_resource: target_resource.to_string(),
            metadata: metadata.clone(),
        };
        let decision = self.policy.evaluate(&ctx).await?;
        let decision_label = match &decision {
            PolicyDecision::Allow { matched_rule } => format!("allow:{}", matched_rule),
            PolicyDecision::Ask { escalation_id, .. } => format!("ask:{}", escalation_id),
            PolicyDecision::Deny { .. } => "deny".to_string(),
        };

        self.recorder
            .record(AuditEvent {
                event_id: format!("evt-{}", &Uuid::new_v4().to_string()[..8]),
                timestamp_ms: Utc::now().timestamp_millis(),
                org_id: identity.org_id.clone(),
                agent_id: identity.agent_id.clone(),
                action: action.to_string(),
                resource: target_resource.to_string(),
                policy_decision: decision_label,
                snapshot_id: None,
                details: metadata,
                task_id: None,
                prev_hash: None,
                event_hash: None,
            })
            .await?;

        Ok(decision)
    }

    async fn memory_policy_evaluate(
        &self,
        identity: &AgentIdentity,
        args: Value,
    ) -> anyhow::Result<Value> {
        let action = args
            .get("action")
            .and_then(|v| v.as_str())
            .unwrap_or("read");
        let resource = args
            .get("resource")
            .and_then(|v| v.as_str())
            .context("Missing 'resource' (e.g. memory:tag:notes/projects)")?;
        let memory_action = match action {
            "read" => MemoryAction::Read,
            "write" => MemoryAction::Write,
            "delete" => MemoryAction::Delete,
            other => bail!("Unknown memory action '{}'", other),
        };

        let decision = self
            .authorize_and_audit(
                identity,
                memory_action.as_str(),
                &identity.org_id,
                resource,
                json!({
                    "protocol": "uomp",
                    "protocol_version": "1.0",
                    "resource": resource,
                }),
            )
            .await?;

        Ok(match decision {
            PolicyDecision::Allow { matched_rule } => json!({
                "protocol": "uomp",
                "decision": "allow",
                "action": memory_action.as_str(),
                "resource": resource,
                "matched_rule": matched_rule,
            }),
            PolicyDecision::Ask {
                escalation_id,
                reason,
                suggested_lease_scope,
            } => json!({
                "protocol": "uomp",
                "decision": "ask",
                "action": memory_action.as_str(),
                "resource": resource,
                "escalation_id": escalation_id,
                "reason": reason,
                "suggested_lease_scope": suggested_lease_scope,
            }),
            PolicyDecision::Deny { reason } => json!({
                "protocol": "uomp",
                "decision": "deny",
                "action": memory_action.as_str(),
                "resource": resource,
                "reason": reason,
            }),
        })
    }
}

pub(crate) fn is_safe_single_segment_id(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s != ".."
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

impl AegisRuntimeKernel {
    #[allow(clippy::too_many_arguments)]
    async fn check_a2a_profile_and_policy(
        &self,
        identity: &AgentIdentity,
        id: &Value,
        method: &str,
        profile: GatewayToolProfile,
        action: &str,
        target_resource: &str,
        metadata: Value,
    ) -> anyhow::Result<Option<Value>> {
        if profile == GatewayToolProfile::Minimal {
            return Ok(Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {
                    "code": -32601,
                    "message": format!(
                        "Method '{}' is not enabled under active tool profile '{}'",
                        method,
                        profile.as_str()
                    )
                }
            })));
        }
        match self
            .authorize_and_audit(
                identity,
                action,
                &identity.org_id,
                target_resource,
                metadata,
            )
            .await?
        {
            PolicyDecision::Allow { .. } => Ok(None),
            PolicyDecision::Ask {
                escalation_id,
                reason,
                ..
            } => Ok(Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {
                    "code": -32001,
                    "message": format!(
                        "Approval required for A2A method '{}' (escalation {}): {}",
                        method, escalation_id, reason
                    )
                }
            }))),
            PolicyDecision::Deny { reason } => Ok(Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {
                    "code": -32003,
                    "message": format!(
                        "Policy Denied A2A method '{}': {}",
                        method, reason
                    )
                }
            }))),
        }
    }

    pub async fn dynamic_tool_capabilities(
        &self,
        identity: &AgentIdentity,
        stdio_bridge_mode: bool,
    ) -> DynamicToolCapabilities {
        let org_peers = self
            .ipc
            .list_peers(&identity.org_id)
            .await
            .unwrap_or_default();
        let same_org_other = org_peers
            .iter()
            .any(|p| p.online && p.agent_id != identity.agent_id);
        let workstation_other = if same_org_other {
            false
        } else {
            let all_peers = self.ipc.list_all_peers().await.unwrap_or_default();
            all_peers.iter().any(|p| {
                p.online && !(p.org_id == identity.org_id && p.agent_id == identity.agent_id)
            })
        };
        let has_inbox = !self
            .ipc
            .peek_inbox(&identity.org_id, &identity.agent_id, 1)
            .await
            .unwrap_or_default()
            .is_empty();
        let caller_addr = format!("{}/{}", identity.org_id, identity.agent_id);
        let has_tasks = self
            .ipc
            .list_tasks(None, None)
            .await
            .unwrap_or_default()
            .iter()
            .any(|t| {
                !t.state.is_terminal()
                    && (t.org_id == identity.org_id
                        || t.from_agent == identity.agent_id
                        || t.from_agent == caller_addr
                        || t.to_agent == identity.agent_id
                        || t.to_agent == caller_addr)
            });
        let env_collab = std::env::var("AOS_COLLAB_ACTIVE").ok().as_deref() == Some("1");

        let host_exec_enabled = self.host_exec_config.read().await.is_some();
        let collab_spawn_enabled = self.collab_spawn_handler.read().await.is_some();
        let memory_enabled = self
            .memory_url
            .as_deref()
            .is_some_and(|u| !u.trim().is_empty())
            || std::env::var("AOS_MEMORY_URL")
                .ok()
                .is_some_and(|u| !u.trim().is_empty());
        let external_mcp_installed = !self
            .mcp_firewall
            .list_servers(Some(&identity.org_id))
            .await
            .is_empty();
        let external_mcp_hot_bridged = self
            .hot_bridged_mcp_servers
            .read()
            .await
            .get(&(identity.org_id.clone(), identity.agent_id.clone()))
            .is_some_and(|set| !set.is_empty());

        DynamicToolCapabilities {
            collab_active: same_org_other
                || workstation_other
                || has_inbox
                || has_tasks
                || env_collab,
            host_exec_enabled,
            collab_spawn_enabled,
            memory_enabled,
            external_mcp_installed,
            external_mcp_hot_bridged,
            stdio_bridge_mode,
        }
    }

    pub async fn mcp_tools_schema_for_context(
        &self,
        identity: &AgentIdentity,
        profile: GatewayToolProfile,
        stdio_bridge_mode: bool,
    ) -> Value {
        let caps = self
            .dynamic_tool_capabilities(identity, stdio_bridge_mode)
            .await;
        Self::mcp_tools_schema_for_profile_with_caps(profile, caps)
    }

    /// Core JSON-RPC 2.0 MCP message processor shared by both Stdio and Streamable HTTP transports.
    pub async fn handle_jsonrpc_message(
        &self,
        identity: &AgentIdentity,
        req: Value,
    ) -> anyhow::Result<Value> {
        self.handle_jsonrpc_message_with_profile(
            identity,
            req,
            GatewayToolProfile::from_str_or_env(None),
        )
        .await
    }

    pub async fn handle_jsonrpc_message_with_profile(
        &self,
        identity: &AgentIdentity,
        req: Value,
        profile: GatewayToolProfile,
    ) -> anyhow::Result<Value> {
        let id = req.get("id").cloned().unwrap_or(Value::Null);
        let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");

        let response = match method {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "serverInfo": {
                        "name": "aegis-os-runtime",
                        "version": env!("CARGO_PKG_VERSION")
                    },
                    "capabilities": {
                        "tools": { "listChanged": true },
                        "resources": { "subscribe": true, "listChanged": true }
                    },
                    "instructions": Self::MCP_SERVER_INSTRUCTIONS
                }
            }),
            "tools/list" => {
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": self.mcp_tools_schema_for_context(identity, profile, false).await
                })
            }
            "resources/list" => {
                let resources = vec![
                    json!({ "uri": "aegis://workspace/status", "name": "CoW Workspace Status & Diffs" }),
                    json!({ "uri": "aegis://ipc/inbox", "name": "Agent IPC Mailbox" }),
                    json!({ "uri": "aegis://org/peers", "name": "Organization Active Peers" }),
                    json!({ "uri": "aegis://global/peers", "name": "Global Workstation Peers Across All Repositories" }),
                    json!({ "uri": "aegis://a2a/agent-cards", "name": "Google A2A Agent Cards Across Workstation" }),
                    json!({ "uri": "aegis://a2a/tasks", "name": "Google A2A Stateful Tasks" }),
                    json!({ "uri": "aegis://org/shared/catalog", "name": "Organization CAS Artifact Catalog" }),
                    json!({ "uri": "aegis://mcp/installed", "name": "Installed External MCP Servers & Auth Status" }),
                    json!({ "uri": "aegis://session/handoff", "name": "Cross-Device Session Handoff Context (.aegis/HANDOFF.md)" }),
                ];
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "resources": resources
                    }
                })
            }
            "resources/read" => {
                let params = req.get("params").cloned().unwrap_or_else(|| json!({}));
                let uri = params.get("uri").and_then(|v| v.as_str()).unwrap_or("");
                let resource_denied = match uri {
                    "aegis://ipc/inbox"
                    | "agentos://ipc/inbox"
                    | "aegis://org/peers"
                    | "agentos://org/peers"
                    | "aegis://global/peers"
                    | "aegis://a2a/agent-cards"
                    | "aegis://a2a/tasks"
                    | "aegis://org/shared/catalog"
                    | "agentos://org/shared/catalog" => profile == GatewayToolProfile::Minimal,
                    _ => false,
                };
                if resource_denied {
                    return Ok(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {
                            "code": -32601,
                            "message": format!(
                                "Resource '{}' is not enabled under active tool profile '{}'",
                                uri,
                                profile.as_str()
                            )
                        }
                    }));
                }
                let payload = match uri {
                    "aegis://workspace/status" | "agentos://workspace/status" => {
                        self.call_tool(identity, "workspace_status", json!({})).await?
                    }
                    "aegis://ipc/inbox" | "agentos://ipc/inbox" => {
                        self.call_tool(
                            identity,
                            "ipc_inbox",
                            json!({ "action": "recv", "unread_only": true }),
                        )
                        .await?
                    }
                    "aegis://org/peers" | "agentos://org/peers" | "aegis://global/peers"
                    | "aegis://a2a/agent-cards" => {
                        self.call_tool(identity, "ipc_list_peers", json!({})).await?
                    }
                    "aegis://a2a/tasks" => {
                        self.call_tool(identity, "ipc_task", json!({ "action": "list" }))
                            .await?
                    }
                    "aegis://org/shared/catalog" | "agentos://org/shared/catalog" => {
                        let arts = self.org_storage.list_artifacts(&identity.org_id).await?;
                        json!({ "artifacts": arts })
                    }
                    "aegis://mcp/installed" | "agentos://mcp/installed" => {
                        self.build_installed_mcp_inventory(
                            &identity.org_id,
                            Some(&identity.agent_id),
                        )
                        .await
                    }
                    "aegis://session/handoff" | "agentos://session/handoff" => {
                        let mut found = None;
                        if let Ok(env) = self.get_agent_environment(identity).await {
                            for root in [
                                env.workspace.shadow_root().to_path_buf(),
                                env.workspace.host_source_root().to_path_buf(),
                            ] {
                                let p = root.join(".aegis").join("HANDOFF.md");
                                if let Ok(meta) = tokio::fs::symlink_metadata(&p).await {
                                    if !meta.file_type().is_symlink() && meta.len() <= 1024 * 1024 {
                                        if let Ok(md) = tokio::fs::read_to_string(&p).await {
                                            found = Some(md);
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                        match found {
                            Some(md) => json!({
                                "present": true,
                                "path": ".aegis/HANDOFF.md",
                                "markdown": md,
                            }),
                            None => json!({
                                "present": false,
                                "path": ".aegis/HANDOFF.md",
                                "markdown": "",
                            }),
                        }
                    }
                    _ => json!({ "error": "Unknown resource URI" }),
                };
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "contents": [{
                            "uri": uri,
                            "mimeType": "application/json",
                            "text": serde_json::to_string_pretty(&payload)?
                        }]
                    }
                })
            }
            // Google A2A Protocol JSON-RPC 2.0 Methods (`agent/card`, `tasks/send`, `tasks/get`, `tasks/cancel`, `tasks/list`)
            "agent/card" | "agent/authenticatedExtendedCard" => {
                if let Some(err_resp) = self
                    .check_a2a_profile_and_policy(
                        identity,
                        &id,
                        method,
                        profile,
                        "ipc_list_peers",
                        "a2a:agent_cards",
                        json!({ "a2a_method": method }),
                    )
                    .await?
                {
                    return Ok(err_resp);
                }
                let peers = self.ipc.list_peers(&identity.org_id).await.unwrap_or_default();
                let cards: Vec<_> = peers
                    .into_iter()
                    .filter(|p| p.online)
                    .map(|p| p.to_agent_card("http://127.0.0.1:7080"))
                    .collect();
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "protocol": "google-a2a/0.2",
                        "self_address": format!("{}/{}", identity.org_id, identity.agent_id),
                        "agents": cards
                    }
                })
            }
            "tasks/send" | "message/send" => {
                if profile == GatewayToolProfile::Minimal {
                    return Ok(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {
                            "code": -32601,
                            "message": format!(
                                "Method '{}' is not enabled under active tool profile '{}'",
                                method,
                                profile.as_str()
                            )
                        }
                    }));
                }
                let params = req.get("params").cloned().unwrap_or_else(|| json!({}));
                let to_agent = params
                    .get("to_agent")
                    .or_else(|| params.get("agent"))
                    .and_then(|v| v.as_str())
                    .unwrap_or(&identity.agent_id);
                let subject = params
                    .get("subject")
                    .or_else(|| {
                        params
                            .get("message")
                            .and_then(|m| m.get("parts"))
                            .and_then(|p| p.as_array())
                            .and_then(|arr| arr.first())
                            .and_then(|part| part.get("text"))
                    })
                    .and_then(|v| v.as_str())
                    .unwrap_or("A2A Task");
                let payload = params
                    .get("payload")
                    .or_else(|| params.get("message"))
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                let attachments: Vec<String> = params
                    .get("attachments")
                    .and_then(|v| serde_json::from_value(v.clone()).ok())
                    .unwrap_or_default();
                match self
                    .call_tool(
                        identity,
                        "ipc_send",
                        json!({
                            "action": "request",
                            "to_agent": to_agent,
                            "subject": subject,
                            "payload": payload,
                            "attachments": attachments
                        }),
                    )
                    .await
                {
                    Ok(sent) => {
                        if sent.get("status").and_then(|v| v.as_str()) == Some("approval_required") {
                            json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "error": {
                                    "code": -32001,
                                    "message": sent
                                        .get("reason")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("Approval required for A2A task send")
                                }
                            })
                        } else {
                            let task_id = sent.get("msg_id").and_then(|v| v.as_str()).unwrap_or("");
                            let task = self.ipc.get_task(task_id).await.ok().flatten();
                            json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": task.map(|t| serde_json::to_value(t).unwrap_or(sent.clone())).unwrap_or(sent)
                            })
                        }
                    }
                    Err(e) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32001, "message": e.to_string() }
                    }),
                }
            }
            "tasks/get" => {
                let params = req.get("params").cloned().unwrap_or_else(|| json!({}));
                let task_id = params
                    .get("id")
                    .or_else(|| params.get("task_id"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if let Some(err_resp) = self
                    .check_a2a_profile_and_policy(
                        identity,
                        &id,
                        method,
                        profile,
                        "ipc_task_get",
                        task_id,
                        json!({ "a2a_method": method, "task_id": task_id }),
                    )
                    .await?
                {
                    return Ok(err_resp);
                }
                match self.ipc.get_task(task_id).await {
                    Ok(Some(task)) if task.visible_to_org(&identity.org_id) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": task
                    }),
                    _ => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32004, "message": format!("A2A task '{}' not found", task_id) }
                    }),
                }
            }
            "tasks/cancel" => {
                let params = req.get("params").cloned().unwrap_or_else(|| json!({}));
                let task_id = params
                    .get("id")
                    .or_else(|| params.get("task_id"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if let Some(err_resp) = self
                    .check_a2a_profile_and_policy(
                        identity,
                        &id,
                        method,
                        profile,
                        "ipc_task_update",
                        task_id,
                        json!({ "a2a_method": method, "task_id": task_id, "state": "canceled" }),
                    )
                    .await?
                {
                    return Ok(err_resp);
                }
                let reason = params
                    .get("reason")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
                    .or_else(|| Some("Canceled via A2A tasks/cancel".to_string()));
                let expected_revision = params
                    .get("expected_revision")
                    .and_then(|v| v.as_u64());
                // The IPC bus enforces org ownership plus requester-only cancellation, so a
                // cross-org or non-requester caller gets the same `not found` / refusal answer.
                match self
                    .ipc
                    .update_task_state_cas(
                        identity,
                        task_id,
                        expected_revision,
                        A2ATaskState::Canceled,
                        reason,
                        vec![],
                    )
                    .await
                {
                    Ok(task) => {
                        self.cleanup_terminal_task(identity, &task.id).await;
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": task
                        })
                    }
                    Err(e) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32004, "message": e.to_string() }
                    }),
                }
            }
            "tasks/list" => {
                if let Some(err_resp) = self
                    .check_a2a_profile_and_policy(
                        identity,
                        &id,
                        method,
                        profile,
                        "ipc_task_list",
                        "a2a:tasks",
                        json!({ "a2a_method": method }),
                    )
                    .await?
                {
                    return Ok(err_resp);
                }
                let tasks = self
                    .ipc
                    .list_tasks(Some(&identity.org_id), None)
                    .await
                    .unwrap_or_default();
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": { "tasks": tasks }
                })
            }
            "tools/call" => {
                let params = req.get("params").cloned().unwrap_or_else(|| json!({}));
                let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let arguments = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));

                if matches!(profile, GatewayToolProfile::Minimal | GatewayToolProfile::Collab) {
                    let caps = self.dynamic_tool_capabilities(identity, false).await;
                    if !profile.allows_tool_with_caps(name, caps) {
                        return Ok(json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": {
                                "code": -32601,
                                "message": format!(
                                    "Tool '{}' is not enabled under active tool profile '{}'",
                                    name,
                                    profile.as_str()
                                )
                            }
                        }));
                    }
                }

                let include_source_files = arguments
                    .get("include_source_files")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let result = if HUMAN_ONLY_TOOLS.contains(&name) {
                    Err(anyhow::anyhow!(
                        "`{}` is reserved for the human operator; agents cannot grant leases or approve escalations. Ask the user to approve the pending escalation in the Web Approval Console (/approve or /dashboard) or provide their 6-digit TOTP code in chat.",
                        name
                    ))
                } else {
                    self.call_tool(identity, name, arguments).await
                };
                match result {
                    Ok(mut val) => {
                        // Push channel for every MCP client (incl. ones without lifecycle hooks):
                        // piggyback a compact unread-mail summary on each tool result.
                        if name != "ipc_inbox" {
                            if let (Some(inbox), Some(obj)) =
                                (self.inbox_summary(identity).await, val.as_object_mut())
                            {
                                obj.insert("_aegis_inbox".to_string(), inbox);
                            }
                        }
                        const MCP_AUTO_SPILL_BYTES: usize = 40 * 1024;
                        const MCP_AUTO_SPILL_PREVIEW_BYTES: usize = 4 * 1024;
                        const MCP_SOURCE_FILES_HARD_CAP_BYTES: usize = 2 * 1024 * 1024 + 64 * 1024;
                        let is_source_files_commit =
                            name == "workspace_commit" && include_source_files;
                        let spill_cap = if is_source_files_commit {
                            MCP_SOURCE_FILES_HARD_CAP_BYTES
                        } else {
                            MCP_AUTO_SPILL_BYTES
                        };
                        if name != "fs_read" {
                            let compact = serde_json::to_string(&val)?;
                            if compact.len() > spill_cap {
                                let pretty = serde_json::to_string_pretty(&val)?;
                                let key = Self::agent_key(&identity.org_id, &identity.agent_id);
                                let agent_home_opt = self
                                    .agents
                                    .read()
                                    .await
                                    .get(&key)
                                    .map(|e| e.sandbox.config().agent_home_dir.clone());
                                if let Some(agent_home_dir) = agent_home_opt {
                                    let tmp_root = fs_transfer::ensure_agent_tmp_dir_no_symlink(
                                        &agent_home_dir,
                                    )?;
                                    let safe_name: String = name
                                        .chars()
                                        .map(|c| {
                                            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                                                c
                                            } else {
                                                '_'
                                            }
                                        })
                                        .collect();
                                    let rel_name = format!(
                                        "mcp-{safe_name}-{}.json",
                                        &Uuid::new_v4().to_string()[..8]
                                    );
                                    let rel_path = PathBuf::from(&rel_name);
                                    let full_bytes = pretty.as_bytes().to_vec();
                                    let original_bytes = full_bytes.len();
                                    tokio::task::spawn_blocking(move || {
                                        aos_core::security::write_file_no_symlink_under_root(
                                            &tmp_root,
                                            &rel_path,
                                            &full_bytes,
                                        )
                                    })
                                    .await
                                    .context("mcp_jsonrpc auto-spill write task failed")??;
                                    let mut end = MCP_AUTO_SPILL_PREVIEW_BYTES.min(original_bytes);
                                    while end > 0 && !pretty.is_char_boundary(end) {
                                        end -= 1;
                                    }
                                    let saved_to_label = format!("$TMPDIR/{rel_name}");
                                    let mut summary = json!({
                                        "_spilled_to_file": true,
                                        "tool": name,
                                        "full_result_saved_to": saved_to_label,
                                        "original_bytes": original_bytes,
                                        "preview": &pretty[..end],
                                        "hint": format!(
                                            "Full MCP '{}' result ({} bytes) saved to '{}'. Inspect with fs_read (supports start_line/end_line) or proc_exec — do NOT use fs_import_file.",
                                            name, original_bytes, saved_to_label
                                        )
                                    });
                                    if let (Some(src_obj), Some(dst_obj)) =
                                        (val.as_object(), summary.as_object_mut())
                                    {
                                        for k in [
                                            "status",
                                            "exit_code",
                                            "pid",
                                            "mode",
                                            "repo",
                                            "executed",
                                            "status_code",
                                            "saved_to",
                                            "_aegis_inbox",
                                        ] {
                                            if let Some(v) = src_obj.get(k) {
                                                dst_obj.insert(k.to_string(), v.clone());
                                            }
                                        }
                                    }
                                    val = summary;
                                }
                            }
                        }
                        if name == "fs_read"
                            && val.get("encoding").and_then(|v| v.as_str()) == Some("image")
                        {
                            let mime_type = val
                                .get("mime_type")
                                .and_then(|v| v.as_str())
                                .unwrap_or("image/png")
                                .to_string();
                            let image_b64 = val
                                .as_object_mut()
                                .and_then(|obj| obj.remove("content_base64"))
                                .and_then(|v| v.as_str().map(str::to_string))
                                .unwrap_or_default();
                            let meta_text = format_capped_mcp_tool_text(
                                val,
                                MAX_MCP_TOOL_RESPONSE_BYTES,
                                false,
                            )?;
                            json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "content": [
                                        {
                                            "type": "image",
                                            "data": image_b64,
                                            "mimeType": mime_type
                                        },
                                        {
                                            "type": "text",
                                            "text": meta_text
                                        }
                                    ]
                                }
                            })
                        } else {
                            let text_cap = if is_source_files_commit {
                                MCP_SOURCE_FILES_HARD_CAP_BYTES
                            } else {
                                MAX_MCP_TOOL_RESPONSE_BYTES
                            };
                            let text = format_capped_mcp_tool_text(val, text_cap, false)?;
                            json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "content": [{
                                        "type": "text",
                                        "text": text
                                    }]
                                }
                            })
                        }
                    }
                    Err(err) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "isError": true,
                            "content": [{
                                "type": "text",
                                "text": format!("Aegis OS Syscall Error: {}", err)
                            }]
                        }
                    }),
                }
            }
            _ => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {}
            }),
        };

        Ok(response)
    }

    pub fn extract_workspace_from_init_params(params: &Value) -> Option<PathBuf> {
        let raw_uri = params
            .get("rootUri")
            .and_then(|v| v.as_str())
            .or_else(|| params.get("rootPath").and_then(|v| v.as_str()))
            .or_else(|| {
                params
                    .get("workspaceFolders")
                    .and_then(|v| v.as_array())
                    .and_then(|arr| arr.first())
                    .and_then(|f| f.get("uri").or_else(|| f.get("path")))
                    .and_then(|v| v.as_str())
            })
            .or_else(|| {
                params
                    .get("roots")
                    .and_then(|v| v.as_array())
                    .and_then(|arr| arr.first())
                    .and_then(|f| f.get("uri").or_else(|| f.get("path")))
                    .and_then(|v| v.as_str())
            })?;
        let cleaned = raw_uri.strip_prefix("file://").unwrap_or(raw_uri);
        let p = PathBuf::from(cleaned);
        if p.exists() {
            Some(std::fs::canonicalize(&p).unwrap_or(p))
        } else {
            None
        }
    }

    fn is_repo_root(dir: &Path) -> bool {
        dir.join(".git").exists()
            || dir.join("Cargo.toml").exists()
            || dir.join("package.json").exists()
            || dir.join("pyproject.toml").exists()
            || dir.join("go.mod").exists()
            || dir.join(".aegis").exists()
            || dir.join("Makefile").exists()
            || dir.join("CMakeLists.txt").exists()
            || dir.join("flake.nix").exists()
            || dir.join("pom.xml").exists()
            || dir.join("build.gradle").exists()
            || dir.join("build.gradle.kts").exists()
    }

    /// Returns `true` only when `dir` is a pure multi-project container directory:
    /// 1. `dir` itself is not a project root;
    /// 2. `dir` contains no non-hidden regular files directly at its root;
    /// 3. `dir` contains at least one direct non-hidden child directory that is a project root.
    ///
    /// This prevents non-Git project/paper directories (e.g. `SYLVA/paper/main.tex` with or without
    /// a root `README.md`) from being misclassified as umbrella containers and hijacked to a sibling repo.
    pub fn is_umbrella_parent_dir(dir: &Path) -> bool {
        if !dir.is_dir() || Self::is_repo_root(dir) {
            return false;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            return false;
        };
        let mut has_child_repo = false;
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if name_str.starts_with('.') {
                continue;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_file() {
                return false;
            }
            if ft.is_dir() && Self::is_repo_root(&entry.path()) {
                has_child_repo = true;
            }
        }
        has_child_repo
    }

    /// If `dir` is an umbrella parent directory (containing one or more child repositories rather than
    /// being a repository root itself), returns the most recently modified child repository root.
    pub fn resolve_umbrella_child_repo(dir: &Path) -> Option<PathBuf> {
        if !Self::is_umbrella_parent_dir(dir) {
            return None;
        }
        let entries = std::fs::read_dir(dir).ok()?;
        let mut best: Option<(std::time::SystemTime, PathBuf)> = None;
        for entry in entries.flatten() {
            let p = entry.path();
            if !p.is_dir() {
                continue;
            }
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if name_str.starts_with('.') {
                continue;
            }
            if Self::is_repo_root(&p) {
                let mtime = entry
                    .metadata()
                    .and_then(|m| m.modified())
                    .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
                if best.as_ref().is_none_or(|(best_t, _)| mtime >= *best_t) {
                    best = Some((mtime, p));
                }
            }
        }
        best.map(|(_, p)| std::fs::canonicalize(&p).unwrap_or(p))
    }

    /// Resolve the active workspace for a client session without letting concurrent windows
    /// overwrite each other through a global `active_workspace.txt`, and without overriding
    /// explicit non-umbrella directories (like a LaTeX paper folder without `.git`).
    pub fn resolve_workspace_for_session(
        &self,
        base_ws: &Path,
        session_key: Option<&aos_core::session::SessionKey>,
    ) -> PathBuf {
        let session_binding = session_key.and_then(|k| {
            aos_core::session::resolve_workspace_binding_for_key(&self.runtime_data_root, k)
        });
        if let Some((bound_ws, _umbrella, true)) = &session_binding {
            return bound_ws.clone();
        }

        let s = base_ws.to_string_lossy();
        let is_hook_cfg = s.ends_with("/.gemini/config")
            || s.ends_with("/.agents")
            || s.ends_with("/.agent")
            || s.ends_with("/_agents")
            || s.ends_with("/_agent");
        let is_unspecified_ws =
            is_hook_cfg || base_ws == Path::new(".") || base_ws.as_os_str().is_empty();
        if is_unspecified_ws {
            if let Ok(env_ws) = std::env::var("AOS_WORKSPACE") {
                let p = PathBuf::from(env_ws.trim());
                if p.exists() {
                    let canon = std::fs::canonicalize(&p).unwrap_or(p);
                    return if Self::is_umbrella_parent_dir(&canon) {
                        Self::resolve_umbrella_child_repo(&canon).unwrap_or(canon)
                    } else {
                        canon
                    };
                }
            }
        }
        if is_hook_cfg {
            if let Some((bound_ws, _, _)) = session_binding {
                return bound_ws;
            }
            if s.ends_with("/.agents")
                || s.ends_with("/.agent")
                || s.ends_with("/_agents")
                || s.ends_with("/_agent")
            {
                if let Some(parent) = base_ws.parent() {
                    let canon_parent =
                        std::fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
                    return if Self::is_umbrella_parent_dir(&canon_parent) {
                        Self::resolve_umbrella_child_repo(&canon_parent).unwrap_or(canon_parent)
                    } else {
                        canon_parent
                    };
                }
            }
            if session_key.is_none() {
                let saved_file = self.runtime_data_root.join("active_workspace.txt");
                if let Ok(saved) = std::fs::read_to_string(&saved_file) {
                    let p = PathBuf::from(saved.trim());
                    if p.exists() {
                        let canon = std::fs::canonicalize(&p).unwrap_or(p);
                        return if Self::is_umbrella_parent_dir(&canon) {
                            Self::resolve_umbrella_child_repo(&canon).unwrap_or(canon)
                        } else {
                            canon
                        };
                    }
                }
            }
            return std::fs::canonicalize(base_ws).unwrap_or_else(|_| base_ws.to_path_buf());
        }

        if Self::is_umbrella_parent_dir(base_ws) {
            let canon_umb =
                std::fs::canonicalize(base_ws).unwrap_or_else(|_| base_ws.to_path_buf());
            if let Some((bound_ws, _, _)) = session_binding {
                if bound_ws.starts_with(&canon_umb) && bound_ws != canon_umb {
                    return bound_ws;
                }
            }
            return Self::resolve_umbrella_child_repo(&canon_umb).unwrap_or(canon_umb);
        }

        std::fs::canonicalize(base_ws).unwrap_or_else(|_| base_ws.to_path_buf())
    }

    pub fn resolve_workspace_fallback(&self, current_ws: &Path) -> PathBuf {
        let key = aos_core::session::client_session_key();
        self.resolve_workspace_for_session(current_ws, key.as_ref())
    }

    pub async fn serve_stdio(&self, identity: AgentIdentity) -> anyhow::Result<()> {
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        self.serve_stdio_lazy(identity, cwd, false, None).await
    }

    /// Serves MCP over `stdio` with instant (<0.5 ms) `initialize` and `tools/list` handshakes,
    /// deferring `ensure_agent_environment` (CoW cloning) until the first `tools/call` or `resources/read`
    /// and dynamically resolving the workspace path from `initialize` `rootUri`/`workspaceFolders` or AGY hook state.
    ///
    /// `auto_agent_client`: when the agent id was `auto`, the client name (`agy`, `claude`, ...). The
    /// principal is then re-resolved per call from the per-session binding written by lifecycle hooks
    /// (see `aos_core::session`), so every client window is a distinct peer and resumed conversations
    /// keep their identity.
    pub async fn serve_stdio_lazy(
        &self,
        mut identity: AgentIdentity,
        initial_workspace: PathBuf,
        auto_org: bool,
        auto_agent_client: Option<String>,
    ) -> anyhow::Result<()> {
        let session_key = auto_agent_client
            .as_ref()
            .and_then(|_| aos_core::session::client_session_key());
        let ws_session_key = session_key.or_else(aos_core::session::client_session_key);
        let stdin = tokio::io::stdin();
        let mut stdout = tokio::io::stdout();
        let mut reader = BufReader::new(stdin).lines();
        let mut base_workspace = initial_workspace;
        let mut session_switched_ws: Option<PathBuf> = None;
        let mut active_workspace =
            self.resolve_workspace_for_session(&base_workspace, ws_session_key.as_ref());
        if auto_org {
            identity.org_id =
                aos_core::session::resolve_auto_org_id(&self.runtime_data_root, &active_workspace);
        }

        let mut notif_rx = self.subscribe_mcp_notifications();
        loop {
            let next_line_opt = tokio::select! {
                res = reader.next_line() => res?,
                recv = notif_rx.recv() => {
                    match recv {
                        Ok(note) => {
                            if note.matches_identity(&identity.org_id, &identity.agent_id) {
                                let out_line = format!("{}\n", serde_json::to_string(&note.payload)?);
                                stdout.write_all(out_line.as_bytes()).await?;
                                stdout.flush().await?;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => {}
                    }
                    continue;
                }
            };
            let Some(line) = next_line_opt else {
                break;
            };
            if line.trim().is_empty() {
                continue;
            }
            let req: Value = match serde_json::from_str(&line) {
                Ok(v) => v,
                Err(_) => continue,
            };
            let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");

            // JSON-RPC 2.0 notifications (e.g. `notifications/initialized`) have no `id` and MUST NOT receive a response!
            if req.get("id").is_none() || method.starts_with("notifications/") {
                continue;
            }

            if method == "initialize" {
                if let Some(params) = req.get("params") {
                    if let Some(ws_from_init) = Self::extract_workspace_from_init_params(params) {
                        base_workspace = ws_from_init;
                        if let Some(key) = ws_session_key {
                            if aos_core::session::resolve_workspace_binding_for_key(
                                &self.runtime_data_root,
                                &key,
                            )
                            .is_none()
                            {
                                let resolved = self
                                    .resolve_workspace_for_session(&base_workspace, Some(&key));
                                let umb = if Self::is_umbrella_parent_dir(&base_workspace) {
                                    Some(
                                        std::fs::canonicalize(&base_workspace)
                                            .unwrap_or_else(|_| base_workspace.clone()),
                                    )
                                } else {
                                    None
                                };
                                let client_name = auto_agent_client.as_deref().unwrap_or("auto");
                                let _ = aos_core::session::bind_workspace_for_key(
                                    &self.runtime_data_root,
                                    client_name,
                                    &key,
                                    None,
                                    &resolved,
                                    umb.as_deref(),
                                    false,
                                );
                            }
                        } else {
                            let _ = std::fs::write(
                                self.runtime_data_root.join("active_workspace.txt"),
                                base_workspace.to_string_lossy().as_bytes(),
                            );
                        }
                    }
                }
                active_workspace =
                    self.resolve_workspace_for_session(&base_workspace, ws_session_key.as_ref());
                if auto_org && session_switched_ws.is_none() {
                    identity.org_id = aos_core::session::resolve_auto_org_id(
                        &self.runtime_data_root,
                        &active_workspace,
                    );
                }
            } else if method == "tools/call" || method == "resources/read" {
                active_workspace = if let Some(ref sw) = session_switched_ws {
                    sw.clone()
                } else {
                    self.resolve_workspace_for_session(&base_workspace, ws_session_key.as_ref())
                };
                if auto_org && session_switched_ws.is_none() {
                    identity.org_id = aos_core::session::resolve_auto_org_id(
                        &self.runtime_data_root,
                        &active_workspace,
                    );
                }
                if let (Some(client), Some(key)) = (auto_agent_client.as_ref(), session_key.as_ref()) {
                    identity.agent_id = aos_core::session::resolve_agent_id_for_key(
                        &self.runtime_data_root,
                        client,
                        key,
                    );
                }
                if let Err(err) = self
                    .ensure_agent_environment(
                        identity.clone(),
                        &active_workspace,
                        IsolationTier::NativeOsSandbox,
                        vec!["*".to_string()],
                    )
                    .await
                {
                    let id = req.get("id").cloned().unwrap_or(Value::Null);
                    let err_resp = json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "isError": true,
                            "content": [{
                                "type": "text",
                                "text": format!("Aegis OS Environment Initialization Error: {}", err)
                            }]
                        }
                    });
                    let out_line = format!("{}\n", serde_json::to_string(&err_resp)?);
                    stdout.write_all(out_line.as_bytes()).await?;
                    stdout.flush().await?;
                    continue;
                }
                let _ = self
                    .ipc
                    .update_peer_metadata(
                        &identity,
                        auto_agent_client.clone(),
                        session_key.map(|k| k.pid),
                        session_key.map(|k| k.start_time),
                        Some(active_workspace.display().to_string()),
                    )
                    .await;
            }

            let is_workspace_switch_call = method == "tools/call"
                && req
                    .get("params")
                    .and_then(|p| p.get("name"))
                    .and_then(|v| v.as_str())
                    == Some("workspace_switch");
            let id = req.get("id").cloned().unwrap_or(Value::Null);
            let response = match self.handle_jsonrpc_message(&identity, req).await {
                Ok(resp) => resp,
                Err(err) => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "isError": true,
                        "content": [{
                            "type": "text",
                            "text": format!("Aegis OS Kernel Error: {}", err)
                        }]
                    }
                }),
            };
            if is_workspace_switch_call {
                if let Some(payload) = response
                    .get("result")
                    .filter(|r| r.get("isError").and_then(|v| v.as_bool()) != Some(true))
                    .and_then(|r| r.get("content"))
                    .and_then(|c| c.as_array())
                    .and_then(|arr| arr.first())
                    .and_then(|item| item.get("text"))
                    .and_then(|t| t.as_str())
                    .and_then(|txt| serde_json::from_str::<Value>(txt).ok())
                {
                    if payload.get("status").and_then(|v| v.as_str()) == Some("workspace_switched") {
                        if let Some(new_root) =
                            payload.get("host_source_root").and_then(|v| v.as_str())
                        {
                            let new_ws = PathBuf::from(new_root);
                            if new_ws.is_dir() {
                                session_switched_ws = Some(new_ws.clone());
                                active_workspace = new_ws;
                            }
                        }
                        if let Some(new_org) = payload.get("org_id").and_then(|v| v.as_str()) {
                            let trimmed = new_org.trim();
                            if is_safe_single_segment_id(trimmed) {
                                identity.org_id = trimmed.to_string();
                            }
                        }
                        let umb_path = payload
                            .get("umbrella_root")
                            .and_then(|v| v.as_str())
                            .map(PathBuf::from);
                        if let Some(key) = ws_session_key.as_ref() {
                            let client_label = auto_agent_client.as_deref().unwrap_or("mcp-client");
                            let _ = aos_core::session::bind_workspace_for_key(
                                &self.runtime_data_root,
                                client_label,
                                key,
                                None,
                                &active_workspace,
                                umb_path.as_deref(),
                                true,
                            );
                        }
                    }
                }
            }
            let out_line = format!("{}\n", serde_json::to_string(&response)?);
            stdout.write_all(out_line.as_bytes()).await?;
            while let Ok(note) = notif_rx.try_recv() {
                if note.matches_identity(&identity.org_id, &identity.agent_id) {
                    let note_line = format!("{}\n", serde_json::to_string(&note.payload)?);
                    stdout.write_all(note_line.as_bytes()).await?;
                }
            }
            stdout.flush().await?;
        }
        Ok(())
    }

}

const MAX_MCP_TOOL_RESPONSE_BYTES: usize = 512 * 1024;

fn format_capped_mcp_tool_text(
    mut val: Value,
    max_bytes: usize,
    skip_cap: bool,
) -> anyhow::Result<String> {
    let pretty = serde_json::to_string_pretty(&val)?;
    if skip_cap || pretty.len() <= max_bytes {
        return Ok(pretty);
    }

    let compact = serde_json::to_string(&val)?;
    let original_bytes = compact.len();
    if original_bytes <= max_bytes {
        return Ok(compact);
    }

    let status_summary = val
        .get("status")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    if let Some(obj) = val.as_object_mut() {
        obj.insert("_truncated".to_string(), json!(true));
        obj.insert("_original_bytes".to_string(), json!(original_bytes));
        if let Some(changes) = obj
            .get_mut("uncommitted_changes")
            .and_then(|v| v.as_array_mut())
        {
            for item in changes.iter_mut() {
                if let Some(m) = item.as_object_mut() {
                    if let Some(diff) = m.get("preview_diff").and_then(|v| v.as_str()) {
                        if diff.len() > 256 {
                            let prefix: String = diff.chars().take(256).collect();
                            m.insert(
                                "preview_diff".to_string(),
                                json!(format!("{prefix}…[truncated]")),
                            );
                        }
                    }
                }
            }
        }
    }

    for cap in [200usize, 50, 10, 0] {
        if let Some(obj) = val.as_object_mut() {
            for key in [
                "uncommitted_changes",
                "committed_files",
                "files",
                "pending_escalations",
                "entries",
                "committed_source_files",
            ] {
                if let Some(arr) = obj.get_mut(key).and_then(|v| v.as_array_mut()) {
                    if arr.len() > cap {
                        arr.truncate(cap);
                    }
                }
            }
        }
        let candidate = serde_json::to_string(&val)?;
        if candidate.len() <= max_bytes {
            return Ok(candidate);
        }
    }

    let fallback = json!({
        "_truncated": true,
        "original_bytes": original_bytes,
        "max_bytes": max_bytes,
        "status": status_summary,
        "message": "Tool response exceeded MCP stdio frame cap; inspect specific paths with fs_read or workspace_checkpoint (action='diff')."
    });
    Ok(serde_json::to_string(&fallback)?)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod stream2_tests {
    use super::*;

    #[tokio::test]
    async fn p1_6_collab_profile_allows_cap_unlocked_tools_in_tools_call() {
        let tmp = tempfile::tempdir().unwrap();
        let kernel = AegisRuntimeKernel::new(&tmp.path().join("rt"))
            .await
            .unwrap();
        let agent = AgentIdentity::new("org-p16", "agent-1", "Worker");

        // Enable host_exec dynamically.
        kernel
            .set_host_exec_config(HostExecBrokerConfig {
                session_dir: tmp.path().join("ses"),
                host_home: tmp.path().to_path_buf(),
                clean_host_path: "/usr/bin:/bin".to_string(),
                host_workspace_root: tmp.path().to_path_buf(),
                on_run_finished: None,
            })
            .await;

        let list = kernel
            .handle_jsonrpc_message_with_profile(
                &agent,
                json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
                GatewayToolProfile::Collab,
            )
            .await
            .unwrap();
        let names: Vec<&str> = list["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert!(names.contains(&"host_exec"), "{names:?}");
        assert!(names.contains(&"ipc_list_peers"), "{names:?}");

        // Calling host_exec under Collab must NOT be rejected with -32601 profile gating.
        let call_resp = kernel
            .handle_jsonrpc_message_with_profile(
                &agent,
                json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": { "name": "host_exec", "arguments": {} }
                }),
                GatewayToolProfile::Collab,
            )
            .await
            .unwrap();
        assert_ne!(
            call_resp.get("error").and_then(|e| e.get("code")).and_then(|c| c.as_i64()),
            Some(-32601),
            "Collab tools/call must not reject advertised host_exec with -32601: {call_resp}"
        );

        // Calling ipc_list_peers under Collab succeeds.
        let ipc_resp = kernel
            .handle_jsonrpc_message_with_profile(
                &agent,
                json!({
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": { "name": "ipc_list_peers", "arguments": {} }
                }),
                GatewayToolProfile::Collab,
            )
            .await
            .unwrap();
        assert!(ipc_resp.get("error").is_none(), "{ipc_resp}");

        // Minimal profile still rejects ipc_send with -32601.
        let min_resp = kernel
            .handle_jsonrpc_message_with_profile(
                &agent,
                json!({
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": { "name": "ipc_send", "arguments": {} }
                }),
                GatewayToolProfile::Minimal,
            )
            .await
            .unwrap();
        assert_eq!(min_resp["error"]["code"], -32601, "{min_resp}");
    }

    #[tokio::test]
    async fn p1_8_proc_exec_rejects_cwd_traversal() {
        let tmp = tempfile::tempdir().unwrap();
        let host = tmp.path().join("host");
        std::fs::create_dir_all(&host).unwrap();
        let kernel = AegisRuntimeKernel::new(&tmp.path().join("rt"))
            .await
            .unwrap();
        let agent = AgentIdentity::new("org-p18", "agent-1", "Worker");
        kernel
            .ensure_agent_environment(
                agent.clone(),
                &host,
                IsolationTier::NativeOsSandbox,
                vec![],
            )
            .await
            .unwrap();

        let err = kernel
            .call_tool(
                &agent,
                "proc_exec",
                json!({ "command": "pwd", "cwd": "../../etc" }),
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("Path traversal outside shadow workspace is forbidden"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn p0_2_kill_pid_rejects_non_gateway_pid_and_uses_bg_jobs_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let host = tmp.path().join("host");
        std::fs::create_dir_all(&host).unwrap();
        let kernel = AegisRuntimeKernel::new(&tmp.path().join("rt"))
            .await
            .unwrap();
        let agent = AgentIdentity::new("org-p02", "agent-1", "Worker");
        let env = kernel
            .ensure_agent_environment(
                agent.clone(),
                &host,
                IsolationTier::NativeOsSandbox,
                vec![],
            )
            .await
            .unwrap();

        // Even if a marker file exists in bg_jobs_dir, kill_pid must fail closed if the PID was
        // not spawned by this gateway session (i.e. absent from env.bg_pids).
        let bg_dir = aos_sandbox::NativeOsSandboxInstance::bg_jobs_dir_for(
            &env.sandbox.config().agent_home_dir,
        );
        std::fs::create_dir_all(&bg_dir).unwrap();
        std::fs::write(bg_dir.join("999999.stdout.log"), "hi\n").unwrap();

        let err = kernel
            .call_tool(&agent, "proc_exec", json!({ "kill_pid": 999999 }))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("was not spawned by this gateway session"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn fs_edit_enforces_4mib_cap_and_reports_crlf_and_closest_line_diagnostics() {
        let tmp = tempfile::tempdir().unwrap();
        let host = tmp.path().join("host");
        std::fs::create_dir_all(&host).unwrap();
        let kernel = AegisRuntimeKernel::new(&tmp.path().join("rt"))
            .await
            .unwrap();
        let agent = AgentIdentity::new("org-c2-edit", "agent-1", "Engineer");
        let env = kernel
            .ensure_agent_environment(
                agent.clone(),
                &host,
                IsolationTier::NativeOsSandbox,
                vec!["*".to_string()],
            )
            .await
            .unwrap();

        std::fs::write(
            env.workspace.shadow_root().join("big.txt"),
            vec![b'x'; 4 * 1024 * 1024 + 1],
        )
        .unwrap();
        let size_err = kernel
            .call_tool(
                &agent,
                "fs_edit",
                json!({ "path": "big.txt", "target": "x", "replacement": "y" }),
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(size_err.contains("exceeds maximum fs_edit size limit"), "{size_err}");

        std::fs::write(
            env.workspace.shadow_root().join("crlf.txt"),
            "line one\r\nline two\r\n",
        )
        .unwrap();
        let crlf_err = kernel
            .call_tool(
                &agent,
                "fs_edit",
                json!({ "path": "crlf.txt", "target": "line one\nline two", "replacement": "ok" }),
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(crlf_err.contains("CRLF vs LF"), "{crlf_err}");

        std::fs::write(
            env.workspace.shadow_root().join("indent.rs"),
            "fn demo() {\n    let alpha_val = 42;\n}\n",
        )
        .unwrap();
        let indent_err = kernel
            .call_tool(
                &agent,
                "fs_edit",
                json!({ "path": "indent.rs", "target": "let alpha_val = 42;\n    other();", "replacement": "ok" }),
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(indent_err.contains("line 2 matches after trimming whitespace"), "{indent_err}");
    }

    #[test]
    fn ui_templates_and_tool_schema_audit_invariants() {
        let dash = include_str!("assets/dashboard.html");
        assert!(dash.contains("decision !== 'deny'"));
        assert!(dash.contains("esc.action !== 'mcp_request_install'"));
        assert!(!dash.contains("#key="));
        assert!(!approver::APPROVE_PAGE_HTML.contains("href = apiBase + '/dashboard' + dashOrg + frag"));
        assert!(!approver::APPROVE_PAGE_HTML.contains("const frag = authKey"));

        let schema = AegisRuntimeKernel::mcp_tools_schema();
        let tools = schema["tools"].as_array().unwrap();
        let import_tool = tools.iter().find(|t| t["name"] == "fs_import_file").unwrap();
        assert!(import_tool["inputSchema"]["properties"]["host_path"].is_object());
        assert!(import_tool["inputSchema"]["properties"]["files"]["items"]["properties"]["host_path"].is_object());
        assert_eq!(import_tool["annotations"]["destructiveHint"], true);

        for name in ["pkg_install", "host_exec", "egress_http_request", "mcp_hot_call_tool"] {
            let t = tools.iter().find(|t| t["name"] == name).unwrap();
            assert_eq!(t["annotations"]["destructiveHint"], true, "{name}");
        }
    }
}
