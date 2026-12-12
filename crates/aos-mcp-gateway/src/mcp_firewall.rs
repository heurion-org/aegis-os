//! Stage 4: Zero-Trust MCP Firewall, Credential Vaulting, Bidirectional DLP,
//! Session Taint Propagation & Tamper-Evident Audit Gateway (`mcp_firewall.rs`).
//!
//! Wraps existing client-configured MCP servers (`stdio` or `http`) behind Aegis OS:
//! 1. **Credential Vaulting (`adopt` / `unadopt`)**: Extracts plaintext secrets from client
//!    configs (`~/.claude.json`, `.mcp.json`, AGY, Cursor, OpenCode, Codex) and seals them
//!    with `AES-256-GCM` via `VaultKeyStore` + lossless encrypted original config backup.
//! 2. **Upstream Supply-Chain Isolation**: Spawns third-party `stdio` MCP children with a
//!    scrubbed env and isolated `0o700` `HOME` so `npx`/`uvx` servers cannot inspect `~/.ssh`.
//! 3. **Deterministic Risk Classification & Staged Outbox**:
//!    `ReadOnly` | `StagedWrite` | `Destructive` | `Forbidden` (with `AOS_MCP_DRY_RUN` support
//!    for `aegis-os explore`, `SHA-256` payload commitment, and host direct dispatch on approve).
//! 4. **Inbound Prompt-Injection Sanitizer + Bidirectional Stage 1 PII Pseudonymization**:
//!    Strips hidden HTML/CSS, scripts/comments, 1x1 pixels, zero-width/bidi chars, and raw
//!    accidental secret leaks; pseudonymizes PII via shared `PseudonymSessionTable` and restores
//!    pseudonyms on upstream tool arguments and human approval previews.
//! 5. **Dynamic Session Taint & Hash-Chained Audit Trail**:
//!    Records `UntrustedExternal` session taint in `AegisPolicyKernel` and appends hash-chained
//!    `AuditEvent` entries in `AegisFlightRecorder`.

use crate::mcp_http::{
    open_http_sse_notification_stream, send_http_jsonrpc_streaming, validate_mcp_http_url_syntax,
    HttpRpcOutcome, SseStreamExit, DEFAULT_IDLE_READ_TIMEOUT_MS, MAX_MCP_HTTP_RESPONSE_BYTES,
};
use crate::mcp_oauth::{sanitize_realm_id, McpOAuthManager};
use anyhow::{bail, Context};
use aos_core::{AgentIdentity, AuditEvent, FlightRecorder};
use aos_egress::{redact_dlp_secrets, PseudonymMode, PseudonymSessionTable};
use aos_policy::{AegisPolicyKernel, SessionTaintRecord, TaintSourceEntry};
use aos_recorder::AegisFlightRecorder;
use aos_vfs::vault::{MasterKekProvider, SealedSecretBlob, VaultKeyStore};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout};
use tokio::sync::{Mutex, RwLock};
use uuid::Uuid;

const DEFAULT_TAINT_TTL_SECS: i64 = 3600;
const DEFAULT_UPSTREAM_TIMEOUT_MS: u64 = 30_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum McpTrustLevel {
    TrustedInternal,
    #[default]
    UntrustedExternal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpToolRiskClass {
    ReadOnly,
    StagedWrite,
    Destructive,
    Forbidden,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum UpstreamTransportSpec {
    Stdio {
        command: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<String>,
        #[serde(default)]
        plain_env: BTreeMap<String, String>,
        #[serde(default)]
        sealed_env: BTreeMap<String, SealedSecretBlob>,
    },
    Http {
        url: String,
        #[serde(default)]
        plain_headers: BTreeMap<String, String>,
        #[serde(default)]
        sealed_headers: BTreeMap<String, SealedSecretBlob>,
    },
}

fn default_pseudonymize() -> PseudonymMode {
    PseudonymMode::Pseudonymize
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpServerPolicy {
    #[serde(default)]
    pub trust_level: McpTrustLevel,
    #[serde(default = "default_pseudonymize")]
    pub dlp_mode: PseudonymMode,
    #[serde(default = "default_true")]
    pub strip_prompt_injection: bool,
    #[serde(default = "default_true")]
    pub isolate_upstream_home: bool,
    #[serde(default)]
    pub isolate_upstream_network: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_timeout_ms: Option<u64>,
    #[serde(default)]
    pub allow_elicitation: bool,
    #[serde(default)]
    pub tool_overrides: BTreeMap<String, McpToolRiskClass>,
}

impl Default for McpServerPolicy {
    fn default() -> Self {
        Self {
            trust_level: McpTrustLevel::UntrustedExternal,
            dlp_mode: PseudonymMode::Pseudonymize,
            strip_prompt_injection: true,
            isolate_upstream_home: true,
            isolate_upstream_network: false,
            allowed_hosts: Vec::new(),
            request_timeout_ms: None,
            allow_elicitation: false,
            tool_overrides: BTreeMap::new(),
        }
    }
}

/// Validates and normalizes hostname allowlist entries for isolated `stdio` MCP upstreams.
pub fn normalize_and_validate_stdio_allowed_hosts(hosts: &[String]) -> anyhow::Result<Vec<String>> {
    let mut out = Vec::<String>::new();
    for raw in hosts {
        let h = raw.trim().to_ascii_lowercase();
        if h.is_empty() {
            continue;
        }
        if h == "*"
            || h.contains("://")
            || h.contains('/')
            || h.contains('?')
            || h.contains('#')
            || h.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            bail!(
                "Invalid stdio allowed_host pattern '{}': specify exact domains (e.g. api.github.com) or subdomain suffix (*.example.com), never wildcards or URLs",
                raw
            );
        }
        let body = h.strip_prefix("*.").unwrap_or(&h);
        if body.is_empty()
            || body.contains('*')
            || (h.starts_with("*.") && !body.contains('.'))
            || body.starts_with('.')
            || body.ends_with('.')
            || body.contains("..")
            || !body
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        {
            bail!("Malformed stdio allowed_host pattern '{}'", raw);
        }
        if !out.iter().any(|existing| existing == &h) {
            out.push(h);
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdoptedConfigOrigin {
    pub client: String,
    pub config_path: String,
    pub server_key: String,
    pub sealed_original_entry: SealedSecretBlob,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdoptedMcpServerRecord {
    pub server_id: String,
    pub org_id: String,
    pub transport: UpstreamTransportSpec,
    #[serde(default)]
    pub policy: McpServerPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_realm: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_sha256: Option<String>,
    #[serde(default)]
    pub allow_local_http: bool,
    #[serde(default)]
    pub adopted_origins: Vec<AdoptedConfigOrigin>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutboxStatus {
    Pending,
    Dispatching,
    Dispatched,
    Denied,
    Failed,
    DryRunRecorded,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpOutboxTicket {
    pub ticket_id: String,
    pub org_id: String,
    pub agent_id: String,
    pub session_id: String,
    pub server_id: String,
    pub tool_name: String,
    pub risk_class: McpToolRiskClass,
    pub agent_arguments: Value,
    pub preview_arguments: Value,
    pub sealed_exec_arguments: SealedSecretBlob,
    pub payload_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub taint_snapshot: Option<SessionTaintRecord>,
    #[serde(default)]
    pub dry_run_only: bool,
    pub status: OutboxStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dispatch_result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dispatch_error: Option<String>,
    pub created_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_by: Option<String>,
}

/// Discovered client MCP entry (never serializes raw entry or secret values).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredClientMcpServer {
    pub server_id: String,
    pub client: String,
    pub config_path: PathBuf,
    pub server_key: String,
    pub already_adopted: bool,
    pub transport_kind: String,
    pub plaintext_secret_keys: Vec<String>,
    #[serde(skip)]
    pub(crate) raw_entry: Value,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedMcpFirewallState {
    #[serde(default)]
    servers: Vec<AdoptedMcpServerRecord>,
    #[serde(default)]
    outbox: Vec<McpOutboxTicket>,
}

#[derive(Debug, Clone, Default)]
pub struct CachedToolAnnotations {
    pub read_only_hint: Option<bool>,
    pub destructive_hint: Option<bool>,
}

mod config_sync;
mod http_upstream;
mod proxy_pool;
mod registry;
mod sanitize;
mod stdio_sandbox;

use config_sync::*;
pub use config_sync::{
    client_config_candidates, is_already_aegis_proxy_entry, remove_client_proxy_entry,
    scan_client_configs, should_sync_user_client_config, sync_server_proxy_to_user_clients,
    upsert_client_proxy_entry, ConfigFormatKind,
};

/// Validates an MCP server identifier so it cannot escape paths or config sections.
pub fn validate_mcp_server_id(server_id: &str) -> anyhow::Result<()> {
    if server_id.is_empty()
        || server_id == "."
        || server_id == ".."
        || server_id.contains("..")
        || !server_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        bail!(
            "Invalid MCP server_id '{}': must match [A-Za-z0-9._-]+",
            server_id
        );
    }
    Ok(())
}
use http_upstream::*;
use proxy_pool::*;
pub use proxy_pool::McpProxySessionPool;
pub use registry::McpFirewallRegistry;
use sanitize::*;
pub use sanitize::{
    canonical_json_bytes, classify_mcp_tool, compute_outbox_payload_sha256, is_sensitive_kv,
    mask_secrets_for_preview, sanitize_inbound_mcp_text, sanitize_inbound_mcp_value,
    sanitize_server_id,
};
use stdio_sandbox::*;
pub use stdio_sandbox::{
    build_stdio_sandbox_plan, build_stdio_sandbox_plan_full,
    build_stdio_sandbox_plan_with_mode, StdioSandboxOptions, StdioSandboxPlan,
};
pub(crate) use stdio_sandbox::is_forbidden_upstream_env_key;

#[cfg(test)]
mod tests;
