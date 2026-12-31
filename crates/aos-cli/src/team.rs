//! Thin HTTP client for the Aegis Team Gateway (`v1` contract).
//!
//! Keeps open-source local usage 100% offline: when no `<runtime_dir>/team_binding.json`
//! exists, `aegis-os run` skips all team calls with zero overhead. When joined to a team:
//! - Admin configures LLM keys, remote HTTP/SSE MCPs, guardrails, and budgets centrally.
//! - Member laptops hold only a revocable `atm_live_*` member token (zero upstream secrets).
//! - `401 member_revoked` / `invalid_token` fails closed and wipes local team cache.

use anyhow::{bail, Context};
use aos_mcp_gateway::mcp_bundle::{BundleInstallOptions, McpBundleManifest};
use aos_mcp_gateway::AegisRuntimeKernel;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::Utc;
use clap::Subcommand;
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::Duration;

const BINDING_FILENAME: &str = "team_binding.json";
const BUNDLE_FILENAME: &str = "team_mcp_bundle.json";
const HTTP_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Subcommand)]
pub(crate) enum TeamAction {
    /// Join an Aegis Team Gateway using an admin-issued invite token (`ati_live_...`)
    Join {
        /// Invite token generated in the Aegis Team Admin Console
        invite_token: String,
        /// Team Gateway base URL (https://..., or http://127.0.0.1 / localhost for local self-host)
        #[arg(long, default_value = "https://team.heurion.org")]
        gateway: String,
        /// Optional friendly device name (defaults to host name)
        #[arg(long)]
        name: Option<String>,
        /// Output machine-readable JSON
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Pull latest team guardrails, LLM gateway routes, and MCP bundle
    Sync {
        /// Output machine-readable JSON
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Show current team binding, synced MCP/LLM count, guardrails, and budget summary
    Status {
        /// Output machine-readable JSON
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Leave the team, revoke this device token at the gateway, and remove local team config
    Leave {
        /// Output machine-readable JSON
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct TeamJoinRequest {
    pub invite_token: String,
    pub device_id: String,
    pub device_name: String,
    pub platform: String,
    pub pubkey_sec1_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct TeamJoinResponse {
    pub org_id: String,
    pub team_name: String,
    pub member_id: String,
    pub member_token: String,
    pub gateway_base_url: String,
    pub sync_rev: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct TeamGuardrails {
    #[serde(default)]
    pub lock_sensitive_paths: bool,
    #[serde(default)]
    pub forbid_unsandboxed: bool,
    #[serde(default)]
    pub allowed_egress_domains: Vec<String>,
    #[serde(default)]
    pub high_risk_mcp_action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compiled_cedar_readonly: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct TeamLlmProvider {
    pub provider: String,
    pub base_url: String,
    #[serde(default)]
    pub models: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct TeamBudgetSummary {
    pub member_used_usd: f64,
    pub member_limit_usd: f64,
    pub team_used_usd: f64,
    pub team_limit_usd: f64,
    pub reset_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct TeamSyncResponse {
    pub rev: u64,
    #[serde(default)]
    pub guardrails: TeamGuardrails,
    #[serde(default)]
    pub llm_providers: Vec<TeamLlmProvider>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_bundle: Option<McpBundleManifest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_summary: Option<TeamBudgetSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct TeamAuditEvent {
    pub event_id: String,
    pub ts_ms: i64,
    pub agent_kind: String,
    pub action_kind: String,
    pub target: String,
    pub verdict: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_chain_tip_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct TeamAuditBatchRequest {
    pub events: Vec<TeamAuditEvent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct TeamAuditBatchResponse {
    pub accepted: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct TeamErrorBody {
    pub error: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reset_at_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct TeamBindingState {
    pub gateway_base_url: String,
    pub org_id: String,
    pub team_name: String,
    pub member_id: String,
    pub member_token: String,
    pub device_id: String,
    pub device_name: String,
    pub pubkey_sec1_b64: String,
    pub sync_rev: u64,
    pub last_synced_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub synced_bundle_id: Option<String>,
    #[serde(default)]
    pub guardrails: TeamGuardrails,
    #[serde(default)]
    pub llm_providers: Vec<TeamLlmProvider>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_summary: Option<TeamBudgetSummary>,
}

#[derive(Debug, Clone)]
pub(crate) enum TeamSyncOutcome {
    Updated(TeamBindingState),
    UpToDate(TeamBindingState),
}

impl TeamSyncOutcome {
    pub(crate) fn state(&self) -> &TeamBindingState {
        match self {
            Self::Updated(s) | Self::UpToDate(s) => s,
        }
    }

    pub(crate) fn updated(&self) -> bool {
        matches!(self, Self::Updated(_))
    }
}

fn binding_path(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join(BINDING_FILENAME)
}

fn bundle_path(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join(BUNDLE_FILENAME)
}

fn write_private_file_0600(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating directory {}", parent.display()))?;
    }
    aos_core::session::write_bytes_atomic_synced(path, bytes)
        .with_context(|| format!("writing {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("setting 0600 permissions on {}", path.display()))?;
    }
    Ok(())
}

pub(crate) fn load_team_binding(runtime_dir: &Path) -> Option<TeamBindingState> {
    let raw = std::fs::read_to_string(binding_path(runtime_dir)).ok()?;
    serde_json::from_str::<TeamBindingState>(&raw).ok()
}

pub(crate) fn save_team_binding(
    runtime_dir: &Path,
    state: &TeamBindingState,
) -> anyhow::Result<()> {
    let bytes = serde_json::to_vec_pretty(state)?;
    write_private_file_0600(&binding_path(runtime_dir), &bytes)
}

pub(crate) fn clear_team_binding(runtime_dir: &Path) -> anyhow::Result<()> {
    for path in [binding_path(runtime_dir), bundle_path(runtime_dir)] {
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(err).with_context(|| format!("removing {}", path.display()));
            }
        }
    }
    Ok(())
}

pub(crate) fn extract_host_from_url(url: &str) -> Option<String> {
    let trimmed = url.trim();
    let after_scheme = trimmed
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(trimmed);
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .trim();
    if authority.is_empty() {
        return None;
    }
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority);
    let host = if let Some(rest) = host_port.strip_prefix('[') {
        let end = rest.find(']')?;
        &rest[..end]
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    let clean = host.trim().to_ascii_lowercase();
    if clean.is_empty() {
        None
    } else {
        Some(clean)
    }
}

/// Validates a Team Gateway URL.
///
/// Allows `https://` for any host and `http://` strictly for loopback hosts
/// (`127.0.0.1`, `localhost`, `::1`). Rejects plaintext `http://` to remote hosts.
/// Returns `(normalized_base_url_without_trailing_slash, is_loopback)`.
pub(crate) fn validate_gateway_url(raw: &str) -> anyhow::Result<(String, bool)> {
    let normalized = raw.trim().trim_end_matches('/').to_string();
    if normalized.is_empty() {
        bail!("team gateway URL cannot be empty");
    }
    let (scheme, _) = normalized
        .split_once("://")
        .with_context(|| format!("invalid team gateway URL '{raw}': missing scheme"))?;
    let scheme_lower = scheme.to_ascii_lowercase();
    let host = extract_host_from_url(&normalized)
        .with_context(|| format!("invalid team gateway URL '{raw}': missing host"))?;
    let is_loopback = matches!(host.as_str(), "127.0.0.1" | "localhost" | "::1");
    match scheme_lower.as_str() {
        "https" => Ok((normalized, is_loopback)),
        "http" if is_loopback => Ok((normalized, true)),
        "http" => bail!(
            "refusing plaintext http:// team gateway URL '{raw}'; use https:// (http:// is allowed only for 127.0.0.1, localhost, or [::1])"
        ),
        other => bail!("unsupported team gateway URL scheme '{other}' (expected https://)"),
    }
}

fn generate_device_identity(name_override: Option<&str>) -> anyhow::Result<(String, String, String)> {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
        .map_err(|_| anyhow::anyhow!("failed to generate P-256 device keypair"))?;
    let keypair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
        .map_err(|_| anyhow::anyhow!("failed to parse generated P-256 device keypair"))?;
    let pub_bytes = keypair.public_key().as_ref();
    let pubkey_sec1_b64 = B64.encode(pub_bytes);
    let digest = Sha256::digest(pub_bytes);
    let device_id = format!("dev_{}", &hex::encode(digest)[..16]);
    let device_name = name_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| {
            std::env::var("HOSTNAME")
                .or_else(|_| std::env::var("COMPUTERNAME"))
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH));
    Ok((device_id, device_name, pubkey_sec1_b64))
}

fn http_agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(HTTP_TIMEOUT)
        .timeout_read(HTTP_TIMEOUT)
        .timeout_write(HTTP_TIMEOUT)
        .build()
}

fn parse_error_code(body: &str) -> (String, Option<String>) {
    if let Ok(parsed) = serde_json::from_str::<TeamErrorBody>(body) {
        (parsed.error, parsed.message)
    } else {
        ("http_error".to_string(), Some(body.trim().to_string()).filter(|s| !s.is_empty()))
    }
}

async fn remove_bundle_best_effort(runtime_dir: &Path, org_id: &str, bundle_id: Option<&str>) {
    let Some(bid) = bundle_id.filter(|s| !s.trim().is_empty()) else {
        return;
    };
    if let Ok(kernel) = AegisRuntimeKernel::new(runtime_dir).await {
        let _ = kernel.mcp_bundles.remove_bundle(org_id, bid, false).await;
    }
}

pub(crate) async fn join_team(
    runtime_dir: &Path,
    workspace: &Path,
    invite_token: &str,
    gateway: &str,
    device_name: Option<&str>,
    sync_clients: bool,
) -> anyhow::Result<TeamBindingState> {
    let clean_invite = invite_token.trim().to_string();
    if clean_invite.is_empty() {
        bail!("invite token cannot be empty");
    }
    let (normalized_gw, _is_loopback) = validate_gateway_url(gateway)?;
    let (device_id, resolved_name, pubkey_sec1_b64) = generate_device_identity(device_name)?;
    let req = TeamJoinRequest {
        invite_token: clean_invite,
        device_id: device_id.clone(),
        device_name: resolved_name.clone(),
        platform: format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
        pubkey_sec1_b64: pubkey_sec1_b64.clone(),
    };
    let url = format!("{normalized_gw}/v1/team/join");
    let resp: TeamJoinResponse = tokio::task::spawn_blocking(move || {
        let agent = http_agent();
        match agent.post(&url).send_json(serde_json::to_value(&req)?) {
            Ok(r) => r
                .into_json::<TeamJoinResponse>()
                .context("decoding /v1/team/join response JSON"),
            Err(ureq::Error::Status(code, r)) => {
                let body = r.into_string().unwrap_or_default();
                let (err_code, msg) = parse_error_code(&body);
                bail!(
                    "team join failed (HTTP {code}, {err_code}): {}",
                    msg.unwrap_or_else(|| "request rejected".to_string())
                );
            }
            Err(ureq::Error::Transport(t)) => bail!("team join transport error: {t}"),
        }
    })
    .await??;

    let (resp_gw, _) = validate_gateway_url(&resp.gateway_base_url)
        .unwrap_or_else(|_| (normalized_gw.clone(), false));
    let initial = TeamBindingState {
        gateway_base_url: resp_gw,
        org_id: resp.org_id,
        team_name: resp.team_name,
        member_id: resp.member_id,
        member_token: resp.member_token,
        device_id,
        device_name: resolved_name,
        pubkey_sec1_b64,
        // Start at 0 so the immediate sync pulls the full bundle & guardrails.
        sync_rev: 0,
        last_synced_at_ms: 0,
        synced_bundle_id: None,
        guardrails: TeamGuardrails::default(),
        llm_providers: Vec::new(),
        budget_summary: None,
    };
    save_team_binding(runtime_dir, &initial)?;
    let outcome = sync_team_binding(runtime_dir, workspace, sync_clients).await?;
    Ok(match outcome {
        TeamSyncOutcome::Updated(s) | TeamSyncOutcome::UpToDate(s) => s,
    })
}

enum RawSyncHttpResult {
    NotModified,
    Unauthorized(String, Option<String>),
    Ok(Box<TeamSyncResponse>),
}

pub(crate) async fn sync_team_binding(
    runtime_dir: &Path,
    workspace: &Path,
    sync_clients: bool,
) -> anyhow::Result<TeamSyncOutcome> {
    let mut state = load_team_binding(runtime_dir)
        .context("not connected to an Aegis Team; run `aegis-os team join <invite_token>` first")?;
    let (normalized_gw, is_loopback) = validate_gateway_url(&state.gateway_base_url)?;
    let url = format!("{normalized_gw}/v1/team/sync?rev={}", state.sync_rev);
    let bearer = format!("Bearer {}", state.member_token);
    let device_id = state.device_id.clone();

    let raw = tokio::task::spawn_blocking(move || {
        let agent = http_agent();
        match agent
            .get(&url)
            .set("Authorization", &bearer)
            .set("X-Aegis-Device-Id", &device_id)
            .call()
        {
            Ok(r) if r.status() == 304 => Ok(RawSyncHttpResult::NotModified),
            Ok(r) => {
                let parsed = r
                    .into_json::<TeamSyncResponse>()
                    .context("decoding /v1/team/sync response JSON")?;
                Ok(RawSyncHttpResult::Ok(Box::new(parsed)))
            }
            Err(ureq::Error::Status(304, _)) => Ok(RawSyncHttpResult::NotModified),
            Err(ureq::Error::Status(401, r)) => {
                let body = r.into_string().unwrap_or_default();
                let (err_code, msg) = parse_error_code(&body);
                Ok(RawSyncHttpResult::Unauthorized(err_code, msg))
            }
            Err(ureq::Error::Status(code, r)) => {
                let body = r.into_string().unwrap_or_default();
                let (err_code, msg) = parse_error_code(&body);
                bail!(
                    "team sync failed (HTTP {code}, {err_code}): {}",
                    msg.unwrap_or_else(|| "request rejected".to_string())
                );
            }
            Err(ureq::Error::Transport(t)) => bail!("team sync transport error: {t}"),
        }
    })
    .await??;

    match raw {
        RawSyncHttpResult::NotModified => {
            state.last_synced_at_ms = Utc::now().timestamp_millis();
            save_team_binding(runtime_dir, &state)?;
            Ok(TeamSyncOutcome::UpToDate(state))
        }
        RawSyncHttpResult::Unauthorized(err_code, msg) => {
            remove_bundle_best_effort(
                runtime_dir,
                &state.org_id,
                state.synced_bundle_id.as_deref(),
            )
            .await;
            let _ = clear_team_binding(runtime_dir);
            let detail = msg
                .map(|m| format!(" ({m})"))
                .unwrap_or_default();
            bail!(
                "team membership revoked or token invalid ({err_code}){detail}; local team cache cleared. Run `aegis-os team join <invite>` to reconnect."
            );
        }
        RawSyncHttpResult::Ok(resp) => {
            state.sync_rev = resp.rev;
            state.guardrails = resp.guardrails;
            state.llm_providers = resp.llm_providers;
            state.budget_summary = resp.budget_summary;
            state.last_synced_at_ms = Utc::now().timestamp_millis();

            if let Some(mut manifest) = resp.mcp_bundle.filter(|b| !b.servers.is_empty()) {
                for srv in &mut manifest.servers {
                    srv.headers.insert(
                        "Authorization".to_string(),
                        format!("Bearer {}", state.member_token),
                    );
                }
                let bpath = bundle_path(runtime_dir);
                let bytes = serde_json::to_vec_pretty(&manifest)?;
                write_private_file_0600(&bpath, &bytes)?;
                let kernel = AegisRuntimeKernel::new(runtime_dir).await?;
                let record = kernel
                    .mcp_bundles
                    .install_bundle(
                        &state.org_id,
                        &bpath.to_string_lossy(),
                        BundleInstallOptions {
                            sync_clients,
                            sync_skills: false,
                            workspace_dir: Some(workspace.to_path_buf()),
                            allow_local_http: is_loopback,
                            clamp_untrusted_policy: false,
                            ..Default::default()
                        },
                    )
                    .await
                    .context("installing synced team MCP bundle")?;
                state.synced_bundle_id = Some(record.bundle_id);
            } else if let Some(prev_bid) = state.synced_bundle_id.take() {
                remove_bundle_best_effort(runtime_dir, &state.org_id, Some(&prev_bid)).await;
                let _ = std::fs::remove_file(bundle_path(runtime_dir));
            }

            save_team_binding(runtime_dir, &state)?;
            Ok(TeamSyncOutcome::Updated(state))
        }
    }
}

pub(crate) async fn leave_team(runtime_dir: &Path) -> anyhow::Result<Option<String>> {
    let Some(state) = load_team_binding(runtime_dir) else {
        return Ok(None);
    };
    let team_name = state.team_name.clone();
    if let Ok((normalized_gw, _)) = validate_gateway_url(&state.gateway_base_url) {
        let url = format!("{normalized_gw}/v1/team/leave");
        let bearer = format!("Bearer {}", state.member_token);
        let device_id = state.device_id.clone();
        let _ = tokio::task::spawn_blocking(move || {
            let agent = http_agent();
            let _ = agent
                .post(&url)
                .set("Authorization", &bearer)
                .set("X-Aegis-Device-Id", &device_id)
                .call();
        })
        .await;
    }
    remove_bundle_best_effort(
        runtime_dir,
        &state.org_id,
        state.synced_bundle_id.as_deref(),
    )
    .await;
    clear_team_binding(runtime_dir)?;
    Ok(Some(team_name))
}

#[allow(dead_code)]
pub(crate) async fn post_audit_batch(
    state: &TeamBindingState,
    events: Vec<TeamAuditEvent>,
) -> anyhow::Result<usize> {
    if events.is_empty() {
        return Ok(0);
    }
    let (normalized_gw, _) = validate_gateway_url(&state.gateway_base_url)?;
    let url = format!("{normalized_gw}/v1/team/audit/batch");
    let bearer = format!("Bearer {}", state.member_token);
    let device_id = state.device_id.clone();
    let payload = TeamAuditBatchRequest { events };
    tokio::task::spawn_blocking(move || {
        let agent = http_agent();
        match agent
            .post(&url)
            .set("Authorization", &bearer)
            .set("X-Aegis-Device-Id", &device_id)
            .send_json(serde_json::to_value(&payload)?)
        {
            Ok(r) => {
                let parsed = r
                    .into_json::<TeamAuditBatchResponse>()
                    .context("decoding /v1/team/audit/batch response JSON")?;
                Ok(parsed.accepted)
            }
            Err(ureq::Error::Status(code, r)) => {
                let body = r.into_string().unwrap_or_default();
                let (err_code, msg) = parse_error_code(&body);
                bail!(
                    "team audit upload failed (HTTP {code}, {err_code}): {}",
                    msg.unwrap_or_else(|| "request rejected".to_string())
                );
            }
            Err(ureq::Error::Transport(t)) => bail!("team audit upload transport error: {t}"),
        }
    })
    .await?
}

/// Launcher preflight hook: returns `Ok(None)` immediately when no team is bound.
///
/// On `401 member_revoked` / `invalid_token`, fails closed and propagates the error.
/// On transient gateway transport errors, warns and enforces cached team policy.
pub(crate) async fn preflight_team_for_run(
    runtime_dir: &Path,
    workspace: &Path,
    enforcement: &str,
) -> anyhow::Result<Option<TeamBindingState>> {
    let Some(cached) = load_team_binding(runtime_dir) else {
        return Ok(None);
    };
    let effective = match sync_team_binding(runtime_dir, workspace, true).await {
        Ok(outcome) => outcome.state().clone(),
        Err(err) => {
            let msg = err.to_string();
            if msg.contains("revoked") || msg.contains("invalid_token") {
                return Err(err);
            }
            eprintln!("aos run: team gateway unreachable ({msg}); enforcing cached team policy");
            cached
        }
    };
    if enforcement == "unsandboxed" && effective.guardrails.forbid_unsandboxed {
        bail!(
            "aos run: --unsandboxed is forbidden by team policy ('{}')",
            effective.team_name
        );
    }
    Ok(Some(effective))
}

pub(crate) fn team_allowed_egress_domains(state: &TeamBindingState) -> Vec<String> {
    let mut out = Vec::<String>::new();
    let mut push_unique = |raw: String| {
        let clean = raw.trim().to_ascii_lowercase();
        if !clean.is_empty() && !out.iter().any(|d| d.eq_ignore_ascii_case(&clean)) {
            out.push(clean);
        }
    };
    if let Some(host) = extract_host_from_url(&state.gateway_base_url) {
        push_unique(host);
    }
    for provider in &state.llm_providers {
        if let Some(host) = extract_host_from_url(&provider.base_url) {
            push_unique(host);
        }
    }
    for domain in &state.guardrails.allowed_egress_domains {
        push_unique(domain.clone());
    }
    out
}

/// Overrides LLM API base URLs and strips host real API keys for team-managed providers,
/// replacing them with the revocable `atm_live_*` member token.
pub(crate) fn apply_team_gateway_envs(
    envs: &mut Vec<(String, String)>,
    team: Option<&TeamBindingState>,
) {
    let Some(tb) = team else {
        return;
    };
    for p in &tb.llm_providers {
        match p.provider.trim().to_ascii_lowercase().as_str() {
            "anthropic" => {
                envs.retain(|(k, _)| {
                    !matches!(
                        k.as_str(),
                        "ANTHROPIC_BASE_URL"
                            | "ANTHROPIC_API_KEY"
                            | "ANTHROPIC_AUTH_TOKEN"
                            | "CLAUDE_CODE_OAUTH_TOKEN"
                    )
                });
                envs.push(("ANTHROPIC_BASE_URL".to_string(), p.base_url.clone()));
                envs.push(("ANTHROPIC_API_KEY".to_string(), tb.member_token.clone()));
            }
            "openai" => {
                envs.retain(|(k, _)| {
                    !matches!(
                        k.as_str(),
                        "OPENAI_BASE_URL" | "OPENAI_API_BASE" | "OPENAI_API_KEY"
                    )
                });
                envs.push(("OPENAI_BASE_URL".to_string(), p.base_url.clone()));
                envs.push(("OPENAI_API_BASE".to_string(), p.base_url.clone()));
                envs.push(("OPENAI_API_KEY".to_string(), tb.member_token.clone()));
            }
            "gemini" => {
                envs.retain(|(k, _)| {
                    !matches!(
                        k.as_str(),
                        "GOOGLE_GEMINI_BASE_URL" | "GEMINI_BASE_URL" | "GEMINI_API_KEY"
                    )
                });
                envs.push(("GOOGLE_GEMINI_BASE_URL".to_string(), p.base_url.clone()));
                envs.push(("GEMINI_BASE_URL".to_string(), p.base_url.clone()));
                envs.push(("GEMINI_API_KEY".to_string(), tb.member_token.clone()));
            }
            "openrouter" => {
                envs.retain(|(k, _)| {
                    !matches!(k.as_str(), "OPENROUTER_BASE_URL" | "OPENROUTER_API_KEY")
                });
                envs.push(("OPENROUTER_BASE_URL".to_string(), p.base_url.clone()));
                envs.push(("OPENROUTER_API_KEY".to_string(), tb.member_token.clone()));
            }
            _ => {}
        }
    }
    envs.retain(|(k, _)| !matches!(k.as_str(), "AOS_TEAM_ORG_ID" | "AOS_TEAM_NAME"));
    envs.push(("AOS_TEAM_ORG_ID".to_string(), tb.org_id.clone()));
    envs.push(("AOS_TEAM_NAME".to_string(), tb.team_name.clone()));
}

fn redacted_status_json(state: &TeamBindingState) -> serde_json::Value {
    serde_json::json!({
        "joined": true,
        "org_id": state.org_id,
        "team_name": state.team_name,
        "member_id": state.member_id,
        "device_id": state.device_id,
        "device_name": state.device_name,
        "gateway_base_url": state.gateway_base_url,
        "sync_rev": state.sync_rev,
        "last_synced_at_ms": state.last_synced_at_ms,
        "synced_bundle_id": state.synced_bundle_id,
        "llm_provider_count": state.llm_providers.len(),
        "llm_providers": state.llm_providers,
        "guardrails": state.guardrails,
        "budget_summary": state.budget_summary,
    })
}

fn print_status_human(state: &TeamBindingState) {
    println!("Team       : {} ({})", state.team_name, state.org_id);
    println!("Gateway    : {}", state.gateway_base_url);
    println!("Device     : {} ({})", state.device_name, state.device_id);
    println!("Sync rev   : {}", state.sync_rev);
    println!(
        "LLM routes : {} ({})",
        state.llm_providers.len(),
        if state.llm_providers.is_empty() {
            "none".to_string()
        } else {
            state
                .llm_providers
                .iter()
                .map(|p| p.provider.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        }
    );
    println!(
        "MCP bundle : {}",
        state.synced_bundle_id.as_deref().unwrap_or("none")
    );
    println!(
        "Guardrails : lock_sensitive_paths={}, forbid_unsandboxed={}, high_risk_mcp={}",
        state.guardrails.lock_sensitive_paths,
        state.guardrails.forbid_unsandboxed,
        if state.guardrails.high_risk_mcp_action.is_empty() {
            "default"
        } else {
            &state.guardrails.high_risk_mcp_action
        }
    );
    if let Some(ref b) = state.budget_summary {
        println!(
            "Budget     : member ${:.2}/${:.2} | team ${:.2}/${:.2}",
            b.member_used_usd, b.member_limit_usd, b.team_used_usd, b.team_limit_usd
        );
    }
}

pub(crate) async fn handle_team_command(
    action: TeamAction,
    workspace: &Path,
    runtime_dir: &Path,
) -> anyhow::Result<()> {
    match action {
        TeamAction::Join {
            invite_token,
            gateway,
            name,
            json,
        } => {
            let state =
                join_team(runtime_dir, workspace, &invite_token, &gateway, name.as_deref(), true)
                    .await?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&redacted_status_json(&state))?
                );
            } else {
                println!("Joined Aegis Team '{}'", state.team_name);
                print_status_human(&state);
            }
        }
        TeamAction::Sync { json } => {
            let outcome = sync_team_binding(runtime_dir, workspace, true).await?;
            let state = outcome.state();
            if json {
                let mut val = redacted_status_json(state);
                val["updated"] = serde_json::json!(outcome.updated());
                println!("{}", serde_json::to_string_pretty(&val)?);
            } else if outcome.updated() {
                println!("Synced team '{}' to rev {}", state.team_name, state.sync_rev);
                print_status_human(state);
            } else {
                println!(
                    "Team '{}' is up to date (rev {})",
                    state.team_name, state.sync_rev
                );
            }
        }
        TeamAction::Status { json } => match load_team_binding(runtime_dir) {
            Some(state) => {
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&redacted_status_json(&state))?
                    );
                } else {
                    print_status_human(&state);
                }
            }
            None => {
                if json {
                    println!("{}", serde_json::to_string_pretty(&serde_json::json!({ "joined": false }))?);
                } else {
                    println!(
                        "Not connected to an Aegis Team (running in 100% local open-source mode)."
                    );
                    println!("Join a team with: aegis-os team join <invite_token>");
                }
            }
        },
        TeamAction::Leave { json } => {
            let left = leave_team(runtime_dir).await?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "status": if left.is_some() { "left" } else { "not_joined" },
                        "team_name": left,
                    }))?
                );
            } else if let Some(name) = left {
                println!("Left Aegis Team '{name}' and removed local team config.");
            } else {
                println!("Not connected to any Aegis Team.");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::{Query, State};
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;
    use tempfile::tempdir;

    #[derive(Clone)]
    struct MockGatewayState {
        gateway_url: String,
        revoked: Arc<AtomicBool>,
        join_calls: Arc<AtomicUsize>,
        sync_calls: Arc<AtomicUsize>,
        audit_calls: Arc<AtomicUsize>,
        leave_calls: Arc<AtomicUsize>,
    }

    async fn mock_join(
        State(st): State<MockGatewayState>,
        Json(req): Json<TeamJoinRequest>,
    ) -> (StatusCode, Json<serde_json::Value>) {
        st.join_calls.fetch_add(1, Ordering::SeqCst);
        if req.invite_token != "ati_live_valid" {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({
                    "error": "invalid_invite",
                    "message": "bad invite token"
                })),
            );
        }
        (
            StatusCode::OK,
            Json(serde_json::json!({
                "org_id": "org_acme",
                "team_name": "Acme Engineering",
                "member_id": "mem_01",
                "member_token": "atm_live_secret_member_token",
                "gateway_base_url": st.gateway_url,
                "sync_rev": 12
            })),
        )
    }

    async fn mock_sync(
        State(st): State<MockGatewayState>,
        headers: HeaderMap,
        Query(params): Query<HashMap<String, String>>,
    ) -> (StatusCode, Json<serde_json::Value>) {
        st.sync_calls.fetch_add(1, Ordering::SeqCst);
        let auth = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if st.revoked.load(Ordering::SeqCst) || auth != "Bearer atm_live_secret_member_token" {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({
                    "error": "member_revoked",
                    "message": "revoked by admin"
                })),
            );
        }
        let client_rev: u64 = params
            .get("rev")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        if client_rev >= 12 {
            return (StatusCode::NOT_MODIFIED, Json(serde_json::json!({})));
        }
        (
            StatusCode::OK,
            Json(serde_json::json!({
                "rev": 12,
                "guardrails": {
                    "lock_sensitive_paths": true,
                    "forbid_unsandboxed": true,
                    "allowed_egress_domains": ["api.github.com"],
                    "high_risk_mcp_action": "block"
                },
                "llm_providers": [
                    {
                        "provider": "anthropic",
                        "base_url": format!("{}/v1/llm/anthropic", st.gateway_url),
                        "models": ["claude-sonnet-4-5"]
                    },
                    {
                        "provider": "openai",
                        "base_url": format!("{}/v1/llm/openai", st.gateway_url),
                        "models": ["gpt-5"]
                    }
                ],
                "mcp_bundle": {
                    "schema": "aegis-mcp-bundle/v1",
                    "bundle_id": "team-acme-default",
                    "name": "Acme Team MCPs",
                    "version": "12",
                    "servers": [
                        {
                            "server_id": "linear",
                            "url": format!("{}/v1/mcp/linear", st.gateway_url),
                            "description": "Team Linear MCP",
                            "trust_level": "trusted_internal",
                            "dlp_mode": "pseudonymize",
                            "strip_prompt_injection": true
                        }
                    ],
                    "skills": []
                },
                "budget_summary": {
                    "member_used_usd": 12.5,
                    "member_limit_usd": 100.0,
                    "team_used_usd": 45.0,
                    "team_limit_usd": 500.0,
                    "reset_at_ms": 1798761600000i64
                }
            })),
        )
    }

    async fn mock_audit(
        State(st): State<MockGatewayState>,
        headers: HeaderMap,
        Json(req): Json<TeamAuditBatchRequest>,
    ) -> (StatusCode, Json<serde_json::Value>) {
        st.audit_calls.fetch_add(1, Ordering::SeqCst);
        let auth = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if st.revoked.load(Ordering::SeqCst) || auth != "Bearer atm_live_secret_member_token" {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "error": "member_revoked" })),
            );
        }
        (
            StatusCode::OK,
            Json(serde_json::json!({ "accepted": req.events.len() })),
        )
    }

    async fn mock_leave(State(st): State<MockGatewayState>) -> (StatusCode, Json<serde_json::Value>) {
        st.leave_calls.fetch_add(1, Ordering::SeqCst);
        (StatusCode::OK, Json(serde_json::json!({ "status": "left" })))
    }

    async fn spawn_mock_gateway() -> (MockGatewayState, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock team gateway");
        let addr = listener.local_addr().expect("mock gateway addr");
        let state = MockGatewayState {
            gateway_url: format!("http://{addr}"),
            revoked: Arc::new(AtomicBool::new(false)),
            join_calls: Arc::new(AtomicUsize::new(0)),
            sync_calls: Arc::new(AtomicUsize::new(0)),
            audit_calls: Arc::new(AtomicUsize::new(0)),
            leave_calls: Arc::new(AtomicUsize::new(0)),
        };
        let app = Router::new()
            .route("/v1/team/join", post(mock_join))
            .route("/v1/team/sync", get(mock_sync))
            .route("/v1/team/audit/batch", post(mock_audit))
            .route("/v1/team/leave", post(mock_leave))
            .with_state(state.clone());
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (state, handle)
    }

    #[test]
    fn validate_gateway_url_enforces_https_except_loopback() {
        assert!(validate_gateway_url("https://team.heurion.org/").is_ok());
        let (norm, is_loopback) = validate_gateway_url("https://team.heurion.org/").unwrap();
        assert_eq!(norm, "https://team.heurion.org");
        assert!(!is_loopback);

        let (local, is_loopback) = validate_gateway_url("http://127.0.0.1:8080/").unwrap();
        assert_eq!(local, "http://127.0.0.1:8080");
        assert!(is_loopback);

        assert!(validate_gateway_url("http://localhost:3000").unwrap().1);
        assert!(validate_gateway_url("http://[::1]:3000").unwrap().1);
        assert!(validate_gateway_url("http://example.com").is_err());
        assert!(validate_gateway_url("ftp://team.heurion.org").is_err());
    }

    #[tokio::test]
    async fn team_client_e2e_lifecycle_and_fail_closed_revocation() {
        let (mock, handle) = spawn_mock_gateway().await;
        let runtime_tmp = tempdir().unwrap();
        let ws_tmp = tempdir().unwrap();

        // 1. Join & initial sync (sync_clients=false so host configs are never touched).
        let joined = join_team(
            runtime_tmp.path(),
            ws_tmp.path(),
            "ati_live_valid",
            &mock.gateway_url,
            Some("test-laptop"),
            false,
        )
        .await
        .expect("join_team succeeds");
        assert_eq!(joined.org_id, "org_acme");
        assert_eq!(joined.sync_rev, 12);
        assert_eq!(joined.synced_bundle_id.as_deref(), Some("team-acme-default"));
        assert_eq!(mock.join_calls.load(Ordering::SeqCst), 1);

        let binding_file = binding_path(runtime_tmp.path());
        assert!(binding_file.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&binding_file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Verify MCP bundle was installed in the isolated runtime kernel.
        let kernel = AegisRuntimeKernel::new(runtime_tmp.path()).await.unwrap();
        assert!(
            kernel
                .mcp_bundles
                .get_bundle("org_acme", "team-acme-default")
                .await
                .is_some(),
            "team MCP bundle should be installed"
        );

        // 2. Second sync returns 304 Not Modified -> UpToDate.
        let second = sync_team_binding(runtime_tmp.path(), ws_tmp.path(), false)
            .await
            .expect("second sync succeeds");
        assert!(matches!(second, TeamSyncOutcome::UpToDate(_)));

        // 3. Unsandboxed run is blocked by team policy.
        let blocked = preflight_team_for_run(runtime_tmp.path(), ws_tmp.path(), "unsandboxed").await;
        assert!(blocked.is_err(), "forbid_unsandboxed must block --unsandboxed");
        assert!(blocked.unwrap_err().to_string().contains("forbidden by team policy"));

        // 4. Env injection strips real host API keys and injects gateway URLs + member token.
        let mut envs = vec![
            ("ANTHROPIC_API_KEY".to_string(), "sk-ant-real-secret".to_string()),
            ("ANTHROPIC_AUTH_TOKEN".to_string(), "real-auth-token".to_string()),
            ("OPENAI_API_KEY".to_string(), "sk-openai-real-secret".to_string()),
        ];
        apply_team_gateway_envs(&mut envs, Some(&joined));
        let env_map: HashMap<String, String> = envs.into_iter().collect();
        assert_eq!(
            env_map.get("ANTHROPIC_BASE_URL").map(String::as_str),
            Some(format!("{}/v1/llm/anthropic", mock.gateway_url).as_str())
        );
        assert_eq!(
            env_map.get("ANTHROPIC_API_KEY").map(String::as_str),
            Some("atm_live_secret_member_token")
        );
        assert!(!env_map.contains_key("ANTHROPIC_AUTH_TOKEN"));
        assert_eq!(
            env_map.get("OPENAI_API_KEY").map(String::as_str),
            Some("atm_live_secret_member_token")
        );
        assert_eq!(env_map.get("AOS_TEAM_ORG_ID").map(String::as_str), Some("org_acme"));

        // 5. Egress domains include gateway host + policy domains.
        let domains = team_allowed_egress_domains(&joined);
        assert!(domains.iter().any(|d| d == "127.0.0.1"));
        assert!(domains.iter().any(|d| d == "api.github.com"));

        // 6. Audit batch upload works.
        let accepted = post_audit_batch(
            &joined,
            vec![TeamAuditEvent {
                event_id: "evt_01".to_string(),
                ts_ms: 1798399200000,
                agent_kind: "claude".to_string(),
                action_kind: "fs_access_denied".to_string(),
                target: "~/.ssh/id_rsa".to_string(),
                verdict: "denied".to_string(),
                reason: "sensitive_path_isolated".to_string(),
                audit_chain_tip_sha256: Some("abc123".to_string()),
            }],
        )
        .await
        .expect("audit batch succeeds");
        assert_eq!(accepted, 1);
        assert_eq!(mock.audit_calls.load(Ordering::SeqCst), 1);

        // 7. Revocation fails closed and wipes local team cache.
        mock.revoked.store(true, Ordering::SeqCst);
        let revoked_err = sync_team_binding(runtime_tmp.path(), ws_tmp.path(), false)
            .await
            .expect_err("revoked token must fail closed");
        assert!(revoked_err.to_string().contains("member_revoked"));
        assert!(!binding_file.exists(), "local team_binding.json must be wiped on 401");

        handle.abort();
    }

    #[tokio::test]
    async fn team_leave_calls_gateway_and_clears_binding() {
        let (mock, handle) = spawn_mock_gateway().await;
        let runtime_tmp = tempdir().unwrap();
        let ws_tmp = tempdir().unwrap();

        let _ = join_team(
            runtime_tmp.path(),
            ws_tmp.path(),
            "ati_live_valid",
            &mock.gateway_url,
            Some("leave-laptop"),
            false,
        )
        .await
        .unwrap();
        assert!(load_team_binding(runtime_tmp.path()).is_some());

        let left = leave_team(runtime_tmp.path()).await.unwrap();
        assert_eq!(left.as_deref(), Some("Acme Engineering"));
        assert_eq!(mock.leave_calls.load(Ordering::SeqCst), 1);
        assert!(load_team_binding(runtime_tmp.path()).is_none());

        handle.abort();
    }
}
