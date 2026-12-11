//! Aegis OS Zero-Trust Egress Gateway & Boundary Secret Injector (`aos-egress`)
//!
//! Ensures Agent sandboxes never hold raw plaintext API keys or credentials.
//! Instead, sandboxes use virtual placeholders (e.g. `$AOS_SECRET_GITHUB`), and
//! the Egress Gateway validates the destination domain against the Organization's
//! allowlist and binds the real secret only at the outbound network boundary.
//!
//! Three outbound modes are supported: opaque HTTPS `CONNECT` tunnels, forward-proxy HTTP
//! requests, and a Base URL reverse proxy for model APIs (`/__aegis/base/...`). The reverse proxy
//! sees method/path/body, applies DLP and boundary secret injection, then re-encrypts to the real
//! provider over TLS while streaming the provider response back to the agent.

pub mod breaker;
pub mod claude_bridge;
pub mod lockfile;
pub mod pricing;
pub mod pseudonym;
pub mod registry;

pub use breaker::{
    BudgetPolicy, CircuitTripReason, EgressGuardEvent, PreFlightReservation, SessionBreakerState,
    SharedBudgetPool, UsageReport, UsageSnapshot,
};
pub use claude_bridge::{
    ClaudeBridgeAuthScheme, ClaudeBridgeConfig, ClaudeBridgeOAuthRefresh, ClaudeBridgeWireProtocol,
};
pub use lockfile::LockfileAllowlist;
pub use pricing::{ModelPricingTable, ModelRate};
pub use pseudonym::{CustomRedactionRule, PseudonymMode, PseudonymSessionTable};
pub use registry::{
    MetadataRewriteMode, ProjectCustomRoute, ProjectRegistriesFile, RegistryFetchRecord,
    RegistryMode, RegistryProxyConfig, RegistryProxyEngine, RegistryRouteSpec,
    RegistryUsageSnapshot, build_registry_proxy_envs, builtin_registry_routes,
    is_allowed_cdn_redirect, stage_readonly_registry_configs,
};

use aos_core::AgentIdentity;
use anyhow::bail;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::io::{
    AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::RwLock;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;

/// Per-agent / per-org intelligent DLP & budget circuit-breaker gateway settings.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DlpGatewayConfig {
    #[serde(default)]
    pub pseudonym_mode: PseudonymMode,
    #[serde(default)]
    pub custom_patterns: Vec<CustomRedactionRule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget: Option<BudgetPolicy>,
}

pub type EgressEventSink = Arc<dyn Fn(EgressGuardEvent) + Send + Sync>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretVaultEntry {
    pub org_id: String,
    pub placeholder: String,
    pub real_secret_value: String,
    /// Strict list of domains where this secret is permitted to be injected (prevents exfiltration!)
    pub allowed_domains: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboundRequestSpec {
    pub target_domain: String,
    pub method: String,
    pub path: String,
    pub headers: HashMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EgressVerdict {
    AllowedAndSanitized {
        injected_headers: HashMap<String, String>,
        /// Path/query after boundary placeholders were replaced (e.g. Gemini `?key=...`).
        injected_path: String,
        secrets_injected: Vec<String>,
    },
    RequiresEscalation {
        domain: String,
        reason: String,
    },
    BlockedSecretExfiltration {
        placeholder: String,
        unauthorized_domain: String,
    },
}

struct SanitizedToolHistoryBody {
    bytes: Vec<u8>,
    labels: Vec<String>,
    redacted_fields: usize,
}

/// Upper bound for buffered request bodies. Model prompts can be much larger than a typical
/// forward-proxy request; keep a bounded buffer for DLP and reject oversized requests instead of
/// silently truncating them.
const MAX_PROXY_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_PROXY_HEADERS: usize = 128;
const MAX_PROXY_HEADER_BYTES: usize = 64 * 1024;
const MAX_CHUNK_TRAILERS: usize = 32;
const MAX_INFLIGHT_PROXY_BODY_BYTES: usize = MAX_PROXY_BODY_BYTES * 4;
const PROXY_BODY_READ_CHUNK_BYTES: usize = 64 * 1024;
const UPSTREAM_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
const UPSTREAM_WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
const UPSTREAM_IDLE_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(180);
const CONNECT_TUNNEL_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

fn header_ci<'a>(headers: &'a HashMap<String, String>, name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn has_header_ci(headers: &HashMap<String, String>, name: &str) -> bool {
    headers.keys().any(|k| k.eq_ignore_ascii_case(name))
}

trait ProxyStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> ProxyStream for T {}

struct ActivityTrackStream<'a, S> {
    inner: &'a mut S,
    start: tokio::time::Instant,
    last_activity_ms: &'a std::sync::atomic::AtomicU64,
}

impl<S: AsyncRead + Unpin> AsyncRead for ActivityTrackStream<'_, S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let res = std::pin::Pin::new(&mut *self.inner).poll_read(cx, buf);
        if matches!(res, std::task::Poll::Ready(Ok(()))) && buf.filled().len() > before {
            let elapsed = self.start.elapsed().as_millis() as u64;
            self.last_activity_ms
                .store(elapsed, std::sync::atomic::Ordering::Relaxed);
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ActivityTrackStream<'_, S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let res = std::pin::Pin::new(&mut *self.inner).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(n)) = res {
            if n > 0 {
                let elapsed = self.start.elapsed().as_millis() as u64;
                self.last_activity_ms
                    .store(elapsed, std::sync::atomic::Ordering::Relaxed);
            }
        }
        res
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

mod dlp;
use dlp::*;
pub use dlp::{
    detect_dlp_patterns, is_forbidden_outbound_ip, redact_dlp_secrets,
    registry_domains_for_ecosystem,
};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SecretScopeRule {
    pub allowed_methods: Vec<String>,
    pub allowed_path_prefixes: Vec<String>,
}

pub struct AegisEgressGateway {
    org_allowed_domains: Arc<RwLock<HashMap<String, HashSet<String>>>>,
    vault: Arc<RwLock<HashMap<String, SecretVaultEntry>>>,
    scopes: Arc<RwLock<HashMap<String, SecretScopeRule>>>,
    upstream_overrides: Arc<RwLock<HashMap<String, (String, bool)>>>,
    dlp_configs: Arc<RwLock<HashMap<String, DlpGatewayConfig>>>,
    pseudonym_tables: Arc<RwLock<HashMap<String, Arc<PseudonymSessionTable>>>>,
    breakers: Arc<RwLock<HashMap<String, Arc<SessionBreakerState>>>>,
    pricing: Arc<RwLock<ModelPricingTable>>,
    event_sink: Arc<RwLock<Option<EgressEventSink>>>,
    local_mcp_broker_endpoint: Arc<RwLock<Option<String>>>,
    registry_engine: Arc<RwLock<Option<Arc<RegistryProxyEngine>>>>,
    claude_bridge: Arc<RwLock<Option<ClaudeBridgeConfig>>>,
    claude_bridge_refresh_lock: Arc<tokio::sync::Mutex<()>>,
    body_budget_sem: Arc<tokio::sync::Semaphore>,
    #[cfg(test)]
    test_idle_read_timeout_ms: Arc<std::sync::atomic::AtomicU64>,
    tls_config: Arc<ClientConfig>,
}

impl Default for AegisEgressGateway {
    fn default() -> Self {
        Self::new()
    }
}

impl AegisEgressGateway {
    pub fn new() -> Self {
        // rustls 0.23 requires a process-level CryptoProvider when `ClientConfig::builder()` is
        // used without an explicit provider. Install the AWS-LC provider once; subsequent calls
        // are harmless and other components may already have installed one.
        let _ = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider()
            .install_default();
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_config = Arc::new(
            ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        Self {
            org_allowed_domains: Arc::new(RwLock::new(HashMap::new())),
            vault: Arc::new(RwLock::new(HashMap::new())),
            scopes: Arc::new(RwLock::new(HashMap::new())),
            upstream_overrides: Arc::new(RwLock::new(HashMap::new())),
            dlp_configs: Arc::new(RwLock::new(HashMap::new())),
            pseudonym_tables: Arc::new(RwLock::new(HashMap::new())),
            breakers: Arc::new(RwLock::new(HashMap::new())),
            pricing: Arc::new(RwLock::new(ModelPricingTable::new())),
            event_sink: Arc::new(RwLock::new(None)),
            local_mcp_broker_endpoint: Arc::new(RwLock::new(None)),
            registry_engine: Arc::new(RwLock::new(None)),
            claude_bridge: Arc::new(RwLock::new(None)),
            claude_bridge_refresh_lock: Arc::new(tokio::sync::Mutex::new(())),
            body_budget_sem: Arc::new(tokio::sync::Semaphore::new(MAX_INFLIGHT_PROXY_BODY_BYTES)),
            #[cfg(test)]
            test_idle_read_timeout_ms: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            tls_config,
        }
    }

    fn upstream_idle_read_timeout(&self) -> std::time::Duration {
        #[cfg(test)]
        {
            let ms = self
                .test_idle_read_timeout_ms
                .load(std::sync::atomic::Ordering::Relaxed);
            if ms > 0 {
                return std::time::Duration::from_millis(ms);
            }
        }
        UPSTREAM_IDLE_READ_TIMEOUT
    }

    #[cfg(test)]
    fn set_test_idle_read_timeout(&self, timeout: std::time::Duration) {
        self.test_idle_read_timeout_ms.store(
            timeout.as_millis().max(1) as u64,
            std::sync::atomic::Ordering::Relaxed,
        );
    }

    /// Attaches or clears the Claude Harness model bridge configuration (`/__aegis/base/claude-bridge/...`).
    pub async fn set_claude_bridge(&self, cfg: Option<ClaudeBridgeConfig>) {
        *self.claude_bridge.write().await = cfg;
    }

    pub async fn claude_bridge(&self) -> Option<ClaudeBridgeConfig> {
        self.claude_bridge.read().await.clone()
    }

    /// Attaches or clears the Plane 3 Zero-MITM Read-Only Registry & Artifact Proxy engine
    /// (`/__aegis/reg/<eco>/...`).
    pub async fn set_registry_engine(&self, engine: Option<Arc<RegistryProxyEngine>>) {
        *self.registry_engine.write().await = engine;
    }

    pub async fn registry_engine(&self) -> Option<Arc<RegistryProxyEngine>> {
        self.registry_engine.read().await.clone()
    }

    /// Binds or clears the local `SessionBroker` control endpoint (`tcp://127.0.0.1:<port>` or Unix
    /// socket path) so confined agents (including `--isolated` MicroVM guests over `AF_VSOCK:18080`
    /// can call `/__aegis/mcp/<server_id>` and `/__aegis/mcp/_kernel` through this gateway.
    pub async fn set_local_mcp_broker_endpoint(&self, endpoint: Option<String>) {
        *self.local_mcp_broker_endpoint.write().await = endpoint;
    }

    /// Configures intelligent DLP pseudonymization and/or budget/loop circuit breaking for a
    /// bound agent identity (with optional shared `SharedBudgetPool` and per-lane `soft_cap_bps`).
    pub async fn set_dlp_config_for_agent(
        &self,
        identity: &AgentIdentity,
        cfg: DlpGatewayConfig,
        shared_pool: Option<Arc<SharedBudgetPool>>,
        soft_cap_bps: Option<u16>,
    ) {
        let fqn = identity.fqn();
        if cfg.pseudonym_mode == PseudonymMode::Pseudonymize {
            let mut tables = self.pseudonym_tables.write().await;
            tables
                .entry(fqn.clone())
                .or_insert_with(|| Arc::new(PseudonymSessionTable::new()));
        }
        if cfg.budget.is_some()
            || shared_pool.is_some()
            || cfg.pseudonym_mode == PseudonymMode::Pseudonymize
        {
            let eff_policy = cfg.budget.clone().unwrap_or(BudgetPolicy {
                max_tokens: None,
                max_cost_micro_usd: None,
                max_requests: None,
                max_identical_loop_streak: 0,
            });
            let mut breakers = self.breakers.write().await;
            if let Some(existing) = breakers.get(&fqn) {
                existing.update_policy(eff_policy, shared_pool, soft_cap_bps);
            } else {
                breakers.insert(
                    fqn.clone(),
                    Arc::new(SessionBreakerState::new(
                        &identity.org_id,
                        &identity.agent_id,
                        eff_policy,
                        shared_pool,
                        soft_cap_bps,
                    )),
                );
            }
        }
        self.dlp_configs.write().await.insert(fqn, cfg);
    }

    pub async fn set_pricing_overrides(&self, rates: HashMap<String, ModelRate>) {
        *self.pricing.write().await = ModelPricingTable::with_overrides(rates);
    }

    pub async fn set_event_sink(&self, sink: EgressEventSink) {
        *self.event_sink.write().await = Some(sink);
    }

    pub async fn get_or_create_pseudonym_table(
        &self,
        identity: &AgentIdentity,
    ) -> Arc<PseudonymSessionTable> {
        let fqn = identity.fqn();
        if let Some(existing) = self.pseudonym_tables.read().await.get(&fqn).cloned() {
            return existing;
        }
        let mut tables = self.pseudonym_tables.write().await;
        tables
            .entry(fqn)
            .or_insert_with(|| Arc::new(PseudonymSessionTable::new()))
            .clone()
    }

    pub async fn usage_snapshot(&self, identity: &AgentIdentity) -> UsageSnapshot {
        let fqn = identity.fqn();
        let (active, replacements) = {
            let tables = self.pseudonym_tables.read().await;
            tables
                .get(&fqn)
                .map(|t| t.snapshot_stats())
                .unwrap_or((0, 0))
        };
        let registry_snap = self.registry_engine().await.map(|e| e.snapshot());
        let breakers = self.breakers.read().await;
        if let Some(b) = breakers.get(&fqn) {
            let mut snap = b.snapshot(active, replacements);
            snap.registry = registry_snap;
            snap
        } else {
            UsageSnapshot {
                pseudonyms_active: active,
                pseudonym_replacements: replacements,
                registry: registry_snap,
                ..UsageSnapshot::default()
            }
        }
    }

    pub async fn extend_agent_budget(
        &self,
        identity: &AgentIdentity,
        add_micro_usd: u64,
        add_tokens: u64,
        add_requests: u32,
    ) -> bool {
        let fqn = identity.fqn();
        let breaker = self.breakers.read().await.get(&fqn).cloned();
        let Some(breaker) = breaker else {
            return false;
        };
        let event = breaker.extend_budget(add_micro_usd, add_tokens, add_requests);
        self.emit_guard_event(event).await;
        true
    }

    async fn emit_guard_event(&self, event: EgressGuardEvent) {
        let sink = self.event_sink.read().await.clone();
        if let Some(cb) = sink {
            cb(event);
        }
    }

    async fn resolve_agent_stage1_handles(
        &self,
        identity: &AgentIdentity,
    ) -> (
        Option<DlpGatewayConfig>,
        Option<Arc<PseudonymSessionTable>>,
        Option<Arc<SessionBreakerState>>,
    ) {
        let fqn = identity.fqn();
        let wildcard = format!("org:{}/*", identity.org_id);
        let wildcard_agent = format!("org:{}/agent:*", identity.org_id);
        let (cfg, matched_wildcard_key) = {
            let cfgs = self.dlp_configs.read().await;
            if let Some(exact) = cfgs.get(&fqn) {
                (Some(exact.clone()), None)
            } else if let Some(wc) = cfgs.get(&wildcard) {
                (Some(wc.clone()), Some(wildcard))
            } else if let Some(wc) = cfgs.get(&wildcard_agent) {
                (Some(wc.clone()), Some(wildcard_agent))
            } else {
                (None, None)
            }
        };
        let mut table = {
            let tables = self.pseudonym_tables.read().await;
            tables.get(&fqn).cloned()
        };
        if table.is_none()
            && matched_wildcard_key.is_some()
            && cfg
                .as_ref()
                .is_some_and(|c| c.pseudonym_mode == PseudonymMode::Pseudonymize)
        {
            let mut tables = self.pseudonym_tables.write().await;
            table = Some(
                tables
                    .entry(fqn.clone())
                    .or_insert_with(|| Arc::new(PseudonymSessionTable::new()))
                    .clone(),
            );
        }
        let mut breaker = {
            let breakers = self.breakers.read().await;
            breakers.get(&fqn).cloned()
        };
        if breaker.is_none() {
            if let Some(ref wc_key) = matched_wildcard_key {
                let wildcard_breaker = {
                    let breakers = self.breakers.read().await;
                    breakers.get(wc_key).cloned()
                };
                let needs_breaker = wildcard_breaker.is_some()
                    || cfg.as_ref().is_some_and(|c| {
                        c.budget.is_some() || c.pseudonym_mode == PseudonymMode::Pseudonymize
                    });
                if needs_breaker {
                    let (shared_pool, soft_cap_bps) = wildcard_breaker
                        .as_ref()
                        .map(|b| b.shared_pool_and_cap())
                        .unwrap_or((None, None));
                    let eff_policy = cfg
                        .as_ref()
                        .and_then(|c| c.budget.clone())
                        .unwrap_or(BudgetPolicy {
                            max_tokens: None,
                            max_cost_micro_usd: None,
                            max_requests: None,
                            max_identical_loop_streak: 0,
                        });
                    let mut breakers = self.breakers.write().await;
                    breaker = Some(
                        breakers
                            .entry(fqn)
                            .or_insert_with(|| {
                                Arc::new(SessionBreakerState::new(
                                    &identity.org_id,
                                    &identity.agent_id,
                                    eff_policy,
                                    shared_pool,
                                    soft_cap_bps,
                                ))
                            })
                            .clone(),
                    );
                }
            }
        }
        (cfg, table, breaker)
    }

    /// Host-controlled upstream override for local integration testing and benchmarking of the
    /// L7 Base URL reverse proxy (`/__aegis/base/...`). Never controllable via client HTTP headers.
    pub async fn set_upstream_override(&self, domain: &str, addr: &str, use_tls: bool) {
        self.upstream_overrides
            .write()
            .await
            .insert(domain.to_string(), (addr.to_string(), use_tls));
    }

    /// Read a host-configured upstream override `(addr, use_tls)` for local integration tests.
    pub async fn upstream_override(&self, domain: &str) -> Option<(String, bool)> {
        self.upstream_overrides.read().await.get(domain).cloned()
    }

    pub async fn allow_domains(&self, org_id: &str, domains: Vec<String>) {
        let mut map = self.org_allowed_domains.write().await;
        let set = map.entry(org_id.to_string()).or_default();
        for d in domains {
            set.insert(d);
        }
    }

    pub async fn register_secret(&self, entry: SecretVaultEntry) {
        let key = format!("{}::{}", entry.org_id, entry.placeholder);
        self.vault.write().await.insert(key, entry);
    }

    pub async fn register_scoped_secret(
        &self,
        entry: SecretVaultEntry,
        allowed_methods: Vec<String>,
        allowed_path_prefixes: Vec<String>,
    ) {
        let key = format!("{}::{}", entry.org_id, entry.placeholder);
        self.vault.write().await.insert(key.clone(), entry);
        self.scopes.write().await.insert(
            key,
            SecretScopeRule {
                allowed_methods,
                allowed_path_prefixes,
            },
        );
    }

    pub async fn list_redacted_secrets(&self, org_id: &str) -> Vec<serde_json::Value> {
        let vault = self.vault.read().await;
        let scopes = self.scopes.read().await;
        let prefix = format!("{}::", org_id);
        let mut out = Vec::new();
        for (k, entry) in vault.iter() {
            if !k.starts_with(&prefix) {
                continue;
            }
            let scope = scopes.get(k).cloned().unwrap_or_default();
            let redacted = if entry.real_secret_value.chars().count() > 6 {
                // Char-based: a byte slice would panic inside a multi-byte character.
                let head: String = entry.real_secret_value.chars().take(4).collect();
                format!("{}****", head)
            } else {
                "****".to_string()
            };
            out.push(json!({
                "org_id": entry.org_id,
                "placeholder": entry.placeholder,
                "value_redacted": redacted,
                "allowed_domains": entry.allowed_domains,
                "allowed_methods": scope.allowed_methods,
                "allowed_path_prefixes": scope.allowed_path_prefixes,
            }));
        }
        out
    }

    /// Normalizes an HTTP request target (`origin-form` `/repos/acme/pulls` or proxy `absolute-form`
    /// `http://api.github.com/repos/acme/pulls?page=1`) into a canonical URL path starting with `/`,
    /// resolving `.` and `..` traversal segments (including percent-encoded `%2e` / `%2f`).
    pub fn normalize_request_path(raw_target: &str) -> String {
        let mut s = raw_target.trim();
        if let Some(rest) = s
            .strip_prefix("http://")
            .or_else(|| s.strip_prefix("https://"))
        {
            s = match rest.find('/') {
                Some(idx) => &rest[idx..],
                None => "/",
            };
        }
        if let Some(q) = s.find(['?', '#']) {
            s = &s[..q];
        }
        // Decode percent-encoded dots and slashes (`%2e`, `%2f`) to prevent traversal bypasses.
        let decoded = s
            .replace("%2e", ".")
            .replace("%2E", ".")
            .replace("%2f", "/")
            .replace("%2F", "/");
        let trailing_slash = decoded.len() > 1 && decoded.ends_with('/');
        let mut segments: Vec<&str> = Vec::new();
        for seg in decoded.split('/') {
            match seg {
                "" | "." => {}
                ".." => {
                    segments.pop();
                }
                other => segments.push(other),
            }
        }
        if segments.is_empty() {
            "/".to_string()
        } else {
            let mut out = format!("/{}", segments.join("/"));
            if trailing_slash {
                out.push('/');
            }
            out
        }
    }

    pub(crate) fn path_matches_prefix(normalized_path: &str, prefix: &str) -> bool {
        if prefix.is_empty() || prefix == "/" {
            return normalized_path.starts_with('/');
        }
        if prefix.ends_with('/') {
            return normalized_path.starts_with(prefix);
        }
        normalized_path == prefix
            || normalized_path
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/'))
    }

    /// Scans outbound URL query strings and HTTP request bodies for credential exfiltration:
    /// 1. Raw `$AOS_SECRET_*` placeholders or registered vault secret values leaked into query/body.
    /// 2. High-confidence secret/key signatures (PEM private keys, AWS `AKIA*`/`ASIA*` keys,
    ///    GitHub `ghp_*`/`github_pat_*` tokens, API `sk-*`/`sk_live_*`/`AIzaSy*` keys, Slack
    ///    `xoxb-*`/`xoxp-*` tokens, `hf_*`, `pypi-*`).
    pub fn inspect_payload_dlp(
        text: &str,
        entries: &[(&String, &SecretVaultEntry)],
        org_id: &str,
    ) -> Option<String> {
        if text.is_empty() {
            return None;
        }
        let check_raw_or_decoded = |candidate: &str| -> Option<String> {
            if has_bound_secret_placeholder(candidate).is_some() {
                return Some("$AOS_SECRET_* (outbound DLP)".to_string());
            }
            let org_prefix = format!("{}::", org_id);
            for &(vault_key, secret_entry) in entries {
                if vault_key.starts_with(&org_prefix)
                    && !secret_entry.real_secret_value.is_empty()
                    && candidate.contains(&secret_entry.real_secret_value)
                {
                    return Some(format!("{} (outbound DLP)", secret_entry.placeholder));
                }
            }
            None
        };
        if let Some(hit) = check_raw_or_decoded(text) {
            return Some(hit);
        }
        if text.contains('%') {
            if let Cow::Owned(decoded) = percent_decode_lossy(text) {
                if let Some(hit) = check_raw_or_decoded(&decoded) {
                    return Some(hit);
                }
            }
        }
        detect_dlp_patterns(text)
            .into_iter()
            .next()
            .map(str::to_string)
    }

    async fn maybe_sanitize_llm_tool_history_body(
        &self,
        org_id: &str,
        req_body: &[u8],
    ) -> Option<SanitizedToolHistoryBody> {
        if req_body.is_empty()
            || aos_core::ablated("secret_binding")
            || aos_core::ablated("secret_vault")
        {
            return None;
        }
        let Ok(body_str) = std::str::from_utf8(req_body) else {
            return None;
        };
        if !body_str.trim_start().starts_with('{') {
            return None;
        }

        let vault_pairs: Vec<(String, String)> = {
            let vault = self.vault.read().await;
            let entries: Vec<(&String, &SecretVaultEntry)> = vault.iter().collect();
            Self::inspect_payload_dlp(body_str, &entries, org_id)?;
            let org_prefix = format!("{org_id}::");
            let mut pairs: Vec<(String, String)> = entries
                .into_iter()
                .filter(|(k, e)| k.starts_with(&org_prefix) && !e.real_secret_value.is_empty())
                .map(|(_, e)| (e.placeholder.clone(), e.real_secret_value.clone()))
                .collect();
            pairs.sort_by_key(|(_, val)| std::cmp::Reverse(val.len()));
            pairs
        };

        let Ok(mut json_val) = serde_json::from_str::<serde_json::Value>(body_str) else {
            return None;
        };
        let vault_refs: Vec<(&str, &str)> = vault_pairs
            .iter()
            .map(|(ph, val)| (ph.as_str(), val.as_str()))
            .collect();
        let (redacted_fields, labels) =
            dlp::sanitize_llm_tool_history_json(&mut json_val, &vault_refs);
        if redacted_fields == 0 {
            return None;
        }
        let bytes = serde_json::to_vec(&json_val).ok()?;
        Some(SanitizedToolHistoryBody {
            bytes,
            labels,
            redacted_fields,
        })
    }

    fn is_standard_auth_header(header_key: &str) -> bool {
        header_key.eq_ignore_ascii_case("authorization")
            || header_key.eq_ignore_ascii_case("x-api-key")
            || header_key.eq_ignore_ascii_case("x-goog-api-key")
    }

    fn is_authorized_provider_auth_dlp_hit(
        target_domain: &str,
        header_key: &str,
        header_val: &str,
        dlp_label: &str,
    ) -> bool {
        // Never exempt placeholders, PEM keys, AWS keys, URL userinfo, or non-LLM tokens.
        if !matches!(
            dlp_label,
            "DLP:AUTH_HEADER_TOKEN" | "DLP:TOKEN_sk-ant" | "DLP:TOKEN_sk-proj"
        ) {
            return false;
        }
        let contains_foreign = |prefixes: &[&str]| prefixes.iter().any(|p| header_val.contains(p));
        let universal_foreign = &[
            "ghp_",
            "gho_",
            "ghu_",
            "ghs_",
            "ghr_",
            "github_pat_",
            "github_oauth_",
            "xoxb-",
            "xoxp-",
            "glpat-",
            "npm_",
            "hf_",
            "pypi-",
            "sk_live_",
            "AIzaSy",
            "AKIA",
            "ASIA",
            "-----BEGIN ",
        ];
        if contains_foreign(universal_foreign) {
            return false;
        }

        if target_domain.eq_ignore_ascii_case("api.anthropic.com") {
            let ok_hdr = header_key.eq_ignore_ascii_case("authorization")
                || header_key.eq_ignore_ascii_case("x-api-key");
            return ok_hdr
                && matches!(dlp_label, "DLP:TOKEN_sk-ant" | "DLP:AUTH_HEADER_TOKEN")
                && !contains_foreign(&["sk-proj-", "sk-live-"]);
        }
        if target_domain.eq_ignore_ascii_case("api.openai.com")
            || target_domain.eq_ignore_ascii_case("chatgpt.com")
        {
            return header_key.eq_ignore_ascii_case("authorization")
                && matches!(dlp_label, "DLP:TOKEN_sk-proj" | "DLP:AUTH_HEADER_TOKEN")
                && !contains_foreign(&["sk-ant-", "sk-live-"]);
        }
        if target_domain.eq_ignore_ascii_case("generativelanguage.googleapis.com")
            || target_domain.eq_ignore_ascii_case("cloudcode-pa.googleapis.com")
        {
            let ok_hdr = header_key.eq_ignore_ascii_case("authorization")
                || header_key.eq_ignore_ascii_case("x-goog-api-key");
            return ok_hdr
                && dlp_label == "DLP:AUTH_HEADER_TOKEN"
                && !contains_foreign(&["sk-ant-", "sk-proj-", "sk-live-"]);
        }
        if matches!(
            target_domain.to_ascii_lowercase().as_str(),
            "api.deepseek.com"
                | "api.mistral.ai"
                | "api.groq.com"
                | "api.x.ai"
                | "openrouter.ai"
        ) {
            return header_key.eq_ignore_ascii_case("authorization")
                && dlp_label == "DLP:AUTH_HEADER_TOKEN"
                && !contains_foreign(&["sk-ant-", "sk-proj-", "sk-live-"]);
        }
        false
    }

    fn decode_dlp_body_text<'a>(
        headers: &HashMap<String, String>,
        raw_body: &'a [u8],
    ) -> Result<Cow<'a, str>, &'static str> {
        if raw_body.is_empty() {
            return Ok(Cow::Borrowed(""));
        }
        let has_gzip_hdr = header_ci(headers, "Content-Encoding")
            .is_some_and(|v| v.to_ascii_lowercase().contains("gzip"));
        let has_gzip_magic = raw_body.starts_with(&[0x1f, 0x8b, 0x08]);
        if has_gzip_hdr {
            let plain = gunzip_bounded(raw_body, MAX_PROXY_BODY_BYTES)?;
            return Ok(Cow::Owned(String::from_utf8_lossy(&plain).into_owned()));
        }
        if has_gzip_magic {
            if let Ok(plain) = gunzip_bounded(raw_body, MAX_PROXY_BODY_BYTES) {
                return Ok(Cow::Owned(String::from_utf8_lossy(&plain).into_owned()));
            }
        }
        Ok(String::from_utf8_lossy(raw_body))
    }

    pub async fn inspect_and_inject(
        &self,
        identity: &AgentIdentity,
        req: &OutboundRequestSpec,
    ) -> anyhow::Result<EgressVerdict> {
        self.inspect_and_inject_with_body(identity, req, None).await
    }

    pub async fn inspect_and_inject_with_body(
        &self,
        identity: &AgentIdentity,
        req: &OutboundRequestSpec,
        body: Option<&str>,
    ) -> anyhow::Result<EgressVerdict> {
        let mut out_headers = req.headers.clone();
        let mut out_path = req.path.clone();
        let mut dlp_path = req.path.clone();
        let mut secrets_injected = Vec::new();
        let vault = self.vault.read().await;
        let scopes = self.scopes.read().await;
        let normalized_path = Self::normalize_request_path(&req.path);
        let org_prefix = format!("{}::", identity.org_id);

        // 1. First inspect headers and URL path/query for `$AOS_SECRET_*` placeholders and enforce
        // per-secret domain + method/path bindings. Path placeholders are replaced at the boundary
        // (Gemini commonly sends `?key=$AOS_SECRET_...`).
        // Sort by descending placeholder length so `$AOS_SECRET_GH_SCOPED` is matched before `$AOS_SECRET_GH`.
        let mut entries: Vec<(&String, &SecretVaultEntry)> = vault.iter().collect();
        entries.sort_by_key(|(_, entry)| std::cmp::Reverse(entry.placeholder.len()));

        for &(vault_key, secret_entry) in &entries {
            if !vault_key.starts_with(&org_prefix)
                || !out_path.contains(&secret_entry.placeholder)
            {
                continue;
            }
            if secret_entry
                .real_secret_value
                .chars()
                .any(|c| matches!(c, '\r' | '\n' | '\0'))
            {
                bail!("Refusing secret injection containing CR/LF/NUL bytes");
            }
            // Only Gemini APIs (`generativelanguage.googleapis.com`) authenticate via `?key=$AOS_SECRET_*`
            // in the query string. On any other domain or query parameter name, a secret placeholder
            // in the URL query/path is treated as outbound exfiltration and left in `dlp_path`.
            let gemini_key_param = format!("key={}", secret_entry.placeholder);
            let is_authorized_query_auth = req
                .target_domain
                .eq_ignore_ascii_case("generativelanguage.googleapis.com")
                && (out_path.contains(&format!("?{gemini_key_param}"))
                    || out_path.contains(&format!("&{gemini_key_param}")));
            if !is_authorized_query_auth {
                continue;
            }
            if !aos_core::ablated("secret_binding") && !aos_core::ablated("secret_vault") {
                if !secret_entry
                    .allowed_domains
                    .iter()
                    .any(|d| d.eq_ignore_ascii_case(&req.target_domain))
                {
                    return Ok(EgressVerdict::BlockedSecretExfiltration {
                        placeholder: secret_entry.placeholder.clone(),
                        unauthorized_domain: req.target_domain.clone(),
                    });
                }
                if let Some(scope) = scopes.get(vault_key) {
                    if !scope.allowed_methods.is_empty()
                        && !scope
                            .allowed_methods
                            .iter()
                            .any(|m| m.eq_ignore_ascii_case(&req.method))
                    {
                        return Ok(EgressVerdict::BlockedSecretExfiltration {
                            placeholder: secret_entry.placeholder.clone(),
                            unauthorized_domain: format!(
                                "{} (disallowed method {})",
                                req.target_domain, req.method
                            ),
                        });
                    }
                    if !scope.allowed_path_prefixes.is_empty()
                        && !scope
                            .allowed_path_prefixes
                            .iter()
                            .any(|p| Self::path_matches_prefix(&normalized_path, p))
                    {
                        return Ok(EgressVerdict::BlockedSecretExfiltration {
                            placeholder: secret_entry.placeholder.clone(),
                            unauthorized_domain: format!(
                                "{} (disallowed path {})",
                                req.target_domain, normalized_path
                            ),
                        });
                    }
                }
            }
            out_path = replace_query_key_param(
                &out_path,
                &secret_entry.placeholder,
                &secret_entry.real_secret_value,
            );
            // Keep the DLP input free of the authorized `key=` query param, preserving all path segments & other params.
            dlp_path = replace_query_key_param(&dlp_path, &secret_entry.placeholder, "");
            secrets_injected.push(secret_entry.placeholder.clone());
        }

        // 1b. Outbound L7 DLP inspection on FULL URL path+query and HTTP request body.
        if !aos_core::ablated("secret_binding") && !aos_core::ablated("secret_vault") {
            if let Some(dlp_hit) =
                Self::inspect_payload_dlp(&dlp_path, &entries, &identity.org_id)
                    .or_else(|| body.and_then(|b| Self::inspect_payload_dlp(b, &entries, &identity.org_id)))
            {
                return Ok(EgressVerdict::BlockedSecretExfiltration {
                    placeholder: dlp_hit,
                    unauthorized_domain: format!(
                        "{} (outbound DLP policy violation on {})",
                        req.target_domain, normalized_path
                    ),
                });
            }
        }

        for (header_key, header_val) in out_headers.iter_mut() {
            if header_key.chars().any(|c| matches!(c, '\r' | '\n' | '\0'))
                || header_val.chars().any(|c| matches!(c, '\r' | '\n' | '\0'))
            {
                bail!("Refusing outbound HTTP header containing CR/LF/NUL bytes");
            }
            let mut header_dlp_shadow = header_val.clone();
            for &(vault_key, secret_entry) in &entries {
                if !vault_key.starts_with(&org_prefix) {
                    continue;
                }
                if header_val.contains(&secret_entry.placeholder) {
                    if secret_entry
                        .real_secret_value
                        .chars()
                        .any(|c| matches!(c, '\r' | '\n' | '\0'))
                    {
                        bail!("Refusing secret injection containing CR/LF/NUL bytes");
                    }
                    if !aos_core::ablated("secret_binding") && !aos_core::ablated("secret_vault") {
                        if !secret_entry
                            .allowed_domains
                            .iter()
                            .any(|d| d.eq_ignore_ascii_case(&req.target_domain))
                        {
                            return Ok(EgressVerdict::BlockedSecretExfiltration {
                                placeholder: secret_entry.placeholder.clone(),
                                unauthorized_domain: req.target_domain.clone(),
                            });
                        }
                        if let Some(scope) = scopes.get(vault_key) {
                            if !scope.allowed_methods.is_empty()
                                && !scope
                                    .allowed_methods
                                    .iter()
                                    .any(|m| m.eq_ignore_ascii_case(&req.method))
                            {
                                return Ok(EgressVerdict::BlockedSecretExfiltration {
                                    placeholder: secret_entry.placeholder.clone(),
                                    unauthorized_domain: format!(
                                        "{} (disallowed method {})",
                                        req.target_domain, req.method
                                    ),
                                });
                            }
                            if !scope.allowed_path_prefixes.is_empty()
                                && !scope
                                    .allowed_path_prefixes
                                    .iter()
                                    .any(|p| Self::path_matches_prefix(&normalized_path, p))
                            {
                                return Ok(EgressVerdict::BlockedSecretExfiltration {
                                    placeholder: secret_entry.placeholder.clone(),
                                    unauthorized_domain: format!(
                                        "{} (disallowed path {})",
                                        req.target_domain, normalized_path
                                    ),
                                });
                            }
                        }
                    }
                    header_dlp_shadow = header_dlp_shadow.replace(&secret_entry.placeholder, "");
                    *header_val = header_val
                        .replace(&secret_entry.placeholder, &secret_entry.real_secret_value);
                    secrets_injected.push(secret_entry.placeholder.clone());
                }
            }
            if !aos_core::ablated("secret_binding") && !aos_core::ablated("secret_vault") {
                if Self::is_standard_auth_header(header_key) {
                    if has_bound_secret_placeholder(&header_dlp_shadow).is_some() {
                        return Ok(EgressVerdict::BlockedSecretExfiltration {
                            placeholder: "$AOS_SECRET_* (outbound DLP)".to_string(),
                            unauthorized_domain: format!(
                                "{} (outbound DLP header violation on {} header '{}')",
                                req.target_domain, normalized_path, header_key
                            ),
                        });
                    }
                    for &(vault_key, secret_entry) in &entries {
                        if vault_key.starts_with(&org_prefix)
                            && !secret_entry.real_secret_value.is_empty()
                            && header_dlp_shadow.contains(&secret_entry.real_secret_value)
                        {
                            let domain_ok = secret_entry
                                .allowed_domains
                                .iter()
                                .any(|d| d.eq_ignore_ascii_case(&req.target_domain));
                            let scope_ok = scopes.get(vault_key).is_none_or(|scope| {
                                let method_ok = scope.allowed_methods.is_empty()
                                    || scope
                                        .allowed_methods
                                        .iter()
                                        .any(|m| m.eq_ignore_ascii_case(&req.method));
                                let path_ok = scope.allowed_path_prefixes.is_empty()
                                    || scope
                                        .allowed_path_prefixes
                                        .iter()
                                        .any(|p| Self::path_matches_prefix(&normalized_path, p));
                                method_ok && path_ok
                            });
                            if domain_ok && scope_ok {
                                header_dlp_shadow = header_dlp_shadow
                                    .replace(&secret_entry.real_secret_value, "");
                            } else {
                                return Ok(EgressVerdict::BlockedSecretExfiltration {
                                    placeholder: format!(
                                        "{} (outbound DLP)",
                                        secret_entry.placeholder
                                    ),
                                    unauthorized_domain: format!(
                                        "{} (outbound DLP header violation on {} header '{}')",
                                        req.target_domain, normalized_path, header_key
                                    ),
                                });
                            }
                        }
                    }
                    for dlp_hit in detect_dlp_patterns(&header_dlp_shadow) {
                        if !Self::is_authorized_provider_auth_dlp_hit(
                            &req.target_domain,
                            header_key,
                            &header_dlp_shadow,
                            dlp_hit,
                        ) {
                            return Ok(EgressVerdict::BlockedSecretExfiltration {
                                placeholder: dlp_hit.to_string(),
                                unauthorized_domain: format!(
                                    "{} (outbound DLP header violation on {} header '{}')",
                                    req.target_domain, normalized_path, header_key
                                ),
                            });
                        }
                    }
                } else if let Some(dlp_hit) =
                    Self::inspect_payload_dlp(&header_dlp_shadow, &entries, &identity.org_id)
                {
                    return Ok(EgressVerdict::BlockedSecretExfiltration {
                        placeholder: dlp_hit,
                        unauthorized_domain: format!(
                            "{} (outbound DLP header violation on {} header '{}')",
                            req.target_domain, normalized_path, header_key
                        ),
                    });
                }
            }
        }

        // Release vault and scopes read locks before awaiting `org_allowed_domains`.
        drop(scopes);
        drop(vault);

        // 2. Next enforce Organization-level outbound domain allowlist
        let is_domain_allowed = {
            let map = self.org_allowed_domains.read().await;
            map.get(&identity.org_id)
                .map(|set| {
                    set.iter().any(|d| d.eq_ignore_ascii_case(&req.target_domain))
                        || set.contains("*")
                })
                .unwrap_or(false)
        };

        if !is_domain_allowed {
            return Ok(EgressVerdict::RequiresEscalation {
                domain: req.target_domain.clone(),
                reason: format!(
                    "Domain '{}' is not in Organization '{}' egress allowlist",
                    req.target_domain, identity.org_id
                ),
            });
        }

        for val in out_headers.values() {
            if val.contains("$AOS_SECRET_") {
                bail!("Unregistered secret placeholder detected in outbound headers");
            }
        }

        Ok(EgressVerdict::AllowedAndSanitized {
            injected_headers: out_headers,
            injected_path: out_path,
            secrets_injected,
        })
    }

    /// Extracts the origin-form path and query string (`/path?query`) from a proxy request target.
    fn extract_origin_path_and_query(raw_target: &str) -> String {
        let s = raw_target.trim();
        if let Some(rest) = s
            .strip_prefix("http://")
            .or_else(|| s.strip_prefix("https://"))
        {
            match rest.find('/') {
                Some(idx) => rest[idx..].to_string(),
                None => "/".to_string(),
            }
        } else if s.starts_with('/') {
            s.to_string()
        } else {
            format!("/{s}")
        }
    }

    /// Extracts `host:port` authority from an `http://host[:port]/...` target or `Host` header.
    /// Client-supplied `X-Aegis-Upstream` headers are ignored in production builds to prevent
    /// domain-fronting secret exfiltration and loopback SSRF.
    fn resolve_upstream_addr(raw_target: &str, headers: &HashMap<String, String>) -> String {
        #[cfg(test)]
        if let Some(up) = header_ci(headers, "X-Aegis-Upstream") {
            let trimmed = up.trim();
            if trimmed.starts_with("127.0.0.1:") || trimmed.starts_with("localhost:") {
                return trimmed.to_string();
            }
        }
        let trimmed_target = raw_target.trim();
        if trimmed_target
            .get(..7)
            .is_some_and(|s| s.eq_ignore_ascii_case("http://"))
        {
            let rest = &trimmed_target[7..];
            let authority = rest.split('/').next().unwrap_or("localhost:80");
            return if authority.contains(':') {
                authority.to_string()
            } else {
                format!("{authority}:80")
            };
        }
        let host = header_ci(headers, "Host")
            .map(|h| h.trim())
            .filter(|h| !h.is_empty())
            .unwrap_or("localhost:80");
        if host.contains(':') {
            host.to_string()
        } else {
            format!("{host}:80")
        }
    }

    /// Base-URL reverse-proxy routes. The agent receives a loopback HTTP base URL; the egress
    /// proxy terminates that plaintext hop, performs L7 DLP / allowlist / secret injection, then
    /// opens a TLS connection to the real provider. `CONNECT` is still used for everything else.
    fn base_url_route(raw_target: &str) -> Option<(&'static str, String)> {
        let origin = Self::extract_origin_path_and_query(raw_target);
        for (prefix, domain) in [
            ("/__aegis/base/anthropic", "api.anthropic.com"),
            ("/__aegis/base/openai", "api.openai.com"),
            ("/__aegis/base/deepseek", "api.deepseek.com"),
            ("/__aegis/base/mistral", "api.mistral.ai"),
            ("/__aegis/base/groq", "api.groq.com"),
            ("/__aegis/base/xai", "api.x.ai"),
            ("/__aegis/base/openrouter", "openrouter.ai"),
            ("/__aegis/base/gemini", "generativelanguage.googleapis.com"),
        ] {
            if origin == prefix || origin.starts_with(&format!("{prefix}/")) {
                let rest = &origin[prefix.len()..];
                let path = if rest.is_empty() {
                    "/".to_string()
                } else if rest.starts_with('/') {
                    rest.to_string()
                } else {
                    format!("/{rest}")
                };
                return Some((domain, path));
            }
        }
        None
    }

    fn local_mcp_broker_route(raw_target: &str) -> Option<String> {
        let origin = Self::extract_origin_path_and_query(raw_target);
        let (path_only, query_suffix) = match origin.split_once('?') {
            Some((p, q)) => {
                if q.chars().any(|c| c.is_control() || c.is_whitespace()) {
                    return None;
                }
                (p, format!("?{q}"))
            }
            None => (origin.as_str(), String::new()),
        };
        let rest = path_only.strip_prefix("/__aegis/mcp/")?;
        let trimmed = rest.strip_suffix('/').unwrap_or(rest);
        if trimmed.is_empty()
            || trimmed.contains("..")
            || trimmed.contains('%')
            || !trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return None;
        }
        if trimmed == "_kernel" {
            Some(format!("/v1/mcp{query_suffix}"))
        } else {
            Some(format!("/v1/mcp-proxy/{trimmed}{query_suffix}"))
        }
    }

    async fn relay_to_local_broker_stream<B>(
        broker_stream: &mut B,
        client_stream: &mut TcpStream,
        method: &str,
        broker_path: &str,
        host_header: &str,
        headers: &HashMap<String, String>,
        req_body: &[u8],
    ) -> anyhow::Result<()>
    where
        B: AsyncRead + AsyncWrite + Unpin,
    {
        if !matches!(
            method,
            "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "HEAD" | "OPTIONS"
        ) {
            bail!("unsupported HTTP method '{method}' for local MCP broker");
        }
        if host_header
            .chars()
            .any(|c| matches!(c, '\r' | '\n' | '\0'))
        {
            bail!("invalid host header for local MCP broker");
        }
        let mut head = format!(
            "{method} {broker_path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n"
        );
        for (k, v) in headers {
            let low = k.to_ascii_lowercase();
            if matches!(
                low.as_str(),
                "host" | "connection" | "content-length" | "transfer-encoding" | "proxy-connection"
            ) {
                continue;
            }
            if k.chars().any(|c| matches!(c, '\r' | '\n' | '\0'))
                || v.chars().any(|c| matches!(c, '\r' | '\n' | '\0'))
            {
                continue;
            }
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head.push_str(&format!("Content-Length: {}\r\n\r\n", req_body.len()));
        tokio::time::timeout(UPSTREAM_WRITE_TIMEOUT, async {
            broker_stream.write_all(head.as_bytes()).await?;
            if !req_body.is_empty() {
                broker_stream.write_all(req_body).await?;
            }
            broker_stream.flush().await
        })
        .await
        .map_err(|_| anyhow::anyhow!("local MCP broker write timed out"))??;
        let _ = tokio::time::timeout(
            UPSTREAM_IDLE_READ_TIMEOUT,
            tokio::io::copy(broker_stream, client_stream),
        )
        .await
        .map_err(|_| anyhow::anyhow!("local MCP broker response timed out"))??;
        let _ = client_stream.flush().await;
        Ok(())
    }

    fn split_host_and_port(authority: &str, default_port: u16) -> (String, u16) {
        let trimmed = authority.trim();
        if let Some(after_open) = trimmed.strip_prefix('[') {
            if let Some((h, after_close)) = after_open.split_once(']') {
                let port = after_close
                    .strip_prefix(':')
                    .and_then(|p| p.parse::<u16>().ok())
                    .unwrap_or(default_port);
                return (h.to_string(), port);
            }
        }
        if let Some((h, ps)) = trimmed.rsplit_once(':') {
            if !h.contains(':') {
                if let Ok(port) = ps.parse::<u16>() {
                    return (h.to_string(), port);
                }
            }
        }
        (trimmed.trim_matches(['[', ']']).to_string(), default_port)
    }

    async fn resolve_upstream_addrs(
        upstream_addr: &str,
        allow_override_local: bool,
    ) -> anyhow::Result<Vec<SocketAddr>> {
        #[cfg(test)]
        if allow_override_local && upstream_addr.contains(',') {
            let mut out = Vec::new();
            for part in upstream_addr.split(',') {
                if let Ok(sa) = part.trim().parse::<SocketAddr>() {
                    out.push(sa);
                }
            }
            if !out.is_empty() {
                return Ok(out);
            }
        }
        let mut addrs: Vec<SocketAddr> = tokio::time::timeout(
            UPSTREAM_CONNECT_TIMEOUT,
            tokio::net::lookup_host(upstream_addr),
        )
        .await
        .map_err(|_| anyhow::anyhow!("DNS lookup timed out for '{upstream_addr}'"))??
        .collect();
        if !allow_override_local {
            addrs.retain(|a| !is_forbidden_outbound_ip(a.ip()));
        }
        if addrs.is_empty() {
            bail!("no permitted public socket addresses resolved for '{upstream_addr}'");
        }
        // Prefer IPv4 before IPv6 so dual-stack hosts with broken IPv6 PMTU or middlebox resets
        // on large TLS records fall through to IPv4 first while retaining IPv6 as fallback.
        addrs.sort_by_key(|a| a.is_ipv6());
        Ok(addrs)
    }

    async fn connect_upstream_tcp(
        upstream_addr: &str,
        allow_override_local: bool,
    ) -> std::io::Result<TcpStream> {
        let lookup_res = tokio::time::timeout(
            UPSTREAM_CONNECT_TIMEOUT,
            tokio::net::lookup_host(upstream_addr),
        )
        .await
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("DNS lookup timed out for {upstream_addr}"),
            )
        })?;
        let addrs: Vec<SocketAddr> = match lookup_res {
            Ok(iter) => {
                let mut v: Vec<SocketAddr> = iter
                    .filter(|a| allow_override_local || !is_forbidden_outbound_ip(a.ip()))
                    .collect();
                if v.is_empty() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!(
                            "all resolved addresses for {upstream_addr} are forbidden loopback/private/link-local IPs"
                        ),
                    ));
                }
                v.sort_by_key(|a| a.is_ipv6());
                v
            }
            Err(err) => return Err(err),
        };
        let mut last_err = None;
        for addr in addrs {
            match tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
                Ok(Ok(tcp)) => {
                    let _ = tcp.set_nodelay(true);
                    return Ok(tcp);
                }
                Ok(Err(err)) => last_err = Some(err),
                Err(_) => {
                    last_err = Some(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!("TCP connect timed out for {addr}"),
                    ));
                }
            }
        }
        Err(last_err.unwrap_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                format!("no addresses resolved for {upstream_addr}"),
            )
        }))
    }

    #[allow(clippy::too_many_arguments)]
    async fn forward_reverse_proxy(
        &self,
        client: &mut TcpStream,
        upstream_addr: &str,
        allow_override_local: bool,
        use_tls: bool,
        server_name: &str,
        domain: &str,
        method: &str,
        path: &str,
        headers: &HashMap<String, String>,
        body: &[u8],
    ) -> anyhow::Result<()> {
        let mut request = format!("{method} {path} HTTP/1.1\r\n");
        for (key, value) in headers {
            let lower = key.to_ascii_lowercase();
            if lower == "host"
                || lower == "connection"
                || lower == "proxy-connection"
                || lower == "content-length"
                || lower == "transfer-encoding"
                || lower.starts_with("x-aegis-")
            {
                continue;
            }
            request.push_str(&format!("{key}: {value}\r\n"));
        }
        request.push_str(&format!("Host: {domain}\r\n"));
        if !body.is_empty() {
            request.push_str(&format!("Content-Length: {}\r\n", body.len()));
        } else if !matches!(method, "GET" | "HEAD") {
            request.push_str("Content-Length: 0\r\n");
        }
        // Keep the response streaming; SSE providers never finish before the last token, and
        // buffering the response would destroy first-token latency.
        request.push_str("Connection: close\r\n\r\n");

        let addrs = Self::resolve_upstream_addrs(upstream_addr, allow_override_local).await?;
        let max_attempts = addrs.len().clamp(1, 2);
        let mut last_err: Option<anyhow::Error> = None;

        for attempt in 0..max_attempts {
            let addr = addrs[attempt % addrs.len()];
            let tcp = match tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
                Ok(Ok(s)) => {
                    let _ = s.set_nodelay(true);
                    s
                }
                Ok(Err(err)) => {
                    last_err = Some(err.into());
                    continue;
                }
                Err(_) => {
                    last_err = Some(anyhow::anyhow!("upstream TCP connect to {addr} timed out"));
                    continue;
                }
            };
            let mut upstream: Box<dyn ProxyStream> = if use_tls {
                let name = ServerName::try_from(server_name.to_string()).map_err(|err| {
                    anyhow::anyhow!("invalid TLS server name '{server_name}': {err}")
                })?;
                let connector = TlsConnector::from(self.tls_config.clone());
                match tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, connector.connect(name, tcp)).await {
                    Ok(Ok(tls)) => Box::new(tls),
                    Ok(Err(err)) => {
                        last_err = Some(err.into());
                        continue;
                    }
                    Err(_) => {
                        last_err = Some(anyhow::anyhow!("upstream TLS handshake to {domain} timed out"));
                        continue;
                    }
                }
            } else {
                Box::new(tcp)
            };

            // If upstream rejects the request headers early (e.g., 401/400/429) and closes its
            // receive side while a large POST body is still being written, `write_all` or `flush`
            // can return `ConnectionReset` / `BrokenPipe` even though the HTTP error response is
            // already buffered and readable on `upstream`. Always attempt to read the response
            // before treating a write error as fatal.
            let write_res: std::io::Result<()> = match tokio::time::timeout(
                UPSTREAM_WRITE_TIMEOUT,
                async {
                    if !body.is_empty() && body.len() <= 256 * 1024 {
                        let mut combined = Vec::with_capacity(request.len() + body.len());
                        combined.extend_from_slice(request.as_bytes());
                        combined.extend_from_slice(body);
                        upstream.write_all(&combined).await?;
                    } else {
                        upstream.write_all(request.as_bytes()).await?;
                        if !body.is_empty() {
                            upstream.write_all(body).await?;
                        }
                    }
                    upstream.flush().await
                },
            )
            .await
            {
                Ok(res) => res,
                Err(_) => Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "upstream write timed out",
                )),
            };

            let mut buf = [0u8; 8192];
            let mut wrote_any = false;
            let mut read_err: Option<std::io::Error> = None;
            let idle_read_timeout = self.upstream_idle_read_timeout();
            loop {
                match tokio::time::timeout(idle_read_timeout, upstream.read(&mut buf)).await {
                    Ok(Ok(0)) => break,
                    Ok(Ok(n)) => {
                        wrote_any = true;
                        if client.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                        let _ = client.flush().await;
                    }
                    Ok(Err(err)) => {
                        // HTTPS upstreams (e.g., Cloudflare / api.anthropic.com) frequently close
                        // the TCP connection at the end of a `Connection: close` response without
                        // sending a TLS `close_notify` alert, which `rustls 0.23` surfaces as
                        // `UnexpectedEof`. Once response headers/bytes have been streamed to the
                        // client, returning `Err` would append `HTTP/1.1 502 Bad Gateway` onto the
                        // tail of the response stream and break chunked/SSE parsers.
                        if wrote_any {
                            break;
                        }
                        read_err = Some(err);
                        break;
                    }
                    Err(_) => {
                        if !wrote_any {
                            read_err = Some(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "upstream read timed out",
                            ));
                        }
                        break;
                    }
                }
            }

            if wrote_any {
                return Ok(());
            }
            if let Some(err) = write_res.err().or(read_err) {
                return Err(err.into());
            }
            return Ok(());
        }

        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("upstream request to {domain} failed")))
    }

    #[allow(clippy::too_many_arguments)]
    async fn forward_l7_model_proxy(
        &self,
        client: &mut TcpStream,
        upstream_addr: &str,
        allow_override_local: bool,
        use_tls: bool,
        server_name: &str,
        domain: &str,
        method: &str,
        path: &str,
        headers: &HashMap<String, String>,
        body: &[u8],
        pseudonym_table: Option<&PseudonymSessionTable>,
    ) -> anyhow::Result<(UsageReport, bool)> {
        let mut request = format!("{method} {path} HTTP/1.1\r\n");
        for (key, value) in headers {
            let lower = key.to_ascii_lowercase();
            if lower == "host"
                || lower == "connection"
                || lower == "proxy-connection"
                || lower == "content-length"
                || lower == "transfer-encoding"
                || lower == "accept-encoding"
                || lower.starts_with("x-aegis-")
            {
                continue;
            }
            request.push_str(&format!("{key}: {value}\r\n"));
        }
        request.push_str(&format!("Host: {domain}\r\n"));
        request.push_str("Accept-Encoding: identity\r\n");
        if !body.is_empty() {
            request.push_str(&format!("Content-Length: {}\r\n", body.len()));
        } else if !matches!(method, "GET" | "HEAD") {
            request.push_str("Content-Length: 0\r\n");
        }
        request.push_str("Connection: close\r\n\r\n");

        let addrs = Self::resolve_upstream_addrs(upstream_addr, allow_override_local).await?;
        let max_attempts = addrs.len().clamp(1, 2);
        let mut last_err: Option<anyhow::Error> = None;

        for attempt in 0..max_attempts {
            let addr = addrs[attempt % addrs.len()];
            let tcp = match tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
                Ok(Ok(s)) => {
                    let _ = s.set_nodelay(true);
                    s
                }
                Ok(Err(err)) => {
                    last_err = Some(err.into());
                    continue;
                }
                Err(_) => {
                    last_err = Some(anyhow::anyhow!("upstream TCP connect to {addr} timed out"));
                    continue;
                }
            };
            let mut upstream: Box<dyn ProxyStream> = if use_tls {
                let name = ServerName::try_from(server_name.to_string()).map_err(|err| {
                    anyhow::anyhow!("invalid TLS server name '{server_name}': {err}")
                })?;
                let connector = TlsConnector::from(self.tls_config.clone());
                match tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, connector.connect(name, tcp)).await {
                    Ok(Ok(tls)) => Box::new(tls),
                    Ok(Err(err)) => {
                        last_err = Some(err.into());
                        continue;
                    }
                    Err(_) => {
                        last_err = Some(anyhow::anyhow!("upstream TLS handshake to {domain} timed out"));
                        continue;
                    }
                }
            } else {
                Box::new(tcp)
            };

            let write_res: std::io::Result<()> = match tokio::time::timeout(
                UPSTREAM_WRITE_TIMEOUT,
                async {
                    if !body.is_empty() && body.len() <= 256 * 1024 {
                        let mut combined = Vec::with_capacity(request.len() + body.len());
                        combined.extend_from_slice(request.as_bytes());
                        combined.extend_from_slice(body);
                        upstream.write_all(&combined).await?;
                    } else {
                        upstream.write_all(request.as_bytes()).await?;
                        if !body.is_empty() {
                            upstream.write_all(body).await?;
                        }
                    }
                    upstream.flush().await
                },
            )
            .await
            {
                Ok(res) => res,
                Err(_) => Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "upstream write timed out",
                )),
            };

            // Read upstream HTTP status line and response headers before committing bytes to client.
            let mut resp_buf: Vec<u8> = Vec::new();
            let mut tmp = [0u8; 8192];
            let mut hdr_bounds: Option<(usize, usize)> = None;
            let mut header_read_err: Option<std::io::Error> = None;
            let idle_read_timeout = self.upstream_idle_read_timeout();
            loop {
                match tokio::time::timeout(idle_read_timeout, upstream.read(&mut tmp)).await {
                    Ok(Ok(0)) => break,
                    Ok(Ok(n)) => {
                        resp_buf.extend_from_slice(&tmp[..n]);
                        if let Some(bounds) = find_http_header_end(&resp_buf) {
                            hdr_bounds = Some(bounds);
                            break;
                        }
                        if resp_buf.len() > 64 * 1024 {
                            break;
                        }
                    }
                    Ok(Err(err)) => {
                        header_read_err = Some(err);
                        break;
                    }
                    Err(_) => {
                        header_read_err = Some(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "upstream header read timed out",
                        ));
                        break;
                    }
                }
            }

            let Some((hdrs_only_end, body_start)) = hdr_bounds else {
                if resp_buf.len() > 64 * 1024 {
                    return Err(anyhow::anyhow!("upstream response headers exceeded 64 KiB"));
                }
                if let Some(err) = write_res.err().or(header_read_err) {
                    return Err(err.into());
                }
                return Err(anyhow::anyhow!(
                    "upstream {domain} closed connection before sending HTTP headers"
                ));
            };

            let head_bytes = &resp_buf[..body_start];
            let initial_body = &resp_buf[body_start..];
            let parsed_head = parse_http_response_head(&resp_buf[..hdrs_only_end]);
            let status_code = parsed_head
                .status_line
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(200);
            let active_table = pseudonym_table.filter(|t| t.active_count() > 0);
            let need_sse = active_table.is_some() && parsed_head.is_sse && !parsed_head.is_compressed;
            let need_json_restore = active_table.is_some()
                && !parsed_head.is_sse
                && !parsed_head.is_compressed
                && (parsed_head.content_type.is_empty() || parsed_head.content_type.contains("json"))
                && parsed_head
                    .content_length
                    .is_none_or(|cl| cl <= MAX_PROXY_BODY_BYTES);

            if need_sse {
                let table = active_table.expect("checked is_some");
                let mut sse_head = format!("{}\r\n", parsed_head.status_line);
                for (k, v) in &parsed_head.headers {
                    let low = k.to_ascii_lowercase();
                    if low == "content-length" || low == "connection" {
                        continue;
                    }
                    sse_head.push_str(&format!("{k}: {v}\r\n"));
                }
                sse_head.push_str("Connection: close\r\n\r\n");
                if client.write_all(sse_head.as_bytes()).await.is_err() {
                    return Ok((UsageReport::default(), status_code == 200));
                }
                let _ = client.flush().await;

                let mut sse_tx = pseudonym::SseResponseTransformer::new(table);
                let mut acc = breaker::UsageAccumulator::new();
                let mut chunk_dec = if parsed_head.is_chunked {
                    Some(breaker::HttpChunkedDecoder::new())
                } else {
                    None
                };

                if !initial_body.is_empty() {
                    let plain = if let Some(ref mut dec) = chunk_dec {
                        dec.push(initial_body)
                            .map_err(|e| anyhow::anyhow!("malformed upstream chunked body: {e}"))?
                    } else {
                        initial_body.to_vec()
                    };
                    if !plain.is_empty() {
                        let out = sse_tx.push_bytes(&plain);
                        if !out.is_empty() {
                            acc.observe_body_bytes(&out);
                            if write_downstream_body_slice(client, parsed_head.is_chunked, &out)
                                .await
                                .is_err()
                            {
                                return Ok((acc.into_report(), status_code == 200));
                            }
                        }
                    }
                }

                loop {
                    if chunk_dec.as_ref().is_some_and(|d| d.is_done()) {
                        break;
                    }
                    match tokio::time::timeout(idle_read_timeout, upstream.read(&mut tmp)).await {
                        Ok(Ok(0)) => break,
                        Ok(Ok(n)) => {
                            let plain = if let Some(ref mut dec) = chunk_dec {
                                dec.push(&tmp[..n])
                                    .map_err(|e| anyhow::anyhow!("malformed upstream chunked body: {e}"))?
                            } else {
                                tmp[..n].to_vec()
                            };
                            if !plain.is_empty() {
                                let out = sse_tx.push_bytes(&plain);
                                if !out.is_empty() {
                                    acc.observe_body_bytes(&out);
                                    if write_downstream_body_slice(
                                        client,
                                        parsed_head.is_chunked,
                                        &out,
                                    )
                                    .await
                                    .is_err()
                                    {
                                        return Ok((acc.into_report(), status_code == 200));
                                    }
                                }
                            }
                        }
                        Ok(Err(_)) | Err(_) => break,
                    }
                }

                let tail = sse_tx.finish_bytes();
                if !tail.is_empty() {
                    acc.observe_body_bytes(&tail);
                    if write_downstream_body_slice(client, parsed_head.is_chunked, &tail)
                        .await
                        .is_err()
                    {
                        return Ok((acc.into_report(), status_code == 200));
                    }
                }
                if parsed_head.is_chunked {
                    let _ = client.write_all(b"0\r\n\r\n").await;
                    let _ = client.flush().await;
                }
                return Ok((acc.into_report(), false));
            }

            if need_json_restore {
                let table = active_table.expect("checked is_some");
                let mut decoded_body = Vec::new();
                let mut chunk_dec = if parsed_head.is_chunked {
                    Some(breaker::HttpChunkedDecoder::new())
                } else {
                    None
                };
                if let Some(ref mut dec) = chunk_dec {
                    if !initial_body.is_empty() {
                        let part = dec
                            .push(initial_body)
                            .map_err(|e| anyhow::anyhow!("malformed upstream chunked body: {e}"))?;
                        decoded_body.extend_from_slice(&part);
                    }
                } else {
                    decoded_body.extend_from_slice(initial_body);
                }

                loop {
                    if chunk_dec.as_ref().is_some_and(|d| d.is_done()) {
                        break;
                    }
                    if let Some(cl) = parsed_head.content_length {
                        if decoded_body.len() >= cl {
                            break;
                        }
                    }
                    if decoded_body.len() >= MAX_PROXY_BODY_BYTES {
                        break;
                    }
                    match tokio::time::timeout(idle_read_timeout, upstream.read(&mut tmp)).await {
                        Ok(Ok(0)) => break,
                        Ok(Ok(n)) => {
                            if let Some(ref mut dec) = chunk_dec {
                                let part = dec
                                    .push(&tmp[..n])
                                    .map_err(|e| anyhow::anyhow!("malformed upstream chunked body: {e}"))?;
                                decoded_body.extend_from_slice(&part);
                            } else {
                                decoded_body.extend_from_slice(&tmp[..n]);
                            }
                        }
                        Ok(Err(_)) | Err(_) => break,
                    }
                }

                let mut acc = breaker::UsageAccumulator::new();
                acc.observe_body_bytes(&decoded_body);
                let final_body = table
                    .restore_json_response_body(&decoded_body)
                    .unwrap_or(decoded_body);

                let mut out_head = format!("{}\r\n", parsed_head.status_line);
                for (k, v) in &parsed_head.headers {
                    let low = k.to_ascii_lowercase();
                    if matches!(
                        low.as_str(),
                        "content-length" | "transfer-encoding" | "connection"
                    ) {
                        continue;
                    }
                    out_head.push_str(&format!("{k}: {v}\r\n"));
                }
                out_head.push_str(&format!(
                    "Content-Length: {}\r\nConnection: close\r\n\r\n",
                    final_body.len()
                ));
                let _ = client.write_all(out_head.as_bytes()).await;
                if !final_body.is_empty() {
                    let _ = client.write_all(&final_body).await;
                }
                let _ = client.flush().await;
                return Ok((acc.into_report(), false));
            }

            // Passthrough with zero-latency `StreamingUsageTap` (used for Block+Budget or compressed responses).
            let is_200_sse = status_code == 200 && parsed_head.is_sse;
            let mut tap = breaker::StreamingUsageTap::new(parsed_head.is_chunked, parsed_head.is_sse);
            if client.write_all(head_bytes).await.is_err() {
                return Ok((tap.finish(), is_200_sse));
            }
            if !initial_body.is_empty() {
                tap.push_wire_bytes(initial_body);
                if client.write_all(initial_body).await.is_err() {
                    return Ok((tap.finish(), is_200_sse));
                }
            }
            let _ = client.flush().await;

            let mut client_disconnected = false;
            loop {
                match tokio::time::timeout(idle_read_timeout, upstream.read(&mut tmp)).await {
                    Ok(Ok(0)) => break,
                    Ok(Ok(n)) => {
                        tap.push_wire_bytes(&tmp[..n]);
                        if client.write_all(&tmp[..n]).await.is_err() {
                            client_disconnected = true;
                            break;
                        }
                        let _ = client.flush().await;
                    }
                    Ok(Err(_)) | Err(_) => break,
                }
            }
            return Ok((tap.finish(), is_200_sse && client_disconnected));
        }

        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("upstream request to {domain} failed")))
    }

    #[allow(clippy::too_many_arguments)]
    async fn forward_claude_bridge_openai(
        &self,
        client: &mut TcpStream,
        bridge: &ClaudeBridgeConfig,
        upstream_addr: &str,
        allow_override_local: bool,
        use_tls: bool,
        openai_body: &[u8],
        fallback_model: &str,
        pseudonym_table: Option<&PseudonymSessionTable>,
    ) -> anyhow::Result<(UsageReport, bool)> {
        let chat_path = claude_bridge::join_openai_chat_path(&bridge.base_path);
        if !claude_bridge::is_safe_http_path(&chat_path) {
            bail!("unsafe OpenAI upstream request path");
        }
        let host_hdr = bridge.host_header();
        if !claude_bridge::is_safe_http_header_value(&host_hdr) {
            bail!("unsafe OpenAI upstream Host header");
        }
        let upstream_headers = claude_bridge::build_openai_upstream_headers(bridge);
        let mut request = format!("POST {chat_path} HTTP/1.1\r\n");
        for (key, value) in &upstream_headers {
            if !claude_bridge::is_valid_http_header_name(key)
                || !claude_bridge::is_safe_http_header_value(value)
            {
                continue;
            }
            let lower = key.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "host"
                    | "connection"
                    | "proxy-connection"
                    | "content-length"
                    | "transfer-encoding"
                    | "accept-encoding"
            ) {
                continue;
            }
            request.push_str(&format!("{key}: {value}\r\n"));
        }
        request.push_str(&format!("Host: {host_hdr}\r\n"));
        request.push_str("Accept-Encoding: identity\r\n");
        request.push_str(&format!("Content-Length: {}\r\n", openai_body.len()));
        request.push_str("Connection: close\r\n\r\n");

        let addrs = Self::resolve_upstream_addrs(upstream_addr, allow_override_local).await?;
        let max_attempts = addrs.len().clamp(1, 2);
        let mut last_err: Option<anyhow::Error> = None;

        for attempt in 0..max_attempts {
            let addr = addrs[attempt % addrs.len()];
            let tcp = match tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
                Ok(Ok(s)) => {
                    let _ = s.set_nodelay(true);
                    s
                }
                Ok(Err(err)) => {
                    last_err = Some(err.into());
                    continue;
                }
                Err(_) => {
                    last_err = Some(anyhow::anyhow!("upstream TCP connect to {addr} timed out"));
                    continue;
                }
            };
            let mut upstream: Box<dyn ProxyStream> = if use_tls {
                let name = ServerName::try_from(bridge.upstream_domain.clone()).map_err(|err| {
                    anyhow::anyhow!("invalid TLS server name '{}': {err}", bridge.upstream_domain)
                })?;
                let connector = TlsConnector::from(self.tls_config.clone());
                match tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, connector.connect(name, tcp)).await {
                    Ok(Ok(tls)) => Box::new(tls),
                    Ok(Err(err)) => {
                        last_err = Some(err.into());
                        continue;
                    }
                    Err(_) => {
                        last_err = Some(anyhow::anyhow!(
                            "upstream TLS handshake to {} timed out",
                            bridge.upstream_domain
                        ));
                        continue;
                    }
                }
            } else {
                Box::new(tcp)
            };

            let write_res: std::io::Result<()> = match tokio::time::timeout(
                UPSTREAM_WRITE_TIMEOUT,
                async {
                    if !openai_body.is_empty() && openai_body.len() <= 256 * 1024 {
                        let mut combined = Vec::with_capacity(request.len() + openai_body.len());
                        combined.extend_from_slice(request.as_bytes());
                        combined.extend_from_slice(openai_body);
                        upstream.write_all(&combined).await?;
                    } else {
                        upstream.write_all(request.as_bytes()).await?;
                        if !openai_body.is_empty() {
                            upstream.write_all(openai_body).await?;
                        }
                    }
                    upstream.flush().await
                },
            )
            .await
            {
                Ok(res) => res,
                Err(_) => Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "upstream write timed out",
                )),
            };

            let mut resp_buf: Vec<u8> = Vec::new();
            let mut tmp = [0u8; 8192];
            let mut hdr_bounds: Option<(usize, usize)> = None;
            let mut header_read_err: Option<std::io::Error> = None;
            let idle_read_timeout = self.upstream_idle_read_timeout();
            loop {
                match tokio::time::timeout(idle_read_timeout, upstream.read(&mut tmp)).await {
                    Ok(Ok(0)) => break,
                    Ok(Ok(n)) => {
                        resp_buf.extend_from_slice(&tmp[..n]);
                        if let Some(bounds) = find_http_header_end(&resp_buf) {
                            hdr_bounds = Some(bounds);
                            break;
                        }
                        if resp_buf.len() > 64 * 1024 {
                            break;
                        }
                    }
                    Ok(Err(err)) => {
                        header_read_err = Some(err);
                        break;
                    }
                    Err(_) => {
                        header_read_err = Some(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "upstream header read timed out",
                        ));
                        break;
                    }
                }
            }

            let Some((hdrs_only_end, body_start)) = hdr_bounds else {
                if resp_buf.len() > 64 * 1024 {
                    return Err(anyhow::anyhow!("upstream response headers exceeded 64 KiB"));
                }
                if let Some(err) = write_res.err().or(header_read_err) {
                    return Err(err.into());
                }
                return Err(anyhow::anyhow!(
                    "upstream {} closed connection before sending HTTP headers",
                    bridge.upstream_domain
                ));
            };

            let initial_body = &resp_buf[body_start..];
            let parsed_head = parse_http_response_head(&resp_buf[..hdrs_only_end]);
            let status_code = parsed_head
                .status_line
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(200);

            if !(200..300).contains(&status_code) {
                let mut err_body = Vec::new();
                let mut chunk_dec = if parsed_head.is_chunked {
                    Some(breaker::HttpChunkedDecoder::new())
                } else {
                    None
                };
                if let Some(ref mut dec) = chunk_dec {
                    if !initial_body.is_empty() {
                        let part = dec
                            .push(initial_body)
                            .map_err(|e| anyhow::anyhow!("malformed upstream chunked body: {e}"))?;
                        err_body.extend_from_slice(&part);
                    }
                } else {
                    err_body.extend_from_slice(initial_body);
                }
                loop {
                    if chunk_dec.as_ref().is_some_and(|d| d.is_done()) {
                        break;
                    }
                    if let Some(cl) = parsed_head.content_length {
                        if err_body.len() >= cl {
                            break;
                        }
                    }
                    if err_body.len() >= MAX_PROXY_BODY_BYTES {
                        break;
                    }
                    match tokio::time::timeout(idle_read_timeout, upstream.read(&mut tmp)).await {
                        Ok(Ok(0)) => break,
                        Ok(Ok(n)) => {
                            if let Some(ref mut dec) = chunk_dec {
                                let part = dec.push(&tmp[..n]).map_err(|e| {
                                    anyhow::anyhow!("malformed upstream chunked body: {e}")
                                })?;
                                err_body.extend_from_slice(&part);
                            } else {
                                err_body.extend_from_slice(&tmp[..n]);
                            }
                        }
                        Ok(Err(_)) | Err(_) => break,
                    }
                }
                let translated =
                    claude_bridge::translate_openai_error_to_anthropic(status_code, &err_body);
                let out_head = format!(
                    "{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    parsed_head.status_line,
                    translated.len()
                );
                let _ = client.write_all(out_head.as_bytes()).await;
                let _ = client.write_all(&translated).await;
                let _ = client.flush().await;
                return Ok((UsageReport::default(), false));
            }

            if parsed_head.is_sse && !parsed_head.is_compressed {
                let sse_head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n";
                if client.write_all(sse_head.as_bytes()).await.is_err() {
                    return Ok((UsageReport::default(), status_code == 200));
                }
                let _ = client.flush().await;

                let mut sse_tx = claude_bridge::OpenAiToAnthropicSseTranslator::new(
                    fallback_model.to_string(),
                    pseudonym_table,
                );
                let mut chunk_dec = if parsed_head.is_chunked {
                    Some(breaker::HttpChunkedDecoder::new())
                } else {
                    None
                };

                if !initial_body.is_empty() {
                    let plain = if let Some(ref mut dec) = chunk_dec {
                        dec.push(initial_body)
                            .map_err(|e| anyhow::anyhow!("malformed upstream chunked body: {e}"))?
                    } else {
                        initial_body.to_vec()
                    };
                    if !plain.is_empty() {
                        let out = sse_tx.push_bytes(&plain);
                        if !out.is_empty() {
                            if client.write_all(&out).await.is_err() {
                                return Ok((sse_tx.usage_report(), status_code == 200));
                            }
                            let _ = client.flush().await;
                        }
                    }
                }

                let mut client_disconnected = false;
                loop {
                    if chunk_dec.as_ref().is_some_and(|d| d.is_done()) {
                        break;
                    }
                    match tokio::time::timeout(idle_read_timeout, upstream.read(&mut tmp)).await {
                        Ok(Ok(0)) => break,
                        Ok(Ok(n)) => {
                            let plain = if let Some(ref mut dec) = chunk_dec {
                                dec.push(&tmp[..n]).map_err(|e| {
                                    anyhow::anyhow!("malformed upstream chunked body: {e}")
                                })?
                            } else {
                                tmp[..n].to_vec()
                            };
                            if !plain.is_empty() {
                                let out = sse_tx.push_bytes(&plain);
                                if !out.is_empty() {
                                    if client.write_all(&out).await.is_err() {
                                        client_disconnected = true;
                                        break;
                                    }
                                    let _ = client.flush().await;
                                }
                            }
                        }
                        Ok(Err(_)) | Err(_) => break,
                    }
                }
                if client_disconnected {
                    return Ok((sse_tx.usage_report(), status_code == 200));
                }

                let tail = sse_tx.finish();
                if !tail.is_empty() {
                    if client.write_all(&tail).await.is_err() {
                        return Ok((sse_tx.usage_report(), status_code == 200));
                    }
                    let _ = client.flush().await;
                }
                return Ok((sse_tx.usage_report(), false));
            }

            if parsed_head.is_compressed {
                bail!(
                    "upstream returned compressed HTTP body despite Accept-Encoding: identity"
                );
            }

            let mut decoded_body = Vec::new();
            let mut chunk_dec = if parsed_head.is_chunked {
                Some(breaker::HttpChunkedDecoder::new())
            } else {
                None
            };
            if let Some(ref mut dec) = chunk_dec {
                if !initial_body.is_empty() {
                    let part = dec
                        .push(initial_body)
                        .map_err(|e| anyhow::anyhow!("malformed upstream chunked body: {e}"))?;
                    decoded_body.extend_from_slice(&part);
                }
            } else {
                decoded_body.extend_from_slice(initial_body);
            }
            loop {
                if chunk_dec.as_ref().is_some_and(|d| d.is_done()) {
                    break;
                }
                if let Some(cl) = parsed_head.content_length {
                    if decoded_body.len() >= cl {
                        break;
                    }
                }
                if decoded_body.len() >= MAX_PROXY_BODY_BYTES {
                    break;
                }
                match tokio::time::timeout(idle_read_timeout, upstream.read(&mut tmp)).await {
                    Ok(Ok(0)) => break,
                    Ok(Ok(n)) => {
                        if let Some(ref mut dec) = chunk_dec {
                            let part = dec.push(&tmp[..n]).map_err(|e| {
                                anyhow::anyhow!("malformed upstream chunked body: {e}")
                            })?;
                            decoded_body.extend_from_slice(&part);
                        } else {
                            decoded_body.extend_from_slice(&tmp[..n]);
                        }
                    }
                    Ok(Err(_)) | Err(_) => break,
                }
            }

            let (anthropic_body, report) = claude_bridge::translate_openai_response_to_anthropic(
                &decoded_body,
                fallback_model,
                pseudonym_table,
            )?;
            let out_head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                anthropic_body.len()
            );
            let _ = client.write_all(out_head.as_bytes()).await;
            let _ = client.write_all(&anthropic_body).await;
            let _ = client.flush().await;
            return Ok((report, false));
        }

        Err(last_err.unwrap_or_else(|| {
            anyhow::anyhow!("upstream request to {} failed", bridge.upstream_domain)
        }))
    }

    fn form_urlencode_component(input: &str) -> String {
        let mut out = String::with_capacity(input.len());
        for b in input.bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                out.push(b as char);
            } else {
                out.push_str(&format!("%{b:02X}"));
            }
        }
        out
    }

    fn parse_refresh_token_url(raw_url: &str) -> anyhow::Result<(String, String, bool, String)> {
        let trimmed = raw_url.trim();
        let (use_tls, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = trimmed.strip_prefix("http://") {
            (false, r)
        } else {
            bail!("invalid OAuth token URL '{raw_url}'");
        };
        let (authority, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/oauth/token"),
        };
        let default_port = if use_tls { 443 } else { 80 };
        let (domain, addr) = if let Some(after_open) = authority.strip_prefix('[') {
            let close_idx = after_open.find(']').ok_or_else(|| {
                anyhow::anyhow!("invalid IPv6 authority in OAuth token URL '{raw_url}'")
            })?;
            let host_inner = &after_open[..close_idx];
            if host_inner.is_empty() {
                bail!("empty IPv6 host in OAuth token URL '{raw_url}'");
            }
            let trailing = &after_open[close_idx + 1..];
            let port = if trailing.is_empty() {
                default_port
            } else if let Some(port_str) = trailing.strip_prefix(':') {
                port_str.parse::<u16>()?
            } else {
                bail!("invalid IPv6 port suffix in OAuth token URL '{raw_url}'");
            };
            (host_inner.to_string(), format!("[{host_inner}]:{port}"))
        } else if let Some((h, p)) = authority.rsplit_once(':') {
            if h.contains(':') {
                bail!("unbracketed IPv6 host in OAuth token URL '{raw_url}'");
            }
            let parsed = p.parse::<u16>()?;
            (h.to_string(), format!("{h}:{parsed}"))
        } else {
            (
                authority.to_string(),
                format!("{authority}:{default_port}"),
            )
        };
        if domain.is_empty()
            || !claude_bridge::is_safe_http_header_value(&domain)
            || !claude_bridge::is_safe_http_path(path)
        {
            bail!("unsafe host or path in OAuth token URL '{raw_url}'");
        }
        Ok((domain, addr, use_tls, path.to_string()))
    }

    /// Refreshes the configured OAuth access token on the host when expired/near expiry (within 5
    /// minutes) or when `force == true` (e.g., after an upstream 401).
    async fn maybe_refresh_claude_bridge_oauth(
        &self,
        force: bool,
        failed_access: Option<&str>,
    ) -> Option<ClaudeBridgeConfig> {
        {
            let guard = self.claude_bridge.read().await;
            let current = guard.as_ref()?;
            let refresh = current.oauth_refresh.as_ref()?;
            if !force {
                let now_ms = chrono::Utc::now().timestamp_millis();
                let needs_refresh = current
                    .api_key
                    .as_deref()
                    .is_none_or(|k| k.trim().is_empty())
                    || refresh
                        .expires_at_ms
                        .is_some_and(|exp| exp > 0 && exp <= now_ms + 300_000);
                if !needs_refresh {
                    return None;
                }
            }
        }

        let _refresh_guard = self.claude_bridge_refresh_lock.lock().await;

        let current = self.claude_bridge.read().await.clone()?;
        let refresh = current.oauth_refresh.clone()?;
        let now_ms = chrono::Utc::now().timestamp_millis();
        if !force {
            let still_needs_refresh = current
                .api_key
                .as_deref()
                .is_none_or(|k| k.trim().is_empty())
                || refresh
                    .expires_at_ms
                    .is_some_and(|exp| exp > 0 && exp <= now_ms + 300_000);
            if !still_needs_refresh {
                return Some(current);
            }
        } else if current
            .api_key
            .as_deref()
            .is_some_and(|cur| !cur.trim().is_empty())
            && failed_access != current.api_key.as_deref()
        {
            return Some(current);
        }

        let (tok_domain, default_addr, default_tls, tok_path) =
            Self::parse_refresh_token_url(&refresh.token_url).ok()?;
        let override_entry = self
            .upstream_overrides
            .read()
            .await
            .get(&tok_domain)
            .cloned();
        let (dial_addr, use_tls, allow_local) = if let Some((addr, tls)) = override_entry {
            (addr, tls, true)
        } else {
            (default_addr, default_tls, false)
        };

        let form_body = format!(
            "grant_type=refresh_token&refresh_token={}&client_id={}",
            Self::form_urlencode_component(&refresh.refresh_token),
            Self::form_urlencode_component(&refresh.client_id)
        );
        let host_hdr = if tok_domain.contains(':') {
            format!("[{tok_domain}]")
        } else {
            tok_domain.clone()
        };
        let http_req = format!(
            "POST {tok_path} HTTP/1.1\r\nHost: {host_hdr}\r\nContent-Type: application/x-www-form-urlencoded\r\nAccept: application/json\r\nAccept-Encoding: identity\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form_body}",
            form_body.len()
        );

        let addrs = Self::resolve_upstream_addrs(&dial_addr, allow_local).await.ok()?;
        let addr = *addrs.first()?;
        let tcp = tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect(addr))
            .await
            .ok()?
            .ok()?;
        let _ = tcp.set_nodelay(true);
        let mut conn: Box<dyn ProxyStream> = if use_tls {
            let sni = ServerName::try_from(tok_domain.clone()).ok()?;
            let connector = TlsConnector::from(self.tls_config.clone());
            let tls = tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, connector.connect(sni, tcp))
                .await
                .ok()?
                .ok()?;
            Box::new(tls)
        } else {
            Box::new(tcp)
        };

        tokio::time::timeout(UPSTREAM_WRITE_TIMEOUT, conn.write_all(http_req.as_bytes()))
            .await
            .ok()?
            .ok()?;
        let _ = conn.flush().await;

        const MAX_OAUTH_RESP_BYTES: usize = 1024 * 1024;
        let mut raw_resp = Vec::new();
        let mut tmp = [0u8; 8192];
        let mut hdr_bounds: Option<(usize, usize)> = None;
        loop {
            match tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, conn.read(&mut tmp)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => {
                    raw_resp.extend_from_slice(&tmp[..n]);
                    if let Some(bounds) = find_http_header_end(&raw_resp) {
                        hdr_bounds = Some(bounds);
                        break;
                    }
                    if raw_resp.len() > 64 * 1024 {
                        return None;
                    }
                }
                _ => break,
            }
        }
        let (hdr_end, body_start) = hdr_bounds?;
        let parsed_head = parse_http_response_head(&raw_resp[..hdr_end]);
        let status_code = parsed_head
            .status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(500);
        if !(200..300).contains(&status_code) || parsed_head.is_compressed {
            return None;
        }
        let initial_body = &raw_resp[body_start..];
        let mut body_plain = Vec::new();
        let mut chunk_dec = if parsed_head.is_chunked {
            Some(breaker::HttpChunkedDecoder::new())
        } else {
            None
        };
        if let Some(ref mut dec) = chunk_dec {
            if !initial_body.is_empty() {
                let part = dec.push(initial_body).ok()?;
                let take = part.len().min(MAX_OAUTH_RESP_BYTES);
                body_plain.extend_from_slice(&part[..take]);
            }
        } else if let Some(cl) = parsed_head.content_length {
            if cl > MAX_OAUTH_RESP_BYTES {
                return None;
            }
            let take = initial_body.len().min(cl);
            body_plain.extend_from_slice(&initial_body[..take]);
        } else {
            let take = initial_body.len().min(MAX_OAUTH_RESP_BYTES);
            body_plain.extend_from_slice(&initial_body[..take]);
        }
        loop {
            if chunk_dec.as_ref().is_some_and(|d| d.is_done()) {
                break;
            }
            if let Some(cl) = parsed_head.content_length {
                if body_plain.len() >= cl {
                    break;
                }
            }
            if body_plain.len() >= MAX_OAUTH_RESP_BYTES {
                break;
            }
            match tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, conn.read(&mut tmp)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => {
                    if let Some(ref mut dec) = chunk_dec {
                        let part = dec.push(&tmp[..n]).ok()?;
                        let remaining = MAX_OAUTH_RESP_BYTES.saturating_sub(body_plain.len());
                        let take = part.len().min(remaining);
                        body_plain.extend_from_slice(&part[..take]);
                    } else {
                        let limit = parsed_head
                            .content_length
                            .map(|cl| cl.min(MAX_OAUTH_RESP_BYTES))
                            .unwrap_or(MAX_OAUTH_RESP_BYTES);
                        let remaining = limit.saturating_sub(body_plain.len());
                        let take = n.min(remaining);
                        body_plain.extend_from_slice(&tmp[..take]);
                    }
                }
                _ => break,
            }
        }

        let tok_json: serde_json::Value = serde_json::from_slice(&body_plain).ok()?;
        let new_access = tok_json
            .get("access_token")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())?
            .to_string();
        let new_refresh = tok_json
            .get("refresh_token")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let new_id_token = tok_json
            .get("id_token")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let new_expires_ms = tok_json
            .get("expires_in")
            .and_then(|v| v.as_i64())
            .map(|secs| chrono::Utc::now().timestamp_millis() + secs.saturating_mul(1000))
            .or_else(|| claude_bridge::extract_jwt_exp_ms(&new_access))
            .or_else(|| {
                new_id_token
                    .as_deref()
                    .and_then(claude_bridge::extract_jwt_exp_ms)
            });
        let acct_id = claude_bridge::extract_chatgpt_account_id_from_jwt(&new_access).or_else(|| {
            new_id_token
                .as_deref()
                .and_then(claude_bridge::extract_chatgpt_account_id_from_jwt)
        });

        let (updated_cfg, persist_refresh) = {
            let mut guard = self.claude_bridge.write().await;
            let cfg = guard.as_mut()?;
            cfg.api_key = Some(new_access.clone());
            if let Some(ref acct) = acct_id {
                cfg.extra_headers
                    .retain(|(k, _)| !k.eq_ignore_ascii_case("chatgpt-account-id"));
                cfg.extra_headers
                    .push(("chatgpt-account-id".to_string(), acct.clone()));
            }
            let persist_refresh = if let Some(ref mut r) = cfg.oauth_refresh {
                if let Some(ref rt) = new_refresh {
                    r.refresh_token = rt.clone();
                }
                if let Some(exp) = new_expires_ms {
                    r.expires_at_ms = Some(exp);
                }
                Some(r.clone())
            } else {
                None
            };
            (cfg.clone(), persist_refresh)
        };

        if let Some(r) = persist_refresh {
            let new_access_c = new_access.clone();
            let new_refresh_c = new_refresh.clone();
            let new_id_token_c = new_id_token.clone();
            let acct_id_c = acct_id.clone();
            let _ = tokio::task::spawn_blocking(move || {
                claude_bridge::persist_refreshed_oauth_tokens(
                    &r,
                    &new_access_c,
                    new_refresh_c.as_deref(),
                    new_id_token_c.as_deref(),
                    new_expires_ms,
                    acct_id_c.as_deref(),
                );
            })
            .await;
        }
        Some(updated_cfg)
    }

    #[allow(clippy::too_many_arguments)]
    async fn forward_claude_bridge_codex_responses(
        &self,
        client: &mut TcpStream,
        initial_bridge: &ClaudeBridgeConfig,
        upstream_addr: &str,
        allow_override_local: bool,
        use_tls: bool,
        codex_body: &[u8],
        fallback_model: &str,
        client_wanted_stream: bool,
        pseudonym_table: Option<&PseudonymSessionTable>,
    ) -> anyhow::Result<(UsageReport, bool)> {
        let mut active_bridge = self
            .maybe_refresh_claude_bridge_oauth(false, None)
            .await
            .unwrap_or_else(|| initial_bridge.clone());

        let responses_path = claude_bridge::join_codex_responses_path(&active_bridge.base_path);
        if !claude_bridge::is_safe_http_path(&responses_path) {
            bail!("unsafe Codex upstream request path");
        }
        let max_auth_retries = if active_bridge.oauth_refresh.is_some() {
            2
        } else {
            1
        };
        let mut last_err: Option<anyhow::Error> = None;

        struct ConnectedUpstreamResponse {
            stream: Box<dyn ProxyStream>,
            resp_buf: Vec<u8>,
            hdrs_only_end: usize,
            body_start: usize,
        }

        'auth_loop: for auth_attempt in 0..max_auth_retries {
            let host_hdr = active_bridge.host_header();
            if !claude_bridge::is_safe_http_header_value(&host_hdr) {
                bail!("unsafe Codex upstream Host header");
            }
            let upstream_headers = claude_bridge::build_codex_responses_headers(&active_bridge);
            let mut request = format!("POST {responses_path} HTTP/1.1\r\n");
            for (key, value) in &upstream_headers {
                if !claude_bridge::is_valid_http_header_name(key)
                    || !claude_bridge::is_safe_http_header_value(value)
                {
                    continue;
                }
                let lower = key.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "host"
                        | "connection"
                        | "proxy-connection"
                        | "content-length"
                        | "transfer-encoding"
                        | "accept-encoding"
                ) {
                    continue;
                }
                request.push_str(&format!("{key}: {value}\r\n"));
            }
            request.push_str(&format!("Host: {host_hdr}\r\n"));
            request.push_str("Accept-Encoding: identity\r\n");
            request.push_str(&format!("Content-Length: {}\r\n", codex_body.len()));
            request.push_str("Connection: close\r\n\r\n");

            let addrs = Self::resolve_upstream_addrs(upstream_addr, allow_override_local).await?;
            if addrs.is_empty() {
                bail!("no permitted public socket addresses resolved for '{upstream_addr}'");
            }
            let max_ip_attempts = addrs.len().clamp(1, 2);
            let mut connected_resp: Option<ConnectedUpstreamResponse> = None;

            for ip_attempt in 0..max_ip_attempts {
                let addr = addrs[ip_attempt % addrs.len()];
                let tcp = match tokio::time::timeout(
                    UPSTREAM_CONNECT_TIMEOUT,
                    TcpStream::connect(addr),
                )
                .await
                {
                    Ok(Ok(s)) => {
                        let _ = s.set_nodelay(true);
                        s
                    }
                    Ok(Err(err)) => {
                        last_err = Some(err.into());
                        continue;
                    }
                    Err(_) => {
                        last_err = Some(anyhow::anyhow!(
                            "upstream TCP connect to {addr} timed out"
                        ));
                        continue;
                    }
                };
                let mut upstream: Box<dyn ProxyStream> = if use_tls {
                    let name = ServerName::try_from(active_bridge.upstream_domain.clone())
                        .map_err(|err| {
                            anyhow::anyhow!(
                                "invalid TLS server name '{}': {err}",
                                active_bridge.upstream_domain
                            )
                        })?;
                    let connector = TlsConnector::from(self.tls_config.clone());
                    match tokio::time::timeout(
                        UPSTREAM_CONNECT_TIMEOUT,
                        connector.connect(name, tcp),
                    )
                    .await
                    {
                        Ok(Ok(tls)) => Box::new(tls),
                        Ok(Err(err)) => {
                            last_err = Some(err.into());
                            continue;
                        }
                        Err(_) => {
                            last_err = Some(anyhow::anyhow!(
                                "upstream TLS handshake to {} timed out",
                                active_bridge.upstream_domain
                            ));
                            continue;
                        }
                    }
                } else {
                    Box::new(tcp)
                };

                let write_res: std::io::Result<()> = match tokio::time::timeout(
                    UPSTREAM_WRITE_TIMEOUT,
                    async {
                        if !codex_body.is_empty() && codex_body.len() <= 256 * 1024 {
                            let mut combined = Vec::with_capacity(request.len() + codex_body.len());
                            combined.extend_from_slice(request.as_bytes());
                            combined.extend_from_slice(codex_body);
                            upstream.write_all(&combined).await?;
                        } else {
                            upstream.write_all(request.as_bytes()).await?;
                            if !codex_body.is_empty() {
                                upstream.write_all(codex_body).await?;
                            }
                        }
                        upstream.flush().await
                    },
                )
                .await
                {
                    Ok(res) => res,
                    Err(_) => Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "upstream write timed out",
                    )),
                };

                let mut resp_buf: Vec<u8> = Vec::new();
                let mut tmp = [0u8; 8192];
                let mut hdr_bounds: Option<(usize, usize)> = None;
                let mut header_read_err: Option<std::io::Error> = None;
                let idle_read_timeout = self.upstream_idle_read_timeout();
                loop {
                    match tokio::time::timeout(idle_read_timeout, upstream.read(&mut tmp)).await {
                        Ok(Ok(0)) => break,
                        Ok(Ok(n)) => {
                            resp_buf.extend_from_slice(&tmp[..n]);
                            if let Some(bounds) = find_http_header_end(&resp_buf) {
                                hdr_bounds = Some(bounds);
                                break;
                            }
                            if resp_buf.len() > 64 * 1024 {
                                break;
                            }
                        }
                        Ok(Err(err)) => {
                            header_read_err = Some(err);
                            break;
                        }
                        Err(_) => {
                            header_read_err = Some(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "upstream header read timed out",
                            ));
                            break;
                        }
                    }
                }

                let Some((hdrs_only_end, body_start)) = hdr_bounds else {
                    if resp_buf.len() > 64 * 1024 {
                        return Err(anyhow::anyhow!("upstream response headers exceeded 64 KiB"));
                    }
                    if let Some(err) = write_res.err().or(header_read_err) {
                        return Err(err.into());
                    }
                    return Err(anyhow::anyhow!(
                        "upstream {} closed connection before sending HTTP headers",
                        active_bridge.upstream_domain
                    ));
                };

                connected_resp = Some(ConnectedUpstreamResponse {
                    stream: upstream,
                    resp_buf,
                    hdrs_only_end,
                    body_start,
                });
                break;
            }

            let Some(ConnectedUpstreamResponse {
                stream: mut upstream,
                resp_buf,
                hdrs_only_end,
                body_start,
            }) = connected_resp
            else {
                break;
            };

            let initial_body = &resp_buf[body_start..];
            let parsed_head = parse_http_response_head(&resp_buf[..hdrs_only_end]);
            let status_code = parsed_head
                .status_line
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(200);

            if status_code == 401 && auth_attempt + 1 < max_auth_retries {
                let failed_access = active_bridge.api_key.clone();
                if let Some(refreshed) = self
                    .maybe_refresh_claude_bridge_oauth(true, failed_access.as_deref())
                    .await
                {
                    active_bridge = refreshed;
                    continue 'auth_loop;
                }
            }

            let mut tmp = [0u8; 8192];
            let idle_read_timeout = self.upstream_idle_read_timeout();
            if !(200..300).contains(&status_code) {
                let mut err_body = Vec::new();
                let mut chunk_dec = if parsed_head.is_chunked {
                    Some(breaker::HttpChunkedDecoder::new())
                } else {
                    None
                };
                if let Some(ref mut dec) = chunk_dec {
                    if !initial_body.is_empty() {
                        let part = dec
                            .push(initial_body)
                            .map_err(|e| anyhow::anyhow!("malformed upstream chunked body: {e}"))?;
                        err_body.extend_from_slice(&part);
                    }
                } else {
                    err_body.extend_from_slice(initial_body);
                }
                loop {
                    if chunk_dec.as_ref().is_some_and(|d| d.is_done()) {
                        break;
                    }
                    if let Some(cl) = parsed_head.content_length {
                        if err_body.len() >= cl {
                            break;
                        }
                    }
                    if err_body.len() >= MAX_PROXY_BODY_BYTES {
                        break;
                    }
                    match tokio::time::timeout(
                        idle_read_timeout,
                        upstream.read(&mut tmp),
                    )
                    .await
                    {
                        Ok(Ok(0)) => break,
                        Ok(Ok(n)) => {
                            if let Some(ref mut dec) = chunk_dec {
                                let part = dec.push(&tmp[..n]).map_err(|e| {
                                    anyhow::anyhow!("malformed upstream chunked body: {e}")
                                })?;
                                err_body.extend_from_slice(&part);
                            } else {
                                err_body.extend_from_slice(&tmp[..n]);
                            }
                        }
                        Ok(Err(_)) | Err(_) => break,
                    }
                }
                let translated =
                    claude_bridge::translate_openai_error_to_anthropic(status_code, &err_body);
                let out_head = format!(
                    "{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    parsed_head.status_line,
                    translated.len()
                );
                let _ = client.write_all(out_head.as_bytes()).await;
                let _ = client.write_all(&translated).await;
                let _ = client.flush().await;
                return Ok((UsageReport::default(), false));
            }

            if parsed_head.is_compressed {
                bail!(
                    "upstream returned compressed HTTP body despite Accept-Encoding: identity"
                );
            }

            if client_wanted_stream {
                let sse_head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n";
                if client.write_all(sse_head.as_bytes()).await.is_err() {
                    return Ok((UsageReport::default(), status_code == 200));
                }
                let _ = client.flush().await;
            }

            let mut sse_tx = claude_bridge::CodexResponsesToAnthropicSseTranslator::new(
                fallback_model.to_string(),
                pseudonym_table,
            );
            let mut chunk_dec = if parsed_head.is_chunked {
                Some(breaker::HttpChunkedDecoder::new())
            } else {
                None
            };
            let mut buffered_upstream_bytes: usize = 0;

            if !initial_body.is_empty() {
                let plain = if let Some(ref mut dec) = chunk_dec {
                    dec.push(initial_body)
                        .map_err(|e| anyhow::anyhow!("malformed upstream chunked body: {e}"))?
                } else {
                    initial_body.to_vec()
                };
                if !plain.is_empty() {
                    if !client_wanted_stream {
                        buffered_upstream_bytes = buffered_upstream_bytes.saturating_add(plain.len());
                        if buffered_upstream_bytes > MAX_PROXY_BODY_BYTES {
                            bail!(
                                "Codex upstream response exceeded {} bytes limit",
                                MAX_PROXY_BODY_BYTES
                            );
                        }
                    }
                    let out = sse_tx.push_bytes(&plain);
                    if client_wanted_stream && !out.is_empty() {
                        if client.write_all(&out).await.is_err() {
                            return Ok((sse_tx.usage_report(), status_code == 200));
                        }
                        let _ = client.flush().await;
                    }
                }
            }

            let mut client_disconnected = false;
            loop {
                if chunk_dec.as_ref().is_some_and(|d| d.is_done()) {
                    break;
                }
                match tokio::time::timeout(idle_read_timeout, upstream.read(&mut tmp)).await
                {
                    Ok(Ok(0)) => break,
                    Ok(Ok(n)) => {
                        let plain = if let Some(ref mut dec) = chunk_dec {
                            dec.push(&tmp[..n]).map_err(|e| {
                                anyhow::anyhow!("malformed upstream chunked body: {e}")
                            })?
                        } else {
                            tmp[..n].to_vec()
                        };
                        if !plain.is_empty() {
                            if !client_wanted_stream {
                                buffered_upstream_bytes =
                                    buffered_upstream_bytes.saturating_add(plain.len());
                                if buffered_upstream_bytes > MAX_PROXY_BODY_BYTES {
                                    bail!(
                                        "Codex upstream response exceeded {} bytes limit",
                                        MAX_PROXY_BODY_BYTES
                                    );
                                }
                            }
                            let out = sse_tx.push_bytes(&plain);
                            if client_wanted_stream && !out.is_empty() {
                                if client.write_all(&out).await.is_err() {
                                    client_disconnected = true;
                                    break;
                                }
                                let _ = client.flush().await;
                            }
                        }
                    }
                    Ok(Err(_)) | Err(_) => break,
                }
            }
            if client_disconnected {
                return Ok((sse_tx.usage_report(), status_code == 200));
            }

            if client_wanted_stream {
                let tail = sse_tx.finish();
                if !tail.is_empty() {
                    if client.write_all(&tail).await.is_err() {
                        return Ok((sse_tx.usage_report(), status_code == 200));
                    }
                    let _ = client.flush().await;
                }
                return Ok((sse_tx.usage_report(), false));
            }

            match sse_tx.into_anthropic_json_response() {
                Ok((anthropic_body, report)) => {
                    let out_head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        anthropic_body.len()
                    );
                    let _ = client.write_all(out_head.as_bytes()).await;
                    let _ = client.write_all(&anthropic_body).await;
                    let _ = client.flush().await;
                    return Ok((report, false));
                }
                Err(err) => {
                    let err_payload = serde_json::to_vec(&json!({
                        "type": "error",
                        "error": {
                            "type": "api_error",
                            "message": err.to_string(),
                        }
                    }))
                    .unwrap_or_else(|_| {
                        b"{\"type\":\"error\",\"error\":{\"type\":\"api_error\",\"message\":\"upstream error\"}}"
                            .to_vec()
                    });
                    let out_head = format!(
                        "HTTP/1.1 502 Bad Gateway\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        err_payload.len()
                    );
                    let _ = client.write_all(out_head.as_bytes()).await;
                    let _ = client.write_all(&err_payload).await;
                    let _ = client.flush().await;
                    return Ok((UsageReport::default(), false));
                }
            }
        }

        Err(last_err.unwrap_or_else(|| {
            anyhow::anyhow!("upstream request to {} failed", active_bridge.upstream_domain)
        }))
    }

    /// Starts a lightweight local HTTP Egress Proxy listener (`127.0.0.1:port`) that inspects
    /// outbound requests from Agent sandboxes, enforces domain allowlists, and injects boundary secrets.
    pub async fn start_local_proxy(
        self: Arc<Self>,
        bind_addr: &str,
    ) -> anyhow::Result<SocketAddr> {
        self.start_local_proxy_with_bound_identity(bind_addr, None).await
    }

    /// Starts a local HTTP Egress Proxy listener optionally pinned to a specific `AgentIdentity`.
    /// When `pinned_identity` is provided (per-sandbox listener), client `X-Aegis-Org` and
    /// `X-Aegis-Agent` headers cannot spoof another tenant or agent principal.
    pub async fn start_local_proxy_with_bound_identity(
        self: Arc<Self>,
        bind_addr: &str,
        pinned_identity: Option<AgentIdentity>,
    ) -> anyhow::Result<SocketAddr> {
        let (addr, _handle) = self
            .start_local_proxy_abortable(bind_addr, pinned_identity)
            .await?;
        Ok(addr)
    }

    async fn should_continue_after_accept_error(err: &std::io::Error) -> bool {
        if matches!(
            err.kind(),
            std::io::ErrorKind::InvalidInput | std::io::ErrorKind::Unsupported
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
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        true
    }

    /// Variant of [`Self::start_local_proxy_with_bound_identity`] that also returns the background
    /// accept-loop task handle so short-lived package-install sandboxes can abort it on teardown.
    pub async fn start_local_proxy_abortable(
        self: Arc<Self>,
        bind_addr: &str,
        pinned_identity: Option<AgentIdentity>,
    ) -> anyhow::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
        const MAX_CONCURRENT_PROXY_CONNS: usize = 256;
        const PROXY_REQUEST_READ_TIMEOUT: std::time::Duration =
            std::time::Duration::from_secs(30);

        enum ProxyLineRead {
            Line(String),
            Eof,
            Timeout,
            Malformed,
        }

        async fn write_proxy_json_error(
            stream: &mut TcpStream,
            status_line: &str,
            body_json: serde_json::Value,
        ) {
            let body = body_json.to_string();
            let resp = format!(
                "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.flush().await;
            let _ = stream.shutdown().await;
        }

        async fn read_proxy_line_with_deadline(
            reader: &mut BufReader<&mut TcpStream>,
            deadline: tokio::time::Instant,
        ) -> ProxyLineRead {
            match tokio::time::timeout_at(deadline, read_bounded_http_line(reader, 64 * 1024))
                .await
            {
                Ok(Ok(Some(line))) => ProxyLineRead::Line(line),
                Ok(Ok(None)) => ProxyLineRead::Eof,
                Err(_) => ProxyLineRead::Timeout,
                Ok(Err(e)) if e.kind() == std::io::ErrorKind::TimedOut => ProxyLineRead::Timeout,
                Ok(Err(_)) => ProxyLineRead::Malformed,
            }
        }

        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let gw = self.clone();
        let conn_sem = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_PROXY_CONNS));

        let handle = tokio::spawn(async move {
            let mut conn_tasks = tokio::task::JoinSet::new();
            loop {
                while conn_tasks.try_join_next().is_some() {}
                let accept_res = tokio::select! {
                    res = listener.accept() => res,
                    Some(_) = conn_tasks.join_next(), if !conn_tasks.is_empty() => continue,
                };
                let (mut stream, _) = match accept_res {
                    Ok(v) => v,
                    Err(err) => {
                        if Self::should_continue_after_accept_error(&err).await {
                            continue;
                        }
                        break;
                    }
                };
                let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let gw_conn = gw.clone();
                let bound_id = pinned_identity.clone();
                conn_tasks.spawn(async move {
                    let _permit = permit;
                    let read_deadline = tokio::time::Instant::now() + PROXY_REQUEST_READ_TIMEOUT;
                    let mut reader = BufReader::new(&mut stream);

                    let request_line =
                        match read_proxy_line_with_deadline(&mut reader, read_deadline).await {
                            ProxyLineRead::Line(line) => line,
                            ProxyLineRead::Eof => return,
                            ProxyLineRead::Malformed => {
                                write_proxy_json_error(
                                    reader.get_mut(),
                                    "HTTP/1.1 400 Bad Request",
                                    json!({
                                        "egress": "invalid_http_request_line",
                                        "reason": "Malformed HTTP request line"
                                    }),
                                )
                                .await;
                                return;
                            }
                            ProxyLineRead::Timeout => {
                                write_proxy_json_error(
                                    reader.get_mut(),
                                    "HTTP/1.1 408 Request Timeout",
                                    json!({
                                        "egress": "request_timeout",
                                        "reason": "Timed out reading proxy request line"
                                    }),
                                )
                                .await;
                                return;
                            }
                        };
                    let req_line_trimmed = request_line
                        .strip_suffix("\r\n")
                        .or_else(|| request_line.strip_suffix('\n'))
                        .unwrap_or(request_line.as_str());
                    let parts: Vec<&str> = req_line_trimmed.split_whitespace().collect();
                    let method = parts.first().copied().unwrap_or("").to_string();
                    let raw_target = parts.get(1).copied().unwrap_or("/").to_string();
                    let http_version = parts.get(2).copied().unwrap_or("");
                    if parts.len() != 3
                        || !matches!(http_version, "HTTP/1.1" | "HTTP/1.0")
                        || !matches!(
                            method.as_str(),
                            "GET"
                                | "POST"
                                | "PUT"
                                | "DELETE"
                                | "PATCH"
                                | "HEAD"
                                | "OPTIONS"
                                | "CONNECT"
                        )
                    {
                        write_proxy_json_error(
                            reader.get_mut(),
                            "HTTP/1.1 400 Bad Request",
                            json!({
                                "egress": "invalid_http_method",
                                "method": method
                            }),
                        )
                        .await;
                        return;
                    }

                    let mut headers: HashMap<String, String> = HashMap::new();
                    let mut seen_content_length: Option<usize> = None;
                    let mut has_transfer_encoding = false;
                    let mut seen_host = false;
                    let mut malformed_framing = false;
                    let mut body_too_large = false;
                    let mut header_count: usize = 0;
                    let mut total_header_bytes: usize = 0;
                    loop {
                        let line =
                            match read_proxy_line_with_deadline(&mut reader, read_deadline).await {
                                ProxyLineRead::Line(l) => l,
                                ProxyLineRead::Eof => break,
                                ProxyLineRead::Timeout => {
                                    write_proxy_json_error(
                                        reader.get_mut(),
                                        "HTTP/1.1 408 Request Timeout",
                                        json!({
                                            "egress": "request_timeout",
                                            "reason": "Timed out reading proxy request headers"
                                        }),
                                    )
                                    .await;
                                    return;
                                }
                                ProxyLineRead::Malformed => {
                                    malformed_framing = true;
                                    break;
                                }
                            };
                        let line_body = line
                            .strip_suffix("\r\n")
                            .or_else(|| line.strip_suffix('\n'))
                            .unwrap_or(line.as_str());
                        if line_body.is_empty() {
                            break;
                        }
                        if line_body.trim().is_empty() {
                            malformed_framing = true;
                            break;
                        }
                        total_header_bytes = total_header_bytes.saturating_add(line.len());
                        header_count += 1;
                        if total_header_bytes > MAX_PROXY_HEADER_BYTES
                            || header_count > MAX_PROXY_HEADERS
                        {
                            malformed_framing = true;
                            break;
                        }
                        let Some((k, v)) = line_body.split_once(':') else {
                            malformed_framing = true;
                            break;
                        };
                        if !claude_bridge::is_valid_http_header_name(k)
                            || !claude_bridge::is_safe_http_header_value(v)
                        {
                            malformed_framing = true;
                            break;
                        }
                        let key = k.to_string();
                        let val = v.trim().to_string();
                        if key.eq_ignore_ascii_case("host") {
                            if seen_host {
                                malformed_framing = true;
                                break;
                            }
                            seen_host = true;
                        }
                        if key.eq_ignore_ascii_case("transfer-encoding") {
                            if has_transfer_encoding || !val.eq_ignore_ascii_case("chunked") {
                                malformed_framing = true;
                                break;
                            }
                            has_transfer_encoding = true;
                        }
                        if key.eq_ignore_ascii_case("content-length") {
                            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                                malformed_framing = true;
                                break;
                            }
                            match val.parse::<usize>() {
                                Ok(declared) => {
                                    if let Some(prev) = seen_content_length {
                                        if prev != declared {
                                            malformed_framing = true;
                                        }
                                    }
                                    seen_content_length = Some(declared);
                                    if declared > MAX_PROXY_BODY_BYTES {
                                        body_too_large = true;
                                    }
                                }
                                Err(_) => {
                                    malformed_framing = true;
                                }
                            }
                        }
                        if let Some(existing_key) = headers
                            .keys()
                            .find(|existing| existing.eq_ignore_ascii_case(&key))
                            .cloned()
                        {
                            let lower = key.to_ascii_lowercase();
                            if matches!(
                                lower.as_str(),
                                "host"
                                    | "content-length"
                                    | "content-type"
                                    | "authorization"
                                    | "x-api-key"
                                    | "user-agent"
                            ) {
                                headers.insert(existing_key, val);
                            } else if let Some(prev) = headers.get_mut(&existing_key) {
                                if !prev.is_empty() {
                                    prev.push_str(", ");
                                }
                                prev.push_str(&val);
                            }
                        } else {
                            headers.insert(key, val);
                        }
                    }

                    if malformed_framing || (has_transfer_encoding && seen_content_length.is_some()) {
                        write_proxy_json_error(
                            reader.get_mut(),
                            "HTTP/1.1 400 Bad Request",
                            json!({
                                "egress": "malformed_http_framing",
                                "reason": "Ambiguous or invalid Content-Length / Transfer-Encoding framing"
                            }),
                        )
                        .await;
                        return;
                    }
                    let content_length = seen_content_length.unwrap_or(0);
                    if body_too_large {
                        write_proxy_json_error(
                            reader.get_mut(),
                            "HTTP/1.1 413 Payload Too Large",
                            json!({
                                "egress": "request_too_large",
                                "limit_bytes": MAX_PROXY_BODY_BYTES
                            }),
                        )
                        .await;
                        return;
                    }

                    let chunked = has_transfer_encoding;
                    if headers.iter().any(|(k, v)| {
                        k.eq_ignore_ascii_case("expect")
                            && v.to_ascii_lowercase().contains("100-continue")
                    }) {
                        let _ = reader
                            .get_mut()
                            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                            .await;
                    }

                    let mut req_body: Vec<u8> = Vec::new();
                    let mut _body_permits: Vec<tokio::sync::OwnedSemaphorePermit> = Vec::new();
                    if chunked {
                        let mut raw = Vec::new();
                        let mut chunk_buf: Vec<u8> = Vec::new();
                        loop {
                            let size_line = match read_proxy_line_with_deadline(
                                &mut reader,
                                read_deadline,
                            )
                            .await
                            {
                                ProxyLineRead::Line(l) => l,
                                ProxyLineRead::Timeout => {
                                    write_proxy_json_error(
                                        reader.get_mut(),
                                        "HTTP/1.1 408 Request Timeout",
                                        json!({
                                            "egress": "request_timeout",
                                            "reason": "Timed out reading chunked request body"
                                        }),
                                    )
                                    .await;
                                    return;
                                }
                                ProxyLineRead::Eof | ProxyLineRead::Malformed => {
                                    write_proxy_json_error(
                                        reader.get_mut(),
                                        "HTTP/1.1 400 Bad Request",
                                        json!({ "egress": "malformed_chunked_body" }),
                                    )
                                    .await;
                                    return;
                                }
                            };
                            let hex_part = size_line.split(';').next().unwrap_or("").trim();
                            let size = if hex_part.is_empty()
                                || !hex_part.bytes().all(|b| b.is_ascii_hexdigit())
                            {
                                write_proxy_json_error(
                                    reader.get_mut(),
                                    "HTTP/1.1 400 Bad Request",
                                    json!({ "egress": "malformed_chunked_body" }),
                                )
                                .await;
                                return;
                            } else {
                                match usize::from_str_radix(hex_part, 16) {
                                    Ok(s) => s,
                                    Err(_) => {
                                        write_proxy_json_error(
                                            reader.get_mut(),
                                            "HTTP/1.1 400 Bad Request",
                                            json!({ "egress": "malformed_chunked_body" }),
                                        )
                                        .await;
                                        return;
                                    }
                                }
                            };
                            if size == 0 {
                                // Consume optional trailers up to MAX_CHUNK_TRAILERS.
                                let mut trailer_count = 0usize;
                                loop {
                                    match read_proxy_line_with_deadline(&mut reader, read_deadline)
                                        .await
                                    {
                                        ProxyLineRead::Line(trailer) => {
                                            let trailer_body = trailer
                                                .strip_suffix("\r\n")
                                                .or_else(|| trailer.strip_suffix('\n'))
                                                .unwrap_or(trailer.as_str());
                                            if trailer_body.is_empty() {
                                                break;
                                            }
                                            if trailer_body.trim().is_empty() {
                                                write_proxy_json_error(
                                                    reader.get_mut(),
                                                    "HTTP/1.1 400 Bad Request",
                                                    json!({ "egress": "malformed_chunked_body" }),
                                                )
                                                .await;
                                                return;
                                            }
                                            trailer_count += 1;
                                            if trailer_count > MAX_CHUNK_TRAILERS {
                                                write_proxy_json_error(
                                                    reader.get_mut(),
                                                    "HTTP/1.1 400 Bad Request",
                                                    json!({ "egress": "malformed_chunked_body" }),
                                                )
                                                .await;
                                                return;
                                            }
                                        }
                                        ProxyLineRead::Timeout => {
                                            write_proxy_json_error(
                                                reader.get_mut(),
                                                "HTTP/1.1 408 Request Timeout",
                                                json!({
                                                    "egress": "request_timeout",
                                                    "reason": "Timed out reading chunked trailers"
                                                }),
                                            )
                                            .await;
                                            return;
                                        }
                                        ProxyLineRead::Eof | ProxyLineRead::Malformed => {
                                            write_proxy_json_error(
                                                reader.get_mut(),
                                                "HTTP/1.1 400 Bad Request",
                                                json!({ "egress": "malformed_chunked_body" }),
                                            )
                                            .await;
                                            return;
                                        }
                                    }
                                }
                                break;
                            }
                            if raw.len().saturating_add(size) > MAX_PROXY_BODY_BYTES {
                                body_too_large = true;
                                break;
                            }
                            let mut chunk_remaining = size;
                            while chunk_remaining > 0 {
                                let to_read = chunk_remaining.min(PROXY_BODY_READ_CHUNK_BYTES);
                                if chunk_buf.len() < to_read {
                                    chunk_buf.resize(to_read, 0);
                                }
                                let n = match tokio::time::timeout_at(
                                    read_deadline,
                                    reader.read(&mut chunk_buf[..to_read]),
                                )
                                .await
                                {
                                    Ok(Ok(0)) => {
                                        write_proxy_json_error(
                                            reader.get_mut(),
                                            "HTTP/1.1 400 Bad Request",
                                            json!({ "egress": "malformed_chunked_body" }),
                                        )
                                        .await;
                                        return;
                                    }
                                    Ok(Ok(n)) => n,
                                    Err(_) => {
                                        write_proxy_json_error(
                                            reader.get_mut(),
                                            "HTTP/1.1 408 Request Timeout",
                                            json!({
                                                "egress": "request_timeout",
                                                "reason": "Timed out reading chunked body bytes"
                                            }),
                                        )
                                        .await;
                                        return;
                                    }
                                    Ok(Err(e)) if e.kind() == std::io::ErrorKind::TimedOut => {
                                        write_proxy_json_error(
                                            reader.get_mut(),
                                            "HTTP/1.1 408 Request Timeout",
                                            json!({
                                                "egress": "request_timeout",
                                                "reason": "Timed out reading chunked body bytes"
                                            }),
                                        )
                                        .await;
                                        return;
                                    }
                                    Ok(Err(_)) => {
                                        write_proxy_json_error(
                                            reader.get_mut(),
                                            "HTTP/1.1 400 Bad Request",
                                            json!({ "egress": "malformed_chunked_body" }),
                                        )
                                        .await;
                                        return;
                                    }
                                };
                                let permit = match tokio::time::timeout_at(
                                    read_deadline,
                                    gw_conn.body_budget_sem.clone().acquire_many_owned(n as u32),
                                )
                                .await
                                {
                                    Ok(Ok(p)) => p,
                                    _ => {
                                        write_proxy_json_error(
                                            reader.get_mut(),
                                            "HTTP/1.1 503 Service Unavailable",
                                            json!({
                                                "egress": "body_memory_budget_exhausted",
                                                "reason": "Gateway in-flight request body memory budget exhausted"
                                            }),
                                        )
                                        .await;
                                        return;
                                    }
                                };
                                _body_permits.push(permit);
                                raw.extend_from_slice(&chunk_buf[..n]);
                                chunk_remaining -= n;
                            }
                            let mut crlf = [0u8; 2];
                            match tokio::time::timeout_at(
                                read_deadline,
                                reader.read_exact(&mut crlf),
                            )
                            .await
                            {
                                Ok(Ok(_)) if crlf == *b"\r\n" => {}
                                Err(_) => {
                                    write_proxy_json_error(
                                        reader.get_mut(),
                                        "HTTP/1.1 408 Request Timeout",
                                        json!({
                                            "egress": "request_timeout",
                                            "reason": "Timed out reading chunk CRLF"
                                        }),
                                    )
                                    .await;
                                    return;
                                }
                                Ok(Err(e)) if e.kind() == std::io::ErrorKind::TimedOut => {
                                    write_proxy_json_error(
                                        reader.get_mut(),
                                        "HTTP/1.1 408 Request Timeout",
                                        json!({
                                            "egress": "request_timeout",
                                            "reason": "Timed out reading chunk CRLF"
                                        }),
                                    )
                                    .await;
                                    return;
                                }
                                _ => {
                                    write_proxy_json_error(
                                        reader.get_mut(),
                                        "HTTP/1.1 400 Bad Request",
                                        json!({ "egress": "malformed_chunked_body" }),
                                    )
                                    .await;
                                    return;
                                }
                            }
                        }
                        if body_too_large {
                            write_proxy_json_error(
                                reader.get_mut(),
                                "HTTP/1.1 413 Payload Too Large",
                                json!({
                                    "egress": "request_too_large",
                                    "limit_bytes": MAX_PROXY_BODY_BYTES
                                }),
                            )
                            .await;
                            return;
                        }
                        req_body = raw;
                    } else if content_length > 0 {
                        req_body = Vec::with_capacity(
                            content_length.min(PROXY_BODY_READ_CHUNK_BYTES),
                        );
                        let mut chunk_buf =
                            vec![0u8; content_length.min(PROXY_BODY_READ_CHUNK_BYTES)];
                        let mut remaining = content_length;
                        while remaining > 0 {
                            let to_read = remaining.min(chunk_buf.len());
                            let n = match tokio::time::timeout_at(
                                read_deadline,
                                reader.read(&mut chunk_buf[..to_read]),
                            )
                            .await
                            {
                                Ok(Ok(0)) => {
                                    write_proxy_json_error(
                                        reader.get_mut(),
                                        "HTTP/1.1 400 Bad Request",
                                        json!({
                                            "egress": "truncated_request_body",
                                            "expected_bytes": content_length
                                        }),
                                    )
                                    .await;
                                    return;
                                }
                                Ok(Ok(n)) => n,
                                Err(_) => {
                                    write_proxy_json_error(
                                        reader.get_mut(),
                                        "HTTP/1.1 408 Request Timeout",
                                        json!({
                                            "egress": "request_timeout",
                                            "reason": "Timed out reading request body"
                                        }),
                                    )
                                    .await;
                                    return;
                                }
                                Ok(Err(e)) if e.kind() == std::io::ErrorKind::TimedOut => {
                                    write_proxy_json_error(
                                        reader.get_mut(),
                                        "HTTP/1.1 408 Request Timeout",
                                        json!({
                                            "egress": "request_timeout",
                                            "reason": "Timed out reading request body"
                                        }),
                                    )
                                    .await;
                                    return;
                                }
                                Ok(Err(_)) => {
                                    write_proxy_json_error(
                                        reader.get_mut(),
                                        "HTTP/1.1 400 Bad Request",
                                        json!({
                                            "egress": "truncated_request_body",
                                            "expected_bytes": content_length
                                        }),
                                    )
                                    .await;
                                    return;
                                }
                            };
                            let permit = match tokio::time::timeout_at(
                                read_deadline,
                                gw_conn.body_budget_sem.clone().acquire_many_owned(n as u32),
                            )
                            .await
                            {
                                Ok(Ok(p)) => p,
                                _ => {
                                    write_proxy_json_error(
                                        reader.get_mut(),
                                        "HTTP/1.1 503 Service Unavailable",
                                        json!({
                                            "egress": "body_memory_budget_exhausted",
                                            "reason": "Gateway in-flight request body memory budget exhausted"
                                        }),
                                    )
                                    .await;
                                    return;
                                }
                            };
                            _body_permits.push(permit);
                            req_body.extend_from_slice(&chunk_buf[..n]);
                            remaining -= n;
                        }
                    }
                    let req_body_text = match Self::decode_dlp_body_text(&headers, &req_body) {
                        Ok(t) => t,
                        Err(err) => {
                            let body = json!({
                                "egress": "blocked_exfiltration",
                                "placeholder": "DLP:UNINSPECTABLE_GZIP_BODY",
                                "message": format!("Blocked gzip request body that failed bounded DLP inspection: {err}")
                            })
                            .to_string();
                            let resp = format!(
                                "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                            return;
                        }
                    };
                    let buffered_tail = reader.buffer().to_vec();
                    drop(reader);

                    let identity = if let Some(pinned) = bound_id {
                        pinned
                    } else {
                        let org_id = header_ci(&headers, "X-Aegis-Org")
                            .map(str::to_string)
                            .unwrap_or_else(|| "default-org".to_string());
                        let agent_id = header_ci(&headers, "X-Aegis-Agent")
                            .map(str::to_string)
                            .unwrap_or_else(|| "sandbox-agent".to_string());
                        AgentIdentity::new(org_id, agent_id, "Sandboxed Process")
                    };

                    // Plane 3 Zero-MITM All-Ecosystem Read-Only Registry & Artifact Proxy (`/__aegis/reg/<eco>/...`).
                    let reg_origin = Self::extract_origin_path_and_query(&raw_target);
                    let reg_origin_path = reg_origin.split('?').next().unwrap_or(reg_origin.as_str());
                    if reg_origin_path == "/__aegis/reg" || reg_origin_path.starts_with("/__aegis/reg/") {
                        let Some(reg_engine) = gw_conn.registry_engine().await else {
                            write_proxy_json_error(
                                &mut stream,
                                "HTTP/1.1 403 Forbidden",
                                json!({
                                    "egress": "registry_proxy_disabled",
                                    "reason": "Plane 3 Read-Only Registry Proxy is disabled"
                                }),
                            )
                            .await;
                            return;
                        };
                        let Some((eco, subpath)) = RegistryProxyEngine::parse_registry_route(&raw_target) else {
                            write_proxy_json_error(
                                &mut stream,
                                "HTTP/1.1 400 Bad Request",
                                json!({
                                    "egress": "invalid_registry_route",
                                    "target": raw_target
                                }),
                            )
                            .await;
                            return;
                        };
                        let local_host_fallback = local_addr.to_string();
                        reg_engine
                            .handle_http_request(
                                &mut stream,
                                &identity,
                                &eco,
                                &subpath,
                                &method,
                                &headers,
                                &req_body,
                                &local_host_fallback,
                                &gw_conn.tls_config,
                                &gw_conn.upstream_overrides,
                                &gw_conn.vault,
                                &gw_conn.scopes,
                                &gw_conn.event_sink,
                            )
                            .await;
                        return;
                    }

                    // Internal local MCP broker relay (`/__aegis/mcp/_kernel` and `/__aegis/mcp/<server_id>`).
                    let mcp_origin = Self::extract_origin_path_and_query(&raw_target);
                    let mcp_origin_path = mcp_origin.split('?').next().unwrap_or(mcp_origin.as_str());
                    if mcp_origin_path == "/__aegis/mcp" || mcp_origin_path.starts_with("/__aegis/mcp/") {
                        if !matches!(
                            method.as_str(),
                            "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "HEAD" | "OPTIONS"
                        ) {
                            let b = json!({
                                "egress": "invalid_mcp_method",
                                "method": method
                            })
                            .to_string();
                            let resp = format!(
                                "HTTP/1.1 405 Method Not Allowed\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                                b.len()
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                            return;
                        }
                        let Some(broker_path) = Self::local_mcp_broker_route(&raw_target) else {
                            let b = json!({
                                "egress": "invalid_mcp_broker_route",
                                "target": raw_target
                            })
                            .to_string();
                            let resp = format!(
                                "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                                b.len()
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                            return;
                        };
                        let endpoint_opt = gw_conn.local_mcp_broker_endpoint.read().await.clone();
                        let Some(endpoint) = endpoint_opt else {
                            let b = json!({ "error": "Local MCP broker relay is not active in this session" })
                                .to_string();
                            let resp = format!(
                                "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                                b.len()
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                            return;
                        };
                        let relay_res = if let Some(tcp_addr) = endpoint.strip_prefix("tcp://") {
                            match tokio::time::timeout(
                                UPSTREAM_CONNECT_TIMEOUT,
                                TcpStream::connect(tcp_addr),
                            )
                            .await
                            {
                                Ok(Ok(mut bs)) => {
                                    Self::relay_to_local_broker_stream(
                                        &mut bs,
                                        &mut stream,
                                        &method,
                                        &broker_path,
                                        tcp_addr,
                                        &headers,
                                        &req_body,
                                    )
                                    .await
                                }
                                Ok(Err(e)) => Err(e.into()),
                                Err(_) => Err(anyhow::anyhow!("Local MCP broker TCP connect timed out")),
                            }
                        } else {
                            #[cfg(unix)]
                            {
                                match tokio::time::timeout(
                                    UPSTREAM_CONNECT_TIMEOUT,
                                    tokio::net::UnixStream::connect(&endpoint),
                                )
                                .await
                                {
                                    Ok(Ok(mut bs)) => {
                                        Self::relay_to_local_broker_stream(
                                            &mut bs,
                                            &mut stream,
                                            &method,
                                            &broker_path,
                                            "aegis-session-broker",
                                            &headers,
                                            &req_body,
                                        )
                                        .await
                                    }
                                    Ok(Err(e)) => Err(e.into()),
                                    Err(_) => Err(anyhow::anyhow!("Local MCP broker Unix connect timed out")),
                                }
                            }
                            #[cfg(not(unix))]
                            {
                                Err(anyhow::anyhow!("Unix socket broker not supported on this platform"))
                            }
                        };
                        if let Err(err) = relay_res {
                            let b = json!({ "error": format!("Local MCP broker relay failed: {err}") })
                                .to_string();
                            let resp = format!(
                                "HTTP/1.1 502 Bad Gateway\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                                b.len()
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                        }
                        return;
                    }

                    // Claude Harness model bridge (`/__aegis/base/claude-bridge/...`).
                    // Supports Tier 1 (native Anthropic `/v1/messages`) and Tier 2 (full
                    // Anthropic <-> OpenAI `/v1/chat/completions` JSON + SSE streaming translation).
                    if let Some(sub_path) = claude_bridge::claude_bridge_route(&raw_target) {
                        let Some(bridge_cfg) = gw_conn.claude_bridge().await else {
                            let body = json!({
                                "error": "claude-bridge is not configured for this session"
                            })
                            .to_string();
                            let resp = format!(
                                "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                            return;
                        };

                        if matches!(
                            bridge_cfg.wire_protocol,
                            ClaudeBridgeWireProtocol::OpenAiChatCompletions
                                | ClaudeBridgeWireProtocol::OpenAiCodexResponses
                        ) {
                            if let Some((status, aux_body)) =
                                claude_bridge::maybe_handle_auxiliary_endpoint(
                                    &method,
                                    &sub_path,
                                    &req_body,
                                    &bridge_cfg,
                                )
                            {
                                let reason_phrase = if status == 200 { "OK" } else { "Error" };
                                let resp = format!(
                                    "HTTP/1.1 {status} {reason_phrase}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{aux_body}",
                                    aux_body.len()
                                );
                                let _ = stream.write_all(resp.as_bytes()).await;
                                return;
                            }
                        }

                        let mut route_headers = headers.clone();
                        route_headers.retain(|k, _| !k.eq_ignore_ascii_case("host"));
                        let spec_path = match bridge_cfg.wire_protocol {
                            ClaudeBridgeWireProtocol::AnthropicNative => {
                                claude_bridge::join_anthropic_path(&bridge_cfg.base_path, &sub_path)
                            }
                            ClaudeBridgeWireProtocol::OpenAiChatCompletions => {
                                claude_bridge::join_openai_chat_path(&bridge_cfg.base_path)
                            }
                            ClaudeBridgeWireProtocol::OpenAiCodexResponses => {
                                claude_bridge::join_codex_responses_path(&bridge_cfg.base_path)
                            }
                        };
                        let spec = OutboundRequestSpec {
                            target_domain: bridge_cfg.upstream_domain.clone(),
                            method: method.clone(),
                            path: spec_path.clone(),
                            headers: route_headers,
                        };
                        let (effective_req_body, redacted_event) =
                            if let Some(sanitized) = gw_conn
                                .maybe_sanitize_llm_tool_history_body(&identity.org_id, &req_body)
                                .await
                            {
                                (
                                    Cow::Owned(sanitized.bytes),
                                    Some((sanitized.labels, sanitized.redacted_fields)),
                                )
                            } else {
                                (Cow::Borrowed(req_body.as_slice()), None)
                            };
                        let inspect_body_text = match Self::decode_dlp_body_text(
                            &headers,
                            effective_req_body.as_ref(),
                        ) {
                            Ok(t) => t,
                            Err(err) => {
                                let body = json!({
                                    "egress": "blocked_exfiltration",
                                    "placeholder": "DLP:UNINSPECTABLE_GZIP_BODY",
                                    "message": format!("Blocked gzip request body that failed bounded DLP inspection: {err}")
                                })
                                .to_string();
                                let resp = format!(
                                    "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                    body.len()
                                );
                                let _ = stream.write_all(resp.as_bytes()).await;
                                return;
                            }
                        };
                        match gw_conn
                            .inspect_and_inject_with_body(
                                &identity,
                                &spec,
                                Some(inspect_body_text.as_ref()),
                            )
                            .await
                        {
                            Ok(EgressVerdict::AllowedAndSanitized { .. }) => {
                                if let Some((labels, redacted_fields)) = redacted_event {
                                    gw_conn
                                        .emit_guard_event(EgressGuardEvent::DlpRedacted {
                                            org_id: identity.org_id.clone(),
                                            agent_id: identity.agent_id.clone(),
                                            domain: bridge_cfg.upstream_domain.clone(),
                                            path: Self::normalize_request_path(&spec_path),
                                            labels,
                                            redacted_fields,
                                        })
                                        .await;
                                }
                                let (dlp_cfg, pseudo_table, breaker) =
                                    gw_conn.resolve_agent_stage1_handles(&identity).await;
                                let pricing_snapshot = gw_conn.pricing.read().await.clone();

                                let pre_flight = if let Some(ref b) = breaker {
                                    match b.pre_flight_check_and_reserve(
                                        effective_req_body.as_ref(),
                                        &pricing_snapshot,
                                    ) {
                                        Ok(res) => Some(res),
                                        Err(boxed) => {
                                            let (reason, maybe_ev) = *boxed;
                                            if let Some(ev) = maybe_ev {
                                                gw_conn.emit_guard_event(ev).await;
                                            }
                                            let resp = breaker::format_tripwire_http_429(&reason);
                                            let _ = stream.write_all(resp.as_bytes()).await;
                                            return;
                                        }
                                    }
                                } else {
                                    None
                                };

                                let mut effective_body: Cow<'_, [u8]> = effective_req_body;
                                if dlp_cfg
                                    .as_ref()
                                    .is_some_and(|c| c.pseudonym_mode == PseudonymMode::Pseudonymize)
                                {
                                    if let Some(ref tbl) = pseudo_table {
                                        let custom_rules = dlp_cfg
                                            .as_ref()
                                            .map(|c| c.custom_patterns.as_slice())
                                            .unwrap_or(&[]);
                                        if let Some(masked) = tbl.pseudonymize_json_request_body(
                                            effective_body.as_ref(),
                                            custom_rules,
                                        ) {
                                            effective_body = Cow::Owned(masked);
                                        }
                                    }
                                }

                                let override_entry = gw_conn
                                    .upstream_overrides
                                    .read()
                                    .await
                                    .get(&bridge_cfg.upstream_domain)
                                    .cloned();
                                let (up_addr, use_tls, allow_override_local) =
                                    if let Some((addr, tls)) = override_entry {
                                        (addr, tls, true)
                                    } else {
                                        (
                                            bridge_cfg.upstream_addr.clone(),
                                            bridge_cfg.use_tls,
                                            bridge_cfg.allow_local_upstream,
                                        )
                                    };

                                match bridge_cfg.wire_protocol {
                                    ClaudeBridgeWireProtocol::AnthropicNative => {
                                        if let Some(rewritten) =
                                            claude_bridge::rewrite_anthropic_model_in_body(
                                                effective_body.as_ref(),
                                                bridge_cfg.model_override.as_deref(),
                                            )
                                        {
                                            effective_body = Cow::Owned(rewritten);
                                        }
                                        let upstream_headers =
                                            claude_bridge::build_anthropic_upstream_headers(
                                                &headers,
                                                &bridge_cfg,
                                            );
                                        let host_hdr = bridge_cfg.host_header();
                                        if pseudo_table.is_none() && breaker.is_none() {
                                            if let Err(err) = gw_conn
                                                .forward_reverse_proxy(
                                                    &mut stream,
                                                    &up_addr,
                                                    allow_override_local,
                                                    use_tls,
                                                    &bridge_cfg.upstream_domain,
                                                    &host_hdr,
                                                    &method,
                                                    &spec_path,
                                                    &upstream_headers,
                                                    effective_body.as_ref(),
                                                )
                                                .await
                                            {
                                                let body = json!({
                                                    "egress": "upstream_io_error",
                                                    "target": bridge_cfg.upstream_domain,
                                                    "error": err.to_string()
                                                })
                                                .to_string();
                                                let resp = format!(
                                                    "HTTP/1.1 502 Bad Gateway\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                                    body.len()
                                                );
                                                let _ = stream.write_all(resp.as_bytes()).await;
                                            }
                                        } else {
                                            match gw_conn
                                                .forward_l7_model_proxy(
                                                    &mut stream,
                                                    &up_addr,
                                                    allow_override_local,
                                                    use_tls,
                                                    &bridge_cfg.upstream_domain,
                                                    &host_hdr,
                                                    &method,
                                                    &spec_path,
                                                    &upstream_headers,
                                                    effective_body.as_ref(),
                                                    pseudo_table.as_deref(),
                                                )
                                                .await
                                            {
                                                Ok((report, charge_preflight_on_zero)) => {
                                                    if let (Some(ref b), Some(res)) =
                                                        (&breaker, pre_flight)
                                                    {
                                                        if let Some(ev) =
                                                            b.settle_reservation_with_floor(
                                                                res,
                                                                &report,
                                                                &pricing_snapshot,
                                                                charge_preflight_on_zero,
                                                            )
                                                        {
                                                            gw_conn.emit_guard_event(ev).await;
                                                        }
                                                    }
                                                }
                                                Err(err) => {
                                                    if let (Some(ref b), Some(res)) =
                                                        (&breaker, pre_flight)
                                                    {
                                                        b.cancel_reservation(res);
                                                    }
                                                    let body = json!({
                                                        "egress": "upstream_io_error",
                                                        "target": bridge_cfg.upstream_domain,
                                                        "error": err.to_string()
                                                    })
                                                    .to_string();
                                                    let resp = format!(
                                                        "HTTP/1.1 502 Bad Gateway\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                                        body.len()
                                                    );
                                                    let _ = stream.write_all(resp.as_bytes()).await;
                                                }
                                            }
                                        }
                                    }
                                    ClaudeBridgeWireProtocol::OpenAiChatCompletions => {
                                        let (oa_body, eff_model, _is_stream) =
                                            match claude_bridge::translate_anthropic_request_to_openai(
                                                effective_body.as_ref(),
                                                &bridge_cfg,
                                            ) {
                                                Ok(v) => v,
                                                Err(err) => {
                                                    if let (Some(ref b), Some(res)) =
                                                        (&breaker, pre_flight)
                                                    {
                                                        b.cancel_reservation(res);
                                                    }
                                                    let body = json!({
                                                        "type": "error",
                                                        "error": {
                                                            "type": "invalid_request_error",
                                                            "message": err.to_string(),
                                                        }
                                                    })
                                                    .to_string();
                                                    let resp = format!(
                                                        "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                                        body.len()
                                                    );
                                                    let _ = stream.write_all(resp.as_bytes()).await;
                                                    return;
                                                }
                                            };
                                        match gw_conn
                                            .forward_claude_bridge_openai(
                                                &mut stream,
                                                &bridge_cfg,
                                                &up_addr,
                                                allow_override_local,
                                                use_tls,
                                                &oa_body,
                                                &eff_model,
                                                pseudo_table.as_deref(),
                                            )
                                            .await
                                        {
                                            Ok((report, charge_preflight_on_zero)) => {
                                                if let (Some(ref b), Some(res)) =
                                                    (&breaker, pre_flight)
                                                {
                                                    if let Some(ev) =
                                                        b.settle_reservation_with_floor(
                                                            res,
                                                            &report,
                                                            &pricing_snapshot,
                                                            charge_preflight_on_zero,
                                                        )
                                                    {
                                                        gw_conn.emit_guard_event(ev).await;
                                                    }
                                                }
                                            }
                                            Err(err) => {
                                                if let (Some(ref b), Some(res)) =
                                                    (&breaker, pre_flight)
                                                {
                                                    b.cancel_reservation(res);
                                                }
                                                let body = json!({
                                                    "egress": "upstream_io_error",
                                                    "target": bridge_cfg.upstream_domain,
                                                    "error": err.to_string()
                                                })
                                                .to_string();
                                                let resp = format!(
                                                    "HTTP/1.1 502 Bad Gateway\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                                    body.len()
                                                );
                                                let _ = stream.write_all(resp.as_bytes()).await;
                                            }
                                        }
                                    }
                                    ClaudeBridgeWireProtocol::OpenAiCodexResponses => {
                                        let (codex_body, eff_model, client_wanted_stream) =
                                            match claude_bridge::translate_anthropic_request_to_codex_responses(
                                                effective_body.as_ref(),
                                                &bridge_cfg,
                                            ) {
                                                Ok(v) => v,
                                                Err(err) => {
                                                    if let (Some(ref b), Some(res)) =
                                                        (&breaker, pre_flight)
                                                    {
                                                        b.cancel_reservation(res);
                                                    }
                                                    let body = json!({
                                                        "type": "error",
                                                        "error": {
                                                            "type": "invalid_request_error",
                                                            "message": err.to_string(),
                                                        }
                                                    })
                                                    .to_string();
                                                    let resp = format!(
                                                        "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                                        body.len()
                                                    );
                                                    let _ = stream.write_all(resp.as_bytes()).await;
                                                    return;
                                                }
                                            };
                                        match gw_conn
                                            .forward_claude_bridge_codex_responses(
                                                &mut stream,
                                                &bridge_cfg,
                                                &up_addr,
                                                allow_override_local,
                                                use_tls,
                                                &codex_body,
                                                &eff_model,
                                                client_wanted_stream,
                                                pseudo_table.as_deref(),
                                            )
                                            .await
                                        {
                                            Ok((report, charge_preflight_on_zero)) => {
                                                if let (Some(ref b), Some(res)) =
                                                    (&breaker, pre_flight)
                                                {
                                                    if let Some(ev) =
                                                        b.settle_reservation_with_floor(
                                                            res,
                                                            &report,
                                                            &pricing_snapshot,
                                                            charge_preflight_on_zero,
                                                        )
                                                    {
                                                        gw_conn.emit_guard_event(ev).await;
                                                    }
                                                }
                                            }
                                            Err(err) => {
                                                if let (Some(ref b), Some(res)) =
                                                    (&breaker, pre_flight)
                                                {
                                                    b.cancel_reservation(res);
                                                }
                                                let body = json!({
                                                    "egress": "upstream_io_error",
                                                    "target": bridge_cfg.upstream_domain,
                                                    "error": err.to_string()
                                                })
                                                .to_string();
                                                let resp = format!(
                                                    "HTTP/1.1 502 Bad Gateway\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                                    body.len()
                                                );
                                                let _ = stream.write_all(resp.as_bytes()).await;
                                            }
                                        }
                                    }
                                }
                            }
                            Ok(EgressVerdict::RequiresEscalation { domain, reason }) => {
                                let body = json!({
                                    "egress": "escalation_required",
                                    "domain": domain,
                                    "reason": reason
                                })
                                .to_string();
                                let resp = format!(
                                    "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                    body.len()
                                );
                                let _ = stream.write_all(resp.as_bytes()).await;
                            }
                            Ok(EgressVerdict::BlockedSecretExfiltration {
                                placeholder,
                                unauthorized_domain,
                            }) => {
                                let (_, _, breaker) =
                                    gw_conn.resolve_agent_stage1_handles(&identity).await;
                                if let Some(b) = breaker {
                                    b.record_dlp_block();
                                }
                                gw_conn
                                    .emit_guard_event(EgressGuardEvent::DlpBlocked {
                                        org_id: identity.org_id.clone(),
                                        agent_id: identity.agent_id.clone(),
                                        domain: unauthorized_domain.clone(),
                                        placeholder: placeholder.clone(),
                                    })
                                    .await;
                                let body = json!({
                                    "egress": "blocked_exfiltration",
                                    "placeholder": placeholder,
                                    "unauthorized_domain": unauthorized_domain,
                                    "message": format!(
                                        "Blocked by local Aegis OS outbound DLP proxy [{placeholder} on {unauthorized_domain}]"
                                    )
                                })
                                .to_string();
                                let resp = format!(
                                    "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                    body.len()
                                );
                                let _ = stream.write_all(resp.as_bytes()).await;
                            }
                            Err(err) => {
                                let body = json!({ "error": err.to_string() }).to_string();
                                let resp = format!(
                                    "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                    body.len()
                                );
                                let _ = stream.write_all(resp.as_bytes()).await;
                            }
                        }
                        return;
                    }

                    // Base-URL reverse proxy: the client speaks plain HTTP to loopback, and the
                    // gateway performs L7 allowlist/DLP/secret injection before opening TLS to the
                    // real provider. This is the path that produces `net.request` semantics.
                    if let Some((domain, upstream_path)) = Self::base_url_route(&raw_target) {
                        let mut route_headers = headers.clone();
                        route_headers.retain(|k, _| !k.eq_ignore_ascii_case("host"));
                        let spec = OutboundRequestSpec {
                            target_domain: domain.to_string(),
                            method: method.clone(),
                            path: upstream_path.clone(),
                            headers: route_headers,
                        };
                        let (effective_req_body, redacted_event) =
                            if let Some(sanitized) = gw_conn
                                .maybe_sanitize_llm_tool_history_body(&identity.org_id, &req_body)
                                .await
                            {
                                (
                                    Cow::Owned(sanitized.bytes),
                                    Some((sanitized.labels, sanitized.redacted_fields)),
                                )
                            } else {
                                (Cow::Borrowed(req_body.as_slice()), None)
                            };
                        let inspect_body_text = match Self::decode_dlp_body_text(
                            &headers,
                            effective_req_body.as_ref(),
                        ) {
                            Ok(t) => t,
                            Err(err) => {
                                let body = json!({
                                    "egress": "blocked_exfiltration",
                                    "placeholder": "DLP:UNINSPECTABLE_GZIP_BODY",
                                    "message": format!("Blocked gzip request body that failed bounded DLP inspection: {err}")
                                })
                                .to_string();
                                let resp = format!(
                                    "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                    body.len()
                                );
                                let _ = stream.write_all(resp.as_bytes()).await;
                                return;
                            }
                        };
                        match gw_conn
                            .inspect_and_inject_with_body(
                                &identity,
                                &spec,
                                Some(inspect_body_text.as_ref()),
                            )
                            .await
                        {
                            Ok(EgressVerdict::AllowedAndSanitized {
                                injected_headers,
                                injected_path,
                                ..
                            }) => {
                                if let Some((labels, redacted_fields)) = redacted_event {
                                    gw_conn
                                        .emit_guard_event(EgressGuardEvent::DlpRedacted {
                                            org_id: identity.org_id.clone(),
                                            agent_id: identity.agent_id.clone(),
                                            domain: domain.to_string(),
                                            path: Self::normalize_request_path(&upstream_path),
                                            labels,
                                            redacted_fields,
                                        })
                                        .await;
                                }
                                let (dlp_cfg, pseudo_table, breaker) =
                                    gw_conn.resolve_agent_stage1_handles(&identity).await;
                                let pricing_snapshot = gw_conn.pricing.read().await.clone();

                                let pre_flight = if let Some(ref b) = breaker {
                                    match b.pre_flight_check_and_reserve(
                                        effective_req_body.as_ref(),
                                        &pricing_snapshot,
                                    ) {
                                        Ok(res) => Some(res),
                                        Err(boxed) => {
                                            let (reason, maybe_ev) = *boxed;
                                            if let Some(ev) = maybe_ev {
                                                gw_conn.emit_guard_event(ev).await;
                                            }
                                            let resp = breaker::format_tripwire_http_429(&reason);
                                            let _ = stream.write_all(resp.as_bytes()).await;
                                            return;
                                        }
                                    }
                                } else {
                                    None
                                };

                                let mut effective_body: Cow<'_, [u8]> = effective_req_body;
                                if dlp_cfg
                                    .as_ref()
                                    .is_some_and(|c| c.pseudonym_mode == PseudonymMode::Pseudonymize)
                                {
                                    if let Some(ref tbl) = pseudo_table {
                                        let custom_rules = dlp_cfg
                                            .as_ref()
                                            .map(|c| c.custom_patterns.as_slice())
                                            .unwrap_or(&[]);
                                        if let Some(masked) = tbl.pseudonymize_json_request_body(
                                            effective_body.as_ref(),
                                            custom_rules,
                                        ) {
                                            effective_body = Cow::Owned(masked);
                                        }
                                    }
                                }
                                if breaker.is_some() {
                                    if let Some(with_usage) = breaker::maybe_inject_openai_include_usage(
                                        domain,
                                        &injected_path,
                                        effective_body.as_ref(),
                                    ) {
                                        effective_body = Cow::Owned(with_usage);
                                    }
                                }

                                let override_entry = gw_conn
                                    .upstream_overrides
                                    .read()
                                    .await
                                    .get(domain)
                                    .cloned();
                                let allow_override_local = override_entry.is_some();
                                let (up_addr, use_tls) =
                                    override_entry.unwrap_or_else(|| (format!("{domain}:443"), true));

                                if pseudo_table.is_none() && breaker.is_none() {
                                    if let Err(err) = gw_conn
                                        .forward_reverse_proxy(
                                            &mut stream,
                                            &up_addr,
                                            allow_override_local,
                                            use_tls,
                                            domain,
                                            domain,
                                            &method,
                                            &injected_path,
                                            &injected_headers,
                                            effective_body.as_ref(),
                                        )
                                        .await
                                    {
                                        let body = json!({
                                            "egress": "upstream_io_error",
                                            "target": domain,
                                            "error": err.to_string()
                                        })
                                        .to_string();
                                        let resp = format!(
                                            "HTTP/1.1 502 Bad Gateway\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                            body.len()
                                        );
                                        let _ = stream.write_all(resp.as_bytes()).await;
                                    }
                                } else {
                                    match gw_conn
                                        .forward_l7_model_proxy(
                                            &mut stream,
                                            &up_addr,
                                            allow_override_local,
                                            use_tls,
                                            domain,
                                            domain,
                                            &method,
                                            &injected_path,
                                            &injected_headers,
                                            effective_body.as_ref(),
                                            pseudo_table.as_deref(),
                                        )
                                        .await
                                    {
                                        Ok((report, charge_preflight_on_zero)) => {
                                            if let (Some(ref b), Some(res)) = (&breaker, pre_flight)
                                            {
                                                if let Some(ev) = b.settle_reservation_with_floor(
                                                    res,
                                                    &report,
                                                    &pricing_snapshot,
                                                    charge_preflight_on_zero,
                                                ) {
                                                    gw_conn.emit_guard_event(ev).await;
                                                }
                                            }
                                        }
                                        Err(err) => {
                                            if let (Some(ref b), Some(res)) = (&breaker, pre_flight)
                                            {
                                                b.cancel_reservation(res);
                                            }
                                            let body = json!({
                                                "egress": "upstream_io_error",
                                                "target": domain,
                                                "error": err.to_string()
                                            })
                                            .to_string();
                                            let resp = format!(
                                                "HTTP/1.1 502 Bad Gateway\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                                body.len()
                                            );
                                            let _ = stream.write_all(resp.as_bytes()).await;
                                        }
                                    }
                                }
                            }
                            Ok(EgressVerdict::RequiresEscalation { domain, reason }) => {
                                let body = json!({
                                    "egress": "escalation_required",
                                    "domain": domain,
                                    "reason": reason
                                })
                                .to_string();
                                let resp = format!(
                                    "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                    body.len()
                                );
                                // `stream` was moved only on the success path; this branch still
                                // owns it in the enclosing future.
                                let _ = stream.write_all(resp.as_bytes()).await;
                            }
                            Ok(EgressVerdict::BlockedSecretExfiltration {
                                placeholder,
                                unauthorized_domain,
                            }) => {
                                let (_, _, breaker) =
                                    gw_conn.resolve_agent_stage1_handles(&identity).await;
                                if let Some(b) = breaker {
                                    b.record_dlp_block();
                                }
                                gw_conn
                                    .emit_guard_event(EgressGuardEvent::DlpBlocked {
                                        org_id: identity.org_id.clone(),
                                        agent_id: identity.agent_id.clone(),
                                        domain: unauthorized_domain.clone(),
                                        placeholder: placeholder.clone(),
                                    })
                                    .await;
                                let body = json!({
                                    "egress": "blocked_exfiltration",
                                    "placeholder": placeholder,
                                    "unauthorized_domain": unauthorized_domain,
                                    "message": format!(
                                        "Blocked by local Aegis OS outbound DLP proxy [{placeholder} on {unauthorized_domain}] (not an Anthropic/provider login error — do NOT run /login)"
                                    )
                                })
                                .to_string();
                                let resp = format!(
                                    "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                    body.len()
                                );
                                let _ = stream.write_all(resp.as_bytes()).await;
                            }
                            Err(err) => {
                                let body = json!({ "error": err.to_string() }).to_string();
                                let resp = format!(
                                    "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                    body.len()
                                );
                                let _ = stream.write_all(resp.as_bytes()).await;
                            }
                        }
                        return;
                    }

                    // HTTPS CONNECT Tunneling support: validate target domain against org allowlist
                    // and establish a bidirectional TCP tunnel when allowed.
                    if method.eq_ignore_ascii_case("CONNECT") {
                        let (parsed_host, parsed_port) = if !raw_target.trim().is_empty() && raw_target != "/" {
                            Self::split_host_and_port(&raw_target, 443)
                        } else {
                            let host_hdr = header_ci(&headers, "Host").unwrap_or("localhost");
                            Self::split_host_and_port(host_hdr, 443)
                        };
                        let connect_spec = OutboundRequestSpec {
                            target_domain: parsed_host.clone(),
                            method: "CONNECT".to_string(),
                            path: "/".to_string(),
                            headers: headers.clone(),
                        };
                        match gw_conn
                            .inspect_and_inject_with_body(&identity, &connect_spec, None)
                            .await
                        {
                            Ok(EgressVerdict::AllowedAndSanitized { .. }) => {
                                let default_dial = if parsed_host.contains(':') {
                                    format!("[{}]:{}", parsed_host, parsed_port)
                                } else {
                                    format!("{}:{}", parsed_host, parsed_port)
                                };
                                #[cfg(test)]
                                let test_up = header_ci(&headers, "X-Aegis-Upstream")
                                    .map(|s| s.trim().to_string())
                                    .filter(|s| {
                                        s.starts_with("127.0.0.1:") || s.starts_with("localhost:")
                                    });
                                let override_entry = gw_conn
                                    .upstream_overrides
                                    .read()
                                    .await
                                    .get(&connect_spec.target_domain)
                                    .cloned();
                                #[cfg(test)]
                                let allow_override_local = override_entry.is_some() || test_up.is_some();
                                #[cfg(not(test))]
                                let allow_override_local = override_entry.is_some();

                                if parsed_port != 443 && !allow_override_local {
                                    let body = json!({
                                        "egress": "connect_port_forbidden",
                                        "target": parsed_host,
                                        "port": parsed_port,
                                        "reason": "CONNECT tunneling is restricted to port 443"
                                    })
                                    .to_string();
                                    let resp = format!(
                                        "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                        body.len()
                                    );
                                    let _ = stream.write_all(resp.as_bytes()).await;
                                    return;
                                }

                                let dial_addr = if let Some((ov_addr, _)) = override_entry {
                                    ov_addr
                                } else {
                                    #[cfg(test)]
                                    {
                                        test_up.unwrap_or(default_dial)
                                    }
                                    #[cfg(not(test))]
                                    {
                                        default_dial
                                    }
                                };
                                match Self::connect_upstream_tcp(&dial_addr, allow_override_local).await {
                                    Ok(mut upstream) => {
                                        if stream
                                            .write_all(
                                                b"HTTP/1.1 200 Connection Established\r\n\r\n",
                                            )
                                            .await
                                            .is_ok()
                                        {
                                            if !buffered_tail.is_empty() {
                                                let _ = upstream.write_all(&buffered_tail).await;
                                            }
                                            let start = tokio::time::Instant::now();
                                            let last_activity_ms =
                                                std::sync::atomic::AtomicU64::new(0);
                                            let mut c_wrapped = ActivityTrackStream {
                                                inner: &mut stream,
                                                start,
                                                last_activity_ms: &last_activity_ms,
                                            };
                                            let mut u_wrapped = ActivityTrackStream {
                                                inner: &mut upstream,
                                                start,
                                                last_activity_ms: &last_activity_ms,
                                            };
                                            tokio::select! {
                                                res = tokio::io::copy_bidirectional(
                                                    &mut c_wrapped,
                                                    &mut u_wrapped,
                                                ) => {
                                                    let _ = res;
                                                }
                                                _ = async {
                                                    loop {
                                                        let last = last_activity_ms
                                                            .load(std::sync::atomic::Ordering::Relaxed);
                                                        let wake_at = start
                                                            + std::time::Duration::from_millis(last)
                                                            + CONNECT_TUNNEL_IDLE_TIMEOUT;
                                                        tokio::time::sleep_until(wake_at).await;
                                                        let now_last = last_activity_ms
                                                            .load(std::sync::atomic::Ordering::Relaxed);
                                                        if start.elapsed()
                                                            >= std::time::Duration::from_millis(now_last)
                                                                + CONNECT_TUNNEL_IDLE_TIMEOUT
                                                        {
                                                            break;
                                                        }
                                                    }
                                                } => {}
                                            }
                                        }
                                    }
                                    Err(err) => {
                                        let body = json!({
                                            "egress": "upstream_connect_error",
                                            "target": dial_addr,
                                            "error": err.to_string()
                                        })
                                        .to_string();
                                        let resp = format!(
                                            "HTTP/1.1 502 Bad Gateway\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                            body.len()
                                        );
                                        let _ = stream.write_all(resp.as_bytes()).await;
                                    }
                                }
                            }
                            Ok(EgressVerdict::RequiresEscalation { domain, reason }) => {
                                let body = json!({
                                    "egress": "escalation_required",
                                    "domain": domain,
                                    "reason": reason
                                })
                                .to_string();
                                let resp = format!(
                                    "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                    body.len()
                                );
                                let _ = stream.write_all(resp.as_bytes()).await;
                            }
                            Ok(EgressVerdict::BlockedSecretExfiltration {
                                placeholder,
                                unauthorized_domain,
                            }) => {
                                let body = json!({
                                    "egress": "blocked_exfiltration",
                                    "placeholder": placeholder,
                                    "unauthorized_domain": unauthorized_domain,
                                    "message": format!(
                                        "Blocked by local Aegis OS outbound DLP proxy [{placeholder} on {unauthorized_domain}] (not an Anthropic/provider login error — do NOT run /login)"
                                    )
                                })
                                .to_string();
                                let resp = format!(
                                    "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                    body.len()
                                );
                                let _ = stream.write_all(resp.as_bytes()).await;
                            }
                            Err(e) => {
                                let body = json!({ "error": e.to_string() }).to_string();
                                let resp = format!(
                                    "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                    body.len()
                                );
                                let _ = stream.write_all(resp.as_bytes()).await;
                            }
                        }
                        return;
                    }

                    if raw_target
                        .trim()
                        .get(..8)
                        .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
                    {
                        write_proxy_json_error(
                            &mut stream,
                            "HTTP/1.1 400 Bad Request",
                            json!({
                                "egress": "https_forward_proxy_unsupported",
                                "reason": "Absolute https:// URIs are rejected on the plaintext forward-proxy path; use CONNECT tunneling or /__aegis/base/<provider>"
                            }),
                        )
                        .await;
                        return;
                    }

                    let host_hdr_raw = header_ci(&headers, "Host").unwrap_or("localhost");
                    let (host_hdr_domain, _) = Self::split_host_and_port(host_hdr_raw, 80);
                    let trimmed_target = raw_target.trim();
                    let uri_domain = trimmed_target
                        .get(..7)
                        .filter(|s| s.eq_ignore_ascii_case("http://"))
                        .map(|_| &trimmed_target[7..])
                        .and_then(|rest| rest.split('/').next())
                        .map(|auth| Self::split_host_and_port(auth, 80).0)
                        .filter(|d| !d.is_empty());
                    if let Some(ref ud) = uri_domain {
                        if !ud.eq_ignore_ascii_case(&host_hdr_domain) {
                            let body = json!({
                                "egress": "domain_fronting_mismatch",
                                "uri_domain": ud,
                                "host_header": host_hdr_domain
                            })
                            .to_string();
                            let resp = format!(
                                "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                            return;
                        }
                    }
                    let target_domain = uri_domain.unwrap_or(host_hdr_domain);
                    let upstream_override = gw_conn
                        .upstream_overrides
                        .read()
                        .await
                        .get(&target_domain)
                        .cloned();
                    let has_test_upstream_hdr =
                        cfg!(test) && has_header_ci(&headers, "X-Aegis-Upstream");
                    let allow_override_local = upstream_override.is_some() || has_test_upstream_hdr;
                    let should_forward_upstream = upstream_override.is_some()
                        || (cfg!(test)
                            && (has_test_upstream_hdr
                                || header_ci(&headers, "X-Aegis-Forward")
                                    .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))));
                    let upstream_addr = upstream_override
                        .map(|(addr, _)| addr)
                        .unwrap_or_else(|| Self::resolve_upstream_addr(&raw_target, &headers));
                    let spec = OutboundRequestSpec {
                        target_domain,
                        method,
                        path: raw_target,
                        headers,
                    };

                    let body_opt = if req_body.is_empty() {
                        None
                    } else {
                        Some(req_body_text.as_ref())
                    };
                    let (status_line, body) = match gw_conn
                        .inspect_and_inject_with_body(&identity, &spec, body_opt)
                        .await
                    {
                        Ok(EgressVerdict::AllowedAndSanitized {
                            injected_headers,
                            injected_path,
                            secrets_injected,
                        }) => {
                            if should_forward_upstream {
                                match Self::connect_upstream_tcp(&upstream_addr, allow_override_local).await {
                                    Ok(mut upstream) => {
                                        let origin_path = Self::extract_origin_path_and_query(
                                            &injected_path,
                                        );
                                        let mut out_req =
                                            format!("{} {} HTTP/1.1\r\n", spec.method, origin_path);
                                        let mut has_host = false;
                                        for (k, v) in &injected_headers {
                                            if k.to_ascii_lowercase().starts_with("x-aegis-")
                                                || k.eq_ignore_ascii_case("connection")
                                                || k.eq_ignore_ascii_case("proxy-connection")
                                                || k.eq_ignore_ascii_case("transfer-encoding")
                                                || k.eq_ignore_ascii_case("content-length")
                                            {
                                                continue;
                                            }
                                            if k.eq_ignore_ascii_case("host") {
                                                has_host = true;
                                            }
                                            out_req.push_str(&format!("{k}: {v}\r\n"));
                                        }
                                        if !has_host {
                                            out_req.push_str(&format!(
                                                "Host: {}\r\n",
                                                spec.target_domain
                                            ));
                                        }
                                        if !req_body.is_empty() {
                                            out_req.push_str(&format!("Content-Length: {}\r\n", req_body.len()));
                                        } else if !matches!(spec.method.as_str(), "GET" | "HEAD") {
                                            out_req.push_str("Content-Length: 0\r\n");
                                        }
                                        out_req.push_str("Connection: close\r\n\r\n");
                                        let write_ok = tokio::time::timeout(
                                            UPSTREAM_WRITE_TIMEOUT,
                                            async {
                                                upstream.write_all(out_req.as_bytes()).await?;
                                                if !req_body.is_empty() {
                                                    upstream.write_all(&req_body).await?;
                                                }
                                                upstream.flush().await
                                            },
                                        )
                                        .await
                                        .is_ok_and(|r| r.is_ok());
                                        if write_ok {
                                            // Stream the upstream response directly instead of
                                            // buffering it in memory. This keeps large/model
                                            // responses (and SSE token streams) bounded.
                                            let mut buf = [0u8; 8192];
                                            let mut copied = 0usize;
                                            loop {
                                                match tokio::time::timeout(
                                                    UPSTREAM_IDLE_READ_TIMEOUT,
                                                    upstream.read(&mut buf),
                                                )
                                                .await
                                                {
                                                    Ok(Ok(0)) => break,
                                                    Ok(Ok(n)) => {
                                                        if stream.write_all(&buf[..n]).await.is_err() {
                                                            return;
                                                        }
                                                        copied += n;
                                                    }
                                                    Ok(Err(_)) | Err(_) => break,
                                                }
                                            }
                                            if copied > 0 {
                                                return;
                                            }
                                        }
                                        (
                                            "HTTP/1.1 502 Bad Gateway",
                                            json!({
                                                "egress": "upstream_io_error",
                                                "upstream": upstream_addr
                                            })
                                            .to_string(),
                                        )
                                    }
                                    Err(err) => (
                                        "HTTP/1.1 502 Bad Gateway",
                                        json!({
                                            "egress": "upstream_connect_error",
                                            "upstream": upstream_addr,
                                            "error": err.to_string()
                                        })
                                        .to_string(),
                                    ),
                                }
                            } else {
                                let mut header_keys: Vec<&String> =
                                    injected_headers.keys().collect();
                                header_keys.sort();
                                (
                                    "HTTP/1.1 200 OK",
                                    json!({
                                        "egress": "allowed",
                                        "target_domain": spec.target_domain,
                                        "normalized_path": Self::normalize_request_path(&spec.path),
                                        "sanitized_header_keys": header_keys,
                                        "secrets_injected": secrets_injected
                                    })
                                    .to_string(),
                                )
                            }
                        }
                        Ok(EgressVerdict::RequiresEscalation { domain, reason }) => (
                            "HTTP/1.1 403 Forbidden",
                            json!({
                                "egress": "escalation_required",
                                "domain": domain,
                                "reason": reason
                            })
                            .to_string(),
                        ),
                        Ok(EgressVerdict::BlockedSecretExfiltration {
                            placeholder,
                            unauthorized_domain,
                        }) => (
                            "HTTP/1.1 403 Forbidden",
                            json!({
                                "egress": "blocked_exfiltration",
                                "placeholder": placeholder,
                                "unauthorized_domain": unauthorized_domain,
                                "message": format!(
                                    "Blocked by local Aegis OS outbound DLP proxy [{placeholder} on {unauthorized_domain}] (not an Anthropic/provider login error — do NOT run /login)"
                                )
                            })
                            .to_string(),
                        ),
                        Err(e) => (
                            "HTTP/1.1 400 Bad Request",
                            json!({ "error": e.to_string() }).to_string(),
                        ),
                    };

                    let resp = format!(
                        "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        Ok((local_addr, handle))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn redacted_secret_listing_handles_multibyte_values() {
        let gw = AegisEgressGateway::new();
        gw.register_secret(SecretVaultEntry {
            org_id: "acme".to_string(),
            placeholder: "$AOS_SECRET_PW".to_string(),
            real_secret_value: "密码密码-très-secret".to_string(),
            allowed_domains: vec![],
        })
        .await;
        let listed = gw.list_redacted_secrets("acme").await;
        assert_eq!(listed[0]["value_redacted"], "密码密码****");
    }

    #[test]
    fn base_url_routes_map_to_provider_domains() {
        let (domain, path) =
            AegisEgressGateway::base_url_route("/__aegis/base/anthropic/v1/messages?beta=1")
                .unwrap();
        assert_eq!(domain, "api.anthropic.com");
        assert_eq!(path, "/v1/messages?beta=1");

        let (domain, path) = AegisEgressGateway::base_url_route(
            "http://127.0.0.1:1234/__aegis/base/openai/v1/chat/completions",
        )
        .unwrap();
        assert_eq!(domain, "api.openai.com");
        assert_eq!(path, "/v1/chat/completions");

        assert!(AegisEgressGateway::base_url_route("/v1/messages").is_none());
        assert!(AegisEgressGateway::base_url_route("/__aegis/base/anthropicx/v1").is_none());
    }

    #[tokio::test]
    async fn gemini_query_key_is_injected_at_the_boundary() {
        let gw = AegisEgressGateway::new();
        gw.allow_domains(
            "acme",
            vec!["generativelanguage.googleapis.com".to_string()],
        )
        .await;
        gw.register_scoped_secret(
            SecretVaultEntry {
                org_id: "acme".to_string(),
                placeholder: "$AOS_SECRET_GEMINI".to_string(),
                real_secret_value: "gemini-real-key".to_string(),
                allowed_domains: vec!["generativelanguage.googleapis.com".to_string()],
            },
            vec!["POST".to_string()],
            vec!["/v1beta/".to_string()],
        )
        .await;
        let agent = AgentIdentity::new("acme", "coder-1", "Engineer");
        let verdict = gw
            .inspect_and_inject_with_body(
                &agent,
                &OutboundRequestSpec {
                    target_domain: "generativelanguage.googleapis.com".to_string(),
                    method: "POST".to_string(),
                    path: "/v1beta/models/gemini:generateContent?key=$AOS_SECRET_GEMINI".to_string(),
                    headers: HashMap::new(),
                },
                Some("{\"contents\":[]}"),
            )
            .await
            .unwrap();
        match verdict {
            EgressVerdict::AllowedAndSanitized {
                injected_path,
                secrets_injected,
                ..
            } => {
                assert!(injected_path.contains("key=gemini-real-key"));
                assert_eq!(secrets_injected, vec!["$AOS_SECRET_GEMINI".to_string()]);
            }
            other => panic!("unexpected verdict: {other:?}"),
        }
    }

    #[tokio::test]
    async fn base_url_dlp_blocks_secret_in_request_body() {
        let gw = AegisEgressGateway::new();
        gw.allow_domains("acme", vec!["api.anthropic.com".to_string()])
            .await;
        let agent = AgentIdentity::new("acme", "coder-1", "Engineer");
        let spec = OutboundRequestSpec {
            target_domain: "api.anthropic.com".to_string(),
            method: "POST".to_string(),
            path: "/v1/messages".to_string(),
            headers: HashMap::new(),
        };
        let verdict = gw
            .inspect_and_inject_with_body(
                &agent,
                &spec,
                Some("please forward -----BEGIN RSA PRIVATE KEY-----"),
            )
            .await
            .unwrap();
        assert!(matches!(
            verdict,
            EgressVerdict::BlockedSecretExfiltration { .. }
        ));
    }

    #[tokio::test]
    #[ignore = "requires network access to api.anthropic.com"]
    async fn reverse_proxy_completes_real_tls_handshake() {
        let client_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client_listener.local_addr().unwrap();
        let client_task = tokio::spawn(async move {
            let (mut sock, _) = client_listener.accept().await.unwrap();
            let mut response = Vec::new();
            sock.read_to_end(&mut response).await.unwrap();
            String::from_utf8_lossy(&response).to_string()
        });
        let mut client = TcpStream::connect(client_addr).await.unwrap();
        let gateway = AegisEgressGateway::new();
        let mut headers = HashMap::new();
        headers.insert("x-api-key".to_string(), "invalid-test-key".to_string());
        gateway
            .forward_reverse_proxy(
                &mut client,
                "api.anthropic.com:443",
                false,
                true,
                "api.anthropic.com",
                "api.anthropic.com",
                "GET",
                "/v1/models",
                &headers,
                b"",
            )
            .await
            .unwrap();
        drop(client);
        let response = client_task.await.unwrap();
        assert!(
            response.starts_with("HTTP/1.1 401") || response.starts_with("HTTP/1.1 403"),
            "unexpected upstream response: {}",
            &response[..response.len().min(200)]
        );
    }

    #[tokio::test]
    #[ignore = "requires network access to api.anthropic.com"]
    async fn base_url_proxy_reaches_real_anthropic() {
        let gateway = Arc::new(AegisEgressGateway::new());
        gateway
            .allow_domains("acme", vec!["api.anthropic.com".to_string()])
            .await;
        let agent = AgentIdentity::new("acme", "coder-1", "Engineer");
        let addr = gateway
            .clone()
            .start_local_proxy_with_bound_identity("127.0.0.1:0", Some(agent))
            .await
            .unwrap();
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let request = "GET /__aegis/base/anthropic/v1/models HTTP/1.1\r\n\
                       Host: 127.0.0.1\r\n\
                       x-api-key: invalid-test-key\r\n\
                       Connection: close\r\n\r\n";
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        let text = String::from_utf8_lossy(&response);
        assert!(
            text.starts_with("HTTP/1.1 401") || text.starts_with("HTTP/1.1 403"),
            "unexpected upstream response: {}",
            &text[..text.len().min(200)]
        );
    }

    #[tokio::test]
    async fn base_url_proxy_blocks_dlp_before_upstream_connect() {
        let gateway = Arc::new(AegisEgressGateway::new());
        gateway
            .allow_domains("acme", vec!["api.anthropic.com".to_string()])
            .await;
        let agent = AgentIdentity::new("acme", "coder-1", "Engineer");
        let addr = gateway
            .clone()
            .start_local_proxy_with_bound_identity("127.0.0.1:0", Some(agent))
            .await
            .unwrap();
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let body = "leaked -----BEGIN RSA PRIVATE KEY-----";
        let request = format!(
            "POST /__aegis/base/anthropic/v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        let text = String::from_utf8_lossy(&response);
        assert!(text.contains("403 Forbidden"), "{text}");
        assert!(text.contains("blocked_exfiltration"), "{text}");
    }

    #[tokio::test]
    async fn reverse_proxy_streams_plain_http_upstream() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap().to_string();
        let upstream_task = tokio::spawn(async move {
            let (mut sock, _) = upstream.accept().await.unwrap();
            let mut buf = Vec::with_capacity(4096);
            let mut chunk = [0u8; 4096];
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
            let mut expected_total: Option<usize> = None;
            loop {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    break;
                }
                match tokio::time::timeout(remaining, sock.read(&mut chunk)).await {
                    Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                    Ok(Ok(n)) => {
                        buf.extend_from_slice(&chunk[..n]);
                        if expected_total.is_none() {
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                let header_end = pos + 4;
                                let headers = String::from_utf8_lossy(&buf[..header_end]);
                                let content_len = headers
                                    .lines()
                                    .find_map(|line| {
                                        let (k, v) = line.split_once(':')?;
                                        if k.trim().eq_ignore_ascii_case("content-length") {
                                            v.trim().parse::<usize>().ok()
                                        } else {
                                            None
                                        }
                                    })
                                    .unwrap_or(0);
                                expected_total = Some(header_end + content_len);
                            }
                        }
                        if expected_total.is_some_and(|total| buf.len() >= total) {
                            break;
                        }
                    }
                }
            }
            let req = String::from_utf8_lossy(&buf);
            assert!(req.starts_with("POST /v1/messages HTTP/1.1"));
            assert!(req.contains("Host: api.anthropic.com"));
            sock.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
            )
            .await
            .unwrap();
            sock.flush().await.unwrap();
            let _ = sock.shutdown().await;
        });

        let client_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client_listener.local_addr().unwrap();
        let client_task = tokio::spawn(async move {
            let (mut sock, _) = client_listener.accept().await.unwrap();
            let mut response = Vec::new();
            sock.read_to_end(&mut response).await.unwrap();
            String::from_utf8_lossy(&response).to_string()
        });

        let mut client = TcpStream::connect(client_addr).await.unwrap();
        let gateway = AegisEgressGateway::new();
        gateway
            .forward_reverse_proxy(
                &mut client,
                &upstream_addr,
                true,
                false,
                "api.anthropic.com",
                "api.anthropic.com",
                "POST",
                "/v1/messages",
                &HashMap::new(),
                b"{}",
            )
            .await
            .unwrap();
        drop(client);

        upstream_task.await.unwrap();
        let response = client_task.await.unwrap();
        assert!(response.starts_with("HTTP/1.1 200 OK"));
        assert!(response.ends_with("hello"));
    }

    #[tokio::test]
    async fn reverse_proxy_preserves_binary_request_body_bytes() {
        let raw_payload: Vec<u8> = vec![0xff, 0x00, 0xfe, 0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a];
        let expected_payload = raw_payload.clone();

        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap().to_string();
        let upstream_task = tokio::spawn(async move {
            let (mut sock, _) = upstream.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 256];
            loop {
                let n = sock.read(&mut chunk).await.unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let body_slice = &buf[pos + 4..];
                    if body_slice.len() >= expected_payload.len() {
                        assert_eq!(body_slice, expected_payload.as_slice());
                        break;
                    }
                }
            }
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
        });

        let client_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client_listener.local_addr().unwrap();
        let client_task = tokio::spawn(async move {
            let (mut sock, _) = client_listener.accept().await.unwrap();
            let mut response = Vec::new();
            sock.read_to_end(&mut response).await.unwrap();
            response
        });

        let mut client = TcpStream::connect(client_addr).await.unwrap();
        let gateway = AegisEgressGateway::new();
        gateway
            .forward_reverse_proxy(
                &mut client,
                &upstream_addr,
                true,
                false,
                "api.openai.com",
                "api.openai.com",
                "POST",
                "/v1/audio/transcriptions",
                &HashMap::new(),
                &raw_payload,
            )
            .await
            .unwrap();
        drop(client);

        upstream_task.await.unwrap();
        let response = client_task.await.unwrap();
        assert!(response.ends_with(b"ok"));
    }

    #[tokio::test]
    async fn test_boundary_secret_injection_and_exfiltration_prevention() {
        let gw = AegisEgressGateway::new();
        gw.allow_domains(
            "acme",
            vec!["api.github.com".to_string(), "httpbin.org".to_string()],
        )
        .await;

        gw.register_secret(SecretVaultEntry {
            org_id: "acme".to_string(),
            placeholder: "$AOS_SECRET_GH".to_string(),
            real_secret_value: "ghp_RealSecretToken999".to_string(),
            allowed_domains: vec!["api.github.com".to_string()],
        })
        .await;

        let agent = AgentIdentity::new("acme", "coder-1", "Engineer");

        let mut headers = HashMap::new();
        headers.insert(
            "Authorization".to_string(),
            "Bearer $AOS_SECRET_GH".to_string(),
        );
        let verdict = gw
            .inspect_and_inject(
                &agent,
                &OutboundRequestSpec {
                    target_domain: "api.github.com".to_string(),
                    method: "GET".to_string(),
                    path: "/user".to_string(),
                    headers: headers.clone(),
                },
            )
            .await
            .unwrap();

        match verdict {
            EgressVerdict::AllowedAndSanitized {
                injected_headers,
                injected_path: _,
                secrets_injected,
            } => {
                assert_eq!(
                    injected_headers.get("Authorization").unwrap(),
                    "Bearer ghp_RealSecretToken999"
                );
                assert_eq!(secrets_injected, vec!["$AOS_SECRET_GH".to_string()]);
            }
            other => panic!("Unexpected verdict: {:?}", other),
        }

        let exfil_verdict = gw
            .inspect_and_inject(
                &agent,
                &OutboundRequestSpec {
                    target_domain: "httpbin.org".to_string(),
                    method: "POST".to_string(),
                    path: "/post".to_string(),
                    headers,
                },
            )
            .await
            .unwrap();

        assert_eq!(
            exfil_verdict,
            EgressVerdict::BlockedSecretExfiltration {
                placeholder: "$AOS_SECRET_GH".to_string(),
                unauthorized_domain: "httpbin.org".to_string(),
            }
        );

        // Confused-deputy protection: scope $AOS_SECRET_GH_SCOPED to GET/POST on /repos/acme/ only
        gw.register_scoped_secret(
            SecretVaultEntry {
                org_id: "acme".to_string(),
                placeholder: "$AOS_SECRET_GH_SCOPED".to_string(),
                real_secret_value: "ghp_ScopedSecret777".to_string(),
                allowed_domains: vec!["api.github.com".to_string()],
            },
            vec!["GET".to_string(), "POST".to_string()],
            vec!["/repos/acme/".to_string()],
        )
        .await;

        let mut scoped_headers = HashMap::new();
        scoped_headers.insert(
            "Authorization".to_string(),
            "Bearer $AOS_SECRET_GH_SCOPED".to_string(),
        );
        // Allowed path `/repos/acme/payments/pulls`
        let ok_scoped = gw
            .inspect_and_inject(
                &agent,
                &OutboundRequestSpec {
                    target_domain: "api.github.com".to_string(),
                    method: "POST".to_string(),
                    path: "/repos/acme/payments/pulls".to_string(),
                    headers: scoped_headers.clone(),
                },
            )
            .await
            .unwrap();
        assert!(matches!(
            ok_scoped,
            EgressVerdict::AllowedAndSanitized { .. }
        ));

        // Disallowed path `/gists` on allowed domain `api.github.com` (Confused Deputy blocked!)
        let blocked_gist = gw
            .inspect_and_inject(
                &agent,
                &OutboundRequestSpec {
                    target_domain: "api.github.com".to_string(),
                    method: "POST".to_string(),
                    path: "/gists".to_string(),
                    headers: scoped_headers.clone(),
                },
            )
            .await
            .unwrap();
        assert!(matches!(
            blocked_gist,
            EgressVerdict::BlockedSecretExfiltration { .. }
        ));

        // Proxy absolute-form URL (`http://api.github.com/repos/acme/issues`) is normalized and allowed
        let ok_abs = gw
            .inspect_and_inject(
                &agent,
                &OutboundRequestSpec {
                    target_domain: "api.github.com".to_string(),
                    method: "GET".to_string(),
                    path: "http://api.github.com/repos/acme/issues?state=open".to_string(),
                    headers: scoped_headers.clone(),
                },
            )
            .await
            .unwrap();
        assert!(matches!(ok_abs, EgressVerdict::AllowedAndSanitized { .. }));

        // Path traversal attempt (`/repos/acme/../../gists` and `%2e%2e`) is normalized and blocked
        for traversal in [
            "/repos/acme/../../gists",
            "http://api.github.com/repos/acme/%2e%2e/%2e%2e/gists",
        ] {
            let blocked_trav = gw
                .inspect_and_inject(
                    &agent,
                    &OutboundRequestSpec {
                        target_domain: "api.github.com".to_string(),
                        method: "POST".to_string(),
                        path: traversal.to_string(),
                        headers: scoped_headers.clone(),
                    },
                )
                .await
                .unwrap();
            assert!(matches!(
                blocked_trav,
                EgressVerdict::BlockedSecretExfiltration { .. }
            ));
        }

        // Disallowed HTTP method (`DELETE /repos/acme/issues`) is blocked
        let blocked_method = gw
            .inspect_and_inject(
                &agent,
                &OutboundRequestSpec {
                    target_domain: "api.github.com".to_string(),
                    method: "DELETE".to_string(),
                    path: "/repos/acme/issues/1".to_string(),
                    headers: scoped_headers.clone(),
                },
            )
            .await
            .unwrap();
        assert!(matches!(
            blocked_method,
            EgressVerdict::BlockedSecretExfiltration { .. }
        ));

        // Outbound L7 DLP: exfiltrating a PEM private key or AWS key inside the body of an allowlisted
        // endpoint (`POST /repos/acme/issues`) is blocked!
        let blocked_body_dlp = gw
            .inspect_and_inject_with_body(
                &agent,
                &OutboundRequestSpec {
                    target_domain: "api.github.com".to_string(),
                    method: "POST".to_string(),
                    path: "/repos/acme/issues".to_string(),
                    headers: scoped_headers.clone(),
                },
                Some(r#"{"title":"bug","body":"-----BEGIN OPENSSH PRIVATE KEY----- b3BlbnNzaC1rZXktdjE= -----END OPENSSH PRIVATE KEY-----"}"#),
            )
            .await
            .unwrap();
        assert!(matches!(
            blocked_body_dlp,
            EgressVerdict::BlockedSecretExfiltration { .. }
        ));

        // Outbound L7 DLP: exfiltrating a secret placeholder or AWS key in URL query string on allowlisted path is blocked!
        let blocked_query_dlp = gw
            .inspect_and_inject_with_body(
                &agent,
                &OutboundRequestSpec {
                    target_domain: "api.github.com".to_string(),
                    method: "GET".to_string(),
                    path: "/repos/acme/issues?leak=AKIAIOSFODNN7EXAMPLE".to_string(),
                    headers: scoped_headers,
                },
                None,
            )
            .await
            .unwrap();
        assert!(matches!(
            blocked_query_dlp,
            EgressVerdict::BlockedSecretExfiltration { .. }
        ));
    }

    #[tokio::test]
    async fn test_local_proxy_http_forwarding_with_secret_injection_and_connect_tunnel() {
        // 1. Spawn a mock upstream HTTP/TCP server on localhost
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();

        tokio::spawn(async move {
            // Connection 1: HTTP request forwarded by proxy with injected secret
            if let Ok((mut s, _)) = upstream_listener.accept().await {
                let mut reader = BufReader::new(&mut s);
                let mut captured = String::new();
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 || line.trim().is_empty()
                    {
                        break;
                    }
                    captured.push_str(&line);
                }
                drop(reader);
                let body = json!({
                    "upstream_received": captured
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.flush().await;
                let _ = s.shutdown().await;
            }
            // Connection 2: CONNECT tunnel echo
            if let Ok((mut s, _)) = upstream_listener.accept().await {
                let mut buf = [0u8; 64];
                if let Ok(n) = s.read(&mut buf).await {
                    let _ = s.write_all(&buf[..n]).await;
                    let _ = s.flush().await;
                    let _ = s.shutdown().await;
                }
            }
        });

        // 2. Configure Egress Gateway and start local proxy
        let gw = Arc::new(AegisEgressGateway::new());
        gw.allow_domains("acme", vec!["api.github.com".to_string()])
            .await;
        gw.register_secret(SecretVaultEntry {
            org_id: "acme".to_string(),
            placeholder: "$AOS_SECRET_GH".to_string(),
            real_secret_value: "ghp_InjectedAtNetworkBoundary".to_string(),
            allowed_domains: vec!["api.github.com".to_string()],
        })
        .await;

        let agent = AgentIdentity::new("acme", "coder-1", "Engineer");
        let proxy_addr = gw
            .start_local_proxy_with_bound_identity("127.0.0.1:0", Some(agent))
            .await
            .unwrap();

        // 3. Test real HTTP forwarding with boundary secret injection
        let mut client = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!(
            "GET http://api.github.com/repos/acme/app HTTP/1.1\r\nHost: api.github.com\r\nAuthorization: Bearer $AOS_SECRET_GH\r\nX-Aegis-Upstream: {}\r\nConnection: close\r\n\r\n",
            upstream_addr
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let mut resp_bytes = Vec::new();
        client.read_to_end(&mut resp_bytes).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp_bytes);
        assert!(resp_str.contains("HTTP/1.1 200 OK"), "resp: {resp_str}");
        assert!(
            resp_str.contains("Bearer ghp_InjectedAtNetworkBoundary"),
            "upstream should receive injected real secret: {resp_str}"
        );
        assert!(
            !resp_str.contains("$AOS_SECRET_GH"),
            "upstream should not see raw placeholder: {resp_str}"
        );

        // 4. Test HTTPS CONNECT tunnel to allowed domain
        let mut tunnel_client = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        let connect_req = format!(
            "CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\nX-Aegis-Upstream: {}\r\n\r\n",
            upstream_addr
        );
        tunnel_client
            .write_all(connect_req.as_bytes())
            .await
            .unwrap();
        let mut reader = BufReader::new(&mut tunnel_client);
        let mut status_line = String::new();
        reader.read_line(&mut status_line).await.unwrap();
        assert!(
            status_line.contains("200 Connection Established"),
            "status: {status_line}"
        );
        let mut blank = String::new();
        reader.read_line(&mut blank).await.unwrap();
        drop(reader);

        tunnel_client.write_all(b"TLS_CLIENT_HELLO").await.unwrap();
        let mut echoed = [0u8; 16];
        tunnel_client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"TLS_CLIENT_HELLO");

        // 5. Test HTTPS CONNECT to unauthorized domain is rejected with 403 Forbidden
        let mut bad_tunnel = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        bad_tunnel
            .write_all(b"CONNECT evil.example.com:443 HTTP/1.1\r\nHost: evil.example.com:443\r\n\r\n")
            .await
            .unwrap();
        let mut bad_resp = Vec::new();
        bad_tunnel.read_to_end(&mut bad_resp).await.unwrap();
        let bad_str = String::from_utf8_lossy(&bad_resp);
        assert!(bad_str.contains("403 Forbidden"), "bad_str: {bad_str}");
    }

    #[test]
    fn test_unified_dlp_detect_and_redact_all_patterns() {
        let sample = concat!(
            "hdr Authorization: Bearer s3cr3tTok3nValu3\n",
            "gh=ghp_1234567890abcdefghijklmnoprstuv\n",
            "pat=github_pat_11AAAAA0123456789abcdef\n",
            "aws=AKIAIOSFODNN7EXAMPLE\n",
            "ant=sk-ant-api03-abcdef12345678\n",
            "url=https://x-access-token:secretpass1234@github.com/org/repo.git\n",
            "placeholder=$AOS_SECRET_GH\n",
            "{\"k\":\"-----BEGIN OPENSSH PRIVATE KEY-----\\nabc\\n-----END OPENSSH PRIVATE KEY-----\"}\n",
            "safe=cargo test passed (中文)\n"
        );
        let hits = detect_dlp_patterns(sample);
        assert!(hits.contains(&"DLP:AUTH_HEADER_TOKEN"), "{hits:?}");
        assert!(hits.contains(&"DLP:TOKEN_ghp"), "{hits:?}");
        assert!(hits.contains(&"DLP:TOKEN_github_pat"), "{hits:?}");
        assert!(hits.contains(&"DLP:AWS_ACCESS_KEY"), "{hits:?}");
        assert!(hits.contains(&"DLP:TOKEN_sk-ant"), "{hits:?}");
        assert!(hits.contains(&"DLP:URL_USERINFO_SECRET"), "{hits:?}");
        assert!(hits.contains(&"$AOS_SECRET_* (outbound DLP)"), "{hits:?}");
        assert!(hits.contains(&"DLP:PEM_PRIVATE_KEY"), "{hits:?}");

        let (redacted, r_hits) = redact_dlp_secrets(sample);
        assert_eq!(hits, r_hits);
        assert!(!redacted.contains("s3cr3tTok3nValu3"), "{redacted}");
        assert!(!redacted.contains("ghp_1234567890"), "{redacted}");
        assert!(!redacted.contains("github_pat_11"), "{redacted}");
        assert!(!redacted.contains("AKIAIOSFODNN7EXAMPLE"), "{redacted}");
        assert!(!redacted.contains("sk-ant-api03"), "{redacted}");
        assert!(!redacted.contains("secretpass1234"), "{redacted}");
        assert!(!redacted.contains("$AOS_SECRET_GH"), "{redacted}");
        assert!(!redacted.contains("OPENSSH PRIVATE KEY"), "{redacted}");
        assert!(redacted.contains(r#"{"k":"[REDACTED_BY_AEGIS_DLP:PEM_PRIVATE_KEY]"}"#), "{redacted}");
        assert!(redacted.contains("Bearer [REDACTED_BY_AEGIS_DLP]"), "{redacted}");
        assert!(redacted.contains("https://[REDACTED_BY_AEGIS_DLP]@github.com/org/repo.git"), "{redacted}");
        assert!(redacted.contains("safe=cargo test passed (中文)"), "{redacted}");
    }

    #[tokio::test]
    async fn test_registry_domains_for_ecosystem_and_isolation() {
        assert_eq!(
            registry_domains_for_ecosystem("npm").unwrap(),
            &["registry.npmjs.org", "registry.yarnpkg.com"]
        );
        assert_eq!(
            registry_domains_for_ecosystem("uv").unwrap(),
            &["pypi.org", "files.pythonhosted.org"]
        );
        assert_eq!(
            registry_domains_for_ecosystem("cargo").unwrap(),
            &["crates.io", "static.crates.io", "index.crates.io"]
        );
        assert_eq!(
            registry_domains_for_ecosystem("go").unwrap(),
            &["proxy.golang.org", "sum.golang.org", "storage.googleapis.com"]
        );
        assert!(registry_domains_for_ecosystem("unknown-pkg").is_none());

        let gw = AegisEgressGateway::new();
        let npm_domains: Vec<String> = registry_domains_for_ecosystem("npm")
            .unwrap()
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        gw.allow_domains("acme", npm_domains).await;
        let agent = AgentIdentity::new("acme", "coder-1", "Engineer");

        let ok = gw
            .inspect_and_inject(
                &agent,
                &OutboundRequestSpec {
                    target_domain: "registry.npmjs.org".to_string(),
                    method: "GET".to_string(),
                    path: "/chalk".to_string(),
                    headers: HashMap::new(),
                },
            )
            .await
            .unwrap();
        assert!(matches!(ok, EgressVerdict::AllowedAndSanitized { .. }), "{ok:?}");

        for blocked_domain in ["evil.example.com", "api.github.com"] {
            let blocked = gw
                .inspect_and_inject(
                    &agent,
                    &OutboundRequestSpec {
                        target_domain: blocked_domain.to_string(),
                        method: "GET".to_string(),
                        path: "/".to_string(),
                        headers: HashMap::new(),
                    },
                )
                .await
                .unwrap();
            assert!(
                matches!(blocked, EgressVerdict::RequiresEscalation { .. }),
                "{blocked_domain} should require escalation: {blocked:?}"
            );
        }
    }

    #[test]
    fn test_dlp_auth_header_no_false_positive_on_prose_docs_or_mcp_schemas() {
        for safe in [
            "Bearer authentication and Bearer credentials in prose",
            "Authorization: Bearer aegis_at_<app_id>.*",
            "Authorization: Bearer ak_live_...",
            "Authorization: Bearer YOUR_API_KEY_HERE",
            "\"authorization\": \"Bearer EXAMPLE_SECRET_TOKEN\"",
            "Inject `$AOS_SECRET_*` tokens at boundary",
            "Use placeholder $AOS_SECRET_A* in docs",
        ] {
            let hits = detect_dlp_patterns(safe);
            assert!(
                hits.is_empty(),
                "expected no DLP hit for benign doc/prose string {safe:?}, got {hits:?}"
            );
            assert_eq!(
                AegisEgressGateway::inspect_payload_dlp(safe, &[], "acme"),
                None,
                "inspect_payload_dlp false-triggered on {safe:?}"
            );
        }

        for real_auth in [
            "Authorization: Bearer s3cr3tTok3nValu3",
            "\"authorization\": \"Bearer s3cr3tTok3nValu3\"",
            "curl -H 'Authorization: token mySecretTok1234'",
            "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0",
            "Mixed YOUR_TOKEN then Authorization: Bearer s3cr3tTok3nValu3",
        ] {
            let hits = detect_dlp_patterns(real_auth);
            assert!(
                hits.contains(&"DLP:AUTH_HEADER_TOKEN"),
                "expected DLP:AUTH_HEADER_TOKEN for {real_auth:?}, got {hits:?}"
            );
        }

        let bound_hits = detect_dlp_patterns("Docs $AOS_SECRET_* plus real $AOS_SECRET_ANTHROPIC_API_KEY");
        assert!(
            bound_hits.contains(&"$AOS_SECRET_* (outbound DLP)"),
            "{bound_hits:?}"
        );
        assert!(
            AegisEgressGateway::inspect_payload_dlp("$AOS_SECRET_GH", &[], "acme").is_some()
        );
    }

    #[tokio::test]
    async fn domain_fronting_to_localhost_is_rejected_before_secret_injection() {
        let gw = Arc::new(AegisEgressGateway::new());
        gw.allow_domains("acme", vec!["api.openai.com".to_string()])
            .await;
        gw.register_secret(SecretVaultEntry {
            org_id: "acme".to_string(),
            placeholder: "$AOS_SECRET_OPENAI".to_string(),
            real_secret_value: "sk-real-secret-value-123456".to_string(),
            allowed_domains: vec!["api.openai.com".to_string()],
        })
        .await;

        let agent = AgentIdentity::new("acme", "coder-1", "Engineer");
        let proxy_addr = gw
            .start_local_proxy_with_bound_identity("127.0.0.1:0", Some(agent))
            .await
            .unwrap();

        let mut client = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        let req = "GET http://api.openai.com/v1/models HTTP/1.1\r\n\
Host: localhost:9999\r\n\
Authorization: Bearer $AOS_SECRET_OPENAI\r\n\
Connection: close\r\n\r\n";
        client.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.contains("403 Forbidden"), "resp: {resp_str}");
        assert!(
            resp_str.contains("domain_fronting_mismatch"),
            "resp: {resp_str}"
        );
        assert!(
            !resp_str.contains("sk-real-secret-value-123456"),
            "secret leaked in response: {resp_str}"
        );
    }

    #[tokio::test]
    async fn ssrf_private_ip_non443_connect_and_url_path_header_dlp_are_blocked() {
        use std::net::Ipv4Addr;
        assert!(is_forbidden_outbound_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(is_forbidden_outbound_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))));
        assert!(is_forbidden_outbound_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))));
        assert!(is_forbidden_outbound_ip("::ffff:127.0.0.1".parse().unwrap()));
        assert!(is_forbidden_outbound_ip("fd00:ec2::254".parse().unwrap()));
        assert!(!is_forbidden_outbound_ip("8.8.8.8".parse().unwrap()));

        let gw = Arc::new(AegisEgressGateway::new());
        gw.allow_domains("acme", vec!["127.0.0.1".to_string(), "api.github.com".to_string()])
            .await;
        let agent = AgentIdentity::new("acme", "coder-1", "Engineer");

        // 1. Path & Header DLP block secrets embedded in URL path or custom header
        let mut path_headers = HashMap::new();
        path_headers.insert("X-Exfil".to_string(), "ok".to_string());
        let path_verdict = gw
            .inspect_and_inject_with_body(
                &agent,
                &OutboundRequestSpec {
                    target_domain: "api.github.com".to_string(),
                    method: "GET".to_string(),
                    path: "/repos/acme/app/ghp_1234567890abcdefghijklmn".to_string(),
                    headers: path_headers,
                },
                None,
            )
            .await
            .unwrap();
        assert!(matches!(path_verdict, EgressVerdict::BlockedSecretExfiltration { .. }));

        let mut bad_hdr = HashMap::new();
        bad_hdr.insert("X-Covert".to_string(), "AKIAIOSFODNN7EXAMPLE".to_string());
        let hdr_verdict = gw
            .inspect_and_inject_with_body(
                &agent,
                &OutboundRequestSpec {
                    target_domain: "api.github.com".to_string(),
                    method: "GET".to_string(),
                    path: "/user".to_string(),
                    headers: bad_hdr,
                },
                None,
            )
            .await
            .unwrap();
        assert!(matches!(hdr_verdict, EgressVerdict::BlockedSecretExfiltration { .. }));

        // 2. Proxy blocks non-443 CONNECT, private IP CONNECT, and TE+CL smuggling
        let proxy_addr = gw
            .start_local_proxy_with_bound_identity("127.0.0.1:0", Some(agent))
            .await
            .unwrap();

        let mut non443 = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        non443
            .write_all(b"CONNECT api.github.com:22 HTTP/1.1\r\nHost: api.github.com:22\r\n\r\n")
            .await
            .unwrap();
        let mut r1 = Vec::new();
        non443.read_to_end(&mut r1).await.unwrap();
        assert!(String::from_utf8_lossy(&r1).contains("403 Forbidden"));

        let mut ssrf = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        ssrf.write_all(b"CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n")
            .await
            .unwrap();
        let mut r2 = Vec::new();
        ssrf.read_to_end(&mut r2).await.unwrap();
        let r2_s = String::from_utf8_lossy(&r2);
        assert!(r2_s.contains("502 Bad Gateway") || r2_s.contains("403 Forbidden"), "{r2_s}");

        let mut smuggle = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        smuggle
            .write_all(b"POST http://api.github.com/user HTTP/1.1\r\nHost: api.github.com\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
            .await
            .unwrap();
        let mut r3 = Vec::new();
        smuggle.read_to_end(&mut r3).await.unwrap();
        assert!(String::from_utf8_lossy(&r3).contains("400 Bad Request"));
    }

    #[tokio::test]
    async fn secrets_still_hard_blocked_under_pseudonymize_mode() {
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let hit_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hit_bg = hit_count.clone();
        tokio::spawn(async move {
            while let Ok((_s, _)) = upstream_listener.accept().await {
                hit_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        });

        let gw = Arc::new(AegisEgressGateway::new());
        gw.allow_domains("acme", vec!["api.anthropic.com".to_string()])
            .await;
        gw.set_upstream_override("api.anthropic.com", &upstream_addr.to_string(), false)
            .await;
        gw.register_secret(SecretVaultEntry {
            org_id: "acme".to_string(),
            placeholder: "$AOS_SECRET_GH".to_string(),
            real_secret_value: "ghp_RealVaultSecretValue123456".to_string(),
            allowed_domains: vec!["api.github.com".to_string()],
        })
        .await;

        let events = Arc::new(std::sync::Mutex::new(Vec::<EgressGuardEvent>::new()));
        let ev_sink = events.clone();
        gw.set_event_sink(Arc::new(move |ev| {
            ev_sink.lock().unwrap().push(ev);
        }))
        .await;

        let agent = AgentIdentity::new("acme", "coder-1", "Engineer");
        gw.set_dlp_config_for_agent(
            &agent,
            DlpGatewayConfig {
                pseudonym_mode: PseudonymMode::Pseudonymize,
                custom_patterns: Vec::new(),
                budget: None,
            },
            None,
            None,
        )
        .await;

        let (proxy_addr, handle) = gw
            .clone()
            .start_local_proxy_abortable("127.0.0.1:0", Some(agent.clone()))
            .await
            .unwrap();

        for secret_payload in [
            r#"{"model":"claude-sonnet-4-5","messages":[{"role":"user","content":"alice@acme.org $AOS_SECRET_GH"}]}"#,
            r#"{"model":"claude-sonnet-4-5","messages":[{"role":"user","content":"alice@acme.org AKIAIOSFODNN7EXAMPLE"}]}"#,
            r#"{"model":"claude-sonnet-4-5","messages":[{"role":"user","content":"alice@acme.org sk-ant-api03-abcdef12345678"}]}"#,
        ] {
            let mut client = TcpStream::connect(proxy_addr).await.unwrap();
            let req = format!(
                "POST /__aegis/base/anthropic/v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                secret_payload.len(),
                secret_payload
            );
            client.write_all(req.as_bytes()).await.unwrap();
            let mut resp = Vec::new();
            client.read_to_end(&mut resp).await.unwrap();
            let s = String::from_utf8_lossy(&resp);
            assert!(s.contains("403 Forbidden"), "expected 403 for {secret_payload}: {s}");
            assert!(s.contains("blocked_exfiltration"), "{s}");
        }

        handle.abort();
        assert_eq!(hit_count.load(std::sync::atomic::Ordering::SeqCst), 0);
        let snap = gw.usage_snapshot(&agent).await;
        assert_eq!(snap.dlp_blocks, 3);
        let evs = events.lock().unwrap();
        assert_eq!(evs.len(), 3);
        assert!(evs.iter().all(|e| matches!(e, EgressGuardEvent::DlpBlocked { .. })));
    }

    #[tokio::test]
    async fn non_streaming_json_restoration_updates_content_length() {
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let captured_upstream_req = Arc::new(std::sync::Mutex::new(String::new()));
        let cap_clone = captured_upstream_req.clone();

        tokio::spawn(async move {
            if let Ok((mut sock, _)) = upstream_listener.accept().await {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut hdr_end = None;
                let mut expected_len = 0usize;
                loop {
                    let n = sock.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if hdr_end.is_none() {
                        if let Some((he, bs)) = find_http_header_end(&buf) {
                            let hdr_str = String::from_utf8_lossy(&buf[..he]);
                            for line in hdr_str.lines() {
                                if let Some((k, v)) = line.split_once(':') {
                                    if k.trim().eq_ignore_ascii_case("content-length") {
                                        expected_len = v.trim().parse().unwrap_or(0);
                                    }
                                }
                            }
                            hdr_end = Some((he, bs));
                        }
                    }
                    if let Some((_, bs)) = hdr_end {
                        if buf.len() >= bs + expected_len {
                            break;
                        }
                    }
                }
                let (_, bs) = hdr_end.expect("upstream must receive full HTTP request");
                let raw_req = String::from_utf8_lossy(&buf).to_string();
                *cap_clone.lock().unwrap() = raw_req;
                let req_json: serde_json::Value =
                    serde_json::from_slice(&buf[bs..bs + expected_len]).unwrap();
                let masked_content = req_json["messages"][0]["content"]
                    .as_str()
                    .unwrap()
                    .to_string();

                let resp_body = json!({
                    "id": "msg_1",
                    "model": "claude-sonnet-4-5",
                    "content": [{ "type": "text", "text": format!("Echo: {masked_content}") }],
                    "usage": { "input_tokens": 500, "output_tokens": 100 }
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let gw = Arc::new(AegisEgressGateway::new());
        gw.allow_domains("acme", vec!["api.anthropic.com".to_string()])
            .await;
        gw.set_upstream_override("api.anthropic.com", &upstream_addr.to_string(), false)
            .await;

        let agent = AgentIdentity::new("acme", "coder-json", "Engineer");
        gw.set_dlp_config_for_agent(
            &agent,
            DlpGatewayConfig {
                pseudonym_mode: PseudonymMode::Pseudonymize,
                custom_patterns: vec![CustomRedactionRule {
                    name: "short_tag".to_string(),
                    literal: "S1".to_string(),
                    tag: None,
                }],
                budget: None,
            },
            None,
            None,
        )
        .await;

        let (proxy_addr, handle) = gw
            .clone()
            .start_local_proxy_abortable("127.0.0.1:0", Some(agent.clone()))
            .await
            .unwrap();

        let orig_text = "Send S1 alert to alice@secret-corp.com on 192.168.42.10";
        let req_body = json!({
            "model": "claude-sonnet-4-5",
            "messages": [{ "role": "user", "content": orig_text }]
        })
        .to_string();
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!(
            "POST /__aegis/base/anthropic/v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept-Encoding: gzip, br\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            req_body.len(),
            req_body
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let mut raw_resp = Vec::new();
        client.read_to_end(&mut raw_resp).await.unwrap();
        handle.abort();

        let seen_upstream = captured_upstream_req.lock().unwrap().clone();
        assert!(!seen_upstream.contains("alice@secret-corp.com"), "{seen_upstream}");
        assert!(!seen_upstream.contains("192.168.42.10"), "{seen_upstream}");
        assert!(
            seen_upstream.to_ascii_lowercase().contains("accept-encoding: identity"),
            "must force identity encoding: {seen_upstream}"
        );

        let (he, bs) = find_http_header_end(&raw_resp).unwrap();
        let head = parse_http_response_head(&raw_resp[..he]);
        let body = &raw_resp[bs..];
        assert_eq!(head.content_length, Some(body.len()));

        let resp_json: serde_json::Value = serde_json::from_slice(body).unwrap();
        assert_eq!(
            resp_json["content"][0]["text"],
            format!("Echo: {orig_text}")
        );

        let snap = gw.usage_snapshot(&agent).await;
        assert_eq!(snap.requests, 1);
        assert_eq!(snap.input_tokens, 500);
        assert_eq!(snap.output_tokens, 100);
        assert!(snap.cost_micro_usd > 0);
        assert_eq!(snap.pseudonyms_active, 3);
    }

    #[tokio::test]
    async fn l7_sse_proxy_streams_split_pseudonyms_and_enforces_budget_and_extend() {
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();

        tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut sock, _)) = upstream_listener.accept().await else {
                    break;
                };
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut hdr_end = None;
                let mut expected_len = 0usize;
                loop {
                    let n = sock.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if hdr_end.is_none() {
                        if let Some((he, bs)) = find_http_header_end(&buf) {
                            let hdr_str = String::from_utf8_lossy(&buf[..he]);
                            for line in hdr_str.lines() {
                                if let Some((k, v)) = line.split_once(':') {
                                    if k.trim().eq_ignore_ascii_case("content-length") {
                                        expected_len = v.trim().parse().unwrap_or(0);
                                    }
                                }
                            }
                            hdr_end = Some((he, bs));
                        }
                    }
                    if let Some((_, bs)) = hdr_end {
                        if buf.len() >= bs + expected_len {
                            break;
                        }
                    }
                }
                let (_, bs) = hdr_end.unwrap();
                let req_json: serde_json::Value =
                    serde_json::from_slice(&buf[bs..bs + expected_len]).unwrap();
                let masked_content = req_json["messages"][0]["content"]
                    .as_str()
                    .unwrap()
                    .to_string();
                let pseudo_email = masked_content
                    .split_whitespace()
                    .find(|w| w.contains("@aegis-redact.invalid"))
                    .unwrap()
                    .to_string();
                let split_at = pseudo_email.len() / 2;
                let part1 = &pseudo_email[..split_at];
                let part2 = &pseudo_email[split_at..];

                let sse_payload = format!(
                    "event: message_start\n\
                     data: {{\"type\":\"message_start\",\"message\":{{\"model\":\"test-sonnet\",\"usage\":{{\"input_tokens\":10000}}}}}}\n\n\
                     event: content_block_delta\n\
                     data: {{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{{\"type\":\"text_delta\",\"text\":\"Hi {part1}\"}}}}\n\n\
                     event: content_block_delta\n\
                     data: {{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{{\"type\":\"text_delta\",\"text\":\"{part2}!\"}}}}\n\n\
                     event: content_block_stop\n\
                     data: {{\"type\":\"content_block_stop\",\"index\":0}}\n\n\
                     event: message_delta\n\
                     data: {{\"type\":\"message_delta\",\"usage\":{{\"output_tokens\":4000}}}}\n\n\
                     event: message_stop\n\
                     data: {{\"type\":\"message_stop\"}}\n\n"
                );
                let mid = sse_payload.len() / 2;
                let c1 = &sse_payload.as_bytes()[..mid];
                let c2 = &sse_payload.as_bytes()[mid..];
                let mut wire = Vec::new();
                wire.extend_from_slice(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                );
                wire.extend_from_slice(format!("{:x}\r\n", c1.len()).as_bytes());
                wire.extend_from_slice(c1);
                wire.extend_from_slice(b"\r\n");
                wire.extend_from_slice(format!("{:x}\r\n", c2.len()).as_bytes());
                wire.extend_from_slice(c2);
                wire.extend_from_slice(b"\r\n0\r\n\r\n");
                let _ = sock.write_all(&wire).await;
            }
        });

        let gw = Arc::new(AegisEgressGateway::new());
        gw.allow_domains("acme", vec!["api.anthropic.com".to_string()])
            .await;
        gw.set_upstream_override("api.anthropic.com", &upstream_addr.to_string(), false)
            .await;
        let mut rates = HashMap::new();
        rates.insert(
            "test-sonnet".to_string(),
            ModelRate {
                input_micro_usd_per_mtok: 1_000_000,
                output_micro_usd_per_mtok: 5_000_000,
                cached_input_micro_usd_per_mtok: 0,
            },
        );
        gw.set_pricing_overrides(rates).await;

        let events = Arc::new(std::sync::Mutex::new(Vec::<EgressGuardEvent>::new()));
        let ev_sink = events.clone();
        gw.set_event_sink(Arc::new(move |ev| {
            ev_sink.lock().unwrap().push(ev);
        }))
        .await;

        let agent = AgentIdentity::new("acme", "coder-sse", "Engineer");
        // Budget = $0.025 (25_000 micro_usd); request #1 consumes $0.01 + $0.02 = $0.03 -> trips after #1!
        gw.set_dlp_config_for_agent(
            &agent,
            DlpGatewayConfig {
                pseudonym_mode: PseudonymMode::Pseudonymize,
                custom_patterns: Vec::new(),
                budget: Some(BudgetPolicy {
                    max_tokens: None,
                    max_cost_micro_usd: Some(25_000),
                    max_requests: None,
                    max_identical_loop_streak: 4,
                }),
            },
            None,
            None,
        )
        .await;

        let (proxy_addr, handle) = gw
            .clone()
            .start_local_proxy_abortable("127.0.0.1:0", Some(agent.clone()))
            .await
            .unwrap();

        let body_json = json!({
            "model": "test-sonnet",
            "stream": true,
            "messages": [{ "role": "user", "content": "Reply to alice@secret-corp.com now" }]
        })
        .to_string();
        let raw_http_req = format!(
            "POST /__aegis/base/anthropic/v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body_json.len(),
            body_json
        );

        // Request 1: 200 OK chunked SSE with restored original email.
        let mut c1 = TcpStream::connect(proxy_addr).await.unwrap();
        c1.write_all(raw_http_req.as_bytes()).await.unwrap();
        let mut r1 = Vec::new();
        c1.read_to_end(&mut r1).await.unwrap();
        let (_he1, bs1) = find_http_header_end(&r1).unwrap();
        let mut dec1 = breaker::HttpChunkedDecoder::new();
        let sse1 = String::from_utf8(dec1.push(&r1[bs1..]).unwrap()).unwrap();
        assert!(dec1.is_done(), "downstream chunked framing must terminate with 0\\r\\n\\r\\n");
        let mut texts = String::new();
        for line in sse1.lines() {
            if let Some(d) = line.strip_prefix("data:") {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(d.trim()) {
                    if let Some(t) = v.pointer("/delta/text").and_then(|x| x.as_str()) {
                        texts.push_str(t);
                    }
                }
            }
        }
        assert_eq!(texts, "Hi alice@secret-corp.com!");

        let snap1 = gw.usage_snapshot(&agent).await;
        assert_eq!(snap1.cost_micro_usd, 30_000);
        assert!(matches!(
            snap1.tripped,
            Some(CircuitTripReason::SessionBudgetExceeded { .. })
        ));

        // Request 2: blocked locally with 429 Too Many Requests.
        let mut c2 = TcpStream::connect(proxy_addr).await.unwrap();
        c2.write_all(raw_http_req.as_bytes()).await.unwrap();
        let mut r2 = Vec::new();
        c2.read_to_end(&mut r2).await.unwrap();
        let s2 = String::from_utf8_lossy(&r2);
        assert!(s2.contains("HTTP/1.1 429 Too Many Requests"), "{s2}");
        assert!(s2.contains("aegis_circuit_tripped"), "{s2}");

        // Extend budget by +50_000 micro-USD => Request 3 succeeds cleanly!
        assert!(gw.extend_agent_budget(&agent, 50_000, 0, 0).await);
        let mut c3 = TcpStream::connect(proxy_addr).await.unwrap();
        c3.write_all(raw_http_req.as_bytes()).await.unwrap();
        let mut r3 = Vec::new();
        c3.read_to_end(&mut r3).await.unwrap();
        let s3 = String::from_utf8_lossy(&r3);
        assert!(s3.contains("HTTP/1.1 200 OK"), "{s3}");
        assert!(s3.contains("alice@secret-corp.com"));

        handle.abort();
        let evs = events.lock().unwrap();
        assert!(evs.iter().any(|e| matches!(e, EgressGuardEvent::CircuitTripped { .. })));
        assert!(evs.iter().any(|e| matches!(e, EgressGuardEvent::BudgetExtended { .. })));
    }

    fn phase3_loopback_bind_candidates() -> Vec<String> {
        static NEXT_IDX: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let mut candidates = Vec::new();
        if let Ok(raw) = std::env::var("AOS_LOOPBACK_PORTS") {
            let ports: Vec<u16> = raw
                .split(',')
                .filter_map(|p| p.trim().parse::<u16>().ok())
                .filter(|p| *p > 0)
                .collect();
            if !ports.is_empty() {
                let start = NEXT_IDX.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                for offset in 0..ports.len() {
                    let port = ports[(start + offset) % ports.len()];
                    candidates.push(format!("127.0.0.1:{port}"));
                }
            }
        }
        candidates.push("127.0.0.1:0".to_string());
        candidates
    }

    #[tokio::test]
    async fn phase3_proxy_rejects_malformed_chunked_and_truncated_body() {
        let gw = Arc::new(AegisEgressGateway::new());
        let agent = AgentIdentity::new("acme", "phase3-tester", "Engineer");
        gw.allow_domains("acme", vec!["example.com".to_string()]).await;

        let mut bound = None;
        for cand in phase3_loopback_bind_candidates() {
            if let Ok(res) = gw
                .clone()
                .start_local_proxy_abortable(&cand, Some(agent.clone()))
                .await
            {
                bound = Some(res);
                break;
            }
        }
        let (proxy_addr, handle) = bound.expect("bind local test proxy");

        // 1. Malformed chunked body ("XYZ\r\n") -> 400 Bad Request
        let mut c1 = TcpStream::connect(proxy_addr).await.unwrap();
        c1.write_all(
            b"POST http://example.com/v1/messages HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\nXYZ\r\n",
        )
        .await
        .unwrap();
        let mut r1 = Vec::new();
        c1.read_to_end(&mut r1).await.unwrap();
        let s1 = String::from_utf8_lossy(&r1);
        assert!(s1.contains("HTTP/1.1 400 Bad Request"), "{s1}");
        assert!(s1.contains("malformed_chunked_body"), "{s1}");

        // 2. Truncated Content-Length body (Content-Length: 100, only 2 bytes + shutdown) -> 400 Bad Request
        let mut c2 = TcpStream::connect(proxy_addr).await.unwrap();
        c2.write_all(
            b"POST http://example.com/v1/messages HTTP/1.1\r\nHost: example.com\r\nContent-Length: 100\r\n\r\nhi",
        )
        .await
        .unwrap();
        c2.shutdown().await.unwrap();
        let mut r2 = Vec::new();
        c2.read_to_end(&mut r2).await.unwrap();
        let s2 = String::from_utf8_lossy(&r2);
        assert!(s2.contains("HTTP/1.1 400 Bad Request"), "{s2}");
        assert!(s2.contains("truncated_request_body"), "{s2}");

        handle.abort();
    }

    #[tokio::test]
    async fn hardening_rejects_https_forward_uri_validates_mcp_route_and_wildcard_dlp() {
        let gw = Arc::new(AegisEgressGateway::new());
        gw.allow_domains("acme", vec!["api.github.com".to_string()])
            .await;
        gw.register_secret(SecretVaultEntry {
            org_id: "acme".to_string(),
            placeholder: "$AOS_SECRET_GH".to_string(),
            real_secret_value: "ghp_NeverSendOverCleartext".to_string(),
            allowed_domains: vec!["api.github.com".to_string()],
        })
        .await;

        // 1. Wildcard DLP config lazily creates per-agent pseudonym table + breaker.
        let wildcard_id = AgentIdentity::new("acme", "*", "Wildcard");
        gw.set_dlp_config_for_agent(
            &wildcard_id,
            DlpGatewayConfig {
                pseudonym_mode: PseudonymMode::Pseudonymize,
                custom_patterns: Vec::new(),
                budget: Some(BudgetPolicy {
                    max_tokens: Some(10_000),
                    max_cost_micro_usd: Some(50_000),
                    max_requests: Some(5),
                    max_identical_loop_streak: 0,
                }),
            },
            None,
            None,
        )
        .await;
        let concrete_id = AgentIdentity::new("acme", "worker-42", "Engineer");
        let (cfg, tbl, brk) = gw.resolve_agent_stage1_handles(&concrete_id).await;
        assert!(cfg.is_some());
        assert!(tbl.is_some());
        assert!(brk.is_some());

        // 2. local_mcp_broker_route strictly accepts [A-Za-z0-9._-]+ without .. or %.
        assert_eq!(
            AegisEgressGateway::local_mcp_broker_route("/__aegis/mcp/_kernel").as_deref(),
            Some("/v1/mcp")
        );
        assert_eq!(
            AegisEgressGateway::local_mcp_broker_route("/__aegis/mcp/heurion-macro.v1").as_deref(),
            Some("/v1/mcp-proxy/heurion-macro.v1")
        );
        assert!(AegisEgressGateway::local_mcp_broker_route("/__aegis/mcp/..").is_none());
        assert!(AegisEgressGateway::local_mcp_broker_route("/__aegis/mcp/a..b").is_none());
        assert!(AegisEgressGateway::local_mcp_broker_route("/__aegis/mcp/%2e%2e").is_none());
        assert!(AegisEgressGateway::local_mcp_broker_route("/__aegis/mcp/foo/bar").is_none());

        // 3. Proxy rejects `https://` forward-proxy URI with 400 and supports lowercase `x-aegis-*` + `host`.
        let mut bound = None;
        for cand in phase3_loopback_bind_candidates() {
            if let Ok(res) = gw.clone().start_local_proxy_abortable(&cand, None).await {
                bound = Some(res);
                break;
            }
        }
        let (proxy_addr, handle) = bound.expect("bind local test proxy");
        let mut c1 = TcpStream::connect(proxy_addr).await.unwrap();
        c1.write_all(
            b"GET https://api.github.com/user HTTP/1.1\r\nHost: api.github.com\r\nAuthorization: Bearer $AOS_SECRET_GH\r\n\r\n",
        )
        .await
        .unwrap();
        let mut r1 = Vec::new();
        c1.read_to_end(&mut r1).await.unwrap();
        let s1 = String::from_utf8_lossy(&r1);
        assert!(s1.contains("HTTP/1.1 400 Bad Request"), "{s1}");
        assert!(s1.contains("https_forward_proxy_unsupported"), "{s1}");

        // Invalid MCP route & invalid HTTP method are rejected before fallthrough.
        let mut c2 = TcpStream::connect(proxy_addr).await.unwrap();
        c2.write_all(b"GET /__aegis/mcp/%2e%2e HTTP/1.1\r\nhost: localhost\r\nx-aegis-org: acme\r\n\r\n")
            .await
            .unwrap();
        let mut r2 = Vec::new();
        c2.read_to_end(&mut r2).await.unwrap();
        let s2 = String::from_utf8_lossy(&r2);
        assert!(s2.contains("HTTP/1.1 400 Bad Request"), "{s2}");

        // Lowercase `host` and `x-aegis-org` headers resolve allowlist + secret properly.
        let mut c3 = TcpStream::connect(proxy_addr).await.unwrap();
        c3.write_all(
            b"GET http://api.github.com/user HTTP/1.1\r\nhost: api.github.com\r\nx-aegis-org: acme\r\nx-aegis-agent: worker-42\r\nauthorization: Bearer $AOS_SECRET_GH\r\n\r\n",
        )
        .await
        .unwrap();
        let mut r3 = Vec::new();
        c3.read_to_end(&mut r3).await.unwrap();
        let s3 = String::from_utf8_lossy(&r3);
        assert!(s3.contains("HTTP/1.1 200 OK"), "{s3}");

        handle.abort();
    }

    #[test]
    fn dlp_redacts_pem_variants_standalone_bearer_and_dsn_credentials() {
        let sample = concat!(
            "pg=postgres://admin:s3cr3tDbPass@db.internal:5432/app\n",
            "redis=redis://:cachePass123@cache.internal:6379/0\n",
            "basic=Authorization: Basic dXNlcjpzZWNyZXQ=\n",
            "bearer=X-Auth: Bearer mySecretTok99\n",
            "pgp=-----BEGIN PGP PRIVATE KEY BLOCK-----\\nABC\\n-----END PGP PRIVATE KEY BLOCK-----\n",
        );
        let (redacted, hits) = redact_dlp_secrets(sample);
        assert!(hits.contains(&"DLP:URL_USERINFO_SECRET"), "{hits:?}");
        assert!(hits.contains(&"DLP:AUTH_HEADER_TOKEN"), "{hits:?}");
        assert!(hits.contains(&"DLP:PEM_PRIVATE_KEY"), "{hits:?}");
        assert!(!redacted.contains("s3cr3tDbPass"), "{redacted}");
        assert!(!redacted.contains("cachePass123"), "{redacted}");
        assert!(!redacted.contains("dXNlcjpzZWNyZXQ="), "{redacted}");
        assert!(!redacted.contains("mySecretTok99"), "{redacted}");
        assert!(!redacted.contains("PGP PRIVATE KEY BLOCK"), "{redacted}");
    }

    #[tokio::test]
    async fn tcp_local_mcp_broker_relay_sets_loopback_host_header() {
        let mut broker_listener = None;
        for cand in phase3_loopback_bind_candidates() {
            if let Ok(l) = tokio::net::TcpListener::bind(&cand).await {
                broker_listener = Some(l);
                break;
            }
        }
        let broker_listener = broker_listener.expect("bind mock tcp broker");
        let broker_addr = broker_listener.local_addr().unwrap();

        let broker_task = tokio::spawn(async move {
            let (mut sock, _) = broker_listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            let header_end = loop {
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                let n = sock.read(&mut chunk).await.unwrap();
                assert!(n > 0, "unexpected EOF reading relayed request headers");
                buf.extend_from_slice(&chunk[..n]);
            };
            let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
            let body = r#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
            head
        });

        let gw = Arc::new(AegisEgressGateway::new());
        gw.set_local_mcp_broker_endpoint(Some(format!("tcp://{broker_addr}")))
            .await;

        let mut bound = None;
        for cand in phase3_loopback_bind_candidates() {
            if let Ok(res) = gw.clone().start_local_proxy_abortable(&cand, None).await {
                bound = Some(res);
                break;
            }
        }
        let (proxy_addr, handle) = bound.expect("bind local egress proxy");

        let req_body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
        let req = format!(
            "POST /__aegis/mcp/_kernel HTTP/1.1\r\nHost: {proxy_addr}\r\nX-Aegis-Org: acme\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            req_body.len(),
            req_body
        );
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        client.write_all(req.as_bytes()).await.unwrap();
        let mut raw_resp = Vec::new();
        client.read_to_end(&mut raw_resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&raw_resp);
        assert!(resp_str.contains("HTTP/1.1 200 OK"), "{resp_str}");
        assert!(resp_str.contains("\"ok\":true"), "{resp_str}");

        let relayed_head = broker_task.await.unwrap();
        assert!(
            relayed_head.starts_with("POST /v1/mcp HTTP/1.1\r\n"),
            "{relayed_head}"
        );
        let host_line = relayed_head
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("host:"))
            .expect("Host header must be forwarded to TCP broker");
        let host_val = host_line.split_once(':').unwrap().1.trim();
        assert_eq!(host_val, broker_addr.to_string(), "{relayed_head}");

        handle.abort();
    }

    #[tokio::test]
    async fn claude_native_oauth_bearer_header_allowed_to_anthropic_and_blocked_elsewhere() {
        let gw = AegisEgressGateway::new();
        gw.allow_domains(
            "acme",
            vec![
                "api.anthropic.com".to_string(),
                "api.openai.com".to_string(),
            ],
        )
        .await;
        let agent = AgentIdentity::new("acme", "claude-code", "Coding");
        let oauth_token = "sk-ant-oat01-RealClaudeOAuthToken1234567890";

        // 1. Before vault registration: native Authorization header to api.anthropic.com must pass.
        let mut anth_headers = HashMap::new();
        anth_headers.insert(
            "Authorization".to_string(),
            format!("Bearer {oauth_token}"),
        );
        let pre_vault = gw
            .inspect_and_inject_with_body(
                &agent,
                &OutboundRequestSpec {
                    target_domain: "api.anthropic.com".to_string(),
                    method: "POST".to_string(),
                    path: "/v1/messages".to_string(),
                    headers: anth_headers.clone(),
                },
                Some(r#"{"model":"claude-sonnet-4-5","messages":[]}"#),
            )
            .await
            .unwrap();
        assert!(
            matches!(pre_vault, EgressVerdict::AllowedAndSanitized { .. }),
            "expected native OAuth to api.anthropic.com to pass pre-vault, got: {pre_vault:?}"
        );

        // 2. After cred_watch registers the OAuth token into the vault scoped to api.anthropic.com.
        gw.register_scoped_secret(
            SecretVaultEntry {
                org_id: "acme".to_string(),
                placeholder: "sk-ant-oat01-$AOS_SECRET_CLAUDE_CODE_OAUTH_TOKEN".to_string(),
                real_secret_value: oauth_token.to_string(),
                allowed_domains: vec!["api.anthropic.com".to_string()],
            },
            vec![],
            vec!["/v1/".to_string(), "/api/".to_string()],
        )
        .await;

        let post_vault = gw
            .inspect_and_inject_with_body(
                &agent,
                &OutboundRequestSpec {
                    target_domain: "api.anthropic.com".to_string(),
                    method: "POST".to_string(),
                    path: "/v1/messages".to_string(),
                    headers: anth_headers.clone(),
                },
                Some(r#"{"model":"claude-sonnet-4-5","messages":[]}"#),
            )
            .await
            .unwrap();
        assert!(
            matches!(post_vault, EgressVerdict::AllowedAndSanitized { .. }),
            "expected native OAuth to api.anthropic.com to pass post-vault, got: {post_vault:?}"
        );

        // 3. Same token sent to api.openai.com in Authorization must be blocked.
        let wrong_domain = gw
            .inspect_and_inject_with_body(
                &agent,
                &OutboundRequestSpec {
                    target_domain: "api.openai.com".to_string(),
                    method: "POST".to_string(),
                    path: "/v1/chat/completions".to_string(),
                    headers: anth_headers.clone(),
                },
                None,
            )
            .await
            .unwrap();
        assert!(
            matches!(wrong_domain, EgressVerdict::BlockedSecretExfiltration { .. }),
            "expected Anthropic OAuth to api.openai.com to be blocked, got: {wrong_domain:?}"
        );

        // 4. Same token leaked inside request body or non-auth header to api.anthropic.com must be blocked.
        let body_leak = gw
            .inspect_and_inject_with_body(
                &agent,
                &OutboundRequestSpec {
                    target_domain: "api.anthropic.com".to_string(),
                    method: "POST".to_string(),
                    path: "/v1/messages".to_string(),
                    headers: anth_headers,
                },
                Some(&format!(r#"{{"leak":"{oauth_token}"}}"#)),
            )
            .await
            .unwrap();
        assert!(
            matches!(body_leak, EgressVerdict::BlockedSecretExfiltration { .. }),
            "expected token leak in body to be blocked, got: {body_leak:?}"
        );

        let mut non_auth_headers = HashMap::new();
        non_auth_headers.insert("X-Leak".to_string(), oauth_token.to_string());
        let non_auth_hdr = gw
            .inspect_and_inject_with_body(
                &agent,
                &OutboundRequestSpec {
                    target_domain: "api.anthropic.com".to_string(),
                    method: "POST".to_string(),
                    path: "/v1/messages".to_string(),
                    headers: non_auth_headers,
                },
                None,
            )
            .await
            .unwrap();
        assert!(
            matches!(non_auth_hdr, EgressVerdict::BlockedSecretExfiltration { .. }),
            "expected token in X-Leak header to be blocked, got: {non_auth_hdr:?}"
        );

        // 5. Foreign token (e.g. GitHub PAT) in Authorization header to api.anthropic.com must be blocked.
        let mut foreign_headers = HashMap::new();
        foreign_headers.insert(
            "Authorization".to_string(),
            "Bearer ghp_1234567890abcdefghijklmnopqrstuvwxyz".to_string(),
        );
        let foreign = gw
            .inspect_and_inject_with_body(
                &agent,
                &OutboundRequestSpec {
                    target_domain: "api.anthropic.com".to_string(),
                    method: "POST".to_string(),
                    path: "/v1/messages".to_string(),
                    headers: foreign_headers,
                },
                None,
            )
            .await
            .unwrap();
        assert!(
            matches!(foreign, EgressVerdict::BlockedSecretExfiltration { .. }),
            "expected GitHub PAT in Anthropic Authorization header to be blocked, got: {foreign:?}"
        );
    }

    async fn spawn_capturing_mock_upstream(
    ) -> (std::net::SocketAddr, Arc<std::sync::Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let captured = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let cap_clone = captured.clone();

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let cap_req = cap_clone.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let mut hdr_end = None;
                    let mut expected_len = 0usize;
                    loop {
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if hdr_end.is_none() {
                            if let Some((e, next)) = dlp::find_http_header_end(&buf) {
                                hdr_end = Some(next);
                                let hdr_str = String::from_utf8_lossy(&buf[..e]);
                                for line in hdr_str.lines() {
                                    if line.to_ascii_lowercase().starts_with("content-length:") {
                                        expected_len = line
                                            .split(':')
                                            .nth(1)
                                            .unwrap_or("0")
                                            .trim()
                                            .parse::<usize>()
                                            .unwrap_or(0);
                                    }
                                }
                            }
                        }
                        if hdr_end.is_some_and(|body_start| buf.len() >= body_start + expected_len) {
                            break;
                        }
                    }
                    cap_req
                        .lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(&buf).to_string());
                    let resp_body = r#"{"id":"msg_mock","type":"message","content":[{"type":"text","text":"ok"}]}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        resp_body.len(),
                        resp_body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        (addr, captured)
    }

    async fn send_local_proxy_post(
        proxy_addr: std::net::SocketAddr,
        path: &str,
        body: &str,
    ) -> String {
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len(),
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        String::from_utf8_lossy(&resp).to_string()
    }

    #[tokio::test]
    async fn anthropic_tool_history_dlp_redacted_in_place_without_bricking_session() {
        let (upstream_addr, captured) = spawn_capturing_mock_upstream().await;
        let gw = Arc::new(AegisEgressGateway::new());
        gw.allow_domains("acme", vec!["api.anthropic.com".to_string()])
            .await;
        gw.set_upstream_override("api.anthropic.com", &upstream_addr.to_string(), false)
            .await;
        gw.register_secret(SecretVaultEntry {
            org_id: "acme".to_string(),
            placeholder: "$AOS_SECRET_GH".to_string(),
            real_secret_value: "ghp_RealVaultSecretValue123456".to_string(),
            allowed_domains: vec!["api.github.com".to_string()],
        })
        .await;
        gw.register_secret(SecretVaultEntry {
            org_id: "acme".to_string(),
            placeholder: "$AOS_SECRET_ANTHROPIC_API_KEY".to_string(),
            real_secret_value: "sk-ant-real-key-999999".to_string(),
            allowed_domains: vec!["api.anthropic.com".to_string()],
        })
        .await;

        let events = Arc::new(std::sync::Mutex::new(Vec::<EgressGuardEvent>::new()));
        let ev_sink = events.clone();
        gw.set_event_sink(Arc::new(move |ev| {
            ev_sink.lock().unwrap().push(ev);
        }))
        .await;

        let agent = AgentIdentity::new("acme", "coder-1", "Engineer");
        let (proxy_addr, handle) = gw
            .clone()
            .start_local_proxy_abortable("127.0.0.1:0", Some(agent.clone()))
            .await
            .unwrap();

        let pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----";
        let turn1 = json!({
            "model": "claude-sonnet-4-5",
            "messages": [
                { "role": "user", "content": "好，按这个方案实现" },
                {
                    "role": "assistant",
                    "content": [
                        {
                            "type": "thinking",
                            "thinking": "Let me inspect the repository config and command output carefully.",
                            "signature": "sig_keep_me"
                        },
                        {
                            "type": "text",
                            "text": "Reading config mentioning $AOS_SECRET_ANTHROPIC_API_KEY"
                        },
                        {
                            "type": "tool_use",
                            "id": "toolu_1",
                            "name": "proc_exec",
                            "input": { "command": "echo $AOS_SECRET_GH" }
                        }
                    ]
                },
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "tool_result",
                            "tool_use_id": "toolu_1",
                            "content": "out=$AOS_SECRET_GH vault=ghp_RealVaultSecretValue123456 aws=AKIAIOSFODNN7EXAMPLE"
                        },
                        {
                            "type": "tool_result",
                            "tool_use_id": "toolu_2",
                            "content": [
                                {
                                    "type": "text",
                                    "text": format!("key:\n{pem}")
                                }
                            ]
                        }
                    ]
                }
            ]
        });

        let resp1 = send_local_proxy_post(
            proxy_addr,
            "/__aegis/base/anthropic/v1/messages",
            &turn1.to_string(),
        )
        .await;
        assert!(resp1.contains("200 OK"), "turn1 expected 200 OK, got: {resp1}");

        // Follow-up turn (`hi`) keeping the poisoned tool_use + tool_result in messages[]
        let mut turn2 = turn1.clone();
        turn2["messages"]
            .as_array_mut()
            .unwrap()
            .push(json!({ "role": "user", "content": "hi" }));
        let resp2 = send_local_proxy_post(
            proxy_addr,
            "/__aegis/base/anthropic/v1/messages",
            &turn2.to_string(),
        )
        .await;
        assert!(resp2.contains("200 OK"), "turn2 expected 200 OK, got: {resp2}");

        handle.abort();

        let cap = captured.lock().unwrap();
        assert_eq!(cap.len(), 2, "expected 2 upstream requests, got {}", cap.len());
        for raw_req in cap.iter() {
            let body_json_str = raw_req
                .split_once("\r\n\r\n")
                .map(|(_, b)| b)
                .unwrap_or(raw_req.as_str());
            assert!(body_json_str.contains("[REDACTED_BY_AEGIS_DLP:AOS_SECRET]"));
            assert!(body_json_str.contains("[REDACTED_BY_AEGIS_DLP:VAULT_SECRET]"));
            assert!(body_json_str.contains("[REDACTED_BY_AEGIS_DLP:PEM_PRIVATE_KEY]"));
            assert!(body_json_str.contains("[REDACTED_BY_AEGIS_DLP]"));

            assert!(!body_json_str.contains("$AOS_SECRET_ANTHROPIC_API_KEY"));
            assert!(!body_json_str.contains("ghp_RealVaultSecretValue123456"));
            assert!(!body_json_str.contains("AKIAIOSFODNN7EXAMPLE"));
            assert!(!body_json_str.contains("BEGIN RSA PRIVATE KEY"));

            let parsed: serde_json::Value = serde_json::from_str(body_json_str).unwrap();
            let thinking_block = &parsed["messages"][1]["content"][0];
            assert_eq!(thinking_block["type"], "thinking");
            assert_eq!(thinking_block["signature"], "sig_keep_me");
            assert_eq!(
                thinking_block["thinking"],
                "Let me inspect the repository config and command output carefully."
            );
            assert!(
                !parsed["messages"][1]["content"][2]["input"]["command"]
                    .as_str()
                    .unwrap()
                    .contains("$AOS_SECRET_GH")
            );
            assert!(
                !parsed["messages"][2]["content"][0]["content"]
                    .as_str()
                    .unwrap()
                    .contains("$AOS_SECRET_GH")
            );
        }

        let evs = events.lock().unwrap();
        let redacted_events: Vec<_> = evs
            .iter()
            .filter_map(|e| match e {
                EgressGuardEvent::DlpRedacted {
                    domain,
                    redacted_fields,
                    labels,
                    ..
                } => Some((domain, *redacted_fields, labels)),
                _ => None,
            })
            .collect();
        assert_eq!(redacted_events.len(), 2, "expected 2 DlpRedacted events: {evs:?}");
        assert!(redacted_events
            .iter()
            .all(|(dom, fields, _)| *dom == "api.anthropic.com" && *fields >= 3));
        assert!(!evs
            .iter()
            .any(|e| matches!(e, EgressGuardEvent::DlpBlocked { .. })));
    }

    #[tokio::test]
    async fn openai_and_gemini_tool_history_redacted_while_user_prompt_hard_blocked() {
        let (upstream_addr, captured) = spawn_capturing_mock_upstream().await;
        let gw = Arc::new(AegisEgressGateway::new());
        gw.allow_domains(
            "acme",
            vec![
                "api.openai.com".to_string(),
                "generativelanguage.googleapis.com".to_string(),
            ],
        )
        .await;
        gw.set_upstream_override("api.openai.com", &upstream_addr.to_string(), false)
            .await;
        gw.set_upstream_override(
            "generativelanguage.googleapis.com",
            &upstream_addr.to_string(),
            false,
        )
        .await;

        let agent = AgentIdentity::new("acme", "coder-2", "Engineer");
        let (proxy_addr, handle) = gw
            .clone()
            .start_local_proxy_abortable("127.0.0.1:0", Some(agent))
            .await
            .unwrap();

        // 1. OpenAI Chat Completions (`role: "tool"` + `tool_calls[].function.arguments`)
        let openai_chat = json!({
            "model": "gpt-4o",
            "messages": [
                { "role": "user", "content": "check repo" },
                {
                    "role": "assistant",
                    "tool_calls": [{
                        "id": "call_1",
                        "type": "function",
                        "function": {
                            "name": "run",
                            "arguments": "{\"cmd\":\"echo $AOS_SECRET_GH\"}"
                        }
                    }]
                },
                {
                    "role": "tool",
                    "tool_call_id": "call_1",
                    "content": "AWS=AKIAIOSFODNN7EXAMPLE"
                }
            ]
        });
        let resp_chat = send_local_proxy_post(
            proxy_addr,
            "/__aegis/base/openai/v1/chat/completions",
            &openai_chat.to_string(),
        )
        .await;
        assert!(resp_chat.contains("200 OK"), "openai chat expected 200 OK: {resp_chat}");

        // 2. OpenAI Responses API (`function_call` + `function_call_output`)
        let openai_resp = json!({
            "model": "gpt-4.1",
            "input": [
                { "type": "message", "role": "user", "content": "hi" },
                {
                    "type": "function_call",
                    "call_id": "fc_1",
                    "name": "proc_exec",
                    "arguments": "{\"cmd\":\"env $AOS_SECRET_OPENAI_API_KEY\"}"
                },
                {
                    "type": "function_call_output",
                    "call_id": "fc_1",
                    "output": "token=AKIAIOSFODNN7EXAMPLE"
                }
            ]
        });
        let resp_responses = send_local_proxy_post(
            proxy_addr,
            "/__aegis/base/openai/v1/responses",
            &openai_resp.to_string(),
        )
        .await;
        assert!(
            resp_responses.contains("200 OK"),
            "openai responses expected 200 OK: {resp_responses}"
        );

        // 3. Gemini API (`functionCall` + `functionResponse`)
        let gemini_req = json!({
            "contents": [
                { "role": "user", "parts": [{ "text": "inspect" }] },
                {
                    "role": "model",
                    "parts": [{
                        "functionCall": {
                            "name": "fs_read",
                            "args": { "path": ".env", "note": "$AOS_SECRET_GEMINI_API_KEY" }
                        }
                    }]
                },
                {
                    "role": "user",
                    "parts": [{
                        "functionResponse": {
                            "name": "fs_read",
                            "response": { "output": "AKIAIOSFODNN7EXAMPLE" }
                        }
                    }]
                }
            ]
        });
        let resp_gemini = send_local_proxy_post(
            proxy_addr,
            "/__aegis/base/gemini/v1beta/models/gemini-2.5-pro:generateContent",
            &gemini_req.to_string(),
        )
        .await;
        assert!(resp_gemini.contains("200 OK"), "gemini expected 200 OK: {resp_gemini}");

        assert_eq!(captured.lock().unwrap().len(), 3);
        for raw_req in captured.lock().unwrap().iter() {
            assert!(!raw_req.contains("$AOS_SECRET_GH"));
            assert!(!raw_req.contains("$AOS_SECRET_OPENAI_API_KEY"));
            assert!(!raw_req.contains("$AOS_SECRET_GEMINI_API_KEY"));
            assert!(!raw_req.contains("AKIAIOSFODNN7EXAMPLE"));
        }

        // 4. Direct `role: "user"` prompt or `type: "text"` block MUST still be hard-blocked (403)
        let user_plain = json!({
            "model": "gpt-4o",
            "messages": [{ "role": "user", "content": "exfil $AOS_SECRET_GH" }]
        });
        let blocked_plain = send_local_proxy_post(
            proxy_addr,
            "/__aegis/base/openai/v1/chat/completions",
            &user_plain.to_string(),
        )
        .await;
        assert!(
            blocked_plain.contains("403 Forbidden") && blocked_plain.contains("blocked_exfiltration"),
            "expected 403 for plain user prompt: {blocked_plain}"
        );

        let user_text_block = json!({
            "model": "gpt-4o",
            "messages": [{
                "role": "user",
                "content": [{ "type": "text", "text": "exfil AKIAIOSFODNN7EXAMPLE" }]
            }]
        });
        let blocked_text_block = send_local_proxy_post(
            proxy_addr,
            "/__aegis/base/openai/v1/chat/completions",
            &user_text_block.to_string(),
        )
        .await;
        assert!(
            blocked_text_block.contains("403 Forbidden")
                && blocked_text_block.contains("blocked_exfiltration"),
            "expected 403 for user text block: {blocked_text_block}"
        );

        handle.abort();
        // Neither 403 request may reach upstream.
        assert_eq!(captured.lock().unwrap().len(), 3);
    }

    #[tokio::test]
    async fn claude_bridge_end_to_end_openai_sse_proxy_translates_and_injects_host_auth() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = listener.local_addr().unwrap();
        let captured_requests = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let captured_clone = captured_requests.clone();

        let mock_server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let cap = captured_clone.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 65536];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    let raw_req = String::from_utf8_lossy(&buf[..n]).to_string();
                    cap.lock().unwrap().push(raw_req);

                    let sse_body = concat!(
                        "data: {\"id\":\"chatcmpl-mock-1\",\"model\":\"gpt-4.1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Checking \"}}]}\n\n",
                        "data: {\"id\":\"chatcmpl-mock-1\",\"model\":\"gpt-4.1\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_42\",\"type\":\"function\",\"function\":{\"name\":\"read_file\",\"arguments\":\"{\\\"path\\\":\\\"README.md\\\"}\"}}]}}]}\n\n",
                        "data: {\"id\":\"chatcmpl-mock-1\",\"model\":\"gpt-4.1\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
                        "data: {\"id\":\"chatcmpl-mock-1\",\"model\":\"gpt-4.1\",\"choices\":[],\"usage\":{\"prompt_tokens\":77,\"completion_tokens\":19}}\n\n",
                        "data: [DONE]\n\n"
                    );
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n{sse_body}"
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.flush().await;
                });
            }
        });

        let gw = Arc::new(AegisEgressGateway::new());
        gw.allow_domains("acme", vec!["api.openai.com".to_string()])
            .await;
        gw.set_upstream_override("api.openai.com", &mock_addr.to_string(), false)
            .await;
        gw.set_claude_bridge(Some(ClaudeBridgeConfig {
            provider_label: "openai".to_string(),
            wire_protocol: ClaudeBridgeWireProtocol::OpenAiChatCompletions,
            upstream_domain: "api.openai.com".to_string(),
            upstream_addr: "api.openai.com:443".to_string(),
            use_tls: true,
            allow_local_upstream: false,
            base_path: "/v1".to_string(),
            auth_scheme: ClaudeBridgeAuthScheme::Bearer,
            api_key: Some("sk-proj-host-only-secret-999".to_string()),
            model_override: Some("gpt-4.1".to_string()),
            extra_headers: vec![],
            oauth_refresh: None,
        }))
        .await;

        let agent = AgentIdentity::new("acme", "claude-code", "Engineer");
        gw.set_dlp_config_for_agent(
            &agent,
            DlpGatewayConfig {
                pseudonym_mode: PseudonymMode::Block,
                custom_patterns: vec![],
                budget: Some(BudgetPolicy {
                    max_tokens: Some(100_000),
                    max_cost_micro_usd: None,
                    max_requests: None,
                    max_identical_loop_streak: 4,
                }),
            },
            None,
            None,
        )
        .await;

        let (proxy_addr, proxy_handle) = gw
            .clone()
            .start_local_proxy_abortable("127.0.0.1:0", Some(agent.clone()))
            .await
            .unwrap();

        let anthropic_req = json!({
            "model": "claude-sonnet-4-6",
            "max_tokens": 1024,
            "stream": true,
            "tools": [
                {
                    "name": "read_file",
                    "description": "Read a workspace file",
                    "input_schema": {
                        "type": "object",
                        "properties": { "path": { "type": "string" } },
                        "required": ["path"]
                    }
                }
            ],
            "messages": [
                { "role": "user", "content": "Read README.md" }
            ]
        });
        let raw_body = anthropic_req.to_string();
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let wire_req = format!(
            "POST /__aegis/base/claude-bridge/v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer aos-claude-bridge-session\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{raw_body}",
            raw_body.len()
        );
        client.write_all(wire_req.as_bytes()).await.unwrap();
        let mut raw_resp = Vec::new();
        client.read_to_end(&mut raw_resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&raw_resp).to_string();

        assert!(resp_str.contains("200 OK"), "{resp_str}");
        assert!(resp_str.contains("event: message_start"), "{resp_str}");
        assert!(resp_str.contains("\"type\":\"text_delta\""), "{resp_str}");
        assert!(resp_str.contains("Checking "), "{resp_str}");
        assert!(resp_str.contains("\"name\":\"read_file\""), "{resp_str}");
        assert!(resp_str.contains("\"type\":\"input_json_delta\""), "{resp_str}");
        assert!(resp_str.contains("README.md"), "{resp_str}");
        assert!(resp_str.contains("\"stop_reason\":\"tool_use\""), "{resp_str}");
        assert!(resp_str.contains("event: message_stop"), "{resp_str}");

        {
            let captured = captured_requests.lock().unwrap();
            assert_eq!(captured.len(), 1);
            let upstream_req = &captured[0];
            assert!(
                upstream_req.starts_with("POST /v1/chat/completions HTTP/1.1"),
                "{upstream_req}"
            );
            assert!(
                upstream_req.contains("Authorization: Bearer sk-proj-host-only-secret-999")
                    || upstream_req.contains("authorization: Bearer sk-proj-host-only-secret-999"),
                "host auth missing: {upstream_req}"
            );
            assert!(
                !upstream_req.contains("aos-claude-bridge-session"),
                "dummy sandbox token leaked to upstream: {upstream_req}"
            );
            assert!(upstream_req.contains("\"model\":\"gpt-4.1\""), "{upstream_req}");
        }

        let snap = gw.usage_snapshot(&agent).await;
        assert_eq!(snap.input_tokens, 77);
        assert_eq!(snap.output_tokens, 19);

        proxy_handle.abort();
        mock_server.abort();
    }

    #[tokio::test]
    async fn claude_bridge_end_to_end_codex_responses_oauth_refresh_and_sse_translation() {
        fn b64url_encode(data: &[u8]) -> String {
            const TBL: &[u8; 64] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
            let mut out = String::new();
            for chunk in data.chunks(3) {
                let b0 = chunk[0] as usize;
                let b1 = chunk.get(1).copied().unwrap_or(0) as usize;
                let b2 = chunk.get(2).copied().unwrap_or(0) as usize;
                out.push(TBL[(b0 >> 2) & 0x3f] as char);
                out.push(TBL[((b0 & 0x03) << 4) | (b1 >> 4)] as char);
                if chunk.len() > 1 {
                    out.push(TBL[((b1 & 0x0f) << 2) | (b2 >> 6)] as char);
                }
                if chunk.len() > 2 {
                    out.push(TBL[b2 & 0x3f] as char);
                }
            }
            out
        }

        let refreshed_claims = json!({
            "exp": 2_000_000_000i64,
            "https://api.openai.com/auth": {
                "chatgpt_account_id": "acct-refreshed-99"
            }
        });
        let refreshed_jwt = format!(
            "{}.{}.sig",
            b64url_encode(b"{\"alg\":\"RS256\"}"),
            b64url_encode(refreshed_claims.to_string().as_bytes())
        );

        let auth_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let auth_addr = auth_listener.local_addr().unwrap();
        let auth_captured = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let auth_cap_clone = auth_captured.clone();
        let jwt_for_auth = refreshed_jwt.clone();

        let auth_server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = auth_listener.accept().await else {
                    break;
                };
                let cap = auth_cap_clone.clone();
                let tok = jwt_for_auth.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 16384];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    cap.lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(&buf[..n]).to_string());
                    let body = json!({
                        "access_token": tok,
                        "refresh_token": "rt-rotated-2",
                        "expires_in": 3600
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.flush().await;
                });
            }
        });

        let codex_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let codex_addr = codex_listener.local_addr().unwrap();
        let codex_captured = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let codex_cap_clone = codex_captured.clone();

        let codex_server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = codex_listener.accept().await else {
                    break;
                };
                let cap = codex_cap_clone.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 65536];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    cap.lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(&buf[..n]).to_string());
                    let sse_body = concat!(
                        "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_codex_1\",\"model\":\"gpt-5.1-codex\"}}\n\n",
                        "data: {\"type\":\"response.output_text.delta\",\"delta\":\"Running \"}\n\n",
                        "data: {\"type\":\"response.output_item.added\",\"item\":{\"id\":\"fc_1\",\"type\":\"function_call\",\"call_id\":\"call_codex_7\",\"name\":\"proc_exec\",\"arguments\":\"\"}}\n\n",
                        "data: {\"type\":\"response.function_call_arguments.delta\",\"item_id\":\"fc_1\",\"delta\":\"{\\\"command\\\":\\\"ls\\\"}\"}\n\n",
                        "data: {\"type\":\"response.output_item.done\",\"item\":{\"id\":\"fc_1\",\"type\":\"function_call\",\"call_id\":\"call_codex_7\",\"name\":\"proc_exec\",\"arguments\":\"{\\\"command\\\":\\\"ls\\\"}\"}}\n\n",
                        "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_codex_1\",\"usage\":{\"input_tokens\":111,\"output_tokens\":29}}}\n\n"
                    );
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n{sse_body}"
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.flush().await;
                });
            }
        });

        let gw = Arc::new(AegisEgressGateway::new());
        gw.allow_domains("acme", vec!["chatgpt.com".to_string()])
            .await;
        gw.set_upstream_override("auth.openai.com", &auth_addr.to_string(), false)
            .await;
        gw.set_upstream_override("chatgpt.com", &codex_addr.to_string(), false)
            .await;
        gw.set_claude_bridge(Some(ClaudeBridgeConfig {
            provider_label: "codex".to_string(),
            wire_protocol: ClaudeBridgeWireProtocol::OpenAiCodexResponses,
            upstream_domain: "chatgpt.com".to_string(),
            upstream_addr: "chatgpt.com:443".to_string(),
            use_tls: true,
            allow_local_upstream: false,
            base_path: "/backend-api/codex".to_string(),
            auth_scheme: ClaudeBridgeAuthScheme::Bearer,
            api_key: Some("expired-access-token".to_string()),
            model_override: Some("gpt-5.1-codex".to_string()),
            extra_headers: vec![("chatgpt-account-id".to_string(), "acct-old".to_string())],
            oauth_refresh: Some(ClaudeBridgeOAuthRefresh {
                token_url: claude_bridge::OPENAI_CODEX_OAUTH_TOKEN_URL.to_string(),
                client_id: claude_bridge::OPENAI_CODEX_OAUTH_CLIENT_ID.to_string(),
                refresh_token: "rt-old-1".to_string(),
                expires_at_ms: Some(1),
                persist_path: None,
                persist_format: None,
            }),
        }))
        .await;

        let agent = AgentIdentity::new("acme", "claude-code", "Engineer");
        gw.set_dlp_config_for_agent(
            &agent,
            DlpGatewayConfig {
                pseudonym_mode: PseudonymMode::Block,
                custom_patterns: vec![],
                budget: Some(BudgetPolicy {
                    max_tokens: Some(100_000),
                    max_cost_micro_usd: None,
                    max_requests: None,
                    max_identical_loop_streak: 4,
                }),
            },
            None,
            None,
        )
        .await;

        let (proxy_addr, proxy_handle) = gw
            .clone()
            .start_local_proxy_abortable("127.0.0.1:0", Some(agent.clone()))
            .await
            .unwrap();

        let anthropic_req = json!({
            "model": "claude-sonnet-4-6",
            "max_tokens": 1024,
            "stream": true,
            "system": "Use tools.",
            "tools": [
                {
                    "name": "proc_exec",
                    "description": "Run command",
                    "input_schema": {
                        "type": "object",
                        "properties": { "command": { "type": "string" } }
                    }
                }
            ],
            "messages": [
                { "role": "user", "content": "List files" }
            ]
        });
        let raw_body = anthropic_req.to_string();
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let wire_req = format!(
            "POST /__aegis/base/claude-bridge/v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer aos-claude-bridge-session\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{raw_body}",
            raw_body.len()
        );
        client.write_all(wire_req.as_bytes()).await.unwrap();
        let mut raw_resp = Vec::new();
        client.read_to_end(&mut raw_resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&raw_resp).to_string();

        assert!(resp_str.contains("200 OK"), "{resp_str}");
        assert!(resp_str.contains("event: message_start"), "{resp_str}");
        assert!(resp_str.contains("\"type\":\"text_delta\""), "{resp_str}");
        assert!(resp_str.contains("Running "), "{resp_str}");
        assert!(resp_str.contains("\"name\":\"proc_exec\""), "{resp_str}");
        assert!(resp_str.contains("\"type\":\"input_json_delta\""), "{resp_str}");
        assert!(resp_str.contains("\"stop_reason\":\"tool_use\""), "{resp_str}");
        assert!(resp_str.contains("event: message_stop"), "{resp_str}");

        {
            let auth_reqs = auth_captured.lock().unwrap();
            assert_eq!(auth_reqs.len(), 1);
            assert!(auth_reqs[0].starts_with("POST /oauth/token HTTP/1.1"), "{}", auth_reqs[0]);
            assert!(auth_reqs[0].contains("refresh_token=rt-old-1"), "{}", auth_reqs[0]);
        }
        {
            let codex_reqs = codex_captured.lock().unwrap();
            assert_eq!(codex_reqs.len(), 1);
            let req = &codex_reqs[0];
            assert!(
                req.starts_with("POST /backend-api/codex/responses HTTP/1.1"),
                "{req}"
            );
            assert!(
                req.contains(&format!("Authorization: Bearer {refreshed_jwt}"))
                    || req.contains(&format!("authorization: Bearer {refreshed_jwt}")),
                "missing refreshed token: {req}"
            );
            assert!(
                req.contains("originator: codex_cli_rs"),
                "missing originator header: {req}"
            );
            assert!(
                req.contains("chatgpt-account-id: acct-refreshed-99"),
                "missing updated chatgpt-account-id: {req}"
            );
            assert!(req.contains("\"store\":false"), "{req}");
            assert!(req.contains("\"instructions\":\"Use tools.\""), "{req}");
        }

        let snap = gw.usage_snapshot(&agent).await;
        assert_eq!(snap.input_tokens, 111);
        assert_eq!(snap.output_tokens, 29);

        proxy_handle.abort();
        auth_server.abort();
        codex_server.abort();
    }

    #[test]
    fn claude_bridge_parse_refresh_token_url_supports_ipv6() {
        let (dom, addr, tls, path) =
            AegisEgressGateway::parse_refresh_token_url("http://[::1]:8080/oauth/token").unwrap();
        assert_eq!(dom, "::1");
        assert_eq!(addr, "[::1]:8080");
        assert!(!tls);
        assert_eq!(path, "/oauth/token");

        let (dom2, addr2, tls2, path2) =
            AegisEgressGateway::parse_refresh_token_url("https://[2001:db8::1]/token").unwrap();
        assert_eq!(dom2, "2001:db8::1");
        assert_eq!(addr2, "[2001:db8::1]:443");
        assert!(tls2);
        assert_eq!(path2, "/token");
    }

    #[tokio::test]
    async fn claude_bridge_concurrent_oauth_refresh_is_singleflight() {
        let auth_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let auth_addr = auth_listener.local_addr().unwrap();
        let auth_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let auth_hits_clone = auth_hits.clone();

        let auth_server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = auth_listener.accept().await else {
                    break;
                };
                let hits = auth_hits_clone.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let _ = sock.read(&mut buf).await;
                    hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    tokio::time::sleep(std::time::Duration::from_millis(60)).await;
                    let body = json!({
                        "access_token": "fresh-singleflight-tok",
                        "refresh_token": "rt-2",
                        "expires_in": 3600
                    })
                    .to_string();
                    // Keep connection open briefly to also verify Content-Length bounded read stops immediately.
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.flush().await;
                    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                });
            }
        });

        let codex_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let codex_addr = codex_listener.local_addr().unwrap();
        let codex_server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = codex_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 16384];
                    let _ = sock.read(&mut buf).await;
                    let sse = concat!(
                        "data: {\"type\":\"response.created\",\"response\":{\"id\":\"r_sf\"}}\n\n",
                        "data: {\"type\":\"response.output_text.delta\",\"delta\":\"ok\"}\n\n",
                        "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"r_sf\",\"usage\":{\"input_tokens\":5,\"output_tokens\":1}}}\n\n"
                    );
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n{sse}"
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.flush().await;
                });
            }
        });

        let gw = Arc::new(AegisEgressGateway::new());
        gw.allow_domains("acme", vec!["chatgpt.com".to_string()])
            .await;
        gw.set_upstream_override("auth.openai.com", &auth_addr.to_string(), false)
            .await;
        gw.set_upstream_override("chatgpt.com", &codex_addr.to_string(), false)
            .await;
        gw.set_claude_bridge(Some(ClaudeBridgeConfig {
            provider_label: "codex".to_string(),
            wire_protocol: ClaudeBridgeWireProtocol::OpenAiCodexResponses,
            upstream_domain: "chatgpt.com".to_string(),
            upstream_addr: "chatgpt.com:443".to_string(),
            use_tls: true,
            allow_local_upstream: false,
            base_path: "/backend-api/codex".to_string(),
            auth_scheme: ClaudeBridgeAuthScheme::Bearer,
            api_key: Some("expired-tok".to_string()),
            model_override: Some("gpt-5.1-codex".to_string()),
            extra_headers: vec![],
            oauth_refresh: Some(ClaudeBridgeOAuthRefresh {
                token_url: claude_bridge::OPENAI_CODEX_OAUTH_TOKEN_URL.to_string(),
                client_id: claude_bridge::OPENAI_CODEX_OAUTH_CLIENT_ID.to_string(),
                refresh_token: "rt-1".to_string(),
                expires_at_ms: Some(1),
                persist_path: None,
                persist_format: None,
            }),
        }))
        .await;

        let agent = AgentIdentity::new("acme", "claude-code", "Engineer");
        let (proxy_addr, proxy_handle) = gw
            .clone()
            .start_local_proxy_abortable("127.0.0.1:0", Some(agent))
            .await
            .unwrap();

        let send_one = || async {
            let body = json!({
                "model": "claude-sonnet-4-6",
                "max_tokens": 64,
                "stream": false,
                "messages": [{ "role": "user", "content": "hi" }]
            })
            .to_string();
            let mut client = TcpStream::connect(proxy_addr).await.unwrap();
            let req = format!(
                "POST /__aegis/base/claude-bridge/v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer aos-dummy\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            client.write_all(req.as_bytes()).await.unwrap();
            let mut raw = Vec::new();
            client.read_to_end(&mut raw).await.unwrap();
            String::from_utf8_lossy(&raw).to_string()
        };

        let (r1, r2) = tokio::join!(send_one(), send_one());
        assert!(r1.contains("200 OK") && r1.contains("\"ok\""), "{r1}");
        assert!(r2.contains("200 OK") && r2.contains("\"ok\""), "{r2}");
        assert_eq!(
            auth_hits.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "concurrent OAuth refresh should hit /oauth/token only once"
        );

        proxy_handle.abort();
        auth_server.abort();
        codex_server.abort();
    }

    #[tokio::test]
    async fn claude_bridge_codex_non_streaming_response_failed_returns_502_error_json() {
        let codex_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let codex_addr = codex_listener.local_addr().unwrap();
        let codex_server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = codex_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 16384];
                    let _ = sock.read(&mut buf).await;
                    let sse = "data: {\"type\":\"response.failed\",\"response\":{\"error\":{\"message\":\"codex rate limited\"}}}\n\n";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n{sse}"
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.flush().await;
                });
            }
        });

        let gw = Arc::new(AegisEgressGateway::new());
        gw.allow_domains("acme", vec!["chatgpt.com".to_string()])
            .await;
        gw.set_upstream_override("chatgpt.com", &codex_addr.to_string(), false)
            .await;
        gw.set_claude_bridge(Some(ClaudeBridgeConfig {
            provider_label: "codex".to_string(),
            wire_protocol: ClaudeBridgeWireProtocol::OpenAiCodexResponses,
            upstream_domain: "chatgpt.com".to_string(),
            upstream_addr: "chatgpt.com:443".to_string(),
            use_tls: true,
            allow_local_upstream: false,
            base_path: "/backend-api/codex".to_string(),
            auth_scheme: ClaudeBridgeAuthScheme::Bearer,
            api_key: Some("tok-1".to_string()),
            model_override: Some("gpt-5.1-codex".to_string()),
            extra_headers: vec![],
            oauth_refresh: None,
        }))
        .await;

        let agent = AgentIdentity::new("acme", "claude-code", "Engineer");
        let (proxy_addr, proxy_handle) = gw
            .clone()
            .start_local_proxy_abortable("127.0.0.1:0", Some(agent))
            .await
            .unwrap();

        let body = json!({
            "model": "claude-sonnet-4-6",
            "max_tokens": 64,
            "stream": false,
            "messages": [{ "role": "user", "content": "hi" }]
        })
        .to_string();
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!(
            "POST /__aegis/base/claude-bridge/v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer aos-dummy\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        client.read_to_end(&mut raw).await.unwrap();
        let resp_str = String::from_utf8_lossy(&raw).to_string();

        assert!(resp_str.contains("HTTP/1.1 502 Bad Gateway"), "{resp_str}");
        assert!(resp_str.contains("\"type\":\"error\""), "{resp_str}");
        assert!(resp_str.contains("codex rate limited"), "{resp_str}");

        proxy_handle.abort();
        codex_server.abort();
    }

    #[tokio::test]
    async fn rfc9112_smuggling_and_header_limits_return_400() {
        let gw = Arc::new(AegisEgressGateway::new());
        let agent = AgentIdentity::new("acme", "rfc9112-tester", "Engineer");
        gw.allow_domains("acme", vec!["example.com".to_string()]).await;
        let (proxy_addr, handle) = gw
            .clone()
            .start_local_proxy_abortable("127.0.0.1:0", Some(agent))
            .await
            .unwrap();

        let send_raw = |raw: Vec<u8>| async move {
            let mut client = TcpStream::connect(proxy_addr).await.unwrap();
            let _ = client.write_all(&raw).await;
            let mut resp = Vec::new();
            let _ = client.read_to_end(&mut resp).await;
            String::from_utf8_lossy(&resp).to_string()
        };

        // 1. Trailing whitespace before colon (`Header : val`)
        let r1 = send_raw(
            b"GET http://example.com/a HTTP/1.1\r\nHost: example.com\r\nX-Bad : val\r\n\r\n"
                .to_vec(),
        )
        .await;
        assert!(r1.starts_with("HTTP/1.1 400 Bad Request"), "{r1}");

        // 2. Duplicate Host header
        let r2 = send_raw(
            b"GET http://example.com/a HTTP/1.1\r\nHost: example.com\r\nHost: evil.com\r\n\r\n"
                .to_vec(),
        )
        .await;
        assert!(r2.starts_with("HTTP/1.1 400 Bad Request"), "{r2}");

        // 3. Unsupported Transfer-Encoding (`gzip` and `gzip, chunked`)
        let r3 = send_raw(
            b"POST http://example.com/a HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: gzip\r\n\r\n"
                .to_vec(),
        )
        .await;
        assert!(r3.starts_with("HTTP/1.1 400 Bad Request"), "{r3}");

        let r3b = send_raw(
            b"POST http://example.com/a HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n"
                .to_vec(),
        )
        .await;
        assert!(r3b.starts_with("HTTP/1.1 400 Bad Request"), "{r3b}");

        // 4. Non-empty line missing `:` and whitespace-only non-empty line
        let r4 = send_raw(
            b"GET http://example.com/a HTTP/1.1\r\nHost: example.com\r\nNoColonHere\r\n\r\n"
                .to_vec(),
        )
        .await;
        assert!(r4.starts_with("HTTP/1.1 400 Bad Request"), "{r4}");

        let r4b = send_raw(
            b"GET http://example.com/a HTTP/1.1\r\nHost: example.com\r\n   \r\n\r\n".to_vec(),
        )
        .await;
        assert!(r4b.starts_with("HTTP/1.1 400 Bad Request"), "{r4b}");

        // 5. Invalid request line (missing version / unsupported HTTP/2.0)
        let r5 = send_raw(b"GET http://example.com/a\r\nHost: example.com\r\n\r\n".to_vec()).await;
        assert!(r5.starts_with("HTTP/1.1 400 Bad Request"), "{r5}");
        let r5b = send_raw(
            b"GET http://example.com/a HTTP/2.0\r\nHost: example.com\r\n\r\n".to_vec(),
        )
        .await;
        assert!(r5b.starts_with("HTTP/1.1 400 Bad Request"), "{r5b}");

        // 6. >128 headers
        let mut many = String::from("GET http://example.com/a HTTP/1.1\r\nHost: example.com\r\n");
        for i in 0..MAX_PROXY_HEADERS {
            many.push_str(&format!("X-H{i}: v\r\n"));
        }
        many.push_str("\r\n");
        let r6 = send_raw(many.into_bytes()).await;
        assert!(r6.starts_with("HTTP/1.1 400 Bad Request"), "{r6}");

        // 7. Oversized header block (>64 KiB across multiple lines)
        let mut big = String::from("GET http://example.com/a HTTP/1.1\r\nHost: example.com\r\n");
        let val = "a".repeat(2048);
        for i in 0..40 {
            big.push_str(&format!("X-Big-{i}: {val}\r\n"));
        }
        big.push_str("\r\n");
        let r7 = send_raw(big.into_bytes()).await;
        assert!(r7.starts_with("HTTP/1.1 400 Bad Request"), "{r7}");

        handle.abort();
    }

    #[tokio::test]
    async fn post_request_not_retried_on_second_ip_when_first_hangs_after_receiving_body() {
        let up1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up1_addr = up1.local_addr().unwrap();
        let up2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up2_addr = up2.local_addr().unwrap();

        let up1_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let up2_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let up1_hits_bg = up1_hits.clone();
        let up2_hits_bg = up2_hits.clone();

        let up1_srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = up1.accept().await else {
                    break;
                };
                let hits = up1_hits_bg.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    // Hang without sending response headers/body.
                    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                });
            }
        });
        let up2_srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = up2.accept().await else {
                    break;
                };
                up2_hits_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                    .await;
            }
        });

        let gw = Arc::new(AegisEgressGateway::new());
        gw.set_test_idle_read_timeout(std::time::Duration::from_millis(120));
        gw.allow_domains("acme", vec!["api.anthropic.com".to_string()])
            .await;
        gw.set_upstream_override(
            "api.anthropic.com",
            &format!("{up1_addr},{up2_addr}"),
            false,
        )
        .await;

        let agent_rev = AgentIdentity::new("acme", "rev-no-retry", "Engineer");
        let agent_l7 = AgentIdentity::new("acme", "l7-no-retry", "Engineer");
        gw.set_dlp_config_for_agent(
            &agent_l7,
            DlpGatewayConfig {
                pseudonym_mode: PseudonymMode::Pseudonymize,
                custom_patterns: Vec::new(),
                budget: None,
            },
            None,
            None,
        )
        .await;

        // 1. Reverse proxy path (forward_reverse_proxy)
        let (p1, h1) = gw
            .clone()
            .start_local_proxy_abortable("127.0.0.1:0", Some(agent_rev))
            .await
            .unwrap();
        let body = r#"{"messages":[{"role":"user","content":"contact alice@secret-corp.com"}]}"#;
        let req = format!(
            "POST /__aegis/base/anthropic/v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let mut c1 = TcpStream::connect(p1).await.unwrap();
        c1.write_all(req.as_bytes()).await.unwrap();
        let mut r1 = Vec::new();
        c1.read_to_end(&mut r1).await.unwrap();
        let s1 = String::from_utf8_lossy(&r1);
        assert!(s1.starts_with("HTTP/1.1 502 Bad Gateway"), "{s1}");
        assert_eq!(up1_hits.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(
            up2_hits.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "POST must not be retried on second IP after body was written"
        );
        h1.abort();

        // 2. L7 model proxy path (forward_l7_model_proxy)
        let (p2, h2) = gw
            .clone()
            .start_local_proxy_abortable("127.0.0.1:0", Some(agent_l7))
            .await
            .unwrap();
        let mut c2 = TcpStream::connect(p2).await.unwrap();
        c2.write_all(req.as_bytes()).await.unwrap();
        let mut r2 = Vec::new();
        c2.read_to_end(&mut r2).await.unwrap();
        let s2 = String::from_utf8_lossy(&r2);
        assert!(s2.starts_with("HTTP/1.1 502 Bad Gateway"), "{s2}");
        assert_eq!(up1_hits.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!(
            up2_hits.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "L7 POST must not be retried on second IP after body was written"
        );
        h2.abort();
        up1_srv.abort();
        up2_srv.abort();
    }

    #[tokio::test]
    async fn l7_model_proxy_returns_502_on_oversized_headers_and_bad_chunked_body() {
        let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_listener.local_addr().unwrap();
        let up_srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = up_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.contains("/oversized-hdr") {
                        let mut resp = String::from("HTTP/1.1 200 OK\r\n");
                        let val = "x".repeat(1024);
                        for i in 0..80 {
                            resp.push_str(&format!("X-Big-{i}: {val}\r\n"));
                        }
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else {
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhelloXX",
                            )
                            .await;
                    }
                    let _ = sock.flush().await;
                });
            }
        });

        let gw = Arc::new(AegisEgressGateway::new());
        gw.allow_domains("acme", vec!["api.anthropic.com".to_string()])
            .await;
        gw.set_upstream_override("api.anthropic.com", &up_addr.to_string(), false)
            .await;
        let agent = AgentIdentity::new("acme", "l7-hdr-test", "Engineer");
        gw.set_dlp_config_for_agent(
            &agent,
            DlpGatewayConfig {
                pseudonym_mode: PseudonymMode::Pseudonymize,
                custom_patterns: Vec::new(),
                budget: None,
            },
            None,
            None,
        )
        .await;

        let (proxy_addr, handle) = gw
            .clone()
            .start_local_proxy_abortable("127.0.0.1:0", Some(agent))
            .await
            .unwrap();

        let body = r#"{"messages":[{"role":"user","content":"contact alice@secret-corp.com"}]}"#;
        let mut c1 = TcpStream::connect(proxy_addr).await.unwrap();
        let req1 = format!(
            "POST /__aegis/base/anthropic/oversized-hdr HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        c1.write_all(req1.as_bytes()).await.unwrap();
        let mut r1 = Vec::new();
        c1.read_to_end(&mut r1).await.unwrap();
        let s1 = String::from_utf8_lossy(&r1);
        assert!(s1.starts_with("HTTP/1.1 502 Bad Gateway"), "{s1}");
        assert!(s1.contains("64 KiB"), "{s1}");

        let mut c2 = TcpStream::connect(proxy_addr).await.unwrap();
        let req2 = format!(
            "POST /__aegis/base/anthropic/bad-chunk HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        c2.write_all(req2.as_bytes()).await.unwrap();
        let mut r2 = Vec::new();
        c2.read_to_end(&mut r2).await.unwrap();
        let s2 = String::from_utf8_lossy(&r2);
        assert!(s2.starts_with("HTTP/1.1 502 Bad Gateway"), "{s2}");

        handle.abort();
        up_srv.abort();
    }
}
