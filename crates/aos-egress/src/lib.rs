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

mod http_proto;
mod proxy_server;
mod upstream_client;
mod vault;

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
pub use vault::{EgressVerdict, OutboundRequestSpec, SecretScopeRule, SecretVaultEntry};

use aos_core::AgentIdentity;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::RwLock;
use tokio_rustls::rustls::ClientConfig;

use http_proto::MAX_INFLIGHT_PROXY_BODY_BYTES;
use upstream_client::UPSTREAM_IDLE_READ_TIMEOUT;
use vault::SanitizedToolHistoryBody;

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

mod dlp;
pub use dlp::{
    detect_dlp_patterns, is_forbidden_outbound_ip, redact_dlp_secrets,
    registry_domains_for_ecosystem,
};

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
            tls_config: upstream_client::make_tls_client_config(),
        }
    }

    pub(crate) fn upstream_idle_read_timeout(&self) -> std::time::Duration {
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

    pub(crate) async fn emit_guard_event(&self, event: EgressGuardEvent) {
        let sink = self.event_sink.read().await.clone();
        if let Some(cb) = sink {
            cb(event);
        }
    }

    pub(crate) async fn resolve_agent_stage1_handles(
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

    /// Removes all in-memory per-org allowlists, vault entries, scopes, DLP configs, pseudonym
    /// tables, and circuit breakers for `org_id` so deleting and re-creating an org never
    /// inherits stale state.
    pub async fn purge_org(&self, org_id: &str) {
        self.org_allowed_domains.write().await.remove(org_id);
        let vault_prefix = format!("{org_id}::");
        self.vault
            .write()
            .await
            .retain(|k, e| e.org_id != org_id && !k.starts_with(&vault_prefix));
        self.scopes
            .write()
            .await
            .retain(|k, _| !k.starts_with(&vault_prefix));
        let fqn_prefix = format!("org:{org_id}/");
        self.dlp_configs
            .write()
            .await
            .retain(|k, _| !k.starts_with(&fqn_prefix));
        self.pseudonym_tables
            .write()
            .await
            .retain(|k, _| !k.starts_with(&fqn_prefix));
        self.breakers
            .write()
            .await
            .retain(|k, _| !k.starts_with(&fqn_prefix));
    }

    pub async fn register_secret(&self, entry: SecretVaultEntry) {
        vault::register_secret_entry(&self.vault, entry).await;
    }

    pub async fn register_scoped_secret(
        &self,
        entry: SecretVaultEntry,
        allowed_methods: Vec<String>,
        allowed_path_prefixes: Vec<String>,
    ) {
        vault::register_scoped_secret_entry(
            &self.vault,
            &self.scopes,
            entry,
            allowed_methods,
            allowed_path_prefixes,
        )
        .await;
    }

    pub async fn list_redacted_secrets(&self, org_id: &str) -> Vec<serde_json::Value> {
        vault::list_redacted_secrets_for_org(&self.vault, &self.scopes, org_id).await
    }

    /// Normalizes an HTTP request target (`origin-form` `/repos/acme/pulls` or proxy `absolute-form`
    /// `http://api.github.com/repos/acme/pulls?page=1`) into a canonical URL path starting with `/`,
    /// resolving `.` and `..` traversal segments (including percent-encoded `%2e` / `%2f`).
    pub fn normalize_request_path(raw_target: &str) -> String {
        http_proto::normalize_request_path(raw_target)
    }

    pub(crate) fn path_matches_prefix(normalized_path: &str, prefix: &str) -> bool {
        http_proto::path_matches_prefix(normalized_path, prefix)
    }

    /// Scans outbound URL query strings and HTTP request bodies for credential exfiltration.
    pub fn inspect_payload_dlp(
        text: &str,
        entries: &[(&String, &SecretVaultEntry)],
        org_id: &str,
    ) -> Option<String> {
        vault::inspect_payload_dlp(text, entries, org_id)
    }

    pub(crate) async fn maybe_sanitize_llm_tool_history_body(
        &self,
        org_id: &str,
        req_body: &[u8],
    ) -> Option<SanitizedToolHistoryBody> {
        vault::maybe_sanitize_llm_tool_history(&self.vault, org_id, req_body).await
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
        vault::inspect_and_inject_request(
            &self.vault,
            &self.scopes,
            &self.org_allowed_domains,
            identity,
            req,
            body,
        )
        .await
    }

    #[cfg(test)]
    fn base_url_route(raw_target: &str) -> Option<(&'static str, String)> {
        proxy_server::base_url_route(raw_target)
    }

    #[cfg(test)]
    fn local_mcp_broker_route(raw_target: &str) -> Option<String> {
        proxy_server::local_mcp_broker_route(raw_target)
    }

    #[cfg(test)]
    fn parse_refresh_token_url(raw_url: &str) -> anyhow::Result<(String, String, bool, String)> {
        proxy_server::parse_refresh_token_url(raw_url)
    }

    /// Starts a lightweight local HTTP Egress Proxy listener (`127.0.0.1:port`) that inspects
    /// outbound requests from Agent sandboxes, enforces domain allowlists, and injects boundary secrets.
    pub async fn start_local_proxy(
        self: Arc<Self>,
        bind_addr: &str,
    ) -> anyhow::Result<SocketAddr> {
        self.start_local_proxy_with_bound_identity(bind_addr, None)
            .await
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

    /// Variant of [`Self::start_local_proxy_with_bound_identity`] that also returns the background
    /// accept-loop task handle so short-lived package-install sandboxes can abort it on teardown.
    pub async fn start_local_proxy_abortable(
        self: Arc<Self>,
        bind_addr: &str,
        pinned_identity: Option<AgentIdentity>,
    ) -> anyhow::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
        proxy_server::start_local_proxy_abortable_impl(self, bind_addr, pinned_identity).await
    }
}

#[cfg(test)]
mod tests;
