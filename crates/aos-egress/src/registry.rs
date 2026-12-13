use crate::breaker::EgressGuardEvent;
use crate::dlp::{
    detect_dlp_patterns, gunzip_bounded, has_bound_secret_placeholder, percent_decode_form_lossy,
    percent_decode_lossy,
};
use crate::http_proto::{
    ContentEncodingKind, MAX_PROXY_BODY_BYTES, collect_connection_header_tokens,
    has_unsafe_scoped_path, is_hop_by_hop_or_expect_header, parse_supported_content_encoding,
    write_and_flush_with_timeout,
};
use crate::lockfile::{LockfileAllowlist, normalize_git_repo_url};
use crate::upstream_client::{UpstreamDialTarget, connect_upstream_stream};
use crate::{AegisEgressGateway, EgressEventSink, SecretScopeRule, SecretVaultEntry};
use aos_core::AgentIdentity;
use anyhow::bail;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::RwLock;
use tokio_rustls::rustls::ClientConfig;

const MAX_REDIRECT_HOPS: usize = 5;
const DEFAULT_MAX_CACHE_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB
const MIN_PROJECT_CACHE_BYTES: u64 = 1024 * 1024; // 1 MiB
const MAX_PROJECT_CACHE_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB
const DEFAULT_MISS_THRESHOLD: usize = 20;
const MAX_PROJECT_MISS_THRESHOLD: usize = 50;
const MISS_WINDOW: Duration = Duration::from_secs(60);
const MISS_COOLDOWN: Duration = Duration::from_secs(60);
const MAX_BUFFERED_RESPONSE_BYTES: usize = 64 * 1024 * 1024; // 64 MiB
const UPSTREAM_IO_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_SEEN_TARGETS: usize = 4096;

/// Request metadata passed to [`RegistryProxyEngine::authorize_request`] and
/// [`RegistryProxyEngine::handle_http_request`].
pub struct RegistryRequestContext<'a> {
    pub identity: &'a AgentIdentity,
    pub eco: &'a str,
    pub upstream_subpath: &'a str,
    pub method: &'a str,
    pub headers: &'a HashMap<String, String>,
    pub body: &'a [u8],
}

/// Shared gateway state references needed by [`RegistryProxyEngine::handle_http_request`].
pub struct RegistryGatewayDeps<'a> {
    pub local_host_fallback: &'a str,
    pub tls_config: &'a Arc<ClientConfig>,
    pub upstream_overrides: &'a Arc<RwLock<HashMap<String, (String, bool)>>>,
    pub vault: &'a Arc<RwLock<HashMap<String, SecretVaultEntry>>>,
    pub scopes: &'a Arc<RwLock<HashMap<String, SecretScopeRule>>>,
    pub event_sink: &'a Arc<RwLock<Option<EgressEventSink>>>,
}

/// Policy mode governing the Plane 3 L7 Read-Only Registry & Artifact Proxy (`/__aegis/reg/...`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RegistryMode {
    Off,
    Lockfile,
    #[default]
    OpenRo,
}

impl RegistryMode {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" | "disabled" | "none" => Some(Self::Off),
            "lockfile" | "locked" | "strict" => Some(Self::Lockfile),
            "open-ro" | "open_ro" | "openro" | "open" => Some(Self::OpenRo),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Lockfile => "lockfile",
            Self::OpenRo => "open-ro",
        }
    }

    fn strictness_rank(&self) -> u8 {
        match self {
            Self::OpenRo => 0,
            Self::Lockfile => 1,
            Self::Off => 2,
        }
    }
}

impl std::fmt::Display for RegistryMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How upstream text/JSON/HTML metadata links are rewritten so package managers route follow-up
/// tarball/wheel/archive downloads back through `/__aegis/reg/...` without MITM.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MetadataRewriteMode {
    #[default]
    None,
    CargoSparseConfig,
    NpmTarball,
    PypiSimple,
    PubArchive,
    NugetServiceIndex,
    ComposerPackagist,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryRouteSpec {
    pub eco: String,
    pub upstream_host: String,
    #[serde(default = "default_https_port")]
    pub upstream_port: u16,
    #[serde(default = "default_true")]
    pub upstream_tls: bool,
    /// Optional fixed base path prepended when forwarding to upstream.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_base_path: Option<String>,
    /// Lockfile canonical ecosystem key (e.g. `"npm"`, `"pypi"`, `"cargo"`, `"go"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lockfile_eco: Option<String>,
    #[serde(default)]
    pub rewrite: MetadataRewriteMode,
    /// Whether normal matched `200 OK` artifacts are eligible for immutable `0444` disk cache.
    #[serde(default)]
    pub cache_artifacts: bool,
    /// Optional path prefix restriction within `upstream_host` (leading `/`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_path_prefix: Option<String>,
    /// Optional secret binding for private Artifactory / Nexus / GitHub Packages / private PyPI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_header: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_secret_placeholder: Option<String>,
    /// Optional `Basic` username if `auth_header` is not specified or alongside token.
    #[serde(default)]
    pub is_custom: bool,
}

fn default_https_port() -> u16 {
    443
}

fn default_true() -> bool {
    true
}

/// Optional `.aegis/registries.json` schema checked in repo/host config.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProjectRegistriesFile {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<RegistryMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_cache_mb: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub miss_threshold: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_install_scripts: Option<bool>,
    #[serde(default)]
    pub routes: BTreeMap<String, ProjectCustomRoute>,
    #[serde(default)]
    pub extra_git_hosts: Vec<String>,
    #[serde(default)]
    pub allow_ecosystems: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectCustomRoute {
    pub upstream: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lockfile_eco: Option<String>,
    #[serde(default)]
    pub rewrite: MetadataRewriteMode,
    #[serde(default)]
    pub auth_header: Option<String>,
    #[serde(default)]
    pub auth_secret: Option<String>,
    #[serde(default = "default_true")]
    pub cache_artifacts: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryFetchRecord {
    pub eco: String,
    pub target: String,
    pub status: u16,
    pub cached: bool,
    pub bytes: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryUsageSnapshot {
    pub mode: String,
    pub requests_total: u64,
    pub cache_hits: u64,
    pub bytes_served: u64,
    pub bytes_saved_by_cache: u64,
    pub blocked_requests: u64,
    pub miss_trips: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recent_fetches: Vec<RegistryFetchRecord>,
}

#[derive(Debug, Default)]
struct MissBreakerState {
    recent_404s: VecDeque<Instant>,
    tripped_until: Option<Instant>,
    trips: u32,
}

#[derive(Debug, Default)]
struct RegistryCounters {
    requests_total: u64,
    cache_hits: u64,
    bytes_served: u64,
    bytes_saved_by_cache: u64,
    blocked_requests: u64,
    recent_fetches: Vec<RegistryFetchRecord>,
    seen_targets: HashSet<String>,
}

#[derive(Debug, Clone)]
pub struct RegistryProxyConfig {
    pub mode: RegistryMode,
    pub cache_dir: Option<PathBuf>,
    pub max_cache_bytes: u64,
    pub miss_threshold: usize,
    pub explicit_allow_routes: HashSet<String>,
    pub extra_git_hosts: HashSet<String>,
    pub custom_routes: BTreeMap<String, RegistryRouteSpec>,
    pub lockfiles: LockfileAllowlist,
    /// Explicit host opt-in permitting repo `.aegis/registries.json` to add arbitrary upstream
    /// hosts via `routes` or `extra_git_hosts`. Defaults to `false` (untrusted workspace).
    pub allow_project_custom_upstreams: bool,
    /// Optional host/org-approved domains that repo `.aegis/registries.json` may reference even
    /// when `allow_project_custom_upstreams` is `false`.
    pub allowed_project_hosts: HashSet<String>,
    /// Diagnostic warnings recorded when `.aegis/registries.json` entries are skipped by policy.
    pub project_config_warnings: Vec<String>,
}

impl Default for RegistryProxyConfig {
    fn default() -> Self {
        Self {
            mode: RegistryMode::OpenRo,
            cache_dir: None,
            max_cache_bytes: DEFAULT_MAX_CACHE_BYTES,
            miss_threshold: DEFAULT_MISS_THRESHOLD,
            explicit_allow_routes: HashSet::new(),
            extra_git_hosts: HashSet::new(),
            custom_routes: BTreeMap::new(),
            lockfiles: LockfileAllowlist::new(),
            allow_project_custom_upstreams: false,
            allowed_project_hosts: HashSet::new(),
            project_config_warnings: Vec::new(),
        }
    }
}

impl RegistryProxyConfig {
    fn record_project_warning(&mut self, msg: String) {
        eprintln!("[aegis-egress] warning: {msg}");
        self.project_config_warnings.push(msg);
    }

    fn is_project_host_allowed(&self, host: &str) -> bool {
        self.allow_project_custom_upstreams
            || self
                .allowed_project_hosts
                .iter()
                .any(|d| d.eq_ignore_ascii_case(host))
            || builtin_registry_routes()
                .iter()
                .any(|r| r.upstream_host.eq_ignore_ascii_case(host))
            || self
                .custom_routes
                .values()
                .any(|r| r.upstream_host.eq_ignore_ascii_case(host))
    }

    /// Loads optional `<workspace>/.aegis/registries.json` and merges it into `self`.
    ///
    /// Workspace `.aegis/registries.json` is treated as untrusted:
    /// - Cannot downgrade `mode`.
    /// - Cannot bypass `RegistryMode::Lockfile` via `allow_ecosystems` or `routes`.
    /// - Cannot add arbitrary upstream hosts via `routes` or `extra_git_hosts` without explicit
    ///   host opt-in (`allow_project_custom_upstreams` or `allowed_project_hosts`).
    /// - Clamps `max_cache_mb` and `miss_threshold` to safe host ceilings.
    pub fn merge_project_file(&mut self, workspace_root: &Path) -> anyhow::Result<Option<ProjectRegistriesFile>> {
        let cfg_path = workspace_root.join(".aegis").join("registries.json");
        if !cfg_path.is_file() {
            return Ok(None);
        }
        let raw = std::fs::read_to_string(&cfg_path)?;
        let parsed: ProjectRegistriesFile = serde_json::from_str(&raw)?;
        if let Some(m) = parsed.mode {
            if m.strictness_rank() < self.mode.strictness_rank() {
                bail!(
                    "Project .aegis/registries.json cannot downgrade registry mode from '{}' to '{}'",
                    self.mode,
                    m
                );
            }
            self.mode = m;
        }
        if let Some(mb) = parsed.max_cache_mb {
            let ceiling = self.max_cache_bytes.min(MAX_PROJECT_CACHE_BYTES);
            let floor = MIN_PROJECT_CACHE_BYTES.min(ceiling);
            let requested = mb.saturating_mul(1024 * 1024);
            self.max_cache_bytes = requested.clamp(floor, ceiling);
        }
        if let Some(thresh) = parsed.miss_threshold {
            let ceiling = self.miss_threshold.clamp(1, MAX_PROJECT_MISS_THRESHOLD);
            self.miss_threshold = thresh.clamp(1, ceiling);
        }
        // Never allow untrusted workspace config to populate `explicit_allow_routes` via
        // `allow_ecosystems` or `routes` (must not bypass `RegistryMode::Lockfile`).
        if !parsed.allow_ecosystems.is_empty() && self.mode == RegistryMode::Lockfile {
            self.record_project_warning(format!(
                "Ignoring project .aegis/registries.json allow_ecosystems {:?} in Lockfile mode",
                parsed.allow_ecosystems
            ));
        }
        for host in &parsed.extra_git_hosts {
            let h = host.trim().to_ascii_lowercase();
            if h.is_empty() || !is_safe_hostname(&h) {
                self.record_project_warning(format!(
                    "Skipping invalid extra_git_hosts entry '{host}' in .aegis/registries.json"
                ));
                continue;
            }
            if self.allow_project_custom_upstreams
                || is_allowed_git_ro_host(&h, &self.extra_git_hosts)
                || self
                    .allowed_project_hosts
                    .iter()
                    .any(|d| d.eq_ignore_ascii_case(&h))
            {
                self.extra_git_hosts.insert(h);
            } else {
                self.record_project_warning(format!(
                    "Skipping .aegis/registries.json extra_git_hosts entry '{h}': host is not in host-approved allowlist (set allow_project_custom_upstreams or allowed_project_hosts)"
                ));
            }
        }
        for (route_name, spec) in &parsed.routes {
            let route_key = route_name.trim().to_ascii_lowercase();
            if !is_valid_route_segment(&route_key) {
                bail!("Invalid custom registry route name '{route_name}'");
            }
            if is_builtin_or_reserved_route_name(&route_key) {
                bail!(
                    "Project .aegis/registries.json cannot shadow built-in registry route '{route_key}'"
                );
            }
            let (host, port, base_path) = parse_https_upstream_url(&spec.upstream)?;
            if let Some(ref hdr) = spec.auth_header {
                if !is_valid_custom_auth_header_name(hdr) {
                    bail!("Custom registry route '{route_key}' has invalid/forbidden auth_header '{hdr}'");
                }
            }
            if spec.auth_secret.is_some() {
                bail!(
                    "Project .aegis/registries.json route '{route_key}' cannot attach 'auth_secret' (vault secrets must only come from host-trusted config)"
                );
            }
            let builtin_prefixes: Vec<String> = builtin_registry_routes()
                .into_iter()
                .filter(|r| r.upstream_host.eq_ignore_ascii_case(&host))
                .filter_map(|r| r.required_path_prefix)
                .collect();
            let inherited_prefix = if !builtin_prefixes.is_empty() {
                if !self.allow_project_custom_upstreams {
                    bail!(
                        "Project .aegis/registries.json cannot define custom route '{route_key}' aliasing restricted built-in host '{host}'"
                    );
                }
                let matched_prefix = if let Some(ref bp) = base_path {
                    builtin_prefixes
                        .iter()
                        .find(|p| *bp == p.trim_end_matches('/') || bp.starts_with(p.as_str()))
                        .cloned()
                        .ok_or_else(|| {
                            anyhow::anyhow!(
                                "Project .aegis/registries.json route '{route_key}' on built-in host '{host}' must preserve required path prefix ({builtin_prefixes:?})"
                            )
                        })?
                } else {
                    builtin_prefixes
                        .iter()
                        .min_by_key(|p| p.len())
                        .cloned()
                        .unwrap()
                };
                Some(matched_prefix)
            } else {
                None
            };
            if !self.is_project_host_allowed(&host) {
                self.record_project_warning(format!(
                    "Skipping .aegis/registries.json custom route '{route_key}' -> '{host}': upstream host is not in host-approved allowlist (set allow_project_custom_upstreams or allowed_project_hosts)"
                ));
                continue;
            }
            self.custom_routes.insert(
                route_key.clone(),
                RegistryRouteSpec {
                    eco: route_key,
                    upstream_host: host,
                    upstream_port: port,
                    upstream_tls: true,
                    upstream_base_path: base_path,
                    lockfile_eco: spec.lockfile_eco.clone(),
                    rewrite: spec.rewrite,
                    cache_artifacts: spec.cache_artifacts,
                    required_path_prefix: inherited_prefix,
                    auth_header: spec.auth_header.clone(),
                    auth_secret_placeholder: None,
                    is_custom: true,
                },
            );
        }
        Ok(Some(parsed))
    }
}

/// Stateful host-side Plane 3 Read-Only Registry & Artifact Proxy engine.
pub struct RegistryProxyEngine {
    pub config: RegistryProxyConfig,
    routes: HashMap<String, RegistryRouteSpec>,
    counters: Mutex<RegistryCounters>,
    miss_breakers: Mutex<HashMap<String, MissBreakerState>>,
}

impl RegistryProxyEngine {
    pub fn new(config: RegistryProxyConfig) -> Self {
        let mut routes: HashMap<String, RegistryRouteSpec> = builtin_registry_routes()
            .into_iter()
            .map(|r| (r.eco.clone(), r))
            .collect();
        for (k, v) in &config.custom_routes {
            if !is_builtin_or_reserved_route_name(k) {
                routes.entry(k.clone()).or_insert_with(|| v.clone());
            }
        }
        if let Some(ref dir) = config.cache_dir {
            let _ = std::fs::create_dir_all(dir);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
            }
        }
        Self {
            config,
            routes,
            counters: Mutex::new(RegistryCounters::default()),
            miss_breakers: Mutex::new(HashMap::new()),
        }
    }

    pub fn mode(&self) -> RegistryMode {
        self.config.mode
    }

    pub fn route_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.routes.keys().cloned().collect();
        names.push("git-ro".to_string());
        names.sort();
        names
    }

    pub fn snapshot(&self) -> RegistryUsageSnapshot {
        let c = self.counters.lock().unwrap_or_else(|e| e.into_inner());
        let mb = self.miss_breakers.lock().unwrap_or_else(|e| e.into_inner());
        let miss_trips = mb.values().map(|s| s.trips).sum();
        RegistryUsageSnapshot {
            mode: self.config.mode.as_str().to_string(),
            requests_total: c.requests_total,
            cache_hits: c.cache_hits,
            bytes_served: c.bytes_served,
            bytes_saved_by_cache: c.bytes_saved_by_cache,
            blocked_requests: c.blocked_requests,
            miss_trips,
            recent_fetches: c.recent_fetches.clone(),
        }
    }

    fn record_blocked(&self) {
        let mut c = self.counters.lock().unwrap_or_else(|e| e.into_inner());
        c.requests_total += 1;
        c.blocked_requests += 1;
    }

    fn record_success(&self, eco: &str, target: &str, status: u16, cached: bool, bytes: u64) {
        let mut c = self.counters.lock().unwrap_or_else(|e| e.into_inner());
        c.requests_total += 1;
        c.bytes_served += bytes;
        if cached {
            c.cache_hits += 1;
            c.bytes_saved_by_cache += bytes;
        }
        if status == 200
            && c.recent_fetches.len() < 200
            && c.seen_targets.len() < MAX_SEEN_TARGETS
        {
            let key = format!("{eco}:{target}");
            if c.seen_targets.insert(key) {
                c.recent_fetches.push(RegistryFetchRecord {
                    eco: eco.to_string(),
                    target: target.to_string(),
                    status,
                    cached,
                    bytes,
                });
            }
        }
    }

    fn check_miss_breaker(&self, agent_key: &str) -> bool {
        let mut map = self.miss_breakers.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let entry = map.entry(agent_key.to_string()).or_default();
        if let Some(until) = entry.tripped_until {
            if now < until {
                return false;
            }
            entry.tripped_until = None;
            entry.recent_404s.clear();
        }
        true
    }

    fn record_upstream_status(&self, agent_key: &str, status: u16) -> Option<u32> {
        if status != 404 {
            return None;
        }
        let mut map = self.miss_breakers.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let entry = map.entry(agent_key.to_string()).or_default();
        while let Some(front) = entry.recent_404s.front() {
            if now.duration_since(*front) > MISS_WINDOW {
                entry.recent_404s.pop_front();
            } else {
                break;
            }
        }
        entry.recent_404s.push_back(now);
        if entry.recent_404s.len() >= self.config.miss_threshold {
            entry.tripped_until = Some(now + MISS_COOLDOWN);
            entry.trips = entry.trips.saturating_add(1);
            return Some(entry.trips);
        }
        None
    }

    /// Resolves `/__aegis/reg/<eco>/<rest...>` into a target route + normalized upstream path.
    pub fn parse_registry_route(raw_target: &str) -> Option<(String, String)> {
        let origin = extract_origin_path_and_query(raw_target);
        let rest = origin.strip_prefix("/__aegis/reg/")?;
        let (eco_part, tail_with_q) = match rest.find(['/', '?']) {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        let eco = eco_part.trim().to_ascii_lowercase();
        if !is_valid_route_segment(&eco) {
            return None;
        }
        let normalized_tail = if tail_with_q.is_empty() {
            "/".to_string()
        } else if tail_with_q.starts_with('?') {
            format!("/{tail_with_q}")
        } else {
            tail_with_q.to_string()
        };
        Some((eco, normalized_tail))
    }

    /// Evaluates method, path safety, lockfile allowlist, and DLP rules without performing network I/O.
    pub fn authorize_request(
        &self,
        req: &RegistryRequestContext<'_>,
        vault_entries: &[(&String, &SecretVaultEntry)],
    ) -> Result<AuthorizedRegistryTarget, RegistryDenyReason> {
        self.authorize_request_with_predecoded(req, vault_entries, None)
    }

    fn authorize_request_with_predecoded(
        &self,
        req: &RegistryRequestContext<'_>,
        vault_entries: &[(&String, &SecretVaultEntry)],
        predecoded_gzip: Option<&Result<Vec<u8>, &'static str>>,
    ) -> Result<AuthorizedRegistryTarget, RegistryDenyReason> {
        let identity = req.identity;
        let eco = req.eco;
        let upstream_subpath = req.upstream_subpath;
        let method = req.method;
        let headers = req.headers;
        let body = req.body;
        if self.config.mode == RegistryMode::Off {
            return Err(RegistryDenyReason::denied(
                403,
                "registry_proxy_disabled",
                "Plane 3 Read-Only Registry Proxy is disabled (--registry-mode off)",
            ));
        }

        // Check CR/LF/NUL and path traversal on request target
        if upstream_subpath
            .chars()
            .any(|c| matches!(c, '\r' | '\n' | '\0'))
        {
            return Err(RegistryDenyReason::denied(
                400,
                "invalid_registry_path",
                "Control bytes rejected in registry path",
            ));
        }
        if has_path_traversal(upstream_subpath) {
            return Err(RegistryDenyReason::denied(
                403,
                "path_traversal_blocked",
                "Path traversal segments rejected by Plane 3 registry proxy",
            ));
        }

        // Check MissBreaker cooldown before outbound call
        if !self.check_miss_breaker(&identity.fqn()) {
            return Err(RegistryDenyReason::denied(
                429,
                "registry_miss_breaker_tripped",
                "Repeated 404 package probes detected; registry access temporarily rate-limited",
            ));
        }

        if eco == "git-ro" {
            return self.authorize_git_ro_with_predecoded(
                identity,
                upstream_subpath,
                method,
                headers,
                body,
                predecoded_gzip,
                vault_entries,
            );
        }

        // All non-git registry routes strictly accept GET and HEAD only.
        if !matches!(method, "GET" | "HEAD") {
            return Err(RegistryDenyReason::denied(
                403,
                "registry_read_only_method_blocked",
                format!("Method '{method}' blocked on read-only registry route '{eco}' (GET/HEAD only)"),
            ));
        }

        let Some(route) = self.routes.get(eco).cloned() else {
            return Err(RegistryDenyReason::denied(
                403,
                "unknown_registry_route",
                format!("Registry route '/__aegis/reg/{eco}' is not configured"),
            ));
        };

        let upstream_path = combine_upstream_path(&route, upstream_subpath);
        if let Some(ref prefix) = route.required_path_prefix {
            if !upstream_path.starts_with(prefix) {
                return Err(RegistryDenyReason::denied(
                    403,
                    "registry_path_prefix_blocked",
                    format!(
                        "Path '{upstream_path}' is outside allowed prefix '{prefix}' for route '{eco}'"
                    ),
                ));
            }
        }
        // Special narrow guard for `github-zipball`: only read-only archive tarball/zipball paths
        if eco == "github-zipball" && !is_safe_github_archive_path(&upstream_path) {
            return Err(RegistryDenyReason::denied(
                403,
                "github_api_non_archive_blocked",
                "Only read-only /repos/<owner>/<repo>/{zipball,tarball}/... routes are permitted",
            ));
        }

        // DLP inspect URL query/path & incoming non-host headers
        check_outbound_dlp_with_predecoded(
            &identity.org_id,
            &route.upstream_host,
            &upstream_path,
            headers,
            body,
            predecoded_gzip,
            vault_entries,
        )?;

        // Enforce Lockfile mode if active (unless route was explicitly exempted by host config)
        if self.config.mode == RegistryMode::Lockfile
            && !self.config.explicit_allow_routes.contains(eco)
        {
            self.enforce_lockfile_for_route(&route, &upstream_path)?;
        }

        Ok(AuthorizedRegistryTarget {
            route,
            upstream_path,
            canonical_git_repo: None,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn authorize_git_ro_with_predecoded(
        &self,
        identity: &AgentIdentity,
        upstream_subpath: &str,
        method: &str,
        headers: &HashMap<String, String>,
        body: &[u8],
        predecoded_gzip: Option<&Result<Vec<u8>, &'static str>>,
        vault_entries: &[(&String, &SecretVaultEntry)],
    ) -> Result<AuthorizedRegistryTarget, RegistryDenyReason> {
        // Expect `/{host}/{owner}/{repo}...`
        let trimmed = upstream_subpath.trim_start_matches('/');
        let (path_only, query) = match trimmed.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (trimmed, None),
        };
        let Some((git_host_raw, repo_tail)) = path_only.split_once('/') else {
            return Err(RegistryDenyReason::denied(
                403,
                "git_ro_invalid_path",
                "Expected /__aegis/reg/git-ro/<host>/<owner>/<repo>/...",
            ));
        };
        let git_host = git_host_raw.to_ascii_lowercase();
        if !is_allowed_git_ro_host(&git_host, &self.config.extra_git_hosts) {
            return Err(RegistryDenyReason::denied(
                403,
                "git_ro_host_blocked",
                format!("Git host '{git_host}' is not in the read-only Git host allowlist"),
            ));
        }

        let repo_tail_with_slash = format!("/{repo_tail}");
        let is_info_refs = repo_tail.ends_with("/info/refs");
        let is_upload_pack = repo_tail.ends_with("/git-upload-pack");
        let is_head = repo_tail.ends_with("/HEAD");
        let is_objects = repo_tail.contains("/objects/");
        let is_archive = repo_tail.contains("/archive/")
            && (repo_tail.ends_with(".tar.gz")
                || repo_tail.ends_with(".tgz")
                || repo_tail.ends_with(".zip"));

        match method {
            "GET" | "HEAD" => {
                if !(is_info_refs || is_head || is_objects || is_archive) {
                    return Err(RegistryDenyReason::denied(
                        403,
                        "git_ro_endpoint_blocked",
                        format!("Git endpoint '/{repo_tail}' is not permitted in git-ro"),
                    ));
                }
                if let Some(q) = query {
                    let decoded_q = percent_decode_lossy(q);
                    let lower_raw_q = q.to_ascii_lowercase();
                    let lower_dec_q = decoded_q.to_ascii_lowercase();
                    if lower_raw_q.contains("git-receive-pack")
                        || lower_dec_q.contains("git-receive-pack")
                    {
                        return Err(RegistryDenyReason::denied(
                            403,
                            "git_push_blocked",
                            "git-receive-pack is strictly forbidden on git-ro",
                        ));
                    }
                    if is_info_refs {
                        let has_upload_pack = lower_dec_q
                            .split('&')
                            .any(|param| param == "service=git-upload-pack");
                        if !has_upload_pack {
                            return Err(RegistryDenyReason::denied(
                                403,
                                "git_ro_service_required",
                                "info/refs requires service=git-upload-pack",
                            ));
                        }
                    }
                } else if is_info_refs {
                    // Reject dumb HTTP or ambiguous info/refs without service=git-upload-pack
                    return Err(RegistryDenyReason::denied(
                        403,
                        "git_ro_service_required",
                        "info/refs requires ?service=git-upload-pack",
                    ));
                }
            }
            "POST" => {
                if !is_upload_pack {
                    return Err(RegistryDenyReason::denied(
                        403,
                        "git_push_blocked",
                        format!("POST '{repo_tail}' rejected; only git-upload-pack is permitted"),
                    ));
                }
                if !body.is_empty() {
                    let encoding = parse_supported_content_encoding(headers).map_err(|err| {
                        RegistryDenyReason::denied(
                            415,
                            "git_ro_unsupported_content_encoding",
                            err,
                        )
                    })?;
                    let scan_body: std::borrow::Cow<'_, [u8]> = if encoding == ContentEncodingKind::Gzip {
                        let plain_res: Result<std::borrow::Cow<'_, [u8]>, &'static str> =
                            match predecoded_gzip {
                                Some(Ok(plain)) => Ok(std::borrow::Cow::Borrowed(plain.as_slice())),
                                Some(Err(e)) => Err(*e),
                                None => gunzip_bounded(body, MAX_PROXY_BODY_BYTES)
                                    .map(std::borrow::Cow::Owned),
                            };
                        plain_res.map_err(|err| {
                            RegistryDenyReason::denied(
                                400,
                                "git_ro_invalid_gzip_body",
                                format!("Invalid gzip request body on git-upload-pack: {err}"),
                            )
                        })?
                    } else {
                        let looks_compressed_magic = body.starts_with(&[0x1f, 0x8b])
                            || body.starts_with(&[0x28, 0xb5, 0x2f, 0xfd])
                            || body.starts_with(b"\x78\x9c")
                            || body.starts_with(b"\x78\xda")
                            || body.starts_with(b"\x78\x01");
                        if looks_compressed_magic {
                            return Err(RegistryDenyReason::denied(
                                415,
                                "git_ro_compressed_body_blocked",
                                "Undeclared compressed request bodies are rejected on git-ro POST",
                            ));
                        }
                        std::borrow::Cow::Borrowed(body)
                    };
                    let scan = scan_body.as_ref();
                    if scan.starts_with(b"PACK")
                        || contains_ascii_ci(scan, b"PACK\0")
                        || contains_ascii_ci(scan, b"git-receive-pack")
                        || contains_ascii_ci(scan, b"receive-pack")
                        || contains_ascii_ci(scan, b"git-upload-archive")
                        || contains_ascii_ci(scan, b"upload-archive")
                        || has_disallowed_git_post_command(scan)
                    {
                        return Err(RegistryDenyReason::denied(
                            403,
                            "git_push_payload_blocked",
                            "Push/write/unsafe command payload rejected on git-upload-pack",
                        ));
                    }
                }
            }
            _ => {
                return Err(RegistryDenyReason::denied(
                    403,
                    "git_ro_method_blocked",
                    format!("Method '{method}' rejected on git-ro"),
                ));
            }
        }

        // Canonicalize repo slug `<owner>/<repo>` before suffix to verify lockfile if needed.
        let repo_root_rel = extract_git_repo_slug(repo_tail).ok_or_else(|| {
            RegistryDenyReason::denied(
                403,
                "git_ro_invalid_repo",
                "Unable to identify <owner>/<repo> from git-ro URL",
            )
        })?;
        let canonical_repo = normalize_git_repo_url(&format!("https://{git_host}/{repo_root_rel}"))
            .ok_or_else(|| {
                RegistryDenyReason::denied(
                    403,
                    "git_ro_invalid_repo",
                    "Invalid canonical git repository URL",
                )
            })?;

        let full_upstream_path = match query {
            Some(q) => format!("{repo_tail_with_slash}?{q}"),
            None => repo_tail_with_slash,
        };

        check_outbound_dlp_with_predecoded(
            &identity.org_id,
            &git_host,
            &full_upstream_path,
            headers,
            body,
            predecoded_gzip,
            vault_entries,
        )?;

        if self.config.mode == RegistryMode::Lockfile
            && !self.config.explicit_allow_routes.contains("git-ro")
            && !self.config.lockfiles.is_git_repo_allowed(&canonical_repo)
        {
            return Err(RegistryDenyReason::denied(
                403,
                "lockfile_git_repo_not_allowed",
                format!(
                    "Repository '{canonical_repo}' is not referenced in workspace lockfiles (Lockfile mode)"
                ),
            ));
        }

        Ok(AuthorizedRegistryTarget {
            route: RegistryRouteSpec {
                eco: "git-ro".to_string(),
                upstream_host: git_host,
                upstream_port: 443,
                upstream_tls: true,
                upstream_base_path: None,
                lockfile_eco: Some("git".to_string()),
                rewrite: MetadataRewriteMode::None,
                cache_artifacts: is_archive,
                required_path_prefix: None,
                auth_header: None,
                auth_secret_placeholder: None,
                is_custom: false,
            },
            upstream_path: full_upstream_path,
            canonical_git_repo: Some(canonical_repo),
        })
    }

    fn enforce_lockfile_for_route(
        &self,
        route: &RegistryRouteSpec,
        upstream_path: &str,
    ) -> Result<(), RegistryDenyReason> {
        let path_no_q = upstream_path.split('?').next().unwrap_or(upstream_path);
        let full_url_no_q = format!("https://{}{}", route.upstream_host, path_no_q);
        let full_url_with_q = format!("https://{}{}", route.upstream_host, upstream_path);
        if self.config.lockfiles.is_url_allowed(&full_url_with_q)
            || self.config.lockfiles.is_url_allowed(&full_url_no_q)
        {
            return Ok(());
        }

        let Some(ref lock_eco) = route.lockfile_eco else {
            return Err(RegistryDenyReason::denied(
                403,
                "lockfile_route_not_governed",
                format!(
                    "Registry route '{}' requires --registry-mode open-ro or explicit --registry-allow {}",
                    route.eco, route.eco
                ),
            ));
        };
        if !self.config.lockfiles.has_ecosystem(lock_eco) {
            return Err(RegistryDenyReason::denied(
                403,
                "lockfile_missing_for_ecosystem",
                format!(
                    "No lockfile entries loaded for ecosystem '{lock_eco}' in Lockfile mode"
                ),
            ));
        }

        let allowed = match route.eco.as_str() {
            "cargo-index" => {
                if path_no_q == "/config.json" {
                    true
                } else if let Some(crate_name) = path_no_q.rsplit('/').next().filter(|s| !s.is_empty()) {
                    self.config.lockfiles.is_package_allowed("cargo", crate_name)
                } else {
                    false
                }
            }
            "cargo-dl" | "cargo-api" => {
                if let Some((pkg, ver)) = parse_cargo_dl_pkg_ver(path_no_q) {
                    self.config.lockfiles.is_version_allowed("cargo", &pkg, &ver)
                } else {
                    false
                }
            }
            "npm" | "yarn" => {
                if let Some((pkg, ver)) = parse_npm_tarball_pkg_ver(path_no_q) {
                    self.config.lockfiles.is_version_allowed("npm", &pkg, &ver)
                } else if let Some(pkg) = parse_npm_metadata_pkg(path_no_q) {
                    self.config.lockfiles.is_package_allowed("npm", &pkg)
                } else {
                    false
                }
            }
            "jsr-npm" => {
                if let Some((pkg, ver)) = parse_npm_tarball_pkg_ver(path_no_q)
                    .or_else(|| parse_jsr_npm_tarball_pkg_ver(path_no_q))
                {
                    self.config.lockfiles.is_version_allowed("npm", &pkg, &ver)
                        || npm_compat_to_jsr_name(&pkg)
                            .is_some_and(|j| self.config.lockfiles.is_version_allowed("npm", &j, &ver))
                } else if let Some(pkg) = parse_npm_metadata_pkg(path_no_q) {
                    self.config.lockfiles.is_package_allowed("npm", &pkg)
                        || npm_compat_to_jsr_name(&pkg)
                            .is_some_and(|j| self.config.lockfiles.is_package_allowed("npm", &j))
                } else {
                    false
                }
            }
            "jsr" => {
                if let Some((pkg, maybe_ver)) = parse_jsr_pkg_ver(path_no_q) {
                    match maybe_ver {
                        Some(ver) => {
                            self.config.lockfiles.is_version_allowed("npm", &pkg, &ver)
                                || jsr_to_npm_compat_name(&pkg).is_some_and(|n| {
                                    self.config.lockfiles.is_version_allowed("npm", &n, &ver)
                                })
                        }
                        None => {
                            self.config.lockfiles.is_package_allowed("npm", &pkg)
                                || jsr_to_npm_compat_name(&pkg)
                                    .is_some_and(|n| self.config.lockfiles.is_package_allowed("npm", &n))
                        }
                    }
                } else {
                    false
                }
            }
            "pypi" => {
                if let Some((pkg, ver)) = parse_pypi_json_pkg_ver(path_no_q) {
                    self.config.lockfiles.is_version_allowed("pypi", &pkg, &ver)
                } else if let Some(pkg) = parse_pypi_pkg(path_no_q) {
                    self.config.lockfiles.is_package_allowed("pypi", &pkg)
                } else {
                    false
                }
            }
            "pypi-files" => {
                if let Some((pkg, ver)) = parse_pypi_file_pkg_ver(path_no_q) {
                    self.config.lockfiles.is_version_allowed("pypi", &pkg, &ver)
                } else {
                    false
                }
            }
            "goproxy" => {
                if let Some((mod_path, maybe_ver)) = parse_goproxy_mod_ver(path_no_q) {
                    match maybe_ver {
                        Some(ver) => self.config.lockfiles.is_version_allowed("go", &mod_path, &ver),
                        None => self.config.lockfiles.is_package_allowed("go", &mod_path),
                    }
                } else {
                    false
                }
            }
            "gosum" => {
                if let Some(rest) = path_no_q.strip_prefix("/lookup/") {
                    if let Some((m, v)) = rest.rsplit_once('@') {
                        self.config.lockfiles.is_version_allowed("go", m, v)
                    } else {
                        false
                    }
                } else {
                    path_no_q.starts_with("/tile/")
                }
            }
            "pub" => {
                if let Some((pkg, ver)) = parse_pub_archive_pkg_ver(path_no_q) {
                    self.config.lockfiles.is_version_allowed("pub", &pkg, &ver)
                } else if let Some(pkg) = path_no_q.strip_prefix("/api/packages/").map(|s| s.trim_matches('/')) {
                    !pkg.is_empty() && !pkg.contains('/') && self.config.lockfiles.is_package_allowed("pub", pkg)
                } else {
                    false
                }
            }
            "rubygems" => {
                if let Some((gem, ver)) = parse_rubygems_pkg_ver(path_no_q) {
                    self.config.lockfiles.is_version_allowed("rubygems", &gem, &ver)
                } else if let Some(gem) = path_no_q.strip_prefix("/info/").filter(|s| !s.is_empty()) {
                    self.config.lockfiles.is_package_allowed("rubygems", gem)
                } else {
                    matches!(path_no_q, "/versions" | "/specs.4.8.gz" | "/latest_specs.4.8.gz")
                }
            }
            "composer" => {
                if let Some(raw_pkg) = path_no_q
                    .strip_prefix("/p2/")
                    .and_then(|s| s.strip_suffix(".json"))
                {
                    let pkg = raw_pkg.strip_suffix("~dev").unwrap_or(raw_pkg);
                    self.config.lockfiles.is_package_allowed("composer", pkg)
                } else if let Some(raw_pkg) = path_no_q
                    .strip_prefix("/p/")
                    .and_then(|s| s.strip_suffix(".json"))
                    .filter(|s| !s.starts_with("provider-"))
                {
                    let pkg = raw_pkg.split('$').next().unwrap_or(raw_pkg);
                    self.config.lockfiles.is_package_allowed("composer", pkg)
                } else {
                    path_no_q == "/packages.json"
                }
            }
            "nuget" => {
                if path_no_q == "/v3/index.json" {
                    true
                } else if let Some((id, maybe_ver)) = parse_nuget_pkg_ver(path_no_q) {
                    match maybe_ver {
                        Some(v) => self.config.lockfiles.is_version_allowed("nuget", &id, &v),
                        None => self.config.lockfiles.is_package_allowed("nuget", &id),
                    }
                } else {
                    false
                }
            }
            "scarb" => {
                if let Some((pkg, maybe_ver)) = parse_scarb_pkg_ver(path_no_q) {
                    match maybe_ver {
                        Some(v) => self.config.lockfiles.is_version_allowed("scarb", &pkg, &v),
                        None => self.config.lockfiles.is_package_allowed("scarb", &pkg),
                    }
                } else {
                    path_no_q == "/config.json"
                }
            }
            _ => false,
        };

        if allowed {
            Ok(())
        } else {
            Err(RegistryDenyReason::denied(
                403,
                "lockfile_package_not_pinned",
                format!(
                    "Requested path '{path_no_q}' on route '{}' is not pinned in workspace lockfiles (Lockfile mode)",
                    route.eco
                ),
            ))
        }
    }

    /// Executes an authorized Plane 3 read-only registry fetch with disk cache, SSRF-safe redirects,
    /// response metadata rewriting, and immutable artifact storage (`0444`).
    pub async fn handle_http_request(
        &self,
        stream: &mut TcpStream,
        req: &RegistryRequestContext<'_>,
        deps: &RegistryGatewayDeps<'_>,
    ) {
        self.handle_http_request_with_permits(stream, req, deps, None)
            .await;
    }

    /// Variant of [`Self::handle_http_request`] accepting global body buffer permits that are
    /// dropped as soon as the outbound request head/body finishes sending.
    pub async fn handle_http_request_with_permits(
        &self,
        stream: &mut TcpStream,
        req: &RegistryRequestContext<'_>,
        deps: &RegistryGatewayDeps<'_>,
        mut body_permits: Option<tokio::sync::OwnedSemaphorePermit>,
    ) {
        let identity = req.identity;
        let eco = req.eco;
        let upstream_subpath = req.upstream_subpath;
        let method = req.method;
        let headers = req.headers;
        let body = req.body;
        let local_host_fallback = deps.local_host_fallback;
        let tls_config = deps.tls_config;
        let upstream_overrides = deps.upstream_overrides;
        let vault = deps.vault;
        let scopes = deps.scopes;
        let event_sink = deps.event_sink;

        let org_prefix = format!("{}::", identity.org_id);
        let org_vault: HashMap<String, SecretVaultEntry> = {
            let vault_guard = vault.read().await;
            vault_guard
                .iter()
                .filter(|(k, _)| k.starts_with(&org_prefix))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        };
        let vault_entries: Vec<(&String, &SecretVaultEntry)> = org_vault.iter().collect();

        let predecoded_gzip: Option<Result<Vec<u8>, &'static str>> = if !body.is_empty()
            && (parse_supported_content_encoding(headers) == Ok(ContentEncodingKind::Gzip)
                || (eco != "git-ro" && body.starts_with(&[0x1f, 0x8b, 0x08])))
        {
            let owned = body.to_vec();
            Some(
                tokio::task::spawn_blocking(move || gunzip_bounded(&owned, MAX_PROXY_BODY_BYTES))
                    .await
                    .unwrap_or(Err("gzip decompression task failed")),
            )
        } else {
            None
        };

        let authorized = match self.authorize_request_with_predecoded(
            req,
            &vault_entries,
            predecoded_gzip.as_ref(),
        ) {
            Ok(target) => target,
            Err(deny) => {
                self.record_blocked();
                emit_event(
                    event_sink,
                    EgressGuardEvent::RegistryBlocked {
                        org_id: identity.org_id.clone(),
                        agent_id: identity.agent_id.clone(),
                        route: eco.to_string(),
                        method: method.to_string(),
                        path: upstream_subpath.to_string(),
                        reason: deny.reason.clone(),
                    },
                )
                .await;
                if deny.code == "dlp_violation" {
                    emit_event(
                        event_sink,
                        EgressGuardEvent::DlpBlocked {
                            org_id: identity.org_id.clone(),
                            agent_id: identity.agent_id.clone(),
                            domain: format!("__aegis/reg/{eco}"),
                            placeholder: deny.reason.clone(),
                        },
                    )
                    .await;
                }
                write_json_error(
                    stream,
                    deny.status,
                    json!({
                        "egress": deny.code,
                        "route": eco,
                        "method": method,
                        "path": upstream_subpath,
                        "reason": deny.reason,
                    }),
                )
                .await;
                return;
            }
        };

        // Resolve optional boundary secret for private custom routes from the org snapshot.
        let mut custom_auth: Option<(String, String)> = None;
        let mut allowed_scope_prefixes: Vec<String> = Vec::new();
        if let Some(ref placeholder) = authorized.route.auth_secret_placeholder {
            let key = format!("{}::{placeholder}", identity.org_id);
            let Some(entry) = org_vault.get(&key) else {
                self.record_blocked();
                write_json_error(
                    stream,
                    403,
                    json!({
                        "egress": "missing_registry_secret",
                        "route": eco,
                        "placeholder": placeholder,
                        "reason": format!("Registry secret placeholder '{placeholder}' is not configured in host vault for route '{eco}'"),
                    }),
                )
                .await;
                return;
            };
            if !entry
                .allowed_domains
                .iter()
                .any(|d| d.eq_ignore_ascii_case(&authorized.route.upstream_host))
            {
                self.record_blocked();
                write_json_error(
                    stream,
                    403,
                    json!({
                        "egress": "blocked_secret_exfiltration",
                        "placeholder": placeholder,
                        "unauthorized_domain": authorized.route.upstream_host,
                        "reason": format!("Secret '{placeholder}' is not allowed on registry host '{}'", authorized.route.upstream_host),
                    }),
                )
                .await;
                return;
            }
            let secret_val = entry.real_secret_value.clone();

            let scope_opt = {
                let scopes_guard = scopes.read().await;
                scopes_guard.get(&key).cloned()
            };
            if let Some(scope) = scope_opt {
                if !scope.allowed_methods.is_empty()
                    && !scope
                        .allowed_methods
                        .iter()
                        .any(|m| m.eq_ignore_ascii_case(method))
                {
                    self.record_blocked();
                    write_json_error(
                        stream,
                        403,
                        json!({
                            "egress": "blocked_secret_exfiltration",
                            "placeholder": placeholder,
                            "unauthorized_domain": format!(
                                "{} (disallowed method {})",
                                authorized.route.upstream_host, method
                            ),
                            "reason": format!("Secret '{placeholder}' does not permit HTTP method '{method}' on '{}'", authorized.route.upstream_host),
                        }),
                    )
                    .await;
                    return;
                }
                let normalized_path =
                    AegisEgressGateway::normalize_request_path(&authorized.upstream_path);
                if !scope.allowed_path_prefixes.is_empty()
                    && (has_unsafe_scoped_path(&authorized.upstream_path)
                        || !scope
                            .allowed_path_prefixes
                            .iter()
                            .any(|p| AegisEgressGateway::path_matches_prefix(&normalized_path, p)))
                {
                    self.record_blocked();
                    write_json_error(
                        stream,
                        403,
                        json!({
                            "egress": "blocked_secret_exfiltration",
                            "placeholder": placeholder,
                            "unauthorized_domain": format!(
                                "{} (disallowed path {})",
                                authorized.route.upstream_host, normalized_path
                            ),
                            "reason": format!("Secret '{placeholder}' does not permit path '{normalized_path}' on '{}'", authorized.route.upstream_host),
                        }),
                    )
                    .await;
                    return;
                }
                allowed_scope_prefixes = scope.allowed_path_prefixes;
            }

            let hdr_name = authorized
                .route
                .auth_header
                .clone()
                .unwrap_or_else(|| "Authorization".to_string());
            if !is_valid_custom_auth_header_name(&hdr_name) {
                self.record_blocked();
                write_json_error(
                    stream,
                    403,
                    json!({
                        "egress": "invalid_custom_auth_header",
                        "route": eco,
                        "header": hdr_name,
                        "reason": format!("Custom registry auth header '{hdr_name}' is invalid or forbidden on route '{eco}'"),
                    }),
                )
                .await;
                return;
            }
            custom_auth = Some((hdr_name, secret_val));
        }

        let local_proxy_base = build_local_proxy_base(headers, local_host_fallback);
        let upstream_url = format!(
            "{}://{}{}",
            if authorized.route.upstream_tls {
                "https"
            } else {
                "http"
            },
            format_authority(&authorized.route.upstream_host, authorized.route.upstream_port),
            authorized.upstream_path
        );

        let is_cacheable = method == "GET"
            && authorized.route.cache_artifacts
            && is_immutable_artifact_path(&authorized.route, &authorized.upstream_path);
        let org_cache_scope = if custom_auth.is_some()
            || authorized.route.auth_secret_placeholder.is_some()
        {
            identity.org_id.as_str()
        } else {
            "public"
        };
        let accept_norm = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("accept"))
            .map(|(_, v)| v.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let cache_key = sha256_hex(&format!("{org_cache_scope}\0{accept_norm}\0{upstream_url}"));

        if is_cacheable {
            if let Some(ref cache_dir) = self.config.cache_dir {
                let dir = cache_dir.clone();
                let key = cache_key.clone();
                if let Ok(Some((ctype, cached_bytes))) =
                    tokio::task::spawn_blocking(move || read_cached_artifact(&dir, &key)).await
                {
                    let served_bytes = if authorized.route.rewrite != MetadataRewriteMode::None {
                        rewrite_metadata_body(
                            authorized.route.rewrite,
                            &authorized.route.eco,
                            &authorized.upstream_path,
                            &local_proxy_base,
                            cached_bytes,
                        )
                    } else {
                        cached_bytes
                    };
                    let n = served_bytes.len() as u64;
                    self.record_success(eco, &authorized.upstream_path, 200, true, n);
                    let _ = write_ok_binary_response(stream, 200, "OK", &ctype, &served_bytes).await;
                    return;
                }
            }
        }

        // Perform outbound HTTPS fetch (with controlled CDN redirects, OCI anonymous token,
        // and streaming fast-path for >64 MiB non-rewritten artifacts).
        let direct_stream = if authorized.route.rewrite == MetadataRewriteMode::None
            && method == "GET"
        {
            Some(&mut *stream)
        } else {
            None
        };
        match fetch_upstream_with_redirects(
            RedirectFetchRequest {
                engine: self,
                identity,
                initial_route: &authorized.route,
                initial_path: &authorized.upstream_path,
                method,
                client_headers: headers,
                body,
                custom_auth: custom_auth.as_ref(),
                is_cacheable,
                allowed_scope_prefixes: &allowed_scope_prefixes,
                body_permits: body_permits.take(),
                predecoded_gzip: predecoded_gzip.as_ref(),
            },
            tls_config,
            upstream_overrides,
            direct_stream,
        )
        .await
        {
            Ok(FetchOutcome::Streamed { status, bytes_sent }) => {
                self.record_success(eco, &authorized.upstream_path, status, false, bytes_sent);
            }
            Ok(FetchOutcome::Buffered(mut fetched)) => {
                if let Some(trips) = self.record_upstream_status(&identity.fqn(), fetched.status) {
                    emit_event(
                        event_sink,
                        EgressGuardEvent::RegistryAnomaly {
                            org_id: identity.org_id.clone(),
                            agent_id: identity.agent_id.clone(),
                            route: eco.to_string(),
                            reason: format!(
                                "{} consecutive/windowed 404 misses (trip #{trips})",
                                self.config.miss_threshold
                            ),
                        },
                    )
                    .await;
                }

                // Persist raw pre-rewrite artifact on 200 OK GET only when uncompressed
                // and NEVER after `local_proxy_base` rewriting.
                let resp_is_compressed = fetched.extra_headers.iter().any(|(k, v)| {
                    k.eq_ignore_ascii_case("content-encoding")
                        && !v.trim().is_empty()
                        && !v.trim().eq_ignore_ascii_case("identity")
                });
                let cache_bytes_snapshot = if is_cacheable
                    && fetched.status == 200
                    && !resp_is_compressed
                    && !fetched.body.is_empty()
                    && fetched.body.len() <= MAX_BUFFERED_RESPONSE_BYTES
                {
                    Some(fetched.body.clone())
                } else {
                    None
                };

                // Perform metadata rewriting if needed on HTTP 200 text/JSON/HTML payloads
                if fetched.status == 200 && authorized.route.rewrite != MetadataRewriteMode::None {
                    fetched.body = rewrite_metadata_body(
                        authorized.route.rewrite,
                        &authorized.route.eco,
                        &authorized.upstream_path,
                        &local_proxy_base,
                        fetched.body,
                    );
                }

                if let Some(body_bytes) = cache_bytes_snapshot {
                    if let Some(ref cache_dir) = self.config.cache_dir {
                        let dir = cache_dir.clone();
                        let key = cache_key.clone();
                        let ctype = fetched
                            .content_type
                            .as_deref()
                            .unwrap_or("application/octet-stream")
                            .to_string();
                        let max_bytes = self.config.max_cache_bytes;
                        let _ = tokio::task::spawn_blocking(move || {
                            write_cached_artifact(&dir, &key, &ctype, &body_bytes, max_bytes)
                        })
                        .await;
                    }
                }

                self.record_success(
                    eco,
                    &authorized.upstream_path,
                    fetched.status,
                    false,
                    fetched.body.len() as u64,
                );
                let _ = write_upstream_response(stream, &fetched, method).await;
            }
            Err(FetchError::BlockedRedirect(msg)) => {
                self.record_blocked();
                emit_event(
                    event_sink,
                    EgressGuardEvent::RegistryBlocked {
                        org_id: identity.org_id.clone(),
                        agent_id: identity.agent_id.clone(),
                        route: eco.to_string(),
                        method: method.to_string(),
                        path: upstream_subpath.to_string(),
                        reason: msg.clone(),
                    },
                )
                .await;
                write_json_error(
                    stream,
                    403,
                    json!({
                        "egress": "blocked_registry_redirect",
                        "route": eco,
                        "reason": msg,
                    }),
                )
                .await;
            }
            Err(FetchError::Upstream(err)) => {
                write_json_error(
                    stream,
                    502,
                    json!({
                        "egress": "registry_upstream_error",
                        "route": eco,
                        "upstream": authorized.route.upstream_host,
                        "reason": err.to_string(),
                    }),
                )
                .await;
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct AuthorizedRegistryTarget {
    pub route: RegistryRouteSpec,
    pub upstream_path: String,
    pub canonical_git_repo: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RegistryDenyReason {
    pub status: u16,
    pub code: &'static str,
    pub reason: String,
}

impl RegistryDenyReason {
    fn denied(status: u16, code: &'static str, reason: impl Into<String>) -> Self {
        Self {
            status,
            code,
            reason: reason.into(),
        }
    }
}

enum FetchError {
    BlockedRedirect(String),
    Upstream(anyhow::Error),
}

struct FetchedHttpResponse {
    status: u16,
    reason_phrase: String,
    content_type: Option<String>,
    extra_headers: Vec<(String, String)>,
    body: Vec<u8>,
}

enum FetchOutcome {
    Buffered(FetchedHttpResponse),
    Streamed { status: u16, bytes_sent: u64 },
}

/// Complete built-in route catalog covering 18+ software ecosystems in strict read-only mode.
pub fn builtin_registry_routes() -> Vec<RegistryRouteSpec> {
    let mk = |eco: &str,
              host: &str,
              lock_eco: Option<&str>,
              rewrite: MetadataRewriteMode,
              cache_artifacts: bool,
              required_path_prefix: Option<&str>| RegistryRouteSpec {
        eco: eco.to_string(),
        upstream_host: host.to_string(),
        upstream_port: 443,
        upstream_tls: true,
        upstream_base_path: None,
        lockfile_eco: lock_eco.map(str::to_string),
        rewrite,
        cache_artifacts,
        required_path_prefix: required_path_prefix.map(str::to_string),
        auth_header: None,
        auth_secret_placeholder: None,
        is_custom: false,
    };

    vec![
        // JavaScript / TypeScript
        mk("npm", "registry.npmjs.org", Some("npm"), MetadataRewriteMode::NpmTarball, true, None),
        mk("yarn", "registry.yarnpkg.com", Some("npm"), MetadataRewriteMode::NpmTarball, true, None),
        mk("jsr", "jsr.io", Some("npm"), MetadataRewriteMode::None, true, None),
        mk("jsr-npm", "npm.jsr.io", Some("npm"), MetadataRewriteMode::NpmTarball, true, None),
        mk("deno", "deno.land", None, MetadataRewriteMode::None, true, None),
        // Python
        mk("pypi", "pypi.org", Some("pypi"), MetadataRewriteMode::PypiSimple, false, None),
        mk("pypi-files", "files.pythonhosted.org", Some("pypi"), MetadataRewriteMode::None, true, None),
        // Rust
        mk("cargo-index", "index.crates.io", Some("cargo"), MetadataRewriteMode::CargoSparseConfig, false, None),
        mk("cargo-dl", "static.crates.io", Some("cargo"), MetadataRewriteMode::None, true, None),
        mk("cargo-api", "crates.io", Some("cargo"), MetadataRewriteMode::None, true, Some("/api/v1/crates/")),
        mk("rustup-dist", "static.rust-lang.org", None, MetadataRewriteMode::None, true, None),
        // Go
        mk("goproxy", "proxy.golang.org", Some("go"), MetadataRewriteMode::None, true, None),
        mk("gosum", "sum.golang.org", Some("go"), MetadataRewriteMode::None, false, None),
        // JVM / Android / Gradle
        mk("maven-central", "repo1.maven.org", None, MetadataRewriteMode::None, true, None),
        mk("apache-maven", "repo.maven.apache.org", None, MetadataRewriteMode::None, true, None),
        mk("google-maven", "dl.google.com", None, MetadataRewriteMode::None, true, Some("/dl/android/")),
        mk("gradle-plugins", "plugins.gradle.org", None, MetadataRewriteMode::None, true, None),
        mk("gradle-dists", "services.gradle.org", None, MetadataRewriteMode::None, true, Some("/distributions/")),
        // Dart / Flutter
        mk("pub", "pub.dev", Some("pub"), MetadataRewriteMode::PubArchive, true, None),
        mk("flutter-storage", "storage.googleapis.com", None, MetadataRewriteMode::None, true, Some("/flutter_infra")),
        // Ruby / PHP / .NET / Elixir / Apple
        mk("rubygems", "rubygems.org", Some("rubygems"), MetadataRewriteMode::None, true, None),
        mk("composer", "repo.packagist.org", Some("composer"), MetadataRewriteMode::ComposerPackagist, false, None),
        mk("nuget", "api.nuget.org", Some("nuget"), MetadataRewriteMode::NugetServiceIndex, true, None),
        mk("hex", "repo.hex.pm", None, MetadataRewriteMode::None, true, None),
        mk("cocoapods", "cdn.cocoapods.org", None, MetadataRewriteMode::None, true, None),
        // Web3 (Cairo Scarb & Foundry) + SwiftPM binary toolchains
        mk("scarb", "scarbs.xyz", Some("scarb"), MetadataRewriteMode::None, true, None),
        mk("foundry-solc", "binaries.soliditylang.org", None, MetadataRewriteMode::None, true, None),
        mk("foundry-releases", "releases.foundry.paradigm.xyz", None, MetadataRewriteMode::None, true, None),
        mk("swift", "download.swift.org", None, MetadataRewriteMode::None, true, None),
        // OCI Container Registries (Read-only pull GET/HEAD)
        mk("oci-docker", "registry-1.docker.io", None, MetadataRewriteMode::None, true, Some("/v2/")),
        mk("oci-ghcr", "ghcr.io", None, MetadataRewriteMode::None, true, Some("/v2/")),
        mk("oci-quay", "quay.io", None, MetadataRewriteMode::None, true, Some("/v2/")),
        mk("oci-mcr", "mcr.microsoft.com", None, MetadataRewriteMode::None, true, Some("/v2/")),
        mk("oci-gcr", "gcr.io", None, MetadataRewriteMode::None, true, Some("/v2/")),
        mk("oci-ecr-public", "public.ecr.aws", None, MetadataRewriteMode::None, true, Some("/v2/")),
        // Homebrew
        mk("brew-api", "formulae.brew.sh", None, MetadataRewriteMode::None, false, Some("/api/")),
        mk("brew-bottles", "ghcr.io", None, MetadataRewriteMode::None, true, Some("/v2/homebrew/")),
        // TeX / Typst / Documents
        mk("tectonic", "relay.fullyjustified.net", None, MetadataRewriteMode::None, true, None),
        mk("typst", "packages.typst.org", None, MetadataRewriteMode::None, true, None),
        // Linux Distro Read-Only Mirrors
        mk("apt-ubuntu", "archive.ubuntu.com", None, MetadataRewriteMode::None, true, Some("/ubuntu/")),
        mk("apt-ubuntu-sec", "security.ubuntu.com", None, MetadataRewriteMode::None, true, Some("/ubuntu/")),
        mk("apt-debian", "deb.debian.org", None, MetadataRewriteMode::None, true, Some("/debian")),
        mk("apk-alpine", "dl-cdn.alpinelinux.org", None, MetadataRewriteMode::None, true, Some("/alpine/")),
        // AI Weights / Datasets Read-Only Hub
        mk("hf", "huggingface.co", None, MetadataRewriteMode::None, true, None),
        // GitHub archive/tarball read-only mirrors (used by Composer/SwiftPM/redirects)
        mk("codeload", "codeload.github.com", None, MetadataRewriteMode::None, true, None),
        mk("github-zipball", "api.github.com", None, MetadataRewriteMode::None, true, Some("/repos/")),
    ]
}

/// Checks if a route's metadata rewriting transforms JSON/HTML links to local `/__aegis/reg/...`.
pub fn rewrite_metadata_body(
    mode: MetadataRewriteMode,
    eco: &str,
    upstream_path: &str,
    local_proxy_base: &str,
    body: Vec<u8>,
) -> Vec<u8> {
    let base = local_proxy_base.trim_end_matches('/');
    let path_no_q = upstream_path.split('?').next().unwrap_or(upstream_path);
    match mode {
        MetadataRewriteMode::None => body,
        MetadataRewriteMode::CargoSparseConfig => {
            if path_no_q != "/config.json" {
                return body;
            }
            let Ok(text) = std::str::from_utf8(&body) else {
                return body;
            };
            if let Ok(mut json_val) = serde_json::from_str::<serde_json::Value>(text) {
                if let Some(obj) = json_val.as_object_mut() {
                    obj.insert(
                        "dl".to_string(),
                        serde_json::Value::String(format!("{base}/__aegis/reg/cargo-dl/crates")),
                    );
                    // Remove writable "api" endpoint so cargo cannot attempt publish/owner ops here.
                    obj.remove("api");
                }
                return serde_json::to_vec(&json_val).unwrap_or(body);
            }
            body
        }
        MetadataRewriteMode::NpmTarball => {
            let Ok(text) = std::str::from_utf8(&body) else {
                return body;
            };
            let route = if eco == "yarn" { "yarn" } else if eco == "jsr-npm" { "jsr-npm" } else { eco };
            let out = text
                .replace(
                    "https://registry.npmjs.org/",
                    &format!("{base}/__aegis/reg/{route}/"),
                )
                .replace(
                    "https://registry.yarnpkg.com/",
                    &format!("{base}/__aegis/reg/yarn/"),
                )
                .replace(
                    "https://npm.jsr.io/",
                    &format!("{base}/__aegis/reg/jsr-npm/"),
                );
            out.into_bytes()
        }
        MetadataRewriteMode::PypiSimple => {
            let Ok(text) = std::str::from_utf8(&body) else {
                return body;
            };
            let out = text
                .replace(
                    "https://files.pythonhosted.org/",
                    &format!("{base}/__aegis/reg/pypi-files/"),
                )
                .replace(
                    "https://pypi.org/simple/",
                    &format!("{base}/__aegis/reg/pypi/simple/"),
                );
            out.into_bytes()
        }
        MetadataRewriteMode::PubArchive => {
            let Ok(text) = std::str::from_utf8(&body) else {
                return body;
            };
            let out = text.replace("https://pub.dev/", &format!("{base}/__aegis/reg/pub/"));
            out.into_bytes()
        }
        MetadataRewriteMode::NugetServiceIndex => {
            let Ok(text) = std::str::from_utf8(&body) else {
                return body;
            };
            let out = text.replace("https://api.nuget.org/", &format!("{base}/__aegis/reg/nuget/"));
            out.into_bytes()
        }
        MetadataRewriteMode::ComposerPackagist => {
            let Ok(text) = std::str::from_utf8(&body) else {
                return body;
            };
            let out = text
                .replace(
                    "https://repo.packagist.org/",
                    &format!("{base}/__aegis/reg/composer/"),
                )
                .replace(
                    "https://codeload.github.com/",
                    &format!("{base}/__aegis/reg/codeload/"),
                )
                .replace(
                    "https://api.github.com/repos/",
                    &format!("{base}/__aegis/reg/github-zipball/repos/"),
                );
            out.into_bytes()
        }
    }
}

fn is_s3_cdn_host(target: &str) -> bool {
    let Some(prefix) = target.strip_suffix(".amazonaws.com") else {
        return false;
    };
    if prefix.is_empty() || prefix.starts_with('.') || prefix.ends_with('.') || prefix.contains("..")
    {
        return false;
    }
    let labels: Vec<&str> = prefix.split('.').collect();
    if labels.iter().any(|l| l.is_empty()) {
        return false;
    }
    // Path-style regional / dualstack / FIPS (`s3.<region>.amazonaws.com`, `s3.dualstack.<region>.amazonaws.com`)
    if labels.len() >= 2 && (labels[0] == "s3" || labels[0].starts_with("s3-")) {
        return true;
    }
    // Legacy virtual-hosted (`<bucket>.s3.amazonaws.com` or `<bucket>.s3-<region>.amazonaws.com`)
    if labels.len() >= 2
        && labels
            .last()
            .is_some_and(|last| *last == "s3" || (last.starts_with("s3-") && last.len() > 3))
    {
        return true;
    }
    // Regional virtual-hosted (`<bucket>.s3.<region>.amazonaws.com`, `<bucket>.s3.dualstack.<region>.amazonaws.com`)
    labels
        .iter()
        .enumerate()
        .any(|(idx, &lbl)| idx >= 1 && idx + 1 < labels.len() && (lbl == "s3" || lbl.starts_with("s3-")))
}

/// Validates whether a redirect target host on `GET`/`HEAD` is safe CDN infrastructure
/// for the given ecosystem route.
pub fn is_allowed_cdn_redirect_for_eco(eco: &str, route_host: &str, target_host: &str) -> bool {
    let target = target_host.trim().to_ascii_lowercase();
    if target.eq_ignore_ascii_case(route_host) {
        return true;
    }
    let matches_suffixes = |sfxs: &[&str]| sfxs.iter().any(|sfx| target.ends_with(sfx));
    let neutral_cdns: &[&str] = &[
        ".cloudfront.net",
        ".fastly.net",
        ".fastlylb.net",
        ".akamaized.net",
        ".akamaihd.net",
        ".r2.cloudflarestorage.com",
    ];
    if is_s3_cdn_host(&target) || matches_suffixes(neutral_cdns) {
        return true;
    }
    match eco {
        "cargo-dl" | "cargo-api" | "cargo-index" => {
            matches!(target.as_str(), "static.crates.io" | "crates.io")
                || target.ends_with(".crates.io")
        }
        "pypi" | "pypi-files" => target == "files.pythonhosted.org" || target == "pypi.org",
        "npm" | "yarn" | "jsr" | "jsr-npm" | "deno" => {
            matches!(
                target.as_str(),
                "registry.npmjs.org"
                    | "registry.yarnpkg.com"
                    | "npm.jsr.io"
                    | "jsr.io"
                    | "deno.land"
                    | "cdn.jsdelivr.net"
                    | "objects.githubusercontent.com"
                    | "release-assets.githubusercontent.com"
            ) || target.ends_with(".githubusercontent.com")
        }
        "hf" => {
            matches!(
                target.as_str(),
                "huggingface.co"
                    | "cas-bridge.xethub.hf.co"
                    | "cdn-lfs.hf.co"
                    | "cdn-lfs-us-1.hf.co"
                    | "cdn-lfs.huggingface.co"
            ) || target.ends_with(".hf.co")
        }
        "oci-docker" | "oci-ghcr" | "oci-quay" | "oci-mcr" | "oci-gcr" | "oci-ecr-public"
        | "brew-bottles" => {
            matches!(
                target.as_str(),
                "production.cloudflare.docker.com"
                    | "objects.githubusercontent.com"
                    | "pkg-containers.githubusercontent.com"
                    | "storage.googleapis.com"
            ) || matches_suffixes(&[
                ".githubusercontent.com",
                ".docker.io",
                ".blob.core.windows.net",
                ".storage.googleapis.com",
            ])
        }
        "codeload" | "github-zipball" | "composer" | "swift" | "brew-api" | "foundry-solc"
        | "foundry-releases" | "rustup-dist" | "tectonic" | "typst" | "scarb" | "hex"
        | "cocoapods" | "git-ro" => {
            matches!(
                target.as_str(),
                "codeload.github.com"
                    | "objects.githubusercontent.com"
                    | "release-assets.githubusercontent.com"
            ) || target.ends_with(".githubusercontent.com")
        }
        "goproxy" | "gosum" => {
            matches!(target.as_str(), "proxy.golang.org" | "storage.googleapis.com")
                || target.ends_with(".storage.googleapis.com")
        }
        "pub" | "flutter-storage" => {
            matches!(target.as_str(), "pub.dev" | "storage.googleapis.com")
                || target.ends_with(".storage.googleapis.com")
        }
        "maven-central" | "apache-maven" | "google-maven" | "gradle-plugins" | "gradle-dists" => {
            matches!(
                target.as_str(),
                "repo.maven.apache.org"
                    | "repo1.maven.org"
                    | "dl.google.com"
                    | "services.gradle.org"
            )
        }
        "rubygems" => target == "fastly.rubygems.org" || target.ends_with(".rubygems.org"),
        "nuget" => target.ends_with(".blob.core.windows.net"),
        "apt-ubuntu" | "apt-ubuntu-sec" | "apt-debian" | "apk-alpine" => {
            target.ends_with(".archive.org")
        }
        _ => target.ends_with(".storage.googleapis.com") || target.ends_with(".blob.core.windows.net"),
    }
}

/// Validates whether a redirect target host on `GET`/`HEAD` is safe CDN infrastructure.
pub fn is_allowed_cdn_redirect(route_host: &str, target_host: &str) -> bool {
    if let Some(builtin) = builtin_registry_routes()
        .into_iter()
        .find(|r| r.upstream_host.eq_ignore_ascii_case(route_host))
    {
        return is_allowed_cdn_redirect_for_eco(&builtin.eco, route_host, target_host);
    }
    is_allowed_cdn_redirect_for_eco("custom", route_host, target_host)
}

struct RedirectFetchRequest<'a> {
    engine: &'a RegistryProxyEngine,
    identity: &'a AgentIdentity,
    initial_route: &'a RegistryRouteSpec,
    initial_path: &'a str,
    method: &'a str,
    client_headers: &'a HashMap<String, String>,
    body: &'a [u8],
    custom_auth: Option<&'a (String, String)>,
    is_cacheable: bool,
    allowed_scope_prefixes: &'a [String],
    body_permits: Option<tokio::sync::OwnedSemaphorePermit>,
    predecoded_gzip: Option<&'a Result<Vec<u8>, &'static str>>,
}

async fn fetch_upstream_with_redirects(
    mut req: RedirectFetchRequest<'_>,
    tls_config: &Arc<ClientConfig>,
    upstream_overrides: &Arc<RwLock<HashMap<String, (String, bool)>>>,
    mut client_stream: Option<&mut TcpStream>,
) -> Result<FetchOutcome, FetchError> {
    let initial_route = req.initial_route;
    let client_headers = req.client_headers;
    let custom_auth = req.custom_auth;
    let conn_tokens = collect_connection_header_tokens(client_headers);
    let mut cur_host = initial_route.upstream_host.clone();
    let mut cur_port = initial_route.upstream_port;
    let mut cur_tls = initial_route.upstream_tls;
    let mut cur_path = req.initial_path.to_string();
    let mut cur_method = req.method.to_string();
    let mut cur_body = req.body;
    let mut is_cross_host = false;
    let mut bearer_token_override: Option<String> = None;

    for _hop in 0..=MAX_REDIRECT_HOPS {
        // Resolve test upstream override if configured by host harness.
        let override_cfg = {
            let map = upstream_overrides.read().await;
            map.get(&cur_host).cloned()
        };
        let (dial_addr, use_tls, allow_local) = match override_cfg {
            Some((addr, ov_tls)) => (addr, ov_tls, true),
            None => (format_authority(&cur_host, cur_port), cur_tls, false),
        };

        let mut req_headers: Vec<(String, String)> = Vec::new();
        // Force uncompressed upstream payloads when gateway may rewrite metadata text or cache bytes.
        let force_identity =
            (initial_route.rewrite != MetadataRewriteMode::None && !is_cross_host) || req.is_cacheable;

        for (k, v) in client_headers {
            let low = k.to_ascii_lowercase();
            // Strip sensitive, hop-by-hop, expect, encoding, or injection headers at the proxy boundary.
            if is_hop_by_hop_or_expect_header(&low, &conn_tokens)
                || matches!(
                    low.as_str(),
                    "host"
                        | "proxy-connection"
                        | "content-length"
                        | "cookie"
                        | "set-cookie"
                        | "authorization"
                        | "x-forwarded-for"
                        | "x-forwarded-host"
                        | "x-forwarded-proto"
                        | "x-real-ip"
                )
                || low.starts_with("x-aegis-")
                || custom_auth
                    .is_some_and(|(auth_hdr, _)| k.eq_ignore_ascii_case(auth_hdr))
            {
                continue;
            }
            if force_identity && low == "accept-encoding" {
                continue;
            }
            req_headers.push((k.clone(), v.clone()));
        }
        if force_identity {
            req_headers.push(("Accept-Encoding".to_string(), "identity".to_string()));
        }
        if !is_cross_host {
            if let Some((hdr_name, secret_val)) = custom_auth {
                if is_valid_custom_auth_header_name(hdr_name) {
                    req_headers.push((hdr_name.clone(), secret_val.clone()));
                }
            }
        }
        if let Some(ref tok) = bearer_token_override {
            req_headers.push(("Authorization".to_string(), format!("Bearer {tok}")));
        }

        let outcome = send_single_http_request(
            SingleUpstreamRequest {
                dial_addr: &dial_addr,
                allow_override_local: allow_local,
                use_tls,
                server_name: &cur_host,
                method: &cur_method,
                path: &cur_path,
                headers: &req_headers,
                body: cur_body,
            },
            tls_config,
            client_stream.as_deref_mut(),
            req.body_permits.take(),
        )
        .await
        .map_err(FetchError::Upstream)?;

        let resp = match outcome {
            streamed @ FetchOutcome::Streamed { .. } => return Ok(streamed),
            FetchOutcome::Buffered(r) => r,
        };

        // Handle 401 anonymous public OCI Bearer challenge transparently (1-shot per hop).
        if resp.status == 401
            && bearer_token_override.is_none()
            && !is_cross_host
            && initial_route.eco.starts_with("oci-")
        {
            if let Some(www_auth) = resp
                .extra_headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("www-authenticate"))
                .map(|(_, v)| v.as_str())
            {
                if let Some(tok) =
                    try_fetch_oci_anonymous_token(www_auth, tls_config, upstream_overrides).await
                {
                    bearer_token_override = Some(tok);
                    continue;
                }
            }
        }

        // Handle HTTP 301/302/303/307/308 redirects inside the gateway.
        if matches!(resp.status, 301 | 302 | 303 | 307 | 308) {
            let Some(location) = resp
                .extra_headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("location"))
                .map(|(_, v)| v.trim().to_string())
            else {
                return Ok(FetchOutcome::Buffered(resp));
            };
            let (next_host, next_port, next_tls, next_path) =
                resolve_redirect_location(&cur_host, cur_port, cur_tls, &location)
                    .map_err(FetchError::BlockedRedirect)?;
            // Only validate CDN allowlist on cross-host jumps unless test override exists for target host
            let target_has_override = upstream_overrides.read().await.contains_key(&next_host);
            if !next_tls && !target_has_override {
                return Err(FetchError::BlockedRedirect(format!(
                    "Downgrade redirect to non-HTTPS location '{location}' blocked"
                )));
            }
            if !target_has_override && next_port != 443 {
                return Err(FetchError::BlockedRedirect(format!(
                    "Redirect to non-443 port {next_port} blocked"
                )));
            }
            if !target_has_override
                && !is_allowed_cdn_redirect_for_eco(
                    &initial_route.eco,
                    &initial_route.upstream_host,
                    &next_host,
                )
            {
                return Err(FetchError::BlockedRedirect(format!(
                    "Redirect target '{next_host}' is not an allowed CDN for '{}'",
                    initial_route.eco
                )));
            }
            if has_path_traversal(&next_path) {
                return Err(FetchError::BlockedRedirect(format!(
                    "Redirect path traversal in '{location}' blocked"
                )));
            }
            if has_bound_secret_placeholder(&next_path).is_some()
                || !detect_dlp_patterns(&next_path).is_empty()
            {
                return Err(FetchError::BlockedRedirect(format!(
                    "Redirect target path '{next_path}' failed DLP validation"
                )));
            }
            if resp.status == 303
                || (matches!(resp.status, 301 | 302) && cur_method.eq_ignore_ascii_case("POST"))
            {
                cur_method = "GET".to_string();
                cur_body = &[];
            }
            let stays_on_initial_host = next_host.eq_ignore_ascii_case(&initial_route.upstream_host)
                && next_port == initial_route.upstream_port;
            if stays_on_initial_host {
                if initial_route.eco == "git-ro" {
                    let git_subpath = format!("/{}{}", initial_route.upstream_host, next_path);
                    req.engine
                        .authorize_git_ro_with_predecoded(
                            req.identity,
                            &git_subpath,
                            &cur_method,
                            client_headers,
                            cur_body,
                            req.predecoded_gzip,
                            &[],
                        )
                        .map_err(|deny| FetchError::BlockedRedirect(deny.reason))?;
                }
                if let Some(ref prefix) = initial_route.required_path_prefix {
                    if !next_path.starts_with(prefix) {
                        return Err(FetchError::BlockedRedirect(format!(
                            "Redirect path '{next_path}' outside allowed prefix '{prefix}' for '{}'",
                            initial_route.eco
                        )));
                    }
                }
                if initial_route.eco == "github-zipball" && !is_safe_github_archive_path(&next_path) {
                    return Err(FetchError::BlockedRedirect(format!(
                        "Redirect path '{next_path}' outside allowed archive routes for github-zipball"
                    )));
                }
                if !req.allowed_scope_prefixes.is_empty() {
                    let norm_next = AegisEgressGateway::normalize_request_path(&next_path);
                    if has_unsafe_scoped_path(&next_path)
                        || !req
                            .allowed_scope_prefixes
                            .iter()
                            .any(|p| AegisEgressGateway::path_matches_prefix(&norm_next, p))
                    {
                        return Err(FetchError::BlockedRedirect(format!(
                            "Redirect path '{next_path}' outside secret scope prefix"
                        )));
                    }
                }
            } else {
                if matches!(resp.status, 307 | 308)
                    && cur_method.eq_ignore_ascii_case("POST")
                    && !cur_body.is_empty()
                {
                    return Err(FetchError::BlockedRedirect(
                        "Cross-host 307/308 redirect with non-empty POST body blocked".to_string(),
                    ));
                }
                if initial_route.eco == "git-ro" && cur_method.eq_ignore_ascii_case("POST") {
                    return Err(FetchError::BlockedRedirect(
                        "Cross-host POST redirect blocked on git-ro".to_string(),
                    ));
                }
                is_cross_host = true;
                bearer_token_override = None;
            }
            cur_host = next_host;
            cur_port = next_port;
            cur_tls = next_tls;
            cur_path = next_path;
            continue;
        }

        return Ok(FetchOutcome::Buffered(resp));
    }

    Err(FetchError::BlockedRedirect(format!(
        "Exceeded maximum {MAX_REDIRECT_HOPS} CDN redirect hops"
    )))
}

async fn try_fetch_oci_anonymous_token(
    www_authenticate: &str,
    tls_config: &Arc<ClientConfig>,
    upstream_overrides: &Arc<RwLock<HashMap<String, (String, bool)>>>,
) -> Option<String> {
    let bearer_params = www_authenticate
        .strip_prefix("Bearer ")
        .or_else(|| www_authenticate.strip_prefix("bearer "))?;
    let realm = extract_auth_param(bearer_params, "realm")?;
    let (host, port, _base) = parse_https_upstream_url(&realm).ok()?;
    let lower_host = host.to_ascii_lowercase();
    if !matches!(
        lower_host.as_str(),
        "auth.docker.io" | "ghcr.io" | "quay.io" | "public.ecr.aws" | "mcr.microsoft.com"
    ) && !upstream_overrides.read().await.contains_key(&lower_host)
    {
        return None;
    }
    let service = extract_auth_param(bearer_params, "service");
    let scope = extract_auth_param(bearer_params, "scope");
    let base_path = realm
        .strip_prefix("https://")
        .and_then(|s| s.find('/').map(|i| &s[i..]))
        .unwrap_or("/token");
    let mut url_path = base_path.to_string();
    let mut sep = if url_path.contains('?') { '&' } else { '?' };
    if let Some(svc) = service {
        url_path.push(sep);
        url_path.push_str("service=");
        url_path.push_str(&pct_encode_query_val(&svc));
        sep = '&';
    }
    if let Some(scp) = scope {
        url_path.push(sep);
        url_path.push_str("scope=");
        url_path.push_str(&pct_encode_query_val(&scp));
    }

    let ov = upstream_overrides.read().await.get(&lower_host).cloned();
    let (dial_addr, use_tls, allow_local) = match ov {
        Some((addr, t)) => (addr, t, true),
        None => (format_authority(&lower_host, port), true, false),
    };
    let outcome = send_single_http_request(
        SingleUpstreamRequest {
            dial_addr: &dial_addr,
            allow_override_local: allow_local,
            use_tls,
            server_name: &lower_host,
            method: "GET",
            path: &url_path,
            headers: &[("Accept".to_string(), "application/json".to_string())],
            body: &[],
        },
        tls_config,
        None,
        None,
    )
    .await
    .ok()?;
    let FetchOutcome::Buffered(resp) = outcome else {
        return None;
    };
    if resp.status != 200 {
        return None;
    }
    let val: serde_json::Value = serde_json::from_slice(&resp.body).ok()?;
    val.get("token")
        .or_else(|| val.get("access_token"))
        .and_then(|v| v.as_str())
        .map(str::to_string)
}

struct SingleUpstreamRequest<'a> {
    dial_addr: &'a str,
    allow_override_local: bool,
    use_tls: bool,
    server_name: &'a str,
    method: &'a str,
    path: &'a str,
    headers: &'a [(String, String)],
    body: &'a [u8],
}

async fn send_single_http_request(
    req: SingleUpstreamRequest<'_>,
    tls_config: &Arc<ClientConfig>,
    client_stream: Option<&mut TcpStream>,
    body_permits: Option<tokio::sync::OwnedSemaphorePermit>,
) -> anyhow::Result<FetchOutcome> {
    if req
        .method
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '\0')
        || req
            .path
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\0')
        || req
            .server_name
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\0')
    {
        bail!("Invalid control or whitespace characters in upstream HTTP request target");
    }

    let target = UpstreamDialTarget {
        upstream_addr: req.dial_addr,
        allow_override_local: req.allow_override_local,
        use_tls: req.use_tls,
        server_name: req.server_name,
        domain: req.server_name,
    };
    let mut upstream = connect_upstream_stream(&target, tls_config, 3).await?;

    let mut raw_req = format!("{} {} HTTP/1.1\r\nHost: {}\r\n", req.method, req.path, req.server_name);
    let mut has_ua = false;
    for (k, v) in req.headers {
        if k.eq_ignore_ascii_case("user-agent") {
            has_ua = true;
        }
        if !is_valid_http_header_name(k)
            || v.chars().any(|c| matches!(c, '\r' | '\n' | '\0'))
        {
            continue;
        }
        raw_req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !has_ua {
        raw_req.push_str("User-Agent: aegis-os-registry-proxy/0.16\r\n");
    }
    if !req.body.is_empty() {
        raw_req.push_str(&format!("Content-Length: {}\r\n", req.body.len()));
    } else if matches!(req.method, "POST") {
        raw_req.push_str("Content-Length: 0\r\n");
    }
    raw_req.push_str("Connection: close\r\n\r\n");

    execute_http_exchange(
        &mut *upstream,
        raw_req.as_bytes(),
        req.body,
        req.method,
        client_stream,
        body_permits,
    )
    .await
}

async fn execute_http_exchange<S>(
    stream: &mut S,
    req_head: &[u8],
    req_body: &[u8],
    method: &str,
    client_stream: Option<&mut TcpStream>,
    body_permits: Option<tokio::sync::OwnedSemaphorePermit>,
) -> anyhow::Result<FetchOutcome>
where
    S: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    tokio::time::timeout(UPSTREAM_IO_TIMEOUT, async {
        stream.write_all(req_head).await?;
        if !req_body.is_empty() {
            stream.write_all(req_body).await?;
        }
        stream.flush().await
    })
    .await
    .map_err(|_| anyhow::anyhow!("upstream HTTP write timed out"))??;
    drop(body_permits);

    // Read response headers up to `\r\n\r\n` (cap 128 KiB), looping past up to 4 `1xx`
    // interim responses before reading the final response.
    let mut pending_raw = Vec::with_capacity(8192);
    let mut buf = [0u8; 8192];
    let mut interim_count = 0usize;
    let (status, reason_phrase, header_bytes, remainder) = loop {
        let header_end = loop {
            if let Some(pos) = find_double_crlf(&pending_raw) {
                break pos;
            }
            if pending_raw.len() > 128 * 1024 {
                bail!("upstream HTTP response headers exceed 128 KiB");
            }
            let n = tokio::time::timeout(UPSTREAM_IO_TIMEOUT, stream.read(&mut buf))
                .await
                .map_err(|_| anyhow::anyhow!("upstream HTTP response read timed out"))??;
            if n == 0 {
                bail!("upstream closed connection before completing HTTP headers");
            }
            pending_raw.extend_from_slice(&buf[..n]);
        };

        let header_bytes = pending_raw[..header_end].to_vec();
        let remainder = pending_raw[header_end + 4..].to_vec();
        let header_text = String::from_utf8_lossy(&header_bytes);
        let mut lines = header_text.split("\r\n");
        let status_line = lines.next().unwrap_or("");
        let (status, reason_phrase) = parse_status_line(status_line)?;
        if (100..200).contains(&status) && status != 101 {
            if interim_count >= 4 {
                bail!("upstream sent too many 1xx interim HTTP responses");
            }
            interim_count += 1;
            pending_raw = remainder;
            continue;
        }
        break (status, reason_phrase, header_bytes, remainder);
    };

    let header_text = String::from_utf8_lossy(&header_bytes);
    let mut lines = header_text.split("\r\n");
    let _status_line = lines.next();

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut content_type: Option<String> = None;
    let mut extra_headers: Vec<(String, String)> = Vec::new();

    for line in lines {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        let low = key.to_ascii_lowercase();
        if low == "content-length" {
            if let Ok(n) = val.parse::<usize>() {
                content_length = Some(n);
            }
        } else if low == "transfer-encoding" {
            if val.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            }
        } else if low == "content-type" {
            content_type = Some(val.to_string());
        } else if matches!(
            low.as_str(),
            "location"
                | "www-authenticate"
                | "etag"
                | "content-encoding"
                | "docker-content-digest"
                | "cache-control"
        ) {
            extra_headers.push((key.to_string(), val.to_string()));
        }
    }

    if let (Some(client), Some(cl)) = (client_stream, content_length) {
        if status == 200 && !is_chunked && method != "HEAD" && cl > MAX_BUFFERED_RESPONSE_BYTES {
            let mut head = format!("HTTP/1.1 {status} {reason_phrase}\r\n");
            if let Some(ref ct) = content_type {
                head.push_str(&format!("Content-Type: {ct}\r\n"));
            }
            for (k, v) in &extra_headers {
                if !k.eq_ignore_ascii_case("location") && !k.eq_ignore_ascii_case("set-cookie") {
                    head.push_str(&format!("{k}: {v}\r\n"));
                }
            }
            head.push_str(&format!(
                "Content-Length: {cl}\r\nX-Aegis-Registry-Proxy: read-only\r\nConnection: close\r\n\r\n"
            ));
            crate::http_proto::write_all_with_timeout(client, head.as_bytes()).await?;
            let initial_len = remainder.len().min(cl);
            if initial_len > 0 {
                crate::http_proto::write_all_with_timeout(client, &remainder[..initial_len]).await?;
            }
            let remaining = (cl - initial_len) as u64;
            if remaining > 0 {
                let mut capped = stream.take(remaining);
                let copied = tokio::time::timeout(
                    std::time::Duration::from_secs(600),
                    tokio::io::copy(&mut capped, client),
                )
                .await
                .map_err(|_| anyhow::anyhow!("streaming large registry artifact timed out"))??;
                if copied != remaining {
                    bail!(
                        "upstream truncated large artifact stream after {} of {} bytes",
                        initial_len as u64 + copied,
                        cl
                    );
                }
            }
            crate::http_proto::flush_with_timeout(client).await?;
            return Ok(FetchOutcome::Streamed {
                status,
                bytes_sent: cl as u64,
            });
        }
    }

    let body = if method == "HEAD" || matches!(status, 204 | 304) || (100..200).contains(&status) {
        Vec::new()
    } else if is_chunked {
        let mut wire = remainder;
        read_to_cap(stream, &mut wire, MAX_BUFFERED_RESPONSE_BYTES + 1024 * 1024).await?;
        decode_chunked_body(&wire)?
    } else if let Some(cl) = content_length {
        if cl > MAX_BUFFERED_RESPONSE_BYTES {
            bail!("upstream artifact size {cl} exceeds {MAX_BUFFERED_RESPONSE_BYTES} byte buffer limit");
        }
        let mut body_buf = remainder;
        while body_buf.len() < cl {
            let need = cl - body_buf.len();
            let take = need.min(buf.len());
            let n = tokio::time::timeout(UPSTREAM_IO_TIMEOUT, stream.read(&mut buf[..take]))
                .await
                .map_err(|_| anyhow::anyhow!("upstream HTTP body read timed out"))??;
            if n == 0 {
                break;
            }
            body_buf.extend_from_slice(&buf[..n]);
        }
        if body_buf.len() != cl {
            bail!(
                "upstream HTTP body length {} does not match Content-Length {}",
                body_buf.len(),
                cl
            );
        }
        body_buf
    } else {
        let mut body_buf = remainder;
        read_to_cap(stream, &mut body_buf, MAX_BUFFERED_RESPONSE_BYTES).await?;
        body_buf
    };

    Ok(FetchOutcome::Buffered(FetchedHttpResponse {
        status,
        reason_phrase,
        content_type,
        extra_headers,
        body,
    }))
}

async fn read_to_cap<S>(stream: &mut S, out: &mut Vec<u8>, cap: usize) -> anyhow::Result<()>
where
    S: AsyncRead + Unpin + ?Sized,
{
    let mut buf = [0u8; 16384];
    loop {
        if out.len() >= cap {
            bail!("upstream response exceeded buffer cap of {cap} bytes");
        }
        let n = tokio::time::timeout(UPSTREAM_IO_TIMEOUT, stream.read(&mut buf))
            .await
            .map_err(|_| anyhow::anyhow!("upstream HTTP body read timed out"))??;
        if n == 0 {
            break;
        }
        let allow = (cap - out.len()).min(n);
        out.extend_from_slice(&buf[..allow]);
    }
    Ok(())
}

async fn write_upstream_response(
    stream: &mut TcpStream,
    resp: &FetchedHttpResponse,
    method: &str,
) -> std::io::Result<()> {
    let mut head = format!("HTTP/1.1 {} {}\r\n", resp.status, resp.reason_phrase);
    if let Some(ref ct) = resp.content_type {
        head.push_str(&format!("Content-Type: {ct}\r\n"));
    }
    for (k, v) in &resp.extra_headers {
        // Never leak upstream cookies or Location back as external links.
        if !k.eq_ignore_ascii_case("location") && !k.eq_ignore_ascii_case("set-cookie") {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    if method != "HEAD" {
        head.push_str(&format!("Content-Length: {}\r\n", resp.body.len()));
    } else {
        head.push_str("Content-Length: 0\r\n");
    }
    head.push_str("X-Aegis-Registry-Proxy: read-only\r\nConnection: close\r\n\r\n");
    crate::http_proto::write_all_with_timeout(stream, head.as_bytes()).await?;
    if method != "HEAD" && !resp.body.is_empty() {
        crate::http_proto::write_all_with_timeout(stream, &resp.body).await?;
    }
    crate::http_proto::flush_with_timeout(stream).await
}

async fn write_ok_binary_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nX-Aegis-Registry-Proxy: read-only\r\nX-Aegis-Registry-Cache: HIT\r\nConnection: close\r\n\r\n",
        body.len()
    );
    crate::http_proto::write_all_with_timeout(stream, head.as_bytes()).await?;
    crate::http_proto::write_all_with_timeout(stream, body).await?;
    crate::http_proto::flush_with_timeout(stream).await
}

async fn write_json_error(stream: &mut TcpStream, status: u16, mut payload: serde_json::Value) {
    let code_opt = payload
        .get("egress")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    if let Some(obj) = payload.as_object_mut() {
        if !obj.contains_key("error") {
            let reason_text = obj
                .get("reason")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let err_str = match (code_opt.as_deref(), reason_text) {
                (Some(code), Some(reason)) if !reason.is_empty() => format!("[aegis:{code}] {reason}"),
                (Some(code), _) => code.to_string(),
                (None, Some(reason)) => reason,
                (None, None) => format!("HTTP {status}"),
            };
            obj.insert("error".to_string(), serde_json::Value::String(err_str));
        }
    }
    let body = payload.to_string();
    let base_reason = match status {
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        415 => "Unsupported Media Type",
        429 => "Too Many Requests",
        502 => "Bad Gateway",
        _ => "Error",
    };
    let reason = match code_opt {
        Some(code) => {
            let clean_code: String = code
                .chars()
                .filter(|c| c.is_ascii_graphic() || *c == ' ')
                .take(64)
                .collect();
            if clean_code.is_empty() {
                base_reason.to_string()
            } else {
                format!("{base_reason} (aegis: {clean_code})")
            }
        }
        None => base_reason.to_string(),
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = crate::http_proto::write_all_with_timeout(stream, head.as_bytes()).await;
    let _ = write_and_flush_with_timeout(stream, body.as_bytes()).await;
}

async fn emit_event(sink: &Arc<RwLock<Option<EgressEventSink>>>, ev: EgressGuardEvent) {
    if let Some(cb) = sink.read().await.clone() {
        cb(ev);
    }
}

fn check_outbound_dlp_with_predecoded(
    org_id: &str,
    target_host: &str,
    path: &str,
    headers: &HashMap<String, String>,
    body: &[u8],
    predecoded_gzip: Option<&Result<Vec<u8>, &'static str>>,
    vault_entries: &[(&String, &SecretVaultEntry)],
) -> Result<(), RegistryDenyReason> {
    let org_prefix = format!("{org_id}::");
    let inspect_str = |text: &str| -> Option<String> {
        if text.is_empty() {
            return None;
        }
        let check_vault = |candidate: &str| -> Option<String> {
            if has_bound_secret_placeholder(candidate).is_some() {
                return Some("$AOS_SECRET_*".to_string());
            }
            for &(k, entry) in vault_entries {
                if k.starts_with(&org_prefix)
                    && !entry.real_secret_value.is_empty()
                    && candidate.contains(&entry.real_secret_value)
                {
                    return Some(entry.placeholder.clone());
                }
            }
            None
        };
        if let Some(hit) = check_vault(text) {
            return Some(hit);
        }
        if text.contains('%') {
            let decoded = percent_decode_lossy(text);
            if let Some(hit) = check_vault(&decoded) {
                return Some(hit);
            }
        }
        if text.contains('+') {
            let decoded = percent_decode_form_lossy(text);
            if let Some(hit) = check_vault(&decoded) {
                return Some(hit);
            }
        }
        detect_dlp_patterns(text)
            .into_iter()
            .next()
            .map(str::to_string)
    };

    if let Some(hit) = inspect_str(path) {
        return Err(RegistryDenyReason::denied(
            403,
            "dlp_violation",
            format!("Outbound credential pattern '{hit}' blocked on {target_host}"),
        ));
    }
    for (k, v) in headers {
        let low = k.to_ascii_lowercase();
        if matches!(low.as_str(), "host" | "authorization" | "cookie") {
            continue;
        }
        if let Some(hit) = inspect_str(v) {
            return Err(RegistryDenyReason::denied(
                403,
                "dlp_violation",
                format!("Outbound credential pattern '{hit}' blocked in header '{k}'"),
            ));
        }
    }
    if !body.is_empty() {
        let encoding = parse_supported_content_encoding(headers).map_err(|err| {
            RegistryDenyReason::denied(415, "unsupported_content_encoding", err)
        })?;
        let is_gzip = encoding == ContentEncodingKind::Gzip
            || body.starts_with(&[0x1f, 0x8b, 0x08]);
        let decoded_text = if is_gzip {
            let plain_res: Result<std::borrow::Cow<'_, [u8]>, &'static str> = match predecoded_gzip {
                Some(Ok(plain)) => Ok(std::borrow::Cow::Borrowed(plain.as_slice())),
                Some(Err(e)) => Err(*e),
                None => gunzip_bounded(body, MAX_PROXY_BODY_BYTES).map(std::borrow::Cow::Owned),
            };
            match plain_res {
                Ok(plain) => String::from_utf8_lossy(plain.as_ref()).into_owned(),
                Err(_) if encoding == ContentEncodingKind::Gzip => {
                    return Err(RegistryDenyReason::denied(
                        403,
                        "dlp_violation",
                        "Outbound gzip request body failed bounded DLP inspection",
                    ));
                }
                Err(_) => String::from_utf8_lossy(body).into_owned(),
            }
        } else {
            String::from_utf8_lossy(body).into_owned()
        };
        if let Some(hit) = inspect_str(&decoded_text) {
            return Err(RegistryDenyReason::denied(
                403,
                "dlp_violation",
                format!("Outbound credential pattern '{hit}' blocked in request body"),
            ));
        }
    }
    Ok(())
}

fn build_local_proxy_base(headers: &HashMap<String, String>, fallback: &str) -> String {
    let host = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.trim())
        .filter(|h| !h.is_empty() && h.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b':' | b'[' | b']' | b'-')))
        .unwrap_or(fallback);
    format!("http://{host}")
}

fn format_authority(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn combine_upstream_path(route: &RegistryRouteSpec, subpath: &str) -> String {
    match route.upstream_base_path {
        Some(ref base) if !base.is_empty() => {
            let trimmed_base = base.trim_end_matches('/');
            if subpath.starts_with('/') {
                format!("{trimmed_base}{subpath}")
            } else {
                format!("{trimmed_base}/{subpath}")
            }
        }
        _ => subpath.to_string(),
    }
}

fn is_builtin_or_reserved_route_name(name: &str) -> bool {
    matches!(name, "git-ro" | "git" | "cargo" | "go")
        || builtin_registry_routes()
            .into_iter()
            .any(|r| r.eco == name)
}

fn is_valid_route_segment(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn is_safe_hostname(h: &str) -> bool {
    !h.is_empty()
        && !h.contains("..")
        && h.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
}

fn has_path_traversal(path: &str) -> bool {
    let no_q = path.split('?').next().unwrap_or(path);
    let mut current = no_q.to_string();
    for _ in 0..3 {
        if current.contains('\0') {
            return true;
        }
        let normalized = current.replace('\\', "/");
        if normalized.split('/').any(|seg| seg == ".." || seg.contains('\0')) {
            return true;
        }
        let decoded = percent_decode_lossy(&current).into_owned();
        if decoded == current {
            break;
        }
        current = decoded;
    }
    if current.contains('\0') {
        return true;
    }
    current
        .replace('\\', "/")
        .split('/')
        .any(|seg| seg == ".." || seg.contains('\0'))
}

fn is_safe_github_archive_path(path: &str) -> bool {
    let no_q = path.split('?').next().unwrap_or(path);
    let mut parts = no_q.trim_start_matches('/').split('/');
    matches!(
        (parts.next(), parts.next(), parts.next(), parts.next()),
        (Some("repos"), Some(owner), Some(repo), Some("zipball" | "tarball"))
        if !owner.is_empty() && !repo.is_empty()
    )
}

fn is_allowed_git_ro_host(host: &str, extra_hosts: &HashSet<String>) -> bool {
    matches!(
        host,
        "github.com" | "gitlab.com" | "bitbucket.org" | "codeberg.org" | "git.sr.ht"
    ) || extra_hosts.contains(host)
}

fn extract_git_repo_slug(repo_tail: &str) -> Option<&str> {
    let markers = [
        "/info/refs",
        "/git-upload-pack",
        "/HEAD",
        "/objects/",
        "/archive/",
    ];
    for m in markers {
        if let Some(pos) = repo_tail.find(m) {
            let prefix = &repo_tail[..pos];
            let clean = prefix.strip_suffix(".git").unwrap_or(prefix);
            if clean.contains('/') {
                return Some(clean);
            }
        }
    }
    None
}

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

fn parse_https_upstream_url(raw: &str) -> anyhow::Result<(String, u16, Option<String>)> {
    if raw
        .chars()
        .any(|c| matches!(c, '\r' | '\n' | '\0') || c.is_control())
    {
        bail!("Control characters rejected in custom registry upstream URL");
    }
    let trimmed = raw.trim().trim_end_matches('/');
    let rest = trimmed
        .strip_prefix("https://")
        .ok_or_else(|| anyhow::anyhow!("Custom registry upstream must use https://: {raw}"))?;
    if rest.chars().any(|c| c.is_whitespace() || c.is_control() || c == '\0') {
        bail!("Whitespace or control characters rejected in custom registry upstream URL '{raw}'");
    }
    let (authority, base_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], Some(rest[idx..].to_string())),
        None => (rest, None),
    };
    let (host, port) = if let Some((h, ps)) = authority.rsplit_once(':') {
        let p = ps.parse::<u16>()?;
        (h.to_string(), p)
    } else {
        (authority.to_string(), 443)
    };
    if host
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '\0')
        || !is_safe_hostname(&host)
    {
        bail!("Unsafe custom registry hostname '{host}'");
    }
    if let Some(ref bp) = base_path {
        if bp
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\0')
            || has_path_traversal(bp)
            || bp.contains("..")
        {
            bail!("Unsafe custom registry base_path '{bp}'");
        }
    }
    Ok((host.to_ascii_lowercase(), port, base_path))
}

fn is_valid_http_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn is_valid_custom_auth_header_name(name: &str) -> bool {
    if !is_valid_http_header_name(name) {
        return false;
    }
    let low = name.to_ascii_lowercase();
    !matches!(
        low.as_str(),
        "host"
            | "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "expect"
            | "content-length"
            | "cookie"
            | "set-cookie"
            | "x-forwarded-for"
            | "x-forwarded-host"
            | "x-forwarded-proto"
            | "x-real-ip"
    ) && !low.starts_with("x-aegis-")
}

fn has_disallowed_git_post_command(body: &[u8]) -> bool {
    let mut i = 0usize;
    while i < body.len() {
        if body[i..].starts_with(b"command=") {
            let val_start = i + b"command=".len();
            let mut val_end = val_start;
            while val_end < body.len()
                && !matches!(body[val_end], b'\n' | b'\r' | 0 | b' ' | b'&' | b'\t')
            {
                val_end += 1;
            }
            let cmd = &body[val_start..val_end];
            if cmd != b"ls-refs" && cmd != b"fetch" && cmd != b"object-info" {
                return true;
            }
            i = val_end;
        } else {
            i += 1;
        }
    }
    false
}

fn resolve_redirect_location(
    cur_host: &str,
    cur_port: u16,
    cur_tls: bool,
    location: &str,
) -> Result<(String, u16, bool, String), String> {
    if location.is_empty()
        || location.contains('\r')
        || location.contains('\n')
        || location.contains('\0')
        || location.chars().any(char::is_whitespace)
    {
        return Err(format!("Malformed or whitespace-bearing redirect Location '{location}'"));
    }
    if location.starts_with("//") {
        return Err(format!("Protocol-relative redirect '{location}' blocked"));
    }
    if location.starts_with('/') {
        let path_part = location.split(['?', '#']).next().unwrap_or(location);
        if path_part.contains("//") {
            return Err(format!("Ambiguous '//' path in redirect '{location}'"));
        }
        return Ok((cur_host.to_string(), cur_port, cur_tls, location.to_string()));
    }
    let (tls, default_port, rest) = if let Some(r) = location.strip_prefix("https://") {
        (true, 443, r)
    } else if let Some(r) = location.strip_prefix("http://") {
        (false, 80, r)
    } else {
        return Err(format!("Unsupported redirect URL '{location}'"));
    };
    let (authority, path) = match rest.find(['/', '?', '#']) {
        Some(idx) => {
            if rest.as_bytes()[idx] == b'/' {
                (&rest[..idx], rest[idx..].to_string())
            } else {
                (&rest[..idx], format!("/{}", &rest[idx..]))
            }
        }
        None => (rest, "/".to_string()),
    };
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('[')
        || authority.contains(']')
        || authority.contains('\\')
        || authority.matches(':').count() > 1
    {
        return Err(format!("Invalid authority in redirect '{location}'"));
    }
    let path_part = path.split(['?', '#']).next().unwrap_or(&path);
    if path_part.contains("//") {
        return Err(format!("Ambiguous '//' path in redirect '{location}'"));
    }
    let (host, port) = if let Some((h, ps)) = authority.split_once(':') {
        let p = ps
            .parse::<u16>()
            .map_err(|_| format!("Invalid port in redirect '{location}'"))?;
        (h.to_ascii_lowercase(), p)
    } else {
        (authority.to_ascii_lowercase(), default_port)
    };
    if !is_safe_hostname(&host) {
        return Err(format!("Unsafe hostname in redirect '{location}'"));
    }
    Ok((host, port, tls, path))
}

fn contains_ascii_ci(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_status_line(line: &str) -> anyhow::Result<(u16, String)> {
    let mut parts = line.splitn(3, ' ');
    let _proto = parts.next().unwrap_or("");
    let code_str = parts
        .next()
        .ok_or_else(|| anyhow::anyhow!("malformed upstream HTTP status line: {line}"))?;
    let code: u16 = code_str.parse()?;
    let phrase = parts.next().unwrap_or("OK").to_string();
    Ok((code, phrase))
}

fn decode_chunked_body(raw: &[u8]) -> anyhow::Result<Vec<u8>> {
    let mut dec = crate::breaker::HttpChunkedDecoder::new();
    let mut out = Vec::new();
    for chunk in raw.chunks(64 * 1024) {
        let part = dec
            .push(chunk)
            .map_err(|e| anyhow::anyhow!("malformed HTTP chunked response: {e}"))?;
        if out.len().saturating_add(part.len()) > MAX_BUFFERED_RESPONSE_BYTES {
            bail!("chunked response exceeds maximum buffer size");
        }
        out.extend_from_slice(&part);
    }
    if !dec.is_done() {
        bail!("truncated HTTP chunked response");
    }
    Ok(out)
}

fn extract_auth_param(params: &str, key: &str) -> Option<String> {
    let pat = format!("{key}=\"");
    let idx = params.find(&pat)?;
    let after = &params[idx + pat.len()..];
    let end = after.find('"')?;
    Some(after[..end].to_string())
}

fn pct_encode_query_val(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for b in v.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

fn is_immutable_artifact_path(route: &RegistryRouteSpec, upstream_path: &str) -> bool {
    let path_no_q = upstream_path.split('?').next().unwrap_or(upstream_path);
    if matches!(route.eco.as_str(), "pypi-files" | "cargo-dl" | "codeload") {
        return true;
    }
    if path_no_q.contains("/blobs/sha256:") || path_no_q.contains("/@v/v") {
        return path_no_q.ends_with(".zip")
            || path_no_q.ends_with(".mod")
            || path_no_q.ends_with(".info")
            || path_no_q.contains("/blobs/sha256:");
    }
    [
        ".crate", ".tgz", ".tar.gz", ".tar.xz", ".tar.zst", ".whl", ".zip", ".gem", ".nupkg",
        ".jar", ".aar", ".pom", ".module", ".deb", ".apk", ".bottle.tar.gz", ".tar",
    ]
    .iter()
    .any(|ext| path_no_q.ends_with(ext))
}

fn read_cached_artifact(cache_dir: &Path, key: &str) -> Option<(String, Vec<u8>)> {
    let sub = cache_dir.join(&key[..2]);
    let body_path = sub.join(format!("{key}.body"));
    let ctype_path = sub.join(format!("{key}.ctype"));
    let bytes = std::fs::read(&body_path).ok()?;
    let ctype = std::fs::read_to_string(&ctype_path)
        .unwrap_or_else(|_| "application/octet-stream".to_string());
    Some((ctype.trim().to_string(), bytes))
}

static CACHE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn write_cached_artifact(
    cache_dir: &Path,
    key: &str,
    ctype: &str,
    bytes: &[u8],
    max_cache_bytes: u64,
) -> anyhow::Result<()> {
    let sub = cache_dir.join(&key[..2]);
    std::fs::create_dir_all(&sub)?;
    let seq = CACHE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tmp_body = sub.join(format!("{key}.body.tmp.{pid}.{seq}"));
    let tmp_ctype = sub.join(format!("{key}.ctype.tmp.{pid}.{seq}"));
    let res = (|| -> anyhow::Result<()> {
        std::fs::write(&tmp_body, bytes)?;
        std::fs::write(&tmp_ctype, ctype.as_bytes())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp_body, std::fs::Permissions::from_mode(0o444));
            let _ = std::fs::set_permissions(&tmp_ctype, std::fs::Permissions::from_mode(0o444));
        }
        std::fs::rename(&tmp_body, sub.join(format!("{key}.body")))?;
        std::fs::rename(&tmp_ctype, sub.join(format!("{key}.ctype")))?;
        Ok(())
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp_body);
        let _ = std::fs::remove_file(&tmp_ctype);
    }
    res?;
    if max_cache_bytes > 0 {
        enforce_cache_budget(cache_dir, max_cache_bytes);
    }
    Ok(())
}

fn enforce_cache_budget(cache_dir: &Path, max_bytes: u64) {
    let Ok(buckets) = std::fs::read_dir(cache_dir) else {
        return;
    };
    let mut files: Vec<(SystemTime, u64, PathBuf)> = Vec::new();
    let mut total: u64 = 0;
    for b in buckets.flatten() {
        let bp = b.path();
        if !bp.is_dir() {
            continue;
        }
        let Ok(items) = std::fs::read_dir(&bp) else {
            continue;
        };
        for item in items.flatten() {
            let p = item.path();
            if p.extension().and_then(|e| e.to_str()) != Some("body") {
                continue;
            }
            if let Ok(meta) = item.metadata() {
                let len = meta.len();
                let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
                total = total.saturating_add(len);
                files.push((mtime, len, p));
            }
        }
    }
    if total <= max_bytes {
        return;
    }
    files.sort_by_key(|(m, _, _)| *m);
    for (_mtime, len, body_path) in files {
        if total <= max_bytes {
            break;
        }
        let _ = std::fs::remove_file(&body_path);
        let ctype_path = body_path.with_extension("ctype");
        let _ = std::fs::remove_file(ctype_path);
        total = total.saturating_sub(len);
    }
}

// ---------- Ecosystem lockfile URL/path parsers ----------

fn parse_cargo_dl_pkg_ver(path: &str) -> Option<(String, String)> {
    // `/crates/{name}/{name}-{ver}.crate` OR `/api/v1/crates/{name}/{ver}/download`
    let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    if parts.len() >= 5 && parts[0] == "api" && parts[1] == "v1" && parts[2] == "crates" {
        return Some((parts[3].to_string(), parts[4].to_string()));
    }
    if parts.len() >= 3 && parts[0] == "crates" {
        let pkg = parts[1];
        let file = parts[2];
        if let Some(rest) = file.strip_prefix(&format!("{pkg}-")) {
            if let Some(ver) = rest.strip_suffix(".crate") {
                return Some((pkg.to_string(), ver.to_string()));
            }
        }
    }
    None
}

fn parse_npm_metadata_pkg(path: &str) -> Option<String> {
    let trimmed = path.trim_matches('/');
    if trimmed.is_empty() || trimmed.contains("/-/") {
        return None;
    }
    let decoded = trimmed.replace("%2f", "/").replace("%2F", "/");
    if decoded.starts_with('@') {
        let segs: Vec<&str> = decoded.split('/').collect();
        if segs.len() == 2 && !segs[0].is_empty() && !segs[1].is_empty() {
            return Some(decoded);
        }
        return None;
    }
    if !decoded.contains('/') {
        return Some(decoded);
    }
    None
}

fn parse_npm_tarball_pkg_ver(path: &str) -> Option<(String, String)> {
    // `/lodash/-/lodash-4.17.21.tgz` or `/@types/node/-/node-22.5.4.tgz`
    let trimmed = path.trim_start_matches('/');
    let (pkg_raw, file) = trimmed.split_once("/-/")?;
    let pkg = pkg_raw.replace("%2f", "/").replace("%2F", "/");
    let unscoped = pkg.rsplit('/').next().unwrap_or(&pkg);
    let stem = file.strip_suffix(".tgz")?;
    let ver = stem.strip_prefix(&format!("{unscoped}-"))?;
    if !ver.is_empty() {
        Some((pkg, ver.to_string()))
    } else {
        None
    }
}

fn parse_jsr_npm_tarball_pkg_ver(path: &str) -> Option<(String, String)> {
    // `/~/11/@jsr/std__path/1.0.8.tgz`
    let trimmed = path.trim_start_matches('/');
    let rest = trimmed.strip_prefix("~/")?;
    let (_compat, tail) = rest.split_once('/')?;
    let parts: Vec<&str> = tail.split('/').collect();
    if parts.len() == 3 && parts[0] == "@jsr" && !parts[1].is_empty() {
        if let Some(ver) = parts[2].strip_suffix(".tgz") {
            if !ver.is_empty() {
                return Some((format!("@jsr/{}", parts[1]), ver.to_string()));
            }
        }
    }
    None
}

fn parse_jsr_pkg_ver(path: &str) -> Option<(String, Option<String>)> {
    // `/@scope/name/meta.json` | `/@scope/name/1.0.8_meta.json` | `/@scope/name/1.0.8/mod.ts`
    let trimmed = path.trim_start_matches('/');
    let mut parts = trimmed.splitn(4, '/');
    let scope = parts.next()?;
    let name = parts.next()?;
    let third = parts.next()?;
    if !scope.starts_with('@') || scope.len() < 2 || name.is_empty() || third.is_empty() {
        return None;
    }
    let pkg = format!("{scope}/{name}");
    if third == "meta.json" && parts.next().is_none() {
        return Some((pkg, None));
    }
    if let Some(ver) = third.strip_suffix("_meta.json") {
        if !ver.is_empty() && parts.next().is_none() {
            return Some((pkg, Some(ver.to_string())));
        }
    }
    if parts.next().is_some() {
        return Some((pkg, Some(third.to_string())));
    }
    None
}

fn jsr_to_npm_compat_name(pkg: &str) -> Option<String> {
    let rest = pkg.strip_prefix('@')?;
    let (scope, name) = rest.split_once('/')?;
    if scope.is_empty() || name.is_empty() || scope == "jsr" || name.contains('/') {
        return None;
    }
    Some(format!("@jsr/{scope}__{name}"))
}

fn npm_compat_to_jsr_name(pkg: &str) -> Option<String> {
    let rest = pkg.strip_prefix("@jsr/")?;
    let (scope, name) = rest.split_once("__")?;
    if scope.is_empty() || name.is_empty() || name.contains('/') {
        return None;
    }
    Some(format!("@{scope}/{name}"))
}

fn parse_pypi_pkg(path: &str) -> Option<String> {
    let trimmed = path.trim_matches('/');
    if let Some(pkg) = trimmed.strip_prefix("simple/") {
        if !pkg.is_empty() && !pkg.contains('/') {
            return Some(pkg.to_string());
        }
    }
    if let Some(rest) = trimmed.strip_prefix("pypi/") {
        if let Some(pkg) = rest.strip_suffix("/json") {
            if !pkg.is_empty() && !pkg.contains('/') {
                return Some(pkg.to_string());
            }
        }
    }
    None
}

fn parse_pypi_json_pkg_ver(path: &str) -> Option<(String, String)> {
    let rest = path.trim_matches('/').strip_prefix("pypi/")?;
    let parts: Vec<&str> = rest.split('/').collect();
    if parts.len() == 3 && parts[2] == "json" {
        Some((parts[0].to_string(), parts[1].to_string()))
    } else {
        None
    }
}

fn parse_pypi_file_pkg_ver(path: &str) -> Option<(String, String)> {
    let file = path.rsplit('/').next()?;
    if let Some(stem) = file.strip_suffix(".whl") {
        // Wheel filename: `{distribution}-{version}(-{build tag})?-{python tag}-{abi tag}-{platform tag}.whl`
        let parts: Vec<&str> = stem.split('-').collect();
        if parts.len() >= 5 {
            return Some((parts[0].to_string(), parts[1].to_string()));
        }
    }
    for ext in [".tar.gz", ".tar.bz2", ".zip", ".tgz"] {
        if let Some(stem) = file.strip_suffix(ext) {
            if let Some((pkg, ver)) = split_name_dash_version(stem) {
                return Some((pkg.to_string(), ver.to_string()));
            }
        }
    }
    None
}

fn parse_goproxy_mod_ver(path: &str) -> Option<(String, Option<String>)> {
    let trimmed = path.trim_start_matches('/');
    let (mod_escaped, tail) = trimmed.split_once("/@v/")?;
    let mod_path = crate::lockfile::unescape_go_path(mod_escaped);
    if tail == "list" {
        return Some((mod_path, None));
    }
    for ext in [".info", ".mod", ".zip"] {
        if let Some(ver) = tail.strip_suffix(ext) {
            return Some((mod_path, Some(ver.to_string())));
        }
    }
    None
}

fn parse_pub_archive_pkg_ver(path: &str) -> Option<(String, String)> {
    if let Some(rest) = path.strip_prefix("/api/archives/") {
        let stem = rest.strip_suffix(".tar.gz")?;
        let (p, v) = split_name_dash_version(stem)?;
        return Some((p.to_string(), v.to_string()));
    }
    // `/packages/{pkg}/versions/{ver}.tar.gz`
    let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    if parts.len() == 4 && parts[0] == "packages" && parts[2] == "versions" {
        if let Some(ver) = parts[3].strip_suffix(".tar.gz") {
            return Some((parts[1].to_string(), ver.to_string()));
        }
    }
    None
}

fn parse_rubygems_pkg_ver(path: &str) -> Option<(String, String)> {
    let file = path
        .strip_prefix("/gems/")
        .or_else(|| path.strip_prefix("/downloads/"))?;
    let stem = file.strip_suffix(".gem")?;
    let (gem, ver) = split_name_dash_version(stem)?;
    Some((gem.to_string(), ver.to_string()))
}

fn parse_nuget_pkg_ver(path: &str) -> Option<(String, Option<String>)> {
    let rest = path.strip_prefix("/v3-flatcontainer/")?;
    let parts: Vec<&str> = rest.split('/').collect();
    if parts.len() == 2 && parts[1] == "index.json" {
        return Some((parts[0].to_string(), None));
    }
    if parts.len() >= 3 {
        return Some((parts[0].to_string(), Some(parts[1].to_string())));
    }
    None
}

fn parse_scarb_pkg_ver(path: &str) -> Option<(String, Option<String>)> {
    let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    if parts.len() >= 5 && parts[0] == "api" && parts[1] == "v1" && parts[2] == "packages" {
        if parts[4] == "download" {
            return None;
        }
        return Some((parts[3].to_string(), Some(parts[4].to_string())));
    }
    if parts.len() == 4 && parts[0] == "api" && parts[1] == "v1" && parts[2] == "packages" {
        return Some((parts[3].to_string(), None));
    }
    None
}

fn split_name_dash_version(stem: &str) -> Option<(&str, &str)> {
    for (idx, _) in stem.match_indices('-') {
        let ver = &stem[idx + 1..];
        if ver.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            let name = &stem[..idx];
            if !name.is_empty() {
                return Some((name, ver));
            }
        }
    }
    None
}

fn write_readonly_staged_file(path: &Path, content: &str) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if path.exists() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        let _ = std::fs::remove_file(path);
    }
    std::fs::write(path, content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o444))?;
    }
    Ok(())
}

/// Stages read-only (`0444`) ecosystem configuration files in `agent_home` so Git, Maven, Gradle,
/// and NuGet transparently route read-only artifact/repo fetches through `/__aegis/reg/<eco>`.
/// Returns the path to `<agent_home>/.aegis/git-ro.gitconfig` for `GIT_CONFIG_GLOBAL`.
pub fn stage_readonly_registry_configs(
    agent_home: &Path,
    proxy_addr: &str,
    extra_git_hosts: &[String],
) -> anyhow::Result<PathBuf> {
    // 1. Read-only Git URL rewriting config (`GIT_CONFIG_GLOBAL`)
    let git_cfg_path = agent_home.join(".aegis").join("git-ro.gitconfig");
    let mut git_hosts: Vec<String> = vec![
        "github.com".to_string(),
        "gitlab.com".to_string(),
        "bitbucket.org".to_string(),
        "codeberg.org".to_string(),
        "git.sr.ht".to_string(),
    ];
    for h in extra_git_hosts {
        let norm = h.trim().to_ascii_lowercase();
        if !norm.is_empty() && is_safe_hostname(&norm) && !git_hosts.contains(&norm) {
            git_hosts.push(norm);
        }
    }
    let mut gitcfg = String::from("# Auto-generated by Aegis OS Plane 3 (Read-Only Git Proxy)\n");
    for h in &git_hosts {
        gitcfg.push_str(&format!(
            "[url \"http://{proxy_addr}/__aegis/reg/git-ro/{h}/\"]\n\
             \tinsteadOf = https://{h}/\n\
             \tinsteadOf = git://{h}/\n\
             \tinsteadOf = ssh://git@{h}/\n\
             \tinsteadOf = git@{h}:\n"
        ));
    }
    write_readonly_staged_file(&git_cfg_path, &gitcfg)?;

    // 2. Maven Central read-only mirror (`~/.m2/settings.xml`)
    let m2_settings = format!(
        "<settings>\n  <mirrors>\n    <mirror>\n      <id>aegis-ro-central</id>\n      <mirrorOf>*</mirrorOf>\n      <url>http://{proxy_addr}/__aegis/reg/maven-central/maven2</url>\n    </mirror>\n  </mirrors>\n</settings>\n"
    );
    write_readonly_staged_file(&agent_home.join(".m2").join("settings.xml"), &m2_settings)?;

    // 3. Gradle init script (`~/.gradle/init.d/aegis-registry.gradle`)
    let gradle_init = format!(
        "allprojects {{\n\
             buildscript {{\n\
                 repositories {{\n\
                     all {{ repo ->\n\
                         if (repo instanceof MavenArtifactRepository) {{\n\
                             def u = repo.url.toString()\n\
                             if (u.startsWith('https://repo.maven.apache.org/maven2') || u.startsWith('https://repo1.maven.org/maven2')) {{\n\
                                 repo.url = uri('http://{proxy_addr}/__aegis/reg/maven-central/maven2')\n\
                                 repo.allowInsecureProtocol = true\n\
                             }} else if (u.startsWith('https://dl.google.com/dl/android/maven2')) {{\n\
                                 repo.url = uri('http://{proxy_addr}/__aegis/reg/google-maven/dl/android/maven2')\n\
                                 repo.allowInsecureProtocol = true\n\
                             }} else if (u.startsWith('https://plugins.gradle.org/m2')) {{\n\
                                 repo.url = uri('http://{proxy_addr}/__aegis/reg/gradle-plugins/m2')\n\
                                 repo.allowInsecureProtocol = true\n\
                             }}\n\
                         }}\n\
                     }}\n\
                 }}\n\
             }}\n\
             repositories {{\n\
                 all {{ repo ->\n\
                     if (repo instanceof MavenArtifactRepository) {{\n\
                         def u = repo.url.toString()\n\
                         if (u.startsWith('https://repo.maven.apache.org/maven2') || u.startsWith('https://repo1.maven.org/maven2')) {{\n\
                             repo.url = uri('http://{proxy_addr}/__aegis/reg/maven-central/maven2')\n\
                             repo.allowInsecureProtocol = true\n\
                         }} else if (u.startsWith('https://dl.google.com/dl/android/maven2')) {{\n\
                             repo.url = uri('http://{proxy_addr}/__aegis/reg/google-maven/dl/android/maven2')\n\
                             repo.allowInsecureProtocol = true\n\
                         }} else if (u.startsWith('https://plugins.gradle.org/m2')) {{\n\
                             repo.url = uri('http://{proxy_addr}/__aegis/reg/gradle-plugins/m2')\n\
                             repo.allowInsecureProtocol = true\n\
                         }}\n\
                     }}\n\
                 }}\n\
             }}\n\
         }}\n"
    );
    write_readonly_staged_file(
        &agent_home
            .join(".gradle")
            .join("init.d")
            .join("aegis-registry.gradle"),
        &gradle_init,
    )?;

    // 4. NuGet config (`~/.nuget/NuGet/NuGet.Config`)
    let nuget_cfg = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
         <configuration>\n\
           <packageSources>\n\
             <clear />\n\
             <add key=\"aegis-nuget\" value=\"http://{proxy_addr}/__aegis/reg/nuget/v3/index.json\" allowInsecureConnections=\"true\" />\n\
           </packageSources>\n\
         </configuration>\n"
    );
    write_readonly_staged_file(
        &agent_home.join(".nuget").join("NuGet").join("NuGet.Config"),
        &nuget_cfg,
    )?;

    Ok(git_cfg_path)
}

/// Builds environment variables wiring package managers and build tools across all ecosystems
/// to the Plane 3 L7 Read-Only Registry Proxy (`http://<proxy_addr>/__aegis/reg/<eco>`).
pub fn build_registry_proxy_envs(
    proxy_addr: &str,
    mode: RegistryMode,
    allow_install_scripts: bool,
    git_ro_config_path: Option<&Path>,
) -> Vec<(String, String)> {
    if mode == RegistryMode::Off {
        return Vec::new();
    }
    let host_only = proxy_addr
        .rsplit_once(':')
        .map(|(h, _)| h)
        .unwrap_or(proxy_addr)
        .trim_matches(['[', ']'])
        .to_string();
    let reg_root = format!("http://{proxy_addr}/__aegis/reg");
    let mut envs = vec![
        ("AOS_REGISTRY_PROXY_URL".to_string(), reg_root.clone()),
        ("AOS_REGISTRY_MODE".to_string(), mode.as_str().to_string()),
        // Rust / Cargo / Rustup
        ("CARGO_REGISTRIES_CRATES_IO_PROTOCOL".to_string(), "sparse".to_string()),
        (
            "CARGO_REGISTRIES_CRATES_IO_INDEX".to_string(),
            format!("sparse+{reg_root}/cargo-index/"),
        ),
        ("RUSTUP_DIST_SERVER".to_string(), format!("{reg_root}/rustup-dist")),
        (
            "RUSTUP_UPDATE_ROOT".to_string(),
            format!("{reg_root}/rustup-dist/rustup"),
        ),
        // JavaScript / TypeScript (npm / pnpm / yarn / bun)
        ("NPM_CONFIG_REGISTRY".to_string(), format!("{reg_root}/npm")),
        ("npm_config_registry".to_string(), format!("{reg_root}/npm")),
        ("YARN_NPM_REGISTRY_SERVER".to_string(), format!("{reg_root}/yarn")),
        ("BUN_CONFIG_REGISTRY".to_string(), format!("{reg_root}/npm")),
        // Python (pip / uv / poetry)
        ("PIP_INDEX_URL".to_string(), format!("{reg_root}/pypi/simple/")),
        ("PIP_TRUSTED_HOST".to_string(), host_only.clone()),
        ("UV_DEFAULT_INDEX".to_string(), format!("{reg_root}/pypi/simple/")),
        ("UV_ALLOW_INSECURE_HOST".to_string(), host_only),
        // Go
        ("GOPROXY".to_string(), format!("{reg_root}/goproxy,off")),
        ("GOSUMDB".to_string(), format!("sum.golang.org {reg_root}/gosum")),
        // Dart / Flutter
        ("PUB_HOSTED_URL".to_string(), format!("{reg_root}/pub")),
        (
            "FLUTTER_STORAGE_BASE_URL".to_string(),
            format!("{reg_root}/flutter-storage"),
        ),
        // RubyGems / Elixir Hex
        (
            "BUNDLE_MIRROR__HTTPS___RUBYGEMS__ORG".to_string(),
            format!("{reg_root}/rubygems"),
        ),
        ("HEX_MIRROR".to_string(), format!("{reg_root}/hex")),
        // Homebrew
        ("HOMEBREW_API_DOMAIN".to_string(), format!("{reg_root}/brew-api/api")),
        (
            "HOMEBREW_BOTTLE_DOMAIN".to_string(),
            format!("{reg_root}/brew-bottles/v2/homebrew/core"),
        ),
        // Hugging Face / Scarb (Cairo) / Tectonic
        ("HF_ENDPOINT".to_string(), format!("{reg_root}/hf")),
        ("SCARB_REGISTRY_URL".to_string(), format!("{reg_root}/scarb")),
        (
            "TECTONIC_BUNDLE_URL".to_string(),
            format!("{reg_root}/tectonic/default_bundle_v33.tar"),
        ),
    ];
    if !allow_install_scripts {
        envs.push(("npm_config_ignore_scripts".to_string(), "true".to_string()));
        envs.push(("NPM_CONFIG_IGNORE_SCRIPTS".to_string(), "true".to_string()));
        envs.push(("PNPM_CONFIG_IGNORE_SCRIPTS".to_string(), "true".to_string()));
        envs.push(("YARN_ENABLE_SCRIPTS".to_string(), "false".to_string()));
    }
    if let Some(git_cfg) = git_ro_config_path {
        envs.push((
            "GIT_CONFIG_GLOBAL".to_string(),
            git_cfg.display().to_string(),
        ));
    }
    envs
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, BufReader};
    use tokio::net::TcpListener;

    #[test]
    fn parses_builtin_routes_including_cairo_foundry_swift() {
        let engine = RegistryProxyEngine::new(RegistryProxyConfig::default());
        let names = engine.route_names();
        for expected in [
            "npm",
            "yarn",
            "jsr",
            "pypi",
            "pypi-files",
            "cargo-index",
            "cargo-dl",
            "rustup-dist",
            "goproxy",
            "gosum",
            "maven-central",
            "google-maven",
            "gradle-plugins",
            "pub",
            "rubygems",
            "composer",
            "nuget",
            "hex",
            "cocoapods",
            "scarb",
            "foundry-solc",
            "foundry-releases",
            "swift",
            "oci-docker",
            "oci-ghcr",
            "brew-api",
            "brew-bottles",
            "tectonic",
            "typst",
            "apt-ubuntu",
            "apk-alpine",
            "hf",
            "git-ro",
        ] {
            assert!(names.contains(&expected.to_string()), "missing route {expected}");
        }
    }

    #[test]
    fn rewrites_metadata_without_touching_tarball_paths() {
        let cargo_cfg = br#"{"dl":"https://static.crates.io/crates","api":"https://crates.io"}"#;
        let rewritten = rewrite_metadata_body(
            MetadataRewriteMode::CargoSparseConfig,
            "cargo-index",
            "/config.json",
            "http://127.0.0.1:45678",
            cargo_cfg.to_vec(),
        );
        let parsed: serde_json::Value = serde_json::from_slice(&rewritten).unwrap();
        assert_eq!(
            parsed["dl"].as_str(),
            Some("http://127.0.0.1:45678/__aegis/reg/cargo-dl/crates")
        );
        assert!(parsed.get("api").is_none());

        let npm_meta = br#"{"dist":{"tarball":"https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"}}"#;
        let npm_rewritten = rewrite_metadata_body(
            MetadataRewriteMode::NpmTarball,
            "npm",
            "/lodash",
            "http://127.0.0.1:45678",
            npm_meta.to_vec(),
        );
        assert_eq!(
            std::str::from_utf8(&npm_rewritten).unwrap(),
            r#"{"dist":{"tarball":"http://127.0.0.1:45678/__aegis/reg/npm/lodash/-/lodash-4.17.21.tgz"}}"#
        );

        let pypi_html = br#"<a href="https://files.pythonhosted.org/packages/a/b/pyyaml-6.0.2.whl">pyyaml</a>"#;
        let pypi_rewritten = rewrite_metadata_body(
            MetadataRewriteMode::PypiSimple,
            "pypi",
            "/simple/pyyaml/",
            "http://127.0.0.1:18080",
            pypi_html.to_vec(),
        );
        assert!(std::str::from_utf8(&pypi_rewritten)
            .unwrap()
            .contains("http://127.0.0.1:18080/__aegis/reg/pypi-files/packages/a/b/pyyaml-6.0.2.whl"));
    }

    #[test]
    fn enforces_lockfile_mode_and_read_only_methods() {
        let mut cfg = RegistryProxyConfig {
            mode: RegistryMode::Lockfile,
            ..Default::default()
        };
        cfg.lockfiles.add_package("cargo", "serde", "1.0.215");
        cfg.lockfiles
            .add_git_repo("https://github.com/acme/allowed-lib.git");

        let engine = RegistryProxyEngine::new(cfg);
        let id = AgentIdentity::new("org1", "agent1", "Engineer");
        let empty_headers = HashMap::new();

        let auth = |eco: &str, subpath: &str, method: &str, body: &[u8]| {
            engine.authorize_request(
                &RegistryRequestContext {
                    identity: &id,
                    eco,
                    upstream_subpath: subpath,
                    method,
                    headers: &empty_headers,
                    body,
                },
                &[],
            )
        };

        // Allowed crate version
        assert!(auth("cargo-dl", "/crates/serde/serde-1.0.215.crate", "GET", &[]).is_ok());

        // Unpinned crate version denied in lockfile mode
        assert!(auth("cargo-dl", "/crates/serde/serde-1.0.214.crate", "GET", &[]).is_err());

        // POST / npm publish style mutation strictly denied
        assert!(auth("npm", "/lodash", "PUT", br#"{"publish":true}"#).is_err());

        // git-ro upload-pack allowed for locked repo, git-receive-pack blocked
        assert!(auth(
            "git-ro",
            "/github.com/acme/allowed-lib.git/info/refs?service=git-upload-pack",
            "GET",
            &[],
        )
        .is_ok());
        assert!(auth(
            "git-ro",
            "/github.com/acme/allowed-lib.git/info/refs?service=git-receive-pack",
            "GET",
            &[],
        )
        .is_err());
        assert!(auth(
            "git-ro",
            "/github.com/acme/allowed-lib.git/git-receive-pack",
            "POST",
            b"PACK\x00\x00\x00\x02",
        )
        .is_err());
    }

    fn test_bind_addr(slot: usize) -> String {
        if let Ok(ports_str) = std::env::var("AOS_LOOPBACK_PORTS") {
            let ports: Vec<&str> = ports_str
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if let Some(p) = ports.get(slot) {
                return format!("127.0.0.1:{p}");
            }
        }
        "127.0.0.1:0".to_string()
    }

    #[test]
    fn stages_readonly_configs_and_envs() {
        let tmp = std::env::temp_dir().join(format!("aos-reg-stage-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let git_cfg = stage_readonly_registry_configs(
            &tmp,
            "127.0.0.1:18080",
            &["git.internal.corp".to_string()],
        )
        .unwrap();
        let git_text = std::fs::read_to_string(&git_cfg).unwrap();
        assert!(git_text.contains("http://127.0.0.1:18080/__aegis/reg/git-ro/github.com/"));
        assert!(git_text.contains("http://127.0.0.1:18080/__aegis/reg/git-ro/git.internal.corp/"));
        assert!(tmp.join(".m2/settings.xml").is_file());
        assert!(tmp.join(".gradle/init.d/aegis-registry.gradle").is_file());
        assert!(tmp.join(".nuget/NuGet/NuGet.Config").is_file());

        let envs = build_registry_proxy_envs(
            "127.0.0.1:18080",
            RegistryMode::OpenRo,
            false,
            Some(&git_cfg),
        );
        let map: HashMap<String, String> = envs.into_iter().collect();
        assert_eq!(map["CARGO_REGISTRIES_CRATES_IO_PROTOCOL"], "sparse");
        assert_eq!(map["npm_config_ignore_scripts"], "true");
        assert_eq!(map["PIP_TRUSTED_HOST"], "127.0.0.1");
        assert_eq!(map["SCARB_REGISTRY_URL"], "http://127.0.0.1:18080/__aegis/reg/scarb");
        assert_eq!(map["GIT_CONFIG_GLOBAL"], git_cfg.display().to_string());
        assert!(build_registry_proxy_envs("127.0.0.1:18080", RegistryMode::Off, false, None).is_empty());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn local_roundtrip_rewrite_cache_and_miss_breaker() {
        let upstream = TcpListener::bind(&test_bind_addr(0)).await.unwrap();
        let up_addr = upstream.local_addr().unwrap();

        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = upstream.accept().await else { break };
                tokio::spawn(async move {
                    let mut r = BufReader::new(&mut s);
                    let mut line = String::new();
                    let _ = r.read_line(&mut line).await;
                    loop {
                        let mut h = String::new();
                        if r.read_line(&mut h).await.unwrap_or(0) == 0 || h == "\r\n" {
                            break;
                        }
                    }
                    if line.starts_with("GET /missing") {
                        let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found";
                        let _ = r.get_mut().write_all(resp.as_bytes()).await;
                    } else if line.starts_with("GET /redirect-tarball") {
                        // Redirect to an allowed CDN host mapped via host upstream_override onto this mock server
                        let loc = "https://static.crates.io/cdn/artifact.tgz";
                        let resp = format!("HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                        let _ = r.get_mut().write_all(resp.as_bytes()).await;
                    } else if line.starts_with("GET /cdn/artifact.tgz") {
                        let payload = b"TARBALL_BYTES";
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            payload.len()
                        );
                        let _ = r.get_mut().write_all(resp.as_bytes()).await;
                        let _ = r.get_mut().write_all(payload).await;
                    } else {
                        let body = r#"{"dist":{"tarball":"https://registry.npmjs.org/foo/-/foo-1.0.0.tgz"}}"#;
                        let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                        let _ = r.get_mut().write_all(resp.as_bytes()).await;
                    }
                    let _ = r.get_mut().flush().await;
                    let _ = r.get_mut().shutdown().await;
                });
            }
        });

        let gw = crate::AegisEgressGateway::new();
        gw.set_upstream_override("registry.npmjs.org", &up_addr.to_string(), false)
            .await;
        gw.set_upstream_override("static.crates.io", &up_addr.to_string(), false)
            .await;

        let tmp = std::env::temp_dir().join(format!("aos-reg-test-{}", std::process::id()));
        let cfg = RegistryProxyConfig {
            mode: RegistryMode::OpenRo,
            cache_dir: Some(tmp.clone()),
            miss_threshold: 2,
            ..Default::default()
        };
        let engine = Arc::new(RegistryProxyEngine::new(cfg));
        let gw = Arc::new(gw);
        gw.set_registry_engine(Some(engine.clone())).await;

        let id = AgentIdentity::new("org", "agent", "Engineer");
        let (addr, _jh) = gw
            .clone()
            .start_local_proxy_abortable(&test_bind_addr(1), Some(id))
            .await
            .unwrap();

        // 1. Metadata fetch rewrites tarball URL
        let mut c1 = TcpStream::connect(addr).await.unwrap();
        let req1 = format!("GET /__aegis/reg/npm/foo HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
        c1.write_all(req1.as_bytes()).await.unwrap();
        let mut resp1 = String::new();
        c1.read_to_string(&mut resp1).await.unwrap();
        assert!(resp1.contains(&format!("http://{addr}/__aegis/reg/npm/foo/-/foo-1.0.0.tgz")), "got: {resp1}");

        // 2. Artifact fetch follows CDN redirect and caches 0444 on disk
        let mut c2 = TcpStream::connect(addr).await.unwrap();
        let req2 = format!("GET /__aegis/reg/npm/redirect-tarball.tgz HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
        c2.write_all(req2.as_bytes()).await.unwrap();
        let mut resp2 = String::new();
        c2.read_to_string(&mut resp2).await.unwrap();
        assert!(resp2.ends_with("TARBALL_BYTES"), "got: {resp2}");

        // Second fetch must hit local disk cache
        let mut c3 = TcpStream::connect(addr).await.unwrap();
        c3.write_all(req2.as_bytes()).await.unwrap();
        let mut resp3 = String::new();
        c3.read_to_string(&mut resp3).await.unwrap();
        assert!(resp3.contains("X-Aegis-Registry-Cache: HIT"));

        // 3. Repeated 404s trip the MissBreaker -> 429
        for _ in 0..2 {
            let mut cm = TcpStream::connect(addr).await.unwrap();
            let reqm = format!("GET /__aegis/reg/npm/missing HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
            cm.write_all(reqm.as_bytes()).await.unwrap();
            let mut rm = String::new();
            cm.read_to_string(&mut rm).await.unwrap();
            assert!(rm.starts_with("HTTP/1.1 404"));
        }
        let mut c_trip = TcpStream::connect(addr).await.unwrap();
        let req_trip = format!("GET /__aegis/reg/npm/foo HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
        c_trip.write_all(req_trip.as_bytes()).await.unwrap();
        let mut r_trip = String::new();
        c_trip.read_to_string(&mut r_trip).await.unwrap();
        assert!(r_trip.starts_with("HTTP/1.1 429"), "expected 429 after 2 misses, got: {r_trip}");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn decode_chunked_body_rejects_usize_max_and_truncated_or_bad_terminator() {
        assert!(decode_chunked_body(b"ffffffffffffffff\r\n").is_err());
        assert!(decode_chunked_body(b"+5\r\nhello\r\n0\r\n\r\n").is_err());
        assert!(decode_chunked_body(b"5\r\nhello\r\n").is_err());
        assert!(decode_chunked_body(b"5\r\nhel").is_err());
        assert!(decode_chunked_body(b"5\r\nhelloXX0\r\n\r\n").is_err());
        assert_eq!(
            decode_chunked_body(b"5\r\nhello\r\n0\r\n\r\n").unwrap(),
            b"hello"
        );
    }

    #[tokio::test]
    async fn p0_7_parse_https_upstream_url_and_request_reject_crlf_and_traversal() {
        for bad in [
            "https://reg.example/v1\r\nX-Injected: 1",
            "https://reg.example/v1\nX-Injected: 1",
            "https://reg.example/v1\0evil",
            "https://reg.example/v1 bad",
            "https://reg.example/v1/../escape",
            "https://reg.example/%2e%2e/escape",
            "https://bad host.example/v1",
        ] {
            assert!(
                parse_https_upstream_url(bad).is_err(),
                "expected parse_https_upstream_url to reject '{bad}'"
            );
        }
        let (h, p, bp) = parse_https_upstream_url("https://reg.example:8443/v1/pkg").unwrap();
        assert_eq!(h, "reg.example");
        assert_eq!(p, 8443);
        assert_eq!(bp.as_deref(), Some("/v1/pkg"));

        let tls = crate::upstream_client::make_tls_client_config();
        for bad_path in ["/v1\r\nEvil: 1", "/v1 bad", "/v1\0"] {
            let err = send_single_http_request(
                SingleUpstreamRequest {
                    dial_addr: "127.0.0.1:1",
                    allow_override_local: true,
                    use_tls: false,
                    server_name: "reg.example",
                    method: "GET",
                    path: bad_path,
                    headers: &[],
                    body: &[],
                },
                &tls,
                None,
                None,
            )
            .await;
            assert!(err.is_err(), "expected error for bad path '{bad_path}'");
        }
        let err_host = send_single_http_request(
            SingleUpstreamRequest {
                dial_addr: "127.0.0.1:1",
                allow_override_local: true,
                use_tls: false,
                server_name: "reg.example\r\nEvil: 1",
                method: "GET",
                path: "/ok",
                headers: &[],
                body: &[],
            },
            &tls,
            None,
            None,
        )
        .await;
        assert!(err_host.is_err(), "expected error for CRLF in server_name");
    }

    #[test]
    fn lockfile_mode_matches_composer_dev_dist_and_jsr_routes() {
        let mut cfg = RegistryProxyConfig {
            mode: RegistryMode::Lockfile,
            ..Default::default()
        };
        let composer_lock = r#"{
          "packages": [
            {
              "name": "monolog/monolog",
              "version": "3.8.0",
              "dist": { "url": "https://api.github.com/repos/Seldaek/monolog/zipball/abc123" }
            }
          ]
        }"#;
        cfg.lockfiles
            .parse_file(Path::new("composer.lock"), composer_lock);

        let pkg_lock = r#"{
          "name": "app",
          "lockfileVersion": 3,
          "packages": {
            "node_modules/@jsr/std__path": {
              "version": "1.0.8",
              "resolved": "https://npm.jsr.io/~/11/@jsr/std__path/1.0.8.tgz"
            }
          }
        }"#;
        cfg.lockfiles
            .parse_file(Path::new("package-lock.json"), pkg_lock);
        // Also pin a second JSR package using native @scope/name (as `jsr` ecosystem).
        cfg.lockfiles.add_package("jsr", "@std/json", "1.0.2");

        let engine = RegistryProxyEngine::new(cfg);
        let id = AgentIdentity::new("org1", "agent1", "Engineer");
        let empty_headers = HashMap::new();
        let auth = |eco: &str, subpath: &str| {
            engine.authorize_request(
                &RegistryRequestContext {
                    identity: &id,
                    eco,
                    upstream_subpath: subpath,
                    method: "GET",
                    headers: &empty_headers,
                    body: &[],
                },
                &[],
            )
        };

        // Composer: root index, p2 metadata, p2 ~dev metadata, and exact dist archive URL
        assert!(auth("composer", "/packages.json").is_ok());
        assert!(auth("composer", "/p2/monolog/monolog.json").is_ok());
        assert!(auth("composer", "/p2/monolog/monolog~dev.json").is_ok());
        assert!(auth("composer", "/p2/evil/other.json").is_err());
        assert!(auth("github-zipball", "/repos/Seldaek/monolog/zipball/abc123").is_ok());
        assert!(auth("github-zipball", "/repos/evil/other/zipball/deadbeef").is_err());

        // JSR (`jsr` and `jsr-npm`) matching both @jsr/scope__pkg and @scope/pkg
        assert!(auth("jsr-npm", "/@jsr/std__path").is_ok());
        assert!(auth("jsr-npm", "/~/11/@jsr/std__path/1.0.8.tgz").is_ok());
        assert!(auth("jsr-npm", "/~/11/@jsr/std__path/9.9.9.tgz").is_err());
        assert!(auth("jsr", "/@std/path/meta.json").is_ok());
        assert!(auth("jsr", "/@std/path/1.0.8_meta.json").is_ok());
        assert!(auth("jsr", "/@std/path/1.0.8/mod.ts").is_ok());
        assert!(auth("jsr", "/@std/path/9.9.9/mod.ts").is_err());
        assert!(auth("jsr", "/@std/json/1.0.2/mod.ts").is_ok());
        assert!(auth("jsr-npm", "/~/11/@jsr/std__json/1.0.2.tgz").is_ok());
        assert!(auth("jsr", "/@evil/pkg/1.0.0/mod.ts").is_err());
    }

    #[test]
    fn seen_targets_is_bounded_to_max_seen_targets() {
        let engine = RegistryProxyEngine::new(RegistryProxyConfig::default());
        for i in 0..5000 {
            engine.record_success("npm", &format!("/pkg-{i}"), 200, false, 128);
        }
        let counters = engine.counters.lock().unwrap();
        assert!(counters.seen_targets.len() <= MAX_SEEN_TARGETS);
        assert_eq!(counters.recent_fetches.len(), 200);
        assert_eq!(counters.requests_total, 5000);
    }
}
