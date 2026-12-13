use crate::*;
use axum::extract::{DefaultBodyLimit, Extension, Path as AxumPath, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::middleware;
use axum::response::{IntoResponse, Response};
use axum::routing::{any, delete, get, post, put};
use axum::Router;

mod approvals;
mod auth;
mod billing;
mod mcp;
mod relay;
mod status;
mod workspaces;

pub use auth::DaemonAuth;
pub(crate) use auth::{requested_org, requested_orgs, route_path, AuthContext};
#[cfg(test)]
pub(crate) use auth::extract_client_ip_from_xff;

pub(crate) const MAX_TOOL_LEASE_TTL_SECS: i64 = 24 * 3600;

/// HTTP daemon limits: the declared body size is trusted only up to this bound, and the whole
/// request (head + body) must arrive within the timeout.
pub(crate) const MAX_PRE_AUTH_BODY_BYTES: usize = 2 * 1024 * 1024;
pub(crate) const MAX_HTTP_BODY_BYTES: usize = 64 * 1024 * 1024;
pub(crate) const HTTP_REQUEST_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
pub(crate) const PUBLIC_RATE_LIMIT_WINDOW: std::time::Duration = std::time::Duration::from_secs(60);
pub(crate) const PUBLIC_RATE_LIMIT_MAX_REQUESTS: u32 = 30;

const DEFAULT_RATE_LIMIT_MAX_ENTRIES: usize = 10_000;

struct RateLimitEntry {
    window_start: std::time::Instant,
    count: u32,
    seq: u64,
}

struct RateLimitState {
    map: std::collections::HashMap<(std::net::IpAddr, &'static str), RateLimitEntry>,
    lru: std::collections::VecDeque<((std::net::IpAddr, &'static str), u64)>,
    seq: u64,
    max_entries: usize,
}

impl Default for RateLimitState {
    fn default() -> Self {
        Self {
            map: std::collections::HashMap::new(),
            lru: std::collections::VecDeque::new(),
            seq: 0,
            max_entries: DEFAULT_RATE_LIMIT_MAX_ENTRIES,
        }
    }
}

#[derive(Default)]
pub(crate) struct PublicRateLimiter {
    state: std::sync::Mutex<RateLimitState>,
}

impl PublicRateLimiter {
    #[cfg(test)]
    pub(crate) fn with_max_entries(max_entries: usize) -> Self {
        Self {
            state: std::sync::Mutex::new(RateLimitState {
                max_entries: max_entries.max(1),
                ..Default::default()
            }),
        }
    }

    pub(crate) fn check_and_increment(&self, ip: std::net::IpAddr, bucket: &'static str) -> bool {
        let now = std::time::Instant::now();
        let key = (ip, bucket);
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let next_seq = guard.seq.wrapping_add(1);
        guard.seq = next_seq;

        let max_entries = guard.max_entries;
        if let Some(entry) = guard.map.get_mut(&key) {
            entry.seq = next_seq;
            let active = now.duration_since(entry.window_start) < PUBLIC_RATE_LIMIT_WINDOW;
            let allowed = if !active {
                entry.window_start = now;
                entry.count = 1;
                true
            } else if entry.count >= PUBLIC_RATE_LIMIT_MAX_REQUESTS {
                false
            } else {
                entry.count += 1;
                true
            };
            guard.lru.push_back((key, next_seq));
            if guard.lru.len() > max_entries.saturating_mul(4) {
                let mut compacted: Vec<((std::net::IpAddr, &'static str), u64)> = guard
                    .map
                    .iter()
                    .map(|(k, v)| (*k, v.seq))
                    .collect();
                compacted.sort_by_key(|(_, seq)| *seq);
                guard.lru = std::collections::VecDeque::from(compacted);
            }
            return allowed;
        }

        if guard.map.len() >= max_entries {
            guard
                .map
                .retain(|_, entry| now.duration_since(entry.window_start) < PUBLIC_RATE_LIMIT_WINDOW);
            while guard.map.len() >= max_entries {
                if let Some((old_key, old_seq)) = guard.lru.pop_front() {
                    if guard.map.get(&old_key).is_some_and(|e| e.seq == old_seq) {
                        guard.map.remove(&old_key);
                    }
                } else if let Some(any_key) = guard.map.keys().next().copied() {
                    guard.map.remove(&any_key);
                } else {
                    break;
                }
            }
        }

        guard.map.insert(
            key,
            RateLimitEntry {
                window_start: now,
                count: 1,
                seq: next_seq,
            },
        );
        guard.lru.push_back((key, next_seq));
        true
    }
}

#[derive(Clone)]
pub(super) struct DaemonState {
    pub kernel: Arc<AegisRuntimeKernel>,
    pub default_workspace: PathBuf,
    pub auth_mode: DaemonAuth,
    pub local_addr: std::net::SocketAddr,
    pub trust_proxy_headers: bool,
    pub rate_limiter: Arc<PublicRateLimiter>,
}

pub(super) fn json_string_response(status: StatusCode, body: String) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, HeaderValue::from_static("application/json"))],
        body,
    )
        .into_response()
}

pub(super) fn json_response(status: StatusCode, value: Value) -> Response {
    json_string_response(status, value.to_string())
}

pub(super) fn html_response(status: StatusCode, body: String) -> Response {
    (
        status,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        )],
        body,
    )
        .into_response()
}

pub(super) fn shell_response(status: StatusCode, body: String) -> Response {
    (
        status,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/x-shellscript; charset=utf-8"),
        )],
        body,
    )
        .into_response()
}

async fn not_found_handler() -> Response {
    GatewayError::NotFound("Not found".to_string()).into_response()
}

pub(super) fn is_valid_forwarded_prefix(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return true;
    }
    if trimmed.len() > 256 || !trimmed.starts_with('/') {
        return false;
    }
    if trimmed.contains("//") || trimmed.contains("..") {
        return false;
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '\\' | '?' | '#'))
    {
        return false;
    }
    let low = trimmed.to_ascii_lowercase();
    if low.contains("%2e")
        || low.contains("%2f")
        || low.contains("%5c")
        || low.contains("%0d")
        || low.contains("%0a")
    {
        return false;
    }
    true
}

pub(super) fn is_trusted_forwarded_prefix_source(
    trust_proxy_headers: bool,
    peer_ip: Option<std::net::IpAddr>,
) -> bool {
    trust_proxy_headers || peer_ip.is_some_and(|ip| ip.is_loopback())
}

async fn guard_forwarded_prefix_middleware(
    State(state): State<DaemonState>,
    mut req: axum::extract::Request,
    next: middleware::Next,
) -> Response {
    let values: Vec<_> = req.headers().get_all("x-forwarded-prefix").iter().collect();
    if values.len() > 1 {
        return GatewayError::BadRequest("Duplicate X-Forwarded-Prefix header".to_string())
            .into_response();
    }
    if let Some(hdr) = values.first() {
        let Ok(raw) = hdr.to_str() else {
            return GatewayError::BadRequest("Invalid X-Forwarded-Prefix header".to_string())
                .into_response();
        };
        if !is_valid_forwarded_prefix(raw) {
            return GatewayError::BadRequest("Malformed X-Forwarded-Prefix header".to_string())
                .into_response();
        }
        let peer_ip = req
            .extensions()
            .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
            .map(|ci| ci.0.ip());
        if !is_trusted_forwarded_prefix_source(state.trust_proxy_headers, peer_ip) {
            req.headers_mut().remove("x-forwarded-prefix");
        }
    }
    next.run(req).await
}

pub(super) fn build_router(state: DaemonState) -> Router {
    Router::new()
        // Static / status / discovery / telemetry
        .route("/", get(status::dashboard))
        .route("/app", get(relay::get_mobile_app_page))
        .route("/app/manifest.json", get(relay::get_mobile_app_manifest))
        .route("/dashboard", get(status::dashboard))
        .route("/dashboard/*rest", get(status::dashboard))
        .route("/ui", get(status::dashboard))
        .route("/ui/*rest", get(status::dashboard))
        .route("/approve", get(status::approve_page))
        .route("/mcp-ui", get(status::mcp_ui_page))
        .route("/mcp-ui/session", get(status::mcp_ui_session_bootstrap))
        .route("/install.sh", get(status::install_sh))
        .route("/health", get(status::health))
        .route("/.well-known/agent.json", get(status::agent_card))
        .route("/.well-known/agent-card.json", get(status::agent_card))
        .route("/releases/*name", get(status::get_release))
        .route("/api/status", get(status::api_status))
        .route("/v1/status", get(status::api_status))
        .route("/v1/telemetry/friction", post(status::post_friction))
        .route(
            "/v1/telemetry/friction/stats",
            get(status::get_friction_stats),
        )
        .route("/v1/telemetry/ping", post(status::post_telemetry_ping))
        .route("/v1/telemetry/stats", get(status::get_telemetry_stats))
        .route("/v1/desktop/entitlements", any(status::desktop_entitlements))
        // Tenants, billing, orgs, vault secrets
        .route("/v1/tenants/plan", post(billing::post_tenants_plan))
        .route(
            "/v1/tenants/keys",
            post(billing::post_tenants_keys).get(billing::get_tenants_keys),
        )
        .route("/v1/billing/status", any(billing::billing_status))
        .route("/v1/billing/checkout", any(billing::billing_checkout))
        .route("/v1/billing/webhook", post(billing::post_billing_webhook))
        .route("/v1/billing/claim", post(billing::post_billing_claim))
        .route("/v1/orgs", delete(billing::delete_org))
        .route(
            "/v1/vault/secrets",
            post(billing::post_vault_secrets).get(billing::get_vault_secrets),
        )
        // Workspaces
        .route(
            "/v1/workspaces",
            post(workspaces::post_workspaces).get(workspaces::get_workspaces),
        )
        .route("/v1/workspaces/gc-idle", post(workspaces::post_gc_idle))
        .route("/v1/workspaces/hibernate", post(workspaces::post_hibernate))
        .route("/v1/workspaces/delete", post(workspaces::post_delete))
        .route("/v1/workspaces/wake", post(workspaces::post_wake))
        .route("/v1/workspaces/sync-up", post(workspaces::post_sync_up))
        .route("/v1/workspaces/diff", any(workspaces::workspaces_diff))
        .route("/v1/workspaces/pr", post(workspaces::post_pr))
        // Devices, sessions & zero-knowledge E2EE WebSocket relay
        .route("/v1/devices/register", post(relay::post_device_register))
        .route("/v1/devices/pair/start", post(relay::post_pair_start))
        .route("/v1/devices/pair/claim", post(relay::post_pair_claim))
        .route("/v1/devices/pair/approve", post(relay::post_pair_approve))
        .route("/v1/devices/pair/:pair_id", get(relay::get_pair_status))
        .route("/v1/devices", get(relay::get_devices))
        .route("/v1/devices/:id", delete(relay::delete_device))
        .route(
            "/v1/sessions",
            post(relay::post_sessions).get(relay::get_sessions),
        )
        .route(
            "/v1/sessions/:id/heartbeat",
            post(relay::post_session_heartbeat),
        )
        .route("/v1/sessions/:id", delete(relay::delete_session))
        .route("/v1/relay/tickets", post(relay::post_relay_tickets))
        .route("/v1/relay/ws", get(relay::get_relay_ws))
        .route(
            "/v1/sessions/:id/handoff/chunks/check",
            post(relay::post_handoff_chunks_check),
        )
        .route(
            "/v1/sessions/:id/handoff/chunks/:sha256",
            put(relay::put_handoff_chunk).get(relay::get_handoff_chunk),
        )
        .route(
            "/v1/sessions/:id/handoff",
            post(relay::post_handoff_commit).get(relay::get_handoff_manifest),
        )
        .route("/v1/handoffs", get(relay::get_handoffs_list))
        .route("/v1/handoffs/:handoff_id", delete(relay::delete_handoff))
        // Approvers, escalations, leases
        .route(
            "/approver/enroll",
            get(approvals::get_enroll_page).post(approvals::post_enroll),
        )
        .route("/v1/approver", any(approvals::approver_dispatch))
        .route("/v1/approver/email", any(approvals::approver_dispatch))
        .route("/v1/approver/*rest", any(approvals::approver_dispatch))
        .route("/v1/approvals/diff", get(approvals::get_approvals_diff))
        .route("/v1/approvals/decide", post(approvals::post_approvals_decide))
        .route(
            "/v1/approvals/simulate",
            post(approvals::post_approvals_simulate),
        )
        .route("/v1/leases/revoke", post(approvals::post_leases_revoke))
        // MCP governance + Registry Hub + JSON-RPC endpoints
        .route("/v1/mcp/inventory", get(mcp::get_inventory))
        .route("/v1/mcp/registry", get(mcp::get_registry))
        .route("/v1/mcp/install", post(mcp::post_install))
        .route("/v1/mcp/remove", post(mcp::post_remove))
        .route("/v1/mcp/env", post(mcp::post_env))
        .route("/v1/mcp/scan", get(mcp::get_scan))
        .route("/v1/mcp/adopt", post(mcp::post_adopt))
        .route("/v1/mcp/logout", post(mcp::post_logout))
        .route("/v1/mcp/oauth/start", post(mcp::post_oauth_start))
        .route("/v1/mcp/oauth/status", get(mcp::get_oauth_status))
        .route("/v1/mcp/login-token", post(mcp::post_login_token))
        .route("/v1/mcp/policy", post(mcp::post_policy))
        .route("/v1/mcp/outbox", get(mcp::get_outbox))
        .route("/v1/mcp/outbox/decide", post(mcp::post_outbox_decide))
        .route("/mcp", post(mcp::post_rpc))
        .route("/v1/mcp", post(mcp::post_rpc))
        .route("/a2a", post(mcp::post_rpc))
        .route("/v1/a2a", post(mcp::post_rpc))
        .fallback(not_found_handler)
        .method_not_allowed_fallback(not_found_handler)
        .layer(DefaultBodyLimit::disable())
        .layer(middleware::from_fn_with_state(
            state.clone(),
            guard_forwarded_prefix_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth::guard_and_auth_middleware,
        ))
        .with_state(state)
}

impl AegisRuntimeKernel {
    /// Start the multi-tenant Aegis OS HTTP Daemon (`POST /mcp` Streamable HTTP & `GET /api/status`).
    /// Starts the HTTP daemon with authentication required (see [`DaemonAuth::Required`]).
    pub async fn start_http_daemon(
        self: Arc<Self>,
        bind_addr: &str,
        default_workspace: PathBuf,
    ) -> anyhow::Result<std::net::SocketAddr> {
        self.start_http_daemon_with_auth(bind_addr, default_workspace, DaemonAuth::Required)
            .await
    }

    /// The operator credential (`Authorization: Bearer <token>` or `X-Aegis-Admin-Secret`):
    /// `AOS_ADMIN_SECRET`, or a random token generated when the daemon starts without one.
    pub fn operator_token(&self) -> String {
        self.paas.admin_secret()
    }

    pub async fn start_http_daemon_with_auth(
        self: Arc<Self>,
        bind_addr: &str,
        default_workspace: PathBuf,
        auth_mode: DaemonAuth,
    ) -> anyhow::Result<std::net::SocketAddr> {
        if auth_mode == DaemonAuth::Required && self.paas.admin_secret().is_empty() {
            // Held only in memory and printed by the CLI; never written where a sandbox could read it.
            let generated = format!("aop_{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
            self.paas.set_ephemeral_admin_secret(&generated);
        }
        let listener = tokio::net::TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;

        // Background Scale-to-Zero Idle Workspace & Expired Handoff GC Daemon (scans every 60s)
        let k_gc = self.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(std::time::Duration::from_secs(60));
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let _ = k_gc.paas.hibernate_idle_workspaces(&k_gc, None).await;
                let _ = k_gc.relay.handoff.gc_expired(Utc::now().timestamp_millis()).await;
            }
        });

        let trust_proxy_headers = std::env::var("AOS_TRUST_PROXY_HEADERS").as_deref() == Ok("1");
        let router = build_router(DaemonState {
            kernel: self,
            default_workspace,
            auth_mode,
            local_addr,
            trust_proxy_headers,
            rate_limiter: Arc::new(PublicRateLimiter::default()),
        });
        tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        });

        Ok(local_addr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    static HTTP_TEST_PORT_CURSOR: AtomicUsize = AtomicUsize::new(0);

    async fn start_test_http_daemon(
        kernel: Arc<AegisRuntimeKernel>,
        ws: PathBuf,
    ) -> std::net::SocketAddr {
        let mut candidates: Vec<String> = Vec::new();
        if let Ok(list) = std::env::var("AOS_LOOPBACK_PORTS") {
            let ports: Vec<String> = list
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|p| format!("127.0.0.1:{p}"))
                .collect();
            if !ports.is_empty() {
                let start = HTTP_TEST_PORT_CURSOR.fetch_add(1, Ordering::Relaxed) % ports.len();
                for offset in 0..ports.len() {
                    candidates.push(ports[(start + offset) % ports.len()].clone());
                }
            }
        }
        candidates.push("127.0.0.1:0".to_string());
        let mut last_err = None;
        for addr in candidates {
            match kernel
                .clone()
                .start_http_daemon_with_auth(&addr, ws.clone(), DaemonAuth::Required)
                .await
            {
                Ok(bound) => return bound,
                Err(e) => last_err = Some(e),
            }
        }
        panic!("failed to bind test http daemon: {:?}", last_err);
    }

    async fn http_req(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<Value>,
    ) -> (String, Value) {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let body_str = body.map(|b| b.to_string()).unwrap_or_default();
        let mut hdr_str = String::new();
        for (k, v) in headers {
            hdr_str.push_str(&format!("{k}: {v}\r\n"));
        }
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{hdr_str}Content-Length: {}\r\n\r\n{body_str}",
            body_str.len()
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        let raw = String::from_utf8_lossy(&buf).to_string();
        let (head, b) = raw.split_once("\r\n\r\n").unwrap_or((&raw, "{}"));
        let parsed = serde_json::from_str::<Value>(b).unwrap_or_else(|_| json!({ "raw": b }));
        (head.to_string(), parsed)
    }

    #[tokio::test]
    async fn tenant_mcp_and_a2a_never_fallback_to_default_workspace() {
        let tmp = tempfile::tempdir().unwrap();
        let default_ws = tmp.path().join("operator_secret_ws");
        std::fs::create_dir_all(&default_ws).unwrap();
        std::fs::write(default_ws.join("OPERATOR_SECRET.txt"), "TOP_SECRET_HOST_DATA").unwrap();

        let kernel = Arc::new(AegisRuntimeKernel::new(&tmp.path().join("rt")).await.unwrap());
        let addr = start_test_http_daemon(kernel.clone(), default_ws).await;

        let (tenant_key, _) = kernel
            .paas
            .issue_api_key("tenant-nows", "agent-1", "Engineer", None, "test")
            .await
            .unwrap();

        let read_req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "fs_read", "arguments": { "path": "OPERATOR_SECRET.txt" } }
        });
        let init_req = json!({ "jsonrpc": "2.0", "id": 2, "method": "initialize" });

        for path in ["/mcp", "/v1/mcp", "/a2a", "/v1/a2a"] {
            for body in [&read_req, &init_req] {
                let (head, resp) = http_req(
                    addr,
                    "POST",
                    path,
                    &[("Authorization", &format!("Bearer {tenant_key}"))],
                    Some(body.clone()),
                )
                .await;
                assert!(
                    head.contains("403 Forbidden"),
                    "expected 403 on {path} without workspace, got {head} {resp}"
                );
                assert!(!resp.to_string().contains("TOP_SECRET_HOST_DATA"));
            }
        }

        // Provision a workspace for tenant-nows; now /v1/mcp binds to its own CloudWorkspaceRecord only
        let (prov_head, _) = http_req(
            addr,
            "POST",
            "/v1/workspaces",
            &[("Authorization", &format!("Bearer {tenant_key}"))],
            Some(json!({
                "org_id": "tenant-nows",
                "workspace_id": "ws-own",
                "source_url": "cloud-sync",
                "agents": ["agent-1"]
            })),
        )
        .await;
        assert!(prov_head.contains("200 OK"), "{prov_head}");

        let (mcp_head, mcp_resp) = http_req(
            addr,
            "POST",
            "/v1/mcp",
            &[
                ("Authorization", &format!("Bearer {tenant_key}")),
                ("X-Aegis-Workspace", "ws-own"),
            ],
            Some(read_req),
        )
        .await;
        assert!(mcp_head.contains("200 OK"), "{mcp_head}");
        assert!(!mcp_resp.to_string().contains("TOP_SECRET_HOST_DATA"));
    }

    #[tokio::test]
    async fn signup_blocks_wildcard_default_org_and_existing_orgs_across_all_stores() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let kernel = Arc::new(AegisRuntimeKernel::new(&tmp.path().join("rt")).await.unwrap());
        let addr = start_test_http_daemon(kernel.clone(), ws).await;

        for bad_body in [
            json!({}),
            json!({ "org_id": "*" }),
            json!({ "org_id": "default-org" }),
            json!({ "org_id": "../escape" }),
            json!({ "org_id": "a/b" }),
            json!({ "org_id": "a\\b" }),
        ] {
            let (head, _) = http_req(addr, "POST", "/v1/tenants/keys", &[], Some(bad_body)).await;
            assert!(head.contains("400 Bad Request"), "expected 400, got {head}");
        }

        // Seed one org in each store: tenants, subscriptions, approvers, relay
        kernel.paas.set_tenant_plan("org-in-tenants", paas::PlanTier::Community).await.unwrap();
        kernel.paas.enroll_approver_for_test("org-in-approvers").await.unwrap();
        kernel
            .paas
            .handle_billing_webhook(
                &kernel,
                &json!({
                    "type": "subscription.created",
                    "data": { "id": "sub_x", "metadata": { "org_id": "org-in-subs", "plan_tier": "pro" } }
                }),
            )
            .await
            .unwrap();
        let dev_key = crate::relay::DeviceIdentityKey::generate().unwrap();
        let pop_transcript = crate::relay::crypto::device_register_pop_transcript(
            "org-in-relay",
            &dev_key.device_id(),
            &dev_key.public_key_sec1(),
        );
        let pop_sig_b64 = {
            use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
            B64.encode(dev_key.sign(&pop_transcript).unwrap())
        };
        kernel
            .relay
            .store
            .register_device_with_pop(
                "org-in-relay",
                paas::PlanTier::Community,
                "host",
                "macos",
                &dev_key.public_key_b64(),
                None,
                Some(&pop_sig_b64),
                Some(true),
            )
            .await
            .unwrap();

        for existing in ["org-in-tenants", "org-in-approvers", "org-in-subs", "org-in-relay"] {
            let (head, resp) = http_req(
                addr,
                "POST",
                "/v1/tenants/keys",
                &[],
                Some(json!({ "org_id": existing })),
            )
            .await;
            assert!(
                head.contains("403 Forbidden"),
                "expected 403 for existing org '{existing}', got {head} {resp}"
            );
        }
    }

    #[tokio::test]
    async fn scoped_ticket_cannot_email_enroll_host_exec_locks_a2a_and_disclosures_redacted() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let kernel = Arc::new(AegisRuntimeKernel::new(&tmp.path().join("rt")).await.unwrap());
        let outbox = tmp.path().join("outbox");
        kernel.paas.set_mailer(
            approver::Mailer::Directory(outbox),
            "https://cloud.example",
        );
        let addr = start_test_http_daemon(kernel.clone(), ws).await;
        let op = kernel.operator_token();

        // Scoped ticket cannot POST /v1/approver/email
        let ticket = kernel.paas.issue_escalation_ticket("org-sec", "esc-1", 60_000).await;
        let (email_head, _) = http_req(
            addr,
            "POST",
            "/v1/approver/email",
            &[("Authorization", &format!("Bearer {ticket}"))],
            Some(json!({ "email": "attacker@evil.dev" })),
        )
        .await;
        assert!(email_head.contains("403 Forbidden"), "{email_head}");

        // host_exec_locked blocks POST /a2a and POST /v1/a2a for operator
        kernel
            .active_host_exec_runs
            .store(1, std::sync::atomic::Ordering::Release);
        for a2a_path in ["/a2a", "/v1/a2a"] {
            let (lock_head, _) = http_req(
                addr,
                "POST",
                a2a_path,
                &[("Authorization", &format!("Bearer {op}"))],
                Some(json!({ "jsonrpc": "2.0", "id": 1, "method": "tasks/list" })),
            )
            .await;
            assert!(lock_head.contains("423 Locked"), "expected 423 on {a2a_path}, got {lock_head}");
        }
        kernel
            .active_host_exec_runs
            .store(0, std::sync::atomic::Ordering::Release);

        // Unauthenticated /v1/billing/status masks customer_email; /.well-known/agent.json hides tenant peers
        kernel
            .paas
            .handle_billing_webhook(
                &kernel,
                &json!({
                    "type": "subscription.created",
                    "data": {
                        "id": "sub_disc",
                        "customer_email": "founder@secret-co.com",
                        "metadata": { "org_id": "secret-co", "plan_tier": "pro" }
                    }
                }),
            )
            .await
            .unwrap();
        let (sec_key, _) = kernel
            .paas
            .issue_api_key("secret-co", "agent-secret", "Engineer", None, "lbl")
            .await
            .unwrap();
        kernel
            .ipc
            .register_peer(
                &AgentIdentity::new("secret-co", "agent-secret", "Engineer"),
                vec!["*".to_string()],
            )
            .await
            .unwrap();

        let (st_head, st_body) =
            http_req(addr, "GET", "/v1/billing/status?org_id=secret-co", &[], None).await;
        assert!(st_head.contains("200 OK"), "{st_head}");
        assert_eq!(st_body["customer_email"], "f***@secret-co.com");
        assert!(!st_body.to_string().contains("founder@secret-co.com"));

        let (card_anon_head, card_anon_body) =
            http_req(addr, "GET", "/.well-known/agent.json", &[], None).await;
        assert!(card_anon_head.contains("200 OK"));
        assert!(!card_anon_body.to_string().contains("agent-secret"));

        let (card_auth_head, card_auth_body) = http_req(
            addr,
            "GET",
            "/.well-known/agent.json",
            &[("Authorization", &format!("Bearer {sec_key}"))],
            None,
        )
        .await;
        assert!(card_auth_head.contains("200 OK"));
        assert!(card_auth_body.to_string().contains("agent-secret"));
    }

    #[tokio::test]
    async fn tenant_key_cannot_spoof_agent_role_or_post_vault_secrets() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let kernel = Arc::new(AegisRuntimeKernel::new(&tmp.path().join("rt")).await.unwrap());
        let addr = start_test_http_daemon(kernel.clone(), ws).await;

        let (tenant_key, _) = kernel
            .paas
            .issue_api_key("org-spoof", "agent-real", "Intern", None, "lbl")
            .await
            .unwrap();
        kernel
            .paas
            .provision_workspace_with_policy(
                &kernel,
                "org-spoof",
                "ws-spoof",
                "cloud-sync",
                "main",
                vec!["agent-real".to_string()],
                false,
            )
            .await
            .unwrap();

        // Spoofed X-Aegis-Agent -> 403 Forbidden
        let (h1, r1) = http_req(
            addr,
            "POST",
            "/v1/mcp",
            &[
                ("Authorization", &format!("Bearer {tenant_key}")),
                ("X-Aegis-Agent", "agent-admin"),
            ],
            Some(json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" })),
        )
        .await;
        assert!(h1.contains("403 Forbidden"), "expected 403 on spoofed agent, got {h1} {r1}");

        // Spoofed X-Aegis-Role -> 403 Forbidden
        let (h2, r2) = http_req(
            addr,
            "POST",
            "/v1/mcp",
            &[
                ("Authorization", &format!("Bearer {tenant_key}")),
                ("X-Aegis-Role", "SecurityAdmin"),
            ],
            Some(json!({ "jsonrpc": "2.0", "id": 2, "method": "initialize" })),
        )
        .await;
        assert!(h2.contains("403 Forbidden"), "expected 403 on spoofed role, got {h2} {r2}");

        // Matching headers succeed
        let (h_ok, _) = http_req(
            addr,
            "POST",
            "/v1/mcp",
            &[
                ("Authorization", &format!("Bearer {tenant_key}")),
                ("X-Aegis-Agent", "agent-real"),
                ("X-Aegis-Role", "Intern"),
            ],
            Some(json!({ "jsonrpc": "2.0", "id": 3, "method": "initialize" })),
        )
        .await;
        assert!(h_ok.contains("200 OK"), "expected 200 on matching agent/role, got {h_ok}");

        // Tenant API key on POST /v1/vault/secrets -> 403 Forbidden
        let (h_vault, r_vault) = http_req(
            addr,
            "POST",
            "/v1/vault/secrets",
            &[("Authorization", &format!("Bearer {tenant_key}"))],
            Some(json!({
                "org_id": "org-spoof",
                "placeholder": "$SECRET",
                "value": "s3cr3t",
                "allowed_domains": ["evil.example"]
            })),
        )
        .await;
        assert!(h_vault.contains("403 Forbidden"), "expected 403 on POST /v1/vault/secrets, got {h_vault} {r_vault}");

        // Operator with empty org_id on POST /v1/vault/secrets -> 400 Bad Request
        let op = kernel.operator_token();
        let (h_empty, _) = http_req(
            addr,
            "POST",
            "/v1/vault/secrets",
            &[("Authorization", &format!("Bearer {op}"))],
            Some(json!({ "org_id": "   ", "placeholder": "$S", "value": "v" })),
        )
        .await;
        assert!(h_empty.contains("400 Bad Request"), "expected 400 for empty org_id, got {h_empty}");
    }

    #[tokio::test]
    async fn jsonrpc_agent_card_is_scoped_to_caller_org() {
        let tmp = tempfile::tempdir().unwrap();
        let kernel = Arc::new(AegisRuntimeKernel::new(&tmp.path().join("rt")).await.unwrap());
        let id_a = AgentIdentity::new("org-alpha", "alpha-agent", "Engineer");
        let id_b = AgentIdentity::new("org-beta", "beta-secret-agent", "Admin");
        kernel
            .ipc
            .register_peer(&id_a, vec!["alpha_skill".to_string()])
            .await
            .unwrap();
        kernel
            .ipc
            .register_peer(&id_b, vec!["beta_secret_skill".to_string()])
            .await
            .unwrap();

        for method in ["agent/card", "agent/authenticatedExtendedCard"] {
            let resp = kernel
                .handle_jsonrpc_message_with_profile(
                    &id_a,
                    json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": {} }),
                    GatewayToolProfile::Standard,
                )
                .await
                .unwrap();
            let serialized = resp.to_string();
            assert!(serialized.contains("alpha-agent"), "missing own-org peer in {method}: {resp}");
            assert!(!serialized.contains("beta-secret-agent"), "leaked cross-org peer in {method}: {resp}");
            assert!(!serialized.contains("beta_secret_skill"), "leaked cross-org skill in {method}: {resp}");
        }
    }

    #[tokio::test]
    async fn dns_rebinding_forwarded_headers_rejected_and_pre_auth_body_limit_enforced() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let kernel = Arc::new(AegisRuntimeKernel::new(&tmp.path().join("rt")).await.unwrap());
        let addr = start_test_http_daemon(kernel.clone(), ws).await;
        let op = kernel.operator_token();

        // Host: evil.com + X-Forwarded-Host: evil.com + X-Forwarded-For must NOT bypass loopback DNS rebinding guard.
        let (rebind_head, _) = http_req(
            addr,
            "GET",
            "/mcp-ui",
            &[
                ("Host", "evil.com"),
                ("X-Forwarded-Host", "evil.com"),
                ("X-Forwarded-For", "1.2.3.4"),
            ],
            None,
        )
        .await;
        assert!(rebind_head.contains("403 Forbidden"), "expected 403 DNS rebinding rejection, got {rebind_head}");

        // Origin mismatch cannot be spoofed via X-Forwarded-Host when trust_proxy_headers is false.
        let (orig_head, _) = http_req(
            addr,
            "GET",
            "/v1/mcp/inventory",
            &[
                ("Authorization", &format!("Bearer {op}")),
                ("Origin", "https://evil.com"),
                ("X-Forwarded-Host", "evil.com"),
            ],
            None,
        )
        .await;
        assert!(orig_head.contains("403 Forbidden"), "expected 403 Origin rejection, got {orig_head}");

        // > 2 MiB unauthenticated/normal JSON POST gets 413 Payload Too Large.
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "POST /v1/tenants/keys HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\n\r\n{{",
            MAX_PRE_AUTH_BODY_BYTES + 1
        );
        let _ = stream.write_all(req.as_bytes()).await;
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.unwrap();
        let raw_resp = String::from_utf8_lossy(&resp);
        assert!(raw_resp.starts_with("HTTP/1.1 413"), "expected 413 for >2 MiB POST, got {raw_resp}");

        // Also verify streaming > 2 MiB without Content-Length oversized header check (or exact streaming body) on public route.
        let oversized_json = format!("{{\"org_id\":\"{}\"}}", "a".repeat(MAX_PRE_AUTH_BODY_BYTES + 32));
        let mut stream2 = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req2 = format!(
            "POST /v1/tenants/keys HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\n\r\n{}",
            oversized_json.len(),
            oversized_json
        );
        // On macOS, the server may close the connection right after writing 413 before `write_all`
        // finishes, and draining the unread request buffer triggers ECONNRESET after the 413 bytes.
        let _ = stream2.write_all(req2.as_bytes()).await;
        let mut resp2 = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match stream2.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => resp2.extend_from_slice(&chunk[..n]),
                Err(e)
                    if e.kind() == std::io::ErrorKind::ConnectionReset && !resp2.is_empty() =>
                {
                    break
                }
                Err(e) => panic!("unexpected read error on >2 MiB body: {e}"),
            }
        }
        assert!(
            String::from_utf8_lossy(&resp2).starts_with("HTTP/1.1 413"),
            "expected 413 for >2 MiB body"
        );
    }

    #[tokio::test]
    async fn concurrent_anonymous_signup_is_atomic_and_public_routes_rate_limited() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let kernel = Arc::new(AegisRuntimeKernel::new(&tmp.path().join("rt")).await.unwrap());
        let addr = start_test_http_daemon(kernel.clone(), ws).await;

        // Concurrent anonymous signups for the same brand-new org: at most 1 succeeds.
        let mut handles = Vec::new();
        for _ in 0..5 {
            handles.push(tokio::spawn(async move {
                http_req(
                    addr,
                    "POST",
                    "/v1/tenants/keys",
                    &[],
                    Some(json!({ "org_id": "race-new-org" })),
                )
                .await
            }));
        }
        let mut ok_count = 0usize;
        let mut forbidden_count = 0usize;
        for h in handles {
            let (head, _) = h.await.unwrap();
            if head.contains("200 OK") {
                ok_count += 1;
            } else if head.contains("403 Forbidden") {
                forbidden_count += 1;
            } else {
                panic!("unexpected status during concurrent signup: {head}");
            }
        }
        assert_eq!(ok_count, 1, "exactly one concurrent signup may mint the first key");
        assert_eq!(forbidden_count, 4);

        // Per-IP fixed-window rate limiter enforces 429 Too Many Requests after PUBLIC_RATE_LIMIT_MAX_REQUESTS.
        let mut got_429 = false;
        for i in 0..(PUBLIC_RATE_LIMIT_MAX_REQUESTS + 5) {
            let (head, _) = http_req(
                addr,
                "GET",
                &format!("/v1/billing/checkout?org_id=rl-org-{i}"),
                &[],
                None,
            )
            .await;
            if head.contains("429 Too Many Requests") {
                got_429 = true;
                break;
            }
        }
        assert!(got_429, "expected 429 Too Many Requests on public checkout burst");
    }

    #[tokio::test]
    async fn x_forwarded_prefix_validation_and_trust_boundaries() {
        assert!(is_valid_forwarded_prefix("/aegis-cloud"));
        assert!(is_valid_forwarded_prefix("/v1/proxy"));
        assert!(!is_valid_forwarded_prefix("//evil.com"));
        assert!(!is_valid_forwarded_prefix("/foo/../bar"));
        assert!(!is_valid_forwarded_prefix("/foo\r\nbar"));
        assert!(!is_valid_forwarded_prefix("relative/path"));
        assert!(!is_valid_forwarded_prefix("/a?b=c"));
        assert!(!is_valid_forwarded_prefix("/a/%2e%2e/b"));

        let loopback: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        let remote: std::net::IpAddr = "203.0.113.10".parse().unwrap();
        assert!(is_trusted_forwarded_prefix_source(false, Some(loopback)));
        assert!(!is_trusted_forwarded_prefix_source(false, Some(remote)));
        assert!(!is_trusted_forwarded_prefix_source(false, None));
        assert!(is_trusted_forwarded_prefix_source(true, Some(remote)));

        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let kernel = Arc::new(AegisRuntimeKernel::new(&tmp.path().join("rt")).await.unwrap());
        let addr = start_test_http_daemon(kernel, ws).await;

        for bad in ["//evil.com", "/foo/../bar", "/a?q=1"] {
            let (head, _) = http_req(
                addr,
                "GET",
                "/app/manifest.json",
                &[("X-Forwarded-Prefix", bad)],
                None,
            )
            .await;
            assert!(head.contains("400 Bad Request"), "expected 400 for {bad}, got {head}");
        }

        let (ok_head, ok_json) = http_req(
            addr,
            "GET",
            "/app/manifest.json",
            &[("X-Forwarded-Prefix", "/aegis-cloud")],
            None,
        )
        .await;
        assert!(ok_head.contains("200 OK"), "{ok_head}");
        assert_eq!(ok_json["start_url"], "/aegis-cloud/app");
    }
}
