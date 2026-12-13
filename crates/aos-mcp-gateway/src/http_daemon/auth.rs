use super::*;
use axum::body::Body;
use axum::extract::Request;
use std::collections::HashMap;

/// Whether the HTTP daemon authenticates callers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonAuth {
    /// Default. Non-public routes need the operator token or a tenant API key; keys are confined
    /// to their own org; approvals and cross-org views are operator-only.
    Required,
    /// No authentication; identity comes from `X-Aegis-*` headers. Local debugging only
    /// (`aegis-os daemon --insecure-no-auth`).
    Disabled,
}

pub(crate) fn route_path(target: &str) -> &str {
    target.split('?').next().unwrap_or(target)
}

/// Routes anonymous callers may use: static pages, discovery, installers, and the billing flow,
/// which authenticates with its own credentials (webhook HMAC, claim token, first-key signup).
/// Note: `POST /v1/approvals/decide` reaches its handler so anonymous callers get `403 Forbidden`
/// with a structured error rather than `401 Unauthorized`.
pub(crate) fn is_public_route(method: &str, target: &str) -> bool {
    let path = route_path(target);
    let get_public = path == "/"
        || path == "/approve"
        || path == "/mcp-ui"
        || path == "/mcp-ui/session"
        || path == "/app"
        || path.starts_with("/app/")
        || [
            "/dashboard",
            "/ui",
            "/install.sh",
            "/health",
            "/.well-known/",
            "/releases/",
            "/v1/billing/status",
        ]
        .iter()
        .any(|p| path.starts_with(p));
    // `/approver/enroll` authenticates with the one-time token from the mailed link.
    let any_public = [
        "/v1/billing/checkout",
        "/v1/billing/webhook",
        "/v1/billing/claim",
        "/v1/telemetry/ping",
        "/approver/enroll",
        "/v1/approvals/decide",
    ]
    .iter()
    .any(|p| path.starts_with(p));
    let relay_ws = method == "GET" && path == "/v1/relay/ws";
    let pair_claim = method == "POST" && path == "/v1/devices/pair/claim";
    // Exact path check for zero-PII friction submissions so `/v1/telemetry/friction/stats` stays operator-only.
    let friction_post = method == "POST" && path == "/v1/telemetry/friction";
    // Key signup: the route itself only lets anonymous callers mint an org's *first* key.
    let signup = method == "POST" && path.starts_with("/v1/tenants/keys");
    (method == "GET" && get_public) || any_public || relay_ws || pair_claim || friction_post || signup
}

/// Routes no tenant key may use: simulating approvals, resetting approvers, fleet-wide GC, and
/// cross-org status views. (`/v1/approvals/decide` takes a tenant key only together with the
/// approver's TOTP code, checked in the handler: agents hold tenant keys but not the code.)
pub(crate) fn is_operator_only_route(method: &str, target: &str) -> bool {
    let path = route_path(target);
    (path.starts_with("/v1/approvals/")
        && !path.starts_with("/v1/approvals/decide")
        && !path.starts_with("/v1/approvals/diff"))
        || (method == "DELETE" && path.starts_with("/v1/approver"))
        || (method == "POST" && path.starts_with("/v1/vault/secrets"))
        || path.starts_with("/v1/orgs")
        || path.starts_with("/v1/workspaces/gc-idle")
        || path.starts_with("/v1/telemetry/stats")
        || path.starts_with("/v1/telemetry/friction/stats")
        || path.starts_with("/v1/mcp/")
        || ((path.starts_with("/api/status") || path.starts_with("/v1/status"))
            && requested_orgs(target, "").iter().any(|o| o == "*"))
}

/// Every `org_id` a request asks to act on, from all `org_id` query parameters and the JSON body
/// `org_id` field. Returning all values prevents HTTP Parameter Pollution (`?org_id=own&org_id=victim`)
/// and query-vs-body discrepancies from bypassing tenant org confinement.
pub(crate) fn requested_orgs(target: &str, body: &str) -> Vec<String> {
    let mut out = Vec::new();
    if let Some((_, qs)) = target.split_once('?') {
        for pair in qs.split('&') {
            if let Some(("org_id", v)) = pair.split_once('=') {
                let decoded = v.trim().replace("%2A", "*").replace("%2a", "*");
                if !decoded.is_empty() {
                    out.push(decoded);
                }
            }
        }
    }
    if let Ok(v) = serde_json::from_str::<Value>(body.trim()) {
        if let Some(o) = v.get("org_id").and_then(|o| o.as_str()).map(str::trim) {
            if !o.is_empty() {
                out.push(o.to_string());
            }
        }
    }
    out
}

/// The primary org a request asks to act on, from the `org_id` query parameter or JSON body field.
pub(crate) fn requested_org(target: &str, body: &str) -> Option<String> {
    requested_orgs(target, body).into_iter().next()
}

/// Every `workspace_id` a request asks to act on, from all `workspace_id` query parameters and
/// the JSON body `workspace_id` field.
pub(crate) fn requested_workspaces(target: &str, body: &str) -> Vec<String> {
    let mut out = Vec::new();
    if let Some((_, qs)) = target.split_once('?') {
        for pair in qs.split('&') {
            if let Some(("workspace_id", v)) = pair.split_once('=') {
                let decoded = v.trim();
                if !decoded.is_empty() {
                    out.push(decoded.to_string());
                }
            }
        }
    }
    if let Ok(v) = serde_json::from_str::<Value>(body.trim()) {
        if let Some(w) = v.get("workspace_id").and_then(|w| w.as_str()).map(str::trim) {
            if !w.is_empty() {
                out.push(w.to_string());
            }
        }
    }
    out
}

#[derive(Clone)]
pub(crate) struct AuthContext {
    pub full_target: String,
    pub headers: HashMap<String, String>,
    pub body_str: String,
    pub org_id: String,
    pub agent_id: String,
    pub role: String,
    pub bound_ws_id: Option<String>,
    pub bound_ws_path: Option<PathBuf>,
    pub is_operator: bool,
    pub key_org: Option<String>,
    pub key_scope: Option<paas::TenantKeyScope>,
    pub key_workspace_id: Option<String>,
    pub scoped_ticket: Option<paas::ScopedEscalationTicket>,
    pub auth_mode: DaemonAuth,
}

fn is_loopback_host_header(raw_host: &str) -> bool {
    let trimmed = raw_host.trim();
    let host_only = if let Some(after_open) = trimmed.strip_prefix('[') {
        after_open.split(']').next().unwrap_or("")
    } else if let Some((h, _port)) = trimmed.rsplit_once(':') {
        if h.contains(':') {
            trimmed
        } else {
            h
        }
    } else {
        trimmed
    };
    matches!(
        host_only.to_ascii_lowercase().as_str(),
        "127.0.0.1" | "localhost" | "::1"
    )
}

fn origin_matches_host(origin: &str, expected_host: &str) -> bool {
    let lower_orig = origin.trim().to_ascii_lowercase();
    let Some(orig_auth) = lower_orig
        .strip_prefix("http://")
        .or_else(|| lower_orig.strip_prefix("https://"))
        .map(|s| s.trim_end_matches('/'))
    else {
        return false;
    };
    orig_auth == expected_host.trim().to_ascii_lowercase()
}

fn is_mcp_ui_cookie_route(method: &str, req_path: &str) -> bool {
    req_path.starts_with("/v1/mcp/")
        || (method == "GET" && req_path == "/v1/devices")
        || (method == "DELETE" && req_path.starts_with("/v1/devices/"))
        || (method == "GET"
            && (req_path == "/v1/status"
                || req_path == "/api/status"
                || req_path == "/approve"
                || req_path == "/dashboard"
                || req_path == "/mcp-ui"
                || req_path == "/v1/approver"))
        || (matches!(method, "GET" | "POST") && req_path.starts_with("/v1/approvals/"))
        || (method == "POST" && req_path == "/v1/leases/revoke")
}

fn extract_cookie_value<'a>(cookie_hdr: &'a str, name: &str) -> Option<&'a str> {
    for part in cookie_hdr.split(';') {
        let trimmed = part.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            if k.trim() == name {
                return Some(v.trim());
            }
        }
    }
    None
}

fn attach_security_headers(mut resp: Response) -> Response {
    let is_html = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.to_ascii_lowercase().starts_with("text/html"));
    let is_switching = resp.status() == StatusCode::SWITCHING_PROTOCOLS;
    let hdrs = resp.headers_mut();
    hdrs.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    hdrs.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    hdrs.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    hdrs.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if !is_switching {
        hdrs.insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
    if is_html && !hdrs.contains_key(header::CONTENT_SECURITY_POLICY) {
        hdrs.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(
                "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self' wss: ws:; manifest-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'",
            ),
        );
    }
    resp
}

pub(super) async fn guard_and_auth_middleware(
    State(state): State<DaemonState>,
    req: Request,
    next: middleware::Next,
) -> Response {
    let (mut parts, body) = req.into_parts();

    // Reject Transfer-Encoding explicitly to eliminate HTTP/1.1 smuggling ambiguity.
    if parts.headers.contains_key(header::TRANSFER_ENCODING) {
        return attach_security_headers(
            GatewayError::BadRequest(
                "Transfer-Encoding is not supported; send a fixed Content-Length".to_string(),
            )
            .into_response(),
        );
    }

    // Reject duplicate Content-Length headers or invalid Content-Length values before reading
    // headers/body. Exact size limits depend on auth & route (2 MiB pre-auth/normal, 64 MiB
    // authenticated handoff) and are enforced once headers are authenticated.
    let cl_values: Vec<_> = parts.headers.get_all(header::CONTENT_LENGTH).iter().collect();
    if cl_values.len() > 1 {
        return attach_security_headers(
            GatewayError::BadRequest("Invalid Content-Length header".to_string()).into_response(),
        );
    }
    let mut declared_content_length: Option<usize> = None;
    if let Some(cl_hdr) = cl_values.first() {
        let parsed = cl_hdr
            .to_str()
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok());
        match parsed {
            None => {
                return attach_security_headers(
                    GatewayError::BadRequest("Invalid Content-Length header".to_string())
                        .into_response(),
                );
            }
            Some(cl) => declared_content_length = Some(cl),
        }
    }

    // Preserve Hyper's OnUpgrade extension for WebSocket handshakes (`/v1/relay/ws`) by skipping
    // body buffering; the handler validates its single-use `?ticket=...` query credential itself.
    if parts.method == axum::http::Method::GET && route_path(parts.uri.path()) == "/v1/relay/ws" {
        let rebuilt = Request::from_parts(parts, body);
        let resp = next.run(rebuilt).await;
        if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
            return resp;
        }
        return attach_security_headers(resp);
    }

    let method = parts.method.as_str().to_string();
    let full_target = parts
        .uri
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| parts.uri.path().to_string());

    let mut headers = HashMap::new();
    for (k, v) in parts.headers.iter() {
        if let Ok(s) = v.to_str() {
            headers.insert(k.as_str().to_ascii_lowercase(), s.to_string());
        }
    }

    let req_path = route_path(&full_target).to_string();
    let k = &state.kernel;
    let auth_mode = state.auth_mode;

    let has_trusted_proxy = state.trust_proxy_headers
        && (headers.contains_key("x-forwarded-host") || headers.contains_key("x-forwarded-for"));
    if state.local_addr.ip().is_loopback()
        && !has_trusted_proxy
        && (req_path == "/mcp-ui"
            || req_path == "/mcp-ui/session"
            || req_path.starts_with("/v1/mcp/"))
    {
        if let Some(host_hdr) = headers.get("host") {
            if !is_loopback_host_header(host_hdr) {
                return attach_security_headers(json_response(
                    StatusCode::FORBIDDEN,
                    json!({
                        "error": "Rejected non-loopback Host header on local MCP Hub (DNS rebinding protection)"
                    }),
                ));
            }
        }
    }

    if req_path == "/mcp-ui/session" || req_path.starts_with("/v1/mcp/") {
        if headers
            .get("sec-fetch-site")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("cross-site"))
        {
            return attach_security_headers(json_response(
                StatusCode::FORBIDDEN,
                json!({ "error": "Cross-site requests to MCP Hub endpoints are forbidden" }),
            ));
        }
        if let Some(origin) = headers.get("origin") {
            let expected_host = if state.trust_proxy_headers {
                headers
                    .get("x-forwarded-host")
                    .and_then(|v| v.split(',').next())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .or_else(|| headers.get("host").map(String::as_str))
            } else {
                headers.get("host").map(String::as_str)
            };
            if !expected_host.is_some_and(|h| origin_matches_host(origin, h)) {
                return attach_security_headers(json_response(
                    StatusCode::FORBIDDEN,
                    json!({ "error": "Cross-origin request rejected (Origin does not match Host)" }),
                ));
            }
        }
    }
    let mut org_id = headers
        .get("x-aegis-org")
        .cloned()
        .unwrap_or_else(|| "default-org".to_string());
    let mut agent_id = headers
        .get("x-aegis-agent")
        .cloned()
        .unwrap_or_else(|| "http-agent".to_string());
    let mut role = headers
        .get("x-aegis-role")
        .cloned()
        .unwrap_or_else(|| "Remote MCP Agent".to_string());
    let mut bound_ws_id = headers.get("x-aegis-workspace").cloned();
    let mut bound_ws_path: Option<PathBuf> = None;

    let raw_auth = headers
        .get("authorization")
        .or_else(|| headers.get("x-aegis-api-key"))
        .cloned();
    let bearer = raw_auth.as_deref().map(|t| {
        let t = t.trim();
        t.strip_prefix("Bearer ")
            .or_else(|| t.strip_prefix("bearer "))
            .unwrap_or(t)
            .trim()
            .to_string()
    });
    let operator_secret = k.paas.admin_secret();
    let is_operator = [
        bearer.as_deref(),
        headers.get("x-aegis-admin-secret").map(|s| s.trim()),
    ]
    .into_iter()
    .flatten()
    .any(|cred| paas::PaasControlPlane::secrets_match(cred, &operator_secret));

    let mut key_org: Option<String> = None;
    let mut key_scope: Option<paas::TenantKeyScope> = None;
    let mut key_workspace_id: Option<String> = None;
    let mut scoped_ticket: Option<paas::ScopedEscalationTicket> = None;
    let mut identity_mismatch: Option<String> = None;
    let mut workspace_mismatch: Option<String> = None;
    let mut auth_failed = false;
    let mut is_mcp_ui_session = false;
    if is_operator {
        bound_ws_path = Some(state.default_workspace.clone());
        if let Some(ref ws_id) = bound_ws_id {
            if let Some(ws_rec) = k.paas.get_workspace(&org_id, ws_id).await {
                bound_ws_path = Some(ws_rec.host_repo_path);
            }
        }
    } else if let Some(ref token_hdr) = raw_auth {
        if let Some(ticket_raw) = bearer.as_deref().filter(|t| t.starts_with("ast_")) {
            if let Some(ticket) = k.paas.verify_escalation_ticket(ticket_raw).await {
                org_id = ticket.org_id.clone();
                scoped_ticket = Some(ticket);
            } else {
                auth_failed = true;
            }
        } else if let Some(key_rec) = k.paas.authenticate_token(token_hdr).await {
            key_org = Some(key_rec.org_id.clone());
            key_scope = Some(key_rec.key_scope);
            key_workspace_id = key_rec.workspace_id.clone();
            org_id = key_rec.org_id;
            if let Some(hdr_agent) = headers
                .get("x-aegis-agent")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
            {
                if hdr_agent != key_rec.agent_id {
                    identity_mismatch = Some(format!(
                        "Tenant API key cannot spoof agent_id or role (bound to agent_id '{}', got '{}')",
                        key_rec.agent_id, hdr_agent
                    ));
                }
            }
            if identity_mismatch.is_none() {
                if let Some(hdr_role) = headers
                    .get("x-aegis-role")
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                {
                    if hdr_role != key_rec.role {
                        identity_mismatch = Some(format!(
                            "Tenant API key cannot spoof agent_id or role (bound to role '{}', got '{}')",
                            key_rec.role, hdr_role
                        ));
                    }
                }
            }
            agent_id = key_rec.agent_id;
            role = key_rec.role;
            if let Some(ref key_ws_id) = key_rec.workspace_id {
                if let Some(hdr_ws) = bound_ws_id.as_deref() {
                    if hdr_ws.trim() != key_ws_id.trim() {
                        workspace_mismatch = Some(format!(
                            "API key is bound to workspace '{}' and cannot access workspace '{}'",
                            key_ws_id,
                            hdr_ws.trim()
                        ));
                    }
                }
                bound_ws_id = Some(key_ws_id.clone());
                if let Some(ws_rec) = k.paas.get_workspace(&org_id, key_ws_id).await {
                    bound_ws_path = Some(ws_rec.host_repo_path);
                }
            } else if let Some(ref ws_id) = bound_ws_id {
                if let Some(ws_rec) = k.paas.get_workspace(&org_id, ws_id.trim()).await {
                    bound_ws_id = Some(ws_rec.workspace_id);
                    bound_ws_path = Some(ws_rec.host_repo_path);
                }
            } else {
                let org_workspaces = k.paas.list_workspaces(Some(&org_id)).await;
                if org_workspaces.len() == 1 {
                    bound_ws_id = Some(org_workspaces[0].workspace_id.clone());
                    bound_ws_path = Some(org_workspaces[0].host_repo_path.clone());
                }
            }
        } else {
            auth_failed = true;
        }
    } else if auth_mode == DaemonAuth::Required {
        if is_mcp_ui_cookie_route(&method, &req_path) {
            if let Some(sid) = headers
                .get("cookie")
                .and_then(|c| extract_cookie_value(c, "aegis_mcp_ui"))
            {
                if k.validate_mcp_ui_session(sid).await {
                    is_mcp_ui_session = true;
                    bound_ws_path = Some(state.default_workspace.clone());
                }
            }
        }
        if !is_mcp_ui_session && !is_public_route(&method, &full_target) {
            auth_failed = true;
        }
    } else {
        bound_ws_path = Some(state.default_workspace.clone());
        if let Some(ref ws_id) = bound_ws_id {
            if let Some(ws_rec) = k.paas.get_workspace(&org_id, ws_id).await {
                bound_ws_path = Some(ws_rec.host_repo_path);
            }
        }
    }

    let is_mcp_ui_api_route = req_path == "/v1/status"
        || req_path == "/api/status"
        || req_path.starts_with("/v1/approvals/")
        || req_path.starts_with("/v1/mcp/")
        || req_path == "/v1/devices"
        || req_path.starts_with("/v1/devices/")
        || (method == "GET" && req_path == "/v1/approver")
        || (method == "POST" && req_path == "/v1/leases/revoke");
    if is_mcp_ui_session && is_mcp_ui_api_route {
        if state.local_addr.ip().is_loopback() && !has_trusted_proxy {
            if let Some(host_hdr) = headers.get("host") {
                if !is_loopback_host_header(host_hdr) {
                    return attach_security_headers(json_response(
                        StatusCode::FORBIDDEN,
                        json!({
                            "error": "Rejected non-loopback Host header on UI session (DNS rebinding protection)"
                        }),
                    ));
                }
            }
        }
        if headers
            .get("sec-fetch-site")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("cross-site"))
        {
            return attach_security_headers(json_response(
                StatusCode::FORBIDDEN,
                json!({ "error": "Cross-site requests using UI session cookie are forbidden" }),
            ));
        }
        if let Some(origin) = headers.get("origin") {
            let expected_host = if state.trust_proxy_headers {
                headers
                    .get("x-forwarded-host")
                    .and_then(|v| v.split(',').next())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .or_else(|| headers.get("host").map(String::as_str))
            } else {
                headers.get("host").map(String::as_str)
            };
            if !expected_host.is_some_and(|h| origin_matches_host(origin, h)) {
                return attach_security_headers(json_response(
                    StatusCode::FORBIDDEN,
                    json!({ "error": "Cross-origin request rejected (Origin does not match Host)" }),
                ));
            }
        }
    }

    let effective_is_operator = is_operator
        || (is_mcp_ui_session
            && (req_path == "/v1/status"
                || req_path == "/api/status"
                || req_path.starts_with("/v1/approvals/")
                || (method == "GET" && req_path == "/v1/devices")
                || (method == "DELETE" && req_path.starts_with("/v1/devices/"))
                || (method == "GET" && req_path == "/v1/approver")
                || (method == "POST" && req_path == "/v1/leases/revoke")));

    // Enforce 2 MiB limit before authentication / on non-handoff routes; only authenticated
    // handoff routes may stream up to MAX_HTTP_BODY_BYTES (64 MiB).
    let is_handoff_route = req_path.starts_with("/v1/relay/handoff/")
        || (req_path.starts_with("/v1/sessions/") && req_path.contains("/handoff"));
    let is_authenticated_principal =
        is_operator || key_org.is_some() || auth_mode == DaemonAuth::Disabled;
    let max_body_bytes = if !auth_failed && is_handoff_route && is_authenticated_principal {
        MAX_HTTP_BODY_BYTES
    } else {
        MAX_PRE_AUTH_BODY_BYTES
    };
    if let Some(cl) = declared_content_length {
        if cl > max_body_bytes {
            return attach_security_headers(
                GatewayError::PayloadTooLarge(format!(
                    "Request body exceeds {max_body_bytes} byte limit"
                ))
                .into_response(),
            );
        }
    }

    if auth_failed {
        return attach_security_headers(
            GatewayError::Unauthorized(
                "Invalid or missing Aegis Cloud API key (expected `Authorization: Bearer ak_live_...`)"
                    .to_string(),
            )
            .into_response(),
        );
    }

    // Per-IP fixed-window rate limiter for unauthenticated mutation / public routes.
    let is_unauthenticated =
        !is_operator && key_org.is_none() && scoped_ticket.is_none() && !is_mcp_ui_session;
    if auth_mode == DaemonAuth::Required && is_unauthenticated {
        let public_bucket: Option<&'static str> =
            if method == "POST" && req_path.starts_with("/v1/tenants/keys") {
                Some("tenants_keys")
            } else if req_path.starts_with("/v1/billing/checkout") {
                Some("billing_checkout")
            } else if method == "POST" && req_path.starts_with("/v1/billing/claim") {
                Some("billing_claim")
            } else if method == "POST"
                && (req_path.starts_with("/v1/telemetry/ping")
                    || req_path == "/v1/telemetry/friction")
            {
                Some("telemetry")
            } else if method == "POST" && req_path == "/v1/devices/pair/claim" {
                Some("pair_claim")
            } else if method == "POST" && req_path.starts_with("/approver/enroll") {
                Some("approver_enroll")
            } else {
                None
            };
        if let Some(bucket) = public_bucket {
            let peer_ip = parts
                .extensions
                .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
                .map(|ci| ci.0.ip())
                .unwrap_or_else(|| std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
            let client_ip = if state.trust_proxy_headers {
                extract_client_ip_from_xff(&parts.headers, peer_ip)
            } else {
                peer_ip
            };
            if !state.rate_limiter.check_and_increment(client_ip, bucket) {
                let mut resp = GatewayError::RateLimited(
                    "Rate limit exceeded; please retry shortly".to_string(),
                )
                .into_response();
                resp.headers_mut()
                    .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
                return attach_security_headers(resp);
            }
        }
    }

    // Reject header-level spoofing / operator-only route violations before reading the body.
    if auth_mode == DaemonAuth::Required {
        if let Some(ref reason) = identity_mismatch {
            return attach_security_headers(json_response(
                StatusCode::FORBIDDEN,
                json!({ "error": reason }),
            ));
        }
        if is_operator_only_route(&method, &full_target)
            && !effective_is_operator
            && !(is_mcp_ui_session && req_path.starts_with("/v1/mcp/"))
        {
            return attach_security_headers(json_response(
                StatusCode::FORBIDDEN,
                json!({
                    "error": "This endpoint is reserved for the operator (Authorization: Bearer <operator token> or X-Aegis-Admin-Secret); tenant/agent API keys cannot use it."
                }),
            ));
        }
    }

    let body_bytes = match tokio::time::timeout(
        HTTP_REQUEST_READ_TIMEOUT,
        axum::body::to_bytes(body, max_body_bytes),
    )
    .await
    {
        Ok(Ok(b)) => b,
        Ok(Err(err)) => {
            let msg = err.to_string().to_ascii_lowercase();
            if msg.contains("length limit") || msg.contains("too large") {
                return attach_security_headers(json_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    json!({ "error": format!("Request body exceeds {max_body_bytes} byte limit") }),
                ));
            }
            return attach_security_headers(json_response(
                StatusCode::REQUEST_TIMEOUT,
                json!({ "error": "Request read timed out before complete body arrived" }),
            ));
        }
        Err(_) => {
            return attach_security_headers(json_response(
                StatusCode::REQUEST_TIMEOUT,
                json!({ "error": "Request read timed out before complete body arrived" }),
            ));
        }
    };

    let body_str = if body_bytes.is_empty() {
        String::new()
    } else if body_bytes.len() <= MAX_PRE_AUTH_BODY_BYTES {
        let vec: Vec<u8> = body_bytes.into();
        match String::from_utf8(vec) {
            Ok(s) => s,
            Err(e) => {
                if e.as_bytes().contains(&0) {
                    String::new()
                } else {
                    String::from_utf8_lossy(e.as_bytes()).into_owned()
                }
            }
        }
    } else {
        let vec: Vec<u8> = body_bytes.into();
        if vec.contains(&0) {
            String::new()
        } else {
            String::from_utf8(vec).unwrap_or_default()
        }
    };

    let forbidden: Option<String> = if auth_mode == DaemonAuth::Disabled {
        None
    } else if let Some(ref ticket) = scoped_ticket {
        let allowed_route = (method == "GET"
            && (req_path.starts_with("/v1/status")
                || req_path.starts_with("/api/status")
                || req_path.starts_with("/v1/approvals/diff")
                || req_path == "/v1/approver"))
            || (method == "POST" && req_path == "/v1/approvals/decide");
        if !allowed_route {
            Some("Scoped escalation ticket is restricted to inspecting and deciding its bound escalation".to_string())
        } else if let Some(req_o) = requested_orgs(&full_target, &body_str)
            .into_iter()
            .find(|req| req != &ticket.org_id)
        {
            Some(format!(
                "Scoped escalation ticket for org '{}' cannot access org '{}'",
                ticket.org_id, req_o
            ))
        } else if req_path.starts_with("/v1/approvals/diff") {
            let mut q_esc = String::new();
            if let Some((_, qs)) = full_target.split_once('?') {
                for pair in qs.split('&') {
                    if let Some((qk, qv)) = pair.split_once('=') {
                        if matches!(qk, "escalation_id" | "id") && !qv.is_empty() {
                            q_esc = qv.to_string();
                        }
                    }
                }
            }
            (!q_esc.is_empty() && q_esc != ticket.escalation_id)
                .then(|| "Scoped escalation ticket cannot inspect another escalation".to_string())
        } else if req_path == "/v1/approvals/decide" {
            let b_esc = serde_json::from_str::<Value>(body_str.trim())
                .ok()
                .and_then(|v| {
                    v.get("escalation_id")
                        .and_then(|s| s.as_str())
                        .map(str::to_string)
                })
                .unwrap_or_default();
            (b_esc != ticket.escalation_id)
                .then(|| "Scoped escalation ticket cannot decide another escalation".to_string())
        } else {
            None
        }
    } else {
        key_org
            .as_deref()
            .and_then(|own| {
                requested_orgs(&full_target, &body_str)
                    .into_iter()
                    .find(|req| req != own)
                    .map(|req| format!("API key for org '{}' cannot access org '{}'", own, req))
            })
            .or_else(|| {
                key_workspace_id.as_deref().and_then(|bound_ws| {
                    requested_workspaces(&full_target, &body_str)
                        .into_iter()
                        .find(|req_ws| req_ws.trim() != bound_ws.trim())
                        .map(|req_ws| {
                            format!(
                                "API key is bound to workspace '{}' and cannot access workspace '{}'",
                                bound_ws, req_ws
                            )
                        })
                })
            })
            .or(workspace_mismatch)
    };

    let host_exec_locked: Option<&'static str> = if forbidden.is_some()
        || k.active_host_exec_runs() == 0
    {
        None
    } else if (method == "POST"
        && (req_path.starts_with("/v1/tenants/plan") || req_path.starts_with("/v1/tenants/keys")))
        || (method == "DELETE" && req_path.starts_with("/v1/approver"))
        || (method == "DELETE" && req_path == "/v1/orgs")
        || (method == "POST" && req_path.starts_with("/v1/vault/secrets"))
        || (method == "POST" && req_path.starts_with("/v1/leases/revoke"))
        || ((is_operator || is_mcp_ui_session)
            && method == "POST"
            && (req_path == "/mcp"
                || req_path == "/v1/mcp"
                || req_path == "/a2a"
                || req_path == "/v1/a2a"
                || req_path.starts_with("/mcp/")
                || req_path.starts_with("/v1/mcp/")
                || req_path.starts_with("/a2a/")
                || req_path.starts_with("/v1/a2a/")))
    {
        Some("Control-plane mutations are locked while an unsandboxed host_exec process is active")
    } else {
        None
    };

    if let Some(reason) = forbidden {
        return attach_security_headers(GatewayError::Forbidden(reason).into_response());
    }
    if let Some(lock_msg) = host_exec_locked {
        return attach_security_headers(json_response(
            StatusCode::LOCKED,
            json!({ "error": lock_msg }),
        ));
    }

    parts.extensions.insert(AuthContext {
        full_target,
        headers,
        body_str,
        org_id,
        agent_id,
        role,
        bound_ws_id,
        bound_ws_path,
        is_operator: effective_is_operator,
        key_org,
        key_scope,
        key_workspace_id,
        scoped_ticket,
        auth_mode,
    });

    let rebuilt = Request::from_parts(parts, Body::empty());
    let resp = next.run(rebuilt).await;
    attach_security_headers(resp)
}

pub(crate) fn extract_client_ip_from_xff(
    headers: &axum::http::HeaderMap,
    peer_ip: std::net::IpAddr,
) -> std::net::IpAddr {
    let mut fallback: Option<std::net::IpAddr> = None;
    for header_val in headers.get_all("x-forwarded-for").iter().rev() {
        let Ok(raw) = header_val.to_str() else {
            return peer_ip;
        };
        for hop in raw.split(',').rev() {
            let trimmed = hop.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(ip) = trimmed.parse::<std::net::IpAddr>() else {
                return peer_ip;
            };
            if fallback.is_none() {
                fallback = Some(ip);
            }
            if ip != peer_ip && !ip.is_loopback() {
                return ip;
            }
        }
    }
    fallback.unwrap_or(peer_ip)
}

#[cfg(test)]
mod tests {
    use super::is_mcp_ui_cookie_route;

    #[test]
    fn p1_7_cookie_routes_include_leases_revoke_and_approver_get() {
        assert!(is_mcp_ui_cookie_route("POST", "/v1/leases/revoke"));
        assert!(is_mcp_ui_cookie_route("GET", "/v1/approver"));
        assert!(!is_mcp_ui_cookie_route("DELETE", "/v1/approver"));
        assert!(!is_mcp_ui_cookie_route("GET", "/v1/leases/revoke"));
    }
}
