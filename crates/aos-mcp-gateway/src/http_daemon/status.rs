use super::*;

pub(super) async fn dashboard(Extension(_ctx): Extension<AuthContext>) -> Response {
    html_response(
        StatusCode::OK,
        paas::render_dashboard_html(Path::new("")),
    )
}

pub const MCP_UI_PAGE_HTML: &str = include_str!("../assets/mcp_ui.html");

pub(super) async fn approve_page() -> Response {
    html_response(StatusCode::OK, approver::APPROVE_PAGE_HTML.to_string())
}

pub(super) async fn mcp_ui_page() -> Response {
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            ),
            (
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static(
                    "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'",
                ),
            ),
            (header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY")),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
            (
                header::REFERRER_POLICY,
                HeaderValue::from_static("no-referrer"),
            ),
        ],
        MCP_UI_PAGE_HTML.to_string(),
    )
        .into_response()
}

pub(super) async fn mcp_ui_session_bootstrap(
    State(state): State<DaemonState>,
    Extension(ctx): Extension<AuthContext>,
) -> Response {
    let params = ctx
        .full_target
        .split_once('?')
        .map(|(_, qs)| crate::mcp_http::parse_query_params(qs))
        .unwrap_or_default();
    let code = params.get("code").map(String::as_str).unwrap_or("");
    let Some(sid) = state.kernel.redeem_mcp_ui_bootstrap_code(code).await else {
        return json_response(
            StatusCode::UNAUTHORIZED,
            json!({
                "error": "Invalid, expired, or already-used console bootstrap code. Re-run `aegis-os console` or `aegis-os mcp ui`, or authenticate with an operator token."
            }),
        );
    };

    let mode = params
        .get("mode")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or("local");
    let mut query_parts = vec![format!(
        "mode={}",
        crate::mcp_http::percent_encode_component(mode)
    )];
    if let Some(org) = params.get("org").map(|s| s.trim()).filter(|s| !s.is_empty()) {
        query_parts.push(format!(
            "org={}",
            crate::mcp_http::percent_encode_component(org)
        ));
    }
    if params.get("allow_local_http").is_some_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes"
        )
    }) {
        query_parts.push("allow_local_http=1".to_string());
    }
    let next_target = params
        .get("next")
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let base_query = query_parts.join("&");
    let redirect_target = match next_target.as_str() {
        "dashboard" => format!("/dashboard?{base_query}"),
        "approve" | "approvals" => format!("/approve?{base_query}"),
        "devices" => format!("/dashboard?tab=devices&{base_query}"),
        _ => format!("/mcp-ui?{base_query}"),
    };
    let cookie_val =
        format!("aegis_mcp_ui={sid}; HttpOnly; SameSite=Strict; Path=/; Max-Age=43200");

    (
        StatusCode::SEE_OTHER,
        [
            (
                header::LOCATION,
                HeaderValue::from_str(&redirect_target)
                    .unwrap_or_else(|_| HeaderValue::from_static("/mcp-ui")),
            ),
            (
                header::SET_COOKIE,
                HeaderValue::from_str(&cookie_val)
                    .unwrap_or_else(|_| HeaderValue::from_static("")),
            ),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (
                header::REFERRER_POLICY,
                HeaderValue::from_static("no-referrer"),
            ),
        ],
        "".to_string(),
    )
        .into_response()
}

pub(super) async fn install_sh() -> Response {
    shell_response(StatusCode::OK, paas::INSTALL_SH.to_string())
}

pub(super) async fn health() -> Response {
    json_response(
        StatusCode::OK,
        json!({
            "status": "ok",
            "service": "aegis-os-paas-daemon",
            "version": env!("CARGO_PKG_VERSION")
        }),
    )
}

pub(super) async fn get_release(
    State(state): State<DaemonState>,
    AxumPath(name): AxumPath<String>,
) -> Response {
    if !name.is_empty() && !name.contains("..") && !name.contains('/') && !name.contains('\\') && !name.contains('\0') {
        let file_path = state.kernel.runtime_data_root.join("releases").join(&name);
        if let Ok(meta) = tokio::fs::symlink_metadata(&file_path).await {
            if !meta.file_type().is_symlink() && meta.is_file() {
                if let Ok(bytes) = tokio::fs::read(&file_path).await {
                    return (
                        StatusCode::OK,
                        [(
                            header::CONTENT_TYPE,
                            HeaderValue::from_static("application/octet-stream"),
                        )],
                        bytes,
                    )
                        .into_response();
                }
            }
        }
    }
    json_response(StatusCode::NOT_FOUND, json!({ "error": "Not found" }))
}

pub(super) async fn agent_card(
    State(state): State<DaemonState>,
    Extension(ctx): Extension<AuthContext>,
) -> Response {
    let base_url = format!("http://{}", state.local_addr);
    let all_peers = state
        .kernel
        .ipc
        .list_all_peers()
        .await
        .unwrap_or_default();
    let visible_peers: Vec<_> = if ctx.auth_mode == DaemonAuth::Disabled || ctx.is_operator {
        all_peers.into_iter().filter(|p| p.online).collect()
    } else if let Some(ref own_org) = ctx.key_org {
        all_peers
            .into_iter()
            .filter(|p| p.online && p.org_id == *own_org)
            .collect()
    } else if ctx.scoped_ticket.is_some() {
        Vec::new()
    } else {
        // Unauthenticated under DaemonAuth::Required: never expose cross-tenant or PaaS-hosted
        // private peer IDs when tenant keys or workspaces exist or multiple orgs are registered.
        let has_tenants = !state.kernel.paas.list_api_keys(None).await.is_empty()
            || !state.kernel.paas.list_workspaces(None).await.is_empty();
        let online: Vec<_> = all_peers.into_iter().filter(|p| p.online).collect();
        let distinct_orgs: std::collections::HashSet<&str> =
            online.iter().map(|p| p.org_id.as_str()).collect();
        if !has_tenants && distinct_orgs.len() <= 1 {
            online
        } else {
            Vec::new()
        }
    };
    let cards: Vec<_> = visible_peers
        .iter()
        .map(|p| p.to_agent_card(&base_url))
        .collect();
    let skills: Vec<_> = cards.iter().flat_map(|c| c.skills.clone()).collect();
    json_response(
        StatusCode::OK,
        json!({
            "name": "aegis-os-workstation-gateway",
            "description": "Aegis OS Policy-Governed Multi-Agent A2A & MCP Gateway",
            "url": format!("{}/a2a", base_url),
            "version": env!("CARGO_PKG_VERSION"),
            "protocolVersion": "0.2.0",
            "capabilities": {
                "streaming": true,
                "pushNotifications": true,
                "stateTransitionHistory": true,
                "aegisPolicyKernel": true,
                "aegisCloudPaas": true
            },
            "defaultInputModes": ["text/plain", "application/json", "application/octet-stream"],
            "defaultOutputModes": ["text/plain", "application/json", "application/octet-stream"],
            "skills": skills,
            "agents": cards
        }),
    )
}

fn sanitize_memory_guard_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let rest = if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("http://") {
        &trimmed[7..]
    } else {
        return None;
    };
    if rest.contains('@') || rest.contains('?') || rest.contains('#') {
        return None;
    }
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.is_empty() || authority.contains('/') {
        return None;
    }
    let (host, port_opt) = if let Some(after_open) = authority.strip_prefix('[') {
        let (inner_host, after_close) = after_open.split_once(']')?;
        if inner_host != "::1" {
            return None;
        }
        if after_close.is_empty() {
            ("[::1]", None)
        } else if let Some(port_str) = after_close.strip_prefix(':') {
            let port: u16 = port_str.parse().ok()?;
            if port == 0 {
                return None;
            }
            ("[::1]", Some(port))
        } else {
            return None;
        }
    } else if let Some((h, port_str)) = authority.split_once(':') {
        let port: u16 = port_str.parse().ok()?;
        if port == 0 {
            return None;
        }
        match h.to_ascii_lowercase().as_str() {
            "127.0.0.1" => ("127.0.0.1", Some(port)),
            "localhost" => ("localhost", Some(port)),
            _ => return None,
        }
    } else {
        match authority.to_ascii_lowercase().as_str() {
            "127.0.0.1" => ("127.0.0.1", None),
            "localhost" => ("localhost", None),
            _ => return None,
        }
    };
    Some(match port_opt {
        Some(port) => format!("http://{host}:{port}"),
        None => format!("http://{host}"),
    })
}

fn resolved_memory_guard_url(k: &AegisRuntimeKernel) -> Option<String> {
    let raw = std::env::var("AOS_MEMORY_URL")
        .ok()
        .or_else(|| k.memory_url.clone())?;
    sanitize_memory_guard_url(&raw)
}

pub(super) async fn api_status(
    State(state): State<DaemonState>,
    Extension(ctx): Extension<AuthContext>,
) -> Response {
    let k = &state.kernel;
    let requested_scope = if let Some(val) = requested_org(&ctx.full_target, "") {
        val
    } else if ctx.org_id == "default-org" {
        "*".to_string()
    } else {
        ctx.org_id.clone()
    };

    if let Some(ref ticket) = ctx.scoped_ticket {
        let all_matched: Vec<_> = k
            .policy
            .list_escalations(&ticket.org_id)
            .await
            .unwrap_or_default()
            .into_iter()
            .filter(|e| e.escalation_id == ticket.escalation_id)
            .collect();
        let mut matched_pending = Vec::new();
        let mut matched_recent = Vec::new();
        for esc in all_matched {
            if esc.status == aos_core::EscalationStatus::Pending {
                matched_pending.push(esc);
            } else {
                matched_recent.push(esc);
            }
        }
        return json_response(
            StatusCode::OK,
            json!({
                "org_id": ticket.org_id,
                "peers": [],
                "global_peers": [],
                "a2a_tasks": [],
                "pending_escalations": matched_pending,
                "recent_escalations": matched_recent,
                "active_leases": [],
                "workspaces": [],
                "api_keys": [],
                "tenants": [],
                "secrets": [],
                "telemetry": Value::Null,
                "devices_count": 0,
                "memory_guard_url": Value::Null
            }),
        );
    }

    let effective_org = if ctx.is_operator || ctx.auth_mode == DaemonAuth::Disabled {
        requested_scope
    } else {
        ctx.org_id.clone()
    };
    let peers = if effective_org == "*" {
        k.ipc.list_all_peers().await.unwrap_or_default()
    } else {
        k.ipc.list_peers(&effective_org).await.unwrap_or_default()
    };
    let global_peers = if effective_org == "*" {
        peers.clone()
    } else {
        Vec::new()
    };
    let tasks = if effective_org == "*" {
        k.ipc.list_tasks(None, None).await.unwrap_or_default()
    } else {
        k.ipc
            .list_tasks(Some(&effective_org), None)
            .await
            .unwrap_or_default()
    };
    let all_escalations = k
        .policy
        .list_escalations(&effective_org)
        .await
        .unwrap_or_default();
    let mut escalations = Vec::new();
    let mut recent_escalations = Vec::new();
    for esc in all_escalations {
        if esc.status == aos_core::EscalationStatus::Pending {
            escalations.push(esc);
        } else {
            recent_escalations.push(esc);
        }
    }
    if recent_escalations.len() > 50 {
        let start = recent_escalations.len() - 50;
        recent_escalations = recent_escalations.split_off(start);
    }
    let leases = k
        .policy
        .list_leases(&effective_org, None)
        .await
        .unwrap_or_default();
    let workspaces = k.paas.list_workspaces(Some(&effective_org)).await;
    let api_keys =
        if ctx.is_operator || ctx.auth_mode == DaemonAuth::Disabled || ctx.key_org.is_some() {
            k.paas.list_api_keys(Some(&effective_org)).await
        } else {
            Vec::new()
        };
    let tenants = k.paas.list_tenants(Some(&effective_org)).await;
    let secrets = if effective_org == "*" {
        let mut all_sec = k.egress.list_redacted_secrets("aegis-os").await;
        all_sec.extend(k.egress.list_redacted_secrets("acme").await);
        all_sec.extend(k.egress.list_redacted_secrets("default-org").await);
        all_sec
    } else {
        k.egress.list_redacted_secrets(&effective_org).await
    };
    let telemetry = if effective_org == "*" {
        Some(k.paas.get_telemetry_stats().await)
    } else {
        None
    };
    let devices_count = if effective_org == "*" {
        let mut orgs = std::collections::BTreeSet::new();
        orgs.insert("default-org".to_string());
        orgs.insert("aegis-os".to_string());
        orgs.insert("acme".to_string());
        for p in &peers {
            orgs.insert(p.org_id.clone());
        }
        for w in &workspaces {
            orgs.insert(w.org_id.clone());
        }
        for k_rec in &api_keys {
            if let Some(org) = k_rec.get("org_id").and_then(|v| v.as_str()) {
                orgs.insert(org.to_string());
            }
        }
        for t in &tenants {
            orgs.insert(t.org_id.clone());
        }
        let mut count = 0usize;
        for org in orgs {
            count += k
                .relay
                .store
                .list_devices(&org)
                .await
                .into_iter()
                .filter(|d| d.revoked_at_ms.is_none())
                .count();
        }
        count
    } else {
        k.relay
            .store
            .list_devices(&effective_org)
            .await
            .into_iter()
            .filter(|d| d.revoked_at_ms.is_none())
            .count()
    };
    let memory_guard_url = resolved_memory_guard_url(k);
    json_response(
        StatusCode::OK,
        json!({
            "org_id": effective_org,
            "peers": peers,
            "global_peers": global_peers,
            "a2a_tasks": tasks,
            "pending_escalations": escalations,
            "recent_escalations": recent_escalations,
            "active_leases": leases,
            "workspaces": workspaces,
            "api_keys": api_keys,
            "tenants": tenants,
            "secrets": secrets,
            "telemetry": telemetry,
            "devices_count": devices_count,
            "memory_guard_url": memory_guard_url
        }),
    )
}

pub(super) async fn post_friction(
    State(state): State<DaemonState>,
    Extension(ctx): Extension<AuthContext>,
) -> Response {
    if ctx.body_str.len() > 16 * 1024 {
        return json_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            json!({ "error": "Friction payload exceeds 16 KiB limit" }),
        );
    }
    let Ok(payload) = serde_json::from_str::<paas::FrictionReportPayload>(ctx.body_str.trim())
    else {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({ "error": "Invalid friction telemetry JSON payload" }),
        );
    };
    match state.kernel.paas.record_friction_report(&payload).await {
        Ok(val) => json_response(StatusCode::OK, val),
        Err(e) => json_response(StatusCode::BAD_REQUEST, json!({ "error": e.to_string() })),
    }
}

pub(super) async fn get_friction_stats(State(state): State<DaemonState>) -> Response {
    json_response(StatusCode::OK, state.kernel.paas.get_friction_stats().await)
}

pub(super) async fn post_telemetry_ping(
    State(state): State<DaemonState>,
    Extension(ctx): Extension<AuthContext>,
) -> Response {
    let Ok(payload) = serde_json::from_str::<paas::TelemetryPingPayload>(ctx.body_str.trim())
    else {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({ "error": "Invalid telemetry ping JSON payload" }),
        );
    };
    match state.kernel.paas.record_telemetry_ping(payload).await {
        Ok(val) => json_response(StatusCode::OK, val),
        Err(e) => json_response(StatusCode::BAD_REQUEST, json!({ "error": e.to_string() })),
    }
}

pub(super) async fn get_telemetry_stats(State(state): State<DaemonState>) -> Response {
    json_response(StatusCode::OK, state.kernel.paas.get_telemetry_stats().await)
}

pub(super) async fn desktop_entitlements(
    State(state): State<DaemonState>,
    Extension(ctx): Extension<AuthContext>,
) -> Response {
    let status_val = state
        .kernel
        .paas
        .get_desktop_entitlements_payload(&ctx.org_id)
        .await;
    json_response(StatusCode::OK, status_val)
}
