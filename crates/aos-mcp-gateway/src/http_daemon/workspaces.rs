use super::*;

fn query_param(full_target: &str, key: &str) -> Option<String> {
    let (_, qs) = full_target.split_once('?')?;
    for pair in qs.split('&') {
        if let Some((qk, qv)) = pair.split_once('=') {
            let trimmed = qv.trim();
            if qk == key && !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn resolve_workspace_id(
    ctx: &AuthContext,
    payload: &Value,
    default_ws: Option<&str>,
) -> Result<Option<String>, Box<Response>> {
    let query_ws = query_param(&ctx.full_target, "workspace_id");
    let body_ws = payload
        .get("workspace_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    if ctx.auth_mode == DaemonAuth::Required && !ctx.is_operator {
        if let Some(ref key_ws) = ctx.key_workspace_id {
            let key_ws_trimmed = key_ws.trim();
            if let Some(ref qw) = query_ws {
                if qw != key_ws_trimmed {
                    return Err(Box::new(
                        GatewayError::Forbidden(format!(
                            "API key is bound to workspace '{}' and cannot access workspace '{}'",
                            key_ws_trimmed, qw
                        ))
                        .into_response(),
                    ));
                }
            }
            if let Some(ref bw) = body_ws {
                if bw != key_ws_trimmed {
                    return Err(Box::new(
                        GatewayError::Forbidden(format!(
                            "API key is bound to workspace '{}' and cannot access workspace '{}'",
                            key_ws_trimmed, bw
                        ))
                        .into_response(),
                    ));
                }
            }
            return Ok(Some(key_ws_trimmed.to_string()));
        }
    }

    Ok(query_ws
        .or(body_ws)
        .or_else(|| ctx.bound_ws_id.clone())
        .or_else(|| default_ws.map(str::to_string)))
}

pub(super) async fn post_workspaces(
    State(state): State<DaemonState>,
    Extension(ctx): Extension<AuthContext>,
) -> Response {
    let k = &state.kernel;
    let payload: Value = serde_json::from_str(ctx.body_str.trim()).unwrap_or_else(|_| json!({}));
    let w_org = if ctx.auth_mode == DaemonAuth::Required && !ctx.is_operator {
        ctx.org_id.as_str()
    } else {
        payload
            .get("org_id")
            .and_then(|v| v.as_str())
            .unwrap_or(&ctx.org_id)
    };
    let auth_tier = k.paas.get_tenant_plan(&ctx.org_id).await;
    if auth_tier != paas::PlanTier::Community
        && k.paas.get_tenant_plan(w_org).await == paas::PlanTier::Community
    {
        let _ = k.paas.set_tenant_plan(w_org, auth_tier).await;
    }
    let allow_local_source = ctx.is_operator || ctx.auth_mode == DaemonAuth::Disabled;
    let w_id = match resolve_workspace_id(&ctx, &payload, Some("")) {
        Ok(Some(ws)) => ws,
        Ok(None) => String::new(),
        Err(resp) => return *resp,
    };
    let default_src = if allow_local_source {
        state.default_workspace.to_str().unwrap_or("cloud-sync")
    } else {
        "cloud-sync"
    };
    let w_src = payload
        .get("source_url")
        .or_else(|| payload.get("git_url"))
        .and_then(|v| v.as_str())
        .unwrap_or(default_src);
    let w_branch = payload
        .get("branch")
        .and_then(|v| v.as_str())
        .unwrap_or("main");
    let w_agents: Vec<String> = payload
        .get("agents")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_else(|| vec!["cloud-coder-1".to_string()]);
    match k
        .paas
        .provision_workspace_with_policy(
            k,
            w_org,
            &w_id,
            w_src,
            w_branch,
            w_agents,
            allow_local_source,
        )
        .await
    {
        Ok(rec) => json_response(
            StatusCode::OK,
            json!({
                "status": "provisioned",
                "workspace": rec,
                "mcp_endpoint": format!("http://{}/v1/mcp", state.local_addr),
                "a2a_endpoint": format!("http://{}/v1/a2a", state.local_addr),
                "dashboard_url": format!("http://{}/dashboard", state.local_addr)
            }),
        ),
        Err(e)
            if e.to_string().contains("LOCAL_SOURCE_FORBIDDEN")
                || e.to_string().contains("allows at most") =>
        {
            GatewayError::Forbidden(e.to_string()).into_response()
        }
        Err(e) => GatewayError::Internal(e).into_response(),
    }
}

pub(super) async fn get_workspaces(
    State(state): State<DaemonState>,
    Extension(ctx): Extension<AuthContext>,
) -> Response {
    let scope = (ctx.auth_mode == DaemonAuth::Required && !ctx.is_operator)
        .then_some(ctx.org_id.as_str());
    let list = state.kernel.paas.list_workspaces(scope).await;
    json_response(StatusCode::OK, json!({ "workspaces": list }))
}

pub(super) async fn post_gc_idle(
    State(state): State<DaemonState>,
    Extension(ctx): Extension<AuthContext>,
) -> Response {
    let payload: Value = serde_json::from_str(ctx.body_str.trim()).unwrap_or_else(|_| json!({}));
    let idle_override = payload.get("idle_timeout_ms").and_then(|v| v.as_i64());
    match state
        .kernel
        .paas
        .hibernate_idle_workspaces(&state.kernel, idle_override)
        .await
    {
        Ok(hibernated) => json_response(
            StatusCode::OK,
            json!({
                "status": "gc_completed",
                "hibernated_count": hibernated.len(),
                "hibernated_workspaces": hibernated
            }),
        ),
        Err(e) => GatewayError::Internal(e).into_response(),
    }
}

pub(super) async fn post_hibernate(
    State(state): State<DaemonState>,
    Extension(ctx): Extension<AuthContext>,
) -> Response {
    let payload: Value = serde_json::from_str(ctx.body_str.trim()).unwrap_or_else(|_| json!({}));
    let w_org = if ctx.auth_mode == DaemonAuth::Required && !ctx.is_operator {
        ctx.org_id.as_str()
    } else {
        payload
            .get("org_id")
            .and_then(|v| v.as_str())
            .unwrap_or(&ctx.org_id)
    };
    let w_id = match resolve_workspace_id(&ctx, &payload, Some("ws-core")) {
        Ok(Some(ws)) => ws,
        Ok(None) => "ws-core".to_string(),
        Err(resp) => return *resp,
    };
    match state
        .kernel
        .paas
        .hibernate_workspace(&state.kernel, w_org, &w_id)
        .await
    {
        Ok(rec) => json_response(
            StatusCode::OK,
            json!({
                "status": "hibernated",
                "scale_to_zero": true,
                "workspace": rec
            }),
        ),
        Err(e) => GatewayError::NotFound(e.to_string()).into_response(),
    }
}

pub(super) async fn post_delete(
    State(state): State<DaemonState>,
    Extension(ctx): Extension<AuthContext>,
) -> Response {
    let payload: Value = serde_json::from_str(ctx.body_str.trim()).unwrap_or_else(|_| json!({}));
    let w_org = if ctx.auth_mode == DaemonAuth::Required && !ctx.is_operator {
        ctx.org_id.as_str()
    } else {
        payload
            .get("org_id")
            .and_then(|v| v.as_str())
            .unwrap_or(&ctx.org_id)
    };
    let w_id = match resolve_workspace_id(&ctx, &payload, Some("ws-core")) {
        Ok(Some(ws)) => ws,
        Ok(None) => "ws-core".to_string(),
        Err(resp) => return *resp,
    };
    match state
        .kernel
        .paas
        .delete_workspace(&state.kernel, w_org, &w_id)
        .await
    {
        Ok(val) => json_response(StatusCode::OK, val),
        Err(e) => GatewayError::NotFound(e.to_string()).into_response(),
    }
}

pub(super) async fn post_wake(
    State(state): State<DaemonState>,
    Extension(ctx): Extension<AuthContext>,
) -> Response {
    let payload: Value = serde_json::from_str(ctx.body_str.trim()).unwrap_or_else(|_| json!({}));
    let w_org = if ctx.auth_mode == DaemonAuth::Required && !ctx.is_operator {
        ctx.org_id.as_str()
    } else {
        payload
            .get("org_id")
            .and_then(|v| v.as_str())
            .unwrap_or(&ctx.org_id)
    };
    let w_id = match resolve_workspace_id(&ctx, &payload, Some("ws-core")) {
        Ok(Some(ws)) => ws,
        Ok(None) => "ws-core".to_string(),
        Err(resp) => return *resp,
    };
    match state
        .kernel
        .paas
        .wake_workspace_if_needed(&state.kernel, w_org, &w_id)
        .await
    {
        Ok((rec, wake_ms)) => json_response(
            StatusCode::OK,
            json!({
                "status": "active",
                "wake_latency_ms": wake_ms,
                "workspace": rec
            }),
        ),
        Err(e) => GatewayError::NotFound(e.to_string()).into_response(),
    }
}

pub(super) async fn post_sync_up(
    State(state): State<DaemonState>,
    Extension(ctx): Extension<AuthContext>,
) -> Response {
    let payload: Value = serde_json::from_str(ctx.body_str.trim()).unwrap_or_else(|_| json!({}));
    let w_org = if ctx.auth_mode == DaemonAuth::Required && !ctx.is_operator {
        ctx.org_id.as_str()
    } else {
        payload
            .get("org_id")
            .and_then(|v| v.as_str())
            .unwrap_or(&ctx.org_id)
    };
    let w_id = match resolve_workspace_id(&ctx, &payload, Some("ws-core")) {
        Ok(Some(ws)) => ws,
        Ok(None) => "ws-core".to_string(),
        Err(resp) => return *resp,
    };
    let files: Vec<paas::SourceFileEntry> = payload
        .get("files")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();
    match state
        .kernel
        .paas
        .sync_up_source_bundle(&state.kernel, w_org, &w_id, files)
        .await
    {
        Ok(val) => json_response(StatusCode::OK, val),
        Err(e) if e.to_string().contains("QUOTA_EXCEEDED:") => json_response(
            StatusCode::PAYMENT_REQUIRED,
            json!({
                "error": e.to_string(),
                "code": "QUOTA_EXCEEDED"
            }),
        ),
        Err(e) => GatewayError::Internal(e).into_response(),
    }
}

pub(super) async fn workspaces_diff(
    State(state): State<DaemonState>,
    Extension(ctx): Extension<AuthContext>,
) -> Response {
    let payload: Value = serde_json::from_str(ctx.body_str.trim()).unwrap_or_else(|_| json!({}));
    let query_ws = match resolve_workspace_id(&ctx, &payload, None) {
        Ok(ws) => ws,
        Err(resp) => return *resp,
    };
    let (query_org, query_agent) = if ctx.auth_mode == DaemonAuth::Required && !ctx.is_operator {
        (ctx.org_id.clone(), ctx.agent_id.clone())
    } else {
        let mut org = payload
            .get("org_id")
            .and_then(|v| v.as_str())
            .unwrap_or(&ctx.org_id)
            .to_string();
        let mut agent = payload
            .get("agent_id")
            .and_then(|v| v.as_str())
            .unwrap_or(&ctx.agent_id)
            .to_string();
        if let Some(qo) = query_param(&ctx.full_target, "org_id") {
            org = qo;
        }
        if let Some(qa) = query_param(&ctx.full_target, "agent_id") {
            agent = qa;
        }
        (org, agent)
    };
    match state
        .kernel
        .paas
        .inspect_agent_diff(
            &state.kernel,
            &query_org,
            &query_agent,
            query_ws.as_deref(),
        )
        .await
    {
        Ok(val) => json_response(StatusCode::OK, val),
        Err(e) => GatewayError::Internal(e).into_response(),
    }
}

pub(super) async fn post_pr(
    State(state): State<DaemonState>,
    Extension(ctx): Extension<AuthContext>,
) -> Response {
    let payload: Value = serde_json::from_str(ctx.body_str.trim()).unwrap_or_else(|_| json!({}));
    let p_ws = match resolve_workspace_id(&ctx, &payload, None) {
        Ok(ws) => ws,
        Err(resp) => return *resp,
    };
    let (p_org, p_agent, p_role) = if ctx.auth_mode == DaemonAuth::Required && !ctx.is_operator {
        (
            ctx.org_id.clone(),
            ctx.agent_id.clone(),
            ctx.role.clone(),
        )
    } else {
        (
            query_param(&ctx.full_target, "org_id")
                .or_else(|| {
                    payload
                        .get("org_id")
                        .and_then(|v| v.as_str())
                        .map(str::to_string)
                })
                .unwrap_or_else(|| ctx.org_id.clone()),
            query_param(&ctx.full_target, "agent_id")
                .or_else(|| {
                    payload
                        .get("agent_id")
                        .and_then(|v| v.as_str())
                        .map(str::to_string)
                })
                .unwrap_or_else(|| ctx.agent_id.clone()),
            ctx.role.clone(),
        )
    };
    let p_branch = payload
        .get("branch_name")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let p_title = payload
        .get("commit_title")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let overwrite_bin = payload
        .get("overwrite_binaries")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let id = AgentIdentity::new(&p_org, &p_agent, &p_role);
    match state
        .kernel
        .paas
        .export_workspace_pr(
            &state.kernel,
            &id,
            p_ws.as_deref(),
            p_branch,
            p_title,
            overwrite_bin,
        )
        .await
    {
        Ok(val) => {
            let status =
                if val.get("status").and_then(|s| s.as_str()) == Some("approval_required") {
                    StatusCode::ACCEPTED
                } else {
                    StatusCode::OK
                };
            json_response(status, val)
        }
        Err(e) => GatewayError::Internal(e).into_response(),
    }
}
