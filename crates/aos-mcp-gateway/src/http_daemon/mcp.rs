use super::*;

fn parse_trust_level_str(raw: &str) -> McpTrustLevel {
    match raw.trim().to_ascii_lowercase().as_str() {
        "trusted" | "trusted_internal" | "internal" => McpTrustLevel::TrustedInternal,
        _ => McpTrustLevel::UntrustedExternal,
    }
}

fn parse_dlp_mode_str(raw: &str) -> aos_egress::PseudonymMode {
    match raw.trim().to_ascii_lowercase().as_str() {
        "block" => aos_egress::PseudonymMode::Block,
        "off" => aos_egress::PseudonymMode::Off,
        _ => aos_egress::PseudonymMode::Pseudonymize,
    }
}

fn payload_target_org<'a>(payload: &'a Value, default_org: &'a str) -> &'a str {
    payload
        .get("org_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(default_org)
}

pub(super) async fn get_inventory(
    State(state): State<DaemonState>,
    Extension(ctx): Extension<AuthContext>,
) -> Response {
    let inv_org = requested_org(&ctx.full_target, &ctx.body_str)
        .unwrap_or_else(|| ctx.org_id.clone());
    let inv = state
        .kernel
        .build_installed_mcp_inventory(&inv_org, None)
        .await;
    json_response(StatusCode::OK, inv)
}

pub(super) async fn get_registry(
    State(state): State<DaemonState>,
    Extension(ctx): Extension<AuthContext>,
) -> Response {
    let target_org = requested_org(&ctx.full_target, &ctx.body_str)
        .unwrap_or_else(|| ctx.org_id.clone());
    let params = ctx
        .full_target
        .split_once('?')
        .map(|(_, qs)| crate::mcp_http::parse_query_params(qs))
        .unwrap_or_default();
    let q = params
        .get("q")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let limit = params
        .get("limit")
        .and_then(|s| s.trim().parse::<usize>().ok())
        .unwrap_or(24)
        .clamp(1, 50);
    let cursor = params
        .get("cursor")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let allow_local_http = params.get("allow_local_http").is_some_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes"
        )
    });

    let page = match state
        .kernel
        .mcp_registry
        .browse_registry(&q, limit, cursor.as_deref(), allow_local_http)
        .await
    {
        Ok(page) => page,
        Err(e) => {
            return json_response(
                StatusCode::BAD_GATEWAY,
                json!({
                    "error": e.to_string(),
                    "org_id": target_org,
                    "registries": state.kernel.mcp_registry.configured_registries(),
                    "airgapped": state.kernel.mcp_registry.is_public_registry_disabled(),
                }),
            );
        }
    };

    let installed_servers = state
        .kernel
        .mcp_firewall
        .list_servers(Some(&target_org))
        .await;
    let mut installed_by_key: BTreeMap<String, String> = BTreeMap::new();
    let mut installed_ids = BTreeSet::new();
    for srv in &installed_servers {
        installed_ids.insert(srv.server_id.clone());
        installed_by_key.insert(srv.server_id.clone(), srv.server_id.clone());
        if let Some(ref reg_name) = srv.registry_name {
            installed_by_key.insert(reg_name.clone(), srv.server_id.clone());
        }
    }

    let candidates: Vec<Value> = page
        .candidates
        .into_iter()
        .filter_map(|cand| {
            let installed_id = installed_by_key
                .get(&cand.name)
                .or_else(|| installed_by_key.get(&cand.server_id))
                .cloned();
            let mut val = serde_json::to_value(&cand).ok()?;
            if let Some(obj) = val.as_object_mut() {
                obj.insert("trust_tier_label".to_string(), json!(cand.trust_tier.label()));
                obj.insert(
                    "already_installed".to_string(),
                    json!(installed_id.is_some()),
                );
                obj.insert("installed_server_id".to_string(), json!(installed_id));
            }
            Some(val)
        })
        .collect();

    let workspace_recommendations = if q.is_empty() && cursor.is_none() {
        McpRegistryClient::recommend_for_workspace(&state.default_workspace, &installed_ids)
    } else {
        Vec::new()
    };

    json_response(
        StatusCode::OK,
        json!({
            "org_id": target_org,
            "query": page.query,
            "registries": page.registries,
            "airgapped": page.airgapped,
            "next_cursor": page.next_cursor,
            "candidates": candidates,
            "workspace_recommendations": workspace_recommendations,
        }),
    )
}

pub(super) async fn post_install(
    State(state): State<DaemonState>,
    Extension(ctx): Extension<AuthContext>,
) -> Response {
    let payload: Value = serde_json::from_str(ctx.body_str.trim()).unwrap_or_else(|_| json!({}));
    let target_org = payload_target_org(&payload, &ctx.org_id);
    let target = payload
        .get("target")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    if target.is_empty() {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({ "error": "Missing non-empty `target`" }),
        );
    }

    let server_id = payload
        .get("server_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let scope = payload
        .get("scope")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("org")
        .to_string();
    let trust_level = payload
        .get("trust_level")
        .and_then(|v| v.as_str())
        .map(parse_trust_level_str)
        .unwrap_or(McpTrustLevel::UntrustedExternal);
    let dlp_mode = payload
        .get("dlp_mode")
        .and_then(|v| v.as_str())
        .map(parse_dlp_mode_str)
        .unwrap_or(aos_egress::PseudonymMode::Pseudonymize);
    let static_token = payload
        .get("token")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let mut env_vars = BTreeMap::new();
    if let Some(obj) = payload.get("env_vars").and_then(|v| v.as_object()) {
        for (k, v) in obj {
            let clean_k = k.trim();
            if clean_k.is_empty() {
                continue;
            }
            if let Some(val_str) = v.as_str() {
                if !val_str.is_empty() {
                    env_vars.insert(clean_k.to_string(), val_str.to_string());
                }
            }
        }
    }
    let sync_clients = payload
        .get("sync_clients")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let allow_local_http = payload
        .get("allow_local_http")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let dry_run = payload
        .get("dry_run")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let home_dir = std::env::var_os("HOME").map(PathBuf::from);
    let aegis_bin = std::env::current_exe().ok();
    let req = OperatorMcpInstallRequest {
        target: target.to_string(),
        server_id,
        scope,
        trust_level,
        dlp_mode,
        static_token,
        env_vars,
        sync_clients,
        allow_local_http,
        dry_run,
    };

    match state
        .kernel
        .operator_install_mcp(
            target_org,
            &state.default_workspace,
            home_dir.as_deref(),
            aegis_bin.as_deref(),
            req,
        )
        .await
    {
        Ok(res) => json_response(StatusCode::OK, res),
        Err(e) => json_response(StatusCode::BAD_REQUEST, json!({ "error": e.to_string() })),
    }
}

pub(super) async fn post_remove(
    State(state): State<DaemonState>,
    Extension(ctx): Extension<AuthContext>,
) -> Response {
    let payload: Value = serde_json::from_str(ctx.body_str.trim()).unwrap_or_else(|_| json!({}));
    let target_org = payload_target_org(&payload, &ctx.org_id);
    let server_id = payload
        .get("server_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    if server_id.is_empty() {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({ "error": "Missing non-empty `server_id`" }),
        );
    }
    let purge_auth = payload
        .get("purge_auth")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let keep_client_configs = payload
        .get("keep_client_configs")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let home_dir = std::env::var_os("HOME").map(PathBuf::from);

    match state
        .kernel
        .operator_remove_mcp(
            target_org,
            server_id,
            &state.default_workspace,
            home_dir.as_deref(),
            purge_auth,
            keep_client_configs,
        )
        .await
    {
        Ok(res) => json_response(StatusCode::OK, res),
        Err(e) => {
            let msg = e.to_string();
            let status = if msg.to_ascii_lowercase().contains("not registered")
                || msg.to_ascii_lowercase().contains("not found")
            {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::BAD_REQUEST
            };
            json_response(status, json!({ "error": msg }))
        }
    }
}

pub(super) async fn post_env(
    State(state): State<DaemonState>,
    Extension(ctx): Extension<AuthContext>,
) -> Response {
    let payload: Value = serde_json::from_str(ctx.body_str.trim()).unwrap_or_else(|_| json!({}));
    let target_org = payload_target_org(&payload, &ctx.org_id);
    let server_id = payload
        .get("server_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    if server_id.is_empty() {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({ "error": "Missing non-empty `server_id`" }),
        );
    }
    let mut env_vars = BTreeMap::new();
    if let Some(obj) = payload.get("env_vars").and_then(|v| v.as_object()) {
        for (k, v) in obj {
            let clean_k = k.trim();
            if clean_k.is_empty() {
                continue;
            }
            if let Some(val_str) = v.as_str() {
                env_vars.insert(clean_k.to_string(), val_str.to_string());
            }
        }
    }
    if env_vars.is_empty() {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({ "error": "Missing non-empty `env_vars` object" }),
        );
    }

    match state
        .kernel
        .mcp_firewall
        .set_stdio_server_env(target_org, server_id, env_vars)
        .await
    {
        Ok(rec) => {
            let sealed_env_keys = match &rec.transport {
                UpstreamTransportSpec::Stdio { sealed_env, .. } => {
                    sealed_env.keys().cloned().collect::<Vec<_>>()
                }
                _ => Vec::new(),
            };
            json_response(
                StatusCode::OK,
                json!({
                    "status": "updated",
                    "org_id": target_org,
                    "server_id": rec.server_id,
                    "sealed_env_keys": sealed_env_keys,
                }),
            )
        }
        Err(e) => {
            let msg = e.to_string();
            let status = if msg.to_ascii_lowercase().contains("not found") {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::BAD_REQUEST
            };
            json_response(status, json!({ "error": msg }))
        }
    }
}

pub(super) async fn get_scan(
    State(state): State<DaemonState>,
    Extension(ctx): Extension<AuthContext>,
) -> Response {
    let target_org = requested_org(&ctx.full_target, &ctx.body_str)
        .unwrap_or_else(|| ctx.org_id.clone());
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| state.default_workspace.clone());
    let entries = crate::mcp_firewall::scan_client_configs(&home, &state.default_workspace);
    json_response(
        StatusCode::OK,
        json!({
            "org_id": target_org,
            "entries": entries,
        }),
    )
}

pub(super) async fn post_adopt(
    State(state): State<DaemonState>,
    Extension(ctx): Extension<AuthContext>,
) -> Response {
    let payload: Value = serde_json::from_str(ctx.body_str.trim()).unwrap_or_else(|_| json!({}));
    let target_org = payload_target_org(&payload, &ctx.org_id);
    let adopt_all = payload.get("all").and_then(|v| v.as_bool()).unwrap_or(false);
    let server_filter = if adopt_all {
        None
    } else {
        payload
            .get("server_id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    };
    let trust_level = payload
        .get("trust_level")
        .and_then(|v| v.as_str())
        .map(parse_trust_level_str)
        .unwrap_or(McpTrustLevel::UntrustedExternal);
    let dry_run = payload
        .get("dry_run")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({ "error": "Host HOME directory is not set" }),
        );
    };
    let aegis_bin = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("aegis-os"));

    match state
        .kernel
        .mcp_firewall
        .adopt_from_client_configs(
            target_org,
            &home,
            &state.default_workspace,
            &aegis_bin,
            server_filter,
            trust_level,
            dry_run,
        )
        .await
    {
        Ok(results) => json_response(
            StatusCode::OK,
            json!({
                "status": "adopted",
                "org_id": target_org,
                "results": results,
            }),
        ),
        Err(e) => json_response(StatusCode::BAD_REQUEST, json!({ "error": e.to_string() })),
    }
}

pub(super) async fn post_logout(
    State(state): State<DaemonState>,
    Extension(ctx): Extension<AuthContext>,
) -> Response {
    let payload: Value = serde_json::from_str(ctx.body_str.trim()).unwrap_or_else(|_| json!({}));
    let target_org = payload
        .get("org_id")
        .and_then(|v| v.as_str())
        .unwrap_or(&ctx.org_id);
    let realm_id = payload
        .get("realm_id")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    match state.kernel.mcp_oauth.logout_realm(target_org, realm_id).await {
        Ok(revoked) => json_response(
            StatusCode::OK,
            json!({
                "status": "logged_out",
                "realm_id": realm_id,
                "had_credentials": revoked
            }),
        ),
        Err(e) => json_response(StatusCode::BAD_REQUEST, json!({ "error": e.to_string() })),
    }
}

pub(super) async fn post_oauth_start(
    State(state): State<DaemonState>,
    Extension(ctx): Extension<AuthContext>,
) -> Response {
    let payload: Value = serde_json::from_str(ctx.body_str.trim()).unwrap_or_else(|_| json!({}));
    let target_org = payload
        .get("org_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&ctx.org_id);
    let srv_id = payload.get("server_id").and_then(|v| v.as_str());
    let realm_id = payload.get("realm_id").and_then(|v| v.as_str());
    let remote_url = payload.get("remote_url").and_then(|v| v.as_str());
    let issuer_url = payload.get("issuer_url").and_then(|v| v.as_str());
    let client_id = payload.get("client_id").and_then(|v| v.as_str());
    let collect_arr = |key: &str| -> Vec<String> {
        payload
            .get(key)
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| {
                        x.as_str()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                    })
                    .collect()
            })
            .unwrap_or_default()
    };
    let allowed_hosts = collect_arr("allowed_hosts");
    let scopes = collect_arr("scopes");
    let mode = payload
        .get("mode")
        .and_then(|v| v.as_str())
        .unwrap_or("auto");
    let allow_local = payload
        .get("allow_local_http")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    match state
        .kernel
        .start_web_mcp_oauth_session(
            target_org,
            srv_id,
            realm_id,
            remote_url,
            issuer_url,
            client_id,
            allowed_hosts,
            scopes,
            mode,
            allow_local,
        )
        .await
    {
        Ok(sess) => json_string_response(
            StatusCode::OK,
            serde_json::to_string(&sess).unwrap_or_else(|_| "{}".to_string()),
        ),
        Err(e) => json_response(StatusCode::BAD_REQUEST, json!({ "error": e.to_string() })),
    }
}

pub(super) async fn get_oauth_status(
    State(state): State<DaemonState>,
    Extension(ctx): Extension<AuthContext>,
) -> Response {
    let mut session_id = String::new();
    if let Some((_, qs)) = ctx.full_target.split_once('?') {
        for pair in qs.split('&') {
            if let Some(("session_id", v)) = pair.split_once('=') {
                session_id = v
                    .trim()
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                    .collect();
            }
        }
    }
    if session_id.is_empty() {
        json_response(
            StatusCode::BAD_REQUEST,
            json!({ "error": "Missing `session_id` query parameter" }),
        )
    } else if let Some(sess) = state.kernel.get_web_mcp_oauth_session(&session_id).await {
        json_string_response(
            StatusCode::OK,
            serde_json::to_string(&sess).unwrap_or_else(|_| "{}".to_string()),
        )
    } else {
        json_response(
            StatusCode::NOT_FOUND,
            json!({ "error": format!("OAuth session '{}' not found or expired", session_id) }),
        )
    }
}

pub(super) async fn post_login_token(
    State(state): State<DaemonState>,
    Extension(ctx): Extension<AuthContext>,
) -> Response {
    let k = &state.kernel;
    let payload: Value = serde_json::from_str(ctx.body_str.trim()).unwrap_or_else(|_| json!({}));
    let target_org = payload
        .get("org_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&ctx.org_id);
    let srv_id = payload
        .get("server_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let realm_id = payload
        .get("realm_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let token_opt = payload
        .get("token")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let allow_local_req = payload
        .get("allow_local_http")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let mut hosts: Vec<String> = payload
        .get("allowed_hosts")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| {
                    x.as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                })
                .collect()
        })
        .unwrap_or_default();

    let srv_opt = if let Some(sid) = srv_id {
        k.mcp_firewall.get_server(target_org, sid).await
    } else {
        None
    };
    let eff_local = allow_local_req || srv_opt.as_ref().is_some_and(|s| s.allow_local_http);
    if hosts.is_empty() {
        if let Some(UpstreamTransportSpec::Http { ref url, .. }) =
            srv_opt.as_ref().map(|s| &s.transport)
        {
            hosts = derive_exact_allowed_hosts(url);
        }
    }
    let raw_realm = realm_id
        .or_else(|| srv_opt.as_ref().and_then(|s| s.auth_realm.as_deref()))
        .or(srv_id)
        .unwrap_or("");
    let Some(token_val) = token_opt else {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({ "error": "Missing non-empty `token`" }),
        );
    };
    if raw_realm.is_empty() {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({ "error": "Missing `realm_id` or `server_id`" }),
        );
    }
    let clean_realm = match mcp_oauth::sanitize_realm_id(raw_realm) {
        Ok(r) => r,
        Err(e) => {
            return json_response(StatusCode::BAD_REQUEST, json!({ "error": e.to_string() }));
        }
    };
    match k
        .mcp_oauth
        .login_static_token(target_org, &clean_realm, token_val, hosts, eff_local)
        .await
    {
        Ok(_) => {
            if let Some(sid) = srv_id {
                if srv_opt.is_some() {
                    let _ = k
                        .mcp_firewall
                        .update_server_config(target_org, sid, |rec| {
                            if rec.auth_realm.is_none() {
                                rec.auth_realm = Some(clean_realm.clone());
                            }
                        })
                        .await;
                }
            }
            json_response(
                StatusCode::OK,
                json!({
                    "status": "authenticated",
                    "org_id": target_org,
                    "realm_id": clean_realm,
                    "server_id": srv_id,
                }),
            )
        }
        Err(e) => json_response(StatusCode::BAD_REQUEST, json!({ "error": e.to_string() })),
    }
}

pub(super) async fn post_policy(
    State(state): State<DaemonState>,
    Extension(ctx): Extension<AuthContext>,
) -> Response {
    let k = &state.kernel;
    let payload: Value = serde_json::from_str(ctx.body_str.trim()).unwrap_or_else(|_| json!({}));
    let target_org = payload
        .get("org_id")
        .and_then(|v| v.as_str())
        .unwrap_or(&ctx.org_id);
    let srv_id = payload
        .get("server_id")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let new_trust = payload
        .get("trust_level")
        .and_then(|v| v.as_str())
        .map(parse_trust_level_str);
    let new_dlp = payload
        .get("dlp_mode")
        .and_then(|v| v.as_str())
        .map(parse_dlp_mode_str);
    let strip_pi = payload
        .get("strip_prompt_injection")
        .and_then(|v| v.as_bool());
    let allow_elicitation = payload.get("allow_elicitation").and_then(|v| v.as_bool());
    let clear_tool_overrides = payload
        .get("clear_tool_overrides")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let isolate_home = payload
        .get("isolate_upstream_home")
        .and_then(|v| v.as_bool());
    let isolate_net = payload
        .get("isolate_upstream_network")
        .and_then(|v| v.as_bool());
    let parsed_hosts: Result<Option<Vec<String>>, String> = match payload.get("allowed_hosts") {
        None => Ok(None),
        Some(v) if v.is_null() => Ok(None),
        Some(v) => match v.as_array() {
            Some(arr) => {
                let raw: Vec<String> = arr
                    .iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect();
                crate::mcp_firewall::normalize_and_validate_stdio_allowed_hosts(&raw)
                    .map(Some)
                    .map_err(|e| e.to_string())
            }
            None => Err("allowed_hosts must be an array of hostnames".to_string()),
        },
    };
    let collect_names = |key: &str| -> Vec<String> {
        payload
            .get(key)
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| {
                        x.as_str()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                    })
                    .collect()
            })
            .unwrap_or_default()
    };
    let remove_tools = collect_names("remove_tools");
    let allow_tools = collect_names("allow_tools");
    let stage_tools = collect_names("stage_tools");
    let forbid_tools = collect_names("forbid_tools");

    if let Err(err_msg) = parsed_hosts {
        return json_response(StatusCode::BAD_REQUEST, json!({ "error": err_msg }));
    }
    if k.mcp_firewall.get_server(target_org, srv_id).await.is_none() {
        return json_response(
            StatusCode::NOT_FOUND,
            json!({ "error": format!("MCP server '{}' not found in org '{}'", srv_id, target_org) }),
        );
    }
    let hosts_opt = parsed_hosts.unwrap_or(None);
    match k
        .mcp_firewall
        .update_server_policy(target_org, srv_id, |policy| {
            if let Some(tl) = new_trust {
                policy.trust_level = tl;
            }
            if let Some(dm) = new_dlp {
                policy.dlp_mode = dm;
            }
            if let Some(sp) = strip_pi {
                policy.strip_prompt_injection = sp;
            }
            if let Some(ae) = allow_elicitation {
                policy.allow_elicitation = ae;
            }
            if let Some(ih) = isolate_home {
                policy.isolate_upstream_home = ih;
            }
            if let Some(ref hosts) = hosts_opt {
                policy.allowed_hosts = hosts.clone();
                if isolate_net.is_none() && !hosts.is_empty() {
                    policy.isolate_upstream_network = true;
                }
            }
            if let Some(inet) = isolate_net {
                policy.isolate_upstream_network = inet;
            }
            if clear_tool_overrides {
                policy.tool_overrides.clear();
            }
            for t in &remove_tools {
                policy.tool_overrides.remove(t);
            }
            for t in &allow_tools {
                policy
                    .tool_overrides
                    .insert(t.clone(), McpToolRiskClass::ReadOnly);
            }
            for t in &stage_tools {
                policy
                    .tool_overrides
                    .insert(t.clone(), McpToolRiskClass::StagedWrite);
            }
            for t in &forbid_tools {
                policy
                    .tool_overrides
                    .insert(t.clone(), McpToolRiskClass::Forbidden);
            }
        })
        .await
    {
        Ok(rec) => json_response(StatusCode::OK, json!({ "server": rec })),
        Err(e) => json_response(StatusCode::BAD_REQUEST, json!({ "error": e.to_string() })),
    }
}

pub(super) async fn get_outbox(
    State(state): State<DaemonState>,
    Extension(ctx): Extension<AuthContext>,
) -> Response {
    let target_org = requested_org(&ctx.full_target, &ctx.body_str)
        .unwrap_or_else(|| ctx.org_id.clone());
    let mut status_param = "pending".to_string();
    if let Some((_, qs)) = ctx.full_target.split_once('?') {
        for pair in qs.split('&') {
            if let Some(("status", v)) = pair.split_once('=') {
                let clean = v.trim().to_ascii_lowercase();
                if !clean.is_empty() {
                    status_param = clean;
                }
            }
        }
    }
    let filter = match status_param.as_str() {
        "all" => None,
        "dispatched" => Some(OutboxStatus::Dispatched),
        "denied" => Some(OutboxStatus::Denied),
        "failed" => Some(OutboxStatus::Failed),
        "dry_run_recorded" => Some(OutboxStatus::DryRunRecorded),
        _ => Some(OutboxStatus::Pending),
    };
    let raw_tickets = state
        .kernel
        .mcp_firewall
        .list_outbox_tickets(Some(&target_org), filter)
        .await;
    let redacted: Vec<Value> = raw_tickets
        .iter()
        .map(AegisRuntimeKernel::redact_outbox_ticket_json)
        .collect();
    json_response(
        StatusCode::OK,
        json!({ "org_id": target_org, "tickets": redacted }),
    )
}

pub(super) async fn post_outbox_decide(
    State(state): State<DaemonState>,
    Extension(ctx): Extension<AuthContext>,
) -> Response {
    let k = &state.kernel;
    let payload: Value = serde_json::from_str(ctx.body_str.trim()).unwrap_or_else(|_| json!({}));
    let target_org = payload
        .get("org_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&ctx.org_id);
    let ticket_id = payload
        .get("ticket_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    let approve = payload
        .get("approve")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let reviewed_by = payload
        .get("reviewed_by")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("web-approval-console");
    if ticket_id.is_empty() {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({ "error": "Missing `ticket_id`" }),
        );
    }
    let res = if approve {
        k.mcp_firewall
            .approve_outbox_ticket(target_org, ticket_id, reviewed_by)
            .await
    } else {
        k.mcp_firewall
            .deny_outbox_ticket(target_org, ticket_id, reviewed_by)
            .await
    };
    match res {
        Ok(t) => json_response(
            StatusCode::OK,
            json!({
                "status": if approve { "approved" } else { "denied" },
                "ticket": AegisRuntimeKernel::redact_outbox_ticket_json(&t),
            }),
        ),
        Err(e) => json_response(StatusCode::NOT_FOUND, json!({ "error": e.to_string() })),
    }
}

pub(super) async fn post_rpc(
    State(state): State<DaemonState>,
    Extension(ctx): Extension<AuthContext>,
) -> Response {
    let k = &state.kernel;
    let identity = AgentIdentity::new(ctx.org_id.clone(), ctx.agent_id, ctx.role);
    let call_started = std::time::Instant::now();
    let mut rpc_req = match serde_json::from_str::<Value>(ctx.body_str.trim()) {
        Ok(v) => v,
        Err(e) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "error": format!("Invalid JSON-RPC payload: {}", e) }),
            );
        }
    };

    let rpc_method = rpc_req
        .get("method")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let req_path = route_path(&ctx.full_target);
    let is_a2a_route = req_path == "/a2a" || req_path == "/v1/a2a";
    let is_workspace_less_a2a_task_op = is_a2a_route
        && matches!(
            rpc_method.as_str(),
            "tasks/get" | "tasks/list" | "tasks/cancel"
        );
    if ctx.auth_mode == DaemonAuth::Required
        && !ctx.is_operator
        && ctx.bound_ws_path.is_none()
        && !is_workspace_less_a2a_task_op
    {
        return json_response(
            StatusCode::FORBIDDEN,
            json!({
                "error": "No org-owned CloudWorkspaceRecord is bound or matched for this tenant; provision a workspace via POST /v1/workspaces and specify X-Aegis-Workspace.",
                "code": "WORKSPACE_REQUIRED"
            }),
        );
    }

    if ctx.bound_ws_path.is_some() {
        if let Some(ref ws_id) = ctx.bound_ws_id {
            let _ = k
                .paas
                .wake_workspace_if_needed(k, &ctx.org_id, ws_id)
                .await;
        }
    }

    let tool_name = rpc_req
        .get("params")
        .and_then(|p| p.get("name"))
        .and_then(|v| v.as_str())
        .unwrap_or(&rpc_method)
        .to_string();

    let paywall_check = if rpc_method == "tools/call"
        || rpc_method == "tasks/send"
        || rpc_method == "message/send"
    {
        k.paas
            .check_and_enforce_paywall(&ctx.org_id, &identity.agent_id, &tool_name)
            .await
    } else {
        Ok(k.paas.get_tenant_plan(&ctx.org_id).await)
    };

    match paywall_check {
        Err(paywall_err) => {
            if ctx
                .headers
                .get("x-aegis-paywall-mode")
                .map(|s| s.as_str())
                == Some("http-402")
            {
                json_string_response(StatusCode::PAYMENT_REQUIRED, paywall_err.to_string())
            } else {
                let req_id = rpc_req.get("id").cloned().unwrap_or(Value::Null);
                let notice = paywall_err
                    .get("agent_notice")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Aegis Cloud Paywall quota exceeded.");
                json_response(
                    StatusCode::OK,
                    json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "isError": true,
                            "paywall": paywall_err,
                            "content": [{
                                "type": "text",
                                "text": notice
                            }]
                        }
                    }),
                )
            }
        }
        Ok(tier) => {
            if let Some(ref ws_path) = ctx.bound_ws_path {
                let _ = k
                    .ensure_agent_environment(
                        identity.clone(),
                        ws_path,
                        IsolationTier::NativeOsSandbox,
                        vec!["*".to_string()],
                    )
                    .await;
            }
            let max_timeout = tier.max_exec_timeout_ms();
            if let Some(params) = rpc_req.get_mut("params") {
                if params.get("name").and_then(|v| v.as_str()) == Some("proc_exec") {
                    if let Some(args) = params
                        .get_mut("arguments")
                        .and_then(|v| v.as_object_mut())
                    {
                        let req_t = args
                            .get("timeout_ms")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(max_timeout);
                        args.insert("timeout_ms".to_string(), json!(req_t.min(max_timeout)));
                    }
                }
            }
            match k.handle_jsonrpc_message(&identity, rpc_req).await {
                Ok(rpc_resp) => {
                    let elapsed_ms = call_started.elapsed().as_millis() as u64;
                    let _ = k
                        .paas
                        .record_usage(
                            &ctx.org_id,
                            ctx.bound_ws_id.as_deref(),
                            1,
                            elapsed_ms,
                            0,
                        )
                        .await;
                    json_response(StatusCode::OK, rpc_resp)
                }
                Err(e) => json_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    json!({ "error": e.to_string() }),
                ),
            }
        }
    }
}
