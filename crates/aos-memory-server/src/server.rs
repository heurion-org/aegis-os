use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aos_memory::{MemoryScope, MemoryScopes, RemoteTokenClaims};
use aos_memory_store::SqliteMemoryStore;
use axum::extract::{DefaultBodyLimit, Path, Query, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::auth::{IssueClaims, TokenIssuer};
use crate::auth_store::{ApproveConsentOutcome, AuthStore, ConsentExchangeMeta};

const MAX_REQUEST_BODY_BYTES: usize = 4 * 1024 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

pub struct ServerConfig {
    pub listen: String,
    pub store_path: std::path::PathBuf,
    pub auth_db_path: std::path::PathBuf,
    pub secrets_dir: std::path::PathBuf,
    pub admin_token: String,
    pub bridge_token: String,
    pub public_url: String,
}

pub struct AppState {
    store: Mutex<SqliteMemoryStore>,
    auth: Mutex<AuthStore>,
    issuer: TokenIssuer,
    admin_token: String,
    bridge_token: String,
    public_url: String,
}

type ApiResult = Result<Json<Value>, (StatusCode, Json<Value>)>;

pub fn build_state(config: ServerConfig) -> anyhow::Result<Arc<AppState>> {
    let store = SqliteMemoryStore::open(&config.store_path)?;
    let auth = AuthStore::open(&config.auth_db_path)?;
    let issuer = TokenIssuer::load_or_generate(&config.secrets_dir)?;
    Ok(Arc::new(AppState {
        store: Mutex::new(store),
        auth: Mutex::new(auth),
        issuer,
        admin_token: config.admin_token,
        bridge_token: config.bridge_token,
        public_url: config.public_url,
    }))
}

pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/v1/sessions", get(list_sessions).post(create_session))
        .route("/v1/sessions/:id/grant", post(grant_session))
        .route("/v1/sessions/:id/revoke", post(revoke_session))
        .route("/v1/sessions/revoke-by-task", post(revoke_sessions_by_task))
        .route("/v1/tokens/validate", post(validate_token))
        .route(
            "/v1/consent/requests",
            get(list_consent).post(create_consent),
        )
        .route("/v1/consent/requests/:id/status", get(consent_status))
        .route("/v1/consent/requests/:id/token", post(exchange_consent_token_handler))
        .route("/v1/consent/requests/:id/approve", post(approve_consent))
        .route("/v1/consent/requests/:id/deny", post(deny_consent))
        .route("/v1/memory/:key", get(get_memory).put(stage_write))
        .route("/v1/memory", get(list_memory))
        .route("/v1/staged-writes", get(list_staged_writes))
        .route("/v1/staged-writes/:id/approve", post(approve_staged_write))
        .route("/v1/staged-writes/:id/deny", post(deny_staged_write))
        .route("/v1/payload", get(list_payloads).post(upload_payload))
        .route("/v1/payload/:id", get(get_payload).delete(delete_payload))
        .route("/v1/audit", get(list_audit).post(record_audit))
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BODY_BYTES))
        .layer(middleware::from_fn(request_timeout_layer))
        .with_state(state)
}

async fn request_timeout_layer(req: Request, next: Next) -> Response {
    match tokio::time::timeout(REQUEST_TIMEOUT, next.run(req)).await {
        Ok(resp) => resp,
        Err(_) => api_error(
            StatusCode::REQUEST_TIMEOUT,
            "REQUEST_TIMEOUT",
            "request timed out",
        )
        .into_response(),
    }
}

fn internal_store_error(
    context: &str,
    error: impl std::fmt::Display,
) -> (StatusCode, Json<Value>) {
    eprintln!("memory server {context} failed: {error}");
    api_error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "STORE_ERROR",
        "internal storage error",
    )
}

fn internal_token_error(
    context: &str,
    error: impl std::fmt::Display,
) -> (StatusCode, Json<Value>) {
    eprintln!("memory server {context} failed: {error}");
    api_error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "TOKEN_ERROR",
        "internal token error",
    )
}

async fn run_blocking<F, T>(context: &'static str, f: F) -> Result<T, (StatusCode, Json<Value>)>
where
    F: FnOnce() -> Result<T, (StatusCode, Json<Value>)> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(f).await.map_err(|err| {
        eprintln!("memory server {context} task panicked or cancelled: {err}");
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL_ERROR",
            "internal server error",
        )
    })?
}

pub async fn run_server(config: ServerConfig) -> anyhow::Result<()> {
    let listen = config.listen.clone();
    let state = build_state(config)?;
    let listener = tokio::net::TcpListener::bind(&listen).await?;
    println!("Aegis memory server listening on {listen}");
    axum::serve(listener, build_router(state)).await?;
    Ok(())
}

async fn health() -> Json<Value> {
    Json(json!({ "status": "ok", "service": "aegis-memory" }))
}

fn api_error(status: StatusCode, code: &str, message: &str) -> (StatusCode, Json<Value>) {
    (
        status,
        Json(json!({ "error": { "code": code, "message": message } })),
    )
}

fn check_admin(state: &AppState, headers: &HeaderMap) -> Result<(), (StatusCode, Json<Value>)> {
    if state.admin_token.is_empty() {
        return Err(api_error(
            StatusCode::UNAUTHORIZED,
            "UNAUTHORIZED",
            "admin token required",
        ));
    }
    let provided = headers
        .get("x-uomp-admin-token")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    if aos_core::security::ct_eq_str(provided, &state.admin_token) {
        Ok(())
    } else {
        Err(api_error(
            StatusCode::UNAUTHORIZED,
            "UNAUTHORIZED",
            "admin token required",
        ))
    }
}

fn check_bridge(state: &AppState, headers: &HeaderMap) -> Result<(), (StatusCode, Json<Value>)> {
    if state.bridge_token.is_empty() {
        return Err(api_error(
            StatusCode::UNAUTHORIZED,
            "UNAUTHORIZED",
            "bridge token required",
        ));
    }
    let provided = headers
        .get("x-uomp-bridge-token")
        .or_else(|| headers.get("x-aegis-bridge-token"))
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    if aos_core::security::ct_eq_str(provided, &state.bridge_token) {
        Ok(())
    } else {
        Err(api_error(
            StatusCode::UNAUTHORIZED,
            "UNAUTHORIZED",
            "bridge token required",
        ))
    }
}

async fn claims_from_headers(
    state: &Arc<AppState>,
    headers: &HeaderMap,
) -> Result<RemoteTokenClaims, (StatusCode, Json<Value>)> {
    let authorization = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    let token = authorization.strip_prefix("Bearer ").ok_or_else(|| {
        api_error(
            StatusCode::UNAUTHORIZED,
            "UNAUTHORIZED",
            "bearer token required",
        )
    })?;
    let mut claims = state
        .issuer
        .verify(token)
        .map_err(|_| api_error(StatusCode::UNAUTHORIZED, "INVALID_TOKEN", "invalid token"))?;
    if claims.expires_at_ms <= Utc::now().timestamp_millis() {
        return Err(api_error(
            StatusCode::UNAUTHORIZED,
            "TOKEN_EXPIRED",
            "token has expired",
        ));
    }
    if claims.profile == "local" {
        if claims.audience.trim_end_matches('/') != state.public_url.trim_end_matches('/') {
            return Err(api_error(
                StatusCode::UNAUTHORIZED,
                "AUDIENCE_MISMATCH",
                "token audience does not match this server",
            ));
        }
    } else {
        check_bridge(state, headers)?;
    }
    let token_hash = format!("{:x}", sha2::Sha256::digest(token.as_bytes()));
    let st = Arc::clone(state);
    let sid = claims.session_id.clone();
    let info = run_blocking("verify_active_session", move || {
        st.auth
            .lock()
            .unwrap_or_else(|value| value.into_inner())
            .verify_active_session_info(&sid, &token_hash)
            .map_err(|error| internal_store_error("verify_active_session", error))
    })
    .await?
    .ok_or_else(|| {
        api_error(
            StatusCode::UNAUTHORIZED,
            "SESSION_NOT_ACTIVE",
            "session is not active",
        )
    })?;
    if info.agent_id != claims.agent_id {
        return Err(api_error(
            StatusCode::UNAUTHORIZED,
            "AGENT_MISMATCH",
            "token agent does not match session",
        ));
    }
    if info.profile != claims.profile {
        return Err(api_error(
            StatusCode::UNAUTHORIZED,
            "PROFILE_MISMATCH",
            "token profile does not match session",
        ));
    }
    if let Some(ref expected_aud) = info.audience {
        if claims.audience.trim_end_matches('/') != expected_aud.trim_end_matches('/') {
            return Err(api_error(
                StatusCode::UNAUTHORIZED,
                "AUDIENCE_MISMATCH",
                "token audience does not match session",
            ));
        }
    }
    claims.scopes = info.scopes;
    Ok(claims)
}

fn log_audit_sync(
    state: &AppState,
    session_id: &str,
    agent_id: &str,
    action: &str,
    resource: &str,
    decision: &str,
    reason: &str,
) {
    let _ = state
        .auth
        .lock()
        .unwrap_or_else(|value| value.into_inner())
        .log_audit(session_id, agent_id, action, resource, decision, reason);
}

fn mint_token_for_consent(
    state: &AppState,
    meta: &ConsentExchangeMeta,
) -> anyhow::Result<(String, String)> {
    let audience = meta
        .audience
        .clone()
        .unwrap_or_else(|| state.public_url.clone());
    let expires_at_ms = chrono::DateTime::parse_from_rfc3339(&meta.expires_at)
        .map(|value| value.timestamp_millis())
        .unwrap_or_else(|_| Utc::now().timestamp_millis() + 30 * 60 * 1000);
    let token = state.issuer.issue(&IssueClaims {
        session_id: meta.session_id.clone(),
        agent_id: meta.agent_id.clone(),
        expires_at_ms,
        scopes: meta.granted_scopes.clone(),
        profile: meta.profile.clone(),
        audience,
    })?;
    let token_hash = format!("{:x}", sha2::Sha256::digest(token.as_bytes()));
    Ok((token, token_hash))
}

fn check_task_revoke(headers: &HeaderMap, task_id: &str) -> bool {
    let Ok(secret) = std::env::var("AOS_MEMORY_TASK_SECRET") else {
        return false;
    };
    if secret.is_empty() {
        return false;
    }
    let Some(token) = headers
        .get("x-aegis-task-token")
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    let mut parts = token.split(':');
    let Some(token_task) = parts.next() else {
        return false;
    };
    let Some(timestamp) = parts.next().and_then(|value| value.parse::<i64>().ok()) else {
        return false;
    };
    let Some(signature) = parts.next().and_then(|value| hex::decode(value).ok()) else {
        return false;
    };
    if parts.next().is_some() || token_task != task_id {
        return false;
    }
    if (Utc::now().timestamp() - timestamp).abs() > 120 {
        return false;
    }
    let Ok(mut mac) = <Hmac<Sha256> as Mac>::new_from_slice(secret.as_bytes()) else {
        return false;
    };
    mac.update(format!("{task_id}:{timestamp}").as_bytes());
    mac.verify_slice(&signature).is_ok()
}

fn item_allowed(scope: &MemoryScope, item: &aos_memory_store::MemoryItem) -> bool {
    if scope.deny_keys.iter().any(|key| key == &item.key) {
        return false;
    }
    if item.tags.iter().any(|tag| {
        scope
            .deny_tags
            .iter()
            .any(|denied| aos_memory::tag_hierarchy_matches(denied, tag))
    }) {
        return false;
    }
    if scope.keys.iter().any(|key| key == &item.key) {
        return true;
    }
    if item.sensitivity == aos_memory::Sensitivity::High {
        return false;
    }
    item.tags.iter().any(|tag| {
        scope
            .tags
            .iter()
            .any(|granted| aos_memory::tag_hierarchy_matches(granted, tag))
    })
}

fn parse_requested_profile(body: &Value) -> Result<Option<String>, (StatusCode, Json<Value>)> {
    let Some(raw) = body.get("profile") else {
        return Ok(None);
    };
    let Some(p) = raw.as_str() else {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "INVALID_REQUEST",
            "profile must be 'local' or 'remote'",
        ));
    };
    let normalized = p.trim().to_ascii_lowercase();
    if normalized == "local" || normalized == "remote" {
        Ok(Some(normalized))
    } else {
        Err(api_error(
            StatusCode::BAD_REQUEST,
            "INVALID_REQUEST",
            "profile must be 'local' or 'remote'",
        ))
    }
}

fn parse_requested_audience(body: &Value) -> Result<Option<String>, (StatusCode, Json<Value>)> {
    let Some(raw) = body.get("audience") else {
        return Ok(None);
    };
    let Some(aud) = raw.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "INVALID_REQUEST",
            "audience must be a non-empty string",
        ));
    };
    Ok(Some(aud.to_string()))
}

async fn create_session(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult {
    check_admin(&state, &headers)?;
    let agent_id = body
        .get("agent_id")
        .and_then(|value| value.as_str())
        .unwrap_or("")
        .to_string();
    if agent_id.is_empty() {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "INVALID_REQUEST",
            "agent_id is required",
        ));
    }
    let agent_name = body
        .get("agent_name")
        .and_then(|value| value.as_str())
        .map(str::to_string);
    let task_id = body
        .get("task_id")
        .and_then(|value| value.as_str())
        .map(str::to_string);
    let profile = parse_requested_profile(&body)?.unwrap_or_else(|| "local".to_string());
    let audience = parse_requested_audience(&body)?;
    let requested: MemoryScopes =
        serde_json::from_value(body.get("requested_scopes").cloned().unwrap_or_else(|| {
            json!({
                "read": { "tags": [], "keys": [], "denyTags": [], "denyKeys": [] },
                "write": { "tags": [], "keys": [], "denyTags": [], "denyKeys": [] }
            })
        }))
        .map_err(|_| {
            api_error(
                StatusCode::BAD_REQUEST,
                "INVALID_REQUEST",
                "invalid requested_scopes",
            )
        })?;
    let duration = body
        .get("duration_minutes")
        .and_then(|value| value.as_i64())
        .unwrap_or(30)
        .clamp(1, 1440);

    let st = Arc::clone(&state);
    let prof_for_resp = profile.clone();
    let session = run_blocking("create_session", move || {
        let auth = st.auth.lock().unwrap_or_else(|value| value.into_inner());
        let session = auth
            .create_session(
                &agent_id,
                agent_name.as_deref(),
                &requested,
                duration,
                task_id.as_deref(),
            )
            .map_err(|error| internal_store_error("create_session", error))?;
        auth.set_session_profile(&session.session_id, &profile, audience.as_deref())
            .map_err(|error| internal_store_error("set_session_profile", error))?;
        Ok(session)
    })
    .await?;
    Ok(Json(json!({
        "session_id": session.session_id,
        "status": session.status,
        "expires_at": session.expires_at,
        "profile": prof_for_resp
    })))
}

async fn grant_session(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> ApiResult {
    check_admin(&state, &headers)?;
    let requested_profile = parse_requested_profile(&body)?;
    let requested_audience = parse_requested_audience(&body)?;
    let ttl_seconds = body
        .get("ttl_seconds")
        .and_then(|v| v.as_i64())
        .map(|s| s.clamp(60, 86_400));
    let granted: MemoryScopes =
        serde_json::from_value(body.get("granted_scopes").cloned().ok_or_else(|| {
            api_error(
                StatusCode::BAD_REQUEST,
                "INVALID_REQUEST",
                "granted_scopes is required",
            )
        })?)
        .map_err(|_| {
            api_error(
                StatusCode::BAD_REQUEST,
                "INVALID_REQUEST",
                "invalid granted_scopes",
            )
        })?;
    let st = Arc::clone(&state);
    let (token, session_id, expires_at, profile) = run_blocking("grant_session", move || {
        let auth = st.auth.lock().unwrap_or_else(|value| value.into_inner());
        let session = auth
            .get_session(&id)
            .map_err(|error| internal_store_error("get_session", error))?
            .ok_or_else(|| {
                api_error(
                    StatusCode::NOT_FOUND,
                    "SESSION_NOT_FOUND",
                    "session not found",
                )
            })?;
        if session.status != "created" {
            return Err(api_error(
                StatusCode::NOT_FOUND,
                "SESSION_NOT_FOUND",
                "session is not in created state",
            ));
        }
        let (stored_profile, stored_audience) = auth
            .get_session_profile(&id)
            .map_err(|error| internal_store_error("get_session_profile", error))?;
        let profile = requested_profile.unwrap_or(stored_profile);
        let audience = requested_audience
            .or(stored_audience)
            .unwrap_or_else(|| st.public_url.clone());
        let (effective_expires_at, expires_at_ms, custom_expires_at) =
            if let Some(ttl) = ttl_seconds {
                let dt = Utc::now() + chrono::Duration::seconds(ttl);
                let iso = dt.to_rfc3339();
                (iso.clone(), dt.timestamp_millis(), Some(iso))
            } else {
                let ms = chrono::DateTime::parse_from_rfc3339(&session.expires_at)
                    .map(|value| value.timestamp_millis())
                    .unwrap_or_else(|_| Utc::now().timestamp_millis() + 30 * 60 * 1000);
                (session.expires_at.clone(), ms, None)
            };
        let token = st
            .issuer
            .issue(&IssueClaims {
                session_id: session.session_id.clone(),
                agent_id: session.agent_id.clone(),
                expires_at_ms,
                scopes: granted.clone(),
                profile: profile.clone(),
                audience: audience.clone(),
            })
            .map_err(|error| internal_token_error("grant_session.issue", error))?;
        let token_hash = format!("{:x}", sha2::Sha256::digest(token.as_bytes()));
        let updated = auth
            .grant_session_tx(
                &id,
                &granted,
                &token_hash,
                Some(&profile),
                Some(&audience),
                custom_expires_at.as_deref(),
            )
            .map_err(|error| internal_store_error("grant_session", error))?;
        if !updated {
            return Err(api_error(
                StatusCode::NOT_FOUND,
                "SESSION_NOT_FOUND",
                "session not found",
            ));
        }
        Ok((token, session.session_id, effective_expires_at, profile))
    })
    .await?;
    Ok(Json(json!({
        "token": token,
        "token_type": "Bearer",
        "session_id": session_id,
        "expires_at": expires_at,
        "profile": profile
    })))
}

async fn revoke_session(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult {
    check_admin(&state, &headers)?;
    let st = Arc::clone(&state);
    let (id, task_id) = run_blocking("revoke_session", move || {
        let auth = st.auth.lock().unwrap_or_else(|value| value.into_inner());
        let session = auth
            .get_session(&id)
            .map_err(|error| internal_store_error("get_session", error))?;
        let revoked = auth
            .revoke_session(&id)
            .map_err(|error| internal_store_error("revoke_session", error))?;
        if !revoked {
            return Err(api_error(
                StatusCode::NOT_FOUND,
                "SESSION_NOT_FOUND",
                "session not found",
            ));
        }
        if let Some(ref session) = session {
            let _ = auth.log_audit(
                &session.session_id,
                &session.agent_id,
                "revoke",
                &format!("session:{}", session.session_id),
                "allow",
                "user revoked the session",
            );
        }
        Ok((id, session.and_then(|session| session.task_id)))
    })
    .await?;
    Ok(Json(json!({
        "session_id": id,
        "status": "revoked",
        "task_id": task_id
    })))
}

async fn revoke_sessions_by_task(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult {
    let task_id = body
        .get("task_id")
        .and_then(|value| value.as_str())
        .unwrap_or("")
        .to_string();
    if task_id.is_empty() {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "INVALID_REQUEST",
            "task_id is required",
        ));
    }
    if check_bridge(&state, &headers).is_err() && !check_task_revoke(&headers, &task_id) {
        return Err(api_error(
            StatusCode::UNAUTHORIZED,
            "UNAUTHORIZED",
            "bridge token or task-scoped revoke token required",
        ));
    }
    let st = Arc::clone(&state);
    let (task_id, ids) = run_blocking("revoke_sessions_by_task", move || {
        let auth = st.auth.lock().unwrap_or_else(|value| value.into_inner());
        let sessions = auth
            .revoke_sessions_for_task(&task_id)
            .map_err(|error| internal_store_error("revoke_sessions_for_task", error))?;
        for session in &sessions {
            let _ = auth.log_audit(
                &session.session_id,
                &session.agent_id,
                "revoke",
                &format!("session:{}", session.session_id),
                "allow",
                &format!("A2A task {task_id} reached a terminal state"),
            );
        }
        let ids: Vec<String> = sessions
            .into_iter()
            .map(|session| session.session_id)
            .collect();
        Ok((task_id, ids))
    })
    .await?;
    Ok(Json(json!({
        "task_id": task_id,
        "status": "revoked",
        "count": ids.len(),
        "session_ids": ids
    })))
}

async fn list_sessions(State(state): State<Arc<AppState>>, headers: HeaderMap) -> ApiResult {
    check_admin(&state, &headers)?;
    let st = Arc::clone(&state);
    let sessions = run_blocking("list_sessions", move || {
        st.auth
            .lock()
            .unwrap_or_else(|value| value.into_inner())
            .list_sessions(false)
            .map_err(|error| internal_store_error("list_sessions", error))
    })
    .await?;
    Ok(Json(json!({ "sessions": sessions })))
}

async fn validate_token(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult {
    check_bridge(&state, &headers).or_else(|_| check_admin(&state, &headers))?;
    let token = body
        .get("token")
        .and_then(|value| value.as_str())
        .unwrap_or("")
        .to_string();
    let claims = state.issuer.verify(&token).ok();
    let now_ms = Utc::now().timestamp_millis();
    let Some(claims) = claims.filter(|c| c.expires_at_ms > now_ms) else {
        return Ok(Json(json!({ "valid": false })));
    };
    let token_hash = format!("{:x}", sha2::Sha256::digest(token.as_bytes()));
    let sid = claims.session_id.clone();
    let expected_agent = claims.agent_id.clone();
    let expected_profile = claims.profile.clone();
    let expected_aud = claims.audience.clone();
    let st = Arc::clone(&state);
    let valid = run_blocking("validate_token", move || {
        let Some(info) = st
            .auth
            .lock()
            .unwrap_or_else(|value| value.into_inner())
            .verify_active_session_info(&sid, &token_hash)
            .ok()
            .flatten()
        else {
            return Ok(false);
        };
        if info.agent_id != expected_agent || info.profile != expected_profile {
            return Ok(false);
        }
        if info.profile == "local"
            && expected_aud.trim_end_matches('/') != st.public_url.trim_end_matches('/')
        {
            return Ok(false);
        }
        if let Some(ref db_aud) = info.audience {
            if expected_aud.trim_end_matches('/') != db_aud.trim_end_matches('/') {
                return Ok(false);
            }
        }
        Ok(true)
    })
    .await?;
    if valid {
        Ok(Json(json!({
            "valid": true,
            "session_id": claims.session_id,
        })))
    } else {
        Ok(Json(json!({ "valid": false })))
    }
}

async fn create_consent(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult {
    check_bridge(&state, &headers)?;
    let agent_id = body
        .get("agent_id")
        .and_then(|value| value.as_str())
        .unwrap_or("")
        .to_string();
    if agent_id.is_empty() {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "INVALID_REQUEST",
            "agent_id is required",
        ));
    }
    let requested: MemoryScopes =
        serde_json::from_value(body.get("requested_scopes").cloned().ok_or_else(|| {
            api_error(
                StatusCode::BAD_REQUEST,
                "INVALID_REQUEST",
                "requested_scopes is required",
            )
        })?)
        .map_err(|_| {
            api_error(
                StatusCode::BAD_REQUEST,
                "INVALID_REQUEST",
                "invalid requested_scopes",
            )
        })?;
    let duration = body
        .get("duration_minutes")
        .and_then(|value| value.as_i64())
        .unwrap_or(10)
        .clamp(1, 1440);
    let agent_name = body
        .get("agent_name")
        .and_then(|value| value.as_str())
        .map(str::to_string);
    let task_id = body
        .get("task_id")
        .and_then(|value| value.as_str())
        .map(str::to_string);
    let profile = parse_requested_profile(&body)?.unwrap_or_else(|| "local".to_string());
    let audience = parse_requested_audience(&body)?;

    let st = Arc::clone(&state);
    let prof_for_resp = profile.clone();
    let consent = run_blocking("create_consent", move || {
        let auth = st.auth.lock().unwrap_or_else(|value| value.into_inner());
        let session = auth
            .create_session(
                &agent_id,
                agent_name.as_deref(),
                &requested,
                duration,
                task_id.as_deref(),
            )
            .map_err(|error| internal_store_error("create_session", error))?;
        auth.set_session_profile(&session.session_id, &profile, audience.as_deref())
            .map_err(|error| internal_store_error("set_session_profile", error))?;
        let consent = auth
            .create_consent(&session, &requested)
            .map_err(|error| internal_store_error("create_consent", error))?;
        auth.set_consent_profile(&consent.request_id, &profile, audience.as_deref())
            .map_err(|error| internal_store_error("set_consent_profile", error))?;
        Ok(consent)
    })
    .await?;
    Ok(Json(json!({
        "request_id": consent.request_id,
        "status": consent.status,
        "expires_at": consent.expires_at,
        "approval_required": true,
        "profile": prof_for_resp
    })))
}

async fn consent_status(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult {
    check_bridge(&state, &headers)?;
    let st = Arc::clone(&state);
    let consent = run_blocking("consent_status", move || {
        let auth = st.auth.lock().unwrap_or_else(|value| value.into_inner());
        auth.get_consent(&id)
            .map_err(|error| internal_store_error("get_consent", error))?
            .ok_or_else(|| {
                api_error(
                    StatusCode::NOT_FOUND,
                    "REQUEST_NOT_FOUND",
                    "consent request not found",
                )
            })
    })
    .await?;
    Ok(Json(json!({
        "request_id": consent.request_id,
        "status": consent.status,
        "expires_at": consent.expires_at
    })))
}

async fn exchange_consent_token_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult {
    check_bridge(&state, &headers)?;
    let st = Arc::clone(&state);
    let (consent, token) = run_blocking("exchange_consent_token", move || {
        let auth = st.auth.lock().unwrap_or_else(|value| value.into_inner());
        let consent = auth
            .get_consent(&id)
            .map_err(|error| internal_store_error("get_consent", error))?
            .ok_or_else(|| {
                api_error(
                    StatusCode::NOT_FOUND,
                    "REQUEST_NOT_FOUND",
                    "consent request not found",
                )
            })?;
        let token = auth
            .exchange_consent_token(&id, |meta| mint_token_for_consent(&st, meta))
            .map_err(|error| internal_store_error("exchange_consent_token", error))?;
        Ok((consent, token))
    })
    .await?;
    let Some(token) = token else {
        return Err(api_error(
            StatusCode::CONFLICT,
            "TOKEN_UNAVAILABLE",
            "consent token is unavailable or already consumed",
        ));
    };
    Ok(Json(json!({
        "request_id": consent.request_id,
        "token": token,
        "token_type": "Bearer",
        "expires_at": consent.expires_at
    })))
}

async fn list_consent(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> ApiResult {
    check_admin(&state, &headers)?;
    let status = query.get("status").cloned();
    let st = Arc::clone(&state);
    let requests = run_blocking("list_consent", move || {
        st.auth
            .lock()
            .unwrap_or_else(|value| value.into_inner())
            .list_consent(status.as_deref())
            .map_err(|error| internal_store_error("list_consent", error))
    })
    .await?;
    Ok(Json(json!({ "requests": requests })))
}

async fn approve_consent(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> ApiResult {
    check_admin(&state, &headers)?;
    let requested_profile = parse_requested_profile(&body)?;
    let requested_audience = parse_requested_audience(&body)?;
    let ttl_seconds = body
        .get("ttl_seconds")
        .and_then(|v| v.as_i64())
        .map(|s| s.clamp(60, 86_400));
    let granted_override: Option<MemoryScopes> = body
        .get("granted_scopes")
        .cloned()
        .map(serde_json::from_value)
        .transpose()
        .map_err(|_| {
            api_error(
                StatusCode::BAD_REQUEST,
                "INVALID_REQUEST",
                "invalid granted_scopes",
            )
        })?;
    let st = Arc::clone(&state);
    let (req_id, profile) = run_blocking("approve_consent", move || {
        let auth = st.auth.lock().unwrap_or_else(|value| value.into_inner());
        let consent = auth
            .get_consent(&id)
            .map_err(|error| internal_store_error("get_consent", error))?
            .ok_or_else(|| {
                api_error(
                    StatusCode::NOT_FOUND,
                    "REQUEST_NOT_FOUND",
                    "consent request not found",
                )
            })?;
        let granted = granted_override.unwrap_or_else(|| consent.requested_scopes.clone());
        if consent.status != "pending" {
            return Err(api_error(
                StatusCode::CONFLICT,
                "REQUEST_NOT_PENDING",
                "consent request is no longer pending",
            ));
        }
        let session = auth
            .get_session(&consent.session_id)
            .map_err(|error| internal_store_error("get_session", error))?
            .ok_or_else(|| {
                api_error(
                    StatusCode::NOT_FOUND,
                    "SESSION_NOT_FOUND",
                    "session not found",
                )
            })?;
        let (stored_profile, stored_audience) = auth
            .get_consent_profile(&id)
            .map_err(|error| internal_store_error("get_consent_profile", error))?;
        let profile = requested_profile.unwrap_or(stored_profile);
        let audience = requested_audience
            .or(stored_audience)
            .unwrap_or_else(|| st.public_url.clone());
        let custom_expires_at =
            ttl_seconds.map(|ttl| (Utc::now() + chrono::Duration::seconds(ttl)).to_rfc3339());
        match auth
            .approve_consent_and_grant_session_tx(
                &id,
                &session.session_id,
                &granted,
                Some(&profile),
                Some(&audience),
                custom_expires_at.as_deref(),
            )
            .map_err(|error| internal_store_error("approve_consent_and_grant_session", error))?
        {
            ApproveConsentOutcome::Approved => {}
            ApproveConsentOutcome::SessionConflict => {
                return Err(api_error(
                    StatusCode::CONFLICT,
                    "SESSION_CONFLICT",
                    "session is no longer in 'created' state",
                ));
            }
            ApproveConsentOutcome::ConsentNotPending => {
                return Err(api_error(
                    StatusCode::CONFLICT,
                    "REQUEST_NOT_PENDING",
                    "consent request is no longer pending",
                ));
            }
        }
        let _ = auth.log_audit(
            &session.session_id,
            &session.agent_id,
            "consent",
            &format!("consent:{id}"),
            "allow",
            "user approved the consent request",
        );
        Ok((id, profile))
    })
    .await?;
    Ok(Json(
        json!({ "request_id": req_id, "status": "approved", "profile": profile }),
    ))
}

async fn deny_consent(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult {
    check_admin(&state, &headers)?;
    let st = Arc::clone(&state);
    let req_id = run_blocking("deny_consent", move || {
        let auth = st.auth.lock().unwrap_or_else(|value| value.into_inner());
        let consent = auth
            .get_consent(&id)
            .map_err(|error| internal_store_error("get_consent", error))?;
        let denied = auth
            .deny_consent(&id)
            .map_err(|error| internal_store_error("deny_consent", error))?;
        if !denied {
            return Err(api_error(
                StatusCode::NOT_FOUND,
                "REQUEST_NOT_FOUND",
                "consent request not found",
            ));
        }
        if let Some(consent) = consent {
            let _ = auth.log_audit(
                &consent.session_id,
                &consent.agent_id,
                "consent",
                &format!("consent:{id}"),
                "deny",
                "user denied the consent request",
            );
        }
        Ok(id)
    })
    .await?;
    Ok(Json(json!({ "request_id": req_id, "status": "denied" })))
}

async fn get_memory(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(key): Path<String>,
) -> ApiResult {
    let claims = claims_from_headers(&state, &headers).await?;
    let st = Arc::clone(&state);
    let item = run_blocking("get_memory", move || {
        let maybe_item = {
            let store = st.store.lock().unwrap_or_else(|value| value.into_inner());
            store
                .get(&key)
                .map_err(|error| internal_store_error("get_memory", error))?
        };
        let mut item = maybe_item
            .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "NOT_FOUND", "memory item not found"))?;
        if !item_allowed(&claims.scopes.read, &item) {
            log_audit_sync(
                &st,
                &claims.session_id,
                &claims.agent_id,
                "read",
                &format!("memory:key:{key}"),
                "deny",
                "key is outside the token scope",
            );
            return Err(api_error(
                StatusCode::FORBIDDEN,
                "ACCESS_DENIED",
                "key is outside the token scope",
            ));
        }
        item.value = aos_memory::project_json_fields(&item.key, &item.value, &claims.scopes.read);
        log_audit_sync(
            &st,
            &claims.session_id,
            &claims.agent_id,
            "read",
            &format!("memory:key:{key}"),
            "allow",
            "key allowed",
        );
        Ok(item)
    })
    .await?;
    Ok(Json(json!({ "item": item })))
}

async fn list_memory(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> ApiResult {
    let claims = claims_from_headers(&state, &headers).await?;
    let tag = query
        .get("tag")
        .cloned()
        .ok_or_else(|| api_error(StatusCode::BAD_REQUEST, "INVALID_REQUEST", "tag is required"))?;
    let tag_denied = claims
        .scopes
        .read
        .deny_tags
        .iter()
        .any(|denied| aos_memory::tag_hierarchy_matches(denied, &tag));
    let tag_granted = claims
        .scopes
        .read
        .tags
        .iter()
        .any(|granted| aos_memory::tag_hierarchy_matches(granted, &tag));
    let st = Arc::clone(&state);
    if tag_denied || !tag_granted {
        run_blocking("list_memory.audit_deny", move || {
            log_audit_sync(
                &st,
                &claims.session_id,
                &claims.agent_id,
                "read",
                &format!("memory:tag:{tag}"),
                "deny",
                "tag is outside the token scope",
            );
            Ok(())
        })
        .await?;
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "ACCESS_DENIED",
            "tag is outside the token scope",
        ));
    }
    let visible = run_blocking("list_memory", move || {
        let items = {
            let store = st.store.lock().unwrap_or_else(|value| value.into_inner());
            store
                .get_by_tag(&tag)
                .map_err(|error| internal_store_error("list_memory", error))?
        };
        let visible: Vec<aos_memory_store::MemoryItem> = items
            .into_iter()
            .filter(|item| item_allowed(&claims.scopes.read, item))
            .map(|mut item| {
                item.value =
                    aos_memory::project_json_fields(&item.key, &item.value, &claims.scopes.read);
                item
            })
            .collect();
        log_audit_sync(
            &st,
            &claims.session_id,
            &claims.agent_id,
            "read",
            &format!("memory:tag:{tag}"),
            "allow",
            "tag allowed",
        );
        Ok(visible)
    })
    .await?;
    Ok(Json(json!({ "items": visible })))
}

async fn stage_write(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(key): Path<String>,
    Json(body): Json<Value>,
) -> ApiResult {
    let claims = claims_from_headers(&state, &headers).await?;
    let value = body.get("value").cloned().ok_or_else(|| {
        api_error(
            StatusCode::BAD_REQUEST,
            "INVALID_REQUEST",
            "value is required",
        )
    })?;
    let tags: Vec<String> = body
        .get("tags")
        .and_then(|value| serde_json::from_value(value.clone()).ok())
        .unwrap_or_default();
    let sensitivity_raw = body
        .get("sensitivity")
        .and_then(|value| value.as_str())
        .unwrap_or("medium")
        .trim()
        .to_ascii_lowercase();
    let description = body
        .get("description")
        .and_then(|value| value.as_str())
        .map(str::to_string);
    let st = Arc::clone(&state);
    let staged = run_blocking("stage_write", move || {
        let audit_res = format!("memory:key:{key}");
        let sensitivity = match sensitivity_raw.as_str() {
            "low" => aos_memory::Sensitivity::Low,
            "medium" => aos_memory::Sensitivity::Medium,
            "high" => {
                log_audit_sync(
                    &st,
                    &claims.session_id,
                    &claims.agent_id,
                    "write",
                    &audit_res,
                    "deny",
                    "high-sensitivity writes are not allowed",
                );
                return Err(api_error(
                    StatusCode::FORBIDDEN,
                    "HIGH_SENSITIVITY_WRITE_DENIED",
                    "high-sensitivity writes are not allowed",
                ));
            }
            _ => {
                return Err(api_error(
                    StatusCode::BAD_REQUEST,
                    "INVALID_REQUEST",
                    "sensitivity must be 'low' or 'medium'",
                ));
            }
        };
        let scope = &claims.scopes.write;
        if scope.deny_keys.iter().any(|denied| denied == &key)
            || tags.iter().any(|tag| {
                scope
                    .deny_tags
                    .iter()
                    .any(|denied| aos_memory::tag_hierarchy_matches(denied, tag))
            })
        {
            log_audit_sync(
                &st,
                &claims.session_id,
                &claims.agent_id,
                "write",
                &audit_res,
                "deny",
                "write is denied by token scope",
            );
            return Err(api_error(
                StatusCode::FORBIDDEN,
                "ACCESS_DENIED",
                "write is denied by token scope",
            ));
        }
        let key_allowed = scope.keys.iter().any(|granted| granted == &key);
        let tag_allowed = !tags.is_empty()
            && tags.iter().all(|tag| {
                scope
                    .tags
                    .iter()
                    .any(|granted| aos_memory::tag_hierarchy_matches(granted, tag))
            });
        if !key_allowed && !tag_allowed {
            log_audit_sync(
                &st,
                &claims.session_id,
                &claims.agent_id,
                "write",
                &audit_res,
                "deny",
                "write is outside the token scope",
            );
            return Err(api_error(
                StatusCode::FORBIDDEN,
                "ACCESS_DENIED",
                "write is outside the token scope",
            ));
        }
        let staged = {
            let store = st.store.lock().unwrap_or_else(|value| value.into_inner());
            if let Some(existing) = store
                .get(&key)
                .map_err(|error| internal_store_error("stage_write.get", error))?
            {
                if existing.sensitivity == aos_memory::Sensitivity::High {
                    drop(store);
                    log_audit_sync(
                        &st,
                        &claims.session_id,
                        &claims.agent_id,
                        "write",
                        &audit_res,
                        "deny",
                        "high-sensitivity items cannot be overwritten via staged write",
                    );
                    return Err(api_error(
                        StatusCode::FORBIDDEN,
                        "HIGH_SENSITIVITY_WRITE_DENIED",
                        "high-sensitivity items cannot be overwritten via staged write",
                    ));
                }
                if existing.tags.iter().any(|tag| {
                    scope
                        .deny_tags
                        .iter()
                        .any(|denied| aos_memory::tag_hierarchy_matches(denied, tag))
                }) {
                    drop(store);
                    log_audit_sync(
                        &st,
                        &claims.session_id,
                        &claims.agent_id,
                        "write",
                        &audit_res,
                        "deny",
                        "existing item has a denied tag",
                    );
                    return Err(api_error(
                        StatusCode::FORBIDDEN,
                        "ACCESS_DENIED",
                        "existing item has a denied tag",
                    ));
                }
                let existing_tags_allowed = !existing.tags.is_empty()
                    && existing.tags.iter().all(|tag| {
                        scope
                            .tags
                            .iter()
                            .any(|granted| aos_memory::tag_hierarchy_matches(granted, tag))
                    });
                if !key_allowed && !existing_tags_allowed {
                    drop(store);
                    log_audit_sync(
                        &st,
                        &claims.session_id,
                        &claims.agent_id,
                        "write",
                        &audit_res,
                        "deny",
                        "existing item is outside the token tag scope",
                    );
                    return Err(api_error(
                        StatusCode::FORBIDDEN,
                        "ACCESS_DENIED",
                        "existing item is outside the token tag scope",
                    ));
                }
            }
            store
                .stage_write(aos_memory_store::StageWriteInput {
                    session_id: claims.session_id.clone(),
                    agent_id: claims.agent_id.clone(),
                    key,
                    value,
                    tags,
                    sensitivity,
                    description,
                })
                .map_err(|error| internal_store_error("stage_write", error))?
        };
        log_audit_sync(
            &st,
            &claims.session_id,
            &claims.agent_id,
            "write",
            &format!("memory:key:{}", staged.key),
            "allow",
            "staged for approval",
        );
        Ok(staged)
    })
    .await?;
    Ok(Json(json!({
        "staged_write_id": staged.id,
        "status": staged.status,
        "approval_required": true
    })))
}

async fn list_staged_writes(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> ApiResult {
    check_admin(&state, &headers)?;
    let status = query.get("status").cloned();
    let st = Arc::clone(&state);
    let writes = run_blocking("list_staged_writes", move || {
        st.store
            .lock()
            .unwrap_or_else(|value| value.into_inner())
            .list_staged_writes(status.as_deref())
            .map_err(|error| internal_store_error("list_staged_writes", error))
    })
    .await?;
    Ok(Json(json!({ "staged_writes": writes })))
}

async fn approve_staged_write(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> ApiResult {
    check_admin(&state, &headers)?;
    let reviewed_by = body
        .get("reviewed_by")
        .and_then(|value| value.as_str())
        .unwrap_or("user")
        .to_string();
    let st = Arc::clone(&state);
    let item = run_blocking("approve_staged_write", move || {
        st.store
            .lock()
            .unwrap_or_else(|value| value.into_inner())
            .approve_staged_write(&id, &reviewed_by)
            .map_err(|error| internal_store_error("approve_staged_write", error))?
            .ok_or_else(|| {
                api_error(
                    StatusCode::NOT_FOUND,
                    "STAGED_WRITE_NOT_FOUND",
                    "staged write not found",
                )
            })
    })
    .await?;
    Ok(Json(json!({ "status": "approved", "item": item })))
}

async fn deny_staged_write(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> ApiResult {
    check_admin(&state, &headers)?;
    let reviewed_by = body
        .get("reviewed_by")
        .and_then(|value| value.as_str())
        .unwrap_or("user")
        .to_string();
    let st = Arc::clone(&state);
    let write = run_blocking("deny_staged_write", move || {
        st.store
            .lock()
            .unwrap_or_else(|value| value.into_inner())
            .deny_staged_write(&id, &reviewed_by)
            .map_err(|error| internal_store_error("deny_staged_write", error))?
            .ok_or_else(|| {
                api_error(
                    StatusCode::NOT_FOUND,
                    "STAGED_WRITE_NOT_FOUND",
                    "staged write not found",
                )
            })
    })
    .await?;
    Ok(Json(json!({ "status": "denied", "staged_write": write })))
}

const MAX_PAYLOAD_CIPHERTEXT_BYTES: usize = 1024 * 1024;
const MAX_PAYLOADS_PER_SESSION: usize = 64;
const MAX_PAYLOAD_BYTES_PER_SESSION: usize = 4 * 1024 * 1024;
const MAX_CLIENT_AUDIT_PER_SESSION: usize = 512;
const MAX_AUDIT_RESOURCE_BYTES: usize = 256;
const MAX_AUDIT_REASON_BYTES: usize = 512;

async fn upload_payload(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult {
    let claims = claims_from_headers(&state, &headers).await?;
    let has_write_scope =
        !claims.scopes.write.keys.is_empty() || !claims.scopes.write.tags.is_empty();
    if !has_write_scope {
        let st = Arc::clone(&state);
        let sid = claims.session_id.clone();
        let aid = claims.agent_id.clone();
        let _ = run_blocking("upload_payload.audit", move || {
            log_audit_sync(
                &st,
                &sid,
                &aid,
                "write",
                "payload:upload",
                "deny",
                "payload upload requires write scope",
            );
            Ok(())
        })
        .await;
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "ACCESS_DENIED",
            "payload upload requires write scope",
        ));
    }
    let Some(ciphertext) = body.get("ciphertext").and_then(|value| value.as_str()) else {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "INVALID_REQUEST",
            "ciphertext is required",
        ));
    };
    if ciphertext.len() > MAX_PAYLOAD_CIPHERTEXT_BYTES {
        return Err(api_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "PAYLOAD_TOO_LARGE",
            "payload ciphertext exceeds maximum allowed size",
        ));
    }
    if body
        .get("encryption")
        .and_then(|value| value.as_object())
        .is_none()
    {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "INVALID_REQUEST",
            "encryption metadata is required",
        ));
    }
    let approx_bytes = serde_json::to_vec(&body).map(|v| v.len()).unwrap_or(ciphertext.len());
    let st = Arc::clone(&state);
    let payload_id = run_blocking("upload_payload", move || {
        let payload_id = {
            let store = st.store.lock().unwrap_or_else(|value| value.into_inner());
            let (existing_count, existing_bytes) = store
                .count_payloads_for_session(&claims.session_id)
                .map_err(|error| internal_store_error("upload_payload.quota", error))?;
            if existing_count >= MAX_PAYLOADS_PER_SESSION
                || existing_bytes.saturating_add(approx_bytes) > MAX_PAYLOAD_BYTES_PER_SESSION
            {
                drop(store);
                log_audit_sync(
                    &st,
                    &claims.session_id,
                    &claims.agent_id,
                    "write",
                    "payload:upload",
                    "deny",
                    "session payload quota exceeded",
                );
                return Err(api_error(
                    StatusCode::TOO_MANY_REQUESTS,
                    "PAYLOAD_QUOTA_EXCEEDED",
                    "session payload quota exceeded",
                ));
            }
            store
                .store_payload(&claims.session_id, &claims.agent_id, body)
                .map_err(|error| internal_store_error("upload_payload", error))?
        };
        log_audit_sync(
            &st,
            &claims.session_id,
            &claims.agent_id,
            "write",
            &format!("payload:{payload_id}"),
            "allow",
            "encrypted payload stored",
        );
        Ok(payload_id)
    })
    .await?;
    Ok(Json(
        json!({ "payload_id": payload_id, "status": "stored" }),
    ))
}

async fn get_payload(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult {
    let admin = check_admin(&state, &headers).is_ok();
    let claims = if admin {
        None
    } else {
        let c = claims_from_headers(&state, &headers).await?;
        let has_any_scope = !c.scopes.read.keys.is_empty()
            || !c.scopes.read.tags.is_empty()
            || !c.scopes.write.keys.is_empty()
            || !c.scopes.write.tags.is_empty();
        if !has_any_scope {
            return Err(api_error(
                StatusCode::FORBIDDEN,
                "ACCESS_DENIED",
                "token has no read or write scope",
            ));
        }
        Some(c)
    };
    let st = Arc::clone(&state);
    let envelope = run_blocking("get_payload", move || {
        let store = st.store.lock().unwrap_or_else(|value| value.into_inner());
        store
            .get_payload(&id)
            .map_err(|error| internal_store_error("get_payload", error))?
            .ok_or_else(|| {
                api_error(
                    StatusCode::NOT_FOUND,
                    "PAYLOAD_NOT_FOUND",
                    "payload not found",
                )
            })
    })
    .await?;
    let owner = envelope
        .get("session_id")
        .and_then(|value: &Value| value.as_str());
    if !admin
        && !claims
            .as_ref()
            .map(|claims| Some(claims.session_id.as_str()) == owner)
            .unwrap_or(false)
    {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "ACCESS_DENIED",
            "payload belongs to another session",
        ));
    }
    Ok(Json(envelope))
}

async fn list_payloads(State(state): State<Arc<AppState>>, headers: HeaderMap) -> ApiResult {
    check_admin(&state, &headers)?;
    let st = Arc::clone(&state);
    let payloads = run_blocking("list_payloads", move || {
        st.store
            .lock()
            .unwrap_or_else(|value| value.into_inner())
            .list_payloads()
            .map_err(|error| internal_store_error("list_payloads", error))
    })
    .await?;
    Ok(Json(json!({ "payloads": payloads })))
}

async fn delete_payload(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult {
    check_admin(&state, &headers)?;
    let st = Arc::clone(&state);
    let deleted_id = run_blocking("delete_payload", move || {
        let deleted = st
            .store
            .lock()
            .unwrap_or_else(|value| value.into_inner())
            .delete_payload(&id)
            .map_err(|error| internal_store_error("delete_payload", error))?;
        if !deleted {
            return Err(api_error(
                StatusCode::NOT_FOUND,
                "PAYLOAD_NOT_FOUND",
                "payload not found",
            ));
        }
        Ok(id)
    })
    .await?;
    Ok(Json(json!({ "status": "deleted", "payload_id": deleted_id })))
}

async fn list_audit(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> ApiResult {
    check_admin(&state, &headers)?;
    let limit = query
        .get("limit")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(50)
        .min(500);
    let st = Arc::clone(&state);
    let events = run_blocking("list_audit", move || {
        st.auth
            .lock()
            .unwrap_or_else(|value| value.into_inner())
            .list_audit(limit)
            .map_err(|error| internal_store_error("list_audit", error))
    })
    .await?;
    Ok(Json(json!({ "events": events })))
}

async fn record_audit(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult {
    let is_privileged =
        check_admin(&state, &headers).is_ok() || check_bridge(&state, &headers).is_ok();
    let (session_id, agent_id, enforce_quota) =
        if let Ok(claims) = claims_from_headers(&state, &headers).await {
            if !is_privileged
                && claims.scopes.write.keys.is_empty()
                && claims.scopes.write.tags.is_empty()
            {
                return Err(api_error(
                    StatusCode::FORBIDDEN,
                    "ACCESS_DENIED",
                    "recording audit events via bearer token requires write scope",
                ));
            }
            (claims.session_id, claims.agent_id, !is_privileged)
        } else if is_privileged {
            (
                body.get("session_id")
                    .and_then(|value| value.as_str())
                    .unwrap_or("")
                    .to_string(),
                body.get("agent_id")
                    .and_then(|value| value.as_str())
                    .unwrap_or("")
                    .to_string(),
                false,
            )
        } else {
            return Err(api_error(
                StatusCode::UNAUTHORIZED,
                "UNAUTHORIZED",
                "memory token, admin token, or bridge token required",
            ));
        };
    let action = body
        .get("action")
        .and_then(|value| value.as_str())
        .unwrap_or("access")
        .to_string();
    let valid_action = if is_privileged {
        matches!(
            action.as_str(),
            "access" | "read" | "write" | "search" | "consent" | "revoke"
        )
    } else {
        matches!(action.as_str(), "access" | "read" | "write" | "search")
    };
    if !valid_action {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "INVALID_REQUEST",
            "unsupported audit action",
        ));
    }
    let resource = body
        .get("resource")
        .and_then(|value| value.as_str())
        .unwrap_or("")
        .to_string();
    if resource.len() > MAX_AUDIT_RESOURCE_BYTES {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "INVALID_REQUEST",
            "audit resource exceeds maximum length",
        ));
    }
    let decision = body
        .get("decision")
        .and_then(|value| value.as_str())
        .unwrap_or("allow")
        .to_string();
    if !matches!(decision.as_str(), "allow" | "deny") {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "INVALID_REQUEST",
            "audit decision must be 'allow' or 'deny'",
        ));
    }
    let mut reason = body
        .get("reason")
        .and_then(|value| value.as_str())
        .unwrap_or("")
        .to_string();
    if reason.len() > MAX_AUDIT_REASON_BYTES {
        let mut end = MAX_AUDIT_REASON_BYTES;
        while !reason.is_char_boundary(end) {
            end -= 1;
        }
        reason.truncate(end);
    }
    let st = Arc::clone(&state);
    run_blocking("record_audit", move || {
        if enforce_quota {
            let count = st
                .auth
                .lock()
                .unwrap_or_else(|value| value.into_inner())
                .count_audit_for_session(&session_id)
                .map_err(|error| internal_store_error("record_audit.quota", error))?;
            if count >= MAX_CLIENT_AUDIT_PER_SESSION {
                return Err(api_error(
                    StatusCode::TOO_MANY_REQUESTS,
                    "AUDIT_QUOTA_EXCEEDED",
                    "session audit log quota exceeded",
                ));
            }
        }
        log_audit_sync(
            &st,
            &session_id,
            &agent_id,
            &action,
            &resource,
            &decision,
            &reason,
        );
        Ok(())
    })
    .await?;
    Ok(Json(json!({ "status": "recorded" })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn task_revoke_token_is_bound_to_task_and_time() {
        std::env::set_var("AOS_MEMORY_TASK_SECRET", "test-secret");
        let task_id = "task-1";
        let timestamp = Utc::now().timestamp();
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(b"test-secret").unwrap();
        mac.update(format!("{task_id}:{timestamp}").as_bytes());
        let token = format!(
            "{task_id}:{timestamp}:{}",
            hex::encode(mac.finalize().into_bytes())
        );
        let mut headers = HeaderMap::new();
        headers.insert("x-aegis-task-token", token.parse().unwrap());
        assert!(check_task_revoke(&headers, task_id));
        assert!(!check_task_revoke(&headers, "task-2"));

        let stale = timestamp - 300;
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(b"test-secret").unwrap();
        mac.update(format!("{task_id}:{stale}").as_bytes());
        let token = format!(
            "{task_id}:{stale}:{}",
            hex::encode(mac.finalize().into_bytes())
        );
        let mut headers = HeaderMap::new();
        headers.insert("x-aegis-task-token", token.parse().unwrap());
        assert!(!check_task_revoke(&headers, task_id));
    }

    #[tokio::test]
    async fn validate_token_fails_closed_when_tokens_empty() {
        let dir = tempfile::tempdir().unwrap();
        let state = build_state(ServerConfig {
            listen: "127.0.0.1:0".to_string(),
            store_path: dir.path().join("mem.db"),
            auth_db_path: dir.path().join("auth.db"),
            secrets_dir: dir.path().join("secrets"),
            admin_token: String::new(),
            bridge_token: String::new(),
            public_url: "http://127.0.0.1:0".to_string(),
        })
        .unwrap();
        let res = validate_token(
            State(state),
            HeaderMap::new(),
            Json(json!({ "token": "anything" })),
        )
        .await;
        assert!(matches!(res, Err((StatusCode::UNAUTHORIZED, _))));
    }

    #[tokio::test]
    async fn stage_write_requires_all_tags_and_get_payload_requires_auth_first() {
        let dir = tempfile::tempdir().unwrap();
        let state = build_state(ServerConfig {
            listen: "127.0.0.1:0".to_string(),
            store_path: dir.path().join("mem.db"),
            auth_db_path: dir.path().join("auth.db"),
            secrets_dir: dir.path().join("secrets"),
            admin_token: "adm-tok".to_string(),
            bridge_token: "br-tok".to_string(),
            public_url: "http://127.0.0.1:8080".to_string(),
        })
        .unwrap();

        // Unauthenticated get_payload must return 401 BEFORE existence check (not 404 or 403).
        let unauth_payload = get_payload(
            State(state.clone()),
            HeaderMap::new(),
            Path("missing-payload-id".to_string()),
        )
        .await;
        assert!(matches!(unauth_payload, Err((StatusCode::UNAUTHORIZED, _))));

        // Create & grant session with `profile: "remote"` and write tag `scratch`.
        let mut adm_hdrs = HeaderMap::new();
        adm_hdrs.insert("x-uomp-admin-token", "adm-tok".parse().unwrap());
        let Json(created) = create_session(
            State(state.clone()),
            adm_hdrs.clone(),
            Json(json!({
                "agent_id": "agent-1",
                "profile": "remote",
                "audience": "https://gw.example",
                "requested_scopes": {
                    "read": { "tags": ["scratch"], "keys": [], "denyTags": [], "denyKeys": [] },
                    "write": { "tags": ["scratch"], "keys": [], "denyTags": [], "denyKeys": [] }
                }
            })),
        )
        .await
        .unwrap();
        let sid = created["session_id"].as_str().unwrap().to_string();
        assert_eq!(created["profile"], "remote");

        let Json(granted) = grant_session(
            State(state.clone()),
            adm_hdrs,
            Path(sid),
            Json(json!({
                "granted_scopes": {
                    "read": { "tags": ["scratch"], "keys": [], "denyTags": [], "denyKeys": [] },
                    "write": { "tags": ["scratch"], "keys": [], "denyTags": [], "denyKeys": [] }
                }
            })),
        )
        .await
        .unwrap();
        assert_eq!(granted["profile"], "remote");
        let tok = granted["token"].as_str().unwrap();
        let claims = state.issuer.verify(tok).unwrap();
        assert_eq!(claims.profile, "remote");
        assert_eq!(claims.audience, "https://gw.example");

        // stage_write with ["scratch", "secrets"] must be rejected because "secrets" is uncovered.
        let mut agent_hdrs = HeaderMap::new();
        agent_hdrs.insert("authorization", format!("Bearer {tok}").parse().unwrap());
        agent_hdrs.insert("x-uomp-bridge-token", "br-tok".parse().unwrap());
        let res = stage_write(
            State(state),
            agent_hdrs,
            Path("k1".to_string()),
            Json(json!({
                "value": { "x": 1 },
                "tags": ["scratch", "secrets"],
                "sensitivity": "low"
            })),
        )
        .await;
        assert!(matches!(res, Err((StatusCode::FORBIDDEN, _))));
    }
}
