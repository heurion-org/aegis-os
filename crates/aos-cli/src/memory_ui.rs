//! Local trusted consent UI for UOMP.
//!
//! `aegis-os memory ui` serves a loopback-only approval page. It reads pending consent requests with
//! the local admin token, so the agent-facing MCP bridge never needs to expose the admin secret.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderName, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};

pub struct UiConfig {
    pub listen: String,
    pub memory_url: String,
    pub admin_token: String,
    pub pid_file: PathBuf,
    pub url_file: PathBuf,
    pub open_on_start: bool,
}

struct UiState {
    memory_url: String,
    admin_token: String,
    ui_token: String,
    /// Request ids for which the browser has already been opened or surfaced to an active tab.
    opened_ids: Mutex<HashSet<String>>,
    /// Timestamp of the last `/api/pending` poll from an open browser tab so we don't spawn
    /// duplicate tabs while the approval page is already active.
    last_ui_poll: Mutex<Option<std::time::Instant>>,
    /// Ensures headless URL fallback notice is printed at most once per server run.
    headless_fallback_printed: Mutex<bool>,
}

type ApiError = (StatusCode, Json<Value>);

const ACTIVE_TAB_POLL_GRACE: Duration = Duration::from_secs(5);
const UI_TOKEN_HEADER: &str = "x-aegis-ui-token";

fn is_loopback_listen_addr(listen: &str) -> bool {
    let trimmed = listen.trim();
    if let Ok(addr) = trimmed.parse::<std::net::SocketAddr>() {
        return addr.ip().is_loopback();
    }
    aos_core::security::is_loopback_host_header(trimmed)
}

pub async fn run(config: UiConfig) -> anyhow::Result<()> {
    if !is_loopback_listen_addr(&config.listen) {
        anyhow::bail!(
            "refusing non-loopback memory UI listen address '{}'; bind to 127.0.0.1, [::1], or localhost",
            config.listen
        );
    }
    let listener = match tokio::net::TcpListener::bind(&config.listen).await {
        Ok(listener) => listener,
        Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
            if let Ok(meta) = std::fs::symlink_metadata(&config.url_file) {
                if !meta.file_type().is_symlink() && meta.is_file() {
                    if let Ok(url) = std::fs::read_to_string(&config.url_file) {
                        let url = url.trim();
                        if url.starts_with("http://") && ui_health_ok(&config.listen) {
                            println!("Aegis consent UI already running: {url}");
                            if config.open_on_start && !open_browser(url) {
                                println!("Open this URL in a browser to approve memory access: {url}");
                            }
                            return Ok(());
                        }
                    }
                }
            }
            return Err(error.into());
        }
        Err(error) => return Err(error.into()),
    };
    let addr = listener.local_addr()?;
    let ui_token = aos_sandbox::bridge::new_secret_token()?;
    let state = Arc::new(UiState {
        memory_url: config.memory_url.trim_end_matches('/').to_string(),
        admin_token: config.admin_token,
        ui_token,
        opened_ids: Mutex::new(HashSet::new()),
        last_ui_poll: Mutex::new(None),
        headless_fallback_printed: Mutex::new(false),
    });
    let url = format!("http://{addr}/#token={}", state.ui_token);

    write_private(&config.pid_file, &std::process::id().to_string())?;
    write_private(&config.url_file, &url)?;

    println!("Aegis consent UI listening on {url}");
    if config.open_on_start {
        let initial = fetch_pending(&state).unwrap_or_default();
        if open_browser(&url) {
            mark_opened(&state, &initial);
        } else {
            mark_headless_printed(&state);
            eprintln!("Could not open a browser automatically. Open this URL manually: {url}");
            mark_opened(&state, &initial);
        }
    }

    let poll_state = Arc::clone(&state);
    let poll_url = url.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let ps = Arc::clone(&poll_state);
            if let Ok(Ok(requests)) = tokio::task::spawn_blocking(move || fetch_pending(&ps)).await
            {
                maybe_open_browser(&poll_state, &poll_url, &requests);
            }
        }
    });

    let app = Router::new()
        .route("/", get(index))
        .route("/health", get(health))
        .route("/api/pending", get(pending))
        .route("/api/approve/:id", post(approve))
        .route("/api/deny/:id", post(deny))
        .layer(middleware::from_fn(loopback_only))
        .with_state(state);
    axum::serve(listener, app).await?;
    let _ = std::fs::remove_file(&config.url_file);
    Ok(())
}

async fn health() -> Json<Value> {
    Json(json!({ "status": "ok", "service": "aegis-memory-ui" }))
}

fn consent_html() -> String {
    const TOKEN_INIT_OLD: &str =
        "const token = new URLSearchParams(location.search).get('token') || '';";
    const TOKEN_INIT_NEW: &str = "const hashParams = new URLSearchParams(location.hash.startsWith('#') ? location.hash.slice(1) : location.hash);\nconst searchParams = new URLSearchParams(location.search);\nconst token = hashParams.get('token') || searchParams.get('token') || '';\nif (location.hash) { try { history.replaceState(null, '', location.pathname + location.search); } catch (_) {} }";
    const API_OLD: &str = "function api(path, options = {}) {\n  const separator = path.includes('?') ? '&' : '?';\n  return fetch(path + separator + 'token=' + encodeURIComponent(token), {\n    cache: 'no-store',\n    ...options,\n    headers: { 'content-type': 'application/json', ...(options.headers || {}) }\n  })";
    const API_NEW: &str = "function api(path, options = {}) {\n  return fetch(path, {\n    cache: 'no-store',\n    ...options,\n    headers: { 'content-type': 'application/json', 'X-Aegis-UI-Token': token, ...(options.headers || {}) }\n  })";
    debug_assert!(INDEX_HTML.contains(TOKEN_INIT_OLD));
    debug_assert!(INDEX_HTML.contains(API_OLD));
    INDEX_HTML
        .replace(TOKEN_INIT_OLD, TOKEN_INIT_NEW)
        .replace(API_OLD, API_NEW)
}

async fn index() -> impl IntoResponse {
    let csp = HeaderName::from_static("content-security-policy");
    (
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::REFERRER_POLICY, "no-referrer"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::X_FRAME_OPTIONS, "DENY"),
            (
                csp,
                "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
            ),
        ],
        Html(consent_html()),
    )
}

async fn loopback_only(request: Request, next: Next) -> Response {
    let mut host_headers = request.headers().get_all(header::HOST).iter();
    let host_ok = match (host_headers.next(), host_headers.next()) {
        (Some(value), None) => value
            .to_str()
            .ok()
            .is_some_and(aos_core::security::is_loopback_host_header),
        _ => false,
    };
    if host_ok {
        next.run(request).await
    } else {
        (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": { "code": "FORBIDDEN_HOST", "message": "loopback host required" } })),
        )
            .into_response()
    }
}

fn check_token(
    state: &UiState,
    headers: &HeaderMap,
    query: &HashMap<String, String>,
) -> Result<(), ApiError> {
    let provided = match headers.get(UI_TOKEN_HEADER) {
        Some(value) => value.to_str().ok(),
        None => query.get("token").map(String::as_str),
    };
    if provided.is_some_and(|t| aos_core::security::ct_eq_str(t, &state.ui_token)) {
        Ok(())
    } else {
        Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": { "code": "UNAUTHORIZED", "message": "invalid UI token" } })),
        ))
    }
}

fn validate_consent_id(id: &str) -> Result<(), ApiError> {
    let valid = !id.is_empty()
        && id.len() <= 128
        && !id.contains("..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if valid {
        Ok(())
    } else {
        Err((
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": { "code": "INVALID_REQUEST_ID", "message": "invalid consent request id" } })),
        ))
    }
}

fn memory_json(
    state: &UiState,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> anyhow::Result<Value> {
    let url = format!("{}{}", state.memory_url, path);
    let request = ureq::request(method, &url)
        .timeout(Duration::from_secs(5))
        .set("x-uomp-admin-token", &state.admin_token);
    let response = match body {
        Some(body) => request.send_json(body),
        None => request.call(),
    };
    match response {
        Ok(response) => Ok(response.into_json::<Value>()?),
        Err(ureq::Error::Status(status, response)) => {
            let body = response.into_string().unwrap_or_default();
            anyhow::bail!("HTTP {status}: {body}")
        }
        Err(error) => Err(error.into()),
    }
}

fn dedup_requests(requests: Vec<Value>) -> Vec<Value> {
    let mut seen = HashSet::new();
    let mut deduped = Vec::with_capacity(requests.len());
    for req in requests {
        if let Some(id) = req["request_id"].as_str() {
            if !seen.insert(id.to_string()) {
                continue;
            }
        }
        deduped.push(req);
    }
    deduped
}

fn fetch_pending(state: &UiState) -> anyhow::Result<Vec<Value>> {
    let response = memory_json(state, "GET", "/v1/consent/requests?status=pending", None)?;
    Ok(dedup_requests(
        response["requests"].as_array().cloned().unwrap_or_default(),
    ))
}

fn request_ids(requests: &[Value]) -> Vec<String> {
    requests
        .iter()
        .filter_map(|request| request["request_id"].as_str().map(str::to_string))
        .collect()
}

fn mark_opened(state: &UiState, requests: &[Value]) {
    let mut opened = state
        .opened_ids
        .lock()
        .unwrap_or_else(|value| value.into_inner());
    opened.extend(request_ids(requests));
}

fn mark_headless_printed(state: &UiState) -> bool {
    let mut printed = state
        .headless_fallback_printed
        .lock()
        .unwrap_or_else(|value| value.into_inner());
    if *printed {
        false
    } else {
        *printed = true;
        true
    }
}

fn has_active_tab(state: &UiState) -> bool {
    let guard = state
        .last_ui_poll
        .lock()
        .unwrap_or_else(|value| value.into_inner());
    guard.is_some_and(|t| t.elapsed() <= ACTIVE_TAB_POLL_GRACE)
}

fn should_open_browser_for_requests(state: &UiState, requests: &[Value]) -> bool {
    let has_new = {
        let opened = state
            .opened_ids
            .lock()
            .unwrap_or_else(|value| value.into_inner());
        request_ids(requests)
            .iter()
            .any(|request_id| !opened.contains(request_id))
    };
    if !has_new {
        return false;
    }
    if has_active_tab(state) {
        mark_opened(state, requests);
        return false;
    }
    true
}

fn maybe_open_browser(state: &UiState, url: &str, requests: &[Value]) {
    if !should_open_browser_for_requests(state, requests) {
        return;
    }
    if open_browser(url) {
        mark_opened(state, requests);
    } else {
        if mark_headless_printed(state) {
            eprintln!("Could not open a browser automatically. Open this URL manually: {url}");
        }
        mark_opened(state, requests);
    }
}

fn ui_health_ok(listen: &str) -> bool {
    let url = format!("http://{listen}/health");
    let Ok(response) = ureq::get(&url).timeout(Duration::from_secs(1)).call() else {
        return false;
    };
    response
        .into_json::<Value>()
        .map(|value| value["service"] == "aegis-memory-ui")
        .unwrap_or(false)
}

fn write_private(path: &std::path::Path, contents: &str) -> anyhow::Result<()> {
    crate::memory_cli::write_private_file_atomic(path, contents.as_bytes())
}

fn open_browser(url: &str) -> bool {
    let program = if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    std::process::Command::new(program)
        .arg(url)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .is_ok()
}

async fn pending(
    State(state): State<Arc<UiState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<Value>, ApiError> {
    check_token(&state, &headers, &query)?;
    {
        let mut guard = state
            .last_ui_poll
            .lock()
            .unwrap_or_else(|value| value.into_inner());
        *guard = Some(std::time::Instant::now());
    }
    let st = Arc::clone(&state);
    let requests = tokio::task::spawn_blocking(move || fetch_pending(&st))
        .await
        .map_err(|error| {
            (
                StatusCode::BAD_GATEWAY,
                Json(
                    json!({ "error": { "code": "MEMORY_UNAVAILABLE", "message": error.to_string() } }),
                ),
            )
        })?
        .map_err(|error| {
            (
                StatusCode::BAD_GATEWAY,
                Json(
                    json!({ "error": { "code": "MEMORY_UNAVAILABLE", "message": error.to_string() } }),
                ),
            )
        })?;
    Ok(Json(json!({ "requests": requests })))
}

async fn approve(
    State(state): State<Arc<UiState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Json(body): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    check_token(&state, &headers, &query)?;
    validate_consent_id(&id)?;
    let st = Arc::clone(&state);
    let response = tokio::task::spawn_blocking(move || {
        memory_json(
            &st,
            "POST",
            &format!("/v1/consent/requests/{id}/approve"),
            Some(body),
        )
    })
    .await
    .map_err(|error| {
        (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": { "code": "APPROVE_FAILED", "message": error.to_string() } })),
        )
    })?
    .map_err(|error| {
        (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": { "code": "APPROVE_FAILED", "message": error.to_string() } })),
        )
    })?;
    Ok(Json(response))
}

async fn deny(
    State(state): State<Arc<UiState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<Value>, ApiError> {
    check_token(&state, &headers, &query)?;
    validate_consent_id(&id)?;
    let st = Arc::clone(&state);
    let response = tokio::task::spawn_blocking(move || {
        memory_json(
            &st,
            "POST",
            &format!("/v1/consent/requests/{id}/deny"),
            Some(json!({})),
        )
    })
    .await
    .map_err(|error| {
        (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": { "code": "DENY_FAILED", "message": error.to_string() } })),
        )
    })?
    .map_err(|error| {
        (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": { "code": "DENY_FAILED", "message": error.to_string() } })),
        )
    })?;
    Ok(Json(response))
}

const INDEX_HTML: &str = include_str!("assets/memory_consent.html");

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> UiState {
        UiState {
            memory_url: "http://127.0.0.1:9374".to_string(),
            admin_token: "admin".to_string(),
            ui_token: "ui-token".to_string(),
            opened_ids: Mutex::new(HashSet::new()),
            last_ui_poll: Mutex::new(None),
            headless_fallback_printed: Mutex::new(false),
        }
    }

    #[test]
    fn ui_token_is_required() {
        let state = state();
        let empty_headers = HeaderMap::new();
        let mut query = HashMap::new();
        assert!(check_token(&state, &empty_headers, &query).is_err());
        query.insert("token".to_string(), "wrong".to_string());
        assert!(check_token(&state, &empty_headers, &query).is_err());
        query.insert("token".to_string(), "ui-token".to_string());
        assert!(check_token(&state, &empty_headers, &query).is_ok());

        // `X-Aegis-UI-Token` header is accepted without query parameter.
        let mut good_headers = HeaderMap::new();
        good_headers.insert(UI_TOKEN_HEADER, "ui-token".parse().unwrap());
        assert!(check_token(&state, &good_headers, &HashMap::new()).is_ok());

        // Invalid header must fail even if query token is present.
        let mut bad_headers = HeaderMap::new();
        bad_headers.insert(UI_TOKEN_HEADER, "wrong".parse().unwrap());
        assert!(check_token(&state, &bad_headers, &query).is_err());
    }

    #[tokio::test]
    async fn non_loopback_listen_is_rejected_before_bind() {
        assert!(is_loopback_listen_addr("127.0.0.1:9375"));
        assert!(is_loopback_listen_addr("[::1]:9375"));
        assert!(is_loopback_listen_addr("localhost:9375"));
        assert!(!is_loopback_listen_addr("0.0.0.0:9375"));
        assert!(!is_loopback_listen_addr("[::]:9375"));
        assert!(!is_loopback_listen_addr("192.168.1.50:9375"));
        assert!(!is_loopback_listen_addr("evil.example:9375"));

        let tmp = tempfile::tempdir().unwrap();
        for bad in ["0.0.0.0:9375", "[::]:9375", "192.168.1.50:9375"] {
            let err = run(UiConfig {
                listen: bad.to_string(),
                memory_url: "http://127.0.0.1:9374".to_string(),
                admin_token: "admin".to_string(),
                pid_file: tmp.path().join("ui.pid"),
                url_file: tmp.path().join("ui.url"),
                open_on_start: false,
            })
            .await
            .unwrap_err();
            assert!(
                err.to_string().contains("refusing non-loopback"),
                "unexpected error for {bad}: {err}"
            );
        }
    }

    #[test]
    fn consent_html_uses_fragment_replaces_history_and_sends_header() {
        let html = consent_html();
        assert!(html.contains("location.hash"), "{html}");
        assert!(html.contains("history.replaceState"), "{html}");
        assert!(html.contains("'X-Aegis-UI-Token': token"), "{html}");
        assert!(!html.contains("'token=' + encodeURIComponent(token)"), "{html}");
    }

    #[test]
    fn only_loopback_hosts_are_accepted() {
        assert!(aos_core::security::is_loopback_host_header("127.0.0.1:9375"));
        assert!(aos_core::security::is_loopback_host_header("localhost:9375"));
        assert!(aos_core::security::is_loopback_host_header("[::1]:9375"));
        assert!(!aos_core::security::is_loopback_host_header("evil.example:9375"));
        assert!(!aos_core::security::is_loopback_host_header("127.0.0.1.evil.example"));
    }

    #[test]
    fn opened_ids_are_tracked_per_request() {
        let state = state();
        let requests = vec![json!({ "request_id": "a" })];
        mark_opened(&state, &requests);
        assert!(state.opened_ids.lock().unwrap().contains("a"));
        assert!(!state.opened_ids.lock().unwrap().contains("b"));
    }

    #[test]
    fn validate_consent_id_rejects_traversal_and_injections() {
        assert!(validate_consent_id("req-123_abc.1").is_ok());
        assert!(validate_consent_id("").is_err());
        assert!(validate_consent_id("../admin").is_err());
        assert!(validate_consent_id("a/b").is_err());
        assert!(validate_consent_id("a b").is_err());
    }

    #[test]
    fn consent_html_renders_profile_audience_deny_scopes_and_defaults_keys_unchecked() {
        assert!(INDEX_HTML.contains("request.profile"));
        assert!(INDEX_HTML.contains("request.audience"));
        assert!(INDEX_HTML.contains("denyTags"));
        assert!(INDEX_HTML.contains("denyKeys"));
        assert!(INDEX_HTML.contains("kind === 'keys'") || INDEX_HTML.contains("kind !== 'keys'"));
    }

    #[test]
    fn dedup_requests_and_active_tab_prevent_duplicate_entries_and_tabs() {
        let deduped = dedup_requests(vec![
            json!({ "request_id": "req-1", "agent_id": "claude" }),
            json!({ "request_id": "req-2", "agent_id": "codex" }),
            json!({ "request_id": "req-1", "agent_id": "claude" }),
        ]);
        assert_eq!(deduped.len(), 2);
        assert_eq!(deduped[0]["request_id"], "req-1");
        assert_eq!(deduped[1]["request_id"], "req-2");

        let st = state();
        assert!(should_open_browser_for_requests(&st, &deduped));

        // Simulate an active open browser tab polling `/api/pending`.
        *st.last_ui_poll.lock().unwrap() = Some(std::time::Instant::now());
        assert!(!should_open_browser_for_requests(
            &st,
            &[json!({ "request_id": "req-3" })]
        ));
        assert!(st.opened_ids.lock().unwrap().contains("req-3"));
    }
}
