use std::time::Duration;

use aos_memory_server::{build_router, build_state, ServerConfig};
use serde_json::{json, Value};

struct TestServer {
    base: String,
    _dir: tempfile::TempDir,
}

fn start_server() -> TestServer {
    let dir = tempfile::tempdir().unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let config = ServerConfig {
        listen: addr.to_string(),
        store_path: dir.path().join("memory.db"),
        auth_db_path: dir.path().join("auth.db"),
        secrets_dir: dir.path().join("secrets"),
        admin_token: "admin-test".to_string(),
        bridge_token: "bridge-test".to_string(),
        public_url: format!("http://{addr}"),
    };
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async move {
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            let state = build_state(config).unwrap();
            axum::serve(listener, build_router(state)).await.unwrap();
        });
    });

    let base = format!("http://{addr}");
    for _ in 0..100 {
        if ureq::get(&format!("{base}/health")).call().is_ok() {
            return TestServer { base, _dir: dir };
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    panic!("test server did not become healthy");
}

fn request(
    server: &TestServer,
    method: &str,
    path: &str,
    headers: &[(&str, String)],
    body: Option<Value>,
) -> (u16, Value) {
    let mut req = ureq::request(method, &format!("{}{}", server.base, path));
    for (name, value) in headers {
        req = req.set(name, value);
    }
    let response = match body {
        Some(body) => req.send_json(body),
        None => req.call(),
    };
    match response {
        Ok(response) => (
            response.status(),
            response.into_json::<Value>().unwrap_or(Value::Null),
        ),
        Err(ureq::Error::Status(status, response)) => (
            status,
            response.into_json::<Value>().unwrap_or(Value::Null),
        ),
        Err(error) => panic!("request failed: {error}"),
    }
}

fn admin() -> Vec<(&'static str, String)> {
    vec![("x-uomp-admin-token", "admin-test".to_string())]
}

fn bridge() -> Vec<(&'static str, String)> {
    vec![("x-uomp-bridge-token", "bridge-test".to_string())]
}

fn bearer(token: &str) -> Vec<(&'static str, String)> {
    vec![("authorization", format!("Bearer {token}"))]
}

fn scopes() -> Value {
    json!({
        "read": { "tags": ["notes"], "keys": [], "denyTags": [], "denyKeys": [] },
        "write": { "tags": [], "keys": ["note.new"], "denyTags": [], "denyKeys": [] }
    })
}

#[test]
fn native_server_auth_consent_memory_staged_payload_audit() {
    let server = start_server();

    let (status, body) = request(&server, "GET", "/health", &[], None);
    assert_eq!(status, 200);
    assert_eq!(body["status"], "ok");

    let (status, _) = request(&server, "GET", "/v1/memory?tag=notes", &[], None);
    assert_eq!(status, 401);

    let (status, body) = request(
        &server,
        "POST",
        "/v1/sessions",
        &admin(),
        Some(json!({
            "agent_id": "claude",
            "agent_name": "Claude",
            "requested_scopes": scopes(),
            "duration_minutes": 5
        })),
    );
    assert_eq!(status, 200);
    let session_id = body["session_id"].as_str().unwrap().to_string();

    let (status, body) = request(
        &server,
        "POST",
        &format!("/v1/sessions/{session_id}/grant"),
        &admin(),
        Some(json!({ "granted_scopes": scopes() })),
    );
    assert_eq!(status, 200);
    let token = body["token"].as_str().unwrap().to_string();

    let (status, body) = request(
        &server,
        "PUT",
        "/v1/memory/note.new",
        &bearer(&token),
        Some(json!({
            "value": { "body": "hello" },
            "tags": ["notes"],
            "sensitivity": "low",
            "description": "integration test"
        })),
    );
    assert_eq!(status, 200);
    assert_eq!(body["approval_required"], true);
    let staged_id = body["staged_write_id"].as_str().unwrap().to_string();

    let (status, body) = request(&server, "GET", "/v1/staged-writes?status=pending", &admin(), None);
    assert_eq!(status, 200);
    assert!(body["staged_writes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|write| write["id"] == staged_id.as_str()));

    let (status, _) = request(
        &server,
        "POST",
        &format!("/v1/staged-writes/{staged_id}/approve"),
        &admin(),
        Some(json!({ "reviewed_by": "user" })),
    );
    assert_eq!(status, 200);

    let (status, body) = request(&server, "GET", "/v1/memory/note.new", &bearer(&token), None);
    assert_eq!(status, 200);
    assert_eq!(body["item"]["key"], "note.new");

    let (status, body) = request(&server, "GET", "/v1/memory?tag=notes", &bearer(&token), None);
    assert_eq!(status, 200);
    assert!(!body["items"].as_array().unwrap().is_empty());

    let (status, _) = request(&server, "GET", "/v1/memory?tag=private", &bearer(&token), None);
    assert_eq!(status, 403);

    let (status, body) = request(
        &server,
        "POST",
        "/v1/consent/requests",
        &bridge(),
        Some(json!({
            "agent_id": "device-agent",
            "agent_name": "Device Agent",
            "task_id": "task-consent-1",
            "requested_scopes": scopes(),
            "duration_minutes": 5
        })),
    );
    assert_eq!(status, 200);
    assert_eq!(body["approval_required"], true);
    let request_id = body["request_id"].as_str().unwrap().to_string();

    let (status, body) = request(
        &server,
        "GET",
        &format!("/v1/consent/requests/{request_id}/status"),
        &bridge(),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(body["status"], "pending");

    let (status, body) = request(
        &server,
        "GET",
        "/v1/consent/requests?status=pending",
        &admin(),
        None,
    );
    assert_eq!(status, 200);
    assert!(body["requests"]
        .as_array()
        .unwrap()
        .iter()
        .any(|request| request["request_id"] == request_id.as_str()));

    let (status, _) = request(
        &server,
        "POST",
        &format!("/v1/consent/requests/{request_id}/approve"),
        &admin(),
        Some(json!({})),
    );
    assert_eq!(status, 200);

    let (status, body) = request(
        &server,
        "GET",
        &format!("/v1/consent/requests/{request_id}/status"),
        &bridge(),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(body["status"], "approved");
    assert!(
        body.get("token").is_none(),
        "GET status must stay read-only and never mint/return a token"
    );

    let (status, body) = request(
        &server,
        "POST",
        &format!("/v1/consent/requests/{request_id}/token"),
        &bridge(),
        Some(json!({})),
    );
    assert_eq!(status, 200);
    let consent_token = body["token"].as_str().unwrap().to_string();

    let (status, _) = request(
        &server,
        "POST",
        &format!("/v1/consent/requests/{request_id}/token"),
        &bridge(),
        Some(json!({})),
    );
    assert_eq!(status, 409);

    let (status, _) = request(
        &server,
        "GET",
        "/v1/memory?tag=notes",
        &bearer(&consent_token),
        None,
    );
    assert_eq!(status, 200);

    let (status, body) = request(&server, "GET", "/v1/sessions", &admin(), None);
    assert_eq!(status, 200);
    assert!(body["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .any(|session| session["task_id"] == "task-consent-1"));

    let (status, body) = request(
        &server,
        "POST",
        "/v1/sessions/revoke-by-task",
        &bridge(),
        Some(json!({ "task_id": "task-consent-1" })),
    );
    assert_eq!(status, 200);
    assert_eq!(body["count"], 1);

    let (status, _) = request(
        &server,
        "GET",
        "/v1/memory?tag=notes",
        &bearer(&consent_token),
        None,
    );
    assert_eq!(status, 401);

    let (status, body) = request(&server, "GET", "/v1/audit?limit=100", &admin(), None);
    assert_eq!(status, 200);
    assert!(body["events"].as_array().unwrap().iter().any(|event| {
        event["action"] == "consent"
            && event["decision"] == "allow"
            && event["task_id"] == "task-consent-1"
    }));

    let (status, body) = request(
        &server,
        "POST",
        "/v1/consent/requests",
        &bridge(),
        Some(json!({
            "agent_id": "denied-agent",
            "requested_scopes": scopes(),
            "duration_minutes": 5
        })),
    );
    assert_eq!(status, 200);
    let denied_id = body["request_id"].as_str().unwrap().to_string();
    let (status, _) = request(
        &server,
        "POST",
        &format!("/v1/consent/requests/{denied_id}/deny"),
        &admin(),
        Some(json!({})),
    );
    assert_eq!(status, 200);
    let (status, body) = request(&server, "GET", "/v1/audit?limit=100", &admin(), None);
    assert_eq!(status, 200);
    assert!(body["events"].as_array().unwrap().iter().any(|event| {
        event["action"] == "consent" && event["decision"] == "deny"
    }));

    let (status, body) = request(
        &server,
        "POST",
        "/v1/payload",
        &bearer(&token),
        Some(json!({
            "ciphertext": "ciphertext-value",
            "encryption": { "alg": "A256GCM", "key_id": "test" },
            "format": "text",
            "size": 16,
            "hash": "abc123"
        })),
    );
    assert_eq!(status, 200);
    let payload_id = body["payload_id"].as_str().unwrap().to_string();

    let (status, body) = request(
        &server,
        "GET",
        &format!("/v1/payload/{payload_id}"),
        &bearer(&token),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(body["ciphertext"], "ciphertext-value");

    let (status, body) = request(&server, "GET", "/v1/payload", &admin(), None);
    assert_eq!(status, 200);
    assert!(body["payloads"]
        .as_array()
        .unwrap()
        .iter()
        .any(|payload| payload["payload_id"] == payload_id.as_str()));

    let (status, _) = request(
        &server,
        "DELETE",
        &format!("/v1/payload/{payload_id}"),
        &admin(),
        None,
    );
    assert_eq!(status, 200);

    let (status, body) = request(&server, "GET", "/v1/audit?limit=100", &admin(), None);
    assert_eq!(status, 200);
    let events = body["events"].as_array().unwrap();
    assert!(events
        .iter()
        .any(|event| event["action"] == "read" && event["decision"] == "allow"));
    assert!(events
        .iter()
        .any(|event| event["action"] == "read" && event["decision"] == "deny"));

    let (status, _) = request(
        &server,
        "POST",
        &format!("/v1/sessions/{session_id}/revoke"),
        &admin(),
        Some(json!({})),
    );
    assert_eq!(status, 200);

    let (status, _) = request(&server, "GET", "/v1/memory/note.new", &bearer(&token), None);
    assert_eq!(status, 401);

    let (status, body) = request(&server, "GET", "/v1/audit?limit=100", &admin(), None);
    assert_eq!(status, 200);
    assert!(body["events"]
        .as_array()
        .unwrap()
        .iter()
        .any(|event| event["action"] == "revoke" && event["decision"] == "allow"));
}

#[test]
fn validate_token_requires_auth_and_audience_profile_and_token_hash_are_enforced() {
    use aos_memory_server::{IssueClaims, TokenIssuer};
    let server = start_server();

    // Create + grant a real session
    let (_, created) = request(
        &server,
        "POST",
        "/v1/sessions",
        &admin(),
        Some(json!({
            "agent_id": "claude",
            "requested_scopes": scopes(),
            "duration_minutes": 5
        })),
    );
    let sid = created["session_id"].as_str().unwrap().to_string();
    let (_, granted) = request(
        &server,
        "POST",
        &format!("/v1/sessions/{sid}/grant"),
        &admin(),
        Some(json!({ "granted_scopes": scopes() })),
    );
    let valid_token = granted["token"].as_str().unwrap().to_string();

    // Anonymous `/v1/tokens/validate` is rejected when bridge/admin tokens are configured
    let (status, _) = request(
        &server,
        "POST",
        "/v1/tokens/validate",
        &[],
        Some(json!({ "token": valid_token })),
    );
    assert_eq!(status, 401);

    // Authenticated `/v1/tokens/validate` omits `session_id` when token is invalid
    let (status, body) = request(
        &server,
        "POST",
        "/v1/tokens/validate",
        &bridge(),
        Some(json!({ "token": "bad.token.value" })),
    );
    assert_eq!(status, 200);
    assert_eq!(body["valid"], false);
    assert!(body.get("session_id").is_none());

    // Mint a synthetic `remote` token signed by the server's issuer: direct call without bridge header -> 401
    let issuer = TokenIssuer::load_or_generate(server._dir.path().join("secrets")).unwrap();
    let remote_tok = issuer
        .issue(&IssueClaims {
            session_id: sid.clone(),
            agent_id: "claude".to_string(),
            expires_at_ms: chrono::Utc::now().timestamp_millis() + 60_000,
            scopes: serde_json::from_value(scopes()).unwrap(),
            profile: "remote".to_string(),
            audience: server.base.clone(),
        })
        .unwrap();
    let (status, _) = request(&server, "GET", "/v1/memory?tag=notes", &bearer(&remote_tok), None);
    assert_eq!(status, 401);

    // Local token with wrong audience -> 401
    let wrong_aud_tok = issuer
        .issue(&IssueClaims {
            session_id: sid.clone(),
            agent_id: "claude".to_string(),
            expires_at_ms: chrono::Utc::now().timestamp_millis() + 60_000,
            scopes: serde_json::from_value(scopes()).unwrap(),
            profile: "local".to_string(),
            audience: "https://other.invalid".to_string(),
        })
        .unwrap();
    let (status, _) = request(&server, "GET", "/v1/memory?tag=notes", &bearer(&wrong_aud_tok), None);
    assert_eq!(status, 401);

    // Re-signed local token with right audience & sid, but different bytes than DB token_hash -> 401
    let swapped_tok = issuer
        .issue(&IssueClaims {
            session_id: sid.clone(),
            agent_id: "claude".to_string(),
            expires_at_ms: chrono::Utc::now().timestamp_millis() + 65_000,
            scopes: serde_json::from_value(scopes()).unwrap(),
            profile: "local".to_string(),
            audience: server.base.clone(),
        })
        .unwrap();
    let (status, _) = request(&server, "GET", "/v1/memory?tag=notes", &bearer(&swapped_tok), None);
    assert_eq!(status, 401);

    // Read-only session cannot upload payloads or write client audit events
    let (status, ro_sess) = request(
        &server,
        "POST",
        "/v1/sessions",
        &admin(),
        Some(json!({
            "agent_id": "ro-agent",
            "requested_scopes": {
                "read": { "tags": ["notes"], "keys": [], "denyTags": [], "denyKeys": [] },
                "write": { "tags": [], "keys": [], "denyTags": [], "denyKeys": [] }
            }
        })),
    );
    assert_eq!(status, 200);
    let ro_sid = ro_sess["session_id"].as_str().unwrap().to_string();
    let (status, ro_grant) = request(
        &server,
        "POST",
        &format!("/v1/sessions/{ro_sid}/grant"),
        &admin(),
        Some(json!({
            "granted_scopes": {
                "read": { "tags": ["notes"], "keys": [], "denyTags": [], "denyKeys": [] },
                "write": { "tags": [], "keys": [], "denyTags": [], "denyKeys": [] }
            }
        })),
    );
    assert_eq!(status, 200);
    let ro_token = ro_grant["token"].as_str().unwrap().to_string();

    let (status, _) = request(
        &server,
        "POST",
        "/v1/payload",
        &bearer(&ro_token),
        Some(json!({ "ciphertext": "abc", "encryption": { "alg": "aes-256-gcm" } })),
    );
    assert_eq!(status, 403);

    let (status, _) = request(
        &server,
        "POST",
        "/v1/audit",
        &bearer(&ro_token),
        Some(json!({ "action": "read", "resource": "x", "decision": "allow" })),
    );
    assert_eq!(status, 403);

    // stage_write requires ALL existing tags to match write scope and records deny audit
    let (status, _) = request(
        &server,
        "PUT",
        "/v1/memory/multi.tag",
        &bearer(&ro_token),
        Some(json!({ "value": "x", "tags": ["notes"], "sensitivity": "low" })),
    );
    assert_eq!(status, 403);
    let (status, audit_after) = request(&server, "GET", "/v1/audit?limit=10", &admin(), None);
    assert_eq!(status, 200);
    assert!(audit_after["events"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["decision"] == "deny" && e["resource"] == "memory:key:multi.tag"));

    // Existing item with [notes, other] cannot be overwritten by write scope granting only [notes]
    let (status, wr_sess) = request(
        &server,
        "POST",
        "/v1/sessions",
        &admin(),
        Some(json!({
            "agent_id": "wr-agent",
            "requested_scopes": {
                "read": { "tags": [], "keys": [], "denyTags": [], "denyKeys": [] },
                "write": { "tags": ["notes"], "keys": [], "denyTags": [], "denyKeys": [] }
            }
        })),
    );
    assert_eq!(status, 200);
    let wr_sid = wr_sess["session_id"].as_str().unwrap().to_string();
    let (status, wr_grant) = request(
        &server,
        "POST",
        &format!("/v1/sessions/{wr_sid}/grant"),
        &admin(),
        Some(json!({
            "granted_scopes": {
                "read": { "tags": [], "keys": [], "denyTags": [], "denyKeys": [] },
                "write": { "tags": ["notes"], "keys": [], "denyTags": [], "denyKeys": [] }
            }
        })),
    );
    assert_eq!(status, 200);
    let wr_token = wr_grant["token"].as_str().unwrap().to_string();

    // Seed an item with tags ["notes", "private"] via a broader session, then verify `wr_token`
    // (which only grants ["notes"]) cannot overwrite it.
    let (status, seed_sess) = request(
        &server,
        "POST",
        "/v1/sessions",
        &admin(),
        Some(json!({
            "agent_id": "seed-agent",
            "requested_scopes": {
                "read": { "tags": [], "keys": [], "denyTags": [], "denyKeys": [] },
                "write": { "tags": ["notes", "private"], "keys": [], "denyTags": [], "denyKeys": [] }
            }
        })),
    );
    assert_eq!(status, 200);
    let seed_sid = seed_sess["session_id"].as_str().unwrap().to_string();
    let (status, seed_grant) = request(
        &server,
        "POST",
        &format!("/v1/sessions/{seed_sid}/grant"),
        &admin(),
        Some(json!({
            "granted_scopes": {
                "read": { "tags": [], "keys": [], "denyTags": [], "denyKeys": [] },
                "write": { "tags": ["notes", "private"], "keys": [], "denyTags": [], "denyKeys": [] }
            }
        })),
    );
    assert_eq!(status, 200);
    let seed_token = seed_grant["token"].as_str().unwrap().to_string();
    let (status, staged_seed) = request(
        &server,
        "PUT",
        "/v1/memory/mixed.tags.item",
        &bearer(&seed_token),
        Some(json!({ "value": "orig", "tags": ["notes", "private"], "sensitivity": "medium" })),
    );
    assert_eq!(status, 200);
    let staged_seed_id = staged_seed["staged_write_id"].as_str().unwrap().to_string();
    let (status, _) = request(
        &server,
        "POST",
        &format!("/v1/staged-writes/{staged_seed_id}/approve"),
        &admin(),
        Some(json!({})),
    );
    assert_eq!(status, 200);

    let (status, _) = request(
        &server,
        "PUT",
        "/v1/memory/mixed.tags.item",
        &bearer(&wr_token),
        Some(json!({ "value": "overwrite", "tags": ["notes"], "sensitivity": "low" })),
    );
    assert_eq!(status, 403);
}
