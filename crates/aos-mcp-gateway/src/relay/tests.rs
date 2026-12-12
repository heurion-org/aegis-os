use super::*;
use crate::http_daemon::DaemonAuth;
use crate::paas::PlanTier;
use crate::AegisRuntimeKernel;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio_tungstenite::tungstenite::Message as WsMsg;

static LOOPBACK_CURSOR: AtomicUsize = AtomicUsize::new(0);

async fn start_test_daemon(
    kernel: Arc<AegisRuntimeKernel>,
    workspace: PathBuf,
) -> std::net::SocketAddr {
    let mut candidates: Vec<String> = Vec::new();
    if let Ok(list) = std::env::var("AOS_LOOPBACK_PORTS") {
        let ports: Vec<String> = list
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|p| format!("127.0.0.1:{}", p))
            .collect();
        if !ports.is_empty() {
            let start = LOOPBACK_CURSOR.fetch_add(1, Ordering::Relaxed) % ports.len();
            for offset in 0..ports.len() {
                candidates.push(ports[(start + offset) % ports.len()].clone());
            }
        }
    }
    if let Ok(p) = std::env::var("AOS_DEV_PORT") {
        if !p.trim().is_empty() {
            candidates.push(format!("127.0.0.1:{}", p.trim()));
        }
    }
    candidates.push("127.0.0.1:0".to_string());

    let mut last_err = None;
    for bind_addr in candidates {
        match kernel
            .clone()
            .start_http_daemon_with_auth(&bind_addr, workspace.clone(), DaemonAuth::Required)
            .await
        {
            Ok(addr) => return addr,
            Err(e) => last_err = Some(e),
        }
    }
    panic!("failed to bind test http daemon: {:?}", last_err);
}

async fn http_req(
    method: &str,
    addr: std::net::SocketAddr,
    path: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (u16, Value) {
    let url = format!("http://{}{}", addr, path);
    let method_owned = method.to_string();
    let bearer_owned = bearer.map(str::to_string);
    let body_owned = body.map(|v| v.to_string());

    tokio::task::spawn_blocking(move || {
        let agent = ureq::AgentBuilder::new().build();
        let mut req = match method_owned.as_str() {
            "GET" => agent.get(&url),
            "POST" => agent.post(&url),
            "DELETE" => agent.delete(&url),
            other => agent.request(other, &url),
        };
        if let Some(tok) = bearer_owned {
            req = req.set("Authorization", &format!("Bearer {}", tok));
        }
        let resp = if let Some(b) = body_owned {
            req.set("Content-Type", "application/json").send_string(&b)
        } else {
            req.call()
        };
        match resp {
            Ok(r) => {
                let status = r.status();
                let txt = r.into_string().unwrap_or_default();
                let val = serde_json::from_str(&txt).unwrap_or(json!({ "raw": txt }));
                (status, val)
            }
            Err(ureq::Error::Status(status, r)) => {
                let txt = r.into_string().unwrap_or_default();
                let val = serde_json::from_str(&txt).unwrap_or(json!({ "raw": txt }));
                (status, val)
            }
            Err(e) => panic!("HTTP request failed: {}", e),
        }
    })
    .await
    .expect("blocking HTTP helper panicked")
}

#[test]
fn test_e2ee_crypto_roundtrip_and_negative_security() {
    let host_key = DeviceIdentityKey::generate().unwrap();
    let pkcs8_copy = host_key.to_pkcs8_bytes().to_vec();
    let restored_host = DeviceIdentityKey::from_pkcs8(&pkcs8_copy).unwrap();
    assert_eq!(host_key.device_id(), restored_host.device_id());
    assert_eq!(host_key.fingerprint(), restored_host.fingerprint());

    let client_key = DeviceIdentityKey::generate().unwrap();
    let rogue_key = DeviceIdentityKey::generate().unwrap();

    let cert = DeviceTrustCert::issue(
        &host_key,
        "org_acme",
        "macbook-pro",
        &client_key.public_key_sec1(),
    )
    .unwrap();
    cert.verify(&host_key.public_key_sec1(), "org_acme").unwrap();

    // Negative: wrong org or untrusted issuer
    assert!(cert.verify(&host_key.public_key_sec1(), "org_other").is_err());
    assert!(cert.verify(&rogue_key.public_key_sec1(), "org_acme").is_err());

    let (client_hs, init) = ClientHandshakeState::initiate(
        &client_key,
        cert.clone(),
        "org_acme",
        "sess_001",
        &host_key.device_id(),
        SessionAccessMode::Interact,
    )
    .unwrap();

    // Negative: revoked client device is rejected
    assert!(host_accept_handshake(
        &host_key,
        &[],
        &[client_key.device_id()],
        &init,
        "org_acme",
        1,
        SessionAccessMode::Interact,
    )
    .is_err());

    let (accept, mut host_cipher) = host_accept_handshake(
        &host_key,
        &[],
        &[],
        &init,
        "org_acme",
        1,
        SessionAccessMode::Interact,
    )
    .unwrap();
    let mut client_cipher = client_hs
        .complete(&accept, &host_key.public_key_sec1(), "org_acme")
        .unwrap();

    // Bidirectional encryption & decryption
    let f1 = host_cipher.encrypt_frame("pty_out", b"hello_laptop").unwrap();
    let p1 = client_cipher.decrypt_frame(&f1).unwrap();
    assert_eq!(p1, b"hello_laptop");

    let f2 = client_cipher.encrypt_frame("pty_in", b"cargo test\n").unwrap();
    let p2 = host_cipher.decrypt_frame(&f2).unwrap();
    assert_eq!(p2, b"cargo test\n");

    // Negative: replay rejected
    assert!(client_cipher.decrypt_frame(&f1).is_err());

    // Negative: wrong direction rejected
    assert!(host_cipher.decrypt_frame(&f1).is_err());

    // Negative: tampered AAD (`kind`) on seq=2 rejected AND seq watermark NOT corrupted
    let mut f2_host = host_cipher.encrypt_frame("pty_out", b"second_msg").unwrap();
    let valid_f2_host = f2_host.clone();
    f2_host.kind = "pty_in".to_string();
    assert!(client_cipher.decrypt_frame(&f2_host).is_err());

    // Tampered ciphertext rejected
    let mut f2_tampered_ct = valid_f2_host.clone();
    let mut raw_ct_bytes = f2_tampered_ct.ct.into_bytes();
    raw_ct_bytes[0] = if raw_ct_bytes[0] == b'A' { b'B' } else { b'A' };
    f2_tampered_ct.ct = String::from_utf8(raw_ct_bytes).unwrap();
    assert!(client_cipher.decrypt_frame(&f2_tampered_ct).is_err());

    // Original untampered frame seq=2 still decrypts cleanly
    assert_eq!(client_cipher.decrypt_frame(&valid_f2_host).unwrap(), b"second_msg");
}

fn register_pop_sig(key: &DeviceIdentityKey, org_id: &str) -> String {
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
    let t = crypto::device_register_pop_transcript(org_id, &key.device_id(), &key.public_key_sec1());
    B64.encode(key.sign(&t).unwrap())
}

fn claim_pop_sig(
    key: &DeviceIdentityKey,
    pair_id: &str,
    pair_nonce: &str,
    host_device_id: &str,
) -> String {
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
    let t = crypto::pair_claim_transcript(pair_id, pair_nonce, host_device_id);
    B64.encode(key.sign(&t).unwrap())
}

#[tokio::test]
async fn test_relay_plan_quotas_and_paywall() {
    let dir = tempfile::tempdir().unwrap();
    let kernel = Arc::new(AegisRuntimeKernel::new(dir.path()).await.unwrap());
    let addr = start_test_daemon(kernel.clone(), dir.path().to_path_buf()).await;
    let op_tok = kernel.operator_token();

    // Free org key
    let (_, free_key_resp) = http_req(
        "POST",
        addr,
        "/v1/tenants/keys",
        Some(&op_tok),
        Some(json!({ "org_id": "free_org", "agent_id": "host", "role": "Host" })),
    )
    .await;
    let free_key = free_key_resp["api_key"].as_str().unwrap().to_string();

    let host_key = DeviceIdentityKey::generate().unwrap();
    let (st, _) = http_req(
        "POST",
        addr,
        "/v1/devices/register",
        Some(&free_key),
        Some(json!({
            "org_id": "free_org",
            "name": "home-ws",
            "platform": "macos",
            "pubkey_sec1_b64": host_key.public_key_b64(),
            "pop_sig_b64": register_pop_sig(&host_key, "free_org"),
        })),
    )
    .await;
    assert_eq!(st, 200);

    // Free tier cannot create shared session
    let (st, body) = http_req(
        "POST",
        addr,
        "/v1/sessions",
        Some(&free_key),
        Some(json!({
            "host_device_id": host_key.device_id(),
            "host_name": "home-ws",
            "agent_kind": "claude",
            "project_name": "demo"
        })),
    )
    .await;
    assert_eq!(st, 402);
    assert_eq!(body["code"], "PAYWALL_RELAY_UPGRADE_REQUIRED");

    // Pro tier org: max 5 devices, max 8 sessions
    kernel.paas.set_tenant_plan("pro_org", PlanTier::Pro).await.unwrap();
    let (_, pro_key_resp) = http_req(
        "POST",
        addr,
        "/v1/tenants/keys",
        Some(&op_tok),
        Some(json!({ "org_id": "pro_org", "agent_id": "host", "role": "Host" })),
    )
    .await;
    let pro_key = pro_key_resp["api_key"].as_str().unwrap().to_string();

    let mut device_ids = Vec::new();
    let mut root_key: Option<DeviceIdentityKey> = None;
    for i in 0..5 {
        let dk = DeviceIdentityKey::generate().unwrap();
        let trust_cert = root_key.as_ref().map(|rk| {
            DeviceTrustCert::issue(rk, "pro_org", &format!("dev-{}", i), &dk.public_key_sec1())
                .unwrap()
        });
        let (st, _) = http_req(
            "POST",
            addr,
            "/v1/devices/register",
            Some(&pro_key),
            Some(json!({
                "name": format!("dev-{}", i),
                "platform": "linux",
                "pubkey_sec1_b64": dk.public_key_b64(),
                "pop_sig_b64": register_pop_sig(&dk, "pro_org"),
                "trust_cert": trust_cert,
            })),
        )
        .await;
        assert_eq!(st, 200);
        device_ids.push(dk.device_id());
        if root_key.is_none() {
            root_key = Some(dk);
        }
    }
    // 6th device hits Pro limit (5)
    let dk6 = DeviceIdentityKey::generate().unwrap();
    let cert6 = DeviceTrustCert::issue(
        root_key.as_ref().unwrap(),
        "pro_org",
        "dev-6",
        &dk6.public_key_sec1(),
    )
    .unwrap();
    let (st, body) = http_req(
        "POST",
        addr,
        "/v1/devices/register",
        Some(&pro_key),
        Some(json!({
            "name": "dev-6",
            "platform": "ios",
            "pubkey_sec1_b64": dk6.public_key_b64(),
            "pop_sig_b64": register_pop_sig(&dk6, "pro_org"),
            "trust_cert": cert6,
        })),
    )
    .await;
    assert_eq!(st, 402);
    assert_eq!(body["code"], "PAYWALL_DEVICES_LIMIT");

    // Create 8 active shared sessions; 9th rejected
    for i in 0..8 {
        let (st, _) = http_req(
            "POST",
            addr,
            "/v1/sessions",
            Some(&pro_key),
            Some(json!({
                "session_id": format!("sess_{}", i),
                "host_device_id": device_ids[0],
                "host_name": "dev-0",
                "agent_kind": "codex",
                "project_name": "repo"
            })),
        )
        .await;
        assert_eq!(st, 200);
    }
    let (st, body) = http_req(
        "POST",
        addr,
        "/v1/sessions",
        Some(&pro_key),
        Some(json!({
            "session_id": "sess_9",
            "host_device_id": device_ids[0],
            "host_name": "dev-0",
            "agent_kind": "codex",
            "project_name": "repo"
        })),
    )
    .await;
    assert_eq!(st, 402);
    assert_eq!(body["code"], "PAYWALL_SHARED_SESSIONS_LIMIT");
}

#[tokio::test]
async fn test_full_duplex_ws_relay_e2ee_and_revocation() {
    let dir = tempfile::tempdir().unwrap();
    let kernel = Arc::new(AegisRuntimeKernel::new(dir.path()).await.unwrap());
    let addr = start_test_daemon(kernel.clone(), dir.path().to_path_buf()).await;
    let op_tok = kernel.operator_token();

    kernel.paas.set_tenant_plan("org_alpha", PlanTier::Pro).await.unwrap();
    kernel.paas.set_tenant_plan("org_beta", PlanTier::Pro).await.unwrap();

    let (_, alpha_resp) = http_req(
        "POST",
        addr,
        "/v1/tenants/keys",
        Some(&op_tok),
        Some(json!({ "org_id": "org_alpha", "agent_id": "host", "role": "Host" })),
    )
    .await;
    let alpha_key = alpha_resp["api_key"].as_str().unwrap().to_string();

    let (_, beta_resp) = http_req(
        "POST",
        addr,
        "/v1/tenants/keys",
        Some(&op_tok),
        Some(json!({ "org_id": "org_beta", "agent_id": "attacker", "role": "Host" })),
    )
    .await;
    let beta_key = beta_resp["api_key"].as_str().unwrap().to_string();

    // 1. Register root host device
    let host_key = DeviceIdentityKey::generate().unwrap();
    let (st, _) = http_req(
        "POST",
        addr,
        "/v1/devices/register",
        Some(&alpha_key),
        Some(json!({
            "name": "home-workstation",
            "platform": "macos",
            "pubkey_sec1_b64": host_key.public_key_b64(),
            "pop_sig_b64": register_pop_sig(&host_key, "org_alpha"),
        })),
    )
    .await;
    assert_eq!(st, 200);

    // 2. Pair laptop client via /v1/devices/pair/{start,claim,approve}
    let pair_nonce = "one-time-qr-secret-42";
    let nonce_sha = hex::encode(Sha256::digest(pair_nonce.as_bytes()));
    let (st, start_resp) = http_req(
        "POST",
        addr,
        "/v1/devices/pair/start",
        Some(&alpha_key),
        Some(json!({
            "host_device_id": host_key.device_id(),
            "pair_nonce_sha256": nonce_sha
        })),
    )
    .await;
    assert_eq!(st, 200);
    let pair_id = start_resp["pairing"]["pair_id"].as_str().unwrap().to_string();

    let client_key = DeviceIdentityKey::generate().unwrap();
    // Wrong nonce must fail 403
    let (st, _) = http_req(
        "POST",
        addr,
        "/v1/devices/pair/claim",
        None,
        Some(json!({
            "pair_id": pair_id,
            "pair_nonce": "wrong-nonce",
            "name": "laptop",
            "platform": "macos",
            "pubkey_sec1_b64": client_key.public_key_b64(),
            "claim_sig_b64": claim_pop_sig(&client_key, &pair_id, "wrong-nonce", &host_key.device_id()),
        })),
    )
    .await;
    assert_eq!(st, 403);

    // Valid anonymous claim with PoP signature
    let (st, _) = http_req(
        "POST",
        addr,
        "/v1/devices/pair/claim",
        None,
        Some(json!({
            "pair_id": pair_id,
            "pair_nonce": pair_nonce,
            "name": "laptop",
            "platform": "macos",
            "pubkey_sec1_b64": client_key.public_key_b64(),
            "claim_sig_b64": claim_pop_sig(&client_key, &pair_id, pair_nonce, &host_key.device_id()),
        })),
    )
    .await;
    assert_eq!(st, 200);

    let client_cert = DeviceTrustCert::issue(
        &host_key,
        "org_alpha",
        "laptop",
        &client_key.public_key_sec1(),
    )
    .unwrap();
    let (st, _) = http_req(
        "POST",
        addr,
        "/v1/devices/pair/approve",
        Some(&alpha_key),
        Some(json!({
            "pair_id": pair_id,
            "trust_cert": client_cert
        })),
    )
    .await;
    assert_eq!(st, 200);

    // 3. Create shared session
    let (st, sess_resp) = http_req(
        "POST",
        addr,
        "/v1/sessions",
        Some(&alpha_key),
        Some(json!({
            "host_device_id": host_key.device_id(),
            "host_name": "home-workstation",
            "agent_kind": "claude",
            "project_name": "aegis-os",
            "git_branch": "main",
            "mode": "pty"
        })),
    )
    .await;
    assert_eq!(st, 200);
    let session_id = sess_resp["session"]["session_id"].as_str().unwrap().to_string();

    // Cross-org isolation: org_beta cannot mint ticket for org_alpha session
    let (st, _) = http_req(
        "POST",
        addr,
        "/v1/relay/tickets",
        Some(&beta_key),
        Some(json!({
            "session_id": session_id,
            "device_id": client_key.device_id(),
            "role": "client"
        })),
    )
    .await;
    assert!(st == 403 || st == 404);

    // 4. Mint Host & Client tickets and test single-use enforcement
    let (st, host_tk_resp) = http_req(
        "POST",
        addr,
        "/v1/relay/tickets",
        Some(&alpha_key),
        Some(json!({
            "session_id": session_id,
            "device_id": host_key.device_id(),
            "role": "host",
            "mode": "interact"
        })),
    )
    .await;
    assert_eq!(st, 200);
    let host_ws_url = host_tk_resp["ws_url"].as_str().unwrap().to_string();

    let (st, cli_tk_resp) = http_req(
        "POST",
        addr,
        "/v1/relay/tickets",
        Some(&alpha_key),
        Some(json!({
            "session_id": session_id,
            "device_id": client_key.device_id(),
            "role": "client",
            "mode": "interact"
        })),
    )
    .await;
    assert_eq!(st, 200);
    let cli_ws_url = cli_tk_resp["ws_url"].as_str().unwrap().to_string();

    let (mut host_ws, _) = tokio_tungstenite::connect_async(&host_ws_url).await.unwrap();
    let (mut cli_ws, _) = tokio_tungstenite::connect_async(&cli_ws_url).await.unwrap();

    // Reusing consumed ticket must fail with HTTP 401
    let reuse_err = tokio_tungstenite::connect_async(&cli_ws_url)
        .await
        .expect_err("reused ticket must fail");
    if let tokio_tungstenite::tungstenite::Error::Http(resp) = reuse_err {
        assert_eq!(resp.status().as_u16(), 401);
    }

    // Drain initial PeerJoined control notices
    let host_notice_raw = match host_ws.next().await.unwrap().unwrap() {
        WsMsg::Text(t) => t,
        other => panic!("expected text control notice, got {:?}", other),
    };
    let host_notice: RelayEnvelope = serde_json::from_str(&host_notice_raw).unwrap();
    assert!(matches!(
        host_notice,
        RelayEnvelope::Control(ControlNotice::PeerJoined { role: RelayRole::Client, .. })
    ));
    let cli_notice_raw = match cli_ws.next().await.unwrap().unwrap() {
        WsMsg::Text(t) => t,
        other => panic!("expected text control notice, got {:?}", other),
    };
    let cli_notice: RelayEnvelope = serde_json::from_str(&cli_notice_raw).unwrap();
    assert!(matches!(
        cli_notice,
        RelayEnvelope::Control(ControlNotice::PeerJoined { role: RelayRole::Host, .. })
    ));

    // 5. Perform aegis-e2ee-v1 handshake over live WS relay
    let (cli_hs, init) = ClientHandshakeState::initiate(
        &client_key,
        client_cert,
        "org_alpha",
        &session_id,
        &host_key.device_id(),
        SessionAccessMode::Interact,
    )
    .unwrap();
    let hello_json = serde_json::to_string(&RelayEnvelope::Handshake(HandshakeEnvelope::ClientHello(init))).unwrap();
    cli_ws.send(WsMsg::Text(hello_json)).await.unwrap();

    let host_got_hello = match host_ws.next().await.unwrap().unwrap() {
        WsMsg::Text(t) => t,
        other => panic!("expected ClientHello, got {:?}", other),
    };
    let RelayEnvelope::Handshake(HandshakeEnvelope::ClientHello(rx_init)) =
        serde_json::from_str(&host_got_hello).unwrap()
    else {
        panic!("expected ClientHello envelope");
    };

    let (accept, mut host_cipher) = host_accept_handshake(
        &host_key,
        &[],
        &[],
        &rx_init,
        "org_alpha",
        1,
        SessionAccessMode::Interact,
    )
    .unwrap();
    let server_hello_json =
        serde_json::to_string(&RelayEnvelope::Handshake(HandshakeEnvelope::ServerHello(accept))).unwrap();
    host_ws.send(WsMsg::Text(server_hello_json)).await.unwrap();

    let cli_got_accept = match cli_ws.next().await.unwrap().unwrap() {
        WsMsg::Text(t) => t,
        other => panic!("expected ServerHello, got {:?}", other),
    };
    let RelayEnvelope::Handshake(HandshakeEnvelope::ServerHello(rx_accept)) =
        serde_json::from_str(&cli_got_accept).unwrap()
    else {
        panic!("expected ServerHello envelope");
    };
    let mut cli_cipher = cli_hs
        .complete(&rx_accept, &host_key.public_key_sec1(), "org_alpha")
        .unwrap();

    // 6. Exchange E2EE encrypted frames and verify zero plaintext on the wire
    let out_frame = host_cipher
        .encrypt_frame("pty_out", b"TOP_SECRET_MARKER_XYZ_123")
        .unwrap();
    let out_wire = serde_json::to_string(&RelayEnvelope::Encrypted(out_frame)).unwrap();
    assert!(!out_wire.contains("TOP_SECRET_MARKER_XYZ_123"));
    host_ws.send(WsMsg::Text(out_wire)).await.unwrap();

    let cli_rx_raw = match cli_ws.next().await.unwrap().unwrap() {
        WsMsg::Text(t) => t,
        other => panic!("expected encrypted pty_out, got {:?}", other),
    };
    assert!(!cli_rx_raw.contains("TOP_SECRET_MARKER_XYZ_123"));
    let RelayEnvelope::Encrypted(rx_out_frame) = serde_json::from_str(&cli_rx_raw).unwrap() else {
        panic!("expected encrypted frame");
    };
    assert_eq!(
        cli_cipher.decrypt_frame(&rx_out_frame).unwrap(),
        b"TOP_SECRET_MARKER_XYZ_123"
    );

    let in_frame = cli_cipher
        .encrypt_frame("pty_in", b"SECRET_PROMPT_456")
        .unwrap();
    let in_wire = serde_json::to_string(&RelayEnvelope::Encrypted(in_frame)).unwrap();
    assert!(!in_wire.contains("SECRET_PROMPT_456"));
    cli_ws.send(WsMsg::Text(in_wire)).await.unwrap();

    let host_rx_raw = match host_ws.next().await.unwrap().unwrap() {
        WsMsg::Text(t) => t,
        other => panic!("expected encrypted pty_in, got {:?}", other),
    };
    assert!(!host_rx_raw.contains("SECRET_PROMPT_456"));
    let RelayEnvelope::Encrypted(rx_in_frame) = serde_json::from_str(&host_rx_raw).unwrap() else {
        panic!("expected encrypted frame");
    };
    assert_eq!(
        host_cipher.decrypt_frame(&rx_in_frame).unwrap(),
        b"SECRET_PROMPT_456"
    );

    // 6b. Observe-mode client is blocked by RelayHub from sending pty_in/pty_resize/pty_signal
    let obs_key = DeviceIdentityKey::generate().unwrap();
    let obs_cert = DeviceTrustCert::issue(
        &host_key,
        "org_alpha",
        "phone-viewer",
        &obs_key.public_key_sec1(),
    )
    .unwrap();
    let (st, _) = http_req(
        "POST",
        addr,
        "/v1/devices/register",
        Some(&alpha_key),
        Some(json!({
            "name": "phone-viewer",
            "platform": "ios",
            "pubkey_sec1_b64": obs_key.public_key_b64(),
            "pop_sig_b64": register_pop_sig(&obs_key, "org_alpha"),
            "trust_cert": obs_cert
        })),
    )
    .await;
    assert_eq!(st, 200);
    let (st, obs_tk_resp) = http_req(
        "POST",
        addr,
        "/v1/relay/tickets",
        Some(&alpha_key),
        Some(json!({
            "session_id": session_id,
            "device_id": obs_key.device_id(),
            "role": "client",
            "mode": "observe"
        })),
    )
    .await;
    assert_eq!(st, 200);
    let (mut obs_ws, _) = tokio_tungstenite::connect_async(obs_tk_resp["ws_url"].as_str().unwrap())
        .await
        .unwrap();
    let _ = obs_ws.next().await; // PeerJoined(host)
    let _ = host_ws.next().await; // PeerJoined(obs)

    let forged_obs_in = EncryptedFrame {
        v: PROTOCOL_VERSION,
        session_id: session_id.clone(),
        from: obs_key.device_id(),
        to: host_key.device_id(),
        epoch: 1,
        dir: FrameDirection::C2h,
        seq: 1,
        kind: "pty_in".to_string(),
        ct: "AAAA".to_string(),
    };
    obs_ws
        .send(WsMsg::Text(
            serde_json::to_string(&RelayEnvelope::Encrypted(forged_obs_in)).unwrap(),
        ))
        .await
        .unwrap();
    let obs_drop = tokio::time::timeout(std::time::Duration::from_millis(150), host_ws.next()).await;
    assert!(obs_drop.is_err(), "observe-mode client pty_in must be dropped by RelayHub");

    // 7. Revoke client device and verify immediate WS disconnect + ticket denial
    let (st, _) = http_req(
        "DELETE",
        addr,
        &format!("/v1/devices/{}", client_key.device_id()),
        Some(&alpha_key),
        None,
    )
    .await;
    assert_eq!(st, 200);

    // Client socket closes immediately
    let closed_or_none = tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            match cli_ws.next().await {
                None | Some(Err(_)) | Some(Ok(WsMsg::Close(_))) => break true,
                Some(Ok(_)) => continue,
            }
        }
    })
    .await
    .expect("client WS did not close promptly after revocation");
    assert!(closed_or_none);

    // Host receives DeviceRevoked notice
    let revoked_raw = match tokio::time::timeout(std::time::Duration::from_secs(2), host_ws.next())
        .await
        .expect("timed out waiting for DeviceRevoked on host")
        .unwrap()
        .unwrap()
    {
        WsMsg::Text(t) => t,
        other => panic!("expected DeviceRevoked text notice, got {:?}", other),
    };
    let revoked_env: RelayEnvelope = serde_json::from_str(&revoked_raw).unwrap();
    assert!(matches!(
        revoked_env,
        RelayEnvelope::Control(ControlNotice::DeviceRevoked { ref device_id })
            if device_id == &client_key.device_id()
    ));

    // Revoked device cannot mint a new ticket
    let (st, _) = http_req(
        "POST",
        addr,
        "/v1/relay/tickets",
        Some(&alpha_key),
        Some(json!({
            "session_id": session_id,
            "device_id": client_key.device_id(),
            "role": "client"
        })),
    )
    .await;
    assert_eq!(st, 403);
}

#[tokio::test]
async fn test_mcp_session_handoff_resource_lists_and_reads_markdown() {
    use aos_core::{AgentIdentity, IsolationTier};
    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().join("project");
    std::fs::create_dir_all(ws.join(".aegis")).unwrap();
    std::fs::write(
        ws.join(".aegis").join("HANDOFF.md"),
        "# Handoff Summary\n- Implemented feature X\n",
    )
    .unwrap();

    let kernel = Arc::new(AegisRuntimeKernel::new(dir.path().join("rt")).await.unwrap());
    let identity = AgentIdentity::new("acme", "coder", "Engineer");
    kernel
        .ensure_agent_environment(identity.clone(), &ws, IsolationTier::NativeOsSandbox, vec![])
        .await
        .unwrap();

    let list_resp = kernel
        .handle_jsonrpc_message(&identity, json!({ "jsonrpc": "2.0", "id": 1, "method": "resources/list" }))
        .await
        .unwrap();
    let uris: Vec<&str> = list_resp["result"]["resources"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["uri"].as_str())
        .collect();
    assert!(uris.contains(&"aegis://session/handoff"));

    let read_resp = kernel
        .handle_jsonrpc_message(
            &identity,
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "resources/read",
                "params": { "uri": "aegis://session/handoff" }
            }),
        )
        .await
        .unwrap();
    let text = read_resp["result"]["contents"][0]["text"].as_str().unwrap();
    let parsed: Value = serde_json::from_str(text).unwrap();
    assert_eq!(parsed["present"], true);
    assert!(parsed["markdown"]
        .as_str()
        .unwrap()
        .contains("Implemented feature X"));
}

#[tokio::test]
async fn test_mobile_app_routes_and_csp() {
    let dir = tempfile::tempdir().unwrap();
    let kernel = Arc::new(AegisRuntimeKernel::new(dir.path()).await.unwrap());
    let addr = start_test_daemon(kernel, dir.path().to_path_buf()).await;

    let (status, csp, body) = tokio::task::spawn_blocking(move || {
        let agent = ureq::AgentBuilder::new().build();
        let app_resp = agent.get(&format!("http://{}/app", addr)).call().unwrap();
        let status = app_resp.status();
        let csp = app_resp
            .header("content-security-policy")
            .unwrap_or("")
            .to_string();
        let body = app_resp.into_string().unwrap();

        let man_resp = agent
            .get(&format!("http://{}/app/manifest.json", addr))
            .call()
            .unwrap();
        assert_eq!(man_resp.status(), 200);
        let man_json: Value = serde_json::from_str(&man_resp.into_string().unwrap()).unwrap();
        assert_eq!(man_json["start_url"], "/app");

        let prefixed_man = agent
            .get(&format!("http://{}/app/manifest.json", addr))
            .set("Referer", "https://heurion.org/aegis-cloud/app")
            .call()
            .unwrap();
        assert_eq!(prefixed_man.status(), 200);
        let prefixed_json: Value =
            serde_json::from_str(&prefixed_man.into_string().unwrap()).unwrap();
        assert_eq!(prefixed_json["start_url"], "/aegis-cloud/app");
        assert_eq!(prefixed_json["scope"], "/aegis-cloud/app");
        assert_eq!(prefixed_json["background_color"], "#FAF8F4");
        assert_eq!(prefixed_json["theme_color"], "#233E33");
        (status, csp, body)
    })
    .await
    .unwrap();

    assert_eq!(status, 200);
    assert!(csp.contains("wss:"), "CSP missing wss: in {}", csp);
    assert!(
        csp.contains("frame-ancestors 'none'"),
        "CSP missing frame-ancestors 'none'"
    );
    assert!(body.contains("AegisE2ee"));
    assert!(body.contains("HEURION"));
    assert!(body.contains("lang-toggle"));
    assert!(body.contains("paired-bar"));
    assert!(body.contains("nav-dashboard"));
    assert!(body.contains("Timeline"));
    assert!(body.contains("Terminal"));
    assert!(body.contains("Diff"));
    assert!(body.contains("Approve"));
    assert!(body.contains("totp: code"));
    assert!(!body.contains("decision: \"approve\",\n            code,"));
    assert!(body.contains("btn-reset-key"));
    assert!(body.contains("Reset Key"));
    assert!(body.contains("signPairClaim"));
    assert!(body.contains("PAIR_ORG_MISMATCH"));
}

#[tokio::test]
async fn test_device_register_pop_root_endorsement_and_pair_claim_pop() {
    let dir = tempfile::tempdir().unwrap();
    let kernel = Arc::new(AegisRuntimeKernel::new(dir.path()).await.unwrap());
    let addr = start_test_daemon(kernel.clone(), dir.path().to_path_buf()).await;
    let op_tok = kernel.operator_token();

    kernel.paas.set_tenant_plan("pop_org", PlanTier::Pro).await.unwrap();
    let (_, key_resp) = http_req(
        "POST",
        addr,
        "/v1/tenants/keys",
        Some(&op_tok),
        Some(json!({ "org_id": "pop_org", "agent_id": "host", "role": "Host" })),
    )
    .await;
    let org_key = key_resp["api_key"].as_str().unwrap().to_string();

    let host_key = DeviceIdentityKey::generate().unwrap();
    let other_key = DeviceIdentityKey::generate().unwrap();

    // Missing PoP and trust_cert rejected
    let (st, _) = http_req(
        "POST",
        addr,
        "/v1/devices/register",
        Some(&org_key),
        Some(json!({
            "name": "ws",
            "platform": "macos",
            "pubkey_sec1_b64": host_key.public_key_b64(),
        })),
    )
    .await;
    assert_eq!(st, 403);

    // Wrong PoP signature rejected
    let (st, _) = http_req(
        "POST",
        addr,
        "/v1/devices/register",
        Some(&org_key),
        Some(json!({
            "name": "ws",
            "platform": "macos",
            "pubkey_sec1_b64": host_key.public_key_b64(),
            "pop_sig_b64": register_pop_sig(&other_key, "pop_org"),
        })),
    )
    .await;
    assert_eq!(st, 403);

    // Valid bootstrap root succeeds
    let (st, reg_resp) = http_req(
        "POST",
        addr,
        "/v1/devices/register",
        Some(&org_key),
        Some(json!({
            "name": "ws",
            "platform": "macos",
            "pubkey_sec1_b64": host_key.public_key_b64(),
            "pop_sig_b64": register_pop_sig(&host_key, "pop_org"),
        })),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(reg_resp["device"]["is_root"], true);

    // Once active root exists, unendorsed rogue device (even with self-signed cert) is rejected
    let self_cert = DeviceTrustCert::issue(
        &other_key,
        "pop_org",
        "rogue",
        &other_key.public_key_sec1(),
    )
    .unwrap();
    let (st, _) = http_req(
        "POST",
        addr,
        "/v1/devices/register",
        Some(&org_key),
        Some(json!({
            "name": "rogue",
            "platform": "linux",
            "pubkey_sec1_b64": other_key.public_key_b64(),
            "pop_sig_b64": register_pop_sig(&other_key, "pop_org"),
            "trust_cert": self_cert,
            "is_root": true,
        })),
    )
    .await;
    assert_eq!(st, 403);

    // Endorsed device succeeds as non-root by default
    let endorsed_cert = DeviceTrustCert::issue(
        &host_key,
        "pop_org",
        "laptop",
        &other_key.public_key_sec1(),
    )
    .unwrap();
    let (st, end_resp) = http_req(
        "POST",
        addr,
        "/v1/devices/register",
        Some(&org_key),
        Some(json!({
            "name": "laptop",
            "platform": "macos",
            "pubkey_sec1_b64": other_key.public_key_b64(),
            "pop_sig_b64": register_pop_sig(&other_key, "pop_org"),
            "trust_cert": endorsed_cert,
        })),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(end_resp["device"]["is_root"], false);

    // Pair claim requires valid client PoP signature
    let pair_nonce = "secret-nonce-99";
    let nonce_sha = hex::encode(Sha256::digest(pair_nonce.as_bytes()));
    let (st, start_resp) = http_req(
        "POST",
        addr,
        "/v1/devices/pair/start",
        Some(&org_key),
        Some(json!({
            "host_device_id": host_key.device_id(),
            "pair_nonce_sha256": nonce_sha,
        })),
    )
    .await;
    assert_eq!(st, 200);
    let pair_id = start_resp["pairing"]["pair_id"].as_str().unwrap().to_string();

    let client_key = DeviceIdentityKey::generate().unwrap();
    // Missing claim_sig_b64 -> 400
    let (st, _) = http_req(
        "POST",
        addr,
        "/v1/devices/pair/claim",
        None,
        Some(json!({
            "pair_id": pair_id,
            "pair_nonce": pair_nonce,
            "name": "phone",
            "platform": "ios",
            "pubkey_sec1_b64": client_key.public_key_b64(),
        })),
    )
    .await;
    assert_eq!(st, 400);

    // Invalid claim_sig_b64 (signed by wrong key) -> 403
    let (st, _) = http_req(
        "POST",
        addr,
        "/v1/devices/pair/claim",
        None,
        Some(json!({
            "pair_id": pair_id,
            "pair_nonce": pair_nonce,
            "name": "phone",
            "platform": "ios",
            "pubkey_sec1_b64": client_key.public_key_b64(),
            "claim_sig_b64": claim_pop_sig(&other_key, &pair_id, pair_nonce, &host_key.device_id()),
        })),
    )
    .await;
    assert_eq!(st, 403);
}

#[tokio::test]
async fn test_relay_hub_terminates_displaced_peer_and_blocks_observe_frames() {
    let dir = tempfile::tempdir().unwrap();
    let kernel = Arc::new(AegisRuntimeKernel::new(dir.path()).await.unwrap());
    let addr = start_test_daemon(kernel.clone(), dir.path().to_path_buf()).await;
    let op_tok = kernel.operator_token();

    kernel.paas.set_tenant_plan("hub_org", PlanTier::Pro).await.unwrap();
    let (_, key_resp) = http_req(
        "POST",
        addr,
        "/v1/tenants/keys",
        Some(&op_tok),
        Some(json!({ "org_id": "hub_org", "agent_id": "host", "role": "Host" })),
    )
    .await;
    let api_key = key_resp["api_key"].as_str().unwrap().to_string();

    let host_key = DeviceIdentityKey::generate().unwrap();
    let (st, _) = http_req(
        "POST",
        addr,
        "/v1/devices/register",
        Some(&api_key),
        Some(json!({
            "name": "ws",
            "platform": "macos",
            "pubkey_sec1_b64": host_key.public_key_b64(),
            "pop_sig_b64": register_pop_sig(&host_key, "hub_org"),
        })),
    )
    .await;
    assert_eq!(st, 200);

    let obs_key = DeviceIdentityKey::generate().unwrap();
    let obs_cert =
        DeviceTrustCert::issue(&host_key, "hub_org", "obs", &obs_key.public_key_sec1()).unwrap();
    let (st, _) = http_req(
        "POST",
        addr,
        "/v1/devices/register",
        Some(&api_key),
        Some(json!({
            "name": "obs",
            "platform": "ios",
            "pubkey_sec1_b64": obs_key.public_key_b64(),
            "pop_sig_b64": register_pop_sig(&obs_key, "hub_org"),
            "trust_cert": obs_cert,
        })),
    )
    .await;
    assert_eq!(st, 200);

    let (st, sess_resp) = http_req(
        "POST",
        addr,
        "/v1/sessions",
        Some(&api_key),
        Some(json!({
            "host_device_id": host_key.device_id(),
            "host_name": "ws",
            "agent_kind": "claude",
            "project_name": "demo"
        })),
    )
    .await;
    assert_eq!(st, 200);
    let session_id = sess_resp["session"]["session_id"].as_str().unwrap().to_string();

    let (_, h_tk1) = http_req(
        "POST",
        addr,
        "/v1/relay/tickets",
        Some(&api_key),
        Some(json!({ "session_id": session_id, "device_id": host_key.device_id(), "role": "host", "mode": "interact" })),
    )
    .await;
    let (mut host_ws1, _) = tokio_tungstenite::connect_async(h_tk1["ws_url"].as_str().unwrap())
        .await
        .unwrap();

    // Displace host_ws1 with host_ws2; host_ws1 must terminate immediately
    let (_, h_tk2) = http_req(
        "POST",
        addr,
        "/v1/relay/tickets",
        Some(&api_key),
        Some(json!({ "session_id": session_id, "device_id": host_key.device_id(), "role": "host", "mode": "interact" })),
    )
    .await;
    let (mut host_ws2, _) = tokio_tungstenite::connect_async(h_tk2["ws_url"].as_str().unwrap())
        .await
        .unwrap();

    let closed_ws1 = tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            match host_ws1.next().await {
                None | Some(Err(_)) | Some(Ok(WsMsg::Close(_))) => break true,
                Some(Ok(_)) => continue,
            }
        }
    })
    .await
    .expect("displaced WS did not close promptly");
    assert!(closed_ws1);

    // Observe-mode client cannot spoof non-pty_in frame kind or request Interact in ClientHello
    let (_, o_tk) = http_req(
        "POST",
        addr,
        "/v1/relay/tickets",
        Some(&api_key),
        Some(json!({ "session_id": session_id, "device_id": obs_key.device_id(), "role": "client", "mode": "observe" })),
    )
    .await;
    let (mut obs_ws, _) = tokio_tungstenite::connect_async(o_tk["ws_url"].as_str().unwrap())
        .await
        .unwrap();
    let _ = obs_ws.next().await; // PeerJoined(host)
    let _ = host_ws2.next().await; // PeerJoined(obs)

    let spoofed_kind_frame = EncryptedFrame {
        v: PROTOCOL_VERSION,
        session_id: session_id.clone(),
        from: obs_key.device_id(),
        to: host_key.device_id(),
        epoch: 1,
        dir: FrameDirection::C2h,
        seq: 1,
        kind: "sideband_event".to_string(),
        ct: "AAAA".to_string(),
    };
    obs_ws
        .send(WsMsg::Text(
            serde_json::to_string(&RelayEnvelope::Encrypted(spoofed_kind_frame)).unwrap(),
        ))
        .await
        .unwrap();
    let dropped = tokio::time::timeout(std::time::Duration::from_millis(150), host_ws2.next()).await;
    assert!(dropped.is_err(), "observe-mode client encrypted frame with spoofed kind must be dropped");
}

#[test]
fn test_rust_webcrypto_e2ee_interop() {
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Command, Stdio};

    let dir = tempfile::tempdir().unwrap();
    let script_path = dir.path().join("webcrypto_interop.mjs");
    let driver_js = r#"
import readline from "node:readline";
import { webcrypto } from "node:crypto";
if (!globalThis.crypto) globalThis.crypto = webcrypto;

// Load exact browser engine source
__AEGIS_ENGINE_JS__

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
const lines = (async function* () {
  for await (const line of rl) yield JSON.parse(line);
})();
async function nextMsg() {
  const { value, done } = await lines.next();
  if (done) throw new Error("unexpected EOF on stdin");
  return value;
}

const E = globalThis.AegisE2ee;
const kp = await E.generateIdentityKeyPair(false);
const rawPub = await E.exportRawPublicKey(kp.publicKey);
const deviceId = await E.deviceIdFromRawPub(rawPub);
const fingerprint = await E.fingerprintFromRawPub(rawPub);

process.stdout.write(JSON.stringify({
  raw_pub_b64: E.b64Encode(rawPub),
  device_id: deviceId,
  fingerprint,
}) + "\n");

const certMsg = await nextMsg();
const certValid = await E.verifyTrustCert({
  cert: certMsg.trust_cert,
  issuerRawPub: E.b64Decode(certMsg.host_raw_pub_b64),
  expectedOrgId: certMsg.org_id,
});
if (!certValid) throw new Error("expected verifyTrustCert to succeed");
const tamperedCert = { ...certMsg.trust_cert, is_root: !certMsg.trust_cert.is_root };
const tamperedRejected = await E.verifyTrustCert({
  cert: tamperedCert,
  issuerRawPub: E.b64Decode(certMsg.host_raw_pub_b64),
  expectedOrgId: certMsg.org_id,
}).then(() => false, () => true);
if (!tamperedRejected) throw new Error("expected tampered is_root trust_cert to fail verification");

const hs = await E.initiateHandshake({
  clientKeyPair: kp,
  trustCert: certMsg.trust_cert,
  orgId: certMsg.org_id,
  sessionId: certMsg.session_id,
  hostDeviceId: certMsg.host_device_id,
  requestedMode: "interact",
});
process.stdout.write(JSON.stringify({ init: hs.init }) + "\n");

const hostMsg = await nextMsg();
const cipher = await E.completeHandshake({
  state: hs.state,
  accept: hostMsg.accept,
  hostRawPub: E.b64Decode(hostMsg.host_raw_pub_b64),
  orgId: certMsg.org_id,
});

const [firstRes, replayRes] = await Promise.allSettled([
  cipher.decryptFrame(hostMsg.rust_frame),
  cipher.decryptFrame(hostMsg.rust_frame),
]);
if (firstRes.status !== "fulfilled" || replayRes.status !== "rejected") {
  throw new Error("expected concurrent duplicate decryptFrame to fulfill once and reject replay");
}
const ptFrame = firstRes.value;
const decryptedText = E.decoder.decode(ptFrame);

const ptHandoff = await E.decryptHandoffCore(hostMsg.handoff);
const decryptedHandoff = E.decoder.decode(ptHandoff);

const nodeFrame = await cipher.encryptFrame("pty_in", E.utf8("WEBCRYPTO_TO_RUST_REPLY_888"));
const claimSigB64 = await E.signPairClaim({
  keyPair: kp,
  pairId: "pair_interop_1",
  pairNonce: "nonce_interop_1",
  hostDeviceId: certMsg.host_device_id,
});

// Verify ServerHello replay onto consumed hs.state fails
let replayThrew = await E.completeHandshake({
  state: hs.state,
  accept: hostMsg.accept,
  hostRawPub: E.b64Decode(hostMsg.host_raw_pub_b64),
  orgId: certMsg.org_id,
}).then(() => false, () => true);
if (!replayThrew) throw new Error("expected ServerHello replay to fail");

process.stdout.write(JSON.stringify({
  decrypted_text: decryptedText,
  decrypted_handoff: decryptedHandoff,
  node_frame: nodeFrame,
  claim_sig_b64: claimSigB64,
}) + "\n");
rl.close();
process.exit(0);
"#;
    let combined = driver_js.replace("__AEGIS_ENGINE_JS__", app_html::WEBCRYPTO_E2EE_JS);
    std::fs::write(&script_path, combined).unwrap();

    let mut child = Command::new("node")
        .arg(&script_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("node binary must be available for WebCrypto interop verification");

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut stderr_pipe = child.stderr.take().unwrap();

    let mut read_line_json = |step: &str| -> Value {
        let mut s = String::new();
        let n = stdout.read_line(&mut s).expect("reading node stdout");
        if n == 0 {
            let mut err_buf = String::new();
            let _ = std::io::Read::read_to_string(&mut stderr_pipe, &mut err_buf);
            panic!("node exited before responding at step '{}'; stderr={}", step, err_buf);
        }
        serde_json::from_str(s.trim()).expect("parsing node JSON")
    };

    // 1. Identity & fingerprint match bit-for-bit
    let id_msg = read_line_json("identity");
    let node_raw_pub = B64.decode(id_msg["raw_pub_b64"].as_str().unwrap()).unwrap();
    assert_eq!(
        derive_device_id_from_sec1(&node_raw_pub).unwrap(),
        id_msg["device_id"].as_str().unwrap()
    );
    assert_eq!(
        fingerprint_from_sec1(&node_raw_pub).unwrap(),
        id_msg["fingerprint"].as_str().unwrap()
    );

    // 2. Issue Rust DeviceTrustCert & trigger Node initiateHandshake
    let host_key = DeviceIdentityKey::generate().unwrap();
    let org_id = "org_webcrypto";
    let session_id = "sess_webcrypto_1";
    let trust_cert =
        DeviceTrustCert::issue(&host_key, org_id, "mobile-browser", &node_raw_pub).unwrap();
    writeln!(
        stdin,
        "{}",
        json!({
            "trust_cert": trust_cert,
            "host_raw_pub_b64": host_key.public_key_b64(),
            "org_id": org_id,
            "session_id": session_id,
            "host_device_id": host_key.device_id(),
        })
    )
    .unwrap();
    stdin.flush().unwrap();

    let init_msg = read_line_json("initiateHandshake");
    let init: HandshakeInit = serde_json::from_value(init_msg["init"].clone()).unwrap();

    // 3. Rust host_accept_handshake + encrypt frame + encrypt handoff core
    let (accept, mut host_cipher) = host_accept_handshake(
        &host_key,
        &[],
        &[],
        &init,
        org_id,
        1,
        SessionAccessMode::Interact,
    )
    .unwrap();
    let rust_frame = host_cipher
        .encrypt_frame("pty_out", b"RUST_TO_WEBCRYPTO_SECRET_999")
        .unwrap();
    let sync_key_b64 = generate_sync_key_b64().unwrap();
    let sync_key = decode_sync_key_b64(&sync_key_b64).unwrap();
    let handoff_id = "hnd_wc_1";
    let (h_nonce, h_ct) = encrypt_handoff_core(
        &sync_key,
        org_id,
        session_id,
        handoff_id,
        b"OFFLINE_HANDOFF_PAYLOAD_777",
    )
    .unwrap();

    writeln!(
        stdin,
        "{}",
        json!({
            "accept": accept,
            "host_raw_pub_b64": host_key.public_key_b64(),
            "rust_frame": rust_frame,
            "handoff": {
                "syncKeyB64": sync_key_b64,
                "orgId": org_id,
                "sessionId": session_id,
                "handoffId": handoff_id,
                "nonceB64": h_nonce,
                "ctB64": h_ct,
            }
        })
    )
    .unwrap();
    stdin.flush().unwrap();

    // 4. Verify Node decrypted Rust payloads AND Rust decrypts Node's EncryptedFrame
    let final_msg = read_line_json("completeHandshake");
    drop(stdin);
    assert_eq!(
        final_msg["decrypted_text"].as_str().unwrap(),
        "RUST_TO_WEBCRYPTO_SECRET_999"
    );
    assert_eq!(
        final_msg["decrypted_handoff"].as_str().unwrap(),
        "OFFLINE_HANDOFF_PAYLOAD_777"
    );
    let node_frame: EncryptedFrame =
        serde_json::from_value(final_msg["node_frame"].clone()).unwrap();
    let decrypted_from_node = host_cipher.decrypt_frame(&node_frame).unwrap();
    assert_eq!(decrypted_from_node, b"WEBCRYPTO_TO_RUST_REPLY_888");

    let claim_sig = B64
        .decode(final_msg["claim_sig_b64"].as_str().unwrap())
        .unwrap();
    let claim_transcript = crypto::pair_claim_transcript(
        "pair_interop_1",
        "nonce_interop_1",
        &host_key.device_id(),
    );
    verify_p256_signature(&node_raw_pub, &claim_transcript, &claim_sig).unwrap();

    let status = child.wait().unwrap();
    assert!(status.success(), "node interop script failed cleanly");
}

#[tokio::test]
async fn test_leaf_device_cannot_self_promote_to_root_and_trust_cert_binds_is_root() {
    let dir = tempfile::tempdir().unwrap();
    let kernel = Arc::new(AegisRuntimeKernel::new(dir.path()).await.unwrap());
    let addr = start_test_daemon(kernel.clone(), dir.path().to_path_buf()).await;
    let op_tok = kernel.operator_token();

    kernel.paas.set_tenant_plan("root_guard_org", PlanTier::Pro).await.unwrap();
    let (_, key_resp) = http_req(
        "POST",
        addr,
        "/v1/tenants/keys",
        Some(&op_tok),
        Some(json!({ "org_id": "root_guard_org", "agent_id": "host", "role": "Host" })),
    )
    .await;
    let org_key = key_resp["api_key"].as_str().unwrap().to_string();

    // 1. Register bootstrap root
    let host_key = DeviceIdentityKey::generate().unwrap();
    let (st, reg_host) = http_req(
        "POST",
        addr,
        "/v1/devices/register",
        Some(&org_key),
        Some(json!({
            "name": "root-host",
            "platform": "macos",
            "pubkey_sec1_b64": host_key.public_key_b64(),
            "pop_sig_b64": register_pop_sig(&host_key, "root_guard_org"),
        })),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(reg_host["device"]["is_root"], true);

    // 2. Issue a standard leaf DeviceTrustCert (`is_root: false`)
    let leaf_key = DeviceIdentityKey::generate().unwrap();
    let mut leaf_cert = DeviceTrustCert::issue(
        &host_key,
        "root_guard_org",
        "laptop-leaf",
        &leaf_key.public_key_sec1(),
    )
    .unwrap();
    assert!(!leaf_cert.is_root);

    // Registering leaf with `is_root: true` in request body MUST be rejected!
    let (st, _) = http_req(
        "POST",
        addr,
        "/v1/devices/register",
        Some(&org_key),
        Some(json!({
            "name": "laptop-leaf",
            "platform": "macos",
            "pubkey_sec1_b64": leaf_key.public_key_b64(),
            "pop_sig_b64": register_pop_sig(&leaf_key, "root_guard_org"),
            "trust_cert": leaf_cert,
            "is_root": true,
        })),
    )
    .await;
    assert_eq!(st, 403);

    // Tampering `leaf_cert.is_root = true` breaks transcript signature and MUST be rejected!
    leaf_cert.is_root = true;
    assert!(leaf_cert.verify(&host_key.public_key_sec1(), "root_guard_org").is_err());
    let (st, _) = http_req(
        "POST",
        addr,
        "/v1/devices/register",
        Some(&org_key),
        Some(json!({
            "name": "laptop-leaf",
            "platform": "macos",
            "pubkey_sec1_b64": leaf_key.public_key_b64(),
            "pop_sig_b64": register_pop_sig(&leaf_key, "root_guard_org"),
            "trust_cert": leaf_cert,
            "is_root": true,
        })),
    )
    .await;
    assert_eq!(st, 400);

    // Restore `is_root: false` -> registers cleanly as non-root leaf
    leaf_cert.is_root = false;
    let (st, ok_leaf) = http_req(
        "POST",
        addr,
        "/v1/devices/register",
        Some(&org_key),
        Some(json!({
            "name": "laptop-leaf",
            "platform": "macos",
            "pubkey_sec1_b64": leaf_key.public_key_b64(),
            "pop_sig_b64": register_pop_sig(&leaf_key, "root_guard_org"),
            "trust_cert": leaf_cert,
        })),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(ok_leaf["device"]["is_root"], false);

    // Re-registering existing leaf with `is_root: true` MUST ALSO be rejected!
    let (st, _) = http_req(
        "POST",
        addr,
        "/v1/devices/register",
        Some(&org_key),
        Some(json!({
            "name": "laptop-leaf",
            "platform": "macos",
            "pubkey_sec1_b64": leaf_key.public_key_b64(),
            "pop_sig_b64": register_pop_sig(&leaf_key, "root_guard_org"),
            "trust_cert": leaf_cert,
            "is_root": true,
        })),
    )
    .await;
    assert_eq!(st, 403);

    // 3. Explicit root-signed cert via `issue_with_root(..., true)` CAN promote/register a secondary root
    let second_root_cert = DeviceTrustCert::issue_with_root(
        &host_key,
        "root_guard_org",
        "laptop-leaf",
        &leaf_key.public_key_sec1(),
        true,
    )
    .unwrap();
    let (st, promoted) = http_req(
        "POST",
        addr,
        "/v1/devices/register",
        Some(&org_key),
        Some(json!({
            "name": "laptop-leaf",
            "platform": "macos",
            "pubkey_sec1_b64": leaf_key.public_key_b64(),
            "pop_sig_b64": register_pop_sig(&leaf_key, "root_guard_org"),
            "trust_cert": second_root_cert,
            "is_root": true,
        })),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(promoted["device"]["is_root"], true);
}
