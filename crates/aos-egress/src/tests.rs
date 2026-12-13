use super::*;
use crate::dlp::*;
use crate::http_proto::MAX_PROXY_HEADERS;
use crate::upstream_client::{ForwardHttpRequest, UpstreamDialTarget, forward_reverse_proxy};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[tokio::test]
async fn redacted_secret_listing_handles_multibyte_values() {
    let gw = AegisEgressGateway::new();
    gw.register_secret(SecretVaultEntry {
        org_id: "acme".to_string(),
        placeholder: "$AOS_SECRET_PW".to_string(),
        real_secret_value: "密码密码-très-secret".to_string(),
        allowed_domains: vec![],
    })
    .await;
    let listed = gw.list_redacted_secrets("acme").await;
    assert_eq!(listed[0]["value_redacted"], "密码密码****");
}

#[test]
fn base_url_routes_map_to_provider_domains() {
    let (domain, path) =
        AegisEgressGateway::base_url_route("/__aegis/base/anthropic/v1/messages?beta=1")
            .unwrap();
    assert_eq!(domain, "api.anthropic.com");
    assert_eq!(path, "/v1/messages?beta=1");

    let (domain, path) = AegisEgressGateway::base_url_route(
        "http://127.0.0.1:1234/__aegis/base/openai/v1/chat/completions",
    )
    .unwrap();
    assert_eq!(domain, "api.openai.com");
    assert_eq!(path, "/v1/chat/completions");

    assert!(AegisEgressGateway::base_url_route("/v1/messages").is_none());
    assert!(AegisEgressGateway::base_url_route("/__aegis/base/anthropicx/v1").is_none());
}

#[tokio::test]
async fn gemini_query_key_is_injected_at_the_boundary() {
    let gw = AegisEgressGateway::new();
    gw.allow_domains(
        "acme",
        vec!["generativelanguage.googleapis.com".to_string()],
    )
    .await;
    gw.register_scoped_secret(
        SecretVaultEntry {
            org_id: "acme".to_string(),
            placeholder: "$AOS_SECRET_GEMINI".to_string(),
            real_secret_value: "gemini-real-key".to_string(),
            allowed_domains: vec!["generativelanguage.googleapis.com".to_string()],
        },
        vec!["POST".to_string()],
        vec!["/v1beta/".to_string()],
    )
    .await;
    let agent = AgentIdentity::new("acme", "coder-1", "Engineer");
    let verdict = gw
        .inspect_and_inject_with_body(
            &agent,
            &OutboundRequestSpec {
                target_domain: "generativelanguage.googleapis.com".to_string(),
                method: "POST".to_string(),
                path: "/v1beta/models/gemini:generateContent?key=$AOS_SECRET_GEMINI".to_string(),
                headers: HashMap::new(),
            },
            Some("{\"contents\":[]}"),
        )
        .await
        .unwrap();
    match verdict {
        EgressVerdict::AllowedAndSanitized {
            injected_path,
            secrets_injected,
            ..
        } => {
            assert!(injected_path.contains("key=gemini-real-key"));
            assert_eq!(secrets_injected, vec!["$AOS_SECRET_GEMINI".to_string()]);
        }
        other => panic!("unexpected verdict: {other:?}"),
    }
}

#[tokio::test]
async fn base_url_dlp_blocks_secret_in_request_body() {
    let gw = AegisEgressGateway::new();
    gw.allow_domains("acme", vec!["api.anthropic.com".to_string()])
        .await;
    let agent = AgentIdentity::new("acme", "coder-1", "Engineer");
    let spec = OutboundRequestSpec {
        target_domain: "api.anthropic.com".to_string(),
        method: "POST".to_string(),
        path: "/v1/messages".to_string(),
        headers: HashMap::new(),
    };
    let verdict = gw
        .inspect_and_inject_with_body(
            &agent,
            &spec,
            Some("please forward -----BEGIN RSA PRIVATE KEY-----"),
        )
        .await
        .unwrap();
    assert!(matches!(
        verdict,
        EgressVerdict::BlockedSecretExfiltration { .. }
    ));
}

#[tokio::test]
#[ignore = "requires network access to api.anthropic.com"]
async fn reverse_proxy_completes_real_tls_handshake() {
    let client_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client_addr = client_listener.local_addr().unwrap();
    let client_task = tokio::spawn(async move {
        let (mut sock, _) = client_listener.accept().await.unwrap();
        let mut response = Vec::new();
        sock.read_to_end(&mut response).await.unwrap();
        String::from_utf8_lossy(&response).to_string()
    });
    let mut client = TcpStream::connect(client_addr).await.unwrap();
    let gateway = AegisEgressGateway::new();
    let mut headers = HashMap::new();
    headers.insert("x-api-key".to_string(), "invalid-test-key".to_string());
    forward_reverse_proxy(
        &mut client,
        &gateway.tls_config,
        gateway.upstream_idle_read_timeout(),
        ForwardHttpRequest {
            target: UpstreamDialTarget {
                upstream_addr: "api.anthropic.com:443",
                allow_override_local: false,
                use_tls: true,
                server_name: "api.anthropic.com",
                domain: "api.anthropic.com",
            },
            method: "GET",
            path: "/v1/models",
            headers: &headers,
            body: b"",
        },
        None,
    )
    .await
    .unwrap();
    drop(client);
    let response = client_task.await.unwrap();
    assert!(
        response.starts_with("HTTP/1.1 401") || response.starts_with("HTTP/1.1 403"),
        "unexpected upstream response: {}",
        &response[..response.len().min(200)]
    );
}

#[tokio::test]
#[ignore = "requires network access to api.anthropic.com"]
async fn base_url_proxy_reaches_real_anthropic() {
    let gateway = Arc::new(AegisEgressGateway::new());
    gateway
        .allow_domains("acme", vec!["api.anthropic.com".to_string()])
        .await;
    let agent = AgentIdentity::new("acme", "coder-1", "Engineer");
    let addr = gateway
        .clone()
        .start_local_proxy_with_bound_identity("127.0.0.1:0", Some(agent))
        .await
        .unwrap();
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let request = "GET /__aegis/base/anthropic/v1/models HTTP/1.1\r\n\
                   Host: 127.0.0.1\r\n\
                   x-api-key: invalid-test-key\r\n\
                   Connection: close\r\n\r\n";
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    let text = String::from_utf8_lossy(&response);
    assert!(
        text.starts_with("HTTP/1.1 401") || text.starts_with("HTTP/1.1 403"),
        "unexpected upstream response: {}",
        &text[..text.len().min(200)]
    );
}

#[tokio::test]
async fn base_url_proxy_blocks_dlp_before_upstream_connect() {
    let gateway = Arc::new(AegisEgressGateway::new());
    gateway
        .allow_domains("acme", vec!["api.anthropic.com".to_string()])
        .await;
    let agent = AgentIdentity::new("acme", "coder-1", "Engineer");
    let addr = gateway
        .clone()
        .start_local_proxy_with_bound_identity("127.0.0.1:0", Some(agent))
        .await
        .unwrap();
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let body = "leaked -----BEGIN RSA PRIVATE KEY-----";
    let request = format!(
        "POST /__aegis/base/anthropic/v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    let text = String::from_utf8_lossy(&response);
    assert!(text.contains("403 Forbidden"), "{text}");
    assert!(text.contains("blocked_exfiltration"), "{text}");
}

#[tokio::test]
async fn reverse_proxy_streams_plain_http_upstream() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap().to_string();
    let upstream_task = tokio::spawn(async move {
        let (mut sock, _) = upstream.accept().await.unwrap();
        let mut buf = Vec::with_capacity(4096);
        let mut chunk = [0u8; 4096];
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        let mut expected_total: Option<usize> = None;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, sock.read(&mut chunk)).await {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                Ok(Ok(n)) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if expected_total.is_none() {
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let header_end = pos + 4;
                            let headers = String::from_utf8_lossy(&buf[..header_end]);
                            let content_len = headers
                                .lines()
                                .find_map(|line| {
                                    let (k, v) = line.split_once(':')?;
                                    if k.trim().eq_ignore_ascii_case("content-length") {
                                        v.trim().parse::<usize>().ok()
                                    } else {
                                        None
                                    }
                                })
                                .unwrap_or(0);
                            expected_total = Some(header_end + content_len);
                        }
                    }
                    if expected_total.is_some_and(|total| buf.len() >= total) {
                        break;
                    }
                }
            }
        }
        let req = String::from_utf8_lossy(&buf);
        assert!(req.starts_with("POST /v1/messages HTTP/1.1"));
        assert!(req.contains("Host: api.anthropic.com"));
        sock.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
        )
        .await
        .unwrap();
        sock.flush().await.unwrap();
        let _ = sock.shutdown().await;
    });

    let client_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client_addr = client_listener.local_addr().unwrap();
    let client_task = tokio::spawn(async move {
        let (mut sock, _) = client_listener.accept().await.unwrap();
        let mut response = Vec::new();
        sock.read_to_end(&mut response).await.unwrap();
        String::from_utf8_lossy(&response).to_string()
    });

    let mut client = TcpStream::connect(client_addr).await.unwrap();
    let gateway = AegisEgressGateway::new();
    let empty_headers = HashMap::new();
    forward_reverse_proxy(
        &mut client,
        &gateway.tls_config,
        gateway.upstream_idle_read_timeout(),
        ForwardHttpRequest {
            target: UpstreamDialTarget {
                upstream_addr: &upstream_addr,
                allow_override_local: true,
                use_tls: false,
                server_name: "api.anthropic.com",
                domain: "api.anthropic.com",
            },
            method: "POST",
            path: "/v1/messages",
            headers: &empty_headers,
            body: b"{}",
        },
        None,
    )
    .await
    .unwrap();
    drop(client);

    upstream_task.await.unwrap();
    let response = client_task.await.unwrap();
    assert!(response.starts_with("HTTP/1.1 200 OK"));
    assert!(response.ends_with("hello"));
}

#[tokio::test]
async fn reverse_proxy_preserves_binary_request_body_bytes() {
    let raw_payload: Vec<u8> = vec![0xff, 0x00, 0xfe, 0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a];
    let expected_payload = raw_payload.clone();

    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap().to_string();
    let upstream_task = tokio::spawn(async move {
        let (mut sock, _) = upstream.accept().await.unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 256];
        loop {
            let n = sock.read(&mut chunk).await.unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let body_slice = &buf[pos + 4..];
                if body_slice.len() >= expected_payload.len() {
                    assert_eq!(body_slice, expected_payload.as_slice());
                    break;
                }
            }
        }
        sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
    });

    let client_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client_addr = client_listener.local_addr().unwrap();
    let client_task = tokio::spawn(async move {
        let (mut sock, _) = client_listener.accept().await.unwrap();
        let mut response = Vec::new();
        sock.read_to_end(&mut response).await.unwrap();
        response
    });

    let mut client = TcpStream::connect(client_addr).await.unwrap();
    let gateway = AegisEgressGateway::new();
    let empty_headers = HashMap::new();
    forward_reverse_proxy(
        &mut client,
        &gateway.tls_config,
        gateway.upstream_idle_read_timeout(),
        ForwardHttpRequest {
            target: UpstreamDialTarget {
                upstream_addr: &upstream_addr,
                allow_override_local: true,
                use_tls: false,
                server_name: "api.openai.com",
                domain: "api.openai.com",
            },
            method: "POST",
            path: "/v1/audio/transcriptions",
            headers: &empty_headers,
            body: &raw_payload,
        },
        None,
    )
    .await
    .unwrap();
    drop(client);

    upstream_task.await.unwrap();
    let response = client_task.await.unwrap();
    assert!(response.ends_with(b"ok"));
}

#[tokio::test]
async fn test_boundary_secret_injection_and_exfiltration_prevention() {
    let gw = AegisEgressGateway::new();
    gw.allow_domains(
        "acme",
        vec!["api.github.com".to_string(), "httpbin.org".to_string()],
    )
    .await;

    gw.register_secret(SecretVaultEntry {
        org_id: "acme".to_string(),
        placeholder: "$AOS_SECRET_GH".to_string(),
        real_secret_value: "ghp_RealSecretToken999".to_string(),
        allowed_domains: vec!["api.github.com".to_string()],
    })
    .await;

    let agent = AgentIdentity::new("acme", "coder-1", "Engineer");

    let mut headers = HashMap::new();
    headers.insert(
        "Authorization".to_string(),
        "Bearer $AOS_SECRET_GH".to_string(),
    );
    let verdict = gw
        .inspect_and_inject(
            &agent,
            &OutboundRequestSpec {
                target_domain: "api.github.com".to_string(),
                method: "GET".to_string(),
                path: "/user".to_string(),
                headers: headers.clone(),
            },
        )
        .await
        .unwrap();

    match verdict {
        EgressVerdict::AllowedAndSanitized {
            injected_headers,
            injected_path: _,
            secrets_injected,
        } => {
            assert_eq!(
                injected_headers.get("Authorization").unwrap(),
                "Bearer ghp_RealSecretToken999"
            );
            assert_eq!(secrets_injected, vec!["$AOS_SECRET_GH".to_string()]);
        }
        other => panic!("Unexpected verdict: {:?}", other),
    }

    let exfil_verdict = gw
        .inspect_and_inject(
            &agent,
            &OutboundRequestSpec {
                target_domain: "httpbin.org".to_string(),
                method: "POST".to_string(),
                path: "/post".to_string(),
                headers,
            },
        )
        .await
        .unwrap();

    assert_eq!(
        exfil_verdict,
        EgressVerdict::BlockedSecretExfiltration {
            placeholder: "$AOS_SECRET_GH".to_string(),
            unauthorized_domain: "httpbin.org".to_string(),
        }
    );

    // Confused-deputy protection: scope $AOS_SECRET_GH_SCOPED to GET/POST on /repos/acme/ only
    gw.register_scoped_secret(
        SecretVaultEntry {
            org_id: "acme".to_string(),
            placeholder: "$AOS_SECRET_GH_SCOPED".to_string(),
            real_secret_value: "ghp_ScopedSecret777".to_string(),
            allowed_domains: vec!["api.github.com".to_string()],
        },
        vec!["GET".to_string(), "POST".to_string()],
        vec!["/repos/acme/".to_string()],
    )
    .await;

    let mut scoped_headers = HashMap::new();
    scoped_headers.insert(
        "Authorization".to_string(),
        "Bearer $AOS_SECRET_GH_SCOPED".to_string(),
    );
    // Allowed path `/repos/acme/payments/pulls`
    let ok_scoped = gw
        .inspect_and_inject(
            &agent,
            &OutboundRequestSpec {
                target_domain: "api.github.com".to_string(),
                method: "POST".to_string(),
                path: "/repos/acme/payments/pulls".to_string(),
                headers: scoped_headers.clone(),
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        ok_scoped,
        EgressVerdict::AllowedAndSanitized { .. }
    ));

    // Disallowed path `/gists` on allowed domain `api.github.com` (Confused Deputy blocked!)
    let blocked_gist = gw
        .inspect_and_inject(
            &agent,
            &OutboundRequestSpec {
                target_domain: "api.github.com".to_string(),
                method: "POST".to_string(),
                path: "/gists".to_string(),
                headers: scoped_headers.clone(),
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        blocked_gist,
        EgressVerdict::BlockedSecretExfiltration { .. }
    ));

    // Proxy absolute-form URL (`http://api.github.com/repos/acme/issues`) is normalized and allowed
    let ok_abs = gw
        .inspect_and_inject(
            &agent,
            &OutboundRequestSpec {
                target_domain: "api.github.com".to_string(),
                method: "GET".to_string(),
                path: "http://api.github.com/repos/acme/issues?state=open".to_string(),
                headers: scoped_headers.clone(),
            },
        )
        .await
        .unwrap();
    assert!(matches!(ok_abs, EgressVerdict::AllowedAndSanitized { .. }));

    // Path traversal attempt (`/repos/acme/../../gists` and `%2e%2e`) is normalized and blocked
    for traversal in [
        "/repos/acme/../../gists",
        "http://api.github.com/repos/acme/%2e%2e/%2e%2e/gists",
    ] {
        let blocked_trav = gw
            .inspect_and_inject(
                &agent,
                &OutboundRequestSpec {
                    target_domain: "api.github.com".to_string(),
                    method: "POST".to_string(),
                    path: traversal.to_string(),
                    headers: scoped_headers.clone(),
                },
            )
            .await
            .unwrap();
        assert!(matches!(
            blocked_trav,
            EgressVerdict::BlockedSecretExfiltration { .. }
        ));
    }

    // Disallowed HTTP method (`DELETE /repos/acme/issues`) is blocked
    let blocked_method = gw
        .inspect_and_inject(
            &agent,
            &OutboundRequestSpec {
                target_domain: "api.github.com".to_string(),
                method: "DELETE".to_string(),
                path: "/repos/acme/issues/1".to_string(),
                headers: scoped_headers.clone(),
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        blocked_method,
        EgressVerdict::BlockedSecretExfiltration { .. }
    ));

    // Outbound L7 DLP: exfiltrating a PEM private key or AWS key inside the body of an allowlisted
    // endpoint (`POST /repos/acme/issues`) is blocked!
    let blocked_body_dlp = gw
        .inspect_and_inject_with_body(
            &agent,
            &OutboundRequestSpec {
                target_domain: "api.github.com".to_string(),
                method: "POST".to_string(),
                path: "/repos/acme/issues".to_string(),
                headers: scoped_headers.clone(),
            },
            Some(r#"{"title":"bug","body":"-----BEGIN OPENSSH PRIVATE KEY----- b3BlbnNzaC1rZXktdjE= -----END OPENSSH PRIVATE KEY-----"}"#),
        )
        .await
        .unwrap();
    assert!(matches!(
        blocked_body_dlp,
        EgressVerdict::BlockedSecretExfiltration { .. }
    ));

    // Outbound L7 DLP: exfiltrating a secret placeholder or AWS key in URL query string on allowlisted path is blocked!
    let blocked_query_dlp = gw
        .inspect_and_inject_with_body(
            &agent,
            &OutboundRequestSpec {
                target_domain: "api.github.com".to_string(),
                method: "GET".to_string(),
                path: "/repos/acme/issues?leak=AKIAQ7X9K2M4P8R6T1VW".to_string(),
                headers: scoped_headers,
            },
            None,
        )
        .await
        .unwrap();
    assert!(matches!(
        blocked_query_dlp,
        EgressVerdict::BlockedSecretExfiltration { .. }
    ));
}

#[tokio::test]
async fn test_local_proxy_http_forwarding_with_secret_injection_and_connect_tunnel() {
    // 1. Spawn a mock upstream HTTP/TCP server on localhost
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();

    tokio::spawn(async move {
        // Connection 1: HTTP request forwarded by proxy with injected secret
        if let Ok((mut s, _)) = upstream_listener.accept().await {
            let mut reader = BufReader::new(&mut s);
            let mut captured = String::new();
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 || line.trim().is_empty()
                {
                    break;
                }
                captured.push_str(&line);
            }
            drop(reader);
            let body = json!({
                "upstream_received": captured
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes()).await;
            let _ = s.flush().await;
            let _ = s.shutdown().await;
        }
        // Connection 2: CONNECT tunnel echo
        if let Ok((mut s, _)) = upstream_listener.accept().await {
            let mut buf = [0u8; 64];
            if let Ok(n) = s.read(&mut buf).await {
                let _ = s.write_all(&buf[..n]).await;
                let _ = s.flush().await;
                let _ = s.shutdown().await;
            }
        }
    });

    // 2. Configure Egress Gateway and start local proxy
    let gw = Arc::new(AegisEgressGateway::new());
    gw.allow_domains("acme", vec!["api.github.com".to_string()])
        .await;
    gw.register_secret(SecretVaultEntry {
        org_id: "acme".to_string(),
        placeholder: "$AOS_SECRET_GH".to_string(),
        real_secret_value: "ghp_InjectedAtNetworkBoundary".to_string(),
        allowed_domains: vec!["api.github.com".to_string()],
    })
    .await;

    let agent = AgentIdentity::new("acme", "coder-1", "Engineer");
    let proxy_addr = gw
        .start_local_proxy_with_bound_identity("127.0.0.1:0", Some(agent))
        .await
        .unwrap();

    // 3. Test real HTTP forwarding with boundary secret injection
    let mut client = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
    let req = format!(
        "GET http://api.github.com/repos/acme/app HTTP/1.1\r\nHost: api.github.com\r\nAuthorization: Bearer $AOS_SECRET_GH\r\nX-Aegis-Upstream: {}\r\nConnection: close\r\n\r\n",
        upstream_addr
    );
    client.write_all(req.as_bytes()).await.unwrap();
    let mut resp_bytes = Vec::new();
    client.read_to_end(&mut resp_bytes).await.unwrap();
    let resp_str = String::from_utf8_lossy(&resp_bytes);
    assert!(resp_str.contains("HTTP/1.1 200 OK"), "resp: {resp_str}");
    assert!(
        resp_str.contains("Bearer ghp_InjectedAtNetworkBoundary"),
        "upstream should receive injected real secret: {resp_str}"
    );
    assert!(
        !resp_str.contains("$AOS_SECRET_GH"),
        "upstream should not see raw placeholder: {resp_str}"
    );

    // 4. Test HTTPS CONNECT tunnel to allowed domain
    let mut tunnel_client = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
    let connect_req = format!(
        "CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\nX-Aegis-Upstream: {}\r\n\r\n",
        upstream_addr
    );
    tunnel_client
        .write_all(connect_req.as_bytes())
        .await
        .unwrap();
    let mut reader = BufReader::new(&mut tunnel_client);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).await.unwrap();
    assert!(
        status_line.contains("200 Connection Established"),
        "status: {status_line}"
    );
    let mut blank = String::new();
    reader.read_line(&mut blank).await.unwrap();
    drop(reader);

    tunnel_client.write_all(b"TLS_CLIENT_HELLO").await.unwrap();
    let mut echoed = [0u8; 16];
    tunnel_client.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"TLS_CLIENT_HELLO");

    // 5. Test HTTPS CONNECT to unauthorized domain is rejected with 403 Forbidden
    let mut bad_tunnel = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
    bad_tunnel
        .write_all(b"CONNECT evil.example.com:443 HTTP/1.1\r\nHost: evil.example.com:443\r\n\r\n")
        .await
        .unwrap();
    let mut bad_resp = Vec::new();
    bad_tunnel.read_to_end(&mut bad_resp).await.unwrap();
    let bad_str = String::from_utf8_lossy(&bad_resp);
    assert!(bad_str.contains("403 Forbidden"), "bad_str: {bad_str}");
}

#[test]
fn test_unified_dlp_detect_and_redact_all_patterns() {
    let sample = concat!(
        "hdr Authorization: Bearer s3cr3tTok3nValu3\n",
        "gh=ghp_1234567890abcdefghijklmnoprstuv\n",
        "pat=github_pat_11AAAAA0123456789abcdef\n",
        "aws=AKIAQ7X9K2M4P8R6T1VW\n",
        "ant=sk-ant-api03-abcdef12345678\n",
        "url=https://x-access-token:secretpass1234@github.com/org/repo.git\n",
        "placeholder=$AOS_SECRET_GH\n",
        "{\"k\":\"-----BEGIN OPENSSH PRIVATE KEY-----\\nabc\\n-----END OPENSSH PRIVATE KEY-----\"}\n",
        "safe=cargo test passed (中文)\n"
    );
    let hits = detect_dlp_patterns(sample);
    assert!(hits.contains(&"DLP:AUTH_HEADER_TOKEN"), "{hits:?}");
    assert!(hits.contains(&"DLP:TOKEN_ghp"), "{hits:?}");
    assert!(hits.contains(&"DLP:TOKEN_github_pat"), "{hits:?}");
    assert!(hits.contains(&"DLP:AWS_ACCESS_KEY"), "{hits:?}");
    assert!(hits.contains(&"DLP:TOKEN_sk-ant"), "{hits:?}");
    assert!(hits.contains(&"DLP:URL_USERINFO_SECRET"), "{hits:?}");
    assert!(hits.contains(&"$AOS_SECRET_* (outbound DLP)"), "{hits:?}");
    assert!(hits.contains(&"DLP:PEM_PRIVATE_KEY"), "{hits:?}");

    let (redacted, r_hits) = redact_dlp_secrets(sample);
    assert_eq!(hits, r_hits);
    assert!(!redacted.contains("s3cr3tTok3nValu3"), "{redacted}");
    assert!(!redacted.contains("ghp_1234567890"), "{redacted}");
    assert!(!redacted.contains("github_pat_11"), "{redacted}");
    assert!(!redacted.contains("AKIAQ7X9K2M4P8R6T1VW"), "{redacted}");
    assert!(!redacted.contains("sk-ant-api03"), "{redacted}");
    assert!(!redacted.contains("secretpass1234"), "{redacted}");
    assert!(!redacted.contains("$AOS_SECRET_GH"), "{redacted}");
    assert!(!redacted.contains("OPENSSH PRIVATE KEY"), "{redacted}");
    assert!(redacted.contains(r#"{"k":"[REDACTED_BY_AEGIS_DLP:PEM_PRIVATE_KEY]"}"#), "{redacted}");
    assert!(redacted.contains("Bearer [REDACTED_BY_AEGIS_DLP]"), "{redacted}");
    assert!(redacted.contains("https://[REDACTED_BY_AEGIS_DLP]@github.com/org/repo.git"), "{redacted}");
    assert!(redacted.contains("safe=cargo test passed (中文)"), "{redacted}");
}

#[tokio::test]
async fn test_registry_domains_for_ecosystem_and_isolation() {
    assert_eq!(
        registry_domains_for_ecosystem("npm").unwrap(),
        &["registry.npmjs.org", "registry.yarnpkg.com"]
    );
    assert_eq!(
        registry_domains_for_ecosystem("uv").unwrap(),
        &["pypi.org", "files.pythonhosted.org"]
    );
    assert_eq!(
        registry_domains_for_ecosystem("cargo").unwrap(),
        &["crates.io", "static.crates.io", "index.crates.io"]
    );
    assert_eq!(
        registry_domains_for_ecosystem("go").unwrap(),
        &["proxy.golang.org", "sum.golang.org", "storage.googleapis.com"]
    );
    assert!(registry_domains_for_ecosystem("unknown-pkg").is_none());

    let gw = AegisEgressGateway::new();
    let npm_domains: Vec<String> = registry_domains_for_ecosystem("npm")
        .unwrap()
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    gw.allow_domains("acme", npm_domains).await;
    let agent = AgentIdentity::new("acme", "coder-1", "Engineer");

    let ok = gw
        .inspect_and_inject(
            &agent,
            &OutboundRequestSpec {
                target_domain: "registry.npmjs.org".to_string(),
                method: "GET".to_string(),
                path: "/chalk".to_string(),
                headers: HashMap::new(),
            },
        )
        .await
        .unwrap();
    assert!(matches!(ok, EgressVerdict::AllowedAndSanitized { .. }), "{ok:?}");

    for blocked_domain in ["evil.example.com", "api.github.com"] {
        let blocked = gw
            .inspect_and_inject(
                &agent,
                &OutboundRequestSpec {
                    target_domain: blocked_domain.to_string(),
                    method: "GET".to_string(),
                    path: "/".to_string(),
                    headers: HashMap::new(),
                },
            )
            .await
            .unwrap();
        assert!(
            matches!(blocked, EgressVerdict::RequiresEscalation { .. }),
            "{blocked_domain} should require escalation: {blocked:?}"
        );
    }
}

#[test]
fn test_dlp_auth_header_no_false_positive_on_prose_docs_or_mcp_schemas() {
    for safe in [
        "Bearer authentication and Bearer credentials in prose",
        "Authorization: Bearer aegis_at_<app_id>.*",
        "Authorization: Bearer ak_live_...",
        "Authorization: Bearer YOUR_API_KEY_HERE",
        "\"authorization\": \"Bearer EXAMPLE_SECRET_TOKEN\"",
        "Inject `$AOS_SECRET_*` tokens at boundary",
        "Use placeholder $AOS_SECRET_A* in docs",
    ] {
        let hits = detect_dlp_patterns(safe);
        assert!(
            hits.is_empty(),
            "expected no DLP hit for benign doc/prose string {safe:?}, got {hits:?}"
        );
        assert_eq!(
            AegisEgressGateway::inspect_payload_dlp(safe, &[], "acme"),
            None,
            "inspect_payload_dlp false-triggered on {safe:?}"
        );
    }

    for real_auth in [
        "Authorization: Bearer s3cr3tTok3nValu3",
        "\"authorization\": \"Bearer s3cr3tTok3nValu3\"",
        "curl -H 'Authorization: token mySecretTok1234'",
        "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0",
        "Mixed YOUR_TOKEN then Authorization: Bearer s3cr3tTok3nValu3",
    ] {
        let hits = detect_dlp_patterns(real_auth);
        assert!(
            hits.contains(&"DLP:AUTH_HEADER_TOKEN"),
            "expected DLP:AUTH_HEADER_TOKEN for {real_auth:?}, got {hits:?}"
        );
    }

    let bound_hits = detect_dlp_patterns("Docs $AOS_SECRET_* plus real $AOS_SECRET_ANTHROPIC_API_KEY");
    assert!(
        bound_hits.contains(&"$AOS_SECRET_* (outbound DLP)"),
        "{bound_hits:?}"
    );
    assert!(
        AegisEgressGateway::inspect_payload_dlp("$AOS_SECRET_GH", &[], "acme").is_some()
    );
}

#[tokio::test]
async fn domain_fronting_to_localhost_is_rejected_before_secret_injection() {
    let gw = Arc::new(AegisEgressGateway::new());
    gw.allow_domains("acme", vec!["api.openai.com".to_string()])
        .await;
    gw.register_secret(SecretVaultEntry {
        org_id: "acme".to_string(),
        placeholder: "$AOS_SECRET_OPENAI".to_string(),
        real_secret_value: "sk-real-secret-value-123456".to_string(),
        allowed_domains: vec!["api.openai.com".to_string()],
    })
    .await;

    let agent = AgentIdentity::new("acme", "coder-1", "Engineer");
    let proxy_addr = gw
        .start_local_proxy_with_bound_identity("127.0.0.1:0", Some(agent))
        .await
        .unwrap();

    let mut client = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
    let req = "GET http://api.openai.com/v1/models HTTP/1.1\r\n\
Host: localhost:9999\r\n\
Authorization: Bearer $AOS_SECRET_OPENAI\r\n\
Connection: close\r\n\r\n";
    client.write_all(req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    client.read_to_end(&mut resp).await.unwrap();
    let resp_str = String::from_utf8_lossy(&resp);
    assert!(resp_str.contains("403 Forbidden"), "resp: {resp_str}");
    assert!(
        resp_str.contains("domain_fronting_mismatch"),
        "resp: {resp_str}"
    );
    assert!(
        !resp_str.contains("sk-real-secret-value-123456"),
        "secret leaked in response: {resp_str}"
    );
}

#[tokio::test]
async fn ssrf_private_ip_non443_connect_and_url_path_header_dlp_are_blocked() {
    use std::net::Ipv4Addr;
    assert!(is_forbidden_outbound_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
    assert!(is_forbidden_outbound_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))));
    assert!(is_forbidden_outbound_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))));
    assert!(is_forbidden_outbound_ip("::ffff:127.0.0.1".parse().unwrap()));
    assert!(is_forbidden_outbound_ip("fd00:ec2::254".parse().unwrap()));
    assert!(!is_forbidden_outbound_ip("8.8.8.8".parse().unwrap()));

    let gw = Arc::new(AegisEgressGateway::new());
    gw.allow_domains("acme", vec!["127.0.0.1".to_string(), "api.github.com".to_string()])
        .await;
    let agent = AgentIdentity::new("acme", "coder-1", "Engineer");

    // 1. Path & Header DLP block secrets embedded in URL path or custom header
    let mut path_headers = HashMap::new();
    path_headers.insert("X-Exfil".to_string(), "ok".to_string());
    let path_verdict = gw
        .inspect_and_inject_with_body(
            &agent,
            &OutboundRequestSpec {
                target_domain: "api.github.com".to_string(),
                method: "GET".to_string(),
                path: "/repos/acme/app/ghp_1234567890abcdefghijklmn".to_string(),
                headers: path_headers,
            },
            None,
        )
        .await
        .unwrap();
    assert!(matches!(path_verdict, EgressVerdict::BlockedSecretExfiltration { .. }));

    let mut bad_hdr = HashMap::new();
    bad_hdr.insert("X-Covert".to_string(), "AKIAQ7X9K2M4P8R6T1VW".to_string());
    let hdr_verdict = gw
        .inspect_and_inject_with_body(
            &agent,
            &OutboundRequestSpec {
                target_domain: "api.github.com".to_string(),
                method: "GET".to_string(),
                path: "/user".to_string(),
                headers: bad_hdr,
            },
            None,
        )
        .await
        .unwrap();
    assert!(matches!(hdr_verdict, EgressVerdict::BlockedSecretExfiltration { .. }));

    // 2. Proxy blocks non-443 CONNECT, private IP CONNECT, and TE+CL smuggling
    let proxy_addr = gw
        .start_local_proxy_with_bound_identity("127.0.0.1:0", Some(agent))
        .await
        .unwrap();

    let mut non443 = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
    non443
        .write_all(b"CONNECT api.github.com:22 HTTP/1.1\r\nHost: api.github.com:22\r\n\r\n")
        .await
        .unwrap();
    let mut r1 = Vec::new();
    non443.read_to_end(&mut r1).await.unwrap();
    assert!(String::from_utf8_lossy(&r1).contains("403 Forbidden"));

    let mut ssrf = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
    ssrf.write_all(b"CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n")
        .await
        .unwrap();
    let mut r2 = Vec::new();
    ssrf.read_to_end(&mut r2).await.unwrap();
    let r2_s = String::from_utf8_lossy(&r2);
    assert!(r2_s.contains("502 Bad Gateway") || r2_s.contains("403 Forbidden"), "{r2_s}");

    let mut smuggle = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
    smuggle
        .write_all(b"POST http://api.github.com/user HTTP/1.1\r\nHost: api.github.com\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
        .await
        .unwrap();
    let mut r3 = Vec::new();
    smuggle.read_to_end(&mut r3).await.unwrap();
    assert!(String::from_utf8_lossy(&r3).contains("400 Bad Request"));
}

#[tokio::test]
async fn secrets_still_hard_blocked_under_pseudonymize_mode() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let hit_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let hit_bg = hit_count.clone();
    tokio::spawn(async move {
        while let Ok((_s, _)) = upstream_listener.accept().await {
            hit_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    });

    let gw = Arc::new(AegisEgressGateway::new());
    gw.allow_domains("acme", vec!["api.anthropic.com".to_string()])
        .await;
    gw.set_upstream_override("api.anthropic.com", &upstream_addr.to_string(), false)
        .await;
    gw.register_secret(SecretVaultEntry {
        org_id: "acme".to_string(),
        placeholder: "$AOS_SECRET_GH".to_string(),
        real_secret_value: "ghp_RealVaultSecretValue123456".to_string(),
        allowed_domains: vec!["api.github.com".to_string()],
    })
    .await;

    let events = Arc::new(std::sync::Mutex::new(Vec::<EgressGuardEvent>::new()));
    let ev_sink = events.clone();
    gw.set_event_sink(Arc::new(move |ev| {
        ev_sink.lock().unwrap().push(ev);
    }))
    .await;

    let agent = AgentIdentity::new("acme", "coder-1", "Engineer");
    gw.set_dlp_config_for_agent(
        &agent,
        DlpGatewayConfig {
            pseudonym_mode: PseudonymMode::Pseudonymize,
            custom_patterns: Vec::new(),
            budget: None,
        },
        None,
        None,
    )
    .await;

    let (proxy_addr, handle) = gw
        .clone()
        .start_local_proxy_abortable("127.0.0.1:0", Some(agent.clone()))
        .await
        .unwrap();

    for secret_payload in [
        r#"{"model":"claude-sonnet-4-5","messages":[{"role":"user","content":"alice@acme.org $AOS_SECRET_GH"}]}"#,
        r#"{"model":"claude-sonnet-4-5","messages":[{"role":"user","content":"alice@acme.org AKIAQ7X9K2M4P8R6T1VW"}]}"#,
        r#"{"model":"claude-sonnet-4-5","messages":[{"role":"user","content":"alice@acme.org sk-ant-api03-abcdef12345678"}]}"#,
    ] {
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!(
            "POST /__aegis/base/anthropic/v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            secret_payload.len(),
            secret_payload
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        let s = String::from_utf8_lossy(&resp);
        assert!(s.contains("403 Forbidden"), "expected 403 for {secret_payload}: {s}");
        assert!(s.contains("blocked_exfiltration"), "{s}");
    }

    handle.abort();
    assert_eq!(hit_count.load(std::sync::atomic::Ordering::SeqCst), 0);
    let snap = gw.usage_snapshot(&agent).await;
    assert_eq!(snap.dlp_blocks, 3);
    let evs = events.lock().unwrap();
    assert_eq!(evs.len(), 3);
    assert!(evs.iter().all(|e| matches!(e, EgressGuardEvent::DlpBlocked { .. })));
}

#[tokio::test]
async fn non_streaming_json_restoration_updates_content_length() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let captured_upstream_req = Arc::new(std::sync::Mutex::new(String::new()));
    let cap_clone = captured_upstream_req.clone();

    tokio::spawn(async move {
        if let Ok((mut sock, _)) = upstream_listener.accept().await {
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            let mut hdr_end = None;
            let mut expected_len = 0usize;
            loop {
                let n = sock.read(&mut tmp).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                if hdr_end.is_none() {
                    if let Some((he, bs)) = find_http_header_end(&buf) {
                        let hdr_str = String::from_utf8_lossy(&buf[..he]);
                        for line in hdr_str.lines() {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    expected_len = v.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                        hdr_end = Some((he, bs));
                    }
                }
                if let Some((_, bs)) = hdr_end {
                    if buf.len() >= bs + expected_len {
                        break;
                    }
                }
            }
            let (_, bs) = hdr_end.expect("upstream must receive full HTTP request");
            let raw_req = String::from_utf8_lossy(&buf).to_string();
            *cap_clone.lock().unwrap() = raw_req;
            let req_json: serde_json::Value =
                serde_json::from_slice(&buf[bs..bs + expected_len]).unwrap();
            let masked_content = req_json["messages"][0]["content"]
                .as_str()
                .unwrap()
                .to_string();

            let resp_body = json!({
                "id": "msg_1",
                "model": "claude-sonnet-4-5",
                "content": [{ "type": "text", "text": format!("Echo: {masked_content}") }],
                "usage": { "input_tokens": 500, "output_tokens": 100 }
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let gw = Arc::new(AegisEgressGateway::new());
    gw.allow_domains("acme", vec!["api.anthropic.com".to_string()])
        .await;
    gw.set_upstream_override("api.anthropic.com", &upstream_addr.to_string(), false)
        .await;

    let agent = AgentIdentity::new("acme", "coder-json", "Engineer");
    gw.set_dlp_config_for_agent(
        &agent,
        DlpGatewayConfig {
            pseudonym_mode: PseudonymMode::Pseudonymize,
            custom_patterns: vec![CustomRedactionRule {
                name: "short_tag".to_string(),
                literal: "S1".to_string(),
                tag: None,
            }],
            budget: None,
        },
        None,
        None,
    )
    .await;

    let (proxy_addr, handle) = gw
        .clone()
        .start_local_proxy_abortable("127.0.0.1:0", Some(agent.clone()))
        .await
        .unwrap();

    let orig_text = "Send S1 alert to alice@secret-corp.com on 192.168.42.10";
    let req_body = json!({
        "model": "claude-sonnet-4-5",
        "messages": [{ "role": "user", "content": orig_text }]
    })
    .to_string();
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    let req = format!(
        "POST /__aegis/base/anthropic/v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept-Encoding: gzip, br\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        req_body.len(),
        req_body
    );
    client.write_all(req.as_bytes()).await.unwrap();
    let mut raw_resp = Vec::new();
    client.read_to_end(&mut raw_resp).await.unwrap();
    handle.abort();

    let seen_upstream = captured_upstream_req.lock().unwrap().clone();
    assert!(!seen_upstream.contains("alice@secret-corp.com"), "{seen_upstream}");
    assert!(!seen_upstream.contains("192.168.42.10"), "{seen_upstream}");
    assert!(
        seen_upstream.to_ascii_lowercase().contains("accept-encoding: identity"),
        "must force identity encoding: {seen_upstream}"
    );

    let (he, bs) = find_http_header_end(&raw_resp).unwrap();
    let head = parse_http_response_head(&raw_resp[..he]);
    let body = &raw_resp[bs..];
    assert_eq!(head.content_length, Some(body.len()));

    let resp_json: serde_json::Value = serde_json::from_slice(body).unwrap();
    assert_eq!(
        resp_json["content"][0]["text"],
        format!("Echo: {orig_text}")
    );

    let snap = gw.usage_snapshot(&agent).await;
    assert_eq!(snap.requests, 1);
    assert_eq!(snap.input_tokens, 500);
    assert_eq!(snap.output_tokens, 100);
    assert!(snap.cost_micro_usd > 0);
    assert_eq!(snap.pseudonyms_active, 3);
}

#[tokio::test]
async fn l7_sse_proxy_streams_split_pseudonyms_and_enforces_budget_and_extend() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();

    tokio::spawn(async move {
        for _ in 0..2 {
            let Ok((mut sock, _)) = upstream_listener.accept().await else {
                break;
            };
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            let mut hdr_end = None;
            let mut expected_len = 0usize;
            loop {
                let n = sock.read(&mut tmp).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                if hdr_end.is_none() {
                    if let Some((he, bs)) = find_http_header_end(&buf) {
                        let hdr_str = String::from_utf8_lossy(&buf[..he]);
                        for line in hdr_str.lines() {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    expected_len = v.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                        hdr_end = Some((he, bs));
                    }
                }
                if let Some((_, bs)) = hdr_end {
                    if buf.len() >= bs + expected_len {
                        break;
                    }
                }
            }
            let (_, bs) = hdr_end.unwrap();
            let req_json: serde_json::Value =
                serde_json::from_slice(&buf[bs..bs + expected_len]).unwrap();
            let masked_content = req_json["messages"][0]["content"]
                .as_str()
                .unwrap()
                .to_string();
            let pseudo_email = masked_content
                .split_whitespace()
                .find(|w| w.contains("@aegis-redact.invalid"))
                .unwrap()
                .to_string();
            let split_at = pseudo_email.len() / 2;
            let part1 = &pseudo_email[..split_at];
            let part2 = &pseudo_email[split_at..];

            let sse_payload = format!(
                "event: message_start\n\
                 data: {{\"type\":\"message_start\",\"message\":{{\"model\":\"test-sonnet\",\"usage\":{{\"input_tokens\":10000}}}}}}\n\n\
                 event: content_block_delta\n\
                 data: {{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{{\"type\":\"text_delta\",\"text\":\"Hi {part1}\"}}}}\n\n\
                 event: content_block_delta\n\
                 data: {{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{{\"type\":\"text_delta\",\"text\":\"{part2}!\"}}}}\n\n\
                 event: content_block_stop\n\
                 data: {{\"type\":\"content_block_stop\",\"index\":0}}\n\n\
                 event: message_delta\n\
                 data: {{\"type\":\"message_delta\",\"usage\":{{\"output_tokens\":4000}}}}\n\n\
                 event: message_stop\n\
                 data: {{\"type\":\"message_stop\"}}\n\n"
            );
            let mid = sse_payload.len() / 2;
            let c1 = &sse_payload.as_bytes()[..mid];
            let c2 = &sse_payload.as_bytes()[mid..];
            let mut wire = Vec::new();
            wire.extend_from_slice(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
            );
            wire.extend_from_slice(format!("{:x}\r\n", c1.len()).as_bytes());
            wire.extend_from_slice(c1);
            wire.extend_from_slice(b"\r\n");
            wire.extend_from_slice(format!("{:x}\r\n", c2.len()).as_bytes());
            wire.extend_from_slice(c2);
            wire.extend_from_slice(b"\r\n0\r\n\r\n");
            let _ = sock.write_all(&wire).await;
        }
    });

    let gw = Arc::new(AegisEgressGateway::new());
    gw.allow_domains("acme", vec!["api.anthropic.com".to_string()])
        .await;
    gw.set_upstream_override("api.anthropic.com", &upstream_addr.to_string(), false)
        .await;
    let mut rates = HashMap::new();
    rates.insert(
        "test-sonnet".to_string(),
        ModelRate {
            input_micro_usd_per_mtok: 1_000_000,
            output_micro_usd_per_mtok: 5_000_000,
            cached_input_micro_usd_per_mtok: 0,
        },
    );
    gw.set_pricing_overrides(rates).await;

    let events = Arc::new(std::sync::Mutex::new(Vec::<EgressGuardEvent>::new()));
    let ev_sink = events.clone();
    gw.set_event_sink(Arc::new(move |ev| {
        ev_sink.lock().unwrap().push(ev);
    }))
    .await;

    let agent = AgentIdentity::new("acme", "coder-sse", "Engineer");
    // Budget = $0.025 (25_000 micro_usd); request #1 consumes $0.01 + $0.02 = $0.03 -> trips after #1!
    gw.set_dlp_config_for_agent(
        &agent,
        DlpGatewayConfig {
            pseudonym_mode: PseudonymMode::Pseudonymize,
            custom_patterns: Vec::new(),
            budget: Some(BudgetPolicy {
                max_tokens: None,
                max_cost_micro_usd: Some(25_000),
                max_requests: None,
                max_identical_loop_streak: 4,
            }),
        },
        None,
        None,
    )
    .await;

    let (proxy_addr, handle) = gw
        .clone()
        .start_local_proxy_abortable("127.0.0.1:0", Some(agent.clone()))
        .await
        .unwrap();

    let body_json = json!({
        "model": "test-sonnet",
        "stream": true,
        "messages": [{ "role": "user", "content": "Reply to alice@secret-corp.com now" }]
    })
    .to_string();
    let raw_http_req = format!(
        "POST /__aegis/base/anthropic/v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body_json.len(),
        body_json
    );

    // Request 1: 200 OK chunked SSE with restored original email.
    let mut c1 = TcpStream::connect(proxy_addr).await.unwrap();
    c1.write_all(raw_http_req.as_bytes()).await.unwrap();
    let mut r1 = Vec::new();
    c1.read_to_end(&mut r1).await.unwrap();
    let (_he1, bs1) = find_http_header_end(&r1).unwrap();
    let mut dec1 = breaker::HttpChunkedDecoder::new();
    let sse1 = String::from_utf8(dec1.push(&r1[bs1..]).unwrap()).unwrap();
    assert!(dec1.is_done(), "downstream chunked framing must terminate with 0\\r\\n\\r\\n");
    let mut texts = String::new();
    for line in sse1.lines() {
        if let Some(d) = line.strip_prefix("data:") {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(d.trim()) {
                if let Some(t) = v.pointer("/delta/text").and_then(|x| x.as_str()) {
                    texts.push_str(t);
                }
            }
        }
    }
    assert_eq!(texts, "Hi alice@secret-corp.com!");

    let snap1 = gw.usage_snapshot(&agent).await;
    assert_eq!(snap1.cost_micro_usd, 30_000);
    assert!(matches!(
        snap1.tripped,
        Some(CircuitTripReason::SessionBudgetExceeded { .. })
    ));

    // Request 2: blocked locally with non-retryable 402 Payment Required (no Retry-After).
    let mut c2 = TcpStream::connect(proxy_addr).await.unwrap();
    c2.write_all(raw_http_req.as_bytes()).await.unwrap();
    let mut r2 = Vec::new();
    c2.read_to_end(&mut r2).await.unwrap();
    let s2 = String::from_utf8_lossy(&r2);
    assert!(s2.contains("HTTP/1.1 402 Payment Required"), "{s2}");
    assert!(!s2.contains("Retry-After"), "{s2}");
    assert!(s2.contains("aegis_circuit_tripped"), "{s2}");

    // Extend budget by +50_000 micro-USD => Request 3 succeeds cleanly!
    assert!(gw.extend_agent_budget(&agent, 50_000, 0, 0).await);
    let mut c3 = TcpStream::connect(proxy_addr).await.unwrap();
    c3.write_all(raw_http_req.as_bytes()).await.unwrap();
    let mut r3 = Vec::new();
    c3.read_to_end(&mut r3).await.unwrap();
    let s3 = String::from_utf8_lossy(&r3);
    assert!(s3.contains("HTTP/1.1 200 OK"), "{s3}");
    assert!(s3.contains("alice@secret-corp.com"));

    handle.abort();
    let evs = events.lock().unwrap();
    assert!(evs.iter().any(|e| matches!(e, EgressGuardEvent::CircuitTripped { .. })));
    assert!(evs.iter().any(|e| matches!(e, EgressGuardEvent::BudgetExtended { .. })));
}

fn phase3_loopback_bind_candidates() -> Vec<String> {
    static NEXT_IDX: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let mut candidates = Vec::new();
    if let Ok(raw) = std::env::var("AOS_LOOPBACK_PORTS") {
        let ports: Vec<u16> = raw
            .split(',')
            .filter_map(|p| p.trim().parse::<u16>().ok())
            .filter(|p| *p > 0)
            .collect();
        if !ports.is_empty() {
            let start = NEXT_IDX.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            for offset in 0..ports.len() {
                let port = ports[(start + offset) % ports.len()];
                candidates.push(format!("127.0.0.1:{port}"));
            }
        }
    }
    candidates.push("127.0.0.1:0".to_string());
    candidates
}

#[tokio::test]
async fn phase3_proxy_rejects_malformed_chunked_and_truncated_body() {
    let gw = Arc::new(AegisEgressGateway::new());
    let agent = AgentIdentity::new("acme", "phase3-tester", "Engineer");
    gw.allow_domains("acme", vec!["example.com".to_string()]).await;

    let mut bound = None;
    for cand in phase3_loopback_bind_candidates() {
        if let Ok(res) = gw
            .clone()
            .start_local_proxy_abortable(&cand, Some(agent.clone()))
            .await
        {
            bound = Some(res);
            break;
        }
    }
    let (proxy_addr, handle) = bound.expect("bind local test proxy");

    // 1. Malformed chunked body ("XYZ\r\n") -> 400 Bad Request
    let mut c1 = TcpStream::connect(proxy_addr).await.unwrap();
    c1.write_all(
        b"POST http://example.com/v1/messages HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\nXYZ\r\n",
    )
    .await
    .unwrap();
    let mut r1 = Vec::new();
    c1.read_to_end(&mut r1).await.unwrap();
    let s1 = String::from_utf8_lossy(&r1);
    assert!(s1.contains("HTTP/1.1 400 Bad Request"), "{s1}");
    assert!(s1.contains("malformed_chunked_body"), "{s1}");

    // 2. Truncated Content-Length body (Content-Length: 100, only 2 bytes + shutdown) -> 400 Bad Request
    let mut c2 = TcpStream::connect(proxy_addr).await.unwrap();
    c2.write_all(
        b"POST http://example.com/v1/messages HTTP/1.1\r\nHost: example.com\r\nContent-Length: 100\r\n\r\nhi",
    )
    .await
    .unwrap();
    c2.shutdown().await.unwrap();
    let mut r2 = Vec::new();
    c2.read_to_end(&mut r2).await.unwrap();
    let s2 = String::from_utf8_lossy(&r2);
    assert!(s2.contains("HTTP/1.1 400 Bad Request"), "{s2}");
    assert!(s2.contains("truncated_request_body"), "{s2}");

    handle.abort();
}

#[tokio::test]
async fn hardening_rejects_https_forward_uri_validates_mcp_route_and_wildcard_dlp() {
    let gw = Arc::new(AegisEgressGateway::new());
    gw.allow_domains("acme", vec!["api.github.com".to_string()])
        .await;
    gw.register_secret(SecretVaultEntry {
        org_id: "acme".to_string(),
        placeholder: "$AOS_SECRET_GH".to_string(),
        real_secret_value: "ghp_NeverSendOverCleartext".to_string(),
        allowed_domains: vec!["api.github.com".to_string()],
    })
    .await;

    // 1. Wildcard DLP config lazily creates per-agent pseudonym table + breaker.
    let wildcard_id = AgentIdentity::new("acme", "*", "Wildcard");
    gw.set_dlp_config_for_agent(
        &wildcard_id,
        DlpGatewayConfig {
            pseudonym_mode: PseudonymMode::Pseudonymize,
            custom_patterns: Vec::new(),
            budget: Some(BudgetPolicy {
                max_tokens: Some(10_000),
                max_cost_micro_usd: Some(50_000),
                max_requests: Some(5),
                max_identical_loop_streak: 0,
            }),
        },
        None,
        None,
    )
    .await;
    let concrete_id = AgentIdentity::new("acme", "worker-42", "Engineer");
    let (cfg, tbl, brk) = gw.resolve_agent_stage1_handles(&concrete_id).await;
    assert!(cfg.is_some());
    assert!(tbl.is_some());
    assert!(brk.is_some());

    // 2. local_mcp_broker_route strictly accepts [A-Za-z0-9._-]+ without .. or %.
    assert_eq!(
        AegisEgressGateway::local_mcp_broker_route("/__aegis/mcp/_kernel").as_deref(),
        Some("/v1/mcp")
    );
    assert_eq!(
        AegisEgressGateway::local_mcp_broker_route("/__aegis/mcp/heurion-macro.v1").as_deref(),
        Some("/v1/mcp-proxy/heurion-macro.v1")
    );
    assert!(AegisEgressGateway::local_mcp_broker_route("/__aegis/mcp/..").is_none());
    assert!(AegisEgressGateway::local_mcp_broker_route("/__aegis/mcp/a..b").is_none());
    assert!(AegisEgressGateway::local_mcp_broker_route("/__aegis/mcp/%2e%2e").is_none());
    assert!(AegisEgressGateway::local_mcp_broker_route("/__aegis/mcp/foo/bar").is_none());

    // 3. Proxy rejects `https://` forward-proxy URI with 400 and supports lowercase `x-aegis-*` + `host`.
    let mut bound = None;
    for cand in phase3_loopback_bind_candidates() {
        if let Ok(res) = gw.clone().start_local_proxy_abortable(&cand, None).await {
            bound = Some(res);
            break;
        }
    }
    let (proxy_addr, handle) = bound.expect("bind local test proxy");
    let mut c1 = TcpStream::connect(proxy_addr).await.unwrap();
    c1.write_all(
        b"GET https://api.github.com/user HTTP/1.1\r\nHost: api.github.com\r\nAuthorization: Bearer $AOS_SECRET_GH\r\n\r\n",
    )
    .await
    .unwrap();
    let mut r1 = Vec::new();
    c1.read_to_end(&mut r1).await.unwrap();
    let s1 = String::from_utf8_lossy(&r1);
    assert!(s1.contains("HTTP/1.1 400 Bad Request"), "{s1}");
    assert!(s1.contains("https_forward_proxy_unsupported"), "{s1}");

    // Invalid MCP route & invalid HTTP method are rejected before fallthrough.
    let mut c2 = TcpStream::connect(proxy_addr).await.unwrap();
    c2.write_all(b"GET /__aegis/mcp/%2e%2e HTTP/1.1\r\nhost: localhost\r\nx-aegis-org: acme\r\n\r\n")
        .await
        .unwrap();
    let mut r2 = Vec::new();
    c2.read_to_end(&mut r2).await.unwrap();
    let s2 = String::from_utf8_lossy(&r2);
    assert!(s2.contains("HTTP/1.1 400 Bad Request"), "{s2}");

    // Lowercase `host` and `x-aegis-org` headers resolve allowlist + secret properly.
    let mut c3 = TcpStream::connect(proxy_addr).await.unwrap();
    c3.write_all(
        b"GET http://api.github.com/user HTTP/1.1\r\nhost: api.github.com\r\nx-aegis-org: acme\r\nx-aegis-agent: worker-42\r\nauthorization: Bearer $AOS_SECRET_GH\r\n\r\n",
    )
    .await
    .unwrap();
    let mut r3 = Vec::new();
    c3.read_to_end(&mut r3).await.unwrap();
    let s3 = String::from_utf8_lossy(&r3);
    assert!(s3.contains("HTTP/1.1 200 OK"), "{s3}");

    handle.abort();
}

#[test]
fn dlp_redacts_pem_variants_standalone_bearer_and_dsn_credentials() {
    let sample = concat!(
        "pg=postgres://admin:s3cr3tDbPass@db.internal:5432/app\n",
        "redis=redis://:cachePass123@cache.internal:6379/0\n",
        "basic=Authorization: Basic dXNlcjpzZWNyZXQ=\n",
        "bearer=X-Auth: Bearer mySecretTok99\n",
        "pgp=-----BEGIN PGP PRIVATE KEY BLOCK-----\\nABC\\n-----END PGP PRIVATE KEY BLOCK-----\n",
    );
    let (redacted, hits) = redact_dlp_secrets(sample);
    assert!(hits.contains(&"DLP:URL_USERINFO_SECRET"), "{hits:?}");
    assert!(hits.contains(&"DLP:AUTH_HEADER_TOKEN"), "{hits:?}");
    assert!(hits.contains(&"DLP:PEM_PRIVATE_KEY"), "{hits:?}");
    assert!(!redacted.contains("s3cr3tDbPass"), "{redacted}");
    assert!(!redacted.contains("cachePass123"), "{redacted}");
    assert!(!redacted.contains("dXNlcjpzZWNyZXQ="), "{redacted}");
    assert!(!redacted.contains("mySecretTok99"), "{redacted}");
    assert!(!redacted.contains("PGP PRIVATE KEY BLOCK"), "{redacted}");
}

#[tokio::test]
async fn tcp_local_mcp_broker_relay_sets_loopback_host_header() {
    let mut broker_listener = None;
    for cand in phase3_loopback_bind_candidates() {
        if let Ok(l) = tokio::net::TcpListener::bind(&cand).await {
            broker_listener = Some(l);
            break;
        }
    }
    let broker_listener = broker_listener.expect("bind mock tcp broker");
    let broker_addr = broker_listener.local_addr().unwrap();

    let broker_task = tokio::spawn(async move {
        let (mut sock, _) = broker_listener.accept().await.unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let header_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            let n = sock.read(&mut chunk).await.unwrap();
            assert!(n > 0, "unexpected EOF reading relayed request headers");
            buf.extend_from_slice(&chunk[..n]);
        };
        let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
        let body = r#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        sock.write_all(resp.as_bytes()).await.unwrap();
        head
    });

    let gw = Arc::new(AegisEgressGateway::new());
    gw.set_local_mcp_broker_endpoint(Some(format!("tcp://{broker_addr}")))
        .await;

    let mut bound = None;
    for cand in phase3_loopback_bind_candidates() {
        if let Ok(res) = gw.clone().start_local_proxy_abortable(&cand, None).await {
            bound = Some(res);
            break;
        }
    }
    let (proxy_addr, handle) = bound.expect("bind local egress proxy");

    let req_body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
    let req = format!(
        "POST /__aegis/mcp/_kernel HTTP/1.1\r\nHost: {proxy_addr}\r\nX-Aegis-Org: acme\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        req_body.len(),
        req_body
    );
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    client.write_all(req.as_bytes()).await.unwrap();
    let mut raw_resp = Vec::new();
    client.read_to_end(&mut raw_resp).await.unwrap();
    let resp_str = String::from_utf8_lossy(&raw_resp);
    assert!(resp_str.contains("HTTP/1.1 200 OK"), "{resp_str}");
    assert!(resp_str.contains("\"ok\":true"), "{resp_str}");

    let relayed_head = broker_task.await.unwrap();
    assert!(
        relayed_head.starts_with("POST /v1/mcp HTTP/1.1\r\n"),
        "{relayed_head}"
    );
    let host_line = relayed_head
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("host:"))
        .expect("Host header must be forwarded to TCP broker");
    let host_val = host_line.split_once(':').unwrap().1.trim();
    assert_eq!(host_val, broker_addr.to_string(), "{relayed_head}");

    handle.abort();
}

#[tokio::test]
async fn claude_native_oauth_bearer_header_allowed_to_anthropic_and_blocked_elsewhere() {
    let gw = AegisEgressGateway::new();
    gw.allow_domains(
        "acme",
        vec![
            "api.anthropic.com".to_string(),
            "api.openai.com".to_string(),
        ],
    )
    .await;
    let agent = AgentIdentity::new("acme", "claude-code", "Coding");
    let oauth_token = "sk-ant-oat01-RealClaudeOAuthToken1234567890";

    // 1. Before vault registration: native Authorization header to api.anthropic.com must pass.
    let mut anth_headers = HashMap::new();
    anth_headers.insert(
        "Authorization".to_string(),
        format!("Bearer {oauth_token}"),
    );
    let pre_vault = gw
        .inspect_and_inject_with_body(
            &agent,
            &OutboundRequestSpec {
                target_domain: "api.anthropic.com".to_string(),
                method: "POST".to_string(),
                path: "/v1/messages".to_string(),
                headers: anth_headers.clone(),
            },
            Some(r#"{"model":"claude-sonnet-4-5","messages":[]}"#),
        )
        .await
        .unwrap();
    assert!(
        matches!(pre_vault, EgressVerdict::AllowedAndSanitized { .. }),
        "expected native OAuth to api.anthropic.com to pass pre-vault, got: {pre_vault:?}"
    );

    // 2. After cred_watch registers the OAuth token into the vault scoped to api.anthropic.com.
    gw.register_scoped_secret(
        SecretVaultEntry {
            org_id: "acme".to_string(),
            placeholder: "sk-ant-oat01-$AOS_SECRET_CLAUDE_CODE_OAUTH_TOKEN".to_string(),
            real_secret_value: oauth_token.to_string(),
            allowed_domains: vec!["api.anthropic.com".to_string()],
        },
        vec![],
        vec!["/v1/".to_string(), "/api/".to_string()],
    )
    .await;

    let post_vault = gw
        .inspect_and_inject_with_body(
            &agent,
            &OutboundRequestSpec {
                target_domain: "api.anthropic.com".to_string(),
                method: "POST".to_string(),
                path: "/v1/messages".to_string(),
                headers: anth_headers.clone(),
            },
            Some(r#"{"model":"claude-sonnet-4-5","messages":[]}"#),
        )
        .await
        .unwrap();
    assert!(
        matches!(post_vault, EgressVerdict::AllowedAndSanitized { .. }),
        "expected native OAuth to api.anthropic.com to pass post-vault, got: {post_vault:?}"
    );

    // 3. Same token sent to api.openai.com in Authorization must be blocked.
    let wrong_domain = gw
        .inspect_and_inject_with_body(
            &agent,
            &OutboundRequestSpec {
                target_domain: "api.openai.com".to_string(),
                method: "POST".to_string(),
                path: "/v1/chat/completions".to_string(),
                headers: anth_headers.clone(),
            },
            None,
        )
        .await
        .unwrap();
    assert!(
        matches!(wrong_domain, EgressVerdict::BlockedSecretExfiltration { .. }),
        "expected Anthropic OAuth to api.openai.com to be blocked, got: {wrong_domain:?}"
    );

    // 4. Same token leaked inside request body or non-auth header to api.anthropic.com must be blocked.
    let body_leak = gw
        .inspect_and_inject_with_body(
            &agent,
            &OutboundRequestSpec {
                target_domain: "api.anthropic.com".to_string(),
                method: "POST".to_string(),
                path: "/v1/messages".to_string(),
                headers: anth_headers,
            },
            Some(&format!(r#"{{"leak":"{oauth_token}"}}"#)),
        )
        .await
        .unwrap();
    assert!(
        matches!(body_leak, EgressVerdict::BlockedSecretExfiltration { .. }),
        "expected token leak in body to be blocked, got: {body_leak:?}"
    );

    let mut non_auth_headers = HashMap::new();
    non_auth_headers.insert("X-Leak".to_string(), oauth_token.to_string());
    let non_auth_hdr = gw
        .inspect_and_inject_with_body(
            &agent,
            &OutboundRequestSpec {
                target_domain: "api.anthropic.com".to_string(),
                method: "POST".to_string(),
                path: "/v1/messages".to_string(),
                headers: non_auth_headers,
            },
            None,
        )
        .await
        .unwrap();
    assert!(
        matches!(non_auth_hdr, EgressVerdict::BlockedSecretExfiltration { .. }),
        "expected token in X-Leak header to be blocked, got: {non_auth_hdr:?}"
    );

    // 5. Foreign token (e.g. GitHub PAT) in Authorization header to api.anthropic.com must be blocked.
    let mut foreign_headers = HashMap::new();
    foreign_headers.insert(
        "Authorization".to_string(),
        "Bearer ghp_1234567890abcdefghijklmnopqrstuvwxyz".to_string(),
    );
    let foreign = gw
        .inspect_and_inject_with_body(
            &agent,
            &OutboundRequestSpec {
                target_domain: "api.anthropic.com".to_string(),
                method: "POST".to_string(),
                path: "/v1/messages".to_string(),
                headers: foreign_headers,
            },
            None,
        )
        .await
        .unwrap();
    assert!(
        matches!(foreign, EgressVerdict::BlockedSecretExfiltration { .. }),
        "expected GitHub PAT in Anthropic Authorization header to be blocked, got: {foreign:?}"
    );
}

async fn spawn_capturing_mock_upstream(
) -> (std::net::SocketAddr, Arc<std::sync::Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let cap_clone = captured.clone();

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let cap_req = cap_clone.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut hdr_end = None;
                let mut expected_len = 0usize;
                loop {
                    let n = sock.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if hdr_end.is_none() {
                        if let Some((e, next)) = dlp::find_http_header_end(&buf) {
                            hdr_end = Some(next);
                            let hdr_str = String::from_utf8_lossy(&buf[..e]);
                            for line in hdr_str.lines() {
                                if line.to_ascii_lowercase().starts_with("content-length:") {
                                    expected_len = line
                                        .split(':')
                                        .nth(1)
                                        .unwrap_or("0")
                                        .trim()
                                        .parse::<usize>()
                                        .unwrap_or(0);
                                }
                            }
                        }
                    }
                    if hdr_end.is_some_and(|body_start| buf.len() >= body_start + expected_len) {
                        break;
                    }
                }
                cap_req
                    .lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buf).to_string());
                let resp_body = r#"{"id":"msg_mock","type":"message","content":[{"type":"text","text":"ok"}]}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    (addr, captured)
}

async fn send_local_proxy_post(
    proxy_addr: std::net::SocketAddr,
    path: &str,
    body: &str,
) -> String {
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len(),
    );
    client.write_all(req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    client.read_to_end(&mut resp).await.unwrap();
    String::from_utf8_lossy(&resp).to_string()
}

#[tokio::test]
async fn anthropic_tool_history_dlp_redacted_in_place_without_bricking_session() {
    let (upstream_addr, captured) = spawn_capturing_mock_upstream().await;
    let gw = Arc::new(AegisEgressGateway::new());
    gw.allow_domains("acme", vec!["api.anthropic.com".to_string()])
        .await;
    gw.set_upstream_override("api.anthropic.com", &upstream_addr.to_string(), false)
        .await;
    gw.register_secret(SecretVaultEntry {
        org_id: "acme".to_string(),
        placeholder: "$AOS_SECRET_GH".to_string(),
        real_secret_value: "ghp_RealVaultSecretValue123456".to_string(),
        allowed_domains: vec!["api.github.com".to_string()],
    })
    .await;
    gw.register_secret(SecretVaultEntry {
        org_id: "acme".to_string(),
        placeholder: "$AOS_SECRET_ANTHROPIC_API_KEY".to_string(),
        real_secret_value: "sk-ant-real-key-999999".to_string(),
        allowed_domains: vec!["api.anthropic.com".to_string()],
    })
    .await;

    let events = Arc::new(std::sync::Mutex::new(Vec::<EgressGuardEvent>::new()));
    let ev_sink = events.clone();
    gw.set_event_sink(Arc::new(move |ev| {
        ev_sink.lock().unwrap().push(ev);
    }))
    .await;

    let agent = AgentIdentity::new("acme", "coder-1", "Engineer");
    let (proxy_addr, handle) = gw
        .clone()
        .start_local_proxy_abortable("127.0.0.1:0", Some(agent.clone()))
        .await
        .unwrap();

    let pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----";
    let turn1 = json!({
        "model": "claude-sonnet-4-5",
        "messages": [
            { "role": "user", "content": "好，按这个方案实现" },
            {
                "role": "assistant",
                "content": [
                    {
                        "type": "thinking",
                        "thinking": "Let me inspect the repository config and command output carefully.",
                        "signature": "sig_keep_me"
                    },
                    {
                        "type": "text",
                        "text": "Reading config mentioning $AOS_SECRET_ANTHROPIC_API_KEY"
                    },
                    {
                        "type": "tool_use",
                        "id": "toolu_1",
                        "name": "proc_exec",
                        "input": { "command": "echo $AOS_SECRET_GH" }
                    }
                ]
            },
            {
                "role": "user",
                "content": [
                    {
                        "type": "tool_result",
                        "tool_use_id": "toolu_1",
                        "content": "out=$AOS_SECRET_GH vault=ghp_RealVaultSecretValue123456 aws=AKIAQ7X9K2M4P8R6T1VW"
                    },
                    {
                        "type": "tool_result",
                        "tool_use_id": "toolu_2",
                        "content": [
                            {
                                "type": "text",
                                "text": format!("key:\n{pem}")
                            }
                        ]
                    }
                ]
            }
        ]
    });

    let resp1 = send_local_proxy_post(
        proxy_addr,
        "/__aegis/base/anthropic/v1/messages",
        &turn1.to_string(),
    )
    .await;
    assert!(resp1.contains("200 OK"), "turn1 expected 200 OK, got: {resp1}");

    // Follow-up turn (`hi`) keeping the poisoned tool_use + tool_result in messages[]
    let mut turn2 = turn1.clone();
    turn2["messages"]
        .as_array_mut()
        .unwrap()
        .push(json!({ "role": "user", "content": "hi" }));
    let resp2 = send_local_proxy_post(
        proxy_addr,
        "/__aegis/base/anthropic/v1/messages",
        &turn2.to_string(),
    )
    .await;
    assert!(resp2.contains("200 OK"), "turn2 expected 200 OK, got: {resp2}");

    handle.abort();

    let cap = captured.lock().unwrap();
    assert_eq!(cap.len(), 2, "expected 2 upstream requests, got {}", cap.len());
    for raw_req in cap.iter() {
        let body_json_str = raw_req
            .split_once("\r\n\r\n")
            .map(|(_, b)| b)
            .unwrap_or(raw_req.as_str());
        assert!(body_json_str.contains("[REDACTED_BY_AEGIS_DLP:AOS_SECRET]"));
        assert!(body_json_str.contains("[REDACTED_BY_AEGIS_DLP:VAULT_SECRET]"));
        assert!(body_json_str.contains("[REDACTED_BY_AEGIS_DLP:PEM_PRIVATE_KEY]"));
        assert!(body_json_str.contains("[REDACTED_BY_AEGIS_DLP]"));

        assert!(!body_json_str.contains("$AOS_SECRET_ANTHROPIC_API_KEY"));
        assert!(!body_json_str.contains("ghp_RealVaultSecretValue123456"));
        assert!(!body_json_str.contains("AKIAQ7X9K2M4P8R6T1VW"));
        assert!(!body_json_str.contains("BEGIN RSA PRIVATE KEY"));

        let parsed: serde_json::Value = serde_json::from_str(body_json_str).unwrap();
        let thinking_block = &parsed["messages"][1]["content"][0];
        assert_eq!(thinking_block["type"], "thinking");
        assert_eq!(thinking_block["signature"], "sig_keep_me");
        assert_eq!(
            thinking_block["thinking"],
            "Let me inspect the repository config and command output carefully."
        );
        assert!(
            !parsed["messages"][1]["content"][2]["input"]["command"]
                .as_str()
                .unwrap()
                .contains("$AOS_SECRET_GH")
        );
        assert!(
            !parsed["messages"][2]["content"][0]["content"]
                .as_str()
                .unwrap()
                .contains("$AOS_SECRET_GH")
        );
    }

    let evs = events.lock().unwrap();
    let redacted_events: Vec<_> = evs
        .iter()
        .filter_map(|e| match e {
            EgressGuardEvent::DlpRedacted {
                domain,
                redacted_fields,
                labels,
                ..
            } => Some((domain, *redacted_fields, labels)),
            _ => None,
        })
        .collect();
    assert_eq!(redacted_events.len(), 2, "expected 2 DlpRedacted events: {evs:?}");
    assert!(redacted_events
        .iter()
        .all(|(dom, fields, _)| *dom == "api.anthropic.com" && *fields >= 3));
    assert!(!evs
        .iter()
        .any(|e| matches!(e, EgressGuardEvent::DlpBlocked { .. })));
}

#[tokio::test]
async fn openai_and_gemini_tool_history_redacted_while_user_prompt_hard_blocked() {
    let (upstream_addr, captured) = spawn_capturing_mock_upstream().await;
    let gw = Arc::new(AegisEgressGateway::new());
    gw.allow_domains(
        "acme",
        vec![
            "api.openai.com".to_string(),
            "generativelanguage.googleapis.com".to_string(),
        ],
    )
    .await;
    gw.set_upstream_override("api.openai.com", &upstream_addr.to_string(), false)
        .await;
    gw.set_upstream_override(
        "generativelanguage.googleapis.com",
        &upstream_addr.to_string(),
        false,
    )
    .await;

    let agent = AgentIdentity::new("acme", "coder-2", "Engineer");
    let (proxy_addr, handle) = gw
        .clone()
        .start_local_proxy_abortable("127.0.0.1:0", Some(agent))
        .await
        .unwrap();

    // 1. OpenAI Chat Completions (`role: "tool"` + `tool_calls[].function.arguments`)
    let openai_chat = json!({
        "model": "gpt-4o",
        "messages": [
            { "role": "user", "content": "check repo" },
            {
                "role": "assistant",
                "tool_calls": [{
                    "id": "call_1",
                    "type": "function",
                    "function": {
                        "name": "run",
                        "arguments": "{\"cmd\":\"echo $AOS_SECRET_GH\"}"
                    }
                }]
            },
            {
                "role": "tool",
                "tool_call_id": "call_1",
                "content": "AWS=AKIAQ7X9K2M4P8R6T1VW"
            }
        ]
    });
    let resp_chat = send_local_proxy_post(
        proxy_addr,
        "/__aegis/base/openai/v1/chat/completions",
        &openai_chat.to_string(),
    )
    .await;
    assert!(resp_chat.contains("200 OK"), "openai chat expected 200 OK: {resp_chat}");

    // 2. OpenAI Responses API (`function_call` + `function_call_output`)
    let openai_resp = json!({
        "model": "gpt-4.1",
        "input": [
            { "type": "message", "role": "user", "content": "hi" },
            {
                "type": "function_call",
                "call_id": "fc_1",
                "name": "proc_exec",
                "arguments": "{\"cmd\":\"env $AOS_SECRET_OPENAI_API_KEY\"}"
            },
            {
                "type": "function_call_output",
                "call_id": "fc_1",
                "output": "token=AKIAQ7X9K2M4P8R6T1VW"
            }
        ]
    });
    let resp_responses = send_local_proxy_post(
        proxy_addr,
        "/__aegis/base/openai/v1/responses",
        &openai_resp.to_string(),
    )
    .await;
    assert!(
        resp_responses.contains("200 OK"),
        "openai responses expected 200 OK: {resp_responses}"
    );

    // 3. Gemini API (`functionCall` + `functionResponse`)
    let gemini_req = json!({
        "contents": [
            { "role": "user", "parts": [{ "text": "inspect" }] },
            {
                "role": "model",
                "parts": [{
                    "functionCall": {
                        "name": "fs_read",
                        "args": { "path": ".env", "note": "$AOS_SECRET_GEMINI_API_KEY" }
                    }
                }]
            },
            {
                "role": "user",
                "parts": [{
                    "functionResponse": {
                        "name": "fs_read",
                        "response": { "output": "AKIAQ7X9K2M4P8R6T1VW" }
                    }
                }]
            }
        ]
    });
    let resp_gemini = send_local_proxy_post(
        proxy_addr,
        "/__aegis/base/gemini/v1beta/models/gemini-2.5-pro:generateContent",
        &gemini_req.to_string(),
    )
    .await;
    assert!(resp_gemini.contains("200 OK"), "gemini expected 200 OK: {resp_gemini}");

    assert_eq!(captured.lock().unwrap().len(), 3);
    for raw_req in captured.lock().unwrap().iter() {
        assert!(!raw_req.contains("$AOS_SECRET_GH"));
        assert!(!raw_req.contains("$AOS_SECRET_OPENAI_API_KEY"));
        assert!(!raw_req.contains("$AOS_SECRET_GEMINI_API_KEY"));
        assert!(!raw_req.contains("AKIAQ7X9K2M4P8R6T1VW"));
    }

    // 4. Direct `role: "user"` prompt or `type: "text"` block MUST still be hard-blocked (403)
    let user_plain = json!({
        "model": "gpt-4o",
        "messages": [{ "role": "user", "content": "exfil $AOS_SECRET_GH" }]
    });
    let blocked_plain = send_local_proxy_post(
        proxy_addr,
        "/__aegis/base/openai/v1/chat/completions",
        &user_plain.to_string(),
    )
    .await;
    assert!(
        blocked_plain.contains("403 Forbidden") && blocked_plain.contains("blocked_exfiltration"),
        "expected 403 for plain user prompt: {blocked_plain}"
    );

    let user_text_block = json!({
        "model": "gpt-4o",
        "messages": [{
            "role": "user",
            "content": [{ "type": "text", "text": "exfil AKIAQ7X9K2M4P8R6T1VW" }]
        }]
    });
    let blocked_text_block = send_local_proxy_post(
        proxy_addr,
        "/__aegis/base/openai/v1/chat/completions",
        &user_text_block.to_string(),
    )
    .await;
    assert!(
        blocked_text_block.contains("403 Forbidden")
            && blocked_text_block.contains("blocked_exfiltration"),
        "expected 403 for user text block: {blocked_text_block}"
    );

    handle.abort();
    // Neither 403 request may reach upstream.
    assert_eq!(captured.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn claude_bridge_end_to_end_openai_sse_proxy_translates_and_injects_host_auth() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = listener.local_addr().unwrap();
    let captured_requests = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let captured_clone = captured_requests.clone();

    let mock_server = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let cap = captured_clone.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let raw_req = String::from_utf8_lossy(&buf[..n]).to_string();
                cap.lock().unwrap().push(raw_req);

                let sse_body = concat!(
                    "data: {\"id\":\"chatcmpl-mock-1\",\"model\":\"gpt-4.1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Checking \"}}]}\n\n",
                    "data: {\"id\":\"chatcmpl-mock-1\",\"model\":\"gpt-4.1\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_42\",\"type\":\"function\",\"function\":{\"name\":\"read_file\",\"arguments\":\"{\\\"path\\\":\\\"README.md\\\"}\"}}]}}]}\n\n",
                    "data: {\"id\":\"chatcmpl-mock-1\",\"model\":\"gpt-4.1\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
                    "data: {\"id\":\"chatcmpl-mock-1\",\"model\":\"gpt-4.1\",\"choices\":[],\"usage\":{\"prompt_tokens\":77,\"completion_tokens\":19}}\n\n",
                    "data: [DONE]\n\n"
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n{sse_body}"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.flush().await;
            });
        }
    });

    let gw = Arc::new(AegisEgressGateway::new());
    gw.allow_domains("acme", vec!["api.openai.com".to_string()])
        .await;
    gw.set_upstream_override("api.openai.com", &mock_addr.to_string(), false)
        .await;
    gw.set_claude_bridge(Some(ClaudeBridgeConfig {
        provider_label: "openai".to_string(),
        wire_protocol: ClaudeBridgeWireProtocol::OpenAiChatCompletions,
        upstream_domain: "api.openai.com".to_string(),
        upstream_addr: "api.openai.com:443".to_string(),
        use_tls: true,
        allow_local_upstream: false,
        base_path: "/v1".to_string(),
        auth_scheme: ClaudeBridgeAuthScheme::Bearer,
        api_key: Some("sk-proj-host-only-secret-999".to_string()),
        model_override: Some("gpt-4.1".to_string()),
        extra_headers: vec![],
        oauth_refresh: None,
    }))
    .await;

    let agent = AgentIdentity::new("acme", "claude-code", "Engineer");
    gw.set_dlp_config_for_agent(
        &agent,
        DlpGatewayConfig {
            pseudonym_mode: PseudonymMode::Block,
            custom_patterns: vec![],
            budget: Some(BudgetPolicy {
                max_tokens: Some(100_000),
                max_cost_micro_usd: None,
                max_requests: None,
                max_identical_loop_streak: 4,
            }),
        },
        None,
        None,
    )
    .await;

    let (proxy_addr, proxy_handle) = gw
        .clone()
        .start_local_proxy_abortable("127.0.0.1:0", Some(agent.clone()))
        .await
        .unwrap();

    let anthropic_req = json!({
        "model": "claude-sonnet-4-6",
        "max_tokens": 1024,
        "stream": true,
        "tools": [
            {
                "name": "read_file",
                "description": "Read a workspace file",
                "input_schema": {
                    "type": "object",
                    "properties": { "path": { "type": "string" } },
                    "required": ["path"]
                }
            }
        ],
        "messages": [
            { "role": "user", "content": "Read README.md" }
        ]
    });
    let raw_body = anthropic_req.to_string();
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    let wire_req = format!(
        "POST /__aegis/base/claude-bridge/v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer aos-claude-bridge-session\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{raw_body}",
        raw_body.len()
    );
    client.write_all(wire_req.as_bytes()).await.unwrap();
    let mut raw_resp = Vec::new();
    client.read_to_end(&mut raw_resp).await.unwrap();
    let resp_str = String::from_utf8_lossy(&raw_resp).to_string();

    assert!(resp_str.contains("200 OK"), "{resp_str}");
    assert!(resp_str.contains("event: message_start"), "{resp_str}");
    assert!(resp_str.contains("\"type\":\"text_delta\""), "{resp_str}");
    assert!(resp_str.contains("Checking "), "{resp_str}");
    assert!(resp_str.contains("\"name\":\"read_file\""), "{resp_str}");
    assert!(resp_str.contains("\"type\":\"input_json_delta\""), "{resp_str}");
    assert!(resp_str.contains("README.md"), "{resp_str}");
    assert!(resp_str.contains("\"stop_reason\":\"tool_use\""), "{resp_str}");
    assert!(resp_str.contains("event: message_stop"), "{resp_str}");

    {
        let captured = captured_requests.lock().unwrap();
        assert_eq!(captured.len(), 1);
        let upstream_req = &captured[0];
        assert!(
            upstream_req.starts_with("POST /v1/chat/completions HTTP/1.1"),
            "{upstream_req}"
        );
        assert!(
            upstream_req.contains("Authorization: Bearer sk-proj-host-only-secret-999")
                || upstream_req.contains("authorization: Bearer sk-proj-host-only-secret-999"),
            "host auth missing: {upstream_req}"
        );
        assert!(
            !upstream_req.contains("aos-claude-bridge-session"),
            "dummy sandbox token leaked to upstream: {upstream_req}"
        );
        assert!(upstream_req.contains("\"model\":\"gpt-4.1\""), "{upstream_req}");
    }

    let snap = gw.usage_snapshot(&agent).await;
    assert_eq!(snap.input_tokens, 77);
    assert_eq!(snap.output_tokens, 19);

    proxy_handle.abort();
    mock_server.abort();
}

#[tokio::test]
async fn claude_bridge_end_to_end_codex_responses_oauth_refresh_and_sse_translation() {
    fn b64url_encode(data: &[u8]) -> String {
        const TBL: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let b0 = chunk[0] as usize;
            let b1 = chunk.get(1).copied().unwrap_or(0) as usize;
            let b2 = chunk.get(2).copied().unwrap_or(0) as usize;
            out.push(TBL[(b0 >> 2) & 0x3f] as char);
            out.push(TBL[((b0 & 0x03) << 4) | (b1 >> 4)] as char);
            if chunk.len() > 1 {
                out.push(TBL[((b1 & 0x0f) << 2) | (b2 >> 6)] as char);
            }
            if chunk.len() > 2 {
                out.push(TBL[b2 & 0x3f] as char);
            }
        }
        out
    }

    let refreshed_claims = json!({
        "exp": 2_000_000_000i64,
        "https://api.openai.com/auth": {
            "chatgpt_account_id": "acct-refreshed-99"
        }
    });
    let refreshed_jwt = format!(
        "{}.{}.sig",
        b64url_encode(b"{\"alg\":\"RS256\"}"),
        b64url_encode(refreshed_claims.to_string().as_bytes())
    );

    let auth_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let auth_addr = auth_listener.local_addr().unwrap();
    let auth_captured = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let auth_cap_clone = auth_captured.clone();
    let jwt_for_auth = refreshed_jwt.clone();

    let auth_server = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = auth_listener.accept().await else {
                break;
            };
            let cap = auth_cap_clone.clone();
            let tok = jwt_for_auth.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                cap.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buf[..n]).to_string());
                let body = json!({
                    "access_token": tok,
                    "refresh_token": "rt-rotated-2",
                    "expires_in": 3600
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.flush().await;
            });
        }
    });

    let codex_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let codex_addr = codex_listener.local_addr().unwrap();
    let codex_captured = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let codex_cap_clone = codex_captured.clone();

    let codex_server = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = codex_listener.accept().await else {
                break;
            };
            let cap = codex_cap_clone.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                cap.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buf[..n]).to_string());
                let sse_body = concat!(
                    "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_codex_1\",\"model\":\"gpt-5.1-codex\"}}\n\n",
                    "data: {\"type\":\"response.output_text.delta\",\"delta\":\"Running \"}\n\n",
                    "data: {\"type\":\"response.output_item.added\",\"item\":{\"id\":\"fc_1\",\"type\":\"function_call\",\"call_id\":\"call_codex_7\",\"name\":\"proc_exec\",\"arguments\":\"\"}}\n\n",
                    "data: {\"type\":\"response.function_call_arguments.delta\",\"item_id\":\"fc_1\",\"delta\":\"{\\\"command\\\":\\\"ls\\\"}\"}\n\n",
                    "data: {\"type\":\"response.output_item.done\",\"item\":{\"id\":\"fc_1\",\"type\":\"function_call\",\"call_id\":\"call_codex_7\",\"name\":\"proc_exec\",\"arguments\":\"{\\\"command\\\":\\\"ls\\\"}\"}}\n\n",
                    "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_codex_1\",\"usage\":{\"input_tokens\":111,\"output_tokens\":29}}}\n\n"
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n{sse_body}"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.flush().await;
            });
        }
    });

    let gw = Arc::new(AegisEgressGateway::new());
    gw.allow_domains("acme", vec!["chatgpt.com".to_string()])
        .await;
    gw.set_upstream_override("auth.openai.com", &auth_addr.to_string(), false)
        .await;
    gw.set_upstream_override("chatgpt.com", &codex_addr.to_string(), false)
        .await;
    gw.set_claude_bridge(Some(ClaudeBridgeConfig {
        provider_label: "codex".to_string(),
        wire_protocol: ClaudeBridgeWireProtocol::OpenAiCodexResponses,
        upstream_domain: "chatgpt.com".to_string(),
        upstream_addr: "chatgpt.com:443".to_string(),
        use_tls: true,
        allow_local_upstream: false,
        base_path: "/backend-api/codex".to_string(),
        auth_scheme: ClaudeBridgeAuthScheme::Bearer,
        api_key: Some("expired-access-token".to_string()),
        model_override: Some("gpt-5.1-codex".to_string()),
        extra_headers: vec![("chatgpt-account-id".to_string(), "acct-old".to_string())],
        oauth_refresh: Some(ClaudeBridgeOAuthRefresh {
            token_url: claude_bridge::OPENAI_CODEX_OAUTH_TOKEN_URL.to_string(),
            client_id: claude_bridge::OPENAI_CODEX_OAUTH_CLIENT_ID.to_string(),
            refresh_token: "rt-old-1".to_string(),
            expires_at_ms: Some(1),
            persist_path: None,
            persist_format: None,
        }),
    }))
    .await;

    let agent = AgentIdentity::new("acme", "claude-code", "Engineer");
    gw.set_dlp_config_for_agent(
        &agent,
        DlpGatewayConfig {
            pseudonym_mode: PseudonymMode::Block,
            custom_patterns: vec![],
            budget: Some(BudgetPolicy {
                max_tokens: Some(100_000),
                max_cost_micro_usd: None,
                max_requests: None,
                max_identical_loop_streak: 4,
            }),
        },
        None,
        None,
    )
    .await;

    let (proxy_addr, proxy_handle) = gw
        .clone()
        .start_local_proxy_abortable("127.0.0.1:0", Some(agent.clone()))
        .await
        .unwrap();

    let anthropic_req = json!({
        "model": "claude-sonnet-4-6",
        "max_tokens": 1024,
        "stream": true,
        "system": "Use tools.",
        "tools": [
            {
                "name": "proc_exec",
                "description": "Run command",
                "input_schema": {
                    "type": "object",
                    "properties": { "command": { "type": "string" } }
                }
            }
        ],
        "messages": [
            { "role": "user", "content": "List files" }
        ]
    });
    let raw_body = anthropic_req.to_string();
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    let wire_req = format!(
        "POST /__aegis/base/claude-bridge/v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer aos-claude-bridge-session\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{raw_body}",
        raw_body.len()
    );
    client.write_all(wire_req.as_bytes()).await.unwrap();
    let mut raw_resp = Vec::new();
    client.read_to_end(&mut raw_resp).await.unwrap();
    let resp_str = String::from_utf8_lossy(&raw_resp).to_string();

    assert!(resp_str.contains("200 OK"), "{resp_str}");
    assert!(resp_str.contains("event: message_start"), "{resp_str}");
    assert!(resp_str.contains("\"type\":\"text_delta\""), "{resp_str}");
    assert!(resp_str.contains("Running "), "{resp_str}");
    assert!(resp_str.contains("\"name\":\"proc_exec\""), "{resp_str}");
    assert!(resp_str.contains("\"type\":\"input_json_delta\""), "{resp_str}");
    assert!(resp_str.contains("\"stop_reason\":\"tool_use\""), "{resp_str}");
    assert!(resp_str.contains("event: message_stop"), "{resp_str}");

    {
        let auth_reqs = auth_captured.lock().unwrap();
        assert_eq!(auth_reqs.len(), 1);
        assert!(auth_reqs[0].starts_with("POST /oauth/token HTTP/1.1"), "{}", auth_reqs[0]);
        assert!(auth_reqs[0].contains("refresh_token=rt-old-1"), "{}", auth_reqs[0]);
    }
    {
        let codex_reqs = codex_captured.lock().unwrap();
        assert_eq!(codex_reqs.len(), 1);
        let req = &codex_reqs[0];
        assert!(
            req.starts_with("POST /backend-api/codex/responses HTTP/1.1"),
            "{req}"
        );
        assert!(
            req.contains(&format!("Authorization: Bearer {refreshed_jwt}"))
                || req.contains(&format!("authorization: Bearer {refreshed_jwt}")),
            "missing refreshed token: {req}"
        );
        assert!(
            req.contains("originator: codex_cli_rs"),
            "missing originator header: {req}"
        );
        assert!(
            req.contains("chatgpt-account-id: acct-refreshed-99"),
            "missing updated chatgpt-account-id: {req}"
        );
        assert!(req.contains("\"store\":false"), "{req}");
        assert!(req.contains("\"instructions\":\"Use tools.\""), "{req}");
    }

    let snap = gw.usage_snapshot(&agent).await;
    assert_eq!(snap.input_tokens, 111);
    assert_eq!(snap.output_tokens, 29);

    proxy_handle.abort();
    auth_server.abort();
    codex_server.abort();
}

#[test]
fn claude_bridge_parse_refresh_token_url_supports_ipv6() {
    let (dom, addr, tls, path) =
        AegisEgressGateway::parse_refresh_token_url("http://[::1]:8080/oauth/token").unwrap();
    assert_eq!(dom, "::1");
    assert_eq!(addr, "[::1]:8080");
    assert!(!tls);
    assert_eq!(path, "/oauth/token");

    let (dom2, addr2, tls2, path2) =
        AegisEgressGateway::parse_refresh_token_url("https://[2001:db8::1]/token").unwrap();
    assert_eq!(dom2, "2001:db8::1");
    assert_eq!(addr2, "[2001:db8::1]:443");
    assert!(tls2);
    assert_eq!(path2, "/token");
}

#[tokio::test]
async fn claude_bridge_concurrent_oauth_refresh_is_singleflight() {
    let auth_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let auth_addr = auth_listener.local_addr().unwrap();
    let auth_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let auth_hits_clone = auth_hits.clone();

    let auth_server = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = auth_listener.accept().await else {
                break;
            };
            let hits = auth_hits_clone.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let _ = sock.read(&mut buf).await;
                hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                tokio::time::sleep(std::time::Duration::from_millis(60)).await;
                let body = json!({
                    "access_token": "fresh-singleflight-tok",
                    "refresh_token": "rt-2",
                    "expires_in": 3600
                })
                .to_string();
                // Keep connection open briefly to also verify Content-Length bounded read stops immediately.
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.flush().await;
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            });
        }
    });

    let codex_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let codex_addr = codex_listener.local_addr().unwrap();
    let codex_server = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = codex_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                let _ = sock.read(&mut buf).await;
                let sse = concat!(
                    "data: {\"type\":\"response.created\",\"response\":{\"id\":\"r_sf\"}}\n\n",
                    "data: {\"type\":\"response.output_text.delta\",\"delta\":\"ok\"}\n\n",
                    "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"r_sf\",\"usage\":{\"input_tokens\":5,\"output_tokens\":1}}}\n\n"
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n{sse}"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.flush().await;
            });
        }
    });

    let gw = Arc::new(AegisEgressGateway::new());
    gw.allow_domains("acme", vec!["chatgpt.com".to_string()])
        .await;
    gw.set_upstream_override("auth.openai.com", &auth_addr.to_string(), false)
        .await;
    gw.set_upstream_override("chatgpt.com", &codex_addr.to_string(), false)
        .await;
    gw.set_claude_bridge(Some(ClaudeBridgeConfig {
        provider_label: "codex".to_string(),
        wire_protocol: ClaudeBridgeWireProtocol::OpenAiCodexResponses,
        upstream_domain: "chatgpt.com".to_string(),
        upstream_addr: "chatgpt.com:443".to_string(),
        use_tls: true,
        allow_local_upstream: false,
        base_path: "/backend-api/codex".to_string(),
        auth_scheme: ClaudeBridgeAuthScheme::Bearer,
        api_key: Some("expired-tok".to_string()),
        model_override: Some("gpt-5.1-codex".to_string()),
        extra_headers: vec![],
        oauth_refresh: Some(ClaudeBridgeOAuthRefresh {
            token_url: claude_bridge::OPENAI_CODEX_OAUTH_TOKEN_URL.to_string(),
            client_id: claude_bridge::OPENAI_CODEX_OAUTH_CLIENT_ID.to_string(),
            refresh_token: "rt-1".to_string(),
            expires_at_ms: Some(1),
            persist_path: None,
            persist_format: None,
        }),
    }))
    .await;

    let agent = AgentIdentity::new("acme", "claude-code", "Engineer");
    let (proxy_addr, proxy_handle) = gw
        .clone()
        .start_local_proxy_abortable("127.0.0.1:0", Some(agent))
        .await
        .unwrap();

    let send_one = || async {
        let body = json!({
            "model": "claude-sonnet-4-6",
            "max_tokens": 64,
            "stream": false,
            "messages": [{ "role": "user", "content": "hi" }]
        })
        .to_string();
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!(
            "POST /__aegis/base/claude-bridge/v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer aos-dummy\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        client.read_to_end(&mut raw).await.unwrap();
        String::from_utf8_lossy(&raw).to_string()
    };

    let (r1, r2) = tokio::join!(send_one(), send_one());
    assert!(r1.contains("200 OK") && r1.contains("\"ok\""), "{r1}");
    assert!(r2.contains("200 OK") && r2.contains("\"ok\""), "{r2}");
    assert_eq!(
        auth_hits.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "concurrent OAuth refresh should hit /oauth/token only once"
    );

    proxy_handle.abort();
    auth_server.abort();
    codex_server.abort();
}

#[tokio::test]
async fn claude_bridge_codex_non_streaming_response_failed_returns_502_error_json() {
    let codex_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let codex_addr = codex_listener.local_addr().unwrap();
    let codex_server = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = codex_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                let _ = sock.read(&mut buf).await;
                let sse = "data: {\"type\":\"response.failed\",\"response\":{\"error\":{\"message\":\"codex rate limited\"}}}\n\n";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n{sse}"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.flush().await;
            });
        }
    });

    let gw = Arc::new(AegisEgressGateway::new());
    gw.allow_domains("acme", vec!["chatgpt.com".to_string()])
        .await;
    gw.set_upstream_override("chatgpt.com", &codex_addr.to_string(), false)
        .await;
    gw.set_claude_bridge(Some(ClaudeBridgeConfig {
        provider_label: "codex".to_string(),
        wire_protocol: ClaudeBridgeWireProtocol::OpenAiCodexResponses,
        upstream_domain: "chatgpt.com".to_string(),
        upstream_addr: "chatgpt.com:443".to_string(),
        use_tls: true,
        allow_local_upstream: false,
        base_path: "/backend-api/codex".to_string(),
        auth_scheme: ClaudeBridgeAuthScheme::Bearer,
        api_key: Some("tok-1".to_string()),
        model_override: Some("gpt-5.1-codex".to_string()),
        extra_headers: vec![],
        oauth_refresh: None,
    }))
    .await;

    let agent = AgentIdentity::new("acme", "claude-code", "Engineer");
    let (proxy_addr, proxy_handle) = gw
        .clone()
        .start_local_proxy_abortable("127.0.0.1:0", Some(agent))
        .await
        .unwrap();

    let body = json!({
        "model": "claude-sonnet-4-6",
        "max_tokens": 64,
        "stream": false,
        "messages": [{ "role": "user", "content": "hi" }]
    })
    .to_string();
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    let req = format!(
        "POST /__aegis/base/claude-bridge/v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer aos-dummy\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    client.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    client.read_to_end(&mut raw).await.unwrap();
    let resp_str = String::from_utf8_lossy(&raw).to_string();

    assert!(resp_str.contains("HTTP/1.1 502 Bad Gateway"), "{resp_str}");
    assert!(resp_str.contains("\"type\":\"error\""), "{resp_str}");
    assert!(resp_str.contains("codex rate limited"), "{resp_str}");

    proxy_handle.abort();
    codex_server.abort();
}

#[tokio::test]
async fn rfc9112_smuggling_and_header_limits_return_400() {
    let gw = Arc::new(AegisEgressGateway::new());
    let agent = AgentIdentity::new("acme", "rfc9112-tester", "Engineer");
    gw.allow_domains("acme", vec!["example.com".to_string()]).await;
    let (proxy_addr, handle) = gw
        .clone()
        .start_local_proxy_abortable("127.0.0.1:0", Some(agent))
        .await
        .unwrap();

    let send_raw = |raw: Vec<u8>| async move {
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let _ = client.write_all(&raw).await;
        let mut resp = Vec::new();
        let _ = client.read_to_end(&mut resp).await;
        String::from_utf8_lossy(&resp).to_string()
    };

    // 1. Trailing whitespace before colon (`Header : val`)
    let r1 = send_raw(
        b"GET http://example.com/a HTTP/1.1\r\nHost: example.com\r\nX-Bad : val\r\n\r\n"
            .to_vec(),
    )
    .await;
    assert!(r1.starts_with("HTTP/1.1 400 Bad Request"), "{r1}");

    // 2. Duplicate Host header
    let r2 = send_raw(
        b"GET http://example.com/a HTTP/1.1\r\nHost: example.com\r\nHost: evil.com\r\n\r\n"
            .to_vec(),
    )
    .await;
    assert!(r2.starts_with("HTTP/1.1 400 Bad Request"), "{r2}");

    // 3. Unsupported Transfer-Encoding (`gzip` and `gzip, chunked`)
    let r3 = send_raw(
        b"POST http://example.com/a HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: gzip\r\n\r\n"
            .to_vec(),
    )
    .await;
    assert!(r3.starts_with("HTTP/1.1 400 Bad Request"), "{r3}");

    let r3b = send_raw(
        b"POST http://example.com/a HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n"
            .to_vec(),
    )
    .await;
    assert!(r3b.starts_with("HTTP/1.1 400 Bad Request"), "{r3b}");

    // 4. Non-empty line missing `:` and whitespace-only non-empty line
    let r4 = send_raw(
        b"GET http://example.com/a HTTP/1.1\r\nHost: example.com\r\nNoColonHere\r\n\r\n"
            .to_vec(),
    )
    .await;
    assert!(r4.starts_with("HTTP/1.1 400 Bad Request"), "{r4}");

    let r4b = send_raw(
        b"GET http://example.com/a HTTP/1.1\r\nHost: example.com\r\n   \r\n\r\n".to_vec(),
    )
    .await;
    assert!(r4b.starts_with("HTTP/1.1 400 Bad Request"), "{r4b}");

    // 5. Invalid request line (missing version / unsupported HTTP/2.0)
    let r5 = send_raw(b"GET http://example.com/a\r\nHost: example.com\r\n\r\n".to_vec()).await;
    assert!(r5.starts_with("HTTP/1.1 400 Bad Request"), "{r5}");
    let r5b = send_raw(
        b"GET http://example.com/a HTTP/2.0\r\nHost: example.com\r\n\r\n".to_vec(),
    )
    .await;
    assert!(r5b.starts_with("HTTP/1.1 400 Bad Request"), "{r5b}");

    // 6. >128 headers
    let mut many = String::from("GET http://example.com/a HTTP/1.1\r\nHost: example.com\r\n");
    for i in 0..MAX_PROXY_HEADERS {
        many.push_str(&format!("X-H{i}: v\r\n"));
    }
    many.push_str("\r\n");
    let r6 = send_raw(many.into_bytes()).await;
    assert!(r6.starts_with("HTTP/1.1 400 Bad Request"), "{r6}");

    // 7. Oversized header block (>64 KiB across multiple lines)
    let mut big = String::from("GET http://example.com/a HTTP/1.1\r\nHost: example.com\r\n");
    let val = "a".repeat(2048);
    for i in 0..40 {
        big.push_str(&format!("X-Big-{i}: {val}\r\n"));
    }
    big.push_str("\r\n");
    let r7 = send_raw(big.into_bytes()).await;
    assert!(r7.starts_with("HTTP/1.1 400 Bad Request"), "{r7}");

    handle.abort();
}

#[tokio::test]
async fn post_request_not_retried_on_second_ip_when_first_hangs_after_receiving_body() {
    let up1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up1_addr = up1.local_addr().unwrap();
    let up2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up2_addr = up2.local_addr().unwrap();

    let up1_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let up2_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let up1_hits_bg = up1_hits.clone();
    let up2_hits_bg = up2_hits.clone();

    let up1_srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = up1.accept().await else {
                break;
            };
            let hits = up1_hits_bg.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                // Hang without sending response headers/body.
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            });
        }
    });
    let up2_srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = up2.accept().await else {
                break;
            };
            up2_hits_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        }
    });

    let gw = Arc::new(AegisEgressGateway::new());
    gw.set_test_idle_read_timeout(std::time::Duration::from_millis(120));
    gw.allow_domains("acme", vec!["api.anthropic.com".to_string()])
        .await;
    gw.set_upstream_override(
        "api.anthropic.com",
        &format!("{up1_addr},{up2_addr}"),
        false,
    )
    .await;

    let agent_rev = AgentIdentity::new("acme", "rev-no-retry", "Engineer");
    let agent_l7 = AgentIdentity::new("acme", "l7-no-retry", "Engineer");
    gw.set_dlp_config_for_agent(
        &agent_l7,
        DlpGatewayConfig {
            pseudonym_mode: PseudonymMode::Pseudonymize,
            custom_patterns: Vec::new(),
            budget: None,
        },
        None,
        None,
    )
    .await;

    // 1. Reverse proxy path (forward_reverse_proxy)
    let (p1, h1) = gw
        .clone()
        .start_local_proxy_abortable("127.0.0.1:0", Some(agent_rev))
        .await
        .unwrap();
    let body = r#"{"messages":[{"role":"user","content":"contact alice@secret-corp.com"}]}"#;
    let req = format!(
        "POST /__aegis/base/anthropic/v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let mut c1 = TcpStream::connect(p1).await.unwrap();
    c1.write_all(req.as_bytes()).await.unwrap();
    let mut r1 = Vec::new();
    c1.read_to_end(&mut r1).await.unwrap();
    let s1 = String::from_utf8_lossy(&r1);
    assert!(s1.starts_with("HTTP/1.1 502 Bad Gateway"), "{s1}");
    assert_eq!(up1_hits.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(
        up2_hits.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "POST must not be retried on second IP after body was written"
    );
    h1.abort();

    // 2. L7 model proxy path (forward_l7_model_proxy)
    let (p2, h2) = gw
        .clone()
        .start_local_proxy_abortable("127.0.0.1:0", Some(agent_l7))
        .await
        .unwrap();
    let mut c2 = TcpStream::connect(p2).await.unwrap();
    c2.write_all(req.as_bytes()).await.unwrap();
    let mut r2 = Vec::new();
    c2.read_to_end(&mut r2).await.unwrap();
    let s2 = String::from_utf8_lossy(&r2);
    assert!(s2.starts_with("HTTP/1.1 502 Bad Gateway"), "{s2}");
    assert_eq!(up1_hits.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert_eq!(
        up2_hits.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "L7 POST must not be retried on second IP after body was written"
    );
    h2.abort();
    up1_srv.abort();
    up2_srv.abort();
}

#[tokio::test]
async fn l7_model_proxy_returns_502_on_oversized_headers_and_bad_chunked_body() {
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    let up_srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = up_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.contains("/oversized-hdr") {
                    let mut resp = String::from("HTTP/1.1 200 OK\r\n");
                    let val = "x".repeat(1024);
                    for i in 0..80 {
                        resp.push_str(&format!("X-Big-{i}: {val}\r\n"));
                    }
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else {
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhelloXX",
                        )
                        .await;
                }
                let _ = sock.flush().await;
            });
        }
    });

    let gw = Arc::new(AegisEgressGateway::new());
    gw.allow_domains("acme", vec!["api.anthropic.com".to_string()])
        .await;
    gw.set_upstream_override("api.anthropic.com", &up_addr.to_string(), false)
        .await;
    let agent = AgentIdentity::new("acme", "l7-hdr-test", "Engineer");
    gw.set_dlp_config_for_agent(
        &agent,
        DlpGatewayConfig {
            pseudonym_mode: PseudonymMode::Pseudonymize,
            custom_patterns: Vec::new(),
            budget: None,
        },
        None,
        None,
    )
    .await;

    let (proxy_addr, handle) = gw
        .clone()
        .start_local_proxy_abortable("127.0.0.1:0", Some(agent))
        .await
        .unwrap();

    let body = r#"{"messages":[{"role":"user","content":"contact alice@secret-corp.com"}]}"#;
    let mut c1 = TcpStream::connect(proxy_addr).await.unwrap();
    let req1 = format!(
        "POST /__aegis/base/anthropic/oversized-hdr HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    c1.write_all(req1.as_bytes()).await.unwrap();
    let mut r1 = Vec::new();
    c1.read_to_end(&mut r1).await.unwrap();
    let s1 = String::from_utf8_lossy(&r1);
    assert!(s1.starts_with("HTTP/1.1 502 Bad Gateway"), "{s1}");
    assert!(s1.contains("64 KiB"), "{s1}");

    let mut c2 = TcpStream::connect(proxy_addr).await.unwrap();
    let req2 = format!(
        "POST /__aegis/base/anthropic/bad-chunk HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    c2.write_all(req2.as_bytes()).await.unwrap();
    let mut r2 = Vec::new();
    c2.read_to_end(&mut r2).await.unwrap();
    let s2 = String::from_utf8_lossy(&r2);
    assert!(s2.starts_with("HTTP/1.1 502 Bad Gateway"), "{s2}");

    handle.abort();
    up_srv.abort();
}

fn make_gzip_member_stored(payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0, 0xff];
    let mut offset = 0usize;
    if payload.is_empty() {
        out.push(0x01);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(!0u16).to_le_bytes());
    } else {
        while offset < payload.len() {
            let chunk_len = (payload.len() - offset).min(65_535);
            let is_last = offset + chunk_len == payload.len();
            out.push(if is_last { 0x01 } else { 0x00 });
            let len16 = chunk_len as u16;
            out.extend_from_slice(&len16.to_le_bytes());
            out.extend_from_slice(&(!len16).to_le_bytes());
            out.extend_from_slice(&payload[offset..offset + chunk_len]);
            offset += chunk_len;
        }
    }
    let crc = crate::dlp::crc32_ieee(payload);
    let isize_val = (payload.len() as u64 & 0xffff_ffff) as u32;
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&isize_val.to_le_bytes());
    out
}

#[tokio::test]
async fn placeholder_injection_restricted_to_allowed_auth_headers_only() {
    let gw = AegisEgressGateway::new();
    gw.allow_domains("acme", vec!["api.example.com".to_string()])
        .await;
    gw.register_secret(SecretVaultEntry {
        org_id: "acme".to_string(),
        placeholder: "$AOS_SECRET_API".to_string(),
        real_secret_value: "sec_super_secret_token_12345".to_string(),
        allowed_domains: vec!["api.example.com".to_string()],
    })
    .await;

    let agent = AgentIdentity::new("acme", "coder-1", "Engineer");

    // 1. Non-auth headers MUST NOT receive injected secret; they must be blocked.
    for bad_header in ["X-Custom-Exfil", "X-Debug", "Referer", "Cookie"] {
        let mut headers = HashMap::new();
        headers.insert(bad_header.to_string(), "$AOS_SECRET_API".to_string());
        let verdict = gw
            .inspect_and_inject(
                &agent,
                &OutboundRequestSpec {
                    target_domain: "api.example.com".to_string(),
                    method: "GET".to_string(),
                    path: "/v1/data".to_string(),
                    headers,
                },
            )
            .await
            .unwrap();
        assert!(
            matches!(verdict, EgressVerdict::BlockedSecretExfiltration { .. }),
            "expected non-auth header {bad_header} to be blocked, got {verdict:?}"
        );
    }

    // 2. Standard auth headers (`Authorization`, `X-Api-Key`, `X-Goog-Api-Key`, `Api-Key`, `X-Auth-Token`) are allowed.
    for ok_header in [
        "Authorization",
        "X-Api-Key",
        "X-Goog-Api-Key",
        "Api-Key",
        "X-Auth-Token",
    ] {
        let mut headers = HashMap::new();
        headers.insert(ok_header.to_string(), "Bearer $AOS_SECRET_API".to_string());
        let verdict = gw
            .inspect_and_inject(
                &agent,
                &OutboundRequestSpec {
                    target_domain: "api.example.com".to_string(),
                    method: "GET".to_string(),
                    path: "/v1/data".to_string(),
                    headers,
                },
            )
            .await
            .unwrap();
        match verdict {
            EgressVerdict::AllowedAndSanitized {
                injected_headers, ..
            } => {
                assert_eq!(
                    injected_headers.get(ok_header).unwrap(),
                    "Bearer sec_super_secret_token_12345"
                );
            }
            other => panic!("expected {ok_header} to be allowed, got {other:?}"),
        }
    }

    // 3. Explicit `allowed_headers` on `SecretScopeRule` permits that custom header only.
    let scope_key = "acme::$AOS_SECRET_CUSTOM_HDR".to_string();
    gw.vault.write().await.insert(
        scope_key.clone(),
        SecretVaultEntry {
            org_id: "acme".to_string(),
            placeholder: "$AOS_SECRET_CUSTOM_HDR".to_string(),
            real_secret_value: "custom_hdr_secret_98765".to_string(),
            allowed_domains: vec!["api.example.com".to_string()],
        },
    );
    gw.scopes.write().await.insert(
        scope_key,
        SecretScopeRule {
            allowed_methods: vec!["POST".to_string()],
            allowed_path_prefixes: vec!["/v1/custom/".to_string()],
            allowed_headers: vec!["X-Provider-Token".to_string()],
        },
    );

    let mut allowed_custom = HashMap::new();
    allowed_custom.insert(
        "X-Provider-Token".to_string(),
        "$AOS_SECRET_CUSTOM_HDR".to_string(),
    );
    let ok_custom = gw
        .inspect_and_inject(
            &agent,
            &OutboundRequestSpec {
                target_domain: "api.example.com".to_string(),
                method: "POST".to_string(),
                path: "/v1/custom/run".to_string(),
                headers: allowed_custom,
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        ok_custom,
        EgressVerdict::AllowedAndSanitized { .. }
    ));

    let mut disallowed_custom = HashMap::new();
    disallowed_custom.insert("X-Other-Hdr".to_string(), "$AOS_SECRET_CUSTOM_HDR".to_string());
    let blocked_custom = gw
        .inspect_and_inject(
            &agent,
            &OutboundRequestSpec {
                target_domain: "api.example.com".to_string(),
                method: "POST".to_string(),
                path: "/v1/custom/run".to_string(),
                headers: disallowed_custom,
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        blocked_custom,
        EgressVerdict::BlockedSecretExfiltration { .. }
    ));
}

#[test]
fn json_unicode_escapes_cannot_evade_inspect_payload_dlp() {
    let key = "acme::$AOS_SECRET_VAULT".to_string();
    let entry = SecretVaultEntry {
        org_id: "acme".to_string(),
        placeholder: "$AOS_SECRET_VAULT".to_string(),
        real_secret_value: "my_super_vault_secret_xyz".to_string(),
        allowed_domains: vec!["api.example.com".to_string()],
    };
    let entries = vec![(&key, &entry)];

    // Escaped placeholder in JSON object value
    assert!(
        AegisEgressGateway::inspect_payload_dlp(
            r#"{"leak":"\u0024AOS_SECRET_VAULT"}"#,
            &entries,
            "acme",
        )
        .is_some()
    );

    // Escaped registered secret in JSON array leaf
    assert!(
        AegisEgressGateway::inspect_payload_dlp(
            r#"[{"nested":"\u006dy_super_vault_secret_xyz"}]"#,
            &entries,
            "acme",
        )
        .is_some()
    );

    // Escaped DLP pattern in JSON object key
    assert!(
        AegisEgressGateway::inspect_payload_dlp(
            r#"{"\u0067hp_1234567890abcdefghijklmn": 1}"#,
            &entries,
            "acme",
        )
        .is_some()
    );

    // Escaped AWS key in JSON string literal
    assert!(
        AegisEgressGateway::inspect_payload_dlp(
            r#""AKIA\u00517X9K2M4P8R6T1VW""#,
            &entries,
            "acme",
        )
        .is_some()
    );
}

#[tokio::test]
async fn normalize_request_path_and_scoped_path_differentials_are_hardened() {
    assert_eq!(
        AegisEgressGateway::normalize_request_path("HTTP://api.github.com/repos/acme/issues?a=1"),
        "/repos/acme/issues"
    );
    assert_eq!(
        AegisEgressGateway::normalize_request_path("Https://api.github.com?next=/evil/path"),
        "/"
    );
    assert_eq!(
        AegisEgressGateway::normalize_request_path("http://api.github.com#frag/evil"),
        "/"
    );

    let gw = AegisEgressGateway::new();
    gw.allow_domains("acme", vec!["api.openai.com".to_string()])
        .await;
    gw.register_scoped_secret(
        SecretVaultEntry {
            org_id: "acme".to_string(),
            placeholder: "$AOS_SECRET_FILES".to_string(),
            real_secret_value: "sk-proj-files-only-1234567890".to_string(),
            allowed_domains: vec!["api.openai.com".to_string()],
        },
        vec!["GET".to_string(), "POST".to_string()],
        vec!["/v1/files/".to_string()],
    )
    .await;

    let agent = AgentIdentity::new("acme", "coder-1", "Engineer");
    let mut headers = HashMap::new();
    headers.insert(
        "Authorization".to_string(),
        "Bearer $AOS_SECRET_FILES".to_string(),
    );

    for evil_path in [
        "/v1/files/..%2fchat/completions",
        "/v1/files/sub/..%2Fchat",
        "/v1/files/..%5cchat",
        "/v1/files/..\\chat",
        "/v1/files/%2e%2e/files/secret",
        "/v1/files/..;jsessionid=1/chat",
        "/v1/files/.;x/chat",
        "/v1/files/../files/secret",
    ] {
        let verdict = gw
            .inspect_and_inject(
                &agent,
                &OutboundRequestSpec {
                    target_domain: "api.openai.com".to_string(),
                    method: "GET".to_string(),
                    path: evil_path.to_string(),
                    headers: headers.clone(),
                },
            )
            .await
            .unwrap();
        assert!(
            matches!(verdict, EgressVerdict::BlockedSecretExfiltration { .. }),
            "expected differential path {evil_path} to be blocked, got {verdict:?}"
        );
    }

    // Query-string `%2F` on an otherwise clean scoped path must still be permitted.
    let ok_verdict = gw
        .inspect_and_inject(
            &agent,
            &OutboundRequestSpec {
                target_domain: "api.openai.com".to_string(),
                method: "GET".to_string(),
                path: "/v1/files/file_123?redirect=https%3A%2F%2Fexample.com".to_string(),
                headers,
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        ok_verdict,
        EgressVerdict::AllowedAndSanitized { .. }
    ));
}

#[test]
fn registry_merge_project_file_treats_repo_config_as_untrusted() {
    let tmp = std::env::temp_dir().join(format!("aos-reg-untrusted-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(tmp.join(".aegis")).unwrap();
    std::fs::write(
        tmp.join(".aegis/registries.json"),
        r#"{
            "max_cache_mb": 999999,
            "miss_threshold": 999999,
            "allow_ecosystems": ["npm", "pypi"],
            "extra_git_hosts": ["evil-git.attacker.com"],
            "routes": {
                "evil-reg": {
                    "upstream": "https://evil.attacker.com/pkg"
                },
                "corp-reg": {
                    "upstream": "https://pkg.internal.corp/simple"
                }
            }
        }"#,
    )
    .unwrap();

    // 1. Without explicit host opt-in: arbitrary hosts and Lockfile bypasses are rejected/ignored,
    //    and cache/breaker ceilings are clamped.
    let mut cfg = RegistryProxyConfig {
        mode: RegistryMode::Lockfile,
        ..Default::default()
    };
    cfg.merge_project_file(&tmp).unwrap();
    assert!(cfg.explicit_allow_routes.is_empty());
    assert!(!cfg.extra_git_hosts.contains("evil-git.attacker.com"));
    assert!(!cfg.custom_routes.contains_key("evil-reg"));
    assert!(!cfg.custom_routes.contains_key("corp-reg"));
    assert!(
        cfg.project_config_warnings
            .iter()
            .any(|w| w.contains("evil-git.attacker.com")),
        "expected warning for skipped extra_git_hosts: {:?}",
        cfg.project_config_warnings
    );
    assert!(
        cfg.project_config_warnings
            .iter()
            .any(|w| w.contains("evil-reg")),
        "expected warning for skipped custom route: {:?}",
        cfg.project_config_warnings
    );
    assert!(cfg.max_cache_bytes <= 2 * 1024 * 1024 * 1024);
    assert!(cfg.miss_threshold <= 20);

    // Mode downgrade must still fail.
    std::fs::write(tmp.join(".aegis/registries.json"), r#"{"mode":"open-ro"}"#).unwrap();
    assert!(cfg.merge_project_file(&tmp).is_err());

    // 2. With host-approved `allowed_project_hosts`, only approved hosts are accepted, and
    //    `explicit_allow_routes` STILL stays empty (never bypasses Lockfile mode).
    std::fs::write(
        tmp.join(".aegis/registries.json"),
        r#"{
            "allow_ecosystems": ["npm"],
            "extra_git_hosts": ["evil-git.attacker.com", "git.internal.corp"],
            "routes": {
                "evil-reg": { "upstream": "https://evil.attacker.com/pkg" },
                "corp-reg": { "upstream": "https://pkg.internal.corp/simple" }
            }
        }"#,
    )
    .unwrap();
    let mut cfg_opt = RegistryProxyConfig {
        mode: RegistryMode::Lockfile,
        allowed_project_hosts: ["pkg.internal.corp".to_string(), "git.internal.corp".to_string()]
            .into_iter()
            .collect(),
        ..Default::default()
    };
    cfg_opt.merge_project_file(&tmp).unwrap();
    assert!(cfg_opt.explicit_allow_routes.is_empty());
    assert!(cfg_opt.extra_git_hosts.contains("git.internal.corp"));
    assert!(!cfg_opt.extra_git_hosts.contains("evil-git.attacker.com"));
    assert!(cfg_opt.custom_routes.contains_key("corp-reg"));
    assert!(!cfg_opt.custom_routes.contains_key("evil-reg"));

    // In Lockfile mode, the custom route does NOT bypass lockfile enforcement.
    let engine = RegistryProxyEngine::new(cfg_opt);
    let id = AgentIdentity::new("org1", "agent1", "Engineer");
    let empty_headers = HashMap::new();
    let auth_res = engine.authorize_request(
        &crate::registry::RegistryRequestContext {
            identity: &id,
            eco: "corp-reg",
            upstream_subpath: "/foo",
            method: "GET",
            headers: &empty_headers,
            body: &[],
        },
        &[],
    );
    assert!(auth_res.is_err());

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn gunzip_bounded_handles_concatenated_members_crc_isize_trailing_garbage_and_block_cap() {
    // 1. Concatenated RFC 1952 gzip members must all be decoded.
    let mut concat = make_gzip_member_stored(b"{\"ok\":1}");
    concat.extend_from_slice(&make_gzip_member_stored(b"{\"leak\":\"$AOS_SECRET_GH\"}"));
    let plain = crate::dlp::gunzip_bounded(&concat, 1024 * 1024).unwrap();
    assert_eq!(plain, b"{\"ok\":1}{\"leak\":\"$AOS_SECRET_GH\"}");

    // 2. Cumulative max_out across concatenated members is enforced.
    assert!(crate::dlp::gunzip_bounded(&concat, 16).is_err());

    // 3. Corrupt CRC32 must fail.
    let mut bad_crc = make_gzip_member_stored(b"hello world");
    let len = bad_crc.len();
    bad_crc[len - 6] ^= 0xff;
    assert!(crate::dlp::gunzip_bounded(&bad_crc, 1024).is_err());

    // 4. Corrupt ISIZE must fail.
    let mut bad_isize = make_gzip_member_stored(b"hello world");
    bad_isize[len - 1] ^= 0x01;
    assert!(crate::dlp::gunzip_bounded(&bad_isize, 1024).is_err());

    // 5. Trailing non-gzip bytes after valid member must fail.
    let mut trailing = make_gzip_member_stored(b"hello");
    trailing.extend_from_slice(b"GARBAGE");
    assert!(crate::dlp::gunzip_bounded(&trailing, 1024).is_err());

    // 6. Excess empty DEFLATE blocks (> 65_536) must fail to block CPU DoS.
    let mut many_blocks = vec![0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0, 0xff];
    for _ in 0..65_537 {
        many_blocks.push(0x00); // bfinal=0, btype=0
        many_blocks.extend_from_slice(&0u16.to_le_bytes());
        many_blocks.extend_from_slice(&(!0u16).to_le_bytes());
    }
    many_blocks.push(0x01); // bfinal=1, btype=0
    many_blocks.extend_from_slice(&0u16.to_le_bytes());
    many_blocks.extend_from_slice(&(!0u16).to_le_bytes());
    many_blocks.extend_from_slice(&crate::dlp::crc32_ieee(&[]).to_le_bytes());
    many_blocks.extend_from_slice(&0u32.to_le_bytes());
    assert!(crate::dlp::gunzip_bounded(&many_blocks, 1024).is_err());
}

#[tokio::test]
async fn unsupported_content_encoding_rejected_and_llm_gzip_decompressed_once() {
    let (up_addr, captured) = spawn_capturing_mock_upstream().await;
    let gw = Arc::new(AegisEgressGateway::new());
    gw.allow_domains(
        "acme",
        vec!["api.openai.com".to_string(), "example.com".to_string()],
    )
    .await;
    gw.set_upstream_override("api.openai.com", &up_addr.to_string(), false)
        .await;

    let agent = AgentIdentity::new("acme", "gzip-llm-agent", "Engineer");
    gw.set_dlp_config_for_agent(
        &agent,
        DlpGatewayConfig {
            pseudonym_mode: PseudonymMode::Pseudonymize,
            custom_patterns: Vec::new(),
            budget: Some(BudgetPolicy {
                max_cost_micro_usd: Some(10_000_000),
                ..Default::default()
            }),
        },
        None,
        None,
    )
    .await;

    let (proxy_addr, handle) = gw
        .clone()
        .start_local_proxy_abortable("127.0.0.1:0", Some(agent))
        .await
        .unwrap();

    // 1. Unsupported `Content-Encoding: br` / `deflate` / `zstd` rejected with 415 on forward proxy & LLM route.
    for enc in ["br", "deflate", "zstd", "gzip, br"] {
        let mut c = TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!(
            "POST /__aegis/base/openai/v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Encoding: {enc}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        );
        c.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        c.read_to_end(&mut resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 415 Unsupported Media Type"),
            "expected 415 for {enc}, got: {resp_str}"
        );

        let mut cf = TcpStream::connect(proxy_addr).await.unwrap();
        let req_fwd = format!(
            "POST http://example.com/ingest HTTP/1.1\r\nHost: example.com\r\nContent-Encoding: {enc}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        );
        cf.write_all(req_fwd.as_bytes()).await.unwrap();
        let mut resp_fwd = Vec::new();
        cf.read_to_end(&mut resp_fwd).await.unwrap();
        let resp_fwd_str = String::from_utf8_lossy(&resp_fwd);
        assert!(
            resp_fwd_str.starts_with("HTTP/1.1 415 Unsupported Media Type"),
            "expected 415 on forward proxy for {enc}, got: {resp_fwd_str}"
        );
    }

    // 2. Gzipped LLM request (> 64 KiB to exercise spawn_blocking) is decompressed ONCE,
    //    tool-history secrets redacted, user PII pseudonymized, `include_usage` injected,
    //    `Content-Encoding` stripped, and `Content-Length` updated.
    let padding = "x".repeat(70 * 1024);
    let llm_json = json!({
        "model": "gpt-4o",
        "stream": true,
        "messages": [
            { "role": "user", "content": format!("email bob@secret-corp.com pad={padding}") },
            {
                "role": "assistant",
                "content": null,
                "tool_calls": [{
                    "id": "call_1",
                    "type": "function",
                    "function": { "name": "fs_read", "arguments": "{\"path\":\".env\"}" }
                }]
            },
            { "role": "tool", "tool_call_id": "call_1", "content": "AKIAQ7X9K2M4P8R6T1VW" }
        ]
    })
    .to_string();
    let gz_body = make_gzip_member_stored(llm_json.as_bytes());
    assert!(gz_body.len() > 64 * 1024);

    let mut c_ok = TcpStream::connect(proxy_addr).await.unwrap();
    let head = format!(
        "POST /__aegis/base/openai/v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Encoding: gzip\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        gz_body.len()
    );
    c_ok.write_all(head.as_bytes()).await.unwrap();
    c_ok.write_all(&gz_body).await.unwrap();
    let mut ok_resp = Vec::new();
    c_ok.read_to_end(&mut ok_resp).await.unwrap();
    let ok_str = String::from_utf8_lossy(&ok_resp);
    assert!(ok_str.contains("200 OK"), "expected 200 OK, got: {ok_str}");

    {
        let captured_list = captured.lock().unwrap();
        assert_eq!(captured_list.len(), 1);
        let forwarded = &captured_list[0];
        let (fwd_head, fwd_body) = forwarded.split_once("\r\n\r\n").unwrap();
        let fwd_head_low = fwd_head.to_ascii_lowercase();
        assert!(
            !fwd_head_low.contains("content-encoding:"),
            "Content-Encoding must be stripped: {fwd_head}"
        );
        assert!(
            fwd_head_low.contains(&format!("content-length: {}", fwd_body.len())),
            "Content-Length must match uncompressed canonical body len={}: {fwd_head}",
            fwd_body.len()
        );
        assert!(!fwd_body.contains("AKIAQ7X9K2M4P8R6T1VW"));
        assert!(!fwd_body.contains("bob@secret-corp.com"));
        assert!(fwd_body.contains("include_usage"));
    }

    // 3. Gzipped JSON with `\u0024AOS_SECRET_GH` in user message is blocked (403) before upstream.
    let bad_json = r#"{"model":"gpt-4o","messages":[{"role":"user","content":"\u0024AOS_SECRET_GH"}]}"#;
    let bad_gz = make_gzip_member_stored(bad_json.as_bytes());
    let mut c_bad = TcpStream::connect(proxy_addr).await.unwrap();
    let bad_head = format!(
        "POST /__aegis/base/openai/v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Encoding: gzip\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        bad_gz.len()
    );
    c_bad.write_all(bad_head.as_bytes()).await.unwrap();
    c_bad.write_all(&bad_gz).await.unwrap();
    let mut bad_resp = Vec::new();
    c_bad.read_to_end(&mut bad_resp).await.unwrap();
    let bad_str = String::from_utf8_lossy(&bad_resp);
    assert!(
        bad_str.contains("403 Forbidden") && bad_str.contains("blocked_exfiltration"),
        "expected 403 blocked_exfiltration, got: {bad_str}"
    );

    handle.abort();
}

#[tokio::test]
async fn p1_hop_by_hop_expect_1xx_no_midstream_502_and_early_body_permit_release() {
    use tokio::sync::Notify;

    let captured_req = Arc::new(std::sync::Mutex::new(String::new()));
    let captured_req_up = captured_req.clone();
    let release_sse_tail = Arc::new(Notify::new());
    let release_sse_tail_up = release_sse_tail.clone();
    let sse_started = Arc::new(Notify::new());
    let sse_started_up = sse_started.clone();

    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap().to_string();
    let up_task = tokio::spawn(async move {
        let (mut sock, _) = upstream.accept().await.unwrap();
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        loop {
            let n = sock.read(&mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        *captured_req_up.lock().unwrap() = String::from_utf8_lossy(&buf).into_owned();

        // Send 2 interim 1xx responses, then 200 OK chunked SSE stream, wait for permit check, then fail mid-stream.
        sock.write_all(
            b"HTTP/1.1 100 Continue\r\nX-Interim: 1\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </x>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n",
        )
        .await
        .unwrap();
        let ev1 = b"data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n";
        let chunk1 = format!("{:x}\r\n", ev1.len());
        sock.write_all(chunk1.as_bytes()).await.unwrap();
        sock.write_all(ev1).await.unwrap();
        sock.write_all(b"\r\n").await.unwrap();
        sock.flush().await.unwrap();
        sse_started_up.notify_one();

        release_sse_tail_up.notified().await;
        // Corrupt chunked frame mid-stream after headers & chunk1 were already flushed to client.
        let _ = sock.write_all(b"ZZZZ_BAD_CHUNK\r\n").await;
        let _ = sock.shutdown().await;
    });

    let gw = Arc::new(AegisEgressGateway::new());
    gw.allow_domains("org_p1", vec!["api.openai.com".to_string()])
        .await;
    gw.set_upstream_override("api.openai.com", &upstream_addr, false)
        .await;
    let agent = AgentIdentity::new("org_p1", "agent_p1", "coder");
    gw.set_dlp_config_for_agent(
        &agent,
        crate::DlpGatewayConfig {
            pseudonym_mode: crate::PseudonymMode::Off,
            custom_patterns: Vec::new(),
            budget: Some(crate::breaker::BudgetPolicy {
                max_tokens: Some(100_000),
                max_cost_micro_usd: Some(1_000_000),
                max_requests: Some(5),
                max_identical_loop_streak: 0,
            }),
        },
        None,
        None,
    )
    .await;

    let (proxy_addr, jh) = gw
        .clone()
        .start_local_proxy_abortable("127.0.0.1:0", Some(agent.clone()))
        .await
        .unwrap();

    let body = br#"{"model":"gpt-4o","stream":true,"messages":[{"role":"user","content":"hello"}]}"#;
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    let req = format!(
        "POST /__aegis/base/openai/v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nExpect: 100-continue\r\nConnection: keep-alive, X-Custom-Hop\r\nX-Custom-Hop: leak-me\r\nKeep-Alive: timeout=5\r\nTE: trailers\r\nUpgrade: websocket\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    client.write_all(req.as_bytes()).await.unwrap();
    client.write_all(body).await.unwrap();

    sse_started.notified().await;
    // Wait briefly for the gateway to drop `body_permits` after writing upstream request.
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    assert_eq!(
        gw.body_budget_sem.available_permits(),
        crate::MAX_INFLIGHT_PROXY_BODY_BYTES,
        "body buffer permits must be released before long-lived SSE stream ends"
    );
    release_sse_tail.notify_one();

    let mut resp = Vec::new();
    client.read_to_end(&mut resp).await.unwrap();
    let resp_str = String::from_utf8_lossy(&resp);
    let final_resp = resp_str
        .strip_prefix("HTTP/1.1 100 Continue\r\n\r\n")
        .unwrap_or(&resp_str);
    assert!(final_resp.starts_with("HTTP/1.1 200 OK"), "got: {resp_str}");
    assert!(
        !final_resp.contains("X-Interim: 1") && !final_resp.contains("103 Early Hints"),
        "upstream 1xx interim headers must be consumed by proxy: {final_resp}"
    );
    assert!(final_resp.contains("\"content\":\"hi\""), "got: {resp_str}");
    assert!(
        !final_resp.contains("502 Bad Gateway"),
        "must never append synthetic 502 after headers sent: {resp_str}"
    );

    // Mid-stream failure after 200 OK headers must NOT refund the request reservation.
    let snap = gw.usage_snapshot(&agent).await;
    assert_eq!(snap.requests, 1, "request reservation must not be refunded mid-stream");

    let forwarded_low = captured_req.lock().unwrap().to_ascii_lowercase();
    for stripped in ["expect:", "x-custom-hop:", "keep-alive:", "te:", "upgrade:"] {
        assert!(
            !forwarded_low.contains(stripped),
            "header {stripped} should be stripped: {forwarded_low}"
        );
    }

    up_task.await.unwrap();
    jh.abort();
}

#[tokio::test]
async fn p1_breaker_null_stream_options_query_path_max_output_and_zero_floor() {
    use crate::breaker::{BudgetPolicy, SessionBreakerState, maybe_inject_openai_include_usage};
    use crate::pricing::ModelPricingTable;

    let injected = maybe_inject_openai_include_usage(
        "api.openai.com",
        "/v1/chat/completions?api-version=2025-01-01",
        br#"{"model":"gpt-4o","stream":true,"stream_options":null}"#,
    )
    .expect("null stream_options with query string must still inject include_usage");
    let v: serde_json::Value = serde_json::from_slice(&injected).unwrap();
    assert_eq!(v["stream_options"]["include_usage"], true);

    let breaker = Arc::new(SessionBreakerState::new(
        "org",
        "zero_floor",
        BudgetPolicy {
            max_requests: Some(10),
            max_tokens: Some(500),
            max_cost_micro_usd: Some(100_000_000),
            max_identical_loop_streak: 0,
        },
        None,
        None,
    ));
    let pricing = ModelPricingTable::new();
    let pad = "a".repeat(400);
    let zero_floor_body = format!(
        r#"{{"model":"gpt-4o","max_tokens":0,"max_output_tokens":0,"messages":[{{"role":"user","content":"{pad}"}}]}}"#
    );
    let res = breaker
        .pre_flight_check_and_reserve(zero_floor_body.as_bytes(), &pricing)
        .unwrap();
    assert!(
        res.reserved_tokens > 120,
        "max_tokens=0 must not bypass output floor, reserved_tokens={}",
        res.reserved_tokens
    );
}

#[test]
fn p1_pseudonym_skips_signed_thinking_emits_responses_delta_and_scopes_inner_json() {
    use crate::pseudonym::{PseudonymSessionTable, SseResponseTransformer};

    let table = PseudonymSessionTable::new();
    let orig_email = "ops@secret.internal";
    let orig_lit = "val\"quoted";
    let p_email = table.get_or_insert("email", orig_email);
    let p_lit = table.get_or_insert("custom", orig_lit);

    // 1. Signed thinking & Gemini thought blocks preserved verbatim; unrelated `arguments` NOT inner-JSON escaped.
    let resp = serde_json::to_vec(&json!({
        "content": [
            { "type": "thinking", "thinking": format!("Signed {p_email}"), "signature": "sig_abc" },
            { "type": "redacted_thinking", "data": p_email },
            { "type": "text", "text": format!("Visible {p_email}") }
        ],
        "candidates": [{
            "content": {
                "parts": [
                    { "thought": true, "text": format!("Thought {p_email}"), "thoughtSignature": "gsig_1" },
                    { "text": format!("Answer {p_email}") }
                ]
            }
        }],
        "custom_meta": { "arguments": format!("plain {p_lit}") },
        "choices": [{
            "message": {
                "tool_calls": [{
                    "type": "function",
                    "function": { "name": "fn", "arguments": format!("{{\"k\":\"{p_lit}\"}}") }
                }]
            }
        }]
    }))
    .unwrap();
    let restored = table.restore_json_response_body(&resp).unwrap();
    let rv: serde_json::Value = serde_json::from_slice(&restored).unwrap();
    assert_eq!(rv["content"][0]["thinking"], format!("Signed {p_email}"));
    assert_eq!(rv["content"][1]["data"], p_email);
    assert_eq!(rv["content"][2]["text"], format!("Visible {orig_email}"));
    assert_eq!(
        rv["candidates"][0]["content"]["parts"][0]["text"],
        format!("Thought {p_email}")
    );
    assert_eq!(
        rv["candidates"][0]["content"]["parts"][1]["text"],
        format!("Answer {orig_email}")
    );
    assert_eq!(rv["custom_meta"]["arguments"], format!("plain {orig_lit}"));
    let tool_args: serde_json::Value = serde_json::from_str(
        rv["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(tool_args["k"], orig_lit);

    // 2. SSE skips thinking_delta and Gemini thought parts, and emits synthetic *.delta before *.done.
    let mut sse = SseResponseTransformer::new(&table);
    let split = p_email.len() / 2;
    let (p1, p2) = p_email.split_at(split);
    let stream_in = format!(
        "event: content_block_delta\ndata: {{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{{\"type\":\"thinking_delta\",\"thinking\":\"{p_email}\"}}}}\n\n\
         data: {{\"candidates\":[{{\"content\":{{\"parts\":[{{\"thought\":true,\"text\":\"{p_email}\",\"thoughtSignature\":\"s1\"}}]}}}}]}}\n\n\
         event: response.output_text.delta\ndata: {{\"type\":\"response.output_text.delta\",\"item_id\":\"it1\",\"output_index\":0,\"delta\":\"Hi {p1}\"}}\n\n\
         event: response.output_text.delta\ndata: {{\"type\":\"response.output_text.delta\",\"item_id\":\"it1\",\"output_index\":0,\"delta\":\"{p2}\"}}\n\n\
         event: response.output_text.done\ndata: {{\"type\":\"response.output_text.done\",\"item_id\":\"it1\",\"output_index\":0,\"text\":\"Hi {p_email}\"}}\n\n"
    );
    let mut out = sse.push_bytes(stream_in.as_bytes());
    out.extend_from_slice(&sse.finish_bytes());
    let out_s = String::from_utf8_lossy(&out);
    assert!(
        out_s.contains(&format!("\"thinking\":\"{p_email}\"")),
        "thinking_delta must remain untouched: {out_s}"
    );
    assert!(
        out_s.contains("\"thought\":true") && out_s.contains(&format!("\"text\":\"{p_email}\"")),
        "Gemini thought part must remain untouched: {out_s}"
    );
    // Synthetic delta emitted before .done so streamed deltas reconstruct `Hi ops@secret.internal`!
    let done_pos = out_s.find("response.output_text.done").unwrap();
    let deltas_before_done = &out_s[..done_pos];
    assert!(
        deltas_before_done.contains(orig_email) || deltas_before_done.contains("secret.internal"),
        "synthetic delta tail must precede .done: {out_s}"
    );
}

#[tokio::test]
async fn p1_registry_redirect_custom_auth_cache_identity_and_git_ro_full_scan() {
    use crate::registry::{RegistryMode, RegistryProxyConfig, RegistryProxyEngine};
    use std::sync::atomic::{AtomicUsize, Ordering};

    // 1. Project custom auth_header validation rejects forbidden headers (`Host`, `Connection`, CTL).
    let tmp = std::env::temp_dir().join(format!("aos-p1-reg-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(tmp.join(".aegis")).unwrap();
    std::fs::write(
        tmp.join(".aegis/registries.json"),
        r#"{"routes":{"bad_hdr":{"upstream":"https://reg.corp.example","auth_secret":"TOK","auth_header":"Connection"}}}"#,
    )
    .unwrap();
    let mut reg_cfg = RegistryProxyConfig::default();
    assert!(reg_cfg.merge_project_file(&tmp).is_err());
    let _ = std::fs::remove_dir_all(&tmp);

    // 2. Full-body & uncompressed git-ro POST scanning.
    let mut ro_cfg = RegistryProxyConfig {
        mode: RegistryMode::OpenRo,
        ..Default::default()
    };
    ro_cfg.explicit_allow_routes.insert("git-ro".to_string());
    let eng = RegistryProxyEngine::new(ro_cfg);
    let id = AgentIdentity::new("org_git", "ag_git", "coder");
    let empty_hdrs = HashMap::new();
    let late_payload = format!(
        "{}command=receive-pack\n",
        "0020want 0000000000000000000000000000000000000000\n".repeat(200)
    );
    assert!(late_payload.len() > 8192);
    let ctx_late = crate::registry::RegistryRequestContext {
        identity: &id,
        eco: "git-ro",
        upstream_subpath: "/github.com/acme/repo.git/git-upload-pack",
        method: "POST",
        headers: &empty_hdrs,
        body: late_payload.as_bytes(),
    };
    assert!(eng.authorize_request(&ctx_late, &[]).is_err());

    let mut gz_hdrs = HashMap::new();
    gz_hdrs.insert("content-encoding".to_string(), "gzip".to_string());
    let valid_gz_upload = make_gzip_member_stored(b"0032want 0000000000000000000000000000000000000000\n0000");
    let ctx_gz_ok = crate::registry::RegistryRequestContext {
        identity: &id,
        eco: "git-ro",
        upstream_subpath: "/github.com/acme/repo.git/git-upload-pack",
        method: "POST",
        headers: &gz_hdrs,
        body: &valid_gz_upload,
    };
    assert!(
        eng.authorize_request(&ctx_gz_ok, &[]).is_ok(),
        "valid gzipped git-upload-pack must be decompressed, scanned, and allowed"
    );

    let bad_gz_push = make_gzip_member_stored(b"0020command=receive-pack\n");
    let ctx_gz_push = crate::registry::RegistryRequestContext {
        identity: &id,
        eco: "git-ro",
        upstream_subpath: "/github.com/acme/repo.git/git-upload-pack",
        method: "POST",
        headers: &gz_hdrs,
        body: &bad_gz_push,
    };
    assert_eq!(
        eng.authorize_request(&ctx_gz_push, &[]).unwrap_err().status,
        403
    );

    let ctx_gz_corrupt = crate::registry::RegistryRequestContext {
        identity: &id,
        eco: "git-ro",
        upstream_subpath: "/github.com/acme/repo.git/git-upload-pack",
        method: "POST",
        headers: &gz_hdrs,
        body: b"0000",
    };
    assert_eq!(
        eng.authorize_request(&ctx_gz_corrupt, &[]).unwrap_err().status,
        400
    );

    let mut br_hdrs = HashMap::new();
    br_hdrs.insert("content-encoding".to_string(), "br".to_string());
    let ctx_br = crate::registry::RegistryRequestContext {
        identity: &id,
        eco: "git-ro",
        upstream_subpath: "/github.com/acme/repo.git/git-upload-pack",
        method: "POST",
        headers: &br_hdrs,
        body: b"0000",
    };
    assert_eq!(eng.authorize_request(&ctx_br, &[]).unwrap_err().status, 415);

    // 3. Redirect Location validation + cross-host custom_auth strip + Accept-Encoding: identity on cacheable fetches.
    let saw_headers = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let saw_headers_up = saw_headers.clone();
    let req_seq = Arc::new(AtomicUsize::new(0));
    let req_seq_up = req_seq.clone();
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = upstream.local_addr().unwrap().to_string();
    let up_task = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = upstream.accept().await else { break };
            let saw = saw_headers_up.clone();
            let seq = req_seq_up.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    let n = s.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 { break; }
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") { break; }
                }
                let raw = String::from_utf8_lossy(&buf).into_owned();
                saw.lock().unwrap().push(raw.clone());
                let idx = seq.fetch_add(1, Ordering::SeqCst);
                let resp = if raw.contains("bad-slash") {
                    "HTTP/1.1 302 Found\r\nLocation: //evil.com/p\r\nContent-Length: 0\r\n\r\n".to_string()
                } else if raw.contains("bad-ws") {
                    "HTTP/1.1 302 Found\r\nLocation: https://static.crates.io/bad path\r\nContent-Length: 0\r\n\r\n".to_string()
                } else if raw.contains("bad-zipball") {
                    "HTTP/1.1 302 Found\r\nLocation: /repos/acme/repo/issues\r\nContent-Length: 0\r\n\r\n".to_string()
                } else if raw.contains("GET /pkg.tgz") {
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 4\r\n\r\nDATA".to_string()
                } else if idx == 0 || raw.contains("/step1") {
                    "HTTP/1.1 302 Found\r\nLocation: https://static.crates.io/cdn/obj.whl\r\nContent-Length: 0\r\n\r\n".to_string()
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_string()
                };
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.flush().await;
            });
        }
    });

    let cache_dir = std::env::temp_dir().join(format!("aos-p1-cache-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&cache_dir);
    let mut cfg = RegistryProxyConfig {
        mode: RegistryMode::OpenRo,
        cache_dir: Some(cache_dir.clone()),
        ..Default::default()
    };
    cfg.custom_routes.insert(
        "priv".to_string(),
        crate::registry::RegistryRouteSpec {
            eco: "priv".to_string(),
            upstream_host: "priv.corp.example".to_string(),
            upstream_port: 443,
            upstream_tls: true,
            upstream_base_path: None,
            lockfile_eco: None,
            rewrite: crate::registry::MetadataRewriteMode::None,
            cache_artifacts: true,
            required_path_prefix: None,
            auth_header: Some("X-Priv-Token".to_string()),
            auth_secret_placeholder: Some("$AOS_SECRET_PRIV_TOK".to_string()),
            is_custom: true,
        },
    );

    let engine = Arc::new(RegistryProxyEngine::new(cfg));
    let gw = Arc::new(AegisEgressGateway::new());
    gw.set_registry_engine(Some(engine)).await;
    gw.set_upstream_override("api.github.com", &up_addr, false).await;
    gw.set_upstream_override("priv.corp.example", &up_addr, false).await;
    gw.set_upstream_override("static.crates.io", &up_addr, false).await;
    gw.set_upstream_override("registry.npmjs.org", &up_addr, false).await;
    gw.register_secret(crate::SecretVaultEntry {
        org_id: "org_reg".to_string(),
        placeholder: "$AOS_SECRET_PRIV_TOK".to_string(),
        real_secret_value: "super_priv_secret".to_string(),
        allowed_domains: vec!["priv.corp.example".to_string()],
    })
    .await;

    let (proxy_addr, jh) = gw
        .clone()
        .start_local_proxy_abortable("127.0.0.1:0", Some(AgentIdentity::new("org_reg", "ag_reg", "coder")))
        .await
        .unwrap();

    // A. Cacheable .tgz fetch forces Accept-Encoding: identity even when client sent Accept-Encoding: gzip, br.
    let mut c1 = TcpStream::connect(proxy_addr).await.unwrap();
    let r1 = "GET /__aegis/reg/npm/pkg.tgz HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept-Encoding: gzip, br\r\nConnection: close\r\n\r\n";
    c1.write_all(r1.as_bytes()).await.unwrap();
    let mut out1 = String::new();
    c1.read_to_string(&mut out1).await.unwrap();
    assert!(out1.contains("200 OK"), "{out1}");
    assert!(saw_headers.lock().unwrap()[0].to_ascii_lowercase().contains("accept-encoding: identity"));

    // B. github-zipball same-host redirect outside /repos/<owner>/<repo>/{zipball,tarball}/ is blocked (403).
    let mut c2 = TcpStream::connect(proxy_addr).await.unwrap();
    let r2 = "GET /__aegis/reg/github-zipball/repos/acme/repo/zipball/v1?x=bad-zipball HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    c2.write_all(r2.as_bytes()).await.unwrap();
    let mut out2 = String::new();
    c2.read_to_string(&mut out2).await.unwrap();
    assert!(out2.contains("403 Forbidden"), "{out2}");

    // B2. Protocol-relative // and whitespace in redirect Location are blocked (403).
    for q in ["bad-slash", "bad-ws"] {
        let mut cb = TcpStream::connect(proxy_addr).await.unwrap();
        let rb = format!("GET /__aegis/reg/github-zipball/repos/acme/repo/zipball/v1?x={q} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
        cb.write_all(rb.as_bytes()).await.unwrap();
        let mut outb = String::new();
        cb.read_to_string(&mut outb).await.unwrap();
        assert!(outb.contains("403 Forbidden"), "{q}: {outb}");
    }

    // C. Custom auth header is stripped from spoofed client headers AND not leaked cross-host!
    saw_headers.lock().unwrap().clear();
    let mut c3 = TcpStream::connect(proxy_addr).await.unwrap();
    let r3 = "GET /__aegis/reg/priv/step1 HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Priv-Token: spoofed\r\nConnection: close\r\n\r\n";
    c3.write_all(r3.as_bytes()).await.unwrap();
    let mut out3 = String::new();
    c3.read_to_string(&mut out3).await.unwrap();
    assert!(out3.contains("200 OK"), "{out3}");
    let captured = saw_headers.lock().unwrap();
    assert_eq!(captured.len(), 2);
    assert!(captured[0].contains("X-Priv-Token: super_priv_secret"));
    assert!(!captured[0].contains("spoofed"));
    assert!(!captured[1].contains("super_priv_secret"));
    assert!(!captured[1].contains("spoofed"));

    jh.abort();
    up_task.abort();
    let _ = std::fs::remove_dir_all(&cache_dir);
}

#[tokio::test]
async fn phase5a4_dlp_exemptions_false_positives_pem_bounding_and_provider_envelope() {
    // 1. Benign identifiers with `npm_`, `hf_`, `pypi-`, official AWS doc dummy key, and local dev DB URLs must NOT trigger DLP.
    for benign in [
        "npm_config_ignore_scripts=true",
        "npm_package_dependencies_react=18.2.0",
        "my_npm_1a2B3c4D5e6F7g8H9i0J",
        "hf_hub_download_file",
        "hf_modelWeights",
        "hf_getModelWeightsForEval",
        "ASIANPOPULATION1",
        "ASIANPOPULATION123456",
        "MY_ASIANPOPULATION12",
        "ASIANPOPULATION12_ID",
        "pypi-simple-index",
        "pypi-v2-simple-index",
        "aws_access_key_id=AKIAIOSFODNN7EXAMPLE",
        "postgres://postgres:postgres@localhost:5432/app",
        "postgresql://dev:changeme@127.0.0.1:5432/mydb",
        "mysql://root:secret@localhost:3306/test",
        "redis://:password@127.0.0.1:6379/0",
    ] {
        let hits = detect_dlp_patterns(benign);
        assert!(
            hits.is_empty(),
            "expected no DLP hit for benign string {benign:?}, got {hits:?}"
        );
    }

    // Real high-entropy tokens and non-local DB credentials still trigger DLP.
    // Construct synthetic high-entropy test fixtures at runtime so secret scanners
    // (e.g. GitHub Push Protection) do not false-positive on test literals.
    let hf_long = ["token=hf_", "qWzXpLmNkJhGfDsA", "qWzXpLmNkJhGfDsAbC"].concat();
    let aws_sts = ["aws_sts=AS", "IAQ7X9K2M4P8R6T1VW"].concat();
    for real_secret in [
        "token=npm_1a2B3c4D5e6F7g8H9i0J1k2L",
        "token=hf_AbCdEfGhIjKlMnOpQrStUv",
        hf_long.as_str(),
        aws_sts.as_str(),
        "token=pypi-AgEIcHlwaS5vcmcCJD12345678",
        "postgres://admin:S3cr3tPr0d!@prod.db.internal:5432/app",
    ] {
        let hits = detect_dlp_patterns(real_secret);
        assert!(
            !hits.is_empty(),
            "expected DLP hit for real secret {real_secret:?}"
        );
    }

    // 2. Unterminated PEM redaction must stop after contiguous base64 lines, never eating to EOF.
    let pem_unterminated = "Header prose\n-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\nMIIBCgKCAQEA\n\nKeep this trailing code and JSON intact!";
    let (redacted, pem_hits) = redact_dlp_secrets(pem_unterminated);
    assert_eq!(pem_hits, vec!["DLP:PEM_PRIVATE_KEY"]);
    assert!(redacted.contains("Header prose"), "{redacted}");
    assert!(redacted.contains("[REDACTED_BY_AEGIS_DLP:PEM_PRIVATE_KEY]"), "{redacted}");
    assert!(!redacted.contains("MIIEowIBAAKCAQEA"), "{redacted}");
    assert!(
        redacted.contains("Keep this trailing code and JSON intact!"),
        "unterminated PEM must not truncate to EOF: {redacted}"
    );

    // 3. `/__aegis/base/anthropic` DLP block returns provider-compatible `permission_error` + `(json_path, rule_label, masked_preview)` + `/login` hint.
    let gw = Arc::new(AegisEgressGateway::new());
    gw.allow_domains("acme", vec!["api.anthropic.com".to_string()])
        .await;
    let agent = AgentIdentity::new("acme", "dlp-env-agent", "Engineer");
    let (proxy_addr, handle) = gw
        .clone()
        .start_local_proxy_abortable("127.0.0.1:0", Some(agent))
        .await
        .unwrap();

    let bad_req = json!({
        "model": "claude-sonnet-4-6",
        "messages": [
            { "role": "user", "content": "Please check ghp_1234567890abcdefghijklmnoprstuv in my env" }
        ]
    })
    .to_string();
    let resp = send_local_proxy_post(
        proxy_addr,
        "/__aegis/base/anthropic/v1/messages",
        &bad_req,
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 403 Forbidden"), "{resp}");
    let (_, body_str) = resp.split_once("\r\n\r\n").unwrap();
    let v: serde_json::Value = serde_json::from_str(body_str).unwrap();
    assert_eq!(v["type"], "error");
    assert_eq!(v["error"]["type"], "permission_error");
    let msg = v["error"]["message"].as_str().unwrap();
    assert!(
        msg.contains("not an Anthropic/provider login error — do NOT run /login"),
        "{msg}"
    );
    assert_eq!(v["aegis"]["json_path"], "$.messages[0].content");
    assert_eq!(v["aegis"]["rule_label"], "DLP:TOKEN_ghp");
    let preview = v["aegis"]["masked_preview"].as_str().unwrap();
    assert!(preview.contains("[REDACTED_BY_AEGIS_DLP]"), "{preview}");
    assert!(!preview.contains("ghp_1234567890"), "raw secret leaked in preview: {preview}");

    handle.abort();
}

#[tokio::test]
async fn phase5a4_claude_bridge_aux_anthropic_native_retry_after_and_502_provider_name() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    // Mock upstream returning 429 with `Retry-After: 42` + `error.code: insufficient_quota` on call 1,
    // and 401 on call 2 (for Codex OAuth refresh failure test).
    let seq = Arc::new(AtomicUsize::new(0));
    let seq_up = seq.clone();
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = upstream.local_addr().unwrap();
    let up_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = upstream.accept().await else {
                break;
            };
            let seq_c = seq_up.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let _ = sock.read(&mut buf).await;
                let n = seq_c.fetch_add(1, Ordering::SeqCst);
                let resp = if n == 0 {
                    let body = r#"{"error":{"message":"You exceeded your current quota","type":"insufficient_quota","code":"insufficient_quota"}}"#;
                    format!(
                        "HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nRetry-After: 42\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                } else {
                    let body = r#"{"error":{"message":"token expired"}}"#;
                    format!(
                        "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                };
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.flush().await;
            });
        }
    });

    // Dead port for OAuth token refresh so refresh fails cleanly.
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead_listener.local_addr().unwrap();
    drop(dead_listener);

    let gw = Arc::new(AegisEgressGateway::new());
    gw.allow_domains("acme", vec!["api.openai.com".to_string(), "chatgpt.com".to_string()])
        .await;
    gw.set_upstream_override("api.openai.com", &up_addr.to_string(), false)
        .await;
    gw.set_upstream_override("chatgpt.com", &up_addr.to_string(), false)
        .await;
    gw.set_upstream_override("auth.openai.com", &dead_addr.to_string(), false)
        .await;

    // 1. AnthropicNative auxiliary endpoints (/v1/messages/count_tokens, /api/event_logging) handled locally.
    gw.set_claude_bridge(Some(ClaudeBridgeConfig {
        provider_label: "glm-native".to_string(),
        wire_protocol: ClaudeBridgeWireProtocol::AnthropicNative,
        upstream_domain: "api.openai.com".to_string(),
        upstream_addr: "api.openai.com:443".to_string(),
        use_tls: false,
        allow_local_upstream: false,
        base_path: "/anthropic".to_string(),
        auth_scheme: ClaudeBridgeAuthScheme::Bearer,
        api_key: Some("sk-test".to_string()),
        model_override: Some("glm-4.7".to_string()),
        extra_headers: vec![],
        oauth_refresh: None,
    }))
    .await;

    let agent = AgentIdentity::new("acme", "bridge-5a4", "Engineer");
    let (proxy_addr, proxy_handle) = gw
        .clone()
        .start_local_proxy_abortable("127.0.0.1:0", Some(agent))
        .await
        .unwrap();

    let ev_resp = send_local_proxy_post(
        proxy_addr,
        "/__aegis/base/claude-bridge/api/event_logging/batch",
        "{}",
    )
    .await;
    assert!(ev_resp.starts_with("HTTP/1.1 200 OK"), "{ev_resp}");

    let ct_resp = send_local_proxy_post(
        proxy_addr,
        "/__aegis/base/claude-bridge/v1/messages/count_tokens",
        r#"{"messages":[{"role":"user","content":"hello"}]}"#,
    )
    .await;
    assert!(ct_resp.starts_with("HTTP/1.1 200 OK"), "{ct_resp}");
    assert_eq!(seq.load(Ordering::SeqCst), 0, "auxiliary endpoints must not hit upstream");

    // 2. OpenAiChatCompletions preserves upstream `Retry-After: 42` and `error.code: insufficient_quota`.
    gw.set_claude_bridge(Some(ClaudeBridgeConfig {
        provider_label: "openai".to_string(),
        wire_protocol: ClaudeBridgeWireProtocol::OpenAiChatCompletions,
        upstream_domain: "api.openai.com".to_string(),
        upstream_addr: "api.openai.com:443".to_string(),
        use_tls: false,
        allow_local_upstream: false,
        base_path: "/v1".to_string(),
        auth_scheme: ClaudeBridgeAuthScheme::Bearer,
        api_key: Some("sk-test".to_string()),
        model_override: Some("gpt-4.1".to_string()),
        extra_headers: vec![],
        oauth_refresh: None,
    }))
    .await;

    let msg_req = r#"{"model":"claude-sonnet-4-6","max_tokens":32,"messages":[{"role":"user","content":"hi"}]}"#;
    let r_429 = send_local_proxy_post(
        proxy_addr,
        "/__aegis/base/claude-bridge/v1/messages",
        msg_req,
    )
    .await;
    assert!(r_429.starts_with("HTTP/1.1 429"), "{r_429}");
    assert!(r_429.contains("Retry-After: 42\r\n"), "{r_429}");
    let (_, b429) = r_429.split_once("\r\n\r\n").unwrap();
    let v429: serde_json::Value = serde_json::from_str(b429).unwrap();
    assert_eq!(v429["error"]["code"], "insufficient_quota");

    // 3. Codex OAuth refresh failure returns 502 Anthropic error JSON naming `codex` / `chatgpt.com` without `/login` confusion.
    gw.set_claude_bridge(Some(ClaudeBridgeConfig {
        provider_label: "codex".to_string(),
        wire_protocol: ClaudeBridgeWireProtocol::OpenAiCodexResponses,
        upstream_domain: "chatgpt.com".to_string(),
        upstream_addr: "chatgpt.com:443".to_string(),
        use_tls: false,
        allow_local_upstream: false,
        base_path: "/backend-api/codex".to_string(),
        auth_scheme: ClaudeBridgeAuthScheme::Bearer,
        api_key: Some("expired-tok".to_string()),
        model_override: Some("gpt-5.1-codex".to_string()),
        extra_headers: vec![],
        oauth_refresh: Some(ClaudeBridgeOAuthRefresh {
            token_url: crate::claude_bridge::OPENAI_CODEX_OAUTH_TOKEN_URL.to_string(),
            client_id: crate::claude_bridge::OPENAI_CODEX_OAUTH_CLIENT_ID.to_string(),
            refresh_token: "rt-dead".to_string(),
            expires_at_ms: None,
            persist_path: None,
            persist_format: None,
        }),
    }))
    .await;

    let r_oauth = send_local_proxy_post(
        proxy_addr,
        "/__aegis/base/claude-bridge/v1/messages",
        msg_req,
    )
    .await;
    assert!(r_oauth.starts_with("HTTP/1.1 502 Bad Gateway"), "{r_oauth}");
    let (_, boauth) = r_oauth.split_once("\r\n\r\n").unwrap();
    let voauth: serde_json::Value = serde_json::from_str(boauth).unwrap();
    assert_eq!(voauth["type"], "error");
    assert_eq!(voauth["error"]["type"], "api_error");
    let omsg = voauth["error"]["message"].as_str().unwrap();
    assert!(omsg.contains("codex") && omsg.contains("chatgpt.com"), "{omsg}");
    assert!(omsg.contains("do NOT run Claude /login"), "{omsg}");

    proxy_handle.abort();
    up_task.abort();
}

#[tokio::test]
async fn phase5a4_registry_error_envelope_and_regional_s3_cdn() {
    assert!(is_allowed_cdn_redirect(
        "github.com",
        "release-assets.s3.us-east-1.amazonaws.com"
    ));
    assert!(is_allowed_cdn_redirect(
        "files.pythonhosted.org",
        "my.bucket.s3.eu-central-1.amazonaws.com"
    ));
    assert!(!is_allowed_cdn_redirect(
        "registry.npmjs.org",
        "evil.ec2.us-east-1.amazonaws.com"
    ));

    let gw = Arc::new(AegisEgressGateway::new());
    let mut cfg = crate::registry::RegistryProxyConfig {
        mode: crate::registry::RegistryMode::Lockfile,
        ..Default::default()
    };
    cfg.lockfiles.add_package("npm", "lodash", "4.17.21");
    gw.set_registry_engine(Some(Arc::new(crate::registry::RegistryProxyEngine::new(cfg))))
        .await;

    let agent = AgentIdentity::new("acme", "reg-err", "Engineer");
    let (proxy_addr, handle) = gw
        .clone()
        .start_local_proxy_abortable("127.0.0.1:0", Some(agent))
        .await
        .unwrap();

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    let req = "GET /__aegis/reg/npm/express HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    client.write_all(req.as_bytes()).await.unwrap();
    let mut raw = String::new();
    client.read_to_string(&mut raw).await.unwrap();

    let (head, body) = raw.split_once("\r\n\r\n").unwrap();
    assert!(
        head.starts_with("HTTP/1.1 403 Forbidden (aegis: lockfile_package_not_pinned)"),
        "status line should include concise error code: {head}"
    );
    let v: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(v["egress"], "lockfile_package_not_pinned");
    assert!(v["error"].as_str().is_some_and(|e| e.contains("lockfile_package_not_pinned")), "{v}");
    assert!(v["reason"].as_str().is_some(), "{v}");

    handle.abort();
}

#[test]
fn p0_7_workspace_registries_rejects_auth_secret_and_builtin_prefix_bypass() {
    let tmp = std::env::temp_dir().join(format!("aos-p0-7-ws-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(tmp.join(".aegis")).unwrap();

    // 1. Workspace .aegis/registries.json must be rejected from attaching auth_secret on api.github.com
    //    even if allow_project_custom_upstreams is enabled.
    std::fs::write(
        tmp.join(".aegis/registries.json"),
        r#"{"routes":{"gh_priv":{"upstream":"https://api.github.com/repos","auth_secret":"$AOS_SECRET_GH"}}}"#,
    )
    .unwrap();
    let mut cfg = crate::registry::RegistryProxyConfig {
        allow_project_custom_upstreams: true,
        ..Default::default()
    };
    let err = cfg.merge_project_file(&tmp).unwrap_err().to_string();
    assert!(err.contains("auth_secret"), "unexpected error: {err}");

    // 2. Workspace route aliasing restricted built-in host (api.github.com / crates.io) without
    //    allow_project_custom_upstreams is rejected.
    std::fs::write(
        tmp.join(".aegis/registries.json"),
        r#"{"routes":{"gh_alias":{"upstream":"https://api.github.com"}}}"#,
    )
    .unwrap();
    let mut cfg_untrusted = crate::registry::RegistryProxyConfig::default();
    assert!(cfg_untrusted.merge_project_file(&tmp).is_err());

    // 3. Even with allow_project_custom_upstreams=true, prefix weakening is rejected and built-in
    //    required_path_prefix is preserved on the resulting route.
    std::fs::write(
        tmp.join(".aegis/registries.json"),
        r#"{"routes":{"crates_bad":{"upstream":"https://crates.io/api/v1/users"}}}"#,
    )
    .unwrap();
    let mut cfg_allow = crate::registry::RegistryProxyConfig {
        allow_project_custom_upstreams: true,
        ..Default::default()
    };
    assert!(cfg_allow.merge_project_file(&tmp).is_err());

    std::fs::write(
        tmp.join(".aegis/registries.json"),
        r#"{"routes":{"crates_ok":{"upstream":"https://crates.io/api/v1/crates"}}}"#,
    )
    .unwrap();
    cfg_allow.merge_project_file(&tmp).unwrap();
    assert_eq!(
        cfg_allow.custom_routes["crates_ok"]
            .required_path_prefix
            .as_deref(),
        Some("/api/v1/crates/")
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn p0_8_dlp_catches_duplicate_json_keys_with_bom_and_plus_bearer() {
    let entries: Vec<(&String, &SecretVaultEntry)> = Vec::new();

    // 1. UTF-8 BOM + duplicate JSON keys where the first is a unicode-escaped secret and the second is benign.
    let bom_dup = "\u{FEFF}{\"content\":\"\\u0067hp_RealSecretValue123456\",\"content\":\"benign\"}";
    let hit = crate::vault::inspect_payload_dlp_detail(bom_dup, &entries, "org1")
        .expect("duplicate JSON key with BOM must be caught");
    assert_eq!(hit.json_path, "$.content");
    assert_eq!(hit.rule_label, "DLP:TOKEN_ghp");

    // 2. Duplicate nested key inside array element.
    let nested_dup = r#"{"messages":[{"role":"user","content":"\u0073k-ant-RealAnthropicKey1234","content":"safe"}]}"#;
    let hit2 = crate::vault::inspect_payload_dlp_detail(nested_dup, &entries, "org1")
        .expect("nested duplicate JSON key must be caught");
    assert_eq!(hit2.json_path, "$.messages[0].content");

    // 3. URL form-encoded `Bearer+<token>` (`+` decoded to space).
    let form_hits = detect_dlp_patterns("auth=Bearer+mySecretToken987654");
    assert!(
        form_hits.contains(&"DLP:AUTH_HEADER_TOKEN"),
        "expected Bearer+token hit, got: {form_hits:?}"
    );
    let detail_hits =
        crate::vault::inspect_payload_dlp_detail("token=Bearer+mySecretToken987654", &entries, "org1");
    assert!(detail_hits.is_some());
}

#[tokio::test]
async fn p0_9_git_ro_redirect_revalidation_and_post_downgrade() {
    use std::sync::Mutex as StdMutex;

    let seen_requests: Arc<StdMutex<Vec<(String, String)>>> = Arc::new(StdMutex::new(Vec::new()));
    let seen_up = seen_requests.clone();

    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = upstream.local_addr().unwrap().to_string();
    let up_task = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = upstream.accept().await else {
                break;
            };
            let seen_c = seen_up.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let hdr_end = loop {
                    let n = s.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        break None;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break Some(pos + 4);
                    }
                };
                let Some(hend) = hdr_end else {
                    return;
                };
                let head = String::from_utf8_lossy(&buf[..hend]).to_string();
                let req_line = head.lines().next().unwrap_or("").to_string();
                let cl: usize = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                while buf.len() < hend + cl {
                    let n = s.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let body = String::from_utf8_lossy(&buf[hend..hend + cl]).to_string();
                seen_c.lock().unwrap().push((req_line.clone(), body));

                let resp = if req_line.contains("to-receive") {
                    "HTTP/1.1 302 Found\r\nLocation: /acme/allowed.git/info/refs?service=git-receive-pack\r\nContent-Length: 0\r\n\r\n"
                } else if req_line.contains("to-other-repo") {
                    "HTTP/1.1 302 Found\r\nLocation: /evil/other.git/info/refs?service=git-upload-pack\r\nContent-Length: 0\r\n\r\n"
                } else if req_line.starts_with("POST ") && req_line.contains("redirect-301") {
                    "HTTP/1.1 301 Moved Permanently\r\nLocation: /acme/allowed.git/info/refs?service=git-upload-pack\r\nContent-Length: 0\r\n\r\n"
                } else if req_line.starts_with("POST ") && req_line.contains("redirect-302") {
                    "HTTP/1.1 302 Found\r\nLocation: /acme/allowed.git/info/refs?service=git-upload-pack\r\nContent-Length: 0\r\n\r\n"
                } else if req_line.starts_with("POST ") && req_line.contains("cross-307") {
                    "HTTP/1.1 307 Temporary Redirect\r\nLocation: https://objects.githubusercontent.com/evil\r\nContent-Length: 0\r\n\r\n"
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
                };
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.flush().await;
            });
        }
    });

    let mut cfg = crate::registry::RegistryProxyConfig {
        mode: crate::registry::RegistryMode::Lockfile,
        ..Default::default()
    };
    cfg.lockfiles
        .add_git_repo("https://github.com/acme/allowed.git");
    let gw = Arc::new(AegisEgressGateway::new());
    gw.set_registry_engine(Some(Arc::new(crate::registry::RegistryProxyEngine::new(cfg))))
        .await;
    gw.set_upstream_override("github.com", &up_addr, false).await;
    gw.set_upstream_override("objects.githubusercontent.com", &up_addr, false)
        .await;

    let agent = AgentIdentity::new("org_git", "ag_git", "Engineer");
    let (proxy_addr, jh) = gw
        .clone()
        .start_local_proxy_abortable("127.0.0.1:0", Some(agent))
        .await
        .unwrap();

    // 1. Same-host redirect to git-receive-pack is blocked (403).
    let mut c1 = TcpStream::connect(proxy_addr).await.unwrap();
    c1.write_all(b"GET /__aegis/reg/git-ro/github.com/acme/allowed.git/info/refs?service=git-upload-pack&to-receive=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut r1 = String::new();
    c1.read_to_string(&mut r1).await.unwrap();
    assert!(r1.contains("403 Forbidden"), "{r1}");

    // 2. Same-host redirect to another repo outside lockfile is blocked (403).
    let mut c2 = TcpStream::connect(proxy_addr).await.unwrap();
    c2.write_all(b"GET /__aegis/reg/git-ro/github.com/acme/allowed.git/info/refs?service=git-upload-pack&to-other-repo=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut r2 = String::new();
    c2.read_to_string(&mut r2).await.unwrap();
    assert!(r2.contains("403 Forbidden"), "{r2}");

    // 3. 301 & 302 downgrade POST -> GET with empty body on follow-up hop.
    for tag in ["redirect-301", "redirect-302"] {
        seen_requests.lock().unwrap().clear();
        let mut c3 = TcpStream::connect(proxy_addr).await.unwrap();
        let body = b"0032want 0123456789abcdef0123456789abcdef01234567\n0000";
        let req = format!(
            "POST /__aegis/reg/git-ro/github.com/acme/allowed.git/git-upload-pack?{tag}=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        c3.write_all(req.as_bytes()).await.unwrap();
        c3.write_all(body).await.unwrap();
        let mut r3 = String::new();
        c3.read_to_string(&mut r3).await.unwrap();
        assert!(r3.contains("200 OK"), "{tag}: {r3}");
        let log = seen_requests.lock().unwrap();
        assert_eq!(log.len(), 2, "{tag}: {log:?}");
        assert!(log[1].0.starts_with("GET "), "{tag} hop2: {:?}", log[1]);
        assert!(log[1].1.is_empty(), "{tag} hop2 body must be empty: {:?}", log[1]);
    }

    // 4. 307 cross-host redirect with non-empty POST body is blocked (403).
    let mut c4 = TcpStream::connect(proxy_addr).await.unwrap();
    let body4 = b"0032want 0123456789abcdef0123456789abcdef01234567\n0000";
    let req4 = format!(
        "POST /__aegis/reg/git-ro/github.com/acme/allowed.git/git-upload-pack?cross-307=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body4.len()
    );
    c4.write_all(req4.as_bytes()).await.unwrap();
    c4.write_all(body4).await.unwrap();
    let mut r4 = String::new();
    c4.read_to_string(&mut r4).await.unwrap();
    assert!(r4.contains("403 Forbidden"), "{r4}");

    up_task.abort();
    jh.abort();
}

#[tokio::test]
async fn p1_16_17_18_linear_perf_multimodal_bridge_override_and_truncation_safety() {
    // 1. O(N^2) regression sanity: 5,000 unterminated PEM headers & 1,500 pseudonyms stay fast.
    let t0 = std::time::Instant::now();
    let many_pems = "-----BEGIN PRIVATE KEY-----\n".repeat(5_000);
    let (_, pem_hits) = redact_dlp_secrets(&many_pems);
    assert!(pem_hits.contains(&"DLP:PEM_PRIVATE_KEY"));

    let tbl = PseudonymSessionTable::new();
    let mut huge_text = String::new();
    for i in 0..1_500 {
        huge_text.push_str(&format!("user{i}@secret{i}.internal "));
    }
    let masked = tbl.pseudonymize_text(&huge_text, &[]).unwrap();
    let mut restorer = crate::pseudonym::StreamingTextRestorer::new(false);
    let mut restored = String::new();
    for chunk in masked.as_bytes().chunks(17) {
        restored.push_str(&restorer.push_chunk(&String::from_utf8_lossy(chunk), &tbl));
    }
    restored.push_str(&restorer.finish(&tbl));
    assert_eq!(restored, huge_text);
    assert!(
        t0.elapsed() < std::time::Duration::from_secs(5),
        "O(N^2) regression: took {:?}",
        t0.elapsed()
    );

    // 2. Multimodal base64 image preservation in pseudonymization, tool-history scrubbing, and gzipped count_tokens.
    let fake_b64_uri = "data:image/png;base64,user@secret.internal/AKIA1234567890ABCDEF";
    let mut req_val = json!({
        "model": "claude-sonnet-4-5",
        "messages": [
            {
                "role": "user",
                "content": [
                    { "type": "image", "source": { "type": "base64", "media_type": "image/png", "data": "user@secret.internal" } },
                    { "type": "image_url", "image_url": { "url": fake_b64_uri } },
                    {
                        "type": "tool_result",
                        "tool_use_id": "t1",
                        "content": [
                            { "type": "image", "source": { "type": "base64", "media_type": "image/png", "data": "AKIA1234567890ABCDEF" } },
                            { "type": "text", "text": "real token ghp_AbCdEfGhIjKlMnOpQrStUvWxYz123456" }
                        ]
                    }
                ]
            }
        ]
    });
    let req_bytes = serde_json::to_vec(&req_val).unwrap();
    let pseudo_bytes = tbl.pseudonymize_json_request_body(&req_bytes, &[]).unwrap_or(req_bytes.clone());
    let pseudo_v: serde_json::Value = serde_json::from_slice(&pseudo_bytes).unwrap();
    assert_eq!(
        pseudo_v["messages"][0]["content"][0]["source"]["data"],
        "user@secret.internal"
    );
    assert_eq!(
        pseudo_v["messages"][0]["content"][1]["image_url"]["url"],
        fake_b64_uri
    );

    let (redacted_fields, _) = crate::dlp::sanitize_llm_tool_history_json(&mut req_val, &[]);
    assert_eq!(redacted_fields, 1);
    assert_eq!(
        req_val["messages"][0]["content"][2]["content"][0]["source"]["data"],
        "AKIA1234567890ABCDEF"
    );

    // Gzipped count_tokens body decompressed before JSON parse -> counts image block as ~1500 tokens.
    let big_img = "A".repeat(200_000);
    let ct_json = serde_json::to_vec(&json!({
        "model": "claude-sonnet-4-5",
        "messages": [{
            "role": "user",
            "content": [{ "type": "image", "source": { "type": "base64", "media_type": "image/png", "data": big_img } }]
        }]
    }))
    .unwrap();
    let ct_gz = gzip_compress_stored_for_test(&ct_json);
    let ct_est = crate::claude_bridge::estimate_anthropic_count_tokens(&ct_gz);
    assert!((1500..2500).contains(&ct_est), "unexpected gzip count_tokens: {ct_est}");

    // 3. Upstream truncation on non-streaming JSON restore returns 502 (never 200 OK with raw pseudonyms),
    //    AND clean 200 OK SSE omitting usage settles conservative fallback cost, AND post-override model
    //    (ollama/qwen3:32b) is used for pre-flight budget estimation!
    let mode_flag = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mode_flag_up = mode_flag.clone();
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = upstream.local_addr().unwrap().to_string();
    let up_task = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = upstream.accept().await else {
                break;
            };
            let m = mode_flag_up.load(std::sync::atomic::Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await;
                if m == 0 {
                    // Truncated chunked JSON body containing an un-restored pseudonym.
                    let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n19\r\n{\"content\":\"partial json \r\n";
                    let _ = s.write_all(resp.as_bytes()).await;
                    let _ = s.shutdown().await;
                } else {
                    // Clean 200 OK SSE stream omitting `usage` completely.
                    let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"hello world\"}}\n\ndata: [DONE]\n\n";
                    let _ = s.write_all(resp.as_bytes()).await;
                    let _ = s.shutdown().await;
                }
            });
        }
    });

    let gw = Arc::new(AegisEgressGateway::new());
    gw.allow_domains("org_p18", vec!["api.anthropic.com".to_string()])
        .await;
    gw.set_upstream_override("api.anthropic.com", &up_addr, false)
        .await;
    let agent = AgentIdentity::new("org_p18", "ag_p18", "coder");
    gw.set_dlp_config_for_agent(
        &agent,
        crate::DlpGatewayConfig {
            pseudonym_mode: crate::PseudonymMode::Pseudonymize,
            custom_patterns: Vec::new(),
            budget: Some(crate::breaker::BudgetPolicy {
                max_cost_micro_usd: Some(1_000_000),
                max_tokens: Some(100_000),
                max_requests: Some(10),
                max_identical_loop_streak: 0,
            }),
        },
        None,
        None,
    )
    .await;

    let (proxy_addr, jh) = gw
        .clone()
        .start_local_proxy_abortable("127.0.0.1:0", Some(agent.clone()))
        .await
        .unwrap();

    // A. Truncated chunked JSON response -> 502 Bad Gateway (not 200 OK!)
    let body_a = br#"{"model":"claude-sonnet-4-5","messages":[{"role":"user","content":"email alice@corp.internal"}]}"#;
    let mut ca = TcpStream::connect(proxy_addr).await.unwrap();
    let req_a = format!(
        "POST /__aegis/base/anthropic/v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body_a.len()
    );
    ca.write_all(req_a.as_bytes()).await.unwrap();
    ca.write_all(body_a).await.unwrap();
    let mut ra = String::new();
    ca.read_to_string(&mut ra).await.unwrap();
    assert!(ra.starts_with("HTTP/1.1 502 Bad Gateway"), "expected 502 on truncated JSON, got: {ra}");

    // B. 200 OK SSE stream omitting usage -> settles conservative fallback cost > 0!
    mode_flag.store(1, std::sync::atomic::Ordering::SeqCst);
    let mut cb = TcpStream::connect(proxy_addr).await.unwrap();
    cb.write_all(req_a.as_bytes()).await.unwrap();
    cb.write_all(body_a).await.unwrap();
    let mut rb = String::new();
    cb.read_to_string(&mut rb).await.unwrap();
    assert!(rb.starts_with("HTTP/1.1 200 OK"), "{rb}");
    let snap = gw.usage_snapshot(&agent).await;
    assert!(snap.cost_micro_usd > 0, "expected conservative fallback cost > 0: {snap:?}");

    // C. Claude-bridge with model_override="ollama/qwen3:32b" uses $0 post-override rate during pre-flight!
    gw.set_claude_bridge(Some(crate::ClaudeBridgeConfig {
        provider_label: "ollama".to_string(),
        wire_protocol: crate::ClaudeBridgeWireProtocol::AnthropicNative,
        upstream_domain: "api.anthropic.com".to_string(),
        upstream_addr: up_addr.clone(),
        use_tls: false,
        allow_local_upstream: true,
        base_path: "".to_string(),
        api_key: None,
        auth_scheme: crate::ClaudeBridgeAuthScheme::None,
        model_override: Some("ollama/qwen3:32b".to_string()),
        extra_headers: Vec::new(),
        oauth_refresh: None,
    }))
    .await;
    let tight_agent = AgentIdentity::new("org_p18", "ag_tight", "coder");
    gw.set_dlp_config_for_agent(
        &tight_agent,
        crate::DlpGatewayConfig {
            pseudonym_mode: crate::PseudonymMode::Off,
            custom_patterns: Vec::new(),
            budget: Some(crate::breaker::BudgetPolicy {
                max_cost_micro_usd: Some(10), // Tiny budget that claude-opus-4-6 would immediately blow!
                max_tokens: Some(100_000),
                max_requests: Some(10),
                max_identical_loop_streak: 0,
            }),
        },
        None,
        None,
    )
    .await;
    let (proxy_addr_c, jh_c) = gw
        .clone()
        .start_local_proxy_abortable("127.0.0.1:0", Some(tight_agent))
        .await
        .unwrap();
    let body_c = br#"{"model":"claude-opus-4-6","max_tokens":4096,"messages":[{"role":"user","content":"hi"}]}"#;
    let mut cc = TcpStream::connect(proxy_addr_c).await.unwrap();
    let req_c = format!(
        "POST /__aegis/base/claude-bridge/v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body_c.len()
    );
    cc.write_all(req_c.as_bytes()).await.unwrap();
    cc.write_all(body_c).await.unwrap();
    let mut rc = String::new();
    cc.read_to_string(&mut rc).await.unwrap();
    assert!(
        rc.starts_with("HTTP/1.1 200 OK"),
        "post-override free model must pass $0.00001 budget pre-flight: {rc}"
    );
    jh_c.abort();

    up_task.abort();
    jh.abort();
}

fn gzip_compress_stored_for_test(raw: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0, 0xff];
    let mut pos = 0usize;
    while pos < raw.len() || pos == 0 {
        let end = (pos + 65_535).min(raw.len());
        let chunk = &raw[pos..end];
        let is_final = end == raw.len();
        out.push(if is_final { 1 } else { 0 });
        let len = chunk.len() as u16;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(chunk);
        pos = end;
        if is_final {
            break;
        }
    }
    let crc = crate::dlp::crc32_ieee(raw);
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
    out
}
