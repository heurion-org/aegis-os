//! Local HTTP/CONNECT/Base-URL/Claude-Bridge proxy listener and request dispatchers.

use crate::breaker::{self, EgressGuardEvent, UsageReport};
use crate::claude_bridge::{
    self, ClaudeBridgeConfig, ClaudeBridgeWireProtocol,
};
use crate::dlp::{gunzip_bounded, parse_http_response_head};
use crate::http_proto::{
    ContentEncodingKind, DlpBodyDecodeError, MAX_PROXY_BODY_BYTES,
    collect_connection_header_tokens, decode_dlp_body_text, extract_origin_path_and_query,
    has_header_ci, header_ci, is_hop_by_hop_or_expect_header, normalize_request_path,
    parse_supported_content_encoding, read_proxy_http_request, send_json_response,
    split_host_and_port, write_and_flush_with_timeout, write_proxy_json_error,
};
use crate::pseudonym::{PseudonymMode, PseudonymSessionTable};
use crate::registry::{RegistryGatewayDeps, RegistryProxyEngine, RegistryRequestContext};
use crate::upstream_client::{
    ActivityTrackStream, CONNECT_TUNNEL_IDLE_TIMEOUT, ConnectedUpstreamResponse, ForwardHttpRequest,
    ForwardLlmOutcome, UPSTREAM_CONNECT_TIMEOUT, UPSTREAM_WRITE_TIMEOUT, UpstreamDialTarget,
    connect_upstream_stream, connect_upstream_tcp, forward_l7_model_proxy, forward_reverse_proxy,
    read_decoded_upstream_body, send_and_read_response_head,
};
use crate::vault::{EgressVerdict, OutboundRequestSpec};
use crate::{AegisEgressGateway, DlpGatewayConfig};
use anyhow::bail;
use aos_core::AgentIdentity;
use serde_json::json;
use std::borrow::Cow;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

pub(crate) fn base_url_route(raw_target: &str) -> Option<(&'static str, String)> {
    let origin = extract_origin_path_and_query(raw_target);
    for (prefix, domain) in [
        ("/__aegis/base/anthropic", "api.anthropic.com"),
        ("/__aegis/base/openai", "api.openai.com"),
        ("/__aegis/base/deepseek", "api.deepseek.com"),
        ("/__aegis/base/mistral", "api.mistral.ai"),
        ("/__aegis/base/groq", "api.groq.com"),
        ("/__aegis/base/xai", "api.x.ai"),
        ("/__aegis/base/openrouter", "openrouter.ai"),
        ("/__aegis/base/gemini", "generativelanguage.googleapis.com"),
    ] {
        if origin == prefix || origin.starts_with(&format!("{prefix}/")) {
            let rest = &origin[prefix.len()..];
            let path = if rest.is_empty() {
                "/".to_string()
            } else if rest.starts_with('/') {
                rest.to_string()
            } else {
                format!("/{rest}")
            };
            return Some((domain, path));
        }
    }
    None
}

pub(crate) fn local_mcp_broker_route(raw_target: &str) -> Option<String> {
    let origin = extract_origin_path_and_query(raw_target);
    let (path_only, query_suffix) = match origin.split_once('?') {
        Some((p, q)) => {
            if q.chars().any(|c| c.is_control() || c.is_whitespace()) {
                return None;
            }
            (p, format!("?{q}"))
        }
        None => (origin.as_str(), String::new()),
    };
    let rest = path_only.strip_prefix("/__aegis/mcp/")?;
    let trimmed = rest.strip_suffix('/').unwrap_or(rest);
    if trimmed.is_empty()
        || trimmed.contains("..")
        || trimmed.contains('%')
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return None;
    }
    if trimmed == "_kernel" {
        Some(format!("/v1/mcp{query_suffix}"))
    } else {
        Some(format!("/v1/mcp-proxy/{trimmed}{query_suffix}"))
    }
}

/// Extracts `host:port` authority from an `http://host[:port]/...` target or `Host` header.
/// Client-supplied `X-Aegis-Upstream` headers are ignored in production builds to prevent
/// domain-fronting secret exfiltration and loopback SSRF.
fn resolve_upstream_addr(raw_target: &str, headers: &HashMap<String, String>) -> String {
    #[cfg(test)]
    if let Some(up) = header_ci(headers, "X-Aegis-Upstream") {
        let trimmed = up.trim();
        if trimmed.starts_with("127.0.0.1:") || trimmed.starts_with("localhost:") {
            return trimmed.to_string();
        }
    }
    let trimmed_target = raw_target.trim();
    if trimmed_target
        .get(..7)
        .is_some_and(|s| s.eq_ignore_ascii_case("http://"))
    {
        let rest = &trimmed_target[7..];
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("localhost:80");
        return if authority.contains(':') {
            authority.to_string()
        } else {
            format!("{authority}:80")
        };
    }
    let host = header_ci(headers, "Host")
        .map(|h| h.trim())
        .filter(|h| !h.is_empty())
        .unwrap_or("localhost:80");
    if host.contains(':') {
        host.to_string()
    } else {
        format!("{host}:80")
    }
}

#[allow(clippy::too_many_arguments)]
async fn relay_to_local_broker_stream<B>(
    broker_stream: &mut B,
    client_stream: &mut TcpStream,
    method: &str,
    broker_path: &str,
    host_header: &str,
    headers: &HashMap<String, String>,
    req_body: &[u8],
    body_permits: Option<tokio::sync::OwnedSemaphorePermit>,
) -> anyhow::Result<()>
where
    B: AsyncRead + AsyncWrite + Unpin,
{
    if !matches!(
        method,
        "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "HEAD" | "OPTIONS"
    ) {
        bail!("unsupported HTTP method '{method}' for local MCP broker");
    }
    if host_header
        .chars()
        .any(|c| matches!(c, '\r' | '\n' | '\0'))
    {
        bail!("invalid host header for local MCP broker");
    }
    let conn_tokens = collect_connection_header_tokens(headers);
    let mut head = format!(
        "{method} {broker_path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n"
    );
    for (k, v) in headers {
        let low = k.to_ascii_lowercase();
        if matches!(low.as_str(), "host" | "content-length")
            || is_hop_by_hop_or_expect_header(&low, &conn_tokens)
        {
            continue;
        }
        if k.chars().any(|c| matches!(c, '\r' | '\n' | '\0'))
            || v.chars().any(|c| matches!(c, '\r' | '\n' | '\0'))
        {
            continue;
        }
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str(&format!("Content-Length: {}\r\n\r\n", req_body.len()));
    tokio::time::timeout(UPSTREAM_WRITE_TIMEOUT, async {
        broker_stream.write_all(head.as_bytes()).await?;
        if !req_body.is_empty() {
            broker_stream.write_all(req_body).await?;
        }
        broker_stream.flush().await
    })
    .await
    .map_err(|_| anyhow::anyhow!("local MCP broker write timed out"))??;
    drop(body_permits);
    let mut buf = [0u8; 8192];
    loop {
        match tokio::time::timeout(
            crate::upstream_client::UPSTREAM_IDLE_READ_TIMEOUT,
            broker_stream.read(&mut buf),
        )
        .await
        {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                if write_and_flush_with_timeout(client_stream, &buf[..n])
                    .await
                    .is_err()
                {
                    break;
                }
            }
            Ok(Err(err)) => return Err(err.into()),
            Err(_) => bail!("local MCP broker response timed out"),
        }
    }
    Ok(())
}

pub(crate) fn form_urlencode_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub(crate) fn parse_refresh_token_url(
    raw_url: &str,
) -> anyhow::Result<(String, String, bool, String)> {
    let trimmed = raw_url.trim();
    let (use_tls, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        bail!("invalid OAuth token URL '{raw_url}'");
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/oauth/token"),
    };
    let default_port = if use_tls { 443 } else { 80 };
    let (domain, addr) = if let Some(after_open) = authority.strip_prefix('[') {
        let close_idx = after_open.find(']').ok_or_else(|| {
            anyhow::anyhow!("invalid IPv6 authority in OAuth token URL '{raw_url}'")
        })?;
        let host_inner = &after_open[..close_idx];
        if host_inner.is_empty() {
            bail!("empty IPv6 host in OAuth token URL '{raw_url}'");
        }
        let trailing = &after_open[close_idx + 1..];
        let port = if trailing.is_empty() {
            default_port
        } else if let Some(port_str) = trailing.strip_prefix(':') {
            port_str.parse::<u16>()?
        } else {
            bail!("invalid IPv6 port suffix in OAuth token URL '{raw_url}'");
        };
        (host_inner.to_string(), format!("[{host_inner}]:{port}"))
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if h.contains(':') {
            bail!("unbracketed IPv6 host in OAuth token URL '{raw_url}'");
        }
        let parsed = p.parse::<u16>()?;
        (h.to_string(), format!("{h}:{parsed}"))
    } else {
        (
            authority.to_string(),
            format!("{authority}:{default_port}"),
        )
    };
    if domain.is_empty()
        || !claude_bridge::is_safe_http_header_value(&domain)
        || !claude_bridge::is_safe_http_path(path)
    {
        bail!("unsafe host or path in OAuth token URL '{raw_url}'");
    }
    Ok((domain, addr, use_tls, path.to_string()))
}

pub(crate) async fn maybe_refresh_claude_bridge_oauth(
    gw: &AegisEgressGateway,
    force: bool,
    failed_access: Option<&str>,
) -> Option<ClaudeBridgeConfig> {
    {
        let guard = gw.claude_bridge.read().await;
        let current = guard.as_ref()?;
        let refresh = current.oauth_refresh.as_ref()?;
        if !force {
            let now_ms = chrono::Utc::now().timestamp_millis();
            let needs_refresh = current
                .api_key
                .as_deref()
                .is_none_or(|k| k.trim().is_empty())
                || refresh
                    .expires_at_ms
                    .is_some_and(|exp| exp > 0 && exp <= now_ms + 300_000);
            if !needs_refresh {
                return None;
            }
        }
    }

    let _refresh_guard = gw.claude_bridge_refresh_lock.lock().await;

    let current = gw.claude_bridge.read().await.clone()?;
    let refresh = current.oauth_refresh.clone()?;
    let now_ms = chrono::Utc::now().timestamp_millis();
    if !force {
        let still_needs_refresh = current
            .api_key
            .as_deref()
            .is_none_or(|k| k.trim().is_empty())
            || refresh
                .expires_at_ms
                .is_some_and(|exp| exp > 0 && exp <= now_ms + 300_000);
        if !still_needs_refresh {
            return Some(current);
        }
    } else if current
        .api_key
        .as_deref()
        .is_some_and(|cur| !cur.trim().is_empty())
        && failed_access != current.api_key.as_deref()
    {
        return Some(current);
    }

    let (tok_domain, default_addr, default_tls, tok_path) =
        parse_refresh_token_url(&refresh.token_url).ok()?;
    let override_entry = gw.upstream_overrides.read().await.get(&tok_domain).cloned();
    let (dial_addr, use_tls, allow_local) = if let Some((addr, tls)) = override_entry {
        (addr, tls, true)
    } else {
        (default_addr, default_tls, false)
    };

    let form_body = format!(
        "grant_type=refresh_token&refresh_token={}&client_id={}",
        form_urlencode_component(&refresh.refresh_token),
        form_urlencode_component(&refresh.client_id)
    );
    let host_hdr = if tok_domain.contains(':') {
        format!("[{tok_domain}]")
    } else {
        tok_domain.clone()
    };
    let http_req = format!(
        "POST {tok_path} HTTP/1.1\r\nHost: {host_hdr}\r\nContent-Type: application/x-www-form-urlencoded\r\nAccept: application/json\r\nAccept-Encoding: identity\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form_body}",
        form_body.len()
    );

    let target = UpstreamDialTarget {
        upstream_addr: &dial_addr,
        allow_override_local: allow_local,
        use_tls,
        server_name: &tok_domain,
        domain: &tok_domain,
    };
    let conn = connect_upstream_stream(&target, &gw.tls_config, 1).await.ok()?;
    let ConnectedUpstreamResponse {
        stream: mut conn,
        resp_buf,
        hdrs_only_end,
        body_start,
    } = send_and_read_response_head(
        conn,
        &http_req,
        &[],
        &tok_domain,
        UPSTREAM_CONNECT_TIMEOUT,
        None,
    )
    .await
    .ok()?;

    let parsed_head = parse_http_response_head(&resp_buf[..hdrs_only_end]);
    let status_code = parsed_head
        .status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(500);
    if !(200..300).contains(&status_code) || parsed_head.is_compressed {
        return None;
    }

    const MAX_OAUTH_RESP_BYTES: usize = 1024 * 1024;
    if parsed_head
        .content_length
        .is_some_and(|cl| cl > MAX_OAUTH_RESP_BYTES)
    {
        return None;
    }
    let body_plain = read_decoded_upstream_body(
        &mut *conn,
        &resp_buf[body_start..],
        parsed_head.is_chunked,
        parsed_head.content_length,
        MAX_OAUTH_RESP_BYTES,
        UPSTREAM_CONNECT_TIMEOUT,
    )
    .await
    .ok()?;

    let tok_json: serde_json::Value = serde_json::from_slice(&body_plain).ok()?;
    let new_access = tok_json
        .get("access_token")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_string();
    let new_refresh = tok_json
        .get("refresh_token")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let new_id_token = tok_json
        .get("id_token")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let new_expires_ms = tok_json
        .get("expires_in")
        .and_then(|v| v.as_i64())
        .map(|secs| chrono::Utc::now().timestamp_millis() + secs.saturating_mul(1000))
        .or_else(|| claude_bridge::extract_jwt_exp_ms(&new_access))
        .or_else(|| {
            new_id_token
                .as_deref()
                .and_then(claude_bridge::extract_jwt_exp_ms)
        });
    let acct_id = claude_bridge::extract_chatgpt_account_id_from_jwt(&new_access).or_else(|| {
        new_id_token
            .as_deref()
            .and_then(claude_bridge::extract_chatgpt_account_id_from_jwt)
    });

    let (updated_cfg, persist_refresh) = {
        let mut guard = gw.claude_bridge.write().await;
        let cfg = guard.as_mut()?;
        cfg.api_key = Some(new_access.clone());
        if let Some(ref acct) = acct_id {
            cfg.extra_headers
                .retain(|(k, _)| !k.eq_ignore_ascii_case("chatgpt-account-id"));
            cfg.extra_headers
                .push(("chatgpt-account-id".to_string(), acct.clone()));
        }
        let persist_refresh = if let Some(ref mut r) = cfg.oauth_refresh {
            if let Some(ref rt) = new_refresh {
                r.refresh_token = rt.clone();
            }
            if let Some(exp) = new_expires_ms {
                r.expires_at_ms = Some(exp);
            }
            Some(r.clone())
        } else {
            None
        };
        (cfg.clone(), persist_refresh)
    };

    if let Some(r) = persist_refresh {
        let new_access_c = new_access.clone();
        let new_refresh_c = new_refresh.clone();
        let new_id_token_c = new_id_token.clone();
        let acct_id_c = acct_id.clone();
        let _ = tokio::task::spawn_blocking(move || {
            claude_bridge::persist_refreshed_oauth_tokens(
                &r,
                &new_access_c,
                new_refresh_c.as_deref(),
                new_id_token_c.as_deref(),
                new_expires_ms,
                acct_id_c.as_deref(),
            );
        })
        .await;
    }
    Some(updated_cfg)
}

fn build_bridge_http_head(
    path: &str,
    host_hdr: &str,
    upstream_headers: &HashMap<String, String>,
    body_len: usize,
) -> String {
    let conn_tokens = collect_connection_header_tokens(upstream_headers);
    let mut request = format!("POST {path} HTTP/1.1\r\n");
    for (key, value) in upstream_headers {
        if !claude_bridge::is_valid_http_header_name(key)
            || !claude_bridge::is_safe_http_header_value(value)
        {
            continue;
        }
        let lower = key.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host" | "content-length" | "accept-encoding"
        ) || is_hop_by_hop_or_expect_header(&lower, &conn_tokens)
        {
            continue;
        }
        request.push_str(&format!("{key}: {value}\r\n"));
    }
    request.push_str(&format!("Host: {host_hdr}\r\n"));
    request.push_str("Accept-Encoding: identity\r\n");
    request.push_str(&format!("Content-Length: {body_len}\r\n"));
    request.push_str("Connection: close\r\n\r\n");
    request
}

fn build_bridge_error_head(
    status_line: &str,
    upstream_headers: &[(String, String)],
    body_len: usize,
) -> String {
    let retry_after = upstream_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("retry-after"))
        .map(|(_, v)| v.trim())
        .filter(|v| !v.is_empty() && claude_bridge::is_safe_http_header_value(v));
    let mut head = format!("{status_line}\r\nContent-Type: application/json\r\n");
    if let Some(ra) = retry_after {
        head.push_str(&format!("Retry-After: {ra}\r\n"));
    }
    head.push_str(&format!(
        "Content-Length: {body_len}\r\nConnection: close\r\n\r\n"
    ));
    head
}

fn format_upstream_502_json(
    provider_label: Option<&str>,
    target_domain: &str,
    err_msg: &str,
) -> String {
    let provider_desc = match provider_label.map(str::trim).filter(|s| !s.is_empty()) {
        Some(lbl) if !lbl.eq_ignore_ascii_case(target_domain) => {
            format!("Upstream provider '{lbl}' ({target_domain})")
        }
        _ => format!("Upstream provider '{target_domain}'"),
    };
    json!({
        "type": "error",
        "error": {
            "type": "api_error",
            "message": format!(
                "{provider_desc} request failed: {err_msg} (not an Anthropic /login error)"
            ),
        },
        "egress": "upstream_io_error",
        "target": target_domain,
        "provider": provider_label.unwrap_or(target_domain),
        "error_detail": err_msg,
    })
    .to_string()
}

struct OpenAiBridgeForwardParams<'a> {
    bridge: &'a ClaudeBridgeConfig,
    upstream_addr: &'a str,
    allow_override_local: bool,
    use_tls: bool,
    openai_body: &'a [u8],
    fallback_model: &'a str,
    pseudonym_table: Option<&'a PseudonymSessionTable>,
    body_permits: Option<tokio::sync::OwnedSemaphorePermit>,
}

async fn forward_claude_bridge_openai(
    gw: &AegisEgressGateway,
    client: &mut TcpStream,
    mut params: OpenAiBridgeForwardParams<'_>,
) -> anyhow::Result<ForwardLlmOutcome> {
    let chat_path = claude_bridge::join_openai_chat_path(&params.bridge.base_path);
    if !claude_bridge::is_safe_http_path(&chat_path) {
        bail!("unsafe OpenAI upstream request path");
    }
    let host_hdr = params.bridge.host_header();
    if !claude_bridge::is_safe_http_header_value(&host_hdr) {
        bail!("unsafe OpenAI upstream Host header");
    }
    let upstream_headers = claude_bridge::build_openai_upstream_headers(params.bridge);
    let request = build_bridge_http_head(
        &chat_path,
        &host_hdr,
        &upstream_headers,
        params.openai_body.len(),
    );

    let target = UpstreamDialTarget {
        upstream_addr: params.upstream_addr,
        allow_override_local: params.allow_override_local,
        use_tls: params.use_tls,
        server_name: &params.bridge.upstream_domain,
        domain: &params.bridge.upstream_domain,
    };
    let idle_read_timeout = gw.upstream_idle_read_timeout();
    let upstream = connect_upstream_stream(&target, &gw.tls_config, 2).await?;
    let ConnectedUpstreamResponse {
        stream: mut upstream,
        resp_buf,
        hdrs_only_end,
        body_start,
    } = send_and_read_response_head(
        upstream,
        &request,
        params.openai_body,
        &params.bridge.upstream_domain,
        idle_read_timeout,
        params.body_permits.take(),
    )
    .await?;

    let initial_body = &resp_buf[body_start..];
    let parsed_head = parse_http_response_head(&resp_buf[..hdrs_only_end]);
    let status_code = parsed_head
        .status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(200);

    if !(200..300).contains(&status_code) {
        let err_body = read_decoded_upstream_body(
            &mut *upstream,
            initial_body,
            parsed_head.is_chunked,
            parsed_head.content_length,
            MAX_PROXY_BODY_BYTES,
            idle_read_timeout,
        )
        .await?;
        let (_, translated) = claude_bridge::translate_bridge_error_to_anthropic(
            params.bridge,
            status_code,
            &err_body,
            false,
        );
        let out_head = build_bridge_error_head(
            &parsed_head.status_line,
            &parsed_head.headers,
            translated.len(),
        );
        if write_and_flush_with_timeout(client, out_head.as_bytes())
            .await
            .is_ok()
        {
            let _ = write_and_flush_with_timeout(client, &translated).await;
        }
        return Ok(ForwardLlmOutcome::new(UsageReport::default(), false, 0));
    }

    let mut tmp = [0u8; 8192];
    if parsed_head.is_sse && !parsed_head.is_compressed {
        let sse_head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n";
        if write_and_flush_with_timeout(client, sse_head.as_bytes())
            .await
            .is_err()
        {
            return Ok(ForwardLlmOutcome::new(
                UsageReport::default(),
                status_code == 200,
                0,
            ));
        }

        let mut sse_tx = claude_bridge::OpenAiToAnthropicSseTranslator::new(
            params.fallback_model.to_string(),
            params.pseudonym_table,
        );
        let mut chunk_dec = if parsed_head.is_chunked {
            Some(breaker::HttpChunkedDecoder::new())
        } else {
            None
        };
        let mut observed_stream_bytes: u64 = 0;
        let mut client_disconnected = false;
        let mut stream_io_err = false;

        if !initial_body.is_empty() {
            match if let Some(ref mut dec) = chunk_dec {
                dec.push(initial_body)
            } else {
                Ok(initial_body.to_vec())
            } {
                Ok(plain) => {
                    if !plain.is_empty() {
                        observed_stream_bytes =
                            observed_stream_bytes.saturating_add(plain.len() as u64);
                        let out = sse_tx.push_bytes(&plain);
                        if !out.is_empty()
                            && write_and_flush_with_timeout(client, &out).await.is_err()
                        {
                            return Ok(ForwardLlmOutcome::new(
                                sse_tx.usage_report(),
                                status_code == 200,
                                observed_stream_bytes,
                            ));
                        }
                    }
                }
                Err(_) => {
                    stream_io_err = true;
                }
            }
        }

        if !stream_io_err {
            loop {
                if chunk_dec.as_ref().is_some_and(|d| d.is_done()) {
                    break;
                }
                match tokio::time::timeout(idle_read_timeout, upstream.read(&mut tmp)).await {
                    Ok(Ok(0)) => break,
                    Ok(Ok(n)) => {
                        let plain = match if let Some(ref mut dec) = chunk_dec {
                            dec.push(&tmp[..n])
                        } else {
                            Ok(tmp[..n].to_vec())
                        } {
                            Ok(p) => p,
                            Err(_) => {
                                stream_io_err = true;
                                break;
                            }
                        };
                        if !plain.is_empty() {
                            observed_stream_bytes =
                                observed_stream_bytes.saturating_add(plain.len() as u64);
                            let out = sse_tx.push_bytes(&plain);
                            if !out.is_empty()
                                && write_and_flush_with_timeout(client, &out).await.is_err()
                            {
                                client_disconnected = true;
                                break;
                            }
                        }
                    }
                    Ok(Err(e)) => {
                        if (parsed_head.is_chunked
                            || e.kind() != std::io::ErrorKind::UnexpectedEof)
                            && !sse_tx.is_stopped()
                        {
                            stream_io_err = true;
                        }
                        break;
                    }
                    Err(_) => {
                        if !sse_tx.is_stopped() {
                            stream_io_err = true;
                        }
                        break;
                    }
                }
            }
        }
        if client_disconnected || stream_io_err {
            return Ok(ForwardLlmOutcome::new(
                sse_tx.usage_report(),
                status_code == 200,
                observed_stream_bytes,
            ));
        }

        let tail = sse_tx.finish();
        if !tail.is_empty() && write_and_flush_with_timeout(client, &tail).await.is_err() {
            return Ok(ForwardLlmOutcome::new(
                sse_tx.usage_report(),
                status_code == 200,
                observed_stream_bytes,
            ));
        }
        return Ok(ForwardLlmOutcome::new(
            sse_tx.usage_report(),
            status_code == 200,
            observed_stream_bytes,
        ));
    }

    if parsed_head.is_compressed {
        bail!("upstream returned compressed HTTP body despite Accept-Encoding: identity");
    }

    let decoded_body = read_decoded_upstream_body(
        &mut *upstream,
        initial_body,
        parsed_head.is_chunked,
        parsed_head.content_length,
        MAX_PROXY_BODY_BYTES,
        idle_read_timeout,
    )
    .await?;

    let (anthropic_body, report) = claude_bridge::translate_openai_response_to_anthropic(
        &decoded_body,
        params.fallback_model,
        params.pseudonym_table,
    )?;
    let out_head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        anthropic_body.len()
    );
    if write_and_flush_with_timeout(client, out_head.as_bytes())
        .await
        .is_ok()
    {
        let _ = write_and_flush_with_timeout(client, &anthropic_body).await;
    }
    Ok(ForwardLlmOutcome::new(report, false, 0))
}

struct CodexBridgeForwardParams<'a> {
    initial_bridge: &'a ClaudeBridgeConfig,
    upstream_addr: &'a str,
    allow_override_local: bool,
    use_tls: bool,
    codex_body: &'a [u8],
    fallback_model: &'a str,
    client_wanted_stream: bool,
    pseudonym_table: Option<&'a PseudonymSessionTable>,
    body_permits: Option<tokio::sync::OwnedSemaphorePermit>,
}

async fn forward_claude_bridge_codex_responses(
    gw: &AegisEgressGateway,
    client: &mut TcpStream,
    mut params: CodexBridgeForwardParams<'_>,
) -> anyhow::Result<ForwardLlmOutcome> {
    let mut oauth_refresh_failed = false;
    let mut active_bridge = match maybe_refresh_claude_bridge_oauth(gw, false, None).await {
        Some(refreshed) => refreshed,
        None => {
            let cur = params.initial_bridge.clone();
            if cur.oauth_refresh.is_some()
                && cur
                    .api_key
                    .as_deref()
                    .is_none_or(|k| k.trim().is_empty())
            {
                oauth_refresh_failed = true;
            }
            cur
        }
    };

    let responses_path = claude_bridge::join_codex_responses_path(&active_bridge.base_path);
    if !claude_bridge::is_safe_http_path(&responses_path) {
        bail!("unsafe Codex upstream request path");
    }
    let max_auth_retries = if active_bridge.oauth_refresh.is_some() {
        2
    } else {
        1
    };

    'auth_loop: for auth_attempt in 0..max_auth_retries {
        let host_hdr = active_bridge.host_header();
        if !claude_bridge::is_safe_http_header_value(&host_hdr) {
            bail!("unsafe Codex upstream Host header");
        }
        let upstream_headers = claude_bridge::build_codex_responses_headers(&active_bridge);
        let request = build_bridge_http_head(
            &responses_path,
            &host_hdr,
            &upstream_headers,
            params.codex_body.len(),
        );

        let target = UpstreamDialTarget {
            upstream_addr: params.upstream_addr,
            allow_override_local: params.allow_override_local,
            use_tls: params.use_tls,
            server_name: &active_bridge.upstream_domain,
            domain: &active_bridge.upstream_domain,
        };
        let idle_read_timeout = gw.upstream_idle_read_timeout();
        let upstream = connect_upstream_stream(&target, &gw.tls_config, 2).await?;
        let ConnectedUpstreamResponse {
            stream: mut upstream,
            resp_buf,
            hdrs_only_end,
            body_start,
        } = send_and_read_response_head(
            upstream,
            &request,
            params.codex_body,
            &active_bridge.upstream_domain,
            idle_read_timeout,
            params.body_permits.take(),
        )
        .await?;

        let initial_body = &resp_buf[body_start..];
        let parsed_head = parse_http_response_head(&resp_buf[..hdrs_only_end]);
        let status_code = parsed_head
            .status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(200);

        if status_code == 401 && auth_attempt + 1 < max_auth_retries {
            let failed_access = active_bridge.api_key.clone();
            if let Some(refreshed) =
                maybe_refresh_claude_bridge_oauth(gw, true, failed_access.as_deref()).await
            {
                active_bridge = refreshed;
                continue 'auth_loop;
            }
            oauth_refresh_failed = true;
        }

        if !(200..300).contains(&status_code) {
            let err_body = read_decoded_upstream_body(
                &mut *upstream,
                initial_body,
                parsed_head.is_chunked,
                parsed_head.content_length,
                MAX_PROXY_BODY_BYTES,
                idle_read_timeout,
            )
            .await?;
            let (out_status, translated) = claude_bridge::translate_bridge_error_to_anthropic(
                &active_bridge,
                status_code,
                &err_body,
                oauth_refresh_failed,
            );
            let out_status_line = if out_status == 502 && status_code != 502 {
                "HTTP/1.1 502 Bad Gateway"
            } else {
                parsed_head.status_line.as_str()
            };
            let out_head =
                build_bridge_error_head(out_status_line, &parsed_head.headers, translated.len());
            if write_and_flush_with_timeout(client, out_head.as_bytes())
                .await
                .is_ok()
            {
                let _ = write_and_flush_with_timeout(client, &translated).await;
            }
            return Ok(ForwardLlmOutcome::new(UsageReport::default(), false, 0));
        }

        if parsed_head.is_compressed {
            bail!("upstream returned compressed HTTP body despite Accept-Encoding: identity");
        }

        if params.client_wanted_stream {
            let sse_head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n";
            if write_and_flush_with_timeout(client, sse_head.as_bytes())
                .await
                .is_err()
            {
                return Ok(ForwardLlmOutcome::new(
                    UsageReport::default(),
                    status_code == 200,
                    0,
                ));
            }
        }

        let mut sse_tx = claude_bridge::CodexResponsesToAnthropicSseTranslator::new(
            params.fallback_model.to_string(),
            params.pseudonym_table,
        );
        let mut chunk_dec = if parsed_head.is_chunked {
            Some(breaker::HttpChunkedDecoder::new())
        } else {
            None
        };
        let mut buffered_upstream_bytes: usize = 0;
        let mut observed_stream_bytes: u64 = 0;
        let mut client_disconnected = false;
        let mut stream_io_err = false;

        if !initial_body.is_empty() {
            let plain_res = if let Some(ref mut dec) = chunk_dec {
                dec.push(initial_body)
            } else {
                Ok(initial_body.to_vec())
            };
            match plain_res {
                Ok(plain) => {
                    if !plain.is_empty() {
                        observed_stream_bytes =
                            observed_stream_bytes.saturating_add(plain.len() as u64);
                        if !params.client_wanted_stream {
                            buffered_upstream_bytes =
                                buffered_upstream_bytes.saturating_add(plain.len());
                            if buffered_upstream_bytes > MAX_PROXY_BODY_BYTES {
                                bail!(
                                    "Codex upstream response exceeded {} bytes limit",
                                    MAX_PROXY_BODY_BYTES
                                );
                            }
                        }
                        let out = sse_tx.push_bytes(&plain);
                        if params.client_wanted_stream
                            && !out.is_empty()
                            && write_and_flush_with_timeout(client, &out).await.is_err()
                        {
                            return Ok(ForwardLlmOutcome::new(
                                sse_tx.usage_report(),
                                status_code == 200,
                                observed_stream_bytes,
                            ));
                        }
                    }
                }
                Err(e) => {
                    if !params.client_wanted_stream {
                        bail!("malformed upstream chunked body: {e}");
                    }
                    stream_io_err = true;
                }
            }
        }

        let mut tmp = [0u8; 8192];
        if !stream_io_err {
            loop {
                if chunk_dec.as_ref().is_some_and(|d| d.is_done()) {
                    break;
                }
                match tokio::time::timeout(idle_read_timeout, upstream.read(&mut tmp)).await {
                    Ok(Ok(0)) => break,
                    Ok(Ok(n)) => {
                        let plain = match if let Some(ref mut dec) = chunk_dec {
                            dec.push(&tmp[..n])
                        } else {
                            Ok(tmp[..n].to_vec())
                        } {
                            Ok(p) => p,
                            Err(e) => {
                                if !params.client_wanted_stream {
                                    bail!("malformed upstream chunked body: {e}");
                                }
                                stream_io_err = true;
                                break;
                            }
                        };
                        if !plain.is_empty() {
                            observed_stream_bytes =
                                observed_stream_bytes.saturating_add(plain.len() as u64);
                            if !params.client_wanted_stream {
                                buffered_upstream_bytes =
                                    buffered_upstream_bytes.saturating_add(plain.len());
                                if buffered_upstream_bytes > MAX_PROXY_BODY_BYTES {
                                    bail!(
                                        "Codex upstream response exceeded {} bytes limit",
                                        MAX_PROXY_BODY_BYTES
                                    );
                                }
                            }
                            let out = sse_tx.push_bytes(&plain);
                            if params.client_wanted_stream
                                && !out.is_empty()
                                && write_and_flush_with_timeout(client, &out).await.is_err()
                            {
                                client_disconnected = true;
                                break;
                            }
                        }
                    }
                    Ok(Err(e)) => {
                        if (parsed_head.is_chunked
                            || e.kind() != std::io::ErrorKind::UnexpectedEof)
                            && !sse_tx.is_stopped()
                        {
                            stream_io_err = true;
                        }
                        break;
                    }
                    Err(_) => {
                        if !sse_tx.is_stopped() {
                            stream_io_err = true;
                        }
                        break;
                    }
                }
            }
        }
        if client_disconnected || (params.client_wanted_stream && stream_io_err) {
            return Ok(ForwardLlmOutcome::new(
                sse_tx.usage_report(),
                status_code == 200,
                observed_stream_bytes,
            ));
        }

        if params.client_wanted_stream {
            let tail = sse_tx.finish();
            if !tail.is_empty() && write_and_flush_with_timeout(client, &tail).await.is_err() {
                return Ok(ForwardLlmOutcome::new(
                    sse_tx.usage_report(),
                    status_code == 200,
                    observed_stream_bytes,
                ));
            }
            return Ok(ForwardLlmOutcome::new(
                sse_tx.usage_report(),
                status_code == 200,
                observed_stream_bytes,
            ));
        }

        if stream_io_err {
            bail!("Codex upstream SSE stream failed before completion");
        }

        match sse_tx.into_anthropic_json_response() {
            Ok((anthropic_body, report)) => {
                let out_head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    anthropic_body.len()
                );
                if write_and_flush_with_timeout(client, out_head.as_bytes())
                    .await
                    .is_ok()
                {
                    let _ = write_and_flush_with_timeout(client, &anthropic_body).await;
                }
                return Ok(ForwardLlmOutcome::new(report, false, 0));
            }
            Err(err) => {
                let err_payload = format_upstream_502_json(
                    Some(&active_bridge.provider_label),
                    &active_bridge.upstream_domain,
                    &err.to_string(),
                )
                .into_bytes();
                let out_head = format!(
                    "HTTP/1.1 502 Bad Gateway\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    err_payload.len()
                );
                if write_and_flush_with_timeout(client, out_head.as_bytes())
                    .await
                    .is_ok()
                {
                    let _ = write_and_flush_with_timeout(client, &err_payload).await;
                }
                return Ok(ForwardLlmOutcome::new(UsageReport::default(), false, 0));
            }
        }
    }

    Err(anyhow::anyhow!(
        "upstream request to {} failed",
        active_bridge.upstream_domain
    ))
}

async fn should_continue_after_accept_error(err: &std::io::Error) -> bool {
    if matches!(
        err.kind(),
        std::io::ErrorKind::InvalidInput | std::io::ErrorKind::Unsupported
    ) {
        return false;
    }
    if !matches!(
        err.kind(),
        std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::WouldBlock
    ) {
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    true
}

pub(crate) async fn start_local_proxy_abortable_impl(
    gw: Arc<AegisEgressGateway>,
    bind_addr: &str,
    pinned_identity: Option<AgentIdentity>,
) -> anyhow::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    const MAX_CONCURRENT_PROXY_CONNS: usize = 256;

    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let conn_sem = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_PROXY_CONNS));

    let handle = tokio::spawn(async move {
        let mut conn_tasks = tokio::task::JoinSet::new();
        loop {
            while conn_tasks.try_join_next().is_some() {}
            let accept_res = tokio::select! {
                res = listener.accept() => res,
                Some(_) = conn_tasks.join_next(), if !conn_tasks.is_empty() => continue,
            };
            let (stream, _) = match accept_res {
                Ok(v) => v,
                Err(err) => {
                    if should_continue_after_accept_error(&err).await {
                        continue;
                    }
                    break;
                }
            };
            let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
                drop(stream);
                continue;
            };
            let gw_conn = gw.clone();
            let bound_id = pinned_identity.clone();
            conn_tasks.spawn(async move {
                let _permit = permit;
                handle_proxy_connection(gw_conn, local_addr, bound_id, stream).await;
            });
        }
    });

    Ok((local_addr, handle))
}

use crate::http_proto::ParsedProxyRequest;

async fn handle_proxy_connection(
    gw_conn: Arc<AegisEgressGateway>,
    local_addr: SocketAddr,
    bound_id: Option<AgentIdentity>,
    mut stream: TcpStream,
) {
    let Some(mut parsed) = read_proxy_http_request(&mut stream, &gw_conn.body_budget_sem).await else {
        return;
    };

    let identity = if let Some(pinned) = bound_id {
        pinned
    } else {
        let org_id = header_ci(&parsed.headers, "X-Aegis-Org")
            .map(str::to_string)
            .unwrap_or_else(|| "default-org".to_string());
        let agent_id = header_ci(&parsed.headers, "X-Aegis-Agent")
            .map(str::to_string)
            .unwrap_or_else(|| "sandbox-agent".to_string());
        AgentIdentity::new(org_id, agent_id, "Sandboxed Process")
    };

    // Plane 3 Zero-MITM All-Ecosystem Read-Only Registry & Artifact Proxy (`/__aegis/reg/<eco>/...`).
    let reg_origin = extract_origin_path_and_query(&parsed.raw_target);
    let reg_origin_path = reg_origin.split('?').next().unwrap_or(reg_origin.as_str());
    if reg_origin_path == "/__aegis/reg" || reg_origin_path.starts_with("/__aegis/reg/") {
        handle_registry_proxy_request(&gw_conn, &mut stream, local_addr, &identity, &mut parsed).await;
        return;
    }

    // Internal local MCP broker relay (`/__aegis/mcp/_kernel` and `/__aegis/mcp/<server_id>`).
    let mcp_origin = extract_origin_path_and_query(&parsed.raw_target);
    let mcp_origin_path = mcp_origin.split('?').next().unwrap_or(mcp_origin.as_str());
    if mcp_origin_path == "/__aegis/mcp" || mcp_origin_path.starts_with("/__aegis/mcp/") {
        handle_mcp_broker_relay(&gw_conn, &mut stream, &mut parsed).await;
        return;
    }

    // Claude Harness model bridge (`/__aegis/base/claude-bridge/...`).
    if let Some(sub_path) = claude_bridge::claude_bridge_route(&parsed.raw_target) {
        handle_claude_bridge_request(&gw_conn, &mut stream, &identity, &sub_path, &mut parsed).await;
        return;
    }

    // Base-URL reverse proxy: plaintext loopback -> L7 DLP/secret injection -> TLS to provider.
    if let Some((domain, upstream_path)) = base_url_route(&parsed.raw_target) {
        handle_base_url_reverse_proxy(
            &gw_conn,
            &mut stream,
            &identity,
            domain,
            &upstream_path,
            &mut parsed,
        )
        .await;
        return;
    }

    // HTTPS CONNECT Tunneling support.
    if parsed.method.eq_ignore_ascii_case("CONNECT") {
        let _ = parsed.body_permits.take();
        handle_connect_tunnel(&gw_conn, &mut stream, &identity, &parsed).await;
        return;
    }

    if parsed
        .raw_target
        .trim()
        .get(..8)
        .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
    {
        write_proxy_json_error(
            &mut stream,
            "HTTP/1.1 400 Bad Request",
            json!({
                "egress": "https_forward_proxy_unsupported",
                "reason": "Absolute https:// URIs are rejected on the plaintext forward-proxy path; use CONNECT tunneling or /__aegis/base/<provider>"
            }),
        )
        .await;
        return;
    }

    handle_forward_http_proxy(&gw_conn, &mut stream, &identity, &mut parsed).await;
}

async fn handle_registry_proxy_request(
    gw_conn: &AegisEgressGateway,
    stream: &mut TcpStream,
    local_addr: SocketAddr,
    identity: &AgentIdentity,
    parsed: &mut ParsedProxyRequest,
) {
    let Some(reg_engine) = gw_conn.registry_engine().await else {
        write_proxy_json_error(
            stream,
            "HTTP/1.1 403 Forbidden (aegis: registry_proxy_disabled)",
            json!({
                "error": "[aegis:registry_proxy_disabled] Plane 3 Read-Only Registry Proxy is disabled",
                "egress": "registry_proxy_disabled",
                "reason": "Plane 3 Read-Only Registry Proxy is disabled"
            }),
        )
        .await;
        return;
    };
    let Some((eco, subpath)) = RegistryProxyEngine::parse_registry_route(&parsed.raw_target) else {
        write_proxy_json_error(
            stream,
            "HTTP/1.1 400 Bad Request (aegis: invalid_registry_route)",
            json!({
                "error": format!("[aegis:invalid_registry_route] Invalid registry route '{}'", parsed.raw_target),
                "egress": "invalid_registry_route",
                "reason": "Invalid Plane 3 registry route path",
                "target": parsed.raw_target
            }),
        )
        .await;
        return;
    };
    let local_host_fallback = local_addr.to_string();
    let req_ctx = RegistryRequestContext {
        identity,
        eco: &eco,
        upstream_subpath: &subpath,
        method: &parsed.method,
        headers: &parsed.headers,
        body: &parsed.body,
    };
    let deps = RegistryGatewayDeps {
        local_host_fallback: &local_host_fallback,
        tls_config: &gw_conn.tls_config,
        upstream_overrides: &gw_conn.upstream_overrides,
        vault: &gw_conn.vault,
        scopes: &gw_conn.scopes,
        event_sink: &gw_conn.event_sink,
    };
    let body_permits = parsed.body_permits.take();
    reg_engine
        .handle_http_request_with_permits(stream, &req_ctx, &deps, body_permits)
        .await;
}

async fn handle_mcp_broker_relay(
    gw_conn: &AegisEgressGateway,
    stream: &mut TcpStream,
    parsed: &mut ParsedProxyRequest,
) {
    if !matches!(
        parsed.method.as_str(),
        "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "HEAD" | "OPTIONS"
    ) {
        let b = json!({
            "egress": "invalid_mcp_method",
            "method": parsed.method
        })
        .to_string();
        send_json_response(stream, "HTTP/1.1 405 Method Not Allowed", &b).await;
        return;
    }
    let Some(broker_path) = local_mcp_broker_route(&parsed.raw_target) else {
        let b = json!({
            "egress": "invalid_mcp_broker_route",
            "target": parsed.raw_target
        })
        .to_string();
        send_json_response(stream, "HTTP/1.1 400 Bad Request", &b).await;
        return;
    };
    let endpoint_opt = gw_conn.local_mcp_broker_endpoint.read().await.clone();
    let Some(endpoint) = endpoint_opt else {
        let b = json!({ "error": "Local MCP broker relay is not active in this session" })
            .to_string();
        send_json_response(stream, "HTTP/1.1 503 Service Unavailable", &b).await;
        return;
    };
    let body_permits = parsed.body_permits.take();
    let relay_res = if let Some(tcp_addr) = endpoint.strip_prefix("tcp://") {
        match tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect(tcp_addr)).await {
            Ok(Ok(mut bs)) => {
                relay_to_local_broker_stream(
                    &mut bs,
                    stream,
                    &parsed.method,
                    &broker_path,
                    tcp_addr,
                    &parsed.headers,
                    &parsed.body,
                    body_permits,
                )
                .await
            }
            Ok(Err(e)) => Err(e.into()),
            Err(_) => Err(anyhow::anyhow!("Local MCP broker TCP connect timed out")),
        }
    } else {
        #[cfg(unix)]
        {
            match tokio::time::timeout(
                UPSTREAM_CONNECT_TIMEOUT,
                tokio::net::UnixStream::connect(&endpoint),
            )
            .await
            {
                Ok(Ok(mut bs)) => {
                    relay_to_local_broker_stream(
                        &mut bs,
                        stream,
                        &parsed.method,
                        &broker_path,
                        "aegis-session-broker",
                        &parsed.headers,
                        &parsed.body,
                        body_permits,
                    )
                    .await
                }
                Ok(Err(e)) => Err(e.into()),
                Err(_) => Err(anyhow::anyhow!("Local MCP broker Unix connect timed out")),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = body_permits;
            Err(anyhow::anyhow!(
                "Unix socket broker not supported on this platform"
            ))
        }
    };
    if let Err(err) = relay_res {
        let b = json!({ "error": format!("Local MCP broker relay failed: {err}") }).to_string();
        send_json_response(stream, "HTTP/1.1 502 Bad Gateway", &b).await;
    }
}

async fn gunzip_bounded_async(raw_body: &[u8]) -> Result<Vec<u8>, &'static str> {
    let owned = raw_body.to_vec();
    tokio::task::spawn_blocking(move || gunzip_bounded(&owned, MAX_PROXY_BODY_BYTES))
        .await
        .unwrap_or(Err("gzip decompression task failed"))
}

async fn send_dlp_body_decode_error(stream: &mut TcpStream, err: DlpBodyDecodeError) {
    match err {
        DlpBodyDecodeError::UnsupportedEncoding(msg) => {
            let body = json!({
                "egress": "unsupported_content_encoding",
                "error": msg,
                "message": format!("Unsupported Content-Encoding on DLP-inspected route: {msg}")
            })
            .to_string();
            send_json_response(stream, "HTTP/1.1 415 Unsupported Media Type", &body).await;
        }
        DlpBodyDecodeError::InvalidGzip(msg) => {
            let body = json!({
                "egress": "blocked_exfiltration",
                "placeholder": "DLP:UNINSPECTABLE_GZIP_BODY",
                "message": format!("Blocked gzip request body that failed bounded DLP inspection: {msg}")
            })
            .to_string();
            send_json_response(stream, "HTTP/1.1 403 Forbidden", &body).await;
        }
    }
}

struct PreparedLlmRequest<'a> {
    effective_body: Cow<'a, [u8]>,
    injected_headers: HashMap<String, String>,
    injected_path: String,
    pseudo_table: Option<Arc<PseudonymSessionTable>>,
    breaker: Option<Arc<breaker::SessionBreakerState>>,
    pricing_snapshot: crate::pricing::ModelPricingTable,
    pre_flight: Option<breaker::PreFlightReservation>,
}

#[allow(clippy::too_many_arguments)]
async fn prepare_and_authorize_llm_request<'a>(
    gw_conn: &AegisEgressGateway,
    stream: &mut TcpStream,
    identity: &AgentIdentity,
    spec: &OutboundRequestSpec,
    headers: &HashMap<String, String>,
    raw_body: &'a [u8],
    dlp_block_hint: Option<&str>,
    model_override: Option<&str>,
) -> Option<PreparedLlmRequest<'a>> {
    let encoding = match parse_supported_content_encoding(headers) {
        Ok(enc) => enc,
        Err(msg) => {
            send_dlp_body_decode_error(stream, DlpBodyDecodeError::UnsupportedEncoding(msg)).await;
            return None;
        }
    };
    let was_gzip = encoding == ContentEncodingKind::Gzip;
    let canonical_raw_body: Cow<'a, [u8]> = if was_gzip && !raw_body.is_empty() {
        match gunzip_bounded_async(raw_body).await {
            Ok(plain) => Cow::Owned(plain),
            Err(msg) => {
                send_dlp_body_decode_error(stream, DlpBodyDecodeError::InvalidGzip(msg)).await;
                return None;
            }
        }
    } else {
        Cow::Borrowed(raw_body)
    };

    let (effective_req_body, redacted_event) = if let Some(sanitized) = gw_conn
        .maybe_sanitize_llm_tool_history_body(&identity.org_id, canonical_raw_body.as_ref())
        .await
    {
        (
            Cow::Owned(sanitized.bytes),
            Some((sanitized.labels, sanitized.redacted_fields)),
        )
    } else {
        (canonical_raw_body, None)
    };
    let inspect_body_text: Cow<'_, str> = if was_gzip {
        String::from_utf8_lossy(effective_req_body.as_ref())
    } else {
        match decode_dlp_body_text(headers, effective_req_body.as_ref()) {
            Ok(t) => t,
            Err(err) => {
                send_dlp_body_decode_error(stream, err).await;
                return None;
            }
        }
    };
    match gw_conn
        .inspect_and_inject_with_body(identity, spec, Some(inspect_body_text.as_ref()))
        .await
    {
        Ok(EgressVerdict::AllowedAndSanitized {
            mut injected_headers,
            injected_path,
            ..
        }) => {
            if let Some((labels, redacted_fields)) = redacted_event {
                gw_conn
                    .emit_guard_event(EgressGuardEvent::DlpRedacted {
                        org_id: identity.org_id.clone(),
                        agent_id: identity.agent_id.clone(),
                        domain: spec.target_domain.clone(),
                        path: normalize_request_path(&spec.path),
                        labels,
                        redacted_fields,
                    })
                    .await;
            }
            let (dlp_cfg, pseudo_table, breaker) =
                gw_conn.resolve_agent_stage1_handles(identity).await;
            let pricing_snapshot = gw_conn.pricing.read().await.clone();

            let pre_flight = if let Some(ref b) = breaker {
                match b.pre_flight_check_and_reserve_with_detail_and_model(
                    effective_req_body.as_ref(),
                    &pricing_snapshot,
                    model_override,
                ) {
                    Ok(res) => Some(res),
                    Err(rej) => {
                        if let Some(ev) = rej.event {
                            gw_conn.emit_guard_event(ev).await;
                        }
                        let resp = breaker::format_tripwire_http_response(
                            &rej.reason,
                            rej.projected_cost_micro_usd,
                            rej.projected_tokens,
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                        return None;
                    }
                }
            } else {
                None
            };

            let mut effective_body: Cow<'a, [u8]> = effective_req_body;
            if dlp_cfg
                .as_ref()
                .is_some_and(|c: &DlpGatewayConfig| c.pseudonym_mode == PseudonymMode::Pseudonymize)
            {
                if let Some(ref tbl) = pseudo_table {
                    let custom_rules = dlp_cfg
                        .as_ref()
                        .map(|c| c.custom_patterns.as_slice())
                        .unwrap_or(&[]);
                    if let Some(masked) =
                        tbl.pseudonymize_json_request_body(effective_body.as_ref(), custom_rules)
                    {
                        effective_body = Cow::Owned(masked);
                    }
                }
            }

            if was_gzip {
                injected_headers.retain(|k, _| !k.eq_ignore_ascii_case("content-encoding"));
            }
            if let Some(cl_key) = injected_headers
                .keys()
                .find(|k| k.eq_ignore_ascii_case("content-length"))
                .cloned()
            {
                injected_headers.insert(cl_key, effective_body.len().to_string());
            }

            Some(PreparedLlmRequest {
                effective_body,
                injected_headers,
                injected_path,
                pseudo_table,
                breaker,
                pricing_snapshot,
                pre_flight,
            })
        }
        Ok(EgressVerdict::RequiresEscalation { domain, reason }) => {
            let body = json!({
                "egress": "escalation_required",
                "domain": domain,
                "reason": reason
            })
            .to_string();
            send_json_response(stream, "HTTP/1.1 403 Forbidden", &body).await;
            None
        }
        Ok(EgressVerdict::BlockedSecretExfiltration {
            placeholder,
            unauthorized_domain,
        }) => {
            let (_, _, breaker) = gw_conn.resolve_agent_stage1_handles(identity).await;
            if let Some(b) = breaker {
                b.record_dlp_block();
            }
            gw_conn
                .emit_guard_event(EgressGuardEvent::DlpBlocked {
                    org_id: identity.org_id.clone(),
                    agent_id: identity.agent_id.clone(),
                    domain: unauthorized_domain.clone(),
                    placeholder: placeholder.clone(),
                })
                .await;
            let detail = crate::vault::inspect_outbound_dlp_detail(
                &gw_conn.vault,
                &identity.org_id,
                &spec.path,
                &spec.headers,
                Some(inspect_body_text.as_ref()),
                &placeholder,
            )
            .await;
            let suffix = dlp_block_hint
                .unwrap_or(" (not an Anthropic/provider login error — do NOT run /login)");
            let provider_msg = format!(
                "Blocked by local Aegis OS outbound DLP proxy [rule={} path={} preview={} on {unauthorized_domain}]{suffix}",
                detail.rule_label, detail.json_path, detail.masked_preview
            );
            let legacy_msg = format!(
                "Blocked by local Aegis OS outbound DLP proxy [{placeholder} on {unauthorized_domain}]{suffix}"
            );
            let body = json!({
                "type": "error",
                "error": {
                    "type": "permission_error",
                    "message": provider_msg,
                },
                "aegis": {
                    "egress": "blocked_exfiltration",
                    "json_path": detail.json_path,
                    "rule_label": detail.rule_label,
                    "masked_preview": detail.masked_preview,
                    "unauthorized_domain": unauthorized_domain,
                    "not_auth_error": true,
                },
                "egress": "blocked_exfiltration",
                "placeholder": placeholder,
                "unauthorized_domain": unauthorized_domain,
                "message": legacy_msg,
            })
            .to_string();
            send_json_response(stream, "HTTP/1.1 403 Forbidden", &body).await;
            None
        }
        Err(err) => {
            let body = json!({ "error": err.to_string() }).to_string();
            send_json_response(stream, "HTTP/1.1 400 Bad Request", &body).await;
            None
        }
    }
}

struct LlmTargetDesc<'a> {
    provider_label: Option<&'a str>,
    target_domain: &'a str,
}

async fn settle_or_cancel_llm_result(
    gw_conn: &AegisEgressGateway,
    stream: &mut TcpStream,
    target: LlmTargetDesc<'_>,
    breaker: &Option<Arc<breaker::SessionBreakerState>>,
    pre_flight: Option<breaker::PreFlightReservation>,
    pricing_snapshot: &crate::pricing::ModelPricingTable,
    result: anyhow::Result<ForwardLlmOutcome>,
) {
    match result {
        Ok(outcome) => {
            if let (Some(b), Some(res)) = (breaker.as_ref(), pre_flight) {
                if let Some(ev) = b.settle_reservation_with_stream_bytes(
                    res,
                    &outcome.usage,
                    pricing_snapshot,
                    outcome.charge_fallback_on_zero,
                    outcome.observed_stream_bytes,
                ) {
                    gw_conn.emit_guard_event(ev).await;
                }
            }
        }
        Err(err) => {
            if let (Some(b), Some(res)) = (breaker.as_ref(), pre_flight) {
                b.cancel_reservation(res);
            }
            let body = format_upstream_502_json(
                target.provider_label,
                target.target_domain,
                &err.to_string(),
            );
            send_json_response(stream, "HTTP/1.1 502 Bad Gateway", &body).await;
        }
    }
}

async fn handle_claude_bridge_request(
    gw_conn: &AegisEgressGateway,
    stream: &mut TcpStream,
    identity: &AgentIdentity,
    sub_path: &str,
    parsed: &mut ParsedProxyRequest,
) {
    let body_permits = parsed.body_permits.take();
    let Some(bridge_cfg) = gw_conn.claude_bridge().await else {
        let body = json!({
            "type": "error",
            "error": {
                "type": "not_found_error",
                "message": "claude-bridge is not configured for this session"
            }
        })
        .to_string();
        send_json_response(stream, "HTTP/1.1 404 Not Found", &body).await;
        return;
    };

    let sub_path_only = sub_path.split('?').next().unwrap_or(sub_path);
    let aux_body_cow: Cow<'_, [u8]> = if parsed.method.eq_ignore_ascii_case("POST")
        && matches!(sub_path_only, "/v1/messages/count_tokens" | "/messages/count_tokens")
        && !parsed.body.is_empty()
    {
        let encoding = match parse_supported_content_encoding(&parsed.headers) {
            Ok(enc) => enc,
            Err(msg) => {
                send_dlp_body_decode_error(stream, DlpBodyDecodeError::UnsupportedEncoding(msg))
                    .await;
                return;
            }
        };
        if encoding == ContentEncodingKind::Gzip || parsed.body.starts_with(&[0x1f, 0x8b, 0x08]) {
            match gunzip_bounded_async(&parsed.body).await {
                Ok(plain) => Cow::Owned(plain),
                Err(msg) => {
                    if encoding == ContentEncodingKind::Gzip {
                        send_dlp_body_decode_error(stream, DlpBodyDecodeError::InvalidGzip(msg))
                            .await;
                        return;
                    }
                    Cow::Borrowed(parsed.body.as_slice())
                }
            }
        } else {
            Cow::Borrowed(parsed.body.as_slice())
        }
    } else {
        Cow::Borrowed(parsed.body.as_slice())
    };

    if let Some((status, aux_body)) = claude_bridge::maybe_handle_auxiliary_endpoint(
        &parsed.method,
        sub_path,
        aux_body_cow.as_ref(),
        &bridge_cfg,
    ) {
        drop(body_permits);
        let reason_phrase = if status == 200 { "OK" } else { "Error" };
        let status_line = format!("HTTP/1.1 {status} {reason_phrase}");
        send_json_response(stream, &status_line, &aux_body).await;
        return;
    }

    let mut route_headers = parsed.headers.clone();
    route_headers.retain(|k, _| !k.eq_ignore_ascii_case("host"));
    let spec_path = match bridge_cfg.wire_protocol {
        ClaudeBridgeWireProtocol::AnthropicNative => {
            match claude_bridge::join_anthropic_path_checked(&bridge_cfg.base_path, sub_path) {
                Ok(p) => p,
                Err(err) => {
                    let body = json!({
                        "type": "error",
                        "error": {
                            "type": "invalid_request_error",
                            "message": err.to_string(),
                        }
                    })
                    .to_string();
                    send_json_response(stream, "HTTP/1.1 400 Bad Request", &body).await;
                    return;
                }
            }
        }
        ClaudeBridgeWireProtocol::OpenAiChatCompletions => {
            let p = claude_bridge::join_openai_chat_path(&bridge_cfg.base_path);
            if !claude_bridge::is_safe_http_path(&p) {
                let body = json!({
                    "type": "error",
                    "error": {
                        "type": "invalid_request_error",
                        "message": "unsafe OpenAI upstream request path",
                    }
                })
                .to_string();
                send_json_response(stream, "HTTP/1.1 400 Bad Request", &body).await;
                return;
            }
            p
        }
        ClaudeBridgeWireProtocol::OpenAiCodexResponses => {
            let p = claude_bridge::join_codex_responses_path(&bridge_cfg.base_path);
            if !claude_bridge::is_safe_http_path(&p) {
                let body = json!({
                    "type": "error",
                    "error": {
                        "type": "invalid_request_error",
                        "message": "unsafe Codex upstream request path",
                    }
                })
                .to_string();
                send_json_response(stream, "HTTP/1.1 400 Bad Request", &body).await;
                return;
            }
            p
        }
    };
    let spec = OutboundRequestSpec {
        target_domain: bridge_cfg.upstream_domain.clone(),
        method: parsed.method.clone(),
        path: spec_path.clone(),
        headers: route_headers,
    };

    let Some(mut prep) = prepare_and_authorize_llm_request(
        gw_conn,
        stream,
        identity,
        &spec,
        &parsed.headers,
        &parsed.body,
        Some(" (not an Anthropic/provider login error — do NOT run /login)"),
        bridge_cfg.model_override.as_deref(),
    )
    .await
    else {
        return;
    };

    let override_entry = gw_conn
        .upstream_overrides
        .read()
        .await
        .get(&bridge_cfg.upstream_domain)
        .cloned();
    let (up_addr, use_tls, allow_override_local) = if let Some((addr, tls)) = override_entry {
        (addr, tls, true)
    } else {
        (
            bridge_cfg.upstream_addr.clone(),
            bridge_cfg.use_tls,
            bridge_cfg.allow_local_upstream,
        )
    };

    match bridge_cfg.wire_protocol {
        ClaudeBridgeWireProtocol::AnthropicNative => {
            if let Some(rewritten) = claude_bridge::rewrite_anthropic_model_in_body(
                prep.effective_body.as_ref(),
                bridge_cfg.model_override.as_deref(),
            ) {
                prep.effective_body = Cow::Owned(rewritten);
            }
            let mut upstream_headers =
                claude_bridge::build_anthropic_upstream_headers(&prep.injected_headers, &bridge_cfg);
            upstream_headers.retain(|k, _| !k.eq_ignore_ascii_case("content-encoding"));
            let host_hdr = bridge_cfg.host_header();
            let fwd_req = ForwardHttpRequest {
                target: UpstreamDialTarget {
                    upstream_addr: &up_addr,
                    allow_override_local,
                    use_tls,
                    server_name: &bridge_cfg.upstream_domain,
                    domain: &host_hdr,
                },
                method: &parsed.method,
                path: &spec_path,
                headers: &upstream_headers,
                body: prep.effective_body.as_ref(),
            };
            if prep.pseudo_table.is_none() && prep.breaker.is_none() {
                if let Err(err) = forward_reverse_proxy(
                    stream,
                    &gw_conn.tls_config,
                    gw_conn.upstream_idle_read_timeout(),
                    fwd_req,
                    body_permits,
                )
                .await
                {
                    let body = format_upstream_502_json(
                        Some(&bridge_cfg.provider_label),
                        &bridge_cfg.upstream_domain,
                        &err.to_string(),
                    );
                    send_json_response(stream, "HTTP/1.1 502 Bad Gateway", &body).await;
                }
            } else {
                let res = forward_l7_model_proxy(
                    stream,
                    &gw_conn.tls_config,
                    gw_conn.upstream_idle_read_timeout(),
                    fwd_req,
                    prep.pseudo_table.as_deref(),
                    body_permits,
                )
                .await;
                settle_or_cancel_llm_result(
                    gw_conn,
                    stream,
                    LlmTargetDesc {
                        provider_label: Some(&bridge_cfg.provider_label),
                        target_domain: &bridge_cfg.upstream_domain,
                    },
                    &prep.breaker,
                    prep.pre_flight,
                    &prep.pricing_snapshot,
                    res,
                )
                .await;
            }
        }
        ClaudeBridgeWireProtocol::OpenAiChatCompletions => {
            let (oa_body, eff_model, _is_stream) =
                match claude_bridge::translate_anthropic_request_to_openai(
                    prep.effective_body.as_ref(),
                    &bridge_cfg,
                ) {
                    Ok(v) => v,
                    Err(err) => {
                        if let (Some(ref b), Some(res)) = (&prep.breaker, prep.pre_flight) {
                            b.cancel_reservation(res);
                        }
                        let body = json!({
                            "type": "error",
                            "error": {
                                "type": "invalid_request_error",
                                "message": err.to_string(),
                            }
                        })
                        .to_string();
                        send_json_response(stream, "HTTP/1.1 400 Bad Request", &body).await;
                        return;
                    }
                };
            let res = forward_claude_bridge_openai(
                gw_conn,
                stream,
                OpenAiBridgeForwardParams {
                    bridge: &bridge_cfg,
                    upstream_addr: &up_addr,
                    allow_override_local,
                    use_tls,
                    openai_body: &oa_body,
                    fallback_model: &eff_model,
                    pseudonym_table: prep.pseudo_table.as_deref(),
                    body_permits,
                },
            )
            .await;
            settle_or_cancel_llm_result(
                gw_conn,
                stream,
                LlmTargetDesc {
                    provider_label: Some(&bridge_cfg.provider_label),
                    target_domain: &bridge_cfg.upstream_domain,
                },
                &prep.breaker,
                prep.pre_flight,
                &prep.pricing_snapshot,
                res,
            )
            .await;
        }
        ClaudeBridgeWireProtocol::OpenAiCodexResponses => {
            let (codex_body, eff_model, client_wanted_stream) =
                match claude_bridge::translate_anthropic_request_to_codex_responses(
                    prep.effective_body.as_ref(),
                    &bridge_cfg,
                ) {
                    Ok(v) => v,
                    Err(err) => {
                        if let (Some(ref b), Some(res)) = (&prep.breaker, prep.pre_flight) {
                            b.cancel_reservation(res);
                        }
                        let body = json!({
                            "type": "error",
                            "error": {
                                "type": "invalid_request_error",
                                "message": err.to_string(),
                            }
                        })
                        .to_string();
                        send_json_response(stream, "HTTP/1.1 400 Bad Request", &body).await;
                        return;
                    }
                };
            let res = forward_claude_bridge_codex_responses(
                gw_conn,
                stream,
                CodexBridgeForwardParams {
                    initial_bridge: &bridge_cfg,
                    upstream_addr: &up_addr,
                    allow_override_local,
                    use_tls,
                    codex_body: &codex_body,
                    fallback_model: &eff_model,
                    client_wanted_stream,
                    pseudonym_table: prep.pseudo_table.as_deref(),
                    body_permits,
                },
            )
            .await;
            settle_or_cancel_llm_result(
                gw_conn,
                stream,
                LlmTargetDesc {
                    provider_label: Some(&bridge_cfg.provider_label),
                    target_domain: &bridge_cfg.upstream_domain,
                },
                &prep.breaker,
                prep.pre_flight,
                &prep.pricing_snapshot,
                res,
            )
            .await;
        }
    }
}

async fn handle_base_url_reverse_proxy(
    gw_conn: &AegisEgressGateway,
    stream: &mut TcpStream,
    identity: &AgentIdentity,
    domain: &str,
    upstream_path: &str,
    parsed: &mut ParsedProxyRequest,
) {
    let body_permits = parsed.body_permits.take();
    let mut route_headers = parsed.headers.clone();
    route_headers.retain(|k, _| !k.eq_ignore_ascii_case("host"));
    let spec = OutboundRequestSpec {
        target_domain: domain.to_string(),
        method: parsed.method.clone(),
        path: upstream_path.to_string(),
        headers: route_headers,
    };

    let Some(mut prep) = prepare_and_authorize_llm_request(
        gw_conn,
        stream,
        identity,
        &spec,
        &parsed.headers,
        &parsed.body,
        Some(" (not an Anthropic/provider login error — do NOT run /login)"),
        None,
    )
    .await
    else {
        return;
    };

    if prep.breaker.is_some() {
        if let Some(with_usage) = breaker::maybe_inject_openai_include_usage(
            domain,
            &prep.injected_path,
            prep.effective_body.as_ref(),
        ) {
            prep.effective_body = Cow::Owned(with_usage);
            if let Some(cl_key) = prep
                .injected_headers
                .keys()
                .find(|k| k.eq_ignore_ascii_case("content-length"))
                .cloned()
            {
                prep.injected_headers
                    .insert(cl_key, prep.effective_body.len().to_string());
            }
        }
    }

    let override_entry = gw_conn.upstream_overrides.read().await.get(domain).cloned();
    let allow_override_local = override_entry.is_some();
    let (up_addr, use_tls) = override_entry.unwrap_or_else(|| (format!("{domain}:443"), true));

    let fwd_req = ForwardHttpRequest {
        target: UpstreamDialTarget {
            upstream_addr: &up_addr,
            allow_override_local,
            use_tls,
            server_name: domain,
            domain,
        },
        method: &parsed.method,
        path: &prep.injected_path,
        headers: &prep.injected_headers,
        body: prep.effective_body.as_ref(),
    };

    if prep.pseudo_table.is_none() && prep.breaker.is_none() {
        if let Err(err) = forward_reverse_proxy(
            stream,
            &gw_conn.tls_config,
            gw_conn.upstream_idle_read_timeout(),
            fwd_req,
            body_permits,
        )
        .await
        {
            let body = format_upstream_502_json(None, domain, &err.to_string());
            send_json_response(stream, "HTTP/1.1 502 Bad Gateway", &body).await;
        }
    } else {
        let res = forward_l7_model_proxy(
            stream,
            &gw_conn.tls_config,
            gw_conn.upstream_idle_read_timeout(),
            fwd_req,
            prep.pseudo_table.as_deref(),
            body_permits,
        )
        .await;
        settle_or_cancel_llm_result(
            gw_conn,
            stream,
            LlmTargetDesc {
                provider_label: None,
                target_domain: domain,
            },
            &prep.breaker,
            prep.pre_flight,
            &prep.pricing_snapshot,
            res,
        )
        .await;
    }
}

async fn handle_connect_tunnel(
    gw_conn: &AegisEgressGateway,
    stream: &mut TcpStream,
    identity: &AgentIdentity,
    parsed: &ParsedProxyRequest,
) {
    let (parsed_host, parsed_port) =
        if !parsed.raw_target.trim().is_empty() && parsed.raw_target != "/" {
            split_host_and_port(&parsed.raw_target, 443)
        } else {
            let host_hdr = header_ci(&parsed.headers, "Host").unwrap_or("localhost");
            split_host_and_port(host_hdr, 443)
        };
    let connect_spec = OutboundRequestSpec {
        target_domain: parsed_host.clone(),
        method: "CONNECT".to_string(),
        path: "/".to_string(),
        headers: parsed.headers.clone(),
    };
    match gw_conn
        .inspect_and_inject_with_body(identity, &connect_spec, None)
        .await
    {
        Ok(EgressVerdict::AllowedAndSanitized { .. }) => {
            let default_dial = if parsed_host.contains(':') {
                format!("[{parsed_host}]:{parsed_port}")
            } else {
                format!("{parsed_host}:{parsed_port}")
            };
            #[cfg(test)]
            let test_up = header_ci(&parsed.headers, "X-Aegis-Upstream")
                .map(|s| s.trim().to_string())
                .filter(|s| s.starts_with("127.0.0.1:") || s.starts_with("localhost:"));
            let override_entry = gw_conn
                .upstream_overrides
                .read()
                .await
                .get(&connect_spec.target_domain)
                .cloned();
            #[cfg(test)]
            let allow_override_local = override_entry.is_some() || test_up.is_some();
            #[cfg(not(test))]
            let allow_override_local = override_entry.is_some();

            if parsed_port != 443 && !allow_override_local {
                let body = json!({
                    "egress": "connect_port_forbidden",
                    "target": parsed_host,
                    "port": parsed_port,
                    "reason": "CONNECT tunneling is restricted to port 443"
                })
                .to_string();
                send_json_response(stream, "HTTP/1.1 403 Forbidden", &body).await;
                return;
            }

            let dial_addr = if let Some((ov_addr, _)) = override_entry {
                ov_addr
            } else {
                #[cfg(test)]
                {
                    test_up.unwrap_or(default_dial)
                }
                #[cfg(not(test))]
                {
                    default_dial
                }
            };
            match connect_upstream_tcp(&dial_addr, allow_override_local).await {
                Ok(mut upstream) => {
                    if stream
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await
                        .is_ok()
                    {
                        if !parsed.buffered_tail.is_empty() {
                            let _ = upstream.write_all(&parsed.buffered_tail).await;
                        }
                        let start = tokio::time::Instant::now();
                        let last_activity_ms = std::sync::atomic::AtomicU64::new(0);
                        let mut c_wrapped = ActivityTrackStream {
                            inner: stream,
                            start,
                            last_activity_ms: &last_activity_ms,
                        };
                        let mut u_wrapped = ActivityTrackStream {
                            inner: &mut upstream,
                            start,
                            last_activity_ms: &last_activity_ms,
                        };
                        tokio::select! {
                            res = tokio::io::copy_bidirectional(&mut c_wrapped, &mut u_wrapped) => {
                                let _ = res;
                            }
                            _ = async {
                                loop {
                                    let last = last_activity_ms
                                        .load(std::sync::atomic::Ordering::Relaxed);
                                    let wake_at = start
                                        + std::time::Duration::from_millis(last)
                                        + CONNECT_TUNNEL_IDLE_TIMEOUT;
                                    tokio::time::sleep_until(wake_at).await;
                                    let now_last = last_activity_ms
                                        .load(std::sync::atomic::Ordering::Relaxed);
                                    if start.elapsed()
                                        >= std::time::Duration::from_millis(now_last)
                                            + CONNECT_TUNNEL_IDLE_TIMEOUT
                                    {
                                        break;
                                    }
                                }
                            } => {}
                        }
                    }
                }
                Err(err) => {
                    let body = json!({
                        "egress": "upstream_connect_error",
                        "target": dial_addr,
                        "error": err.to_string()
                    })
                    .to_string();
                    send_json_response(stream, "HTTP/1.1 502 Bad Gateway", &body).await;
                }
            }
        }
        Ok(EgressVerdict::RequiresEscalation { domain, reason }) => {
            let body = json!({
                "egress": "escalation_required",
                "domain": domain,
                "reason": reason
            })
            .to_string();
            send_json_response(stream, "HTTP/1.1 403 Forbidden", &body).await;
        }
        Ok(EgressVerdict::BlockedSecretExfiltration {
            placeholder,
            unauthorized_domain,
        }) => {
            let body = json!({
                "egress": "blocked_exfiltration",
                "placeholder": placeholder,
                "unauthorized_domain": unauthorized_domain,
                "message": format!(
                    "Blocked by local Aegis OS outbound DLP proxy [{placeholder} on {unauthorized_domain}] (not an Anthropic/provider login error — do NOT run /login)"
                )
            })
            .to_string();
            send_json_response(stream, "HTTP/1.1 403 Forbidden", &body).await;
        }
        Err(e) => {
            let body = json!({ "error": e.to_string() }).to_string();
            send_json_response(stream, "HTTP/1.1 400 Bad Request", &body).await;
        }
    }
}

async fn handle_forward_http_proxy(
    gw_conn: &AegisEgressGateway,
    stream: &mut TcpStream,
    identity: &AgentIdentity,
    parsed: &mut ParsedProxyRequest,
) {
    let body_permits = parsed.body_permits.take();
    let encoding = match parse_supported_content_encoding(&parsed.headers) {
        Ok(enc) => enc,
        Err(msg) => {
            send_dlp_body_decode_error(stream, DlpBodyDecodeError::UnsupportedEncoding(msg)).await;
            return;
        }
    };
    let req_body_text: Cow<'_, str> = if parsed.body.is_empty() {
        Cow::Borrowed("")
    } else if encoding == ContentEncodingKind::Gzip {
        match gunzip_bounded_async(&parsed.body).await {
            Ok(plain) => Cow::Owned(String::from_utf8_lossy(&plain).into_owned()),
            Err(msg) => {
                send_dlp_body_decode_error(stream, DlpBodyDecodeError::InvalidGzip(msg)).await;
                return;
            }
        }
    } else {
        match decode_dlp_body_text(&parsed.headers, &parsed.body) {
            Ok(t) => t,
            Err(err) => {
                send_dlp_body_decode_error(stream, err).await;
                return;
            }
        }
    };
    let method = parsed.method.clone();
    let raw_target = parsed.raw_target.clone();
    let headers = parsed.headers.clone();
    let req_body = &parsed.body;

    let host_hdr_raw = header_ci(&headers, "Host").unwrap_or("localhost");
    let (host_hdr_domain, _) = split_host_and_port(host_hdr_raw, 80);
    let trimmed_target = raw_target.trim();
    let uri_domain = trimmed_target
        .get(..7)
        .filter(|s| s.eq_ignore_ascii_case("http://"))
        .map(|_| &trimmed_target[7..])
        .and_then(|rest| rest.split(['/', '?', '#']).next())
        .map(|auth| split_host_and_port(auth, 80).0)
        .filter(|d| !d.is_empty());
    if let Some(ref ud) = uri_domain {
        if !ud.eq_ignore_ascii_case(&host_hdr_domain) {
            let body = json!({
                "egress": "domain_fronting_mismatch",
                "uri_domain": ud,
                "host_header": host_hdr_domain
            })
            .to_string();
            send_json_response(stream, "HTTP/1.1 403 Forbidden", &body).await;
            return;
        }
    }
    let target_domain = uri_domain.unwrap_or(host_hdr_domain);
    let upstream_override = gw_conn
        .upstream_overrides
        .read()
        .await
        .get(&target_domain)
        .cloned();
    let has_test_upstream_hdr = cfg!(test) && has_header_ci(&headers, "X-Aegis-Upstream");
    let allow_override_local = upstream_override.is_some() || has_test_upstream_hdr;
    let should_forward_upstream = upstream_override.is_some()
        || (cfg!(test)
            && (has_test_upstream_hdr
                || header_ci(&headers, "X-Aegis-Forward")
                    .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))));
    let upstream_addr = upstream_override
        .map(|(addr, _)| addr)
        .unwrap_or_else(|| resolve_upstream_addr(&raw_target, &headers));
    let spec = OutboundRequestSpec {
        target_domain,
        method,
        path: raw_target,
        headers,
    };

    let body_opt = if req_body.is_empty() {
        None
    } else {
        Some(req_body_text.as_ref())
    };
    let (status_line, body) = match gw_conn
        .inspect_and_inject_with_body(identity, &spec, body_opt)
        .await
    {
        Ok(EgressVerdict::AllowedAndSanitized {
            injected_headers,
            injected_path,
            secrets_injected,
        }) => {
            if should_forward_upstream {
                match connect_upstream_tcp(&upstream_addr, allow_override_local).await {
                    Ok(mut upstream) => {
                        let origin_path = extract_origin_path_and_query(&injected_path);
                        let conn_tokens = collect_connection_header_tokens(&injected_headers);
                        let mut out_req = format!("{} {} HTTP/1.1\r\n", spec.method, origin_path);
                        let mut has_host = false;
                        for (k, v) in &injected_headers {
                            let low = k.to_ascii_lowercase();
                            if low.starts_with("x-aegis-")
                                || low == "content-length"
                                || is_hop_by_hop_or_expect_header(&low, &conn_tokens)
                            {
                                continue;
                            }
                            if low == "host" {
                                has_host = true;
                            }
                            out_req.push_str(&format!("{k}: {v}\r\n"));
                        }
                        if !has_host {
                            out_req.push_str(&format!("Host: {}\r\n", spec.target_domain));
                        }
                        if !req_body.is_empty() {
                            out_req.push_str(&format!("Content-Length: {}\r\n", req_body.len()));
                        } else if !matches!(spec.method.as_str(), "GET" | "HEAD") {
                            out_req.push_str("Content-Length: 0\r\n");
                        }
                        out_req.push_str("Connection: close\r\n\r\n");
                        let write_ok = tokio::time::timeout(UPSTREAM_WRITE_TIMEOUT, async {
                            upstream.write_all(out_req.as_bytes()).await?;
                            if !req_body.is_empty() {
                                upstream.write_all(req_body).await?;
                            }
                            upstream.flush().await
                        })
                        .await
                        .is_ok_and(|r| r.is_ok());
                        drop(body_permits);
                        if write_ok {
                            // Stream the upstream response directly instead of buffering it in
                            // memory. This keeps large/model responses (and SSE token streams)
                            // bounded.
                            let mut buf = [0u8; 8192];
                            let mut copied = 0usize;
                            loop {
                                match tokio::time::timeout(
                                    crate::upstream_client::UPSTREAM_IDLE_READ_TIMEOUT,
                                    upstream.read(&mut buf),
                                )
                                .await
                                {
                                    Ok(Ok(0)) => break,
                                    Ok(Ok(n)) => {
                                        if write_and_flush_with_timeout(stream, &buf[..n])
                                            .await
                                            .is_err()
                                        {
                                            return;
                                        }
                                        copied += n;
                                    }
                                    Ok(Err(_)) | Err(_) => break,
                                }
                            }
                            if copied > 0 {
                                return;
                            }
                        }
                        (
                            "HTTP/1.1 502 Bad Gateway",
                            json!({
                                "egress": "upstream_io_error",
                                "upstream": upstream_addr
                            })
                            .to_string(),
                        )
                    }
                    Err(err) => (
                        "HTTP/1.1 502 Bad Gateway",
                        json!({
                            "egress": "upstream_connect_error",
                            "upstream": upstream_addr,
                            "error": err.to_string()
                        })
                        .to_string(),
                    ),
                }
            } else {
                let mut header_keys: Vec<&String> = injected_headers.keys().collect();
                header_keys.sort();
                (
                    "HTTP/1.1 200 OK",
                    json!({
                        "egress": "allowed",
                        "target_domain": spec.target_domain,
                        "normalized_path": normalize_request_path(&spec.path),
                        "sanitized_header_keys": header_keys,
                        "secrets_injected": secrets_injected
                    })
                    .to_string(),
                )
            }
        }
        Ok(EgressVerdict::RequiresEscalation { domain, reason }) => (
            "HTTP/1.1 403 Forbidden",
            json!({
                "egress": "escalation_required",
                "domain": domain,
                "reason": reason
            })
            .to_string(),
        ),
        Ok(EgressVerdict::BlockedSecretExfiltration {
            placeholder,
            unauthorized_domain,
        }) => (
            "HTTP/1.1 403 Forbidden",
            json!({
                "egress": "blocked_exfiltration",
                "placeholder": placeholder,
                "unauthorized_domain": unauthorized_domain,
                "message": format!(
                    "Blocked by local Aegis OS outbound DLP proxy [{placeholder} on {unauthorized_domain}] (not an Anthropic/provider login error — do NOT run /login)"
                )
            })
            .to_string(),
        ),
        Err(e) => (
            "HTTP/1.1 400 Bad Request",
            json!({ "error": e.to_string() }).to_string(),
        ),
    };

    send_json_response(stream, status_line, &body).await;
}

