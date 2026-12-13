//! Unified upstream TLS/TCP client, SSRF/DNS-pinned dialers, and HTTP exchange helpers
//! shared across the egress proxy and registry proxy.

use crate::breaker::{
    HttpChunkedDecoder, StreamingUsageTap, UsageAccumulator, UsageReport,
};
use crate::dlp::{
    find_http_header_end, is_forbidden_outbound_ip, parse_http_response_head,
    write_downstream_body_slice,
};
use crate::http_proto::{
    CLIENT_WRITE_TIMEOUT, MAX_PROXY_BODY_BYTES, collect_connection_header_tokens,
    flush_with_timeout, is_hop_by_hop_or_expect_header, write_all_with_timeout,
    write_and_flush_with_timeout,
};
use crate::pseudonym::{PseudonymSessionTable, SseResponseTransformer};
use anyhow::bail;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};

pub(crate) const UPSTREAM_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
pub(crate) const UPSTREAM_WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
pub(crate) const UPSTREAM_IDLE_READ_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(180);
pub(crate) const CONNECT_TUNNEL_IDLE_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(300);

pub(crate) struct ForwardLlmOutcome {
    pub usage: UsageReport,
    pub charge_fallback_on_zero: bool,
    pub observed_stream_bytes: u64,
}

impl ForwardLlmOutcome {
    pub(crate) fn new(
        usage: UsageReport,
        charge_fallback_on_zero: bool,
        observed_stream_bytes: u64,
    ) -> Self {
        Self {
            usage,
            charge_fallback_on_zero,
            observed_stream_bytes,
        }
    }
}

pub(crate) trait ProxyStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> ProxyStream for T {}

pub(crate) struct ActivityTrackStream<'a, S> {
    pub inner: &'a mut S,
    pub start: tokio::time::Instant,
    pub last_activity_ms: &'a std::sync::atomic::AtomicU64,
}

impl<S: AsyncRead + Unpin> AsyncRead for ActivityTrackStream<'_, S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let res = std::pin::Pin::new(&mut *self.inner).poll_read(cx, buf);
        if matches!(res, std::task::Poll::Ready(Ok(()))) && buf.filled().len() > before {
            let elapsed = self.start.elapsed().as_millis() as u64;
            self.last_activity_ms
                .store(elapsed, std::sync::atomic::Ordering::Relaxed);
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ActivityTrackStream<'_, S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let res = std::pin::Pin::new(&mut *self.inner).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(n)) = res {
            if n > 0 {
                let elapsed = self.start.elapsed().as_millis() as u64;
                self.last_activity_ms
                    .store(elapsed, std::sync::atomic::Ordering::Relaxed);
            }
        }
        res
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

/// Builds the unified `rustls` client configuration backed by `webpki-roots`.
pub(crate) fn make_tls_client_config() -> Arc<ClientConfig> {
    // rustls 0.23 requires a process-level CryptoProvider when `ClientConfig::builder()` is
    // used without an explicit provider. Install the `ring` provider once; subsequent calls
    // are harmless and other components may already have installed one.
    let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    Arc::new(
        ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

pub(crate) async fn resolve_upstream_addrs(
    upstream_addr: &str,
    allow_override_local: bool,
) -> anyhow::Result<Vec<SocketAddr>> {
    #[cfg(test)]
    if allow_override_local && upstream_addr.contains(',') {
        let mut out = Vec::new();
        for part in upstream_addr.split(',') {
            if let Ok(sa) = part.trim().parse::<SocketAddr>() {
                out.push(sa);
            }
        }
        if !out.is_empty() {
            return Ok(out);
        }
    }
    let mut addrs: Vec<SocketAddr> = tokio::time::timeout(
        UPSTREAM_CONNECT_TIMEOUT,
        tokio::net::lookup_host(upstream_addr),
    )
    .await
    .map_err(|_| anyhow::anyhow!("DNS lookup timed out for '{upstream_addr}'"))??
    .collect();
    if !allow_override_local {
        addrs.retain(|a| !is_forbidden_outbound_ip(a.ip()));
    }
    if addrs.is_empty() {
        bail!("no permitted public socket addresses resolved for '{upstream_addr}'");
    }
    // Prefer IPv4 before IPv6 so dual-stack hosts with broken IPv6 PMTU or middlebox resets
    // on large TLS records fall through to IPv4 first while retaining IPv6 as fallback.
    addrs.sort_by_key(|a| a.is_ipv6());
    Ok(addrs)
}

pub(crate) async fn connect_upstream_tcp(
    upstream_addr: &str,
    allow_override_local: bool,
) -> std::io::Result<TcpStream> {
    let lookup_res = tokio::time::timeout(
        UPSTREAM_CONNECT_TIMEOUT,
        tokio::net::lookup_host(upstream_addr),
    )
    .await
    .map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!("DNS lookup timed out for {upstream_addr}"),
        )
    })?;
    let addrs: Vec<SocketAddr> = match lookup_res {
        Ok(iter) => {
            let mut v: Vec<SocketAddr> = iter
                .filter(|a| allow_override_local || !is_forbidden_outbound_ip(a.ip()))
                .collect();
            if v.is_empty() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "all resolved addresses for {upstream_addr} are forbidden loopback/private/link-local IPs"
                    ),
                ));
            }
            v.sort_by_key(|a| a.is_ipv6());
            v
        }
        Err(err) => return Err(err),
    };
    let mut last_err = None;
    for addr in addrs {
        match tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
            Ok(Ok(tcp)) => {
                let _ = tcp.set_nodelay(true);
                return Ok(tcp);
            }
            Ok(Err(err)) => last_err = Some(err),
            Err(_) => {
                last_err = Some(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("TCP connect timed out for {addr}"),
                ));
            }
        }
    }
    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            format!("no addresses resolved for {upstream_addr}"),
        )
    }))
}

pub(crate) struct UpstreamDialTarget<'a> {
    pub upstream_addr: &'a str,
    pub allow_override_local: bool,
    pub use_tls: bool,
    pub server_name: &'a str,
    pub domain: &'a str,
}

pub(crate) struct ForwardHttpRequest<'a> {
    pub target: UpstreamDialTarget<'a>,
    pub method: &'a str,
    pub path: &'a str,
    pub headers: &'a HashMap<String, String>,
    pub body: &'a [u8],
}

pub(crate) struct ConnectedUpstreamResponse {
    pub stream: Box<dyn ProxyStream>,
    pub resp_buf: Vec<u8>,
    pub hdrs_only_end: usize,
    pub body_start: usize,
}

/// Resolves `target` (enforcing SSRF IP checks unless `allow_override_local` is set) and opens a
/// TCP or TLS stream across up to `max_ip_attempts` resolved addresses.
pub(crate) async fn connect_upstream_stream(
    target: &UpstreamDialTarget<'_>,
    tls_config: &Arc<ClientConfig>,
    max_ip_attempts: usize,
) -> anyhow::Result<Box<dyn ProxyStream>> {
    let addrs = resolve_upstream_addrs(target.upstream_addr, target.allow_override_local).await?;
    let attempts = addrs.len().min(max_ip_attempts.max(1));
    let mut last_err: Option<anyhow::Error> = None;

    for addr in addrs.into_iter().take(attempts) {
        let tcp = match tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect(addr)).await
        {
            Ok(Ok(s)) => {
                let _ = s.set_nodelay(true);
                s
            }
            Ok(Err(err)) => {
                last_err = Some(err.into());
                continue;
            }
            Err(_) => {
                last_err = Some(anyhow::anyhow!("upstream TCP connect to {addr} timed out"));
                continue;
            }
        };
        if target.use_tls {
            let name = ServerName::try_from(target.server_name.to_string()).map_err(|err| {
                anyhow::anyhow!("invalid TLS server name '{}': {err}", target.server_name)
            })?;
            let connector = TlsConnector::from(tls_config.clone());
            match tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, connector.connect(name, tcp)).await
            {
                Ok(Ok(tls)) => return Ok(Box::new(tls)),
                Ok(Err(err)) => {
                    last_err = Some(err.into());
                    continue;
                }
                Err(_) => {
                    last_err = Some(anyhow::anyhow!(
                        "upstream TLS handshake to {} timed out",
                        target.domain
                    ));
                    continue;
                }
            }
        } else {
            return Ok(Box::new(tcp));
        }
    }

    Err(last_err
        .unwrap_or_else(|| anyhow::anyhow!("upstream request to {} failed", target.domain)))
}

pub(crate) async fn write_http_request(
    upstream: &mut (impl AsyncWrite + Unpin + ?Sized),
    request_head: &str,
    body: &[u8],
) -> std::io::Result<()> {
    match tokio::time::timeout(UPSTREAM_WRITE_TIMEOUT, async {
        if !body.is_empty() && body.len() <= 256 * 1024 {
            let mut combined = Vec::with_capacity(request_head.len() + body.len());
            combined.extend_from_slice(request_head.as_bytes());
            combined.extend_from_slice(body);
            upstream.write_all(&combined).await?;
        } else {
            upstream.write_all(request_head.as_bytes()).await?;
            if !body.is_empty() {
                upstream.write_all(body).await?;
            }
        }
        upstream.flush().await
    })
    .await
    {
        Ok(res) => res,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "upstream write timed out",
        )),
    }
}

/// Writes `request_head` + `body` on `upstream`, immediately releases `body_permits`, and
/// reads until the final HTTP response header boundary (`\r\n\r\n` or `\n\n`), skipping up to 4
/// interim `1xx` responses (up to 64 KiB per response head).
pub(crate) async fn send_and_read_response_head(
    mut upstream: Box<dyn ProxyStream>,
    request_head: &str,
    body: &[u8],
    domain: &str,
    idle_read_timeout: std::time::Duration,
    body_permits: Option<tokio::sync::OwnedSemaphorePermit>,
) -> anyhow::Result<ConnectedUpstreamResponse> {
    // If upstream rejects the request headers early (e.g., 401/400/429) and closes its
    // receive side while a large POST body is still being written, `write_all` or `flush`
    // can return `ConnectionReset` / `BrokenPipe` even though the HTTP error response is
    // already buffered and readable on `upstream`. Always attempt to read the response
    // before treating a write error as fatal.
    let write_res = write_http_request(&mut *upstream, request_head, body).await;
    drop(body_permits);

    let mut resp_buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 8192];
    let mut interim_1xx_count: usize = 0;
    const MAX_1XX_INTERIM_RESPONSES: usize = 4;

    loop {
        let mut hdr_bounds: Option<(usize, usize)> = None;
        let mut header_read_err: Option<std::io::Error> = None;

        if let Some(bounds) = find_http_header_end(&resp_buf) {
            hdr_bounds = Some(bounds);
        } else {
            loop {
                match tokio::time::timeout(idle_read_timeout, upstream.read(&mut tmp)).await {
                    Ok(Ok(0)) => break,
                    Ok(Ok(n)) => {
                        resp_buf.extend_from_slice(&tmp[..n]);
                        if let Some(bounds) = find_http_header_end(&resp_buf) {
                            hdr_bounds = Some(bounds);
                            break;
                        }
                        if resp_buf.len() > 64 * 1024 {
                            break;
                        }
                    }
                    Ok(Err(err)) => {
                        header_read_err = Some(err);
                        break;
                    }
                    Err(_) => {
                        header_read_err = Some(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "upstream header read timed out",
                        ));
                        break;
                    }
                }
            }
        }

        let Some((hdrs_only_end, body_start)) = hdr_bounds else {
            if resp_buf.len() > 64 * 1024 {
                return Err(anyhow::anyhow!("upstream response headers exceeded 64 KiB"));
            }
            if let Some(err) = write_res.err().or(header_read_err) {
                return Err(err.into());
            }
            return Err(anyhow::anyhow!(
                "upstream {domain} closed connection before sending HTTP headers"
            ));
        };

        let status_code = String::from_utf8_lossy(&resp_buf[..hdrs_only_end])
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok());
        let is_interim_1xx =
            status_code.is_some_and(|code| (100..200).contains(&code) && code != 101);
        if is_interim_1xx {
            if interim_1xx_count >= MAX_1XX_INTERIM_RESPONSES {
                return Err(anyhow::anyhow!(
                    "upstream {domain} exceeded maximum {MAX_1XX_INTERIM_RESPONSES} interim 1xx responses"
                ));
            }
            interim_1xx_count += 1;
            resp_buf.drain(..body_start);
            continue;
        }

        return Ok(ConnectedUpstreamResponse {
            stream: upstream,
            resp_buf,
            hdrs_only_end,
            body_start,
        });
    }
}

pub(crate) async fn read_decoded_upstream_body(
    upstream: &mut (impl AsyncRead + Unpin + ?Sized),
    initial_body: &[u8],
    is_chunked: bool,
    content_length: Option<usize>,
    max_bytes: usize,
    idle_read_timeout: std::time::Duration,
) -> anyhow::Result<Vec<u8>> {
    let mut decoded_body = Vec::new();
    let mut chunk_dec = if is_chunked {
        Some(HttpChunkedDecoder::new())
    } else {
        None
    };
    if let Some(ref mut dec) = chunk_dec {
        if !initial_body.is_empty() {
            let part = dec
                .push(initial_body)
                .map_err(|e| anyhow::anyhow!("malformed upstream chunked body: {e}"))?;
            let remaining = max_bytes.saturating_sub(decoded_body.len());
            decoded_body.extend_from_slice(&part[..part.len().min(remaining)]);
        }
    } else {
        let limit = content_length.map(|cl| cl.min(max_bytes)).unwrap_or(max_bytes);
        decoded_body.extend_from_slice(&initial_body[..initial_body.len().min(limit)]);
    }

    let mut tmp = [0u8; 8192];
    loop {
        if chunk_dec.as_ref().is_some_and(|d| d.is_done()) {
            break;
        }
        if let Some(cl) = content_length {
            if cl > max_bytes {
                bail!("upstream body exceeded {} byte limit", max_bytes);
            }
            if decoded_body.len() >= cl {
                break;
            }
        }
        if decoded_body.len() >= max_bytes {
            if chunk_dec.as_ref().is_some_and(|d| !d.is_done()) {
                bail!("upstream chunked body exceeded {} byte limit", max_bytes);
            }
            break;
        }
        match tokio::time::timeout(idle_read_timeout, upstream.read(&mut tmp)).await {
            Ok(Ok(0)) => {
                if chunk_dec.as_ref().is_some_and(|d| !d.is_done()) {
                    bail!("upstream closed connection before completing chunked body");
                }
                if let Some(cl) = content_length {
                    if decoded_body.len() < cl {
                        bail!(
                            "upstream closed connection before Content-Length ({} of {} bytes)",
                            decoded_body.len(),
                            cl
                        );
                    }
                }
                break;
            }
            Ok(Ok(n)) => {
                if let Some(ref mut dec) = chunk_dec {
                    let part = dec
                        .push(&tmp[..n])
                        .map_err(|e| anyhow::anyhow!("malformed upstream chunked body: {e}"))?;
                    if decoded_body.len().saturating_add(part.len()) > max_bytes {
                        bail!("upstream chunked body exceeded {} byte limit", max_bytes);
                    }
                    decoded_body.extend_from_slice(&part);
                } else {
                    let limit = content_length.map(|cl| cl.min(max_bytes)).unwrap_or(max_bytes);
                    let remaining = limit.saturating_sub(decoded_body.len());
                    if n > remaining && content_length.is_none() {
                        bail!("upstream body exceeded {} byte limit", max_bytes);
                    }
                    decoded_body.extend_from_slice(&tmp[..n.min(remaining)]);
                }
            }
            Ok(Err(e)) => {
                if e.kind() == std::io::ErrorKind::UnexpectedEof
                    && chunk_dec.is_none()
                    && content_length.is_none()
                {
                    break;
                }
                return Err(e.into());
            }
            Err(_) => {
                bail!("upstream body read timed out");
            }
        }
    }
    Ok(decoded_body)
}

fn build_forwarded_http_head(req: &ForwardHttpRequest<'_>, force_identity: bool) -> String {
    let conn_tokens = collect_connection_header_tokens(req.headers);
    let mut head = format!("{} {} HTTP/1.1\r\n", req.method, req.path);
    for (key, value) in req.headers {
        let lower = key.to_ascii_lowercase();
        if lower == "host"
            || lower == "content-length"
            || is_hop_by_hop_or_expect_header(&lower, &conn_tokens)
            || (force_identity && lower == "accept-encoding")
            || lower.starts_with("x-aegis-")
        {
            continue;
        }
        head.push_str(&format!("{key}: {value}\r\n"));
    }
    head.push_str(&format!("Host: {}\r\n", req.target.domain));
    if force_identity {
        head.push_str("Accept-Encoding: identity\r\n");
    }
    if !req.body.is_empty() {
        head.push_str(&format!("Content-Length: {}\r\n", req.body.len()));
    } else if !matches!(req.method, "GET" | "HEAD") {
        head.push_str("Content-Length: 0\r\n");
    }
    // Keep the response streaming; SSE providers never finish before the last token, and
    // buffering the response would destroy first-token latency.
    head.push_str("Connection: close\r\n\r\n");
    head
}

pub(crate) async fn forward_reverse_proxy(
    client: &mut TcpStream,
    tls_config: &Arc<ClientConfig>,
    idle_read_timeout: std::time::Duration,
    req: ForwardHttpRequest<'_>,
    body_permits: Option<tokio::sync::OwnedSemaphorePermit>,
) -> anyhow::Result<()> {
    let request = build_forwarded_http_head(&req, false);
    let mut upstream = connect_upstream_stream(&req.target, tls_config, 2).await?;
    let write_res = write_http_request(&mut *upstream, &request, req.body).await;
    drop(body_permits);

    let mut buf = [0u8; 8192];
    let mut wrote_any = false;
    let mut read_err: Option<std::io::Error> = None;
    loop {
        match tokio::time::timeout(idle_read_timeout, upstream.read(&mut buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                wrote_any = true;
                if write_and_flush_with_timeout(client, &buf[..n])
                    .await
                    .is_err()
                {
                    break;
                }
            }
            Ok(Err(err)) => {
                // HTTPS upstreams (e.g., Cloudflare / api.anthropic.com) frequently close
                // the TCP connection at the end of a `Connection: close` response without
                // sending a TLS `close_notify` alert, which `rustls 0.23` surfaces as
                // `UnexpectedEof`. Once response headers/bytes have been streamed to the
                // client, returning `Err` would append `HTTP/1.1 502 Bad Gateway` onto the
                // tail of the response stream and break chunked/SSE parsers.
                if wrote_any {
                    break;
                }
                read_err = Some(err);
                break;
            }
            Err(_) => {
                if !wrote_any {
                    read_err = Some(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "upstream read timed out",
                    ));
                }
                break;
            }
        }
    }

    if wrote_any {
        return Ok(());
    }
    if let Some(err) = write_res.err().or(read_err) {
        return Err(err.into());
    }
    Ok(())
}

pub(crate) async fn forward_l7_model_proxy(
    client: &mut TcpStream,
    tls_config: &Arc<ClientConfig>,
    idle_read_timeout: std::time::Duration,
    req: ForwardHttpRequest<'_>,
    pseudonym_table: Option<&PseudonymSessionTable>,
    body_permits: Option<tokio::sync::OwnedSemaphorePermit>,
) -> anyhow::Result<ForwardLlmOutcome> {
    let request = build_forwarded_http_head(&req, true);
    let upstream = connect_upstream_stream(&req.target, tls_config, 2).await?;
    let ConnectedUpstreamResponse {
        stream: mut upstream,
        resp_buf,
        hdrs_only_end,
        body_start,
    } = send_and_read_response_head(
        upstream,
        &request,
        req.body,
        req.target.domain,
        idle_read_timeout,
        body_permits,
    )
    .await?;

    let head_bytes = &resp_buf[..body_start];
    let initial_body = &resp_buf[body_start..];
    let parsed_head = parse_http_response_head(&resp_buf[..hdrs_only_end]);
    let status_code = parsed_head
        .status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(200);
    let active_table = pseudonym_table.filter(|t| t.active_count() > 0);
    let need_sse = active_table.is_some() && parsed_head.is_sse && !parsed_head.is_compressed;
    let need_json_restore = active_table.is_some()
        && !parsed_head.is_sse
        && !parsed_head.is_compressed
        && (parsed_head.content_type.is_empty() || parsed_head.content_type.contains("json"))
        && parsed_head
            .content_length
            .is_none_or(|cl| cl <= MAX_PROXY_BODY_BYTES);

    let mut tmp = [0u8; 8192];
    if need_sse {
        let table = active_table.expect("checked is_some");
        let mut sse_head = format!("{}\r\n", parsed_head.status_line);
        for (k, v) in &parsed_head.headers {
            let low = k.to_ascii_lowercase();
            if low == "content-length" || low == "connection" {
                continue;
            }
            sse_head.push_str(&format!("{k}: {v}\r\n"));
        }
        sse_head.push_str("Connection: close\r\n\r\n");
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

        let mut sse_tx = SseResponseTransformer::new(table);
        let mut acc = UsageAccumulator::new();
        let mut chunk_dec = if parsed_head.is_chunked {
            Some(HttpChunkedDecoder::new())
        } else {
            None
        };
        let mut stream_err = false;
        let mut client_disconnected = false;

        if !initial_body.is_empty() {
            match if let Some(ref mut dec) = chunk_dec {
                dec.push(initial_body)
            } else {
                Ok(initial_body.to_vec())
            } {
                Ok(plain) => {
                    if !plain.is_empty() {
                        let out = sse_tx.push_bytes(&plain);
                        if !out.is_empty() {
                            acc.observe_body_bytes(&out);
                            if !matches!(
                                tokio::time::timeout(
                                    CLIENT_WRITE_TIMEOUT,
                                    write_downstream_body_slice(
                                        client,
                                        parsed_head.is_chunked,
                                        &out,
                                    ),
                                )
                                .await,
                                Ok(Ok(()))
                            ) {
                                let (usage, obs_bytes) = acc.into_report_with_bytes();
                                return Ok(ForwardLlmOutcome::new(
                                    usage,
                                    status_code == 200,
                                    obs_bytes,
                                ));
                            }
                        }
                    }
                }
                Err(_) => {
                    stream_err = true;
                }
            }
        }

        if !stream_err {
            loop {
                if chunk_dec.as_ref().is_some_and(|d| d.is_done()) {
                    break;
                }
                match tokio::time::timeout(idle_read_timeout, upstream.read(&mut tmp)).await {
                    Ok(Ok(0)) => {
                        if chunk_dec.as_ref().is_some_and(|d| !d.is_done()) {
                            stream_err = true;
                        }
                        break;
                    }
                    Ok(Ok(n)) => {
                        let plain = match if let Some(ref mut dec) = chunk_dec {
                            dec.push(&tmp[..n])
                        } else {
                            Ok(tmp[..n].to_vec())
                        } {
                            Ok(p) => p,
                            Err(_) => {
                                stream_err = true;
                                break;
                            }
                        };
                        if !plain.is_empty() {
                            let out = sse_tx.push_bytes(&plain);
                            if !out.is_empty() {
                                acc.observe_body_bytes(&out);
                                if !matches!(
                                    tokio::time::timeout(
                                        CLIENT_WRITE_TIMEOUT,
                                        write_downstream_body_slice(
                                            client,
                                            parsed_head.is_chunked,
                                            &out,
                                        ),
                                    )
                                    .await,
                                    Ok(Ok(()))
                                ) {
                                    client_disconnected = true;
                                    break;
                                }
                            }
                        }
                    }
                    Ok(Err(e)) => {
                        if e.kind() == std::io::ErrorKind::UnexpectedEof && !parsed_head.is_chunked {
                            break;
                        }
                        stream_err = true;
                        break;
                    }
                    Err(_) => {
                        stream_err = true;
                        break;
                    }
                }
            }
        }

        if client_disconnected {
            let (usage, obs_bytes) = acc.into_report_with_bytes();
            return Ok(ForwardLlmOutcome::new(
                usage,
                status_code == 200,
                obs_bytes,
            ));
        }

        if !stream_err {
            let tail = sse_tx.finish_bytes();
            if !tail.is_empty() {
                acc.observe_body_bytes(&tail);
                if !matches!(
                    tokio::time::timeout(
                        CLIENT_WRITE_TIMEOUT,
                        write_downstream_body_slice(client, parsed_head.is_chunked, &tail),
                    )
                    .await,
                    Ok(Ok(()))
                ) {
                    let (usage, obs_bytes) = acc.into_report_with_bytes();
                    return Ok(ForwardLlmOutcome::new(
                        usage,
                        status_code == 200,
                        obs_bytes,
                    ));
                }
            }
            if parsed_head.is_chunked {
                let _ = write_and_flush_with_timeout(client, b"0\r\n\r\n").await;
            }
        }
        let (usage, obs_bytes) = acc.into_report_with_bytes();
        return Ok(ForwardLlmOutcome::new(
            usage,
            status_code == 200,
            obs_bytes,
        ));
    }

    if need_json_restore {
        let table = active_table.expect("checked is_some");
        let decoded_body = read_decoded_upstream_body(
            &mut *upstream,
            initial_body,
            parsed_head.is_chunked,
            parsed_head.content_length,
            MAX_PROXY_BODY_BYTES,
            idle_read_timeout,
        )
        .await?;

        let mut acc = UsageAccumulator::new();
        acc.observe_body_bytes(&decoded_body);
        let final_body = match table.restore_json_response_body(&decoded_body) {
            Some(restored) => restored,
            None => {
                if serde_json::from_slice::<serde_json::Value>(&decoded_body).is_err() {
                    if status_code == 200 && parsed_head.content_type.contains("json") {
                        bail!("upstream returned truncated or invalid JSON response body");
                    }
                    if let Ok(text) = std::str::from_utf8(&decoded_body) {
                        table.restore_all_in_str(text, false).into_bytes()
                    } else {
                        decoded_body
                    }
                } else {
                    decoded_body
                }
            }
        };

        let mut out_head = format!("{}\r\n", parsed_head.status_line);
        for (k, v) in &parsed_head.headers {
            let low = k.to_ascii_lowercase();
            if matches!(
                low.as_str(),
                "content-length" | "transfer-encoding" | "connection"
            ) {
                continue;
            }
            out_head.push_str(&format!("{k}: {v}\r\n"));
        }
        out_head.push_str(&format!(
            "Content-Length: {}\r\nConnection: close\r\n\r\n",
            final_body.len()
        ));
        if write_all_with_timeout(client, out_head.as_bytes()).await.is_ok() {
            let _ = write_and_flush_with_timeout(client, &final_body).await;
        }
        let (usage, obs_bytes) = acc.into_report_with_bytes();
        return Ok(ForwardLlmOutcome::new(usage, false, obs_bytes));
    }

    // Passthrough with zero-latency `StreamingUsageTap` (used for Block+Budget or compressed responses).
    let is_200_sse = status_code == 200 && parsed_head.is_sse;
    let mut tap = StreamingUsageTap::new(parsed_head.is_chunked, parsed_head.is_sse);
    if write_all_with_timeout(client, head_bytes).await.is_err() {
        let (usage, obs_bytes) = tap.finish_with_bytes();
        return Ok(ForwardLlmOutcome::new(usage, is_200_sse, obs_bytes));
    }
    if !initial_body.is_empty() {
        tap.push_wire_bytes(initial_body);
        if write_all_with_timeout(client, initial_body).await.is_err() {
            let (usage, obs_bytes) = tap.finish_with_bytes();
            return Ok(ForwardLlmOutcome::new(usage, is_200_sse, obs_bytes));
        }
    }
    if flush_with_timeout(client).await.is_err() {
        let (usage, obs_bytes) = tap.finish_with_bytes();
        return Ok(ForwardLlmOutcome::new(usage, is_200_sse, obs_bytes));
    }

    loop {
        match tokio::time::timeout(idle_read_timeout, upstream.read(&mut tmp)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                tap.push_wire_bytes(&tmp[..n]);
                if write_and_flush_with_timeout(client, &tmp[..n])
                    .await
                    .is_err()
                {
                    break;
                }
            }
            Ok(Err(_)) | Err(_) => {
                break;
            }
        }
    }
    let (usage, obs_bytes) = tap.finish_with_bytes();
    Ok(ForwardLlmOutcome::new(usage, is_200_sse, obs_bytes))
}
