//! HTTP/1.x proxy request/response framing, header parsing, path normalization,
//! and bounded body-read helpers.

use crate::claude_bridge;
use crate::dlp::{gunzip_bounded, read_bounded_http_line};
use serde_json::json;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

/// Upper bound for buffered request bodies. Model prompts can be much larger than a typical
/// forward-proxy request; keep a bounded buffer for DLP and reject oversized requests instead of
/// silently truncating them.
pub(crate) const MAX_PROXY_BODY_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const MAX_PROXY_HEADERS: usize = 128;
pub(crate) const MAX_PROXY_HEADER_BYTES: usize = 64 * 1024;
pub(crate) const MAX_CHUNK_TRAILERS: usize = 32;
pub(crate) const MAX_INFLIGHT_PROXY_BODY_BYTES: usize = MAX_PROXY_BODY_BYTES * 4;
pub(crate) const PROXY_BODY_READ_CHUNK_BYTES: usize = 64 * 1024;
pub(crate) const PROXY_REQUEST_READ_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(30);
pub(crate) const CLIENT_WRITE_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(30);

pub(crate) fn collect_connection_header_tokens(headers: &HashMap<String, String>) -> HashSet<String> {
    let mut tokens = HashSet::new();
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("connection") || k.eq_ignore_ascii_case("proxy-connection") {
            for tok in v.split(',') {
                let norm = tok.trim().to_ascii_lowercase();
                if !norm.is_empty() {
                    tokens.insert(norm);
                }
            }
        }
    }
    tokens
}

pub(crate) fn is_hop_by_hop_or_expect_header(
    lower_name: &str,
    connection_tokens: &HashSet<String>,
) -> bool {
    matches!(
        lower_name,
        "expect"
            | "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    ) || connection_tokens.contains(lower_name)
}

pub(crate) async fn write_all_with_timeout(
    stream: &mut TcpStream,
    data: &[u8],
) -> std::io::Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    match tokio::time::timeout(CLIENT_WRITE_TIMEOUT, stream.write_all(data)).await {
        Ok(res) => res,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "downstream client write timed out",
        )),
    }
}

pub(crate) async fn flush_with_timeout(stream: &mut TcpStream) -> std::io::Result<()> {
    match tokio::time::timeout(CLIENT_WRITE_TIMEOUT, stream.flush()).await {
        Ok(res) => res,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "downstream client flush timed out",
        )),
    }
}

pub(crate) async fn write_and_flush_with_timeout(
    stream: &mut TcpStream,
    data: &[u8],
) -> std::io::Result<()> {
    match tokio::time::timeout(CLIENT_WRITE_TIMEOUT, async {
        if !data.is_empty() {
            stream.write_all(data).await?;
        }
        stream.flush().await
    })
    .await
    {
        Ok(res) => res,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "downstream client write timed out",
        )),
    }
}

pub(crate) fn header_ci<'a>(headers: &'a HashMap<String, String>, name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

pub(crate) fn has_header_ci(headers: &HashMap<String, String>, name: &str) -> bool {
    headers.keys().any(|k| k.eq_ignore_ascii_case(name))
}

pub(crate) async fn send_json_response(
    stream: &mut TcpStream,
    status_line: &str,
    body_json: &str,
) {
    let resp = format!(
        "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_json}",
        body_json.len()
    );
    let _ = write_and_flush_with_timeout(stream, resp.as_bytes()).await;
}

pub(crate) async fn write_proxy_json_error(
    stream: &mut TcpStream,
    status_line: &str,
    body_json: serde_json::Value,
) {
    let body = body_json.to_string();
    send_json_response(stream, status_line, &body).await;
    let _ = stream.shutdown().await;
}

fn extract_raw_path(raw_target: &str) -> &str {
    let mut s = raw_target.trim();
    if s.get(..7).is_some_and(|p| p.eq_ignore_ascii_case("http://")) {
        let rest = &s[7..];
        s = match rest.find(['/', '?', '#']) {
            Some(idx) if rest.as_bytes()[idx] == b'/' => &rest[idx..],
            _ => "/",
        };
    } else if s.get(..8).is_some_and(|p| p.eq_ignore_ascii_case("https://")) {
        let rest = &s[8..];
        s = match rest.find(['/', '?', '#']) {
            Some(idx) if rest.as_bytes()[idx] == b'/' => &rest[idx..],
            _ => "/",
        };
    }
    if let Some(q) = s.find(['?', '#']) {
        s = &s[..q];
    }
    s
}

/// Normalizes an HTTP request target (`origin-form` `/repos/acme/pulls` or proxy `absolute-form`
/// `http://api.github.com/repos/acme/pulls?page=1`) into a canonical URL path starting with `/`,
/// resolving `.` and `..` traversal segments (including percent-encoded `%2e` / `%2f`).
pub(crate) fn normalize_request_path(raw_target: &str) -> String {
    let s = extract_raw_path(raw_target);
    // Decode percent-encoded dots and slashes (`%2e`, `%2f`) to prevent traversal bypasses.
    let decoded = s
        .replace("%2e", ".")
        .replace("%2E", ".")
        .replace("%2f", "/")
        .replace("%2F", "/");
    let trailing_slash = decoded.len() > 1 && decoded.ends_with('/');
    let mut segments: Vec<&str> = Vec::new();
    for seg in decoded.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            other => segments.push(other),
        }
    }
    if segments.is_empty() {
        "/".to_string()
    } else {
        let mut out = format!("/{}", segments.join("/"));
        if trailing_slash {
            out.push('/');
        }
        out
    }
}

/// Rejects path-normalization differentials when secret `allowed_path_prefixes` are enforced:
/// encoded slashes/backslashes (`%2f`/`%5c`), raw `\`, NUL bytes, `..` / `%2e` traversal segments,
/// and semicolon matrix dot-segments (`..;`, `.;`).
pub(crate) fn has_unsafe_scoped_path(raw_target: &str) -> bool {
    let raw_path = extract_raw_path(raw_target);
    if raw_path.contains('\\') || raw_path.contains('\0') {
        return true;
    }
    let lower = raw_path.to_ascii_lowercase();
    if lower.contains("%2f") || lower.contains("%5c") {
        return true;
    }
    for seg in raw_path.split('/') {
        let decoded_seg = seg.replace("%2e", ".").replace("%2E", ".");
        if decoded_seg == "." || decoded_seg == ".." {
            return true;
        }
        if seg.split(';').any(|part| {
            let p = part.replace("%2e", ".").replace("%2E", ".");
            p == "." || p == ".."
        }) {
            return true;
        }
    }
    false
}

pub(crate) fn path_matches_prefix(normalized_path: &str, prefix: &str) -> bool {
    if prefix.is_empty() || prefix == "/" {
        return normalized_path.starts_with('/');
    }
    if prefix.ends_with('/') {
        return normalized_path.starts_with(prefix);
    }
    normalized_path == prefix
        || normalized_path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Extracts the origin-form path and query string (`/path?query`) from a proxy request target.
pub(crate) fn extract_origin_path_and_query(raw_target: &str) -> String {
    let s = raw_target.trim();
    let abs_rest = if s.get(..7).is_some_and(|p| p.eq_ignore_ascii_case("http://")) {
        Some(&s[7..])
    } else if s.get(..8).is_some_and(|p| p.eq_ignore_ascii_case("https://")) {
        Some(&s[8..])
    } else {
        None
    };
    if let Some(rest) = abs_rest {
        match rest.find(['/', '?', '#']) {
            Some(idx) => match rest.as_bytes()[idx] {
                b'/' => rest[idx..].to_string(),
                b'?' => format!("/{}", &rest[idx..]),
                _ => "/".to_string(),
            },
            None => "/".to_string(),
        }
    } else if s.starts_with('/') {
        s.to_string()
    } else {
        format!("/{s}")
    }
}

pub(crate) fn split_host_and_port(authority: &str, default_port: u16) -> (String, u16) {
    let trimmed = authority.trim();
    if let Some(after_open) = trimmed.strip_prefix('[') {
        if let Some((h, after_close)) = after_open.split_once(']') {
            let port = after_close
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .unwrap_or(default_port);
            return (h.to_string(), port);
        }
    }
    if let Some((h, ps)) = trimmed.rsplit_once(':') {
        if !h.contains(':') {
            if let Ok(port) = ps.parse::<u16>() {
                return (h.to_string(), port);
            }
        }
    }
    (trimmed.trim_matches(['[', ']']).to_string(), default_port)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ContentEncodingKind {
    Identity,
    Gzip,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DlpBodyDecodeError {
    UnsupportedEncoding(&'static str),
    InvalidGzip(&'static str),
}

pub(crate) fn parse_supported_content_encoding(
    headers: &HashMap<String, String>,
) -> Result<ContentEncodingKind, &'static str> {
    let Some(raw) = header_ci(headers, "Content-Encoding") else {
        return Ok(ContentEncodingKind::Identity);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(ContentEncodingKind::Identity);
    }
    let tokens: Vec<&str> = trimmed
        .split(',')
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .collect();
    if tokens.len() == 1 {
        if tokens[0].eq_ignore_ascii_case("identity") {
            return Ok(ContentEncodingKind::Identity);
        }
        if tokens[0].eq_ignore_ascii_case("gzip") {
            return Ok(ContentEncodingKind::Gzip);
        }
    }
    Err("unsupported Content-Encoding (only absent, identity, or gzip are supported)")
}

pub(crate) fn decode_dlp_body_text<'a>(
    headers: &HashMap<String, String>,
    raw_body: &'a [u8],
) -> Result<Cow<'a, str>, DlpBodyDecodeError> {
    let encoding = parse_supported_content_encoding(headers)
        .map_err(DlpBodyDecodeError::UnsupportedEncoding)?;
    if raw_body.is_empty() {
        return Ok(Cow::Borrowed(""));
    }
    match encoding {
        ContentEncodingKind::Gzip => {
            let plain = gunzip_bounded(raw_body, MAX_PROXY_BODY_BYTES)
                .map_err(DlpBodyDecodeError::InvalidGzip)?;
            Ok(Cow::Owned(String::from_utf8_lossy(&plain).into_owned()))
        }
        ContentEncodingKind::Identity => {
            if raw_body.starts_with(&[0x1f, 0x8b, 0x08]) {
                if let Ok(plain) = gunzip_bounded(raw_body, MAX_PROXY_BODY_BYTES) {
                    return Ok(Cow::Owned(String::from_utf8_lossy(&plain).into_owned()));
                }
            }
            Ok(String::from_utf8_lossy(raw_body))
        }
    }
}

enum ProxyLineRead {
    Line(String),
    Eof,
    Timeout,
    Malformed,
}

async fn read_proxy_line_with_deadline(
    reader: &mut BufReader<&mut TcpStream>,
    deadline: tokio::time::Instant,
) -> ProxyLineRead {
    match tokio::time::timeout_at(deadline, read_bounded_http_line(reader, 64 * 1024)).await {
        Ok(Ok(Some(line))) => ProxyLineRead::Line(line),
        Ok(Ok(None)) => ProxyLineRead::Eof,
        Err(_) => ProxyLineRead::Timeout,
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::TimedOut => ProxyLineRead::Timeout,
        Ok(Err(_)) => ProxyLineRead::Malformed,
    }
}

pub(crate) struct ParsedProxyRequest {
    pub method: String,
    pub raw_target: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
    pub buffered_tail: Vec<u8>,
    pub body_permits: Option<tokio::sync::OwnedSemaphorePermit>,
}

/// Parses an incoming HTTP/1.x proxy request line, validates framing headers against request
/// smuggling, and reads any bounded chunked or `Content-Length` body.
///
/// On error or timeout, writes the HTTP JSON error response to `stream` and returns `None`.
pub(crate) async fn read_proxy_http_request(
    stream: &mut TcpStream,
    body_budget_sem: &Arc<tokio::sync::Semaphore>,
) -> Option<ParsedProxyRequest> {
    let read_deadline = tokio::time::Instant::now() + PROXY_REQUEST_READ_TIMEOUT;
    let mut reader = BufReader::new(stream);

    let request_line = match read_proxy_line_with_deadline(&mut reader, read_deadline).await {
        ProxyLineRead::Line(line) => line,
        ProxyLineRead::Eof => return None,
        ProxyLineRead::Malformed => {
            write_proxy_json_error(
                reader.get_mut(),
                "HTTP/1.1 400 Bad Request",
                json!({
                    "egress": "invalid_http_request_line",
                    "reason": "Malformed HTTP request line"
                }),
            )
            .await;
            return None;
        }
        ProxyLineRead::Timeout => {
            write_proxy_json_error(
                reader.get_mut(),
                "HTTP/1.1 408 Request Timeout",
                json!({
                    "egress": "request_timeout",
                    "reason": "Timed out reading proxy request line"
                }),
            )
            .await;
            return None;
        }
    };
    let req_line_trimmed = request_line
        .strip_suffix("\r\n")
        .or_else(|| request_line.strip_suffix('\n'))
        .unwrap_or(request_line.as_str());
    let parts: Vec<&str> = req_line_trimmed.split_whitespace().collect();
    let method = parts.first().copied().unwrap_or("").to_string();
    let raw_target = parts.get(1).copied().unwrap_or("/").to_string();
    let http_version = parts.get(2).copied().unwrap_or("");
    if parts.len() != 3
        || !matches!(http_version, "HTTP/1.1" | "HTTP/1.0")
        || !matches!(
            method.as_str(),
            "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "HEAD" | "OPTIONS" | "CONNECT"
        )
    {
        write_proxy_json_error(
            reader.get_mut(),
            "HTTP/1.1 400 Bad Request",
            json!({
                "egress": "invalid_http_method",
                "method": method
            }),
        )
        .await;
        return None;
    }

    let mut headers: HashMap<String, String> = HashMap::new();
    let mut seen_content_length: Option<usize> = None;
    let mut has_transfer_encoding = false;
    let mut seen_host = false;
    let mut malformed_framing = false;
    let mut body_too_large = false;
    let mut header_count: usize = 0;
    let mut total_header_bytes: usize = 0;
    loop {
        let line = match read_proxy_line_with_deadline(&mut reader, read_deadline).await {
            ProxyLineRead::Line(l) => l,
            ProxyLineRead::Eof => break,
            ProxyLineRead::Timeout => {
                write_proxy_json_error(
                    reader.get_mut(),
                    "HTTP/1.1 408 Request Timeout",
                    json!({
                        "egress": "request_timeout",
                        "reason": "Timed out reading proxy request headers"
                    }),
                )
                .await;
                return None;
            }
            ProxyLineRead::Malformed => {
                malformed_framing = true;
                break;
            }
        };
        let line_body = line
            .strip_suffix("\r\n")
            .or_else(|| line.strip_suffix('\n'))
            .unwrap_or(line.as_str());
        if line_body.is_empty() {
            break;
        }
        if line_body.trim().is_empty() {
            malformed_framing = true;
            break;
        }
        total_header_bytes = total_header_bytes.saturating_add(line.len());
        header_count += 1;
        if total_header_bytes > MAX_PROXY_HEADER_BYTES || header_count > MAX_PROXY_HEADERS {
            malformed_framing = true;
            break;
        }
        let Some((k, v)) = line_body.split_once(':') else {
            malformed_framing = true;
            break;
        };
        if !claude_bridge::is_valid_http_header_name(k)
            || !claude_bridge::is_safe_http_header_value(v)
        {
            malformed_framing = true;
            break;
        }
        let key = k.to_string();
        let val = v.trim().to_string();
        if key.eq_ignore_ascii_case("host") {
            if seen_host {
                malformed_framing = true;
                break;
            }
            seen_host = true;
        }
        if key.eq_ignore_ascii_case("transfer-encoding") {
            if has_transfer_encoding || !val.eq_ignore_ascii_case("chunked") {
                malformed_framing = true;
                break;
            }
            has_transfer_encoding = true;
        }
        if key.eq_ignore_ascii_case("content-length") {
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                malformed_framing = true;
                break;
            }
            match val.parse::<usize>() {
                Ok(declared) => {
                    if let Some(prev) = seen_content_length {
                        if prev != declared {
                            malformed_framing = true;
                        }
                    }
                    seen_content_length = Some(declared);
                    if declared > MAX_PROXY_BODY_BYTES {
                        body_too_large = true;
                    }
                }
                Err(_) => {
                    malformed_framing = true;
                }
            }
        }
        if let Some(existing_key) = headers
            .keys()
            .find(|existing| existing.eq_ignore_ascii_case(&key))
            .cloned()
        {
            let lower = key.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "host"
                    | "content-length"
                    | "content-type"
                    | "authorization"
                    | "x-api-key"
                    | "user-agent"
            ) {
                headers.insert(existing_key, val);
            } else if let Some(prev) = headers.get_mut(&existing_key) {
                if !prev.is_empty() {
                    prev.push_str(", ");
                }
                prev.push_str(&val);
            }
        } else {
            headers.insert(key, val);
        }
    }

    if malformed_framing || (has_transfer_encoding && seen_content_length.is_some()) {
        write_proxy_json_error(
            reader.get_mut(),
            "HTTP/1.1 400 Bad Request",
            json!({
                "egress": "malformed_http_framing",
                "reason": "Ambiguous or invalid Content-Length / Transfer-Encoding framing"
            }),
        )
        .await;
        return None;
    }
    let content_length = seen_content_length.unwrap_or(0);
    if body_too_large {
        write_proxy_json_error(
            reader.get_mut(),
            "HTTP/1.1 413 Payload Too Large",
            json!({
                "egress": "request_too_large",
                "limit_bytes": MAX_PROXY_BODY_BYTES
            }),
        )
        .await;
        return None;
    }

    if headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("expect") && v.to_ascii_lowercase().contains("100-continue")
    }) {
        let _ = reader
            .get_mut()
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .await;
    }

    let mut req_body: Vec<u8> = Vec::new();
    let mut body_permits: Option<tokio::sync::OwnedSemaphorePermit> = None;
    if has_transfer_encoding {
        req_body = read_chunked_request_body(
            &mut reader,
            read_deadline,
            body_budget_sem,
            &mut body_permits,
        )
        .await?;
    } else if content_length > 0 {
        req_body = read_fixed_request_body(
            &mut reader,
            read_deadline,
            content_length,
            body_budget_sem,
            &mut body_permits,
        )
        .await?;
    }

    let buffered_tail = reader.buffer().to_vec();
    drop(reader);

    Some(ParsedProxyRequest {
        method,
        raw_target,
        headers,
        body: req_body,
        buffered_tail,
        body_permits,
    })
}

async fn read_body_slice_with_budget(
    reader: &mut BufReader<&mut TcpStream>,
    buf: &mut [u8],
    read_deadline: tokio::time::Instant,
    body_budget_sem: &Arc<tokio::sync::Semaphore>,
    body_permits: &mut Option<tokio::sync::OwnedSemaphorePermit>,
    eof_error_json: serde_json::Value,
    timeout_reason: &str,
) -> Option<usize> {
    let n = match tokio::time::timeout_at(read_deadline, reader.read(buf)).await {
        Ok(Ok(0)) => {
            write_proxy_json_error(
                reader.get_mut(),
                "HTTP/1.1 400 Bad Request",
                eof_error_json,
            )
            .await;
            return None;
        }
        Ok(Ok(n)) => n,
        Err(_) => {
            write_proxy_json_error(
                reader.get_mut(),
                "HTTP/1.1 408 Request Timeout",
                json!({
                    "egress": "request_timeout",
                    "reason": timeout_reason
                }),
            )
            .await;
            return None;
        }
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::TimedOut => {
            write_proxy_json_error(
                reader.get_mut(),
                "HTTP/1.1 408 Request Timeout",
                json!({
                    "egress": "request_timeout",
                    "reason": timeout_reason
                }),
            )
            .await;
            return None;
        }
        Ok(Err(_)) => {
            write_proxy_json_error(
                reader.get_mut(),
                "HTTP/1.1 400 Bad Request",
                eof_error_json,
            )
            .await;
            return None;
        }
    };
    let permit = match tokio::time::timeout_at(
        read_deadline,
        body_budget_sem.clone().acquire_many_owned(n as u32),
    )
    .await
    {
        Ok(Ok(p)) => p,
        _ => {
            write_proxy_json_error(
                reader.get_mut(),
                "HTTP/1.1 503 Service Unavailable",
                json!({
                    "egress": "body_memory_budget_exhausted",
                    "reason": "Gateway in-flight request body memory budget exhausted"
                }),
            )
            .await;
            return None;
        }
    };
    match body_permits {
        Some(existing) => existing.merge(permit),
        None => *body_permits = Some(permit),
    }
    Some(n)
}

async fn read_chunked_request_body(
    reader: &mut BufReader<&mut TcpStream>,
    read_deadline: tokio::time::Instant,
    body_budget_sem: &Arc<tokio::sync::Semaphore>,
    body_permits: &mut Option<tokio::sync::OwnedSemaphorePermit>,
) -> Option<Vec<u8>> {
    let mut raw = Vec::new();
    let mut chunk_buf: Vec<u8> = Vec::new();
    let mut body_too_large = false;
    loop {
        let size_line = match read_proxy_line_with_deadline(reader, read_deadline).await {
            ProxyLineRead::Line(l) => l,
            ProxyLineRead::Timeout => {
                write_proxy_json_error(
                    reader.get_mut(),
                    "HTTP/1.1 408 Request Timeout",
                    json!({
                        "egress": "request_timeout",
                        "reason": "Timed out reading chunked request body"
                    }),
                )
                .await;
                return None;
            }
            ProxyLineRead::Eof | ProxyLineRead::Malformed => {
                write_proxy_json_error(
                    reader.get_mut(),
                    "HTTP/1.1 400 Bad Request",
                    json!({ "egress": "malformed_chunked_body" }),
                )
                .await;
                return None;
            }
        };
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let size = if hex_part.is_empty() || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
            write_proxy_json_error(
                reader.get_mut(),
                "HTTP/1.1 400 Bad Request",
                json!({ "egress": "malformed_chunked_body" }),
            )
            .await;
            return None;
        } else {
            match usize::from_str_radix(hex_part, 16) {
                Ok(s) => s,
                Err(_) => {
                    write_proxy_json_error(
                        reader.get_mut(),
                        "HTTP/1.1 400 Bad Request",
                        json!({ "egress": "malformed_chunked_body" }),
                    )
                    .await;
                    return None;
                }
            }
        };
        if size == 0 {
            let mut trailer_count = 0usize;
            loop {
                match read_proxy_line_with_deadline(reader, read_deadline).await {
                    ProxyLineRead::Line(trailer) => {
                        let trailer_body = trailer
                            .strip_suffix("\r\n")
                            .or_else(|| trailer.strip_suffix('\n'))
                            .unwrap_or(trailer.as_str());
                        if trailer_body.is_empty() {
                            break;
                        }
                        if trailer_body.trim().is_empty() {
                            write_proxy_json_error(
                                reader.get_mut(),
                                "HTTP/1.1 400 Bad Request",
                                json!({ "egress": "malformed_chunked_body" }),
                            )
                            .await;
                            return None;
                        }
                        trailer_count += 1;
                        if trailer_count > MAX_CHUNK_TRAILERS {
                            write_proxy_json_error(
                                reader.get_mut(),
                                "HTTP/1.1 400 Bad Request",
                                json!({ "egress": "malformed_chunked_body" }),
                            )
                            .await;
                            return None;
                        }
                    }
                    ProxyLineRead::Timeout => {
                        write_proxy_json_error(
                            reader.get_mut(),
                            "HTTP/1.1 408 Request Timeout",
                            json!({
                                "egress": "request_timeout",
                                "reason": "Timed out reading chunked trailers"
                            }),
                        )
                        .await;
                        return None;
                    }
                    ProxyLineRead::Eof | ProxyLineRead::Malformed => {
                        write_proxy_json_error(
                            reader.get_mut(),
                            "HTTP/1.1 400 Bad Request",
                            json!({ "egress": "malformed_chunked_body" }),
                        )
                        .await;
                        return None;
                    }
                }
            }
            break;
        }
        if raw.len().saturating_add(size) > MAX_PROXY_BODY_BYTES {
            body_too_large = true;
            break;
        }
        let mut chunk_remaining = size;
        while chunk_remaining > 0 {
            let to_read = chunk_remaining.min(PROXY_BODY_READ_CHUNK_BYTES);
            if chunk_buf.len() < to_read {
                chunk_buf.resize(to_read, 0);
            }
            let n = read_body_slice_with_budget(
                reader,
                &mut chunk_buf[..to_read],
                read_deadline,
                body_budget_sem,
                body_permits,
                json!({ "egress": "malformed_chunked_body" }),
                "Timed out reading chunked body bytes",
            )
            .await?;
            raw.extend_from_slice(&chunk_buf[..n]);
            chunk_remaining -= n;
        }
        let mut crlf = [0u8; 2];
        match tokio::time::timeout_at(read_deadline, reader.read_exact(&mut crlf)).await {
            Ok(Ok(_)) if crlf == *b"\r\n" => {}
            Err(_) => {
                write_proxy_json_error(
                    reader.get_mut(),
                    "HTTP/1.1 408 Request Timeout",
                    json!({
                        "egress": "request_timeout",
                        "reason": "Timed out reading chunk CRLF"
                    }),
                )
                .await;
                return None;
            }
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::TimedOut => {
                write_proxy_json_error(
                    reader.get_mut(),
                    "HTTP/1.1 408 Request Timeout",
                    json!({
                        "egress": "request_timeout",
                        "reason": "Timed out reading chunk CRLF"
                    }),
                )
                .await;
                return None;
            }
            _ => {
                write_proxy_json_error(
                    reader.get_mut(),
                    "HTTP/1.1 400 Bad Request",
                    json!({ "egress": "malformed_chunked_body" }),
                )
                .await;
                return None;
            }
        }
    }
    if body_too_large {
        write_proxy_json_error(
            reader.get_mut(),
            "HTTP/1.1 413 Payload Too Large",
            json!({
                "egress": "request_too_large",
                "limit_bytes": MAX_PROXY_BODY_BYTES
            }),
        )
        .await;
        return None;
    }
    Some(raw)
}

async fn read_fixed_request_body(
    reader: &mut BufReader<&mut TcpStream>,
    read_deadline: tokio::time::Instant,
    content_length: usize,
    body_budget_sem: &Arc<tokio::sync::Semaphore>,
    body_permits: &mut Option<tokio::sync::OwnedSemaphorePermit>,
) -> Option<Vec<u8>> {
    let mut req_body = Vec::with_capacity(content_length.min(PROXY_BODY_READ_CHUNK_BYTES));
    let mut chunk_buf = vec![0u8; content_length.min(PROXY_BODY_READ_CHUNK_BYTES)];
    let mut remaining = content_length;
    while remaining > 0 {
        let to_read = remaining.min(chunk_buf.len());
        let n = read_body_slice_with_budget(
            reader,
            &mut chunk_buf[..to_read],
            read_deadline,
            body_budget_sem,
            body_permits,
            json!({
                "egress": "truncated_request_body",
                "expected_bytes": content_length
            }),
            "Timed out reading request body",
        )
        .await?;
        req_body.extend_from_slice(&chunk_buf[..n]);
        remaining -= n;
    }
    Some(req_body)
}
