use super::*;

/// Returns `true` for loopback, private RFC1918, CGNAT, link-local / cloud metadata, ULA,
/// unspecified, multicast, or IPv4-mapped equivalents that untrusted outbound proxy traffic
/// must never reach directly.
pub fn is_forbidden_outbound_ip(ip: IpAddr) -> bool {
    aos_core::security::is_forbidden_outbound_ip(ip)
}

pub(crate) fn replace_query_key_param(path_and_query: &str, placeholder: &str, replacement: &str) -> String {
    let Some((path, query)) = path_and_query.split_once('?') else {
        return path_and_query.to_string();
    };
    let mut updated = Vec::new();
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == "key" && v == placeholder {
                if replacement.is_empty() {
                    updated.push("key=".to_string());
                } else {
                    updated.push(format!("key={replacement}"));
                }
                continue;
            }
        }
        updated.push(pair.to_string());
    }
    format!("{path}?{}", updated.join("&"))
}

pub(crate) async fn read_bounded_http_line(
    reader: &mut BufReader<&mut TcpStream>,
    max_bytes: usize,
) -> std::io::Result<Option<String>> {
    let mut raw = Vec::new();
    let res = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        reader.take((max_bytes + 1) as u64).read_until(b'\n', &mut raw),
    )
    .await;
    let n = match res {
        Ok(Ok(n)) => n,
        Ok(Err(e)) => return Err(e),
        Err(_) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "HTTP header read timeout",
            ));
        }
    };
    if n == 0 {
        return Ok(None);
    }
    if raw.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "HTTP header line exceeded 64 KiB limit",
        ));
    }
    let s = String::from_utf8(raw).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "non-UTF8 HTTP header line")
    })?;
    Ok(Some(s))
}

pub(crate) struct ParsedHttpHead {
    pub(crate) status_line: String,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) is_chunked: bool,
    pub(crate) content_length: Option<usize>,
    pub(crate) content_type: String,
    pub(crate) is_sse: bool,
    pub(crate) is_compressed: bool,
}

pub(crate) fn find_http_header_end(buf: &[u8]) -> Option<(usize, usize)> {
    let crlfcrlf = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| (p, p + 4));
    let lflf = buf
        .windows(2)
        .position(|w| w == b"\n\n")
        .map(|p| (p, p + 2));
    match (crlfcrlf, lflf) {
        (Some(a), Some(b)) => Some(if a.0 <= b.0 { a } else { b }),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

pub(crate) fn parse_http_response_head(hdr_bytes: &[u8]) -> ParsedHttpHead {
    let text = String::from_utf8_lossy(hdr_bytes);
    let mut lines = text.lines();
    let status_line = lines
        .next()
        .unwrap_or("HTTP/1.1 200 OK")
        .trim_end_matches('\r')
        .to_string();
    let mut headers = Vec::new();
    let mut is_chunked = false;
    let mut content_length = None;
    let mut content_type = String::new();
    let mut content_encoding = String::new();
    for line in lines {
        let trimmed = line.trim_end_matches('\r');
        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim().to_string();
            let val = v.trim().to_string();
            let low = key.to_ascii_lowercase();
            let val_low = val.to_ascii_lowercase();
            if low == "transfer-encoding" && val_low.contains("chunked") {
                is_chunked = true;
            } else if low == "content-length" {
                content_length = val.parse::<usize>().ok();
            } else if low == "content-type" {
                content_type = val_low;
            } else if low == "content-encoding" {
                content_encoding = val_low;
            }
            headers.push((key, val));
        }
    }
    let is_sse = content_type.contains("text/event-stream");
    let is_compressed = !content_encoding.is_empty() && content_encoding != "identity";
    ParsedHttpHead {
        status_line,
        headers,
        is_chunked,
        content_length,
        content_type,
        is_sse,
        is_compressed,
    }
}

pub(crate) async fn write_downstream_body_slice(
    client: &mut TcpStream,
    is_chunked: bool,
    data: &[u8],
) -> std::io::Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    if is_chunked {
        let header = format!("{:x}\r\n", data.len());
        client.write_all(header.as_bytes()).await?;
        client.write_all(data).await?;
        client.write_all(b"\r\n").await?;
    } else {
        client.write_all(data).await?;
    }
    client.flush().await
}

pub(crate) const DLP_TOKEN_PREFIXES: &[(&str, &str, usize)] = &[
    ("github_pat_", "DLP:TOKEN_github_pat", 8),
    ("github_oauth_", "DLP:TOKEN_github_oauth", 8),
    ("ghp_", "DLP:TOKEN_ghp", 8),
    ("gho_", "DLP:TOKEN_gho", 8),
    ("ghu_", "DLP:TOKEN_ghu", 8),
    ("ghs_", "DLP:TOKEN_ghs", 8),
    ("ghr_", "DLP:TOKEN_ghr", 8),
    ("sk-ant-", "DLP:TOKEN_sk-ant", 8),
    ("sk-proj-", "DLP:TOKEN_sk-proj", 8),
    ("sk-live-", "DLP:TOKEN_sk-live", 8),
    ("sk_live_", "DLP:TOKEN_sk_live", 8),
    ("AIzaSy", "DLP:TOKEN_AIzaSy", 12),
    ("xoxb-", "DLP:TOKEN_xoxb", 8),
    ("xoxp-", "DLP:TOKEN_xoxp", 8),
    ("glpat-", "DLP:TOKEN_glpat", 8),
    ("npm_", "DLP:TOKEN_npm", 16),
    ("hf_", "DLP:TOKEN_hf", 12),
    ("pypi-", "DLP:TOKEN_pypi", 12),
];

pub(crate) fn dlp_token_span_bytes(s: &str, allow_extra_base64_chars: bool) -> usize {
    let mut end = 0usize;
    for (idx, ch) in s.char_indices() {
        let ok = ch.is_ascii_alphanumeric()
            || ch == '_'
            || ch == '-'
            || (allow_extra_base64_chars && matches!(ch, '.' | '=' | '+' | '/'));
        if !ok {
            break;
        }
        end = idx + ch.len_utf8();
    }
    end
}

pub(crate) fn has_bound_secret_placeholder(text: &str) -> Option<(usize, usize)> {
    const PREFIX: &str = "$AOS_SECRET_";
    let mut from = 0usize;
    while let Some(rel) = text[from..].find(PREFIX) {
        let start = from + rel;
        let tail = &text[start + PREFIX.len()..];
        let mut ext = 0usize;
        let mut ident_chars = 0usize;
        for (i, ch) in tail.char_indices() {
            if ch.is_ascii_alphanumeric() || ch == '_' {
                ext = i + ch.len_utf8();
                ident_chars += 1;
            } else {
                break;
            }
        }
        if ident_chars >= 2 && !tail[ext..].starts_with('*') {
            return Some((start, start + PREFIX.len() + ext));
        }
        from = start + PREFIX.len();
    }
    None
}

pub(crate) fn is_plausible_bearer_secret(tok: &str, after_tok: &str) -> bool {
    if tok.chars().count() < 8 {
        return false;
    }
    if after_tok.starts_with('<') || after_tok.starts_with('{') || after_tok.starts_with('*') {
        return false;
    }
    if tok.contains("...") || tok.ends_with("..") {
        return false;
    }
    let upper = tok.to_ascii_uppercase();
    const PLACEHOLDER_PREFIXES: &[&str] = &[
        "REDACTED",
        "YOUR_",
        "YOUR-",
        "EXAMPLE",
        "REPLACE",
        "PLACEHOLDER",
        "AEGIS_AT_",
        "SAMPLE_",
        "DUMMY_",
        "FAKE_",
        "TEST_TOKEN",
    ];
    if PLACEHOLDER_PREFIXES.iter().any(|p| upper.starts_with(p)) {
        return false;
    }
    if matches!(
        upper.as_str(),
        "AUTHENTICATION"
            | "AUTHORIZATION"
            | "CREDENTIALS"
            | "OPERATOR"
            | "PASSWORD"
            | "TOKEN_HERE"
            | "ACCESS_TOKEN"
            | "SECRET_TOKEN"
            | "BEARER_TOKEN"
    ) {
        return false;
    }
    let has_digit = tok.bytes().any(|b| b.is_ascii_digit());
    let has_structured_prefix = [
        "eyJ", "sk-", "sk_live_", "AIzaSy", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_",
        "xox", "glpat", "ya29.", "ak_live_", "aop_",
    ]
    .iter()
    .any(|p| tok.starts_with(p))
        || ["npm_", "hf_", "pypi-"].iter().any(|p| {
            tok.strip_prefix(p)
                .is_some_and(|rest| is_high_entropy_prefixed_tail(p, rest))
        });
    let long_mixed_case = tok.len() >= 24
        && tok.bytes().any(|b| b.is_ascii_uppercase())
        && tok.bytes().any(|b| b.is_ascii_lowercase());
    has_digit || has_structured_prefix || long_mixed_case
}

fn is_high_entropy_prefixed_tail(prefix: &str, tail: &str) -> bool {
    let has_digit = tail.bytes().any(|b| b.is_ascii_digit());
    let has_upper = tail.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = tail.bytes().any(|b| b.is_ascii_lowercase());
    match prefix {
        "npm_" | "hf_" => {
            if tail.contains('_') || tail.contains('-') {
                return false;
            }
            let upper_count = tail.bytes().filter(|b| b.is_ascii_uppercase()).count();
            let lower_count = tail.bytes().filter(|b| b.is_ascii_lowercase()).count();
            let digit_count = tail.bytes().filter(|b| b.is_ascii_digit()).count();
            let has_consecutive_upper = tail
                .as_bytes()
                .windows(2)
                .any(|w| w[0].is_ascii_uppercase() && w[1].is_ascii_uppercase());
            (digit_count >= 2 && (upper_count >= 1 || lower_count >= 1))
                || (upper_count >= 4
                    && lower_count >= 4
                    && (upper_count * 4 >= tail.len() || has_consecutive_upper))
        }
        "pypi-" => {
            (has_upper && has_lower) || (has_digit && (has_upper || (has_lower && !tail.contains('-'))))
        }
        _ => true,
    }
}

fn is_base64_pem_body_line(seg: &str) -> bool {
    if seg.is_empty() {
        return false;
    }
    if seg.starts_with("Proc-Type:") || seg.starts_with("DEK-Info:") {
        return true;
    }
    if !seg
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
    {
        return false;
    }
    seg.len() >= 16
        || (seg.len() >= 4
            && (seg.ends_with('=')
                || seg
                    .bytes()
                    .any(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || matches!(b, b'+' | b'/'))))
}

fn bounded_unterminated_pem_end(text: &str, min_end: usize) -> usize {
    let bytes = text.as_bytes();
    let mut cur = min_end;
    let mut best_end = min_end;
    let mut saw_pem_header_meta = false;
    let mut first_step = true;

    while cur < bytes.len() {
        let mut line_start = cur;
        if bytes[line_start..].starts_with(b"\r\n") {
            line_start += 2;
        } else if bytes[line_start] == b'\n' || bytes[line_start] == b'\r' {
            line_start += 1;
        } else if bytes[line_start..].starts_with(b"\\r\\n") {
            line_start += 4;
        } else if bytes[line_start..].starts_with(b"\\n") || bytes[line_start..].starts_with(b"\\r") {
            line_start += 2;
        } else if first_step && (bytes[line_start] == b' ' || bytes[line_start] == b'\t') {
            while line_start < bytes.len() && (bytes[line_start] == b' ' || bytes[line_start] == b'\t') {
                line_start += 1;
            }
        } else {
            break;
        }
        first_step = false;

        // Allow a single blank line immediately after PEM Proc-Type/DEK-Info headers.
        if saw_pem_header_meta {
            if bytes[line_start..].starts_with(b"\r\n") {
                line_start += 2;
            } else if line_start < bytes.len() && (bytes[line_start] == b'\n' || bytes[line_start] == b'\r') {
                line_start += 1;
            } else if bytes[line_start..].starts_with(b"\\n") {
                line_start += 2;
            }
            saw_pem_header_meta = false;
        }

        let mut seg_end = line_start;
        while seg_end < bytes.len() {
            if bytes[seg_end] == b'\n'
                || bytes[seg_end] == b'\r'
                || bytes[seg_end] == b'"'
                || bytes[seg_end] == b'\\'
            {
                break;
            }
            seg_end += 1;
        }
        let seg = text[line_start..seg_end].trim_end_matches([' ', '\t']);
        if !is_base64_pem_body_line(seg) {
            break;
        }
        if seg.starts_with("Proc-Type:") || seg.starts_with("DEK-Info:") {
            saw_pem_header_meta = true;
        }
        best_end = seg_end;
        cur = seg_end;
    }
    best_end
}

fn is_local_dev_db_url(host_port: &str, secret: &str) -> bool {
    let host = if let Some(after_open) = host_port.strip_prefix('[') {
        after_open.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    let is_local = host.eq_ignore_ascii_case("localhost")
        || host == "127.0.0.1"
        || host == "::1";
    if !is_local {
        return false;
    }
    let secret_low = secret.to_ascii_lowercase();
    matches!(
        secret_low.as_str(),
        "postgres"
            | "postgresql"
            | "mysql"
            | "redis"
            | "mongo"
            | "mongodb"
            | "password"
            | "passwd"
            | "secret"
            | "changeme"
            | "change_me"
            | "change-me"
            | "dev"
            | "development"
            | "test"
            | "testing"
            | "local"
            | "admin"
            | "root"
            | "dummy"
            | "placeholder"
            | "example"
    )
}

fn match_bound_secret_placeholder_at(text: &str, start: usize) -> Option<usize> {
    const PREFIX: &str = "$AOS_SECRET_";
    if !text.as_bytes()[start..].starts_with(PREFIX.as_bytes()) {
        return None;
    }
    let tail = &text[start + PREFIX.len()..];
    let mut ext = 0usize;
    let mut ident_chars = 0usize;
    for (i, ch) in tail.char_indices() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            ext = i + ch.len_utf8();
            ident_chars += 1;
        } else {
            break;
        }
    }
    if ident_chars >= 2 && !tail[ext..].starts_with('*') {
        Some(start + PREFIX.len() + ext)
    } else {
        None
    }
}

fn match_auth_header_at(
    text: &str,
    bytes: &[u8],
    idx: usize,
    min_boundary_idx: usize,
) -> Option<(usize, String)> {
    const AUTH_KEY: &[u8] = b"authorization";
    if idx + AUTH_KEY.len() + 8 >= bytes.len() {
        return None;
    }
    let boundary_ok = idx == min_boundary_idx || !bytes[idx - 1].is_ascii_alphanumeric();
    if !boundary_ok || !bytes[idx..idx + AUTH_KEY.len()].eq_ignore_ascii_case(AUTH_KEY) {
        return None;
    }
    let auth_end = idx + AUTH_KEY.len();
    let mut sep_len = 0usize;
    let mut has_kv_sep = false;
    while sep_len <= 8 && auth_end + sep_len < bytes.len() {
        let pos = auth_end + sep_len;
        if has_kv_sep {
            let rest_bytes = &bytes[pos..];
            let scheme_len = if rest_bytes.len() >= 7
                && rest_bytes[..7].eq_ignore_ascii_case(b"bearer ")
            {
                Some(7usize)
            } else if rest_bytes.len() >= 6
                && (rest_bytes[..6].eq_ignore_ascii_case(b"token ")
                    || rest_bytes[..6].eq_ignore_ascii_case(b"basic "))
            {
                Some(6usize)
            } else {
                None
            };
            if let Some(slen) = scheme_len {
                let is_basic = rest_bytes[..slen].eq_ignore_ascii_case(b"basic ");
                let tail = &text[pos + slen..];
                let span = dlp_token_span_bytes(tail, true);
                let tok = &tail[..span];
                let plausible = if is_basic {
                    tok.len() >= 8
                        && !tail[span..].starts_with('<')
                        && !tail[span..].starts_with('{')
                        && !tail[span..].starts_with('*')
                        && !tok.contains("...")
                        && !tok.to_ascii_uppercase().starts_with("REDACTED")
                        && !tok.to_ascii_uppercase().starts_with("EXAMPLE")
                        && !tok.to_ascii_uppercase().starts_with("YOUR_")
                } else {
                    is_plausible_bearer_secret(tok, &tail[span..])
                };
                if plausible {
                    return Some((
                        pos + slen + span,
                        format!("{}[REDACTED_BY_AEGIS_DLP]", &text[idx..pos + slen]),
                    ));
                }
                return None;
            }
        }
        let b = bytes[pos];
        if !matches!(b, b':' | b'=' | b' ' | b'\t' | b'"' | b'\'' | b'\\') {
            break;
        }
        if matches!(b, b':' | b'=') {
            has_kv_sep = true;
        }
        sep_len += 1;
    }
    None
}

fn match_bearer_at(
    text: &str,
    bytes: &[u8],
    idx: usize,
    min_boundary_idx: usize,
) -> Option<(usize, String)> {
    const BEARER_PREFIX: &[u8] = b"bearer ";
    if idx + BEARER_PREFIX.len() + 8 >= bytes.len() {
        return None;
    }
    let boundary_ok = idx == min_boundary_idx || !bytes[idx - 1].is_ascii_alphanumeric();
    if !boundary_ok || !bytes[idx..idx + BEARER_PREFIX.len()].eq_ignore_ascii_case(BEARER_PREFIX) {
        return None;
    }
    let tail = &text[idx + BEARER_PREFIX.len()..];
    let span = dlp_token_span_bytes(tail, true);
    let tok = &tail[..span];
    let is_jwt = tok.starts_with("eyJ")
        && tok.contains('.')
        && tok.len() >= 20
        && is_plausible_bearer_secret(tok, &tail[span..]);
    let has_alpha_and_digit = tok.bytes().any(|b| b.is_ascii_alphabetic())
        && tok.bytes().any(|b| b.is_ascii_digit());
    let has_structured_prefix = [
        "sk-", "sk_live_", "AIzaSy", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_", "xox",
        "glpat", "ya29.", "ak_live_", "aop_",
    ]
    .iter()
    .any(|p| tok.starts_with(p))
        || ["npm_", "hf_", "pypi-"].iter().any(|p| {
            tok.strip_prefix(p)
                .is_some_and(|rest| is_high_entropy_prefixed_tail(p, rest))
        });
    let is_bearer_secret = is_jwt
        || (is_plausible_bearer_secret(tok, &tail[span..])
            && (has_alpha_and_digit || has_structured_prefix));
    if is_bearer_secret {
        let matched_prefix = &text[idx..idx + BEARER_PREFIX.len()];
        Some((
            idx + BEARER_PREFIX.len() + span,
            format!("{matched_prefix}[REDACTED_BY_AEGIS_DLP]"),
        ))
    } else {
        None
    }
}

fn slice_up_to_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn match_dlp_at<'a>(
    text: &'a str,
    bytes: &[u8],
    i: usize,
    min_boundary_idx: usize,
    build_repl: bool,
    pem_end_absent_from: &mut usize,
) -> Option<(usize, usize, Cow<'a, str>, &'static str)> {
    let b = bytes[i];
    match b {
        b'$' => {
            if let Some(end) = match_bound_secret_placeholder_at(text, i) {
                return Some((
                    i,
                    end,
                    Cow::Borrowed("[REDACTED_BY_AEGIS_DLP:AOS_SECRET]"),
                    "$AOS_SECRET_* (outbound DLP)",
                ));
            }
        }
        b'-' if bytes[i..].starts_with(b"-----BEGIN ") => {
            let label_start = i + "-----BEGIN ".len();
            let rest = &text[label_start..];
            if let Some(close_rel) = slice_up_to_bytes(rest, 96 + 5).find("-----").filter(|&p| p <= 96) {
                let label = &rest[..close_rel];
                if !label.chars().any(|c| matches!(c, '\r' | '\n' | '"' | '\\'))
                    && label.contains("PRIVATE KEY")
                {
                    let min_end = label_start + close_rel + "-----".len();
                    let mut end_marker_end: Option<usize> = None;
                    if min_end < *pem_end_absent_from {
                        let mut end_search = min_end;
                        while let Some(end_rel) = text[end_search..].find("-----END ") {
                            let end_start = end_search + end_rel;
                            let end_label_start = end_start + "-----END ".len();
                            let end_rest = &text[end_label_start..];
                            if let Some(end_close_rel) =
                                slice_up_to_bytes(end_rest, 96 + 5).find("-----").filter(|&p| p <= 96)
                            {
                                let end_label = &end_rest[..end_close_rel];
                                if !end_label
                                    .chars()
                                    .any(|c| matches!(c, '\r' | '\n' | '"' | '\\'))
                                    && end_label.contains("PRIVATE KEY")
                                {
                                    end_marker_end =
                                        Some(end_label_start + end_close_rel + "-----".len());
                                    break;
                                }
                            }
                            end_search = end_label_start;
                        }
                        if end_marker_end.is_none() {
                            *pem_end_absent_from = (*pem_end_absent_from).min(min_end);
                        }
                    }
                    let full_end =
                        end_marker_end.unwrap_or_else(|| bounded_unterminated_pem_end(text, min_end));
                    return Some((
                        i,
                        full_end,
                        Cow::Borrowed("[REDACTED_BY_AEGIS_DLP:PEM_PRIVATE_KEY]"),
                        "DLP:PEM_PRIVATE_KEY",
                    ));
                }
            }
        }
        b'A' => {
            if bytes[i..].starts_with(b"AKIA") || bytes[i..].starts_with(b"ASIA") {
                let left_boundary_ok = i == min_boundary_idx
                    || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_');
                if left_boundary_ok {
                    let is_sts = bytes[i..].starts_with(b"ASIA");
                    let tail = &text[i + 4..];
                    let mut ext = 0usize;
                    let mut count = 0usize;
                    for (off, ch) in tail.char_indices() {
                        if ch.is_ascii_uppercase() || ch.is_ascii_digit() {
                            ext = off + ch.len_utf8();
                            count += 1;
                        } else {
                            break;
                        }
                    }
                    let end = i + 4 + ext;
                    let right_boundary_ok = end == bytes.len()
                        || (!bytes[end].is_ascii_alphanumeric() && bytes[end] != b'_');
                    if count == 16 && right_boundary_ok {
                        let full_key = &text[i..end];
                        if full_key == "AKIAIOSFODNN7EXAMPLE" {
                            return None;
                        }
                        let label = if is_sts {
                            "DLP:AWS_STS_KEY"
                        } else {
                            "DLP:AWS_ACCESS_KEY"
                        };
                        return Some((
                            i,
                            end,
                            Cow::Borrowed("[REDACTED_BY_AEGIS_DLP]"),
                            label,
                        ));
                    }
                }
            }
            if bytes[i..].starts_with(b"AIzaSy") {
                let tail = &text[i + 6..];
                let span = dlp_token_span_bytes(tail, false);
                if tail[..span].chars().count() >= 12 {
                    return Some((
                        i,
                        i + 6 + span,
                        Cow::Borrowed("[REDACTED_BY_AEGIS_DLP]"),
                        "DLP:TOKEN_AIzaSy",
                    ));
                }
            }
            if let Some((end, repl)) = match_auth_header_at(text, bytes, i, min_boundary_idx) {
                return Some((i, end, Cow::Owned(repl), "DLP:AUTH_HEADER_TOKEN"));
            }
        }
        b'a' => {
            if let Some((end, repl)) = match_auth_header_at(text, bytes, i, min_boundary_idx) {
                return Some((
                    i,
                    end,
                    if build_repl {
                        Cow::Owned(repl)
                    } else {
                        Cow::Borrowed("")
                    },
                    "DLP:AUTH_HEADER_TOKEN",
                ));
            }
        }
        b'b' | b'B' => {
            if let Some((end, repl)) = match_bearer_at(text, bytes, i, min_boundary_idx) {
                return Some((
                    i,
                    end,
                    if build_repl {
                        Cow::Owned(repl)
                    } else {
                        Cow::Borrowed("")
                    },
                    "DLP:AUTH_HEADER_TOKEN",
                ));
            }
        }
        b'g' | b's' | b'x' | b'n' | b'h' | b'p' => {
            let left_boundary_ok = i == min_boundary_idx
                || (!bytes[i - 1].is_ascii_alphanumeric() && !matches!(bytes[i - 1], b'_' | b'-'));
            if left_boundary_ok {
                for &(prefix, label, min_len) in DLP_TOKEN_PREFIXES {
                    if bytes[i] == prefix.as_bytes()[0] && bytes[i..].starts_with(prefix.as_bytes())
                    {
                        let tail = &text[i + prefix.len()..];
                        let span = dlp_token_span_bytes(tail, false);
                        let tail_tok = &tail[..span];
                        if tail_tok.chars().count() >= min_len
                            && is_high_entropy_prefixed_tail(prefix, tail_tok)
                        {
                            return Some((
                                i,
                                i + prefix.len() + span,
                                Cow::Borrowed("[REDACTED_BY_AEGIS_DLP]"),
                                label,
                            ));
                        }
                    }
                }
            }
        }
        b':' if bytes[i..].starts_with(b"://") => {
            let mut scheme_start = i;
            while scheme_start > min_boundary_idx && i - scheme_start < 32 {
                let prev = bytes[scheme_start - 1];
                if prev.is_ascii_alphanumeric() || matches!(prev, b'+' | b'.' | b'-') {
                    scheme_start -= 1;
                } else {
                    break;
                }
            }
            let scheme_len = i - scheme_start;
            let valid_scheme = scheme_len >= 2
                && bytes[scheme_start].is_ascii_alphabetic()
                && (scheme_start == min_boundary_idx
                    || !bytes[scheme_start - 1].is_ascii_alphanumeric());
            let after_scheme = i + 3;
            if valid_scheme && after_scheme < text.len() {
                let tail = &text[after_scheme..];
                let authority_end = tail
                    .find(|c: char| {
                        matches!(c, '/' | '?' | '#' | '\'' | '"' | '<' | '>' | ')')
                            || c.is_whitespace()
                    })
                    .unwrap_or(tail.len());
                let authority = &tail[..authority_end];
                if let Some(at_pos) = authority.rfind('@') {
                    let userinfo = &authority[..at_pos];
                    let host_port = &authority[at_pos + 1..];
                    if let Some((_user, secret)) = userinfo.split_once(':') {
                        let is_placeholder = secret.starts_with('<')
                            || secret.starts_with('{')
                            || secret.contains('*')
                            || secret.contains("...")
                            || secret.eq_ignore_ascii_case("REDACTED")
                            || secret.eq_ignore_ascii_case("EXAMPLE")
                            || is_local_dev_db_url(host_port, secret);
                        if secret.len() >= 6 && !is_placeholder {
                            return Some((
                                after_scheme,
                                after_scheme + at_pos + 1,
                                Cow::Borrowed("[REDACTED_BY_AEGIS_DLP]@"),
                                "DLP:URL_USERINFO_SECRET",
                            ));
                        }
                    }
                }
            }
        }
        _ => {}
    }
    None
}

fn scan_dlp_single_pass(text: &str, hits: &mut Vec<&'static str>, mut out: Option<&mut String>) {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    let mut last_end = 0usize;
    let mut pem_end_absent_from = usize::MAX;
    while i < bytes.len() {
        if bytes[i] >= 0x80 {
            i += 1;
            continue;
        }
        if let Some((start, end, repl, label)) =
            match_dlp_at(text, bytes, i, last_end, out.is_some(), &mut pem_end_absent_from)
        {
            if let Some(buf) = out.as_deref_mut() {
                buf.push_str(&text[last_end..start]);
                buf.push_str(&repl);
            }
            if !hits.contains(&label) {
                hits.push(label);
            }
            last_end = end.max(i + 1);
            i = last_end;
        } else {
            i += 1;
        }
    }
    if let Some(buf) = out {
        buf.push_str(&text[last_end..]);
    }
}

pub(crate) fn percent_decode_lossy(input: &str) -> Cow<'_, str> {
    percent_decode_impl(input, false)
}

pub(crate) fn percent_decode_form_lossy(input: &str) -> Cow<'_, str> {
    percent_decode_impl(input, true)
}

fn percent_decode_impl(input: &str, plus_as_space: bool) -> Cow<'_, str> {
    if !input.contains('%') && (!plus_as_space || !input.contains('+')) {
        return Cow::Borrowed(input);
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    let mut changed = false;
    while i < bytes.len() {
        if plus_as_space && bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            changed = true;
            continue;
        }
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                changed = true;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    if !changed {
        return Cow::Borrowed(input);
    }
    Cow::Owned(String::from_utf8_lossy(&out).into_owned())
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

const MAX_DEFLATE_BLOCKS: usize = 65_536;

const CRC32_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0usize;
        while j < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xedb8_8320;
            } else {
                crc >>= 1;
            }
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

pub(crate) fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in bytes {
        let idx = ((crc ^ u32::from(b)) & 0xff) as usize;
        crc = (crc >> 8) ^ CRC32_TABLE[idx];
    }
    !crc
}

struct BitReader<'a> {
    src: &'a [u8],
    byte_pos: usize,
    bit_buf: u64,
    bit_cnt: u8,
}

impl<'a> BitReader<'a> {
    fn new(src: &'a [u8]) -> Self {
        Self {
            src,
            byte_pos: 0,
            bit_buf: 0,
            bit_cnt: 0,
        }
    }
    fn fill(&mut self, need: u8) {
        while self.bit_cnt < need && self.byte_pos < self.src.len() {
            self.bit_buf |= u64::from(self.src[self.byte_pos]) << self.bit_cnt;
            self.bit_cnt += 8;
            self.byte_pos += 1;
        }
    }
    fn read_bits(&mut self, n: u8) -> Result<u32, &'static str> {
        if n == 0 {
            return Ok(0);
        }
        self.fill(n);
        if self.bit_cnt < n {
            return Err("unexpected EOF in DEFLATE stream");
        }
        let val = (self.bit_buf & ((1u64 << n) - 1)) as u32;
        self.bit_buf >>= n;
        self.bit_cnt -= n;
        Ok(val)
    }
    fn align_byte(&mut self) {
        let drop = self.bit_cnt % 8;
        self.bit_buf >>= drop;
        self.bit_cnt -= drop;
    }
    fn read_aligned_bytes(&mut self, dst: &mut [u8]) -> Result<(), &'static str> {
        self.align_byte();
        let mut idx = 0usize;
        while idx < dst.len() && self.bit_cnt >= 8 {
            dst[idx] = (self.bit_buf & 0xff) as u8;
            self.bit_buf >>= 8;
            self.bit_cnt -= 8;
            idx += 1;
        }
        let rem = dst.len() - idx;
        if rem > 0 {
            if self.byte_pos + rem > self.src.len() {
                return Err("unexpected EOF in stored DEFLATE block");
            }
            dst[idx..].copy_from_slice(&self.src[self.byte_pos..self.byte_pos + rem]);
            self.byte_pos += rem;
        }
        Ok(())
    }
    fn consumed_bytes(&mut self) -> usize {
        self.align_byte();
        self.byte_pos.saturating_sub(usize::from(self.bit_cnt / 8))
    }
}

struct HuffTree {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl HuffTree {
    fn from_lengths(lengths: &[u8]) -> Result<Self, &'static str> {
        let mut counts = [0u16; 16];
        for &len in lengths {
            if len as usize > 15 {
                return Err("invalid Huffman code length");
            }
            if len > 0 {
                counts[len as usize] += 1;
            }
        }
        let mut offsets = [0u16; 16];
        let mut sum = 0u16;
        for bits in 1..=15 {
            offsets[bits] = sum;
            sum = sum.saturating_add(counts[bits]);
        }
        let mut symbols = vec![0u16; sum as usize];
        for (sym, &len) in lengths.iter().enumerate() {
            if len > 0 {
                let idx = offsets[len as usize] as usize;
                offsets[len as usize] += 1;
                symbols[idx] = sym as u16;
            }
        }
        Ok(Self { counts, symbols })
    }
    fn decode(&self, br: &mut BitReader<'_>) -> Result<u16, &'static str> {
        let mut code = 0i32;
        let mut first = 0i32;
        let mut index = 0i32;
        for len in 1..=15 {
            code |= br.read_bits(1)? as i32;
            let count = i32::from(self.counts[len]);
            if code - count < first {
                return self
                    .symbols
                    .get((index + (code - first)) as usize)
                    .copied()
                    .ok_or("corrupt Huffman symbol");
            }
            index += count;
            first += count;
            first <<= 1;
            code <<= 1;
        }
        Err("invalid Huffman code")
    }
}

static FIXED_HUFF_TREES: std::sync::OnceLock<(HuffTree, HuffTree)> = std::sync::OnceLock::new();

fn fixed_huff_trees() -> &'static (HuffTree, HuffTree) {
    FIXED_HUFF_TREES.get_or_init(|| {
        let mut lit_lens = [0u8; 288];
        lit_lens[0..144].fill(8);
        lit_lens[144..256].fill(9);
        lit_lens[256..280].fill(7);
        lit_lens[280..288].fill(8);
        let dist_lens = [5u8; 32];
        (
            HuffTree::from_lengths(&lit_lens).expect("fixed literal Huffman table is valid"),
            HuffTree::from_lengths(&dist_lens).expect("fixed distance Huffman table is valid"),
        )
    })
}

/// Bounded RFC 1952 + RFC 1951 gzip decompressor used by outbound DLP inspection so
/// `Content-Encoding: gzip` request payloads cannot hide secrets or trigger decompression bombs.
pub(crate) fn gunzip_bounded(data: &[u8], max_out: usize) -> Result<Vec<u8>, &'static str> {
    const LEN_BASE: [u16; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const LEN_EXTRA: [u8; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DIST_BASE: [u16; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
        2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    const DIST_EXTRA: [u8; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
        13, 13,
    ];
    const CL_ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];

    let (fixed_lit, fixed_dist) = fixed_huff_trees();
    let mut out = Vec::new();
    let mut member_offset = 0usize;
    let mut block_count = 0usize;

    loop {
        let member = &data[member_offset..];
        if member.len() < 18 || member[0] != 0x1f || member[1] != 0x8b || member[2] != 0x08 {
            return Err("invalid gzip header");
        }
        let flg = member[3];
        if (flg & 0xe0) != 0 {
            return Err("unsupported gzip header flags");
        }
        let mut pos = 10usize;
        if (flg & 0x04) != 0 {
            if pos + 2 > member.len() {
                return Err("truncated gzip FEXTRA");
            }
            let xlen = u16::from_le_bytes([member[pos], member[pos + 1]]) as usize;
            pos = pos.checked_add(2 + xlen).ok_or("gzip FEXTRA overflow")?;
            if pos > member.len() {
                return Err("truncated gzip FEXTRA body");
            }
        }
        for flag_bit in [0x08u8, 0x10u8] {
            if (flg & flag_bit) != 0 {
                let Some(nul_rel) = member[pos..].iter().position(|&b| b == 0) else {
                    return Err("unterminated gzip header string");
                };
                pos += nul_rel + 1;
            }
        }
        if (flg & 0x02) != 0 {
            pos += 2;
            if pos > member.len() {
                return Err("truncated gzip FHCRC");
            }
        }
        if pos + 8 > member.len() {
            return Err("truncated gzip body");
        }

        let member_out_start = out.len();
        let mut br = BitReader::new(&member[pos..]);

        loop {
            block_count += 1;
            if block_count > MAX_DEFLATE_BLOCKS {
                return Err("gzip DEFLATE block limit exceeded");
            }
            let bfinal = br.read_bits(1)?;
            let btype = br.read_bits(2)?;
            match btype {
                0 => {
                    let mut hdr = [0u8; 4];
                    br.read_aligned_bytes(&mut hdr)?;
                    let len = u16::from_le_bytes([hdr[0], hdr[1]]) as usize;
                    let nlen = u16::from_le_bytes([hdr[2], hdr[3]]);
                    if (len as u16) != !nlen {
                        return Err("corrupt stored DEFLATE block length");
                    }
                    if out.len().saturating_add(len) > max_out {
                        return Err("gzip output exceeds cap");
                    }
                    let old_len = out.len();
                    out.resize(old_len + len, 0);
                    br.read_aligned_bytes(&mut out[old_len..])?;
                }
                1 | 2 => {
                    let owned_trees;
                    let (lit_tree, dist_tree): (&HuffTree, &HuffTree) = if btype == 1 {
                        (fixed_lit, fixed_dist)
                    } else {
                        let hlit = br.read_bits(5)? as usize + 257;
                        let hdist = br.read_bits(5)? as usize + 1;
                        let hclen = br.read_bits(4)? as usize + 4;
                        if hlit > 286 || hdist > 30 {
                            return Err("invalid dynamic Huffman table size");
                        }
                        let mut cl_lens = [0u8; 19];
                        for i in 0..hclen {
                            cl_lens[CL_ORDER[i]] = br.read_bits(3)? as u8;
                        }
                        let cl_tree = HuffTree::from_lengths(&cl_lens)?;
                        let total = hlit + hdist;
                        let mut lengths = Vec::with_capacity(total);
                        while lengths.len() < total {
                            let sym = cl_tree.decode(&mut br)?;
                            match sym {
                                0..=15 => lengths.push(sym as u8),
                                16 => {
                                    let prev = *lengths.last().ok_or("invalid repeat code 16")?;
                                    let rep = br.read_bits(2)? as usize + 3;
                                    if lengths.len() + rep > total {
                                        return Err("dynamic Huffman length table overflow");
                                    }
                                    lengths.extend(std::iter::repeat_n(prev, rep));
                                }
                                17 => {
                                    let rep = br.read_bits(3)? as usize + 3;
                                    if lengths.len() + rep > total {
                                        return Err("dynamic Huffman length table overflow");
                                    }
                                    lengths.extend(std::iter::repeat_n(0u8, rep));
                                }
                                18 => {
                                    let rep = br.read_bits(7)? as usize + 11;
                                    if lengths.len() + rep > total {
                                        return Err("dynamic Huffman length table overflow");
                                    }
                                    lengths.extend(std::iter::repeat_n(0u8, rep));
                                }
                                _ => return Err("invalid code length symbol"),
                            }
                        }
                        if lengths.len() != total {
                            return Err("dynamic Huffman length table overflow");
                        }
                        owned_trees = (
                            HuffTree::from_lengths(&lengths[..hlit])?,
                            HuffTree::from_lengths(&lengths[hlit..])?,
                        );
                        (&owned_trees.0, &owned_trees.1)
                    };

                    loop {
                        let sym = lit_tree.decode(&mut br)?;
                        if sym < 256 {
                            if out.len() >= max_out {
                                return Err("gzip output exceeds cap");
                            }
                            out.push(sym as u8);
                        } else if sym == 256 {
                            break;
                        } else {
                            let len_idx = (sym - 257) as usize;
                            if len_idx >= LEN_BASE.len() {
                                return Err("invalid DEFLATE length symbol");
                            }
                            let length = usize::from(LEN_BASE[len_idx])
                                + br.read_bits(LEN_EXTRA[len_idx])? as usize;
                            let dist_sym = dist_tree.decode(&mut br)? as usize;
                            if dist_sym >= DIST_BASE.len() {
                                return Err("invalid DEFLATE distance symbol");
                            }
                            let dist = usize::from(DIST_BASE[dist_sym])
                                + br.read_bits(DIST_EXTRA[dist_sym])? as usize;
                            let member_written = out.len() - member_out_start;
                            if dist == 0 || dist > member_written {
                                return Err("invalid DEFLATE back-reference distance");
                            }
                            if out.len().saturating_add(length) > max_out {
                                return Err("gzip output exceeds cap");
                            }
                            for _ in 0..length {
                                let b = out[out.len() - dist];
                                out.push(b);
                            }
                        }
                    }
                }
                _ => return Err("invalid DEFLATE block type"),
            }
            if bfinal == 1 {
                break;
            }
        }

        let consumed = br.consumed_bytes();
        let trailer_pos = pos + consumed;
        if trailer_pos + 8 > member.len() {
            return Err("truncated gzip trailer");
        }
        let expected_crc =
            u32::from_le_bytes(member[trailer_pos..trailer_pos + 4].try_into().unwrap());
        let expected_isize =
            u32::from_le_bytes(member[trailer_pos + 4..trailer_pos + 8].try_into().unwrap());
        let member_plain = &out[member_out_start..];
        if crc32_ieee(member_plain) != expected_crc {
            return Err("gzip CRC32 mismatch");
        }
        let actual_isize = (member_plain.len() as u64 & 0xffff_ffff) as u32;
        if actual_isize != expected_isize {
            return Err("gzip ISIZE mismatch");
        }

        member_offset += trailer_pos + 8;
        if member_offset == data.len() {
            break;
        }
    }

    Ok(out)
}

/// Inspects a payload for secret/key signatures without requiring vault state.
/// Shared by outbound Egress DLP, MCP Gateway tool sanitization, and pre-publish PR gates.
pub fn detect_dlp_patterns(text: &str) -> Vec<&'static str> {
    if text.is_empty() {
        return Vec::new();
    }
    let mut hits = Vec::new();
    scan_dlp_single_pass(text, &mut hits, None);
    if text.contains('%') {
        if let Cow::Owned(decoded) = percent_decode_lossy(text) {
            scan_dlp_single_pass(&decoded, &mut hits, None);
        }
    }
    if text.contains('+') {
        if let Cow::Owned(form_decoded) = percent_decode_form_lossy(text) {
            scan_dlp_single_pass(&form_decoded, &mut hits, None);
        }
    }
    hits
}

/// Redacts all detected secret/key signatures in `text`, returning the scrubbed text
/// along with the deduplicated rule labels that triggered.
pub fn redact_dlp_secrets(text: &str) -> (String, Vec<&'static str>) {
    if text.is_empty() {
        return (String::new(), Vec::new());
    }
    let mut out = String::with_capacity(text.len());
    let mut hits = Vec::new();
    scan_dlp_single_pass(text, &mut hits, Some(&mut out));
    (out, hits)
}

fn push_unique_label(labels: &mut Vec<String>, label: String) {
    if !labels.contains(&label) {
        labels.push(label);
    }
}

/// Scrubs both registered vault secret values (`vault_secrets`, sorted by descending
/// `real_secret_value.len()`) and built-in DLP signatures (`$AOS_SECRET_*`, PEM keys, `AKIA*`,
/// provider tokens, auth headers, and URL userinfo secrets) from `text`.
fn scrub_dlp_and_vault_secrets(text: &str, vault_secrets: &[(&str, &str)]) -> (String, Vec<String>) {
    if text.is_empty() {
        return (String::new(), Vec::new());
    }
    let mut labels = Vec::new();
    let mut working = std::borrow::Cow::Borrowed(text);
    for &(placeholder, real_secret_value) in vault_secrets {
        if !real_secret_value.is_empty() && working.contains(real_secret_value) {
            working = std::borrow::Cow::Owned(
                working.replace(real_secret_value, "[REDACTED_BY_AEGIS_DLP:VAULT_SECRET]"),
            );
            push_unique_label(&mut labels, format!("{placeholder} (outbound DLP)"));
        }
    }
    let (redacted, dlp_hits) = redact_dlp_secrets(working.as_ref());
    for hit in dlp_hits {
        push_unique_label(&mut labels, hit.to_string());
    }
    (redacted, labels)
}

fn scrub_json_string_leaf(
    val: &mut serde_json::Value,
    vault_secrets: &[(&str, &str)],
    redacted_fields: &mut usize,
    labels: &mut Vec<String>,
) {
    let serde_json::Value::String(s) = val else {
        return;
    };
    let (scrubbed, hits) = scrub_dlp_and_vault_secrets(s, vault_secrets);
    if !hits.is_empty() && scrubbed != *s {
        *s = scrubbed;
        *redacted_fields += 1;
        for hit in hits {
            push_unique_label(labels, hit);
        }
    }
}

pub(crate) fn is_base64_image_data_uri(s: &str) -> bool {
    if s.len() < 18 {
        return false;
    }
    let head = slice_up_to_bytes(s, 128);
    let Some(comma_pos) = head.find(',') else {
        return false;
    };
    let meta = head[..comma_pos].to_ascii_lowercase();
    meta.starts_with("data:image/") && meta.ends_with(";base64")
}

pub(crate) fn count_non_image_bytes_and_images(
    val: &serde_json::Value,
    non_image_bytes: &mut usize,
    image_blocks: &mut u64,
) {
    use serde_json::Value;
    match val {
        Value::Null => *non_image_bytes += 4,
        Value::Bool(b) => *non_image_bytes += if *b { 4 } else { 5 },
        Value::Number(n) => *non_image_bytes += n.to_string().len(),
        Value::String(s) => {
            if is_base64_image_data_uri(s) {
                *image_blocks = image_blocks.saturating_add(1);
            } else {
                *non_image_bytes += s.len() + 2;
            }
        }
        Value::Array(arr) => {
            *non_image_bytes += 2;
            for item in arr {
                count_non_image_bytes_and_images(item, non_image_bytes, image_blocks);
            }
        }
        Value::Object(map) => {
            let block_type = map.get("type").and_then(Value::as_str);
            if matches!(block_type, Some("image" | "image_url" | "input_image")) {
                *image_blocks = image_blocks.saturating_add(1);
                return;
            }
            if block_type == Some("base64") && map.contains_key("data") {
                if map
                    .get("media_type")
                    .and_then(Value::as_str)
                    .is_some_and(|m| m.to_ascii_lowercase().starts_with("image/"))
                {
                    *image_blocks = image_blocks.saturating_add(1);
                }
                return;
            }
            if map.contains_key("data")
                && map
                    .get("mimeType")
                    .or_else(|| map.get("mime_type"))
                    .and_then(Value::as_str)
                    .is_some_and(|m| m.to_ascii_lowercase().starts_with("image/"))
            {
                *image_blocks = image_blocks.saturating_add(1);
                return;
            }
            *non_image_bytes += 2;
            for (k, v) in map {
                *non_image_bytes += k.len() + 4;
                count_non_image_bytes_and_images(v, non_image_bytes, image_blocks);
            }
        }
    }
}

pub(crate) fn estimate_json_tokens_excluding_images(val: &serde_json::Value) -> u64 {
    const IMAGE_BLOCK_TOKEN_ESTIMATE: u64 = 1500;
    let mut non_image_bytes = 0usize;
    let mut image_blocks = 0u64;
    count_non_image_bytes_and_images(val, &mut non_image_bytes, &mut image_blocks);
    let text_est = (non_image_bytes as u64) / 4;
    text_est
        .saturating_add(image_blocks.saturating_mul(IMAGE_BLOCK_TOKEN_ESTIMATE))
        .max(1)
}

fn scrub_json_strings_recursive(
    val: &mut serde_json::Value,
    vault_secrets: &[(&str, &str)],
    skip_keys: &[&str],
    redacted_fields: &mut usize,
    labels: &mut Vec<String>,
) {
    match val {
        serde_json::Value::String(s) => {
            if is_base64_image_data_uri(s) {
                return;
            }
            scrub_json_string_leaf(val, vault_secrets, redacted_fields, labels);
        }
        serde_json::Value::Array(items) => {
            for item in items.iter_mut() {
                scrub_json_strings_recursive(item, vault_secrets, skip_keys, redacted_fields, labels);
            }
        }
        serde_json::Value::Object(map) => {
            let is_base64_image_source = map
                .get("type")
                .and_then(serde_json::Value::as_str)
                == Some("base64")
                && map
                    .get("media_type")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|m| m.to_ascii_lowercase().starts_with("image/"));
            let is_inline_image_data = map
                .get("mimeType")
                .or_else(|| map.get("mime_type"))
                .and_then(serde_json::Value::as_str)
                .is_some_and(|m| m.to_ascii_lowercase().starts_with("image/"));
            for (k, v) in map.iter_mut() {
                if skip_keys.contains(&k.as_str())
                    || (k == "data" && (is_base64_image_source || is_inline_image_data))
                {
                    continue;
                }
                scrub_json_strings_recursive(v, vault_secrets, skip_keys, redacted_fields, labels);
            }
        }
        _ => {}
    }
}

/// Sanitizes secret/placeholder/DLP leaks inside LLM conversation tool-call / tool-result
/// history and non-thinking assistant text across Anthropic Messages, OpenAI Chat/Responses,
/// and Gemini request payloads so poisoned tool outputs do not brick active sessions.
///
/// Direct `role: "user"` prompt text, Anthropic `thinking`/`redacted_thinking` blocks, and Gemini
/// `thought`/`thoughtSignature` parts are never modified.
pub(crate) fn sanitize_llm_tool_history_json(
    val: &mut serde_json::Value,
    vault_secrets: &[(&str, &str)],
) -> (usize, Vec<String>) {
    use serde_json::Value;

    let Some(root) = val.as_object_mut() else {
        return (0, Vec::new());
    };

    let mut redacted_fields = 0usize;
    let mut labels = Vec::new();

    // Anthropic Messages API & OpenAI Chat Completions (`messages[]`)
    if let Some(Value::Array(messages)) = root.get_mut("messages") {
        for msg in messages.iter_mut() {
            let Some(msg_obj) = msg.as_object_mut() else {
                continue;
            };
            let role = msg_obj.get("role").and_then(Value::as_str).unwrap_or("");
            match role {
                "tool" => {
                    if let Some(content) = msg_obj.get_mut("content") {
                        scrub_json_strings_recursive(
                            content,
                            vault_secrets,
                            &["type"],
                            &mut redacted_fields,
                            &mut labels,
                        );
                    }
                }
                "user" => {
                    if let Some(Value::Array(blocks)) = msg_obj.get_mut("content") {
                        for block in blocks.iter_mut() {
                            if block.get("type").and_then(Value::as_str) != Some("tool_result") {
                                continue;
                            }
                            if let Some(content) = block.get_mut("content") {
                                scrub_json_strings_recursive(
                                    content,
                                    vault_secrets,
                                    &["type", "media_type", "cache_control"],
                                    &mut redacted_fields,
                                    &mut labels,
                                );
                            }
                        }
                    }
                }
                "assistant" => {
                    match msg_obj.get_mut("content") {
                        Some(content @ Value::String(_)) => {
                            scrub_json_string_leaf(
                                content,
                                vault_secrets,
                                &mut redacted_fields,
                                &mut labels,
                            );
                        }
                        Some(Value::Array(blocks)) => {
                            for block in blocks.iter_mut() {
                                match block.get("type").and_then(Value::as_str) {
                                    Some("tool_use") => {
                                        if let Some(input) = block.get_mut("input") {
                                            scrub_json_strings_recursive(
                                                input,
                                                vault_secrets,
                                                &[],
                                                &mut redacted_fields,
                                                &mut labels,
                                            );
                                        }
                                    }
                                    Some("text") => {
                                        if let Some(text) = block.get_mut("text") {
                                            scrub_json_string_leaf(
                                                text,
                                                vault_secrets,
                                                &mut redacted_fields,
                                                &mut labels,
                                            );
                                        }
                                    }
                                    // Never alter `thinking` / `redacted_thinking` blocks due to
                                    // cryptographic signature verification upstream.
                                    _ => {}
                                }
                            }
                        }
                        _ => {}
                    }
                    if let Some(Value::Array(calls)) = msg_obj.get_mut("tool_calls") {
                        for call in calls.iter_mut() {
                            if let Some(args) = call.pointer_mut("/function/arguments") {
                                scrub_json_strings_recursive(
                                    args,
                                    vault_secrets,
                                    &[],
                                    &mut redacted_fields,
                                    &mut labels,
                                );
                            }
                            if let Some(args) = call.get_mut("arguments") {
                                scrub_json_strings_recursive(
                                    args,
                                    vault_secrets,
                                    &[],
                                    &mut redacted_fields,
                                    &mut labels,
                                );
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    // OpenAI Responses API (`input[]`)
    if let Some(Value::Array(items)) = root.get_mut("input") {
        for item in items.iter_mut() {
            let Some(item_obj) = item.as_object_mut() else {
                continue;
            };
            let item_type = item_obj.get("type").and_then(Value::as_str).unwrap_or("");
            let role = item_obj.get("role").and_then(Value::as_str).unwrap_or("");
            if item_type == "function_call_output" {
                if let Some(output) = item_obj.get_mut("output") {
                    scrub_json_strings_recursive(
                        output,
                        vault_secrets,
                        &["type"],
                        &mut redacted_fields,
                        &mut labels,
                    );
                }
            } else if item_type == "function_call" {
                if let Some(arguments) = item_obj.get_mut("arguments") {
                    scrub_json_strings_recursive(
                        arguments,
                        vault_secrets,
                        &[],
                        &mut redacted_fields,
                        &mut labels,
                    );
                }
            } else if role == "assistant" {
                match item_obj.get_mut("content") {
                    Some(content @ Value::String(_)) => {
                        scrub_json_string_leaf(
                            content,
                            vault_secrets,
                            &mut redacted_fields,
                            &mut labels,
                        );
                    }
                    Some(Value::Array(parts)) => {
                        for part in parts.iter_mut() {
                            if !matches!(
                                part.get("type").and_then(Value::as_str),
                                Some("text" | "output_text")
                            ) {
                                continue;
                            }
                            if let Some(text) = part.get_mut("text") {
                                scrub_json_string_leaf(
                                    text,
                                    vault_secrets,
                                    &mut redacted_fields,
                                    &mut labels,
                                );
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    // Gemini API (`contents[]`)
    if let Some(Value::Array(contents)) = root.get_mut("contents") {
        for content in contents.iter_mut() {
            let Some(content_obj) = content.as_object_mut() else {
                continue;
            };
            let is_model = content_obj.get("role").and_then(Value::as_str) == Some("model");
            if let Some(Value::Array(parts)) = content_obj.get_mut("parts") {
                for part in parts.iter_mut() {
                    if let Some(resp) = part
                        .get_mut("functionResponse")
                        .and_then(|fr| fr.get_mut("response"))
                    {
                        scrub_json_strings_recursive(
                            resp,
                            vault_secrets,
                            &[],
                            &mut redacted_fields,
                            &mut labels,
                        );
                    }
                    if let Some(args) = part
                        .get_mut("functionCall")
                        .and_then(|fc| fc.get_mut("args"))
                    {
                        scrub_json_strings_recursive(
                            args,
                            vault_secrets,
                            &[],
                            &mut redacted_fields,
                            &mut labels,
                        );
                    }
                    if !is_model
                        || part.get("thought").and_then(Value::as_bool) == Some(true)
                        || part.get("thoughtSignature").is_some()
                    {
                        continue;
                    }
                    if let Some(text) = part.get_mut("text") {
                        scrub_json_string_leaf(
                            text,
                            vault_secrets,
                            &mut redacted_fields,
                            &mut labels,
                        );
                    }
                }
            }
        }
    }

    (redacted_fields, labels)
}

/// Official package registry domain allowlist presets for controlled `pkg_install` egress.
pub fn registry_domains_for_ecosystem(ecosystem: &str) -> Option<&'static [&'static str]> {
    match ecosystem.trim().to_ascii_lowercase().as_str() {
        "npm" | "pnpm" | "yarn" | "bun" | "node" => {
            Some(&["registry.npmjs.org", "registry.yarnpkg.com"])
        }
        "jsr" => Some(&["jsr.io", "npm.jsr.io"]),
        "deno" => Some(&["deno.land", "jsr.io"]),
        "pip" | "uv" | "python" | "poetry" | "pipx" => Some(&["pypi.org", "files.pythonhosted.org"]),
        "cargo" | "rust" => Some(&["crates.io", "static.crates.io", "index.crates.io"]),
        "rustup" => Some(&["static.rust-lang.org"]),
        "go" | "golang" => Some(&["proxy.golang.org", "sum.golang.org", "storage.googleapis.com"]),
        "maven" | "mvn" => Some(&["repo1.maven.org", "repo.maven.apache.org"]),
        "gradle" => Some(&["plugins.gradle.org", "services.gradle.org", "repo1.maven.org", "dl.google.com"]),
        "pub" | "dart" | "flutter" => Some(&["pub.dev", "storage.googleapis.com"]),
        "gem" | "rubygems" | "bundler" | "ruby" => Some(&["rubygems.org"]),
        "composer" | "packagist" | "php" => Some(&["repo.packagist.org", "codeload.github.com"]),
        "nuget" | "dotnet" | "csharp" => Some(&["api.nuget.org"]),
        "hex" | "mix" | "elixir" | "erlang" => Some(&["repo.hex.pm"]),
        "cocoapods" | "pod" => Some(&["cdn.cocoapods.org"]),
        "scarb" | "cairo" => Some(&["scarbs.xyz"]),
        "foundry" | "forge" | "solc" => Some(&["binaries.soliditylang.org", "releases.foundry.paradigm.xyz"]),
        "swift" | "swiftpm" => Some(&["download.swift.org", "github.com"]),
        "brew" | "homebrew" => Some(&["formulae.brew.sh", "ghcr.io"]),
        "tectonic" => Some(&["relay.fullyjustified.net"]),
        "typst" => Some(&["packages.typst.org"]),
        "apt" | "apt-get" => Some(&["archive.ubuntu.com", "security.ubuntu.com", "deb.debian.org"]),
        "apk" | "alpine" => Some(&["dl-cdn.alpinelinux.org"]),
        "hf" | "huggingface" => Some(&["huggingface.co", "cas-bridge.xethub.hf.co", "cdn-lfs.hf.co"]),
        "oci" | "docker" | "podman" | "oras" => Some(&[
            "registry-1.docker.io",
            "ghcr.io",
            "quay.io",
            "mcr.microsoft.com",
            "gcr.io",
            "public.ecr.aws",
        ]),
        _ => None,
    }
}
