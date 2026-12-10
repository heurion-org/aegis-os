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
    ("xoxb-", "DLP:TOKEN_xoxb", 8),
    ("glpat-", "DLP:TOKEN_glpat", 8),
    ("npm_", "DLP:TOKEN_npm", 16),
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
        "eyJ", "sk-", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_", "xox", "glpat", "ya29.",
        "ak_live_", "aop_",
    ]
    .iter()
    .any(|p| tok.starts_with(p));
    let long_mixed_case = tok.len() >= 24
        && tok.bytes().any(|b| b.is_ascii_uppercase())
        && tok.bytes().any(|b| b.is_ascii_lowercase());
    has_digit || has_structured_prefix || long_mixed_case
}

pub(crate) fn find_auth_header_token_span(text: &str) -> Option<(usize, usize, String)> {
    let bytes = text.as_bytes();
    let mut best: Option<(usize, usize, String)> = None;
    let mut consider = |start: usize, end: usize, repl: String| {
        if best.as_ref().is_none_or(|(b_start, ..)| start < *b_start) {
            best = Some((start, end, repl));
        }
    };

    // Case A: Explicit `Authorization` header / JSON field context (`Authorization: Bearer <tok>`,
    // `"authorization": "Bearer <tok>"`, `Authorization: token <tok>`).
    const AUTH_KEY: &[u8] = b"authorization";
    if bytes.len() > AUTH_KEY.len() + 8 {
        let mut idx = 0usize;
        while idx + AUTH_KEY.len() < bytes.len() {
            let boundary_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
            if boundary_ok && bytes[idx..idx + AUTH_KEY.len()].eq_ignore_ascii_case(AUTH_KEY) {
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
                                consider(
                                    idx,
                                    pos + slen + span,
                                    format!("{}[REDACTED_BY_AEGIS_DLP]", &text[idx..pos + slen]),
                                );
                            }
                            break;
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
                idx = auth_end;
            } else {
                idx += 1;
            }
        }
    }

    // Case B: Standalone `Bearer <token>` (case-insensitive prefix, JWTs or high-confidence secrets).
    const BEARER_PREFIX: &[u8] = b"bearer ";
    if bytes.len() > BEARER_PREFIX.len() + 8 {
        let mut idx = 0usize;
        while idx + BEARER_PREFIX.len() < bytes.len() {
            let boundary_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
            if boundary_ok && bytes[idx..idx + BEARER_PREFIX.len()].eq_ignore_ascii_case(BEARER_PREFIX) {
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
                    "sk-", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_", "xox", "glpat",
                    "ya29.", "ak_live_", "aop_",
                ]
                .iter()
                .any(|p| tok.starts_with(p));
                let is_bearer_secret = is_jwt
                    || (is_plausible_bearer_secret(tok, &tail[span..])
                        && (has_alpha_and_digit || has_structured_prefix));
                if is_bearer_secret {
                    let matched_prefix = &text[idx..idx + BEARER_PREFIX.len()];
                    consider(
                        idx,
                        idx + BEARER_PREFIX.len() + span,
                        format!("{matched_prefix}[REDACTED_BY_AEGIS_DLP]"),
                    );
                    break;
                }
                idx += BEARER_PREFIX.len();
            } else {
                idx += 1;
            }
        }
    }

    best
}

pub(crate) fn find_next_dlp_span(text: &str) -> Option<(usize, usize, String, &'static str)> {
    // `(match_start, match_end, replacement, rule_label)`
    let mut best: Option<(usize, usize, String, &'static str)> = None;
    let mut consider = |start: usize, end: usize, repl: String, label: &'static str| {
        if best
            .as_ref()
            .is_none_or(|(b_start, ..)| start < *b_start)
        {
            best = Some((start, end, repl, label));
        }
    };

    // 1. Virtual `$AOS_SECRET_*` placeholders (ignoring doc wildcards like `$AOS_SECRET_*`).
    if let Some((start, end)) = has_bound_secret_placeholder(text) {
        consider(
            start,
            end,
            "[REDACTED_BY_AEGIS_DLP:AOS_SECRET]".to_string(),
            "$AOS_SECRET_* (outbound DLP)",
        );
    }

    // 2. PEM private keys (`-----BEGIN ... PRIVATE KEY ...-----` ... optional `-----END ... PRIVATE KEY ...-----`).
    let mut search_from = 0usize;
    while let Some(rel) = text[search_from..].find("-----BEGIN ") {
        let start = search_from + rel;
        let label_start = start + "-----BEGIN ".len();
        let rest = &text[label_start..];
        if let Some(close_rel) = rest.find("-----").filter(|&p| p <= 96) {
            let label = &rest[..close_rel];
            if !label.chars().any(|c| matches!(c, '\r' | '\n' | '"' | '\\'))
                && label.contains("PRIVATE KEY")
            {
                let min_end = label_start + close_rel + "-----".len();
                let mut full_end = min_end;
                let mut end_search = min_end;
                while let Some(end_rel) = text[end_search..].find("-----END ") {
                    let end_start = end_search + end_rel;
                    let end_label_start = end_start + "-----END ".len();
                    let end_rest = &text[end_label_start..];
                    if let Some(end_close_rel) = end_rest.find("-----").filter(|&p| p <= 96) {
                        let end_label = &end_rest[..end_close_rel];
                        if !end_label
                            .chars()
                            .any(|c| matches!(c, '\r' | '\n' | '"' | '\\'))
                            && end_label.contains("PRIVATE KEY")
                        {
                            full_end = end_label_start + end_close_rel + "-----".len();
                            break;
                        }
                    }
                    end_search = end_label_start;
                }
                consider(
                    start,
                    full_end,
                    "[REDACTED_BY_AEGIS_DLP:PEM_PRIVATE_KEY]".to_string(),
                    "DLP:PEM_PRIVATE_KEY",
                );
                break;
            }
        }
        search_from = label_start;
    }

    // 3. AWS Access Key IDs (`AKIA` + >=12 uppercase/digits).
    let mut akia_from = 0usize;
    while let Some(rel) = text[akia_from..].find("AKIA") {
        let start = akia_from + rel;
        let tail = &text[start + 4..];
        let mut ext = 0usize;
        let mut count = 0usize;
        for (i, ch) in tail.char_indices() {
            if ch.is_ascii_uppercase() || ch.is_ascii_digit() {
                ext = i + ch.len_utf8();
                count += 1;
            } else {
                break;
            }
        }
        if count >= 12 {
            consider(
                start,
                start + 4 + ext,
                "[REDACTED_BY_AEGIS_DLP]".to_string(),
                "DLP:AWS_ACCESS_KEY",
            );
            break;
        }
        akia_from = start + 4;
    }

    // 4. Known provider token prefixes.
    for &(prefix, label, min_len) in DLP_TOKEN_PREFIXES {
        let mut from = 0usize;
        while let Some(rel) = text[from..].find(prefix) {
            let start = from + rel;
            let tail = &text[start + prefix.len()..];
            let span = dlp_token_span_bytes(tail, false);
            if tail[..span].chars().count() >= min_len {
                consider(
                    start,
                    start + prefix.len() + span,
                    "[REDACTED_BY_AEGIS_DLP]".to_string(),
                    label,
                );
                break;
            }
            from = start + prefix.len();
        }
    }

    // 5. HTTP `Authorization: Bearer <token>` / `Authorization: token <token>` / standalone JWT `Bearer eyJ...`.
    if let Some((start, end, repl)) = find_auth_header_token_span(text) {
        consider(start, end, repl, "DLP:AUTH_HEADER_TOKEN");
    }

    // 6. URL / DSN embedded userinfo secrets (`https://user:secret@host`, `postgres://user:pass@host`, `redis://:pass@host`).
    let mut dsn_from = 0usize;
    while let Some(rel) = text[dsn_from..].find("://") {
        let sep = dsn_from + rel;
        let before = &text.as_bytes()[..sep];
        let mut scheme_start = sep;
        while scheme_start > 0 && sep - scheme_start < 32 {
            let b = before[scheme_start - 1];
            if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'-') {
                scheme_start -= 1;
            } else {
                break;
            }
        }
        let scheme_len = sep - scheme_start;
        let valid_scheme = scheme_len >= 2
            && before[scheme_start].is_ascii_alphabetic()
            && (scheme_start == 0 || !before[scheme_start - 1].is_ascii_alphanumeric());
        let after_scheme = sep + 3;
        if valid_scheme {
            let tail = &text[after_scheme..];
            let authority_end = tail
                .find(|c: char| {
                    matches!(c, '/' | '?' | '#' | '\'' | '"' | '<' | '>' | ')') || c.is_whitespace()
                })
                .unwrap_or(tail.len());
            let authority = &tail[..authority_end];
            if let Some(at_pos) = authority.rfind('@') {
                let userinfo = &authority[..at_pos];
                if let Some((_user, secret)) = userinfo.split_once(':') {
                    let is_placeholder = secret.starts_with('<')
                        || secret.starts_with('{')
                        || secret.contains('*')
                        || secret.contains("...")
                        || secret.eq_ignore_ascii_case("REDACTED")
                        || secret.eq_ignore_ascii_case("EXAMPLE");
                    if secret.len() >= 6 && !is_placeholder {
                        consider(
                            after_scheme,
                            after_scheme + at_pos + 1,
                            "[REDACTED_BY_AEGIS_DLP]@".to_string(),
                            "DLP:URL_USERINFO_SECRET",
                        );
                        break;
                    }
                }
            }
        }
        dsn_from = after_scheme;
    }

    best
}

/// Inspects a payload for secret/key signatures without requiring vault state.
/// Shared by outbound Egress DLP, MCP Gateway tool sanitization, and pre-publish PR gates.
pub fn detect_dlp_patterns(text: &str) -> Vec<&'static str> {
    if text.is_empty() {
        return Vec::new();
    }
    let mut hits = Vec::new();
    let mut rest = text;
    while let Some((_start, end, _repl, label)) = find_next_dlp_span(rest) {
        if !hits.contains(&label) {
            hits.push(label);
        }
        if end == 0 || end >= rest.len() {
            break;
        }
        rest = &rest[end..];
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
    let mut rest = text;
    while let Some((start, end, repl, label)) = find_next_dlp_span(rest) {
        out.push_str(&rest[..start]);
        out.push_str(&repl);
        if !hits.contains(&label) {
            hits.push(label);
        }
        if end == 0 || end >= rest.len() {
            rest = "";
            break;
        }
        rest = &rest[end..];
    }
    out.push_str(rest);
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

fn scrub_json_strings_recursive(
    val: &mut serde_json::Value,
    vault_secrets: &[(&str, &str)],
    skip_keys: &[&str],
    redacted_fields: &mut usize,
    labels: &mut Vec<String>,
) {
    match val {
        serde_json::Value::String(_) => {
            scrub_json_string_leaf(val, vault_secrets, redacted_fields, labels);
        }
        serde_json::Value::Array(items) => {
            for item in items.iter_mut() {
                scrub_json_strings_recursive(item, vault_secrets, skip_keys, redacted_fields, labels);
            }
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if skip_keys.contains(&k.as_str()) {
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
