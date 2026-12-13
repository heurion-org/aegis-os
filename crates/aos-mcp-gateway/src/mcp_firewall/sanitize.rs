use super::*;

/// Returns `true` when an env/header key name or value matches a credential/secret pattern.
pub fn is_sensitive_kv(key: &str, val: &str) -> bool {
    let key_upper = key.to_ascii_uppercase();
    const KEY_MARKERS: &[&str] = &[
        "TOKEN",
        "SECRET",
        "KEY",
        "PASSWORD",
        "PASSWD",
        "AUTH",
        "CREDENTIAL",
        "COOKIE",
        "DATABASE_URL",
        "DSN",
        "WEBHOOK",
        "PRIVATE",
    ];
    if KEY_MARKERS.iter().any(|m| key_upper.contains(m)) {
        return true;
    }

    let trimmed = val.trim();
    let val_lower = trimmed.to_ascii_lowercase();
    if trimmed.starts_with("sk-")
        || trimmed.starts_with("ghp_")
        || trimmed.starts_with("github_pat_")
        || trimmed.starts_with("xoxb-")
        || trimmed.starts_with("xoxp-")
        || trimmed.starts_with("AKIA")
        || val_lower.starts_with("bearer ")
    {
        return true;
    }
    if let Some((_, after_scheme)) = trimmed.split_once("://") {
        let authority = after_scheme.split('/').next().unwrap_or("");
        if let Some((userinfo, _host)) = authority.split_once('@') {
            if userinfo.contains(':') {
                return true;
            }
        }
    }
    false
}

/// Canonical JSON serialization with lexicographically sorted object keys for deterministic hashing.
pub fn canonical_json_bytes(val: &Value) -> Vec<u8> {
    fn normalize(v: &Value) -> Value {
        match v {
            Value::Array(arr) => Value::Array(arr.iter().map(normalize).collect()),
            Value::Object(map) => {
                let mut sorted = BTreeMap::new();
                for (k, inner) in map {
                    sorted.insert(k.clone(), normalize(inner));
                }
                let mut out = Map::new();
                for (k, inner) in sorted {
                    out.insert(k, inner);
                }
                Value::Object(out)
            }
            other => other.clone(),
        }
    }
    serde_json::to_vec(&normalize(val)).unwrap_or_else(|_| b"{}".to_vec())
}

pub fn compute_outbox_payload_sha256(server_id: &str, tool_name: &str, args: &Value) -> String {
    let mut hasher = Sha256::new();
    hasher.update(server_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(tool_name.as_bytes());
    hasher.update(b"\0");
    hasher.update(canonical_json_bytes(args));
    hex::encode(hasher.finalize())
}

pub(super) fn mask_high_risk_secrets_in_text(text: &str) -> (String, usize) {
    let (mut out, mut hits) = redact_dlp_secrets(text);
    if out.contains("-----BEGIN ") && out.contains("PRIVATE KEY-----") {
        let mut scrubbed = String::with_capacity(out.len());
        let mut rest = out.as_str();
        while let Some(start) = rest.find("-----BEGIN ") {
            if let Some(begin_end_rel) = rest[start..].find("PRIVATE KEY-----") {
                let block_search = &rest[start + begin_end_rel..];
                if let Some(end_rel) = block_search.find("-----END ") {
                    if let Some(final_rel) = block_search[end_rel + 9..].find("-----") {
                        scrubbed.push_str(&rest[..start]);
                        scrubbed.push_str("[REDACTED_PRIVATE_KEY]");
                        rest = &rest[start + begin_end_rel + end_rel + 9 + final_rel + 5..];
                        hits.push("PEM Private Key");
                        continue;
                    }
                }
            }
            scrubbed.push_str(&rest[..start + 11]);
            rest = &rest[start + 11..];
        }
        scrubbed.push_str(rest);
        out = scrubbed;
    }
    (out, hits.len())
}

pub fn mask_secrets_for_preview(val: &Value) -> Value {
    match val {
        Value::String(s) => Value::String(mask_high_risk_secrets_in_text(s).0),
        Value::Array(arr) => Value::Array(arr.iter().map(mask_secrets_for_preview).collect()),
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                out.insert(k.clone(), mask_secrets_for_preview(v));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

pub fn sanitize_server_id(raw: &str) -> String {
    let clean: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = clean.trim_matches('-');
    if trimmed.is_empty() {
        format!("mcp-{}", &Uuid::new_v4().simple().to_string()[..6])
    } else {
        trimmed.to_string()
    }
}

fn find_html_tag_end(s: &str, open_pos: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = open_pos + 1;
    let mut in_quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if b == q {
                in_quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            in_quote = Some(b);
        } else if b == b'>' {
            return Some(i + 1);
        }
        i += 1;
    }
    None
}

fn tag_matches_name_at(lower_bytes: &[u8], pos: usize, tag_name: &str, is_close: bool) -> bool {
    let prefix = if is_close { "</" } else { "<" };
    if !lower_bytes[pos..].starts_with(prefix.as_bytes()) {
        return false;
    }
    let name_start = pos + prefix.len();
    let name_end = name_start + tag_name.len();
    if name_end > lower_bytes.len() || &lower_bytes[name_start..name_end] != tag_name.as_bytes() {
        return false;
    }
    matches!(
        lower_bytes.get(name_end).copied(),
        Some(b'>' | b'/' | b' ' | b'\t' | b'\n' | b'\r' | b'\x0c')
    )
}

fn find_matching_closing_html_tag_lower(
    s: &str,
    lower: &str,
    after_open: usize,
    tag_name: &str,
) -> Option<usize> {
    let lower_bytes = lower.as_bytes();
    let mut depth = 1usize;
    let mut i = after_open;
    while i < lower_bytes.len() {
        let Some(rel) = lower[i..].find('<') else {
            break;
        };
        let lt = i + rel;
        if lower[lt..].starts_with("<!--") {
            if let Some(c_rel) = lower[lt + 4..].find("-->") {
                i = lt + 4 + c_rel + 3;
                continue;
            }
            return Some(lower.len());
        }
        if tag_matches_name_at(lower_bytes, lt, tag_name, true) {
            if let Some(end) = find_html_tag_end(s, lt) {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(end);
                }
                i = end;
                continue;
            }
        } else if tag_matches_name_at(lower_bytes, lt, tag_name, false) {
            if let Some(end) = find_html_tag_end(s, lt) {
                let raw_tag = &s[lt..end];
                if !raw_tag.trim_end().ends_with("/>") {
                    depth += 1;
                }
                i = end;
                continue;
            }
        }
        i = lt + 1;
    }
    None
}

fn is_html_void_element(tag_name: &str) -> bool {
    matches!(
        tag_name,
        "area"
            | "base"
            | "br"
            | "col"
            | "embed"
            | "hr"
            | "img"
            | "input"
            | "link"
            | "meta"
            | "param"
            | "source"
            | "track"
            | "wbr"
    )
}

fn has_html_hidden_attribute(tag_raw: &str, tag_name_len: usize) -> bool {
    let inner = tag_raw
        .get(1 + tag_name_len..tag_raw.len().saturating_sub(1))
        .unwrap_or("")
        .trim_end_matches('/');
    let bytes = inner.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let name_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'=' {
            i += 1;
        }
        let attr_name = &inner[name_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let q = bytes[i];
                i += 1;
                while i < bytes.len() && bytes[i] != q {
                    i += 1;
                }
                if i < bytes.len() {
                    i += 1;
                }
            } else {
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
            }
        }
        if attr_name.eq_ignore_ascii_case("hidden") {
            return true;
        }
    }
    false
}

fn decode_html_entities_for_style(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            if bytes.get(i + 1) == Some(&b'#') {
                let is_hex = matches!(bytes.get(i + 2), Some(b'x' | b'X'));
                let digit_start = if is_hex { i + 3 } else { i + 2 };
                let mut digit_end = digit_start;
                while digit_end < bytes.len() && digit_end - digit_start < 8 {
                    let b = bytes[digit_end];
                    let valid = if is_hex {
                        b.is_ascii_hexdigit()
                    } else {
                        b.is_ascii_digit()
                    };
                    if !valid {
                        break;
                    }
                    digit_end += 1;
                }
                if digit_end > digit_start {
                    let digits = &raw[digit_start..digit_end];
                    let radix = if is_hex { 16 } else { 10 };
                    if let Ok(code) = u32::from_str_radix(digits, radix) {
                        if code != 0 {
                            if let Some(ch) = char::from_u32(code) {
                                out.push(ch);
                                i = if bytes.get(digit_end) == Some(&b';') {
                                    digit_end + 1
                                } else {
                                    digit_end
                                };
                                continue;
                            }
                        }
                    }
                }
            } else if let Some(semi_rel) = raw[i + 1..].find(';').filter(|&r| r <= 12) {
                let name = &raw[i + 1..i + 1 + semi_rel];
                let decoded = match name.to_ascii_lowercase().as_str() {
                    "colon" => Some(':'),
                    "semi" => Some(';'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    "tab" | "newline" | "nbsp" => Some(' '),
                    "amp" => Some('&'),
                    _ => None,
                };
                if let Some(ch) = decoded {
                    out.push(ch);
                    i = i + 1 + semi_rel + 1;
                    continue;
                }
            }
        }
        let ch = raw[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn normalize_tag_style_compact(tag_raw: &str) -> String {
    let decoded = decode_html_entities_for_style(tag_raw).to_ascii_lowercase();
    let mut no_css_comments = String::with_capacity(decoded.len());
    let mut rest = decoded.as_str();
    while let Some(c_start) = rest.find("/*") {
        no_css_comments.push_str(&rest[..c_start]);
        if let Some(c_end) = rest[c_start + 2..].find("*/") {
            rest = &rest[c_start + 2 + c_end + 2..];
        } else {
            rest = "";
            break;
        }
    }
    no_css_comments.push_str(rest);
    no_css_comments
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect()
}

fn has_zero_css_prop(compact: &str, prop: &str) -> bool {
    let mut rest = compact;
    while let Some(pos) = rest.find(prop) {
        let after = &rest[pos + prop.len()..];
        let num_len = after
            .bytes()
            .take_while(|b| b.is_ascii_digit() || *b == b'.')
            .count();
        if num_len > 0 {
            let num_str = &after[..num_len];
            if num_str.bytes().any(|b| b.is_ascii_digit())
                && num_str.parse::<f64>().is_ok_and(|v| v == 0.0)
            {
                return true;
            }
        }
        rest = &rest[pos + prop.len()..];
    }
    false
}

fn strip_hidden_html_blocks_pass(current: &str) -> (String, usize) {
    let lower = current.to_ascii_lowercase();
    let bytes = current.as_bytes();
    let lower_bytes = lower.as_bytes();
    let mut out = String::with_capacity(current.len());
    let mut idx = 0usize;
    let mut signals = 0usize;

    while idx < bytes.len() {
        if bytes[idx] != b'<' {
            let next_lt = bytes[idx..]
                .iter()
                .position(|&b| b == b'<')
                .map(|rel| idx + rel)
                .unwrap_or(bytes.len());
            out.push_str(&current[idx..next_lt]);
            idx = next_lt;
            continue;
        }

        // 1. Strip `<!-- ... -->` comments (unclosed comments truncate to EOF).
        if lower_bytes[idx..].starts_with(b"<!--") {
            signals += 1;
            let search_from = idx + 4;
            idx = lower[search_from..]
                .find("-->")
                .map(|r| search_from + r + 3)
                .unwrap_or(bytes.len());
            continue;
        }

        if let Some(tag_end) = find_html_tag_end(current, idx) {
            let tag_raw = &current[idx..tag_end];
            let tag_name: String = lower[idx + 1..tag_end]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == ':')
                .collect();

            // 2. Strip `<script>`, `<style>`, `<template>`, and `<noscript>` blocks (truncate to EOF if unclosed).
            if matches!(
                tag_name.as_str(),
                "script" | "style" | "template" | "noscript"
            ) && tag_matches_name_at(lower_bytes, idx, &tag_name, false)
            {
                signals += 1;
                if tag_raw.trim_end().ends_with("/>") {
                    idx = tag_end;
                } else {
                    idx = find_matching_closing_html_tag_lower(current, &lower, tag_end, &tag_name)
                        .unwrap_or(bytes.len());
                }
                continue;
            }

            // 3. Strip HTML tags carrying `hidden`, hidden inline CSS styles, or 1x1 / 0x0 tracking <img> pixels.
            let tag_compact = normalize_tag_style_compact(tag_raw);
            let is_hidden_attr =
                !tag_name.is_empty() && has_html_hidden_attribute(tag_raw, tag_name.len());
            let is_hidden_style = tag_compact.contains("display:none")
                || tag_compact.contains("visibility:hidden")
                || has_zero_css_prop(&tag_compact, "opacity:")
                || has_zero_css_prop(&tag_compact, "font-size:")
                || has_zero_css_prop(&tag_compact, "fontsize:");
            let is_tracking_pixel = tag_name == "img"
                && (tag_compact.contains("width=\"1\"")
                    || tag_compact.contains("width='1'")
                    || tag_compact.contains("width=1")
                    || tag_compact.contains("height=\"1\"")
                    || tag_compact.contains("height='1'")
                    || tag_compact.contains("width=\"0\"")
                    || tag_compact.contains("height=\"0\""));

            if is_hidden_attr || is_hidden_style {
                signals += 1;
                let is_self_closing_or_void =
                    tag_raw.trim_end().ends_with("/>") || is_html_void_element(&tag_name);
                if !is_self_closing_or_void && !tag_name.is_empty() {
                    idx = find_matching_closing_html_tag_lower(current, &lower, tag_end, &tag_name)
                        .unwrap_or(bytes.len());
                } else {
                    idx = tag_end;
                }
                continue;
            }
            if is_tracking_pixel {
                signals += 1;
                idx = tag_end;
                continue;
            }
        } else {
            // Unclosed `<script` / `<style` / `<template` / `<noscript` or hidden tag without closing `>`
            let tag_name: String = lower[idx + 1..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == ':')
                .collect();
            if matches!(
                tag_name.as_str(),
                "script" | "style" | "template" | "noscript"
            ) {
                signals += 1;
                idx = bytes.len();
                continue;
            }
        }

        out.push('<');
        idx += 1;
    }

    (out, signals)
}

pub(super) fn strip_hidden_html_blocks(input: &str) -> (String, usize) {
    if !input.contains('<') {
        return (input.to_string(), 0);
    }
    const MAX_SANITIZE_PASSES: usize = 32;
    let mut current = input.to_string();
    let mut total_signals = 0usize;
    for _ in 0..MAX_SANITIZE_PASSES {
        let (next, signals) = strip_hidden_html_blocks_pass(&current);
        total_signals += signals;
        if signals == 0 || next == current {
            current = next;
            break;
        }
        current = next;
    }
    (current, total_signals)
}

pub(super) fn is_zero_width_or_bidi_char(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0000}'..='\u{E007F}'
            | '\u{E0100}'..='\u{E01EF}'
    )
}

/// Sanitizes untrusted inbound MCP text against hidden HTML/CSS injections, tracking pixels,
/// zero-width / bidirectional override characters, and leaked raw secrets.
pub fn sanitize_inbound_mcp_text(text: &str) -> (String, usize) {
    let mut zw_count = 0usize;
    let mut zw_cleaned = String::with_capacity(text.len());
    for ch in text.chars() {
        if is_zero_width_or_bidi_char(ch) {
            zw_count += 1;
        } else {
            zw_cleaned.push(ch);
        }
    }
    let (html_cleaned, html_signals) = strip_hidden_html_blocks(&zw_cleaned);
    let (secret_scrubbed, secret_hits) = mask_high_risk_secrets_in_text(&html_cleaned);
    (secret_scrubbed, zw_count + html_signals + secret_hits)
}

pub(super) fn apply_inbound_dlp(
    val: &mut Value,
    dlp_mode: PseudonymMode,
    pseudonym_table: &PseudonymSessionTable,
) -> (u64, bool) {
    match dlp_mode {
        PseudonymMode::Off => (0, false),
        PseudonymMode::Pseudonymize => (pseudonym_table.pseudonymize_json_value(val, &[]), false),
        PseudonymMode::Block => {
            let probe_table = PseudonymSessionTable::new();
            let mut probe_val = val.clone();
            let hits = probe_table.pseudonymize_json_value(&mut probe_val, &[]);
            (hits, hits > 0)
        }
    }
}

pub fn sanitize_inbound_mcp_value(val: &mut Value, strip_injection: bool) -> usize {
    sanitize_inbound_mcp_value_at(val, strip_injection, 0, false)
}

pub(super) fn sanitize_inbound_mcp_value_at(
    val: &mut Value,
    strip_injection: bool,
    depth: usize,
    in_content_item: bool,
) -> usize {
    let mut signals = 0usize;
    match val {
        Value::String(s) => {
            if strip_injection {
                let (clean, count) = sanitize_inbound_mcp_text(s);
                if clean != *s {
                    *s = clean;
                }
                signals += count;
            } else {
                let (clean, count) = mask_high_risk_secrets_in_text(s);
                if clean != *s {
                    *s = clean;
                }
                signals += count;
            }
        }
        Value::Array(arr) => {
            for item in arr {
                signals +=
                    sanitize_inbound_mcp_value_at(item, strip_injection, depth + 1, in_content_item);
            }
        }
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                let skip = (depth == 0 && matches!(k.as_str(), "jsonrpc" | "id" | "method"))
                    || (in_content_item && matches!(k.as_str(), "type" | "mimeType" | "role"));
                if skip {
                    continue;
                }
                let child_is_content_items = (depth <= 1
                    && matches!(k.as_str(), "content" | "contents" | "messages")
                    && v.is_array())
                    || (in_content_item && k == "content");
                signals += sanitize_inbound_mcp_value_at(
                    v,
                    strip_injection,
                    depth + 1,
                    child_is_content_items,
                );
            }
        }
        _ => {}
    }
    signals
}

pub(super) fn split_identifier_tokens(name: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let chars: Vec<char> = name.chars().collect();
    for (i, &ch) in chars.iter().enumerate() {
        if !ch.is_ascii_alphanumeric() {
            if !cur.is_empty() {
                tokens.push(cur.to_ascii_lowercase());
                cur.clear();
            }
            continue;
        }
        if !cur.is_empty()
            && ch.is_ascii_uppercase()
            && chars
                .get(i.saturating_sub(1))
                .is_some_and(|prev| prev.is_ascii_lowercase() || prev.is_ascii_digit())
        {
            tokens.push(cur.to_ascii_lowercase());
            cur.clear();
        }
        cur.push(ch);
    }
    if !cur.is_empty() {
        tokens.push(cur.to_ascii_lowercase());
    }
    tokens
}

fn strip_sql_comments_and_literals_mode(sql: &str, allow_backslash_escapes: bool) -> String {
    let mut out = String::with_capacity(sql.len());
    let chars: Vec<char> = sql.chars().collect();
    let mut i = 0usize;
    let mut cond_comment_depth = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        // Line comment `-- ...`
        if ch == '-' && chars.get(i + 1) == Some(&'-') {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            out.push(' ');
            continue;
        }
        // MySQL executable conditional comment `/*!...*/` -> preserve interior SQL tokens.
        if ch == '/' && chars.get(i + 1) == Some(&'*') && chars.get(i + 2) == Some(&'!') {
            i += 3;
            while i < chars.len() && chars[i].is_ascii_digit() {
                i += 1;
            }
            cond_comment_depth += 1;
            out.push(' ');
            continue;
        }
        // Closing `*/` of an active MySQL conditional comment.
        if cond_comment_depth > 0 && ch == '*' && chars.get(i + 1) == Some(&'/') {
            cond_comment_depth -= 1;
            i += 2;
            out.push(' ');
            continue;
        }
        // Block comment `/* ... */`
        if ch == '/' && chars.get(i + 1) == Some(&'*') {
            i += 2;
            while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                i += 1;
            }
            i = (i + 2).min(chars.len());
            out.push(' ');
            continue;
        }
        // Single-quoted string literal `'...'`
        // Evaluates either standard SQL (`''` only) or backslash-escape mode (`\'` and `''`).
        if ch == '\'' {
            i += 1;
            while i < chars.len() {
                if allow_backslash_escapes && chars[i] == '\\' && i + 1 < chars.len() {
                    i += 2;
                    continue;
                }
                if chars[i] == '\'' {
                    if chars.get(i + 1) == Some(&'\'') {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            out.push(' ');
            continue;
        }
        // Double-quoted identifier / string literal `"..."` (`""` and optional `\"`).
        if ch == '"' {
            i += 1;
            while i < chars.len() {
                if allow_backslash_escapes && chars[i] == '\\' && i + 1 < chars.len() {
                    i += 2;
                    continue;
                }
                if chars[i] == '"' {
                    if chars.get(i + 1) == Some(&'"') {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            out.push(' ');
            continue;
        }
        // Backtick-quoted identifier `` `...` `` (`` `` `` escape).
        if ch == '`' {
            i += 1;
            while i < chars.len() {
                if chars[i] == '`' {
                    if chars.get(i + 1) == Some(&'`') {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            out.push(' ');
            continue;
        }
        // Bracketed identifier `[...]` (`]]` escape).
        if ch == '[' {
            i += 1;
            while i < chars.len() {
                if chars[i] == ']' {
                    if chars.get(i + 1) == Some(&']') {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            out.push(' ');
            continue;
        }
        // PostgreSQL dollar-quoted string `$tag$...$tag$` (`tag` matching `[A-Za-z0-9_]*`).
        if ch == '$' {
            let mut tag_end = i + 1;
            while tag_end < chars.len()
                && (chars[tag_end].is_ascii_alphanumeric() || chars[tag_end] == '_')
            {
                tag_end += 1;
            }
            if chars.get(tag_end) == Some(&'$') {
                let delim = &chars[i..=tag_end];
                let dlen = delim.len();
                let mut scan = tag_end + 1;
                let mut closed = false;
                while scan + dlen <= chars.len() {
                    if &chars[scan..scan + dlen] == delim {
                        scan += dlen;
                        closed = true;
                        break;
                    }
                    scan += 1;
                }
                i = if closed { scan } else { chars.len() };
                out.push(' ');
                continue;
            }
        }
        out.push(ch);
        i += 1;
    }
    out
}

pub(super) fn sql_word_tokens(stmt: &str) -> Vec<String> {
    stmt.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|t| !t.is_empty())
        .map(|t| t.to_ascii_uppercase())
        .collect()
}

pub(super) fn is_sql_statement_starter(word: &str) -> bool {
    matches!(
        word,
        "SELECT"
            | "WITH"
            | "EXPLAIN"
            | "SHOW"
            | "DESCRIBE"
            | "DESC"
            | "PRAGMA"
            | "VALUES"
            | "INSERT"
            | "UPDATE"
            | "REPLACE"
            | "CREATE"
            | "MERGE"
            | "UPSERT"
            | "CALL"
            | "EXEC"
            | "EXECUTE"
            | "COPY"
            | "ATTACH"
            | "DO"
            | "PERFORM"
            | "DROP"
            | "TRUNCATE"
            | "ALTER"
            | "DELETE"
            | "GRANT"
            | "REVOKE"
            | "VACUUM"
            | "DETACH"
            | "BEGIN"
            | "COMMIT"
            | "ROLLBACK"
            | "SAVEPOINT"
            | "SET"
            | "RENAME"
            | "LOAD"
            | "LOCK"
            | "IMPORT"
            | "EXPORT"
            | "REINDEX"
    )
}

fn risk_class_rank(class: McpToolRiskClass) -> u8 {
    match class {
        McpToolRiskClass::ReadOnly => 0,
        McpToolRiskClass::StagedWrite => 1,
        McpToolRiskClass::Destructive => 2,
        McpToolRiskClass::Forbidden => 3,
    }
}

fn max_risk_class(a: McpToolRiskClass, b: McpToolRiskClass) -> McpToolRiskClass {
    if risk_class_rank(a) >= risk_class_rank(b) {
        a
    } else {
        b
    }
}

fn classify_cleaned_sql(cleaned: &str) -> Option<McpToolRiskClass> {
    let stmts: Vec<(&str, Vec<String>)> = cleaned
        .split(';')
        .map(|s| (s, sql_word_tokens(s)))
        .filter(|(_, toks)| !toks.is_empty())
        .collect();
    if stmts.is_empty() {
        return None;
    }
    // Non-SQL prose in a single `query` parameter (e.g. search queries) must not trigger SQL rules.
    let any_sql_starter = stmts
        .iter()
        .any(|(_, toks)| is_sql_statement_starter(toks[0].as_str()));
    if !any_sql_starter {
        return None;
    }

    let mut seen_read = false;
    let mut seen_write = false;
    for (raw_stmt, tokens) in &stmts {
        for word in tokens {
            if matches!(
                word.as_str(),
                "DROP" | "TRUNCATE" | "ALTER" | "DELETE" | "GRANT" | "REVOKE" | "VACUUM" | "DETACH"
            ) {
                return Some(McpToolRiskClass::Destructive);
            }
            if matches!(
                word.as_str(),
                "INSERT"
                    | "UPDATE"
                    | "REPLACE"
                    | "CREATE"
                    | "MERGE"
                    | "UPSERT"
                    | "CALL"
                    | "EXEC"
                    | "EXECUTE"
                    | "COPY"
                    | "ATTACH"
                    | "DO"
                    | "PERFORM"
                    | "INTO"
            ) {
                seen_write = true;
            }
        }
        let first_word = tokens[0].as_str();
        if first_word == "PRAGMA" {
            if tokens.iter().any(|w| w == "WRITABLE_SCHEMA") {
                return Some(McpToolRiskClass::Destructive);
            }
            if raw_stmt.contains('=')
                || raw_stmt.contains('(')
                || tokens.get(1).is_some_and(|w| {
                    matches!(
                        w.as_str(),
                        "OPTIMIZE"
                            | "WAL_CHECKPOINT"
                            | "INCREMENTAL_VACUUM"
                            | "SHRINK_MEMORY"
                            | "REKEY"
                            | "KEY"
                    )
                })
            {
                seen_write = true;
            } else {
                seen_read = true;
            }
        } else if matches!(
            first_word,
            "SELECT" | "WITH" | "EXPLAIN" | "SHOW" | "DESCRIBE" | "DESC" | "VALUES"
        ) {
            seen_read = true;
        } else {
            seen_write = true;
        }
    }
    if seen_write {
        Some(McpToolRiskClass::StagedWrite)
    } else if seen_read {
        Some(McpToolRiskClass::ReadOnly)
    } else {
        None
    }
}

pub(super) fn classify_sql_text(sql: &str) -> Option<McpToolRiskClass> {
    let std_class = classify_cleaned_sql(&strip_sql_comments_and_literals_mode(sql, false));
    let bs_class = classify_cleaned_sql(&strip_sql_comments_and_literals_mode(sql, true));
    match (std_class, bs_class) {
        (Some(a), Some(b)) => Some(max_risk_class(a, b)),
        (Some(a), None) | (None, Some(a)) => Some(a),
        (None, None) => None,
    }
}

/// Deterministic zero-config tool risk classification.
/// Priority:
/// 1. Explicit `policy.tool_overrides`
/// 2. Tool-name heuristics computed up front (`DESTRUCTIVE_TOKENS`, write/read/SQL-read tokens)
/// 3. SQL inspection on `sql` / `query` / `statement` argument keys (escalations always apply; SQL
///    `ReadOnly` only returns `ReadOnly` when annotations & tool name are non-destructive and tool
///    name is a SQL/DB read/query tool or has trusted `readOnlyHint: true`)
/// 4. Trusted upstream MCP `annotations` (`destructiveHint`, `readOnlyHint=false`; `readOnlyHint=true`
///    only respected when `policy.trust_level == McpTrustLevel::TrustedInternal`)
/// 5. Token heuristics on `tool_name`
/// 6. Fail-Closed default (`McpToolRiskClass::StagedWrite`)
pub fn classify_mcp_tool(
    policy: &McpServerPolicy,
    tool_name: &str,
    cached_annotations: Option<&CachedToolAnnotations>,
    arguments: &Value,
) -> McpToolRiskClass {
    if let Some(&overridden) = policy.tool_overrides.get(tool_name) {
        return overridden;
    }

    let tokens = split_identifier_tokens(tool_name);
    const DESTRUCTIVE_TOKENS: &[&str] = &[
        "delete", "remove", "drop", "destroy", "purge", "trash", "revoke", "wipe", "truncate",
        "erase", "nuke",
    ];
    let name_is_destructive = tokens
        .iter()
        .any(|t| DESTRUCTIVE_TOKENS.contains(&t.as_str()));

    const WRITE_TOKENS: &[&str] = &[
        "send", "reply", "post", "create", "update", "edit", "patch", "modify", "write", "put",
        "merge", "close", "approve", "transfer", "pay", "refund", "deploy", "trigger", "comment",
        "archive", "insert", "upsert", "append", "publish", "invite", "assign", "label", "add",
        "set", "run", "exec", "execute", "call",
    ];
    let name_is_write = tokens.iter().any(|t| WRITE_TOKENS.contains(&t.as_str()));

    const READ_TOKENS: &[&str] = &[
        "get", "list", "search", "read", "fetch", "find", "inspect", "describe", "show", "count",
        "status", "whoami", "ping", "schema", "tables", "query", "lookup", "check", "view", "head",
        "tail", "diff",
    ];
    let name_is_read = tokens.iter().any(|t| READ_TOKENS.contains(&t.as_str()));

    let is_sql_read_tool = !name_is_destructive
        && !name_is_write
        && tokens.iter().any(|t| {
            matches!(
                t.as_str(),
                "query"
                    | "select"
                    | "explain"
                    | "describe"
                    | "show"
                    | "schema"
                    | "tables"
                    | "sql"
                    | "sqlite"
                    | "postgres"
                    | "mysql"
                    | "duckdb"
                    | "bigquery"
            )
        });

    let trusted_ro_hint = policy.trust_level == McpTrustLevel::TrustedInternal
        && cached_annotations.is_some_and(|a| a.read_only_hint == Some(true));
    let explicit_non_readonly = cached_annotations
        .is_some_and(|a| a.destructive_hint == Some(true) || a.read_only_hint == Some(false));

    if let Some(obj) = arguments.as_object() {
        let mut highest_sql: Option<McpToolRiskClass> = None;
        for key in [
            "sql",
            "sql_query",
            "query",
            "statement",
            "command",
            "cmd",
            "script",
            "q",
        ] {
            if let Some(raw_sql) = obj.get(key).and_then(|v| v.as_str()) {
                if let Some(sql_class) = classify_sql_text(raw_sql) {
                    highest_sql = Some(match highest_sql {
                        Some(prev) => max_risk_class(prev, sql_class),
                        None => sql_class,
                    });
                }
            }
        }
        if let Some(sql_class) = highest_sql {
            if sql_class != McpToolRiskClass::ReadOnly {
                return if name_is_destructive {
                    max_risk_class(sql_class, McpToolRiskClass::Destructive)
                } else {
                    sql_class
                };
            }
            if !explicit_non_readonly
                && !name_is_destructive
                && (is_sql_read_tool || trusted_ro_hint)
            {
                return McpToolRiskClass::ReadOnly;
            }
        }
    }

    if cached_annotations.is_some_and(|a| a.destructive_hint == Some(true)) || name_is_destructive
    {
        return McpToolRiskClass::Destructive;
    }
    if cached_annotations.is_some_and(|a| a.read_only_hint == Some(false)) {
        return McpToolRiskClass::StagedWrite;
    }
    if trusted_ro_hint {
        return McpToolRiskClass::ReadOnly;
    }

    if name_is_write {
        return McpToolRiskClass::StagedWrite;
    }

    if name_is_read {
        return McpToolRiskClass::ReadOnly;
    }

    // Fail-Closed default for unknown tools without trusted readOnlyHint.
    McpToolRiskClass::StagedWrite
}

pub(super) fn summarize_args_for_taint(args: &Value) -> String {
    let masked = mask_secrets_for_preview(args);
    let compact = serde_json::to_string(&masked).unwrap_or_else(|_| "{}".to_string());
    if compact.len() > 140 {
        let mut cut = 140;
        while cut > 0 && !compact.is_char_boundary(cut) {
            cut -= 1;
        }
        format!("{}...", &compact[..cut])
    } else {
        compact
    }
}
