use super::egress::strip_jsonc_comments;
use anyhow::{bail, Context};
use aos_egress::{
    claude_bridge::{
        extract_chatgpt_account_id_from_jwt, extract_jwt_exp_ms, OPENAI_CODEX_OAUTH_CLIENT_ID,
        OPENAI_CODEX_OAUTH_TOKEN_URL,
    },
    ClaudeBridgeAuthScheme, ClaudeBridgeConfig, ClaudeBridgeOAuthRefresh, ClaudeBridgeWireProtocol,
};
use serde_json::Value;
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;

const KNOWN_BUILTIN_PROVIDERS: &[&str] = &[
    "opencode",
    "opencode-go",
    "codex",
    "chatgpt",
    "openai-codex",
    "openrouter",
    "deepseek",
    "openai",
    "gemini",
    "google",
    "groq",
    "mistral",
    "xai",
    "ollama",
    "anthropic",
];

fn normalize_provider_alias(raw: &str) -> String {
    let low = raw.trim().to_ascii_lowercase();
    match low.as_str() {
        "google" => "gemini".to_string(),
        "opencode_go" => "opencode-go".to_string(),
        "chatgpt" | "openai-codex" => "codex".to_string(),
        _ => low,
    }
}

fn is_builtin_provider_name(name: &str) -> bool {
    let low = name.trim().to_ascii_lowercase();
    KNOWN_BUILTIN_PROVIDERS.iter().any(|p| *p == low)
}

fn non_empty_trimmed(opt: Option<&str>) -> Option<String> {
    opt.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn lookup_secret(
    key: &str,
    harvested_secrets: &HashMap<String, String>,
    env_lookup: &dyn Fn(&str) -> Option<String>,
) -> Option<String> {
    if let Some(v) = harvested_secrets.get(key) {
        let t = v.trim();
        if !t.is_empty() && !t.contains("$AOS_SECRET_") {
            return Some(t.to_string());
        }
    }
    env_lookup(key)
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty() && !v.contains("$AOS_SECRET_"))
}

fn expand_opencode_env_expr(
    raw: &str,
    harvested_secrets: &HashMap<String, String>,
    env_lookup: &dyn Fn(&str) -> Option<String>,
) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(inner) = trimmed
        .strip_prefix("{env:")
        .and_then(|s| s.strip_suffix('}'))
    {
        return lookup_secret(inner.trim(), harvested_secrets, env_lookup);
    }
    if trimmed.contains("$AOS_SECRET_") {
        return None;
    }
    Some(trimmed.to_string())
}

fn has_control_or_nul(s: &str) -> bool {
    s.chars().any(|c| matches!(c, '\r' | '\n' | '\0') || c.is_control())
}

fn is_safe_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            matches!(
                b,
                b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^'
                    | b'_' | b'`' | b'|' | b'~' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z'
            )
        })
}

fn is_blocked_upstream_ipv4(v4: std::net::Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_unspecified()
        || o[0] == 0 // 0.0.0.0/8 ("this" network)
        || v4.is_link_local() // 169.254.0.0/16 (includes cloud metadata 169.254.169.254)
        || v4.is_broadcast() // 255.255.255.255
        || v4.is_multicast() // 224.0.0.0/4
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64) // 100.64.0.0/10 (CGNAT / Alibaba IMDS)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24 (IETF protocol assignments)
        || (o[0] == 192 && o[1] == 0 && o[2] == 2) // 192.0.2.0/24 (TEST-NET-1 documentation)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // 198.18.0.0/15 (benchmarking)
        || (o[0] == 198 && o[1] == 51 && o[2] == 100) // 198.51.100.0/24 (TEST-NET-2 documentation)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113) // 203.0.113.0/24 (TEST-NET-3 documentation)
        || o[0] >= 240 // 240.0.0.0/4 (reserved / limited broadcast)
}

fn is_blocked_upstream_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_upstream_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_blocked_upstream_ipv4(v4);
            }
            if v6.is_loopback() {
                return false;
            }
            let segs = v6.segments();
            // Cloud IPv6 metadata endpoint (`fd00:ec2::254`, inside ULA `fc00::/7`).
            let is_cloud_imds_v6 = segs == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254];
            v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unicast_link_local() // fe80::/10
                || is_cloud_imds_v6
                || (segs[0] & 0xffc0) == 0xfec0 // fec0::/10 (deprecated site-local)
                || segs[..6] == [0, 0, 0, 0, 0, 0] // ::/96 (deprecated IPv4-compatible, excluding ::1)
                || (segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0) // 100::/64 discard
                || (segs[0] == 0x2001 && segs[1] == 0x0000) // 2001::/32 Teredo
                || (segs[0] == 0x2001 && segs[1] == 0x0002 && segs[2] == 0x0000) // 2001:2::/48 benchmarking
                || (segs[0] == 0x2001 && segs[1] == 0x0db8) // 2001:db8::/32 documentation
                || (segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0, 0, 0, 0]) // 64:ff9b::/96 NAT64
                || (segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001) // 64:ff9b:1::/48 local NAT64
                || segs[0] == 0x2002 // 2002::/16 6to4
        }
    }
}

fn is_allowed_local_or_private_ip(ip: IpAddr) -> bool {
    if is_blocked_upstream_ip(ip) {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4.is_loopback() || v4.is_private();
            }
            v6.is_loopback() || v6.is_unique_local()
        }
    }
}

fn is_local_or_private_host(host: &str) -> bool {
    let low = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if low == "localhost" || low.ends_with(".localhost") || low.ends_with(".local") {
        return true;
    }
    if let Ok(ip) = low.parse::<IpAddr>() {
        return is_allowed_local_or_private_ip(ip);
    }
    false
}

struct ParsedUrlEndpoint {
    domain: String,
    addr: String,
    use_tls: bool,
    base_path: String,
    allow_local_upstream: bool,
}

fn parse_http_url_endpoint(raw_url: &str) -> anyhow::Result<ParsedUrlEndpoint> {
    if raw_url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        bail!("invalid upstream URL: contains control characters or whitespace");
    }
    let (use_tls, rest) = if let Some(r) = raw_url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = raw_url.strip_prefix("http://") {
        (false, r)
    } else {
        bail!("invalid upstream URL '{raw_url}': expected http:// or https://");
    };

    let (authority, path_part) = match rest.find(['/', '?', '#']) {
        Some(idx) => {
            let tail = &rest[idx..];
            if tail.starts_with('/') {
                (&rest[..idx], tail)
            } else {
                (&rest[..idx], "/")
            }
        }
        None => (rest, "/"),
    };
    if authority.is_empty() {
        bail!("invalid upstream URL '{raw_url}': missing host");
    }
    if authority.contains('@') {
        bail!("invalid upstream URL '{raw_url}': userinfo in authority is not supported");
    }
    let (domain, port) = if authority.starts_with('[') {
        if let Some(end_bracket) = authority.find(']') {
            let host = &authority[..=end_bracket];
            if host.contains('%') {
                bail!("invalid upstream URL '{raw_url}': IPv6 zone IDs are not supported");
            }
            let port_part = &authority[end_bracket + 1..];
            let port = if let Some(p) = port_part.strip_prefix(':') {
                p.parse::<u16>()
                    .with_context(|| format!("invalid port in URL '{raw_url}'"))?
            } else if port_part.is_empty() {
                if use_tls {
                    443
                } else {
                    80
                }
            } else {
                bail!("invalid IPv6 host in URL '{raw_url}'");
            };
            (host.to_string(), port)
        } else {
            bail!("invalid IPv6 host in URL '{raw_url}'");
        }
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if h.contains(':') {
            bail!("invalid IPv6 host in URL '{raw_url}': IPv6 literals must be bracketed");
        }
        let port = p
            .parse::<u16>()
            .with_context(|| format!("invalid port in URL '{raw_url}'"))?;
        (h.to_string(), port)
    } else {
        (authority.to_string(), if use_tls { 443 } else { 80 })
    };

    let bare_domain = domain
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    if bare_domain.is_empty() {
        bail!("invalid upstream URL '{raw_url}': empty host");
    }
    if let Ok(ip) = bare_domain.parse::<IpAddr>() {
        if is_blocked_upstream_ip(ip) {
            bail!(
                "blocked upstream IP '{ip}' in URL '{raw_url}': link-local, metadata, unspecified, multicast, broadcast, or non-routable addresses are not permitted"
            );
        }
    }
    let addr = format!("{domain}:{port}");
    let clean_path = path_part
        .split(['?', '#'])
        .next()
        .unwrap_or("/")
        .trim_end_matches('/');
    let base_path = if clean_path.is_empty() {
        "/".to_string()
    } else {
        clean_path.to_string()
    };
    if has_control_or_nul(&base_path) {
        bail!("invalid upstream base_path: contains control characters");
    }
    let allow_local_upstream = is_local_or_private_host(&bare_domain);
    Ok(ParsedUrlEndpoint {
        domain: bare_domain,
        addr,
        use_tls,
        base_path,
        allow_local_upstream,
    })
}

fn read_opencode_config_json(host_home: &Path) -> Option<Value> {
    for rel in [".config/opencode/opencode.json", ".config/opencode/opencode.jsonc"] {
        let path = host_home.join(rel);
        if path.is_file() {
            if let Ok(raw) = std::fs::read_to_string(&path) {
                let cleaned = strip_jsonc_comments(&raw);
                if let Ok(val) = serde_json::from_str::<Value>(&cleaned) {
                    return Some(val);
                }
            }
        }
    }
    None
}

fn read_opencode_auth_map(host_home: &Path) -> HashMap<String, String> {
    let mut keys = HashMap::new();
    let auth_path = host_home.join(".local/share/opencode/auth.json");
    if let Ok(raw) = std::fs::read_to_string(auth_path) {
        if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&raw) {
            for (prov, entry) in map {
                if let Some(k) = entry.get("key").and_then(Value::as_str) {
                    let trimmed = k.trim();
                    if !trimmed.is_empty() && !trimmed.contains("$AOS_SECRET_") {
                        keys.insert(prov.to_ascii_lowercase(), trimmed.to_string());
                    }
                }
            }
        }
    }
    keys
}

fn split_provider_and_model(
    raw: &str,
    opencode_cfg: Option<&Value>,
    opencode_auth: &HashMap<String, String>,
) -> Option<(String, String)> {
    let trimmed = raw.trim();
    let (prefix, rest) = trimmed.split_once('/')?;
    let p_low = prefix.trim().to_ascii_lowercase();
    let known_in_cfg = opencode_cfg
        .and_then(|v| v.get("provider"))
        .and_then(Value::as_object)
        .is_some_and(|m| m.keys().any(|k| k.eq_ignore_ascii_case(&p_low)));
    if is_builtin_provider_name(&p_low)
        || known_in_cfg
        || opencode_auth.contains_key(&p_low)
    {
        let model = rest.trim();
        if !model.is_empty() {
            return Some((p_low, model.to_string()));
        }
    }
    None
}

#[derive(Debug, Clone)]
struct CodexOAuthCredentials {
    access_token: String,
    refresh_token: Option<String>,
    expires_at_ms: Option<i64>,
    account_id: Option<String>,
    persist_path: Option<String>,
    persist_format: Option<String>,
}

fn normalize_epoch_ms(raw: i64) -> Option<i64> {
    if raw <= 0 {
        None
    } else if raw < 1_000_000_000_000 {
        raw.checked_mul(1000)
    } else {
        Some(raw)
    }
}

fn parse_opencode_oauth_entry(
    prov_key: &str,
    entry: &Value,
    auth_path: &Path,
) -> Option<CodexOAuthCredentials> {
    let is_oauth = entry
        .get("type")
        .and_then(Value::as_str)
        .is_some_and(|t| t.eq_ignore_ascii_case("oauth"));
    if !is_oauth {
        return None;
    }
    let access_token = entry
        .get("access")
        .or_else(|| entry.get("access_token"))
        .or_else(|| entry.get("token"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.contains("$AOS_SECRET_"))
        .map(str::to_string);
    let refresh_token = entry
        .get("refresh")
        .or_else(|| entry.get("refresh_token"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.contains("$AOS_SECRET_"))
        .map(str::to_string);
    if access_token.is_none() && refresh_token.is_none() {
        return None;
    }
    let expires_at_ms = entry
        .get("expires")
        .or_else(|| entry.get("expires_at"))
        .or_else(|| entry.get("expiresAt"))
        .and_then(Value::as_i64)
        .and_then(normalize_epoch_ms)
        .or_else(|| access_token.as_deref().and_then(extract_jwt_exp_ms));
    let account_id = entry
        .get("accountId")
        .or_else(|| entry.get("account_id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            access_token
                .as_deref()
                .and_then(extract_chatgpt_account_id_from_jwt)
        });
    Some(CodexOAuthCredentials {
        access_token: access_token.unwrap_or_default(),
        refresh_token,
        expires_at_ms,
        account_id,
        persist_path: Some(auth_path.display().to_string()),
        persist_format: Some(format!("opencode_auth_json:{prov_key}")),
    })
}

fn load_opencode_codex_oauth(host_home: &Path) -> Option<CodexOAuthCredentials> {
    let oc_auth_path = host_home.join(".local/share/opencode/auth.json");
    if let Ok(raw) = std::fs::read_to_string(&oc_auth_path) {
        if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&raw) {
            for target_key in ["openai", "openai-codex", "codex"] {
                if let Some((actual_key, entry)) = map
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(target_key))
                {
                    if let Some(creds) = parse_opencode_oauth_entry(actual_key, entry, &oc_auth_path)
                    {
                        return Some(creds);
                    }
                }
            }
        }
    }
    None
}

fn load_codex_cli_oauth(host_home: &Path) -> Option<CodexOAuthCredentials> {
    let codex_auth_path = host_home.join(".codex/auth.json");
    let raw = std::fs::read_to_string(&codex_auth_path).ok()?;
    let root: Value = serde_json::from_str(&raw).ok()?;
    let tokens = root.get("tokens").unwrap_or(&root);
    let access_token = tokens
        .get("access_token")
        .or_else(|| root.get("access_token"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.contains("$AOS_SECRET_"))
        .map(str::to_string);
    let refresh_token = tokens
        .get("refresh_token")
        .or_else(|| root.get("refresh_token"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.contains("$AOS_SECRET_"))
        .map(str::to_string);
    if access_token.is_none() && refresh_token.is_none() {
        return None;
    }
    let id_token = tokens
        .get("id_token")
        .or_else(|| root.get("id_token"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let expires_at_ms = access_token
        .as_deref()
        .and_then(extract_jwt_exp_ms)
        .or_else(|| id_token.as_deref().and_then(extract_jwt_exp_ms))
        .or_else(|| {
            if access_token.is_none() {
                Some(1)
            } else {
                None
            }
        });
    let account_id = tokens
        .get("account_id")
        .or_else(|| tokens.get("accountId"))
        .or_else(|| root.get("account_id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            access_token
                .as_deref()
                .and_then(extract_chatgpt_account_id_from_jwt)
        })
        .or_else(|| {
            id_token
                .as_deref()
                .and_then(extract_chatgpt_account_id_from_jwt)
        });
    Some(CodexOAuthCredentials {
        access_token: access_token.unwrap_or_default(),
        refresh_token,
        expires_at_ms,
        account_id,
        persist_path: Some(codex_auth_path.display().to_string()),
        persist_format: Some("codex_auth_json".to_string()),
    })
}

fn load_codex_oauth_credentials(host_home: &Path, prefer_opencode: bool) -> Option<CodexOAuthCredentials> {
    if prefer_opencode {
        load_opencode_codex_oauth(host_home).or_else(|| load_codex_cli_oauth(host_home))
    } else {
        load_codex_cli_oauth(host_home).or_else(|| load_opencode_codex_oauth(host_home))
    }
}

fn build_codex_oauth_bridge(
    creds: CodexOAuthCredentials,
    model: Option<String>,
    provider_label: &str,
) -> ClaudeBridgeConfig {
    let eff_model = model.unwrap_or_else(|| "gpt-5.1-codex".to_string());
    let mut extra_headers = Vec::new();
    if let Some(acct) = creds.account_id {
        extra_headers.push(("chatgpt-account-id".to_string(), acct));
    }
    let oauth_refresh = creds.refresh_token.map(|rt| ClaudeBridgeOAuthRefresh {
        token_url: OPENAI_CODEX_OAUTH_TOKEN_URL.to_string(),
        client_id: OPENAI_CODEX_OAUTH_CLIENT_ID.to_string(),
        refresh_token: rt,
        expires_at_ms: if creds.access_token.is_empty() {
            Some(1)
        } else {
            creds.expires_at_ms
        },
        persist_path: creds.persist_path,
        persist_format: creds.persist_format,
    });
    ClaudeBridgeConfig {
        provider_label: provider_label.to_string(),
        wire_protocol: ClaudeBridgeWireProtocol::OpenAiCodexResponses,
        upstream_domain: "chatgpt.com".to_string(),
        upstream_addr: "chatgpt.com:443".to_string(),
        use_tls: true,
        allow_local_upstream: false,
        base_path: "/backend-api/codex".to_string(),
        auth_scheme: ClaudeBridgeAuthScheme::Bearer,
        api_key: Some(creds.access_token),
        model_override: Some(eff_model),
        extra_headers,
        oauth_refresh,
    }
}

fn is_opencode_free_model(model: &str) -> bool {
    let low = model.trim().to_ascii_lowercase();
    let bare = low.rsplit('/').next().unwrap_or(&low);
    bare.ends_with("-free")
        || bare.ends_with(":free")
        || matches!(bare, "big-pickle" | "grok-code" | "gpt-5-nano")
}

pub(crate) fn detect_misplaced_claude_via_flag(command: &[String]) -> Option<String> {
    if !super::lifecycle::is_claude_command(command) {
        return None;
    }
    for arg in command.iter().skip(1) {
        if arg == "--via" || arg.starts_with("--via=") {
            return Some(
                "aos run: `--via` was passed after `--` to `claude`. Did you mean: aegis-os run --via <provider> -- claude?"
                    .to_string(),
            );
        }
        if let Some(flag_name) = arg.strip_prefix("--") {
            let norm = normalize_provider_alias(flag_name);
            if matches!(
                norm.as_str(),
                "opencode"
                    | "opencode-go"
                    | "codex"
                    | "openrouter"
                    | "deepseek"
                    | "gemini"
                    | "groq"
                    | "mistral"
                    | "xai"
                    | "ollama"
            ) {
                return Some(format!(
                    "aos run: `claude` does not accept `--{flag_name}`; pass `--via` before `--`. Did you mean: aegis-os run --via {flag_name} -- claude?"
                ));
            }
        }
    }
    None
}

pub(crate) fn warn_via_with_non_claude_command(
    command: &[String],
    bridge: &ClaudeBridgeConfig,
) -> Option<String> {
    if super::lifecycle::is_claude_command(command) {
        return None;
    }
    let bin = super::lifecycle::command_binary_name(command).unwrap_or("<command>");
    Some(format!(
        "aos run: warning: `--via {}` configures the Claude Code API bridge and only applies to `claude` binaries (running `{bin}` will not route through `--via`)",
        bridge.provider_label
    ))
}

fn parse_openai_models_response_body(body: &[u8]) -> Vec<String> {
    let Ok(val) = serde_json::from_slice::<Value>(body) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(arr) = val.get("data").and_then(Value::as_array) {
        for item in arr {
            if let Some(id) = item.get("id").and_then(Value::as_str) {
                let t = id.trim();
                if !t.is_empty() && !out.iter().any(|x| x == t) {
                    out.push(t.to_string());
                    if out.len() >= 8 {
                        break;
                    }
                }
            }
        }
    }
    out
}

pub(super) fn probe_v1_models_blocking(
    addr: &str,
    base_path: &str,
    api_key: Option<&str>,
    timeout: std::time::Duration,
) -> Vec<String> {
    use std::io::{Read, Write};
    use std::net::{TcpStream, ToSocketAddrs};

    let Ok(mut addrs) = addr.to_socket_addrs() else {
        return Vec::new();
    };
    let Some(sock_addr) = addrs.next() else {
        return Vec::new();
    };
    let Ok(mut stream) = TcpStream::connect_timeout(&sock_addr, timeout) else {
        return Vec::new();
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let clean_base = base_path.trim_end_matches('/');
    let models_path = if clean_base.is_empty() || clean_base == "/" {
        "/v1/models".to_string()
    } else if clean_base.ends_with("/models") {
        clean_base.to_string()
    } else {
        format!("{clean_base}/models")
    };

    let mut req = format!(
        "GET {models_path} HTTP/1.1\r\nHost: {addr}\r\nAccept: application/json\r\nConnection: close\r\n"
    );
    if let Some(key) = api_key.filter(|k| !k.trim().is_empty() && !has_control_or_nul(k)) {
        req.push_str(&format!("Authorization: Bearer {}\r\n", key.trim()));
    }
    req.push_str("\r\n");

    if stream.write_all(req.as_bytes()).is_err() {
        return Vec::new();
    }
    let mut buf = Vec::new();
    let _ = stream.take(128 * 1024).read_to_end(&mut buf);
    let Some(split) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Vec::new();
    };
    let head = String::from_utf8_lossy(&buf[..split]);
    let status_ok = head
        .lines()
        .next()
        .is_some_and(|line| line.contains(" 200 "));
    if !status_ok {
        return Vec::new();
    }
    parse_openai_models_response_body(&buf[split + 4..])
}

fn format_custom_url_missing_model_warning(url: &str, discovered_models: &[String]) -> String {
    let base = format!(
        "aos run: warning: `--via {url}` has no `--model` specified; Claude Code forwards its default `claude-*` model ID which may 404 on OpenAI-compatible servers (pass `--model <id>` or set `AOS_MODEL`)."
    );
    if discovered_models.is_empty() {
        base
    } else {
        format!("{base} Available models from /v1/models: {}", discovered_models.join(", "))
    }
}

fn format_ollama_missing_model_error(host_url: &str, discovered_models: &[String]) -> String {
    let base = "aos run --via ollama: --model <name> (or AOS_MODEL) is required (e.g. `aegis-os run --via ollama --model qwen3-coder:32b -- claude`)";
    if discovered_models.is_empty() {
        base.to_string()
    } else {
        format!(
            "{base}. Available models from {host_url}: {}",
            discovered_models.join(", ")
        )
    }
}

fn resolve_builtin_provider(
    provider_id: &str,
    model: Option<String>,
    host_home: &Path,
    opencode_auth: &HashMap<String, String>,
    harvested_secrets: &HashMap<String, String>,
    env_lookup: &dyn Fn(&str) -> Option<String>,
) -> anyhow::Result<ClaudeBridgeConfig> {
    let norm = normalize_provider_alias(provider_id);
    let auth_key_for = |names: &[&str], env_keys: &[&str]| -> Option<String> {
        for name in names {
            if let Some(k) = opencode_auth.get(&name.to_ascii_lowercase()) {
                return Some(k.clone());
            }
        }
        for ek in env_keys {
            if let Some(k) = lookup_secret(ek, harvested_secrets, env_lookup) {
                return Some(k);
            }
        }
        None
    };

    match norm.as_str() {
        "opencode" => {
            let key = auth_key_for(&["opencode"], &["OPENCODE_API_KEY"]);
            let explicit_free_model = model.as_deref().is_some_and(is_opencode_free_model);
            if key.is_none() && !explicit_free_model {
                bail!(
                    "aos run --via opencode: missing OpenCode credentials (run `opencode auth login` or set `OPENCODE_API_KEY`, or pass an explicit free model like `--model minimax-m2.5-free` / `--model big-pickle`)"
                );
            }
            let eff_model = model.unwrap_or_else(|| "claude-sonnet-4-6".to_string());
            let is_claude_model = eff_model.to_ascii_lowercase().starts_with("claude");
            let (wire_protocol, auth_scheme) = if is_claude_model {
                (
                    ClaudeBridgeWireProtocol::AnthropicNative,
                    if key.is_some() {
                        ClaudeBridgeAuthScheme::XApiKey
                    } else {
                        ClaudeBridgeAuthScheme::None
                    },
                )
            } else {
                (
                    ClaudeBridgeWireProtocol::OpenAiChatCompletions,
                    if key.is_some() {
                        ClaudeBridgeAuthScheme::Bearer
                    } else {
                        ClaudeBridgeAuthScheme::None
                    },
                )
            };
            Ok(ClaudeBridgeConfig {
                provider_label: "opencode".to_string(),
                wire_protocol,
                upstream_domain: "opencode.ai".to_string(),
                upstream_addr: "opencode.ai:443".to_string(),
                use_tls: true,
                allow_local_upstream: false,
                base_path: "/zen/v1".to_string(),
                auth_scheme,
                api_key: key,
                model_override: Some(eff_model),
                extra_headers: vec![],
                oauth_refresh: None,
            })
        }
        "opencode-go" => {
            let key = auth_key_for(
                &["opencode-go", "opencode"],
                &["OPENCODE_GO_API_KEY", "OPENCODE_API_KEY"],
            )
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "aos run --via opencode-go: missing OpenCode Go API key (run `opencode auth login` for OpenCode Go, or set OPENCODE_API_KEY / OPENCODE_GO_API_KEY)"
                )
            })?;
            let eff_model = model.unwrap_or_else(|| "glm-5".to_string());
            let low_model = eff_model.to_ascii_lowercase();
            let is_anthropic_compat =
                low_model.starts_with("minimax") || low_model.starts_with("claude");
            let (wire_protocol, auth_scheme) = if is_anthropic_compat {
                (
                    ClaudeBridgeWireProtocol::AnthropicNative,
                    ClaudeBridgeAuthScheme::XApiKey,
                )
            } else {
                (
                    ClaudeBridgeWireProtocol::OpenAiChatCompletions,
                    ClaudeBridgeAuthScheme::Bearer,
                )
            };
            Ok(ClaudeBridgeConfig {
                provider_label: "opencode-go".to_string(),
                wire_protocol,
                upstream_domain: "opencode.ai".to_string(),
                upstream_addr: "opencode.ai:443".to_string(),
                use_tls: true,
                allow_local_upstream: false,
                base_path: "/zen/go/v1".to_string(),
                auth_scheme,
                api_key: Some(key),
                model_override: Some(eff_model),
                extra_headers: vec![],
                oauth_refresh: None,
            })
        }
        "codex" => {
            let creds = load_codex_oauth_credentials(host_home, false).ok_or_else(|| {
                anyhow::anyhow!(
                    "aos run --via codex: missing ChatGPT Plus/Codex OAuth credentials (run `codex login` or `opencode auth login` for OpenAI/ChatGPT)"
                )
            })?;
            Ok(build_codex_oauth_bridge(creds, model, "codex"))
        }
        "openrouter" => {
            let key = auth_key_for(&["openrouter"], &["OPENROUTER_API_KEY"]).ok_or_else(|| {
                anyhow::anyhow!(
                    "aos run --via openrouter: missing OPENROUTER_API_KEY (set env var or configure `openrouter` in ~/.local/share/opencode/auth.json)"
                )
            })?;
            let eff_model = model.unwrap_or_else(|| "anthropic/claude-sonnet-4".to_string());
            Ok(ClaudeBridgeConfig {
                provider_label: "openrouter".to_string(),
                wire_protocol: ClaudeBridgeWireProtocol::AnthropicNative,
                upstream_domain: "openrouter.ai".to_string(),
                upstream_addr: "openrouter.ai:443".to_string(),
                use_tls: true,
                allow_local_upstream: false,
                base_path: "/api".to_string(),
                auth_scheme: ClaudeBridgeAuthScheme::Bearer,
                api_key: Some(key),
                model_override: Some(eff_model),
                extra_headers: vec![
                    ("HTTP-Referer".to_string(), "https://aegis-os.dev".to_string()),
                    ("X-Title".to_string(), "Aegis OS".to_string()),
                ],
                oauth_refresh: None,
            })
        }
        "deepseek" => {
            let key = auth_key_for(&["deepseek"], &["DEEPSEEK_API_KEY"]).ok_or_else(|| {
                anyhow::anyhow!(
                    "aos run --via deepseek: missing DEEPSEEK_API_KEY (set env var or configure `deepseek` in ~/.local/share/opencode/auth.json)"
                )
            })?;
            let eff_model = model.unwrap_or_else(|| "deepseek-chat".to_string());
            Ok(ClaudeBridgeConfig {
                provider_label: "deepseek".to_string(),
                wire_protocol: ClaudeBridgeWireProtocol::AnthropicNative,
                upstream_domain: "api.deepseek.com".to_string(),
                upstream_addr: "api.deepseek.com:443".to_string(),
                use_tls: true,
                allow_local_upstream: false,
                base_path: "/anthropic".to_string(),
                auth_scheme: ClaudeBridgeAuthScheme::Bearer,
                api_key: Some(key),
                model_override: Some(eff_model),
                extra_headers: vec![],
                oauth_refresh: None,
            })
        }
        "openai" => {
            if let Some(key) = auth_key_for(&["openai"], &["OPENAI_API_KEY"]) {
                let eff_model = model.unwrap_or_else(|| "gpt-4.1".to_string());
                return Ok(ClaudeBridgeConfig {
                    provider_label: "openai".to_string(),
                    wire_protocol: ClaudeBridgeWireProtocol::OpenAiChatCompletions,
                    upstream_domain: "api.openai.com".to_string(),
                    upstream_addr: "api.openai.com:443".to_string(),
                    use_tls: true,
                    allow_local_upstream: false,
                    base_path: "/v1".to_string(),
                    auth_scheme: ClaudeBridgeAuthScheme::Bearer,
                    api_key: Some(key),
                    model_override: Some(eff_model),
                    extra_headers: vec![],
                    oauth_refresh: None,
                });
            }
            if let Some(creds) = load_codex_oauth_credentials(host_home, false) {
                return Ok(build_codex_oauth_bridge(creds, model, "codex"));
            }
            bail!(
                "aos run --via openai: missing OPENAI_API_KEY or ChatGPT/Codex OAuth (set OPENAI_API_KEY, or run `codex login` / `opencode auth login`)"
            );
        }
        "gemini" => {
            let key = auth_key_for(&["google", "gemini"], &["GEMINI_API_KEY", "GOOGLE_API_KEY"])
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "aos run --via gemini: missing GEMINI_API_KEY / GOOGLE_API_KEY (set env var or configure `google` in ~/.local/share/opencode/auth.json)"
                    )
                })?;
            let eff_model = model.unwrap_or_else(|| "gemini-2.5-pro".to_string());
            Ok(ClaudeBridgeConfig {
                provider_label: "gemini".to_string(),
                wire_protocol: ClaudeBridgeWireProtocol::OpenAiChatCompletions,
                upstream_domain: "generativelanguage.googleapis.com".to_string(),
                upstream_addr: "generativelanguage.googleapis.com:443".to_string(),
                use_tls: true,
                allow_local_upstream: false,
                base_path: "/v1beta/openai".to_string(),
                auth_scheme: ClaudeBridgeAuthScheme::Bearer,
                api_key: Some(key),
                model_override: Some(eff_model),
                extra_headers: vec![],
                oauth_refresh: None,
            })
        }
        "groq" => {
            let key = auth_key_for(&["groq"], &["GROQ_API_KEY"]).ok_or_else(|| {
                anyhow::anyhow!(
                    "aos run --via groq: missing GROQ_API_KEY (set env var or configure `groq` in ~/.local/share/opencode/auth.json)"
                )
            })?;
            let eff_model = model.unwrap_or_else(|| "llama-3.3-70b-versatile".to_string());
            Ok(ClaudeBridgeConfig {
                provider_label: "groq".to_string(),
                wire_protocol: ClaudeBridgeWireProtocol::OpenAiChatCompletions,
                upstream_domain: "api.groq.com".to_string(),
                upstream_addr: "api.groq.com:443".to_string(),
                use_tls: true,
                allow_local_upstream: false,
                base_path: "/openai/v1".to_string(),
                auth_scheme: ClaudeBridgeAuthScheme::Bearer,
                api_key: Some(key),
                model_override: Some(eff_model),
                extra_headers: vec![],
                oauth_refresh: None,
            })
        }
        "mistral" => {
            let key = auth_key_for(&["mistral"], &["MISTRAL_API_KEY"]).ok_or_else(|| {
                anyhow::anyhow!(
                    "aos run --via mistral: missing MISTRAL_API_KEY (set env var or configure `mistral` in ~/.local/share/opencode/auth.json)"
                )
            })?;
            let eff_model = model.unwrap_or_else(|| "mistral-large-latest".to_string());
            Ok(ClaudeBridgeConfig {
                provider_label: "mistral".to_string(),
                wire_protocol: ClaudeBridgeWireProtocol::OpenAiChatCompletions,
                upstream_domain: "api.mistral.ai".to_string(),
                upstream_addr: "api.mistral.ai:443".to_string(),
                use_tls: true,
                allow_local_upstream: false,
                base_path: "/v1".to_string(),
                auth_scheme: ClaudeBridgeAuthScheme::Bearer,
                api_key: Some(key),
                model_override: Some(eff_model),
                extra_headers: vec![],
                oauth_refresh: None,
            })
        }
        "xai" => {
            let key = auth_key_for(&["xai"], &["XAI_API_KEY"]).ok_or_else(|| {
                anyhow::anyhow!(
                    "aos run --via xai: missing XAI_API_KEY (set env var or configure `xai` in ~/.local/share/opencode/auth.json)"
                )
            })?;
            let eff_model = model.unwrap_or_else(|| "grok-3".to_string());
            Ok(ClaudeBridgeConfig {
                provider_label: "xai".to_string(),
                wire_protocol: ClaudeBridgeWireProtocol::OpenAiChatCompletions,
                upstream_domain: "api.x.ai".to_string(),
                upstream_addr: "api.x.ai:443".to_string(),
                use_tls: true,
                allow_local_upstream: false,
                base_path: "/v1".to_string(),
                auth_scheme: ClaudeBridgeAuthScheme::Bearer,
                api_key: Some(key),
                model_override: Some(eff_model),
                extra_headers: vec![],
                oauth_refresh: None,
            })
        }
        "anthropic" => {
            let key = auth_key_for(
                &["anthropic"],
                &["ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"],
            )
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "aos run --via anthropic: missing ANTHROPIC_API_KEY / ANTHROPIC_AUTH_TOKEN"
                )
            })?;
            Ok(ClaudeBridgeConfig {
                provider_label: "anthropic".to_string(),
                wire_protocol: ClaudeBridgeWireProtocol::AnthropicNative,
                upstream_domain: "api.anthropic.com".to_string(),
                upstream_addr: "api.anthropic.com:443".to_string(),
                use_tls: true,
                allow_local_upstream: false,
                base_path: "/".to_string(),
                auth_scheme: ClaudeBridgeAuthScheme::XApiKey,
                api_key: Some(key),
                model_override: model,
                extra_headers: vec![],
                oauth_refresh: None,
            })
        }
        "ollama" => {
            let raw_host = lookup_secret("OLLAMA_HOST", harvested_secrets, env_lookup)
                .unwrap_or_else(|| "http://127.0.0.1:11434".to_string());
            let normalized_url = if raw_host.starts_with("http://") || raw_host.starts_with("https://")
            {
                raw_host
            } else {
                format!("http://{raw_host}")
            };
            let ep = parse_http_url_endpoint(&normalized_url)?;
            let base_path = if ep.base_path == "/" {
                "/v1".to_string()
            } else if ep.base_path.ends_with("/v1") {
                ep.base_path
            } else {
                format!("{}/v1", ep.base_path.trim_end_matches('/'))
            };
            let key = auth_key_for(&["ollama"], &["OLLAMA_API_KEY"]);
            let Some(eff_model) = model else {
                let discovered = if !cfg!(test) && !ep.use_tls && ep.allow_local_upstream {
                    probe_v1_models_blocking(
                        &ep.addr,
                        &base_path,
                        key.as_deref(),
                        std::time::Duration::from_millis(250),
                    )
                } else {
                    Vec::new()
                };
                bail!(format_ollama_missing_model_error(&normalized_url, &discovered));
            };
            let auth_scheme = if key.is_some() {
                ClaudeBridgeAuthScheme::Bearer
            } else {
                ClaudeBridgeAuthScheme::None
            };
            Ok(ClaudeBridgeConfig {
                provider_label: "ollama".to_string(),
                wire_protocol: ClaudeBridgeWireProtocol::OpenAiChatCompletions,
                upstream_domain: ep.domain,
                upstream_addr: ep.addr,
                use_tls: ep.use_tls,
                allow_local_upstream: ep.allow_local_upstream,
                base_path,
                auth_scheme,
                api_key: key,
                model_override: Some(eff_model),
                extra_headers: vec![],
                oauth_refresh: None,
            })
        }
        other => bail!(
            "aos run --via '{other}': unsupported provider (supported: opencode, opencode-go, codex, chatgpt, openrouter, deepseek, openai, gemini, groq, mistral, xai, ollama, anthropic, or an http(s):// / anthropic+http(s):// URL)"
        ),
    }
}

fn resolve_via_opencode(
    model: Option<String>,
    host_home: &Path,
    harvested_secrets: &HashMap<String, String>,
    env_lookup: &dyn Fn(&str) -> Option<String>,
) -> anyhow::Result<ClaudeBridgeConfig> {
    let oc_cfg = read_opencode_config_json(host_home);
    let oc_auth = read_opencode_auth_map(host_home);
    let oc_codex_oauth = load_opencode_codex_oauth(host_home);

    let cfg_default = oc_cfg
        .as_ref()
        .and_then(|v| v.get("model"))
        .and_then(Value::as_str)
        .and_then(|m| split_provider_and_model(m, oc_cfg.as_ref(), &oc_auth));

    let (provider_id, eff_model): (String, Option<String>) = if let Some(ref m) = model {
        if let Some((p, sub_m)) = split_provider_and_model(m, oc_cfg.as_ref(), &oc_auth) {
            (p, Some(sub_m))
        } else if let Some((cfg_p, _)) = cfg_default {
            (cfg_p, Some(m.clone()))
        } else if oc_auth.contains_key("opencode-go")
            || lookup_secret("OPENCODE_GO_API_KEY", harvested_secrets, env_lookup).is_some()
        {
            ("opencode-go".to_string(), Some(m.clone()))
        } else if oc_auth.contains_key("opencode")
            || lookup_secret("OPENCODE_API_KEY", harvested_secrets, env_lookup).is_some()
        {
            ("opencode".to_string(), Some(m.clone()))
        } else if let Some(p) = ["openrouter", "deepseek", "openai", "google", "gemini", "groq", "mistral", "xai"]
            .into_iter()
            .find(|k| oc_auth.contains_key(*k))
        {
            (p.to_string(), Some(m.clone()))
        } else if oc_codex_oauth.is_some() {
            ("codex".to_string(), Some(m.clone()))
        } else {
            ("opencode".to_string(), Some(m.clone()))
        }
    } else if let Some((cfg_p, cfg_m)) = cfg_default {
        (cfg_p, Some(cfg_m))
    } else if oc_auth.contains_key("opencode-go")
        || lookup_secret("OPENCODE_GO_API_KEY", harvested_secrets, env_lookup).is_some()
    {
        ("opencode-go".to_string(), None)
    } else if oc_auth.contains_key("opencode")
        || lookup_secret("OPENCODE_API_KEY", harvested_secrets, env_lookup).is_some()
    {
        ("opencode".to_string(), None)
    } else if let Some(p) = ["openrouter", "deepseek", "openai", "google", "gemini", "groq", "mistral", "xai", "anthropic"]
        .into_iter()
        .find(|k| oc_auth.contains_key(*k))
    {
        (p.to_string(), None)
    } else if oc_codex_oauth.is_some() {
        ("codex".to_string(), None)
    } else {
        ("opencode".to_string(), None)
    };

    // Check custom `provider.<id>.options.baseURL` inside opencode.json[c].
    if let Some(prov_obj) = oc_cfg
        .as_ref()
        .and_then(|v| v.get("provider"))
        .and_then(Value::as_object)
        .and_then(|map| {
            map.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(&provider_id))
                .map(|(_, val)| val)
        })
    {
        let base_url_opt = prov_obj
            .pointer("/options/baseURL")
            .and_then(Value::as_str)
            .and_then(|raw| expand_opencode_env_expr(raw, harvested_secrets, env_lookup));
        if let Some(base_url) = base_url_opt {
            let ep = parse_http_url_endpoint(&base_url)?;
            let npm_pkg = prov_obj
                .get("npm")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            let is_anthropic = npm_pkg.contains("anthropic")
                || ep.base_path.trim_end_matches('/').ends_with("/anthropic");
            let wire_protocol = if is_anthropic {
                ClaudeBridgeWireProtocol::AnthropicNative
            } else {
                ClaudeBridgeWireProtocol::OpenAiChatCompletions
            };

            let api_key = prov_obj
                .pointer("/options/apiKey")
                .and_then(Value::as_str)
                .and_then(|raw| expand_opencode_env_expr(raw, harvested_secrets, env_lookup))
                .or_else(|| oc_auth.get(&provider_id.to_ascii_lowercase()).cloned())
                .or_else(|| lookup_secret("AOS_VIA_API_KEY", harvested_secrets, env_lookup));

            let auth_scheme = if api_key.is_some() {
                if is_anthropic && ep.domain == "api.anthropic.com" {
                    ClaudeBridgeAuthScheme::XApiKey
                } else {
                    ClaudeBridgeAuthScheme::Bearer
                }
            } else {
                ClaudeBridgeAuthScheme::None
            };

            let mut extra_headers = Vec::new();
            if let Some(hdr_map) = prov_obj
                .pointer("/options/headers")
                .and_then(Value::as_object)
            {
                for (hk, hv) in hdr_map {
                    if !is_safe_header_name(hk) {
                        continue;
                    }
                    if let Some(raw) = hv.as_str() {
                        if has_control_or_nul(raw) {
                            continue;
                        }
                        if let Some(s) = expand_opencode_env_expr(raw, harvested_secrets, env_lookup) {
                            if !has_control_or_nul(&s) {
                                extra_headers.push((hk.clone(), s));
                            }
                        }
                    }
                }
            }

            let mut cfg = ClaudeBridgeConfig {
                provider_label: format!("opencode:{provider_id}"),
                wire_protocol,
                upstream_domain: ep.domain,
                upstream_addr: ep.addr,
                use_tls: ep.use_tls,
                allow_local_upstream: ep.allow_local_upstream,
                base_path: ep.base_path,
                auth_scheme,
                api_key,
                model_override: eff_model,
                extra_headers,
                oauth_refresh: None,
            };
            // Preserve OpenRouter attribution headers when baseURL isn't overriding them.
            if provider_id.eq_ignore_ascii_case("openrouter") && cfg.extra_headers.is_empty() {
                cfg.extra_headers = vec![
                    ("HTTP-Referer".to_string(), "https://aegis-os.dev".to_string()),
                    ("X-Title".to_string(), "Aegis OS".to_string()),
                ];
            }
            return Ok(cfg);
        }
    }

    // If OpenCode's active `openai` / `codex` entry is an OAuth subscription (`type: "oauth"`)
    // rather than an API key, route directly to the ChatGPT/Codex Responses bridge.
    if matches!(
        normalize_provider_alias(&provider_id).as_str(),
        "openai" | "codex"
    ) && !oc_auth.contains_key("openai")
    {
        if let Some(creds) = oc_codex_oauth {
            return Ok(build_codex_oauth_bridge(creds, eff_model, "opencode:codex"));
        }
    }

    let mut cfg = resolve_builtin_provider(
        &provider_id,
        eff_model,
        host_home,
        &oc_auth,
        harvested_secrets,
        env_lookup,
    )?;
    if !matches!(cfg.provider_label.as_str(), "opencode" | "opencode-go") {
        cfg.provider_label = format!("opencode:{}", cfg.provider_label);
    }
    Ok(cfg)
}

fn resolve_custom_url(
    via_url: &str,
    model: Option<String>,
    harvested_secrets: &HashMap<String, String>,
    env_lookup: &dyn Fn(&str) -> Option<String>,
) -> anyhow::Result<ClaudeBridgeConfig> {
    let (forced_anthropic, actual_url) = if let Some(rest) = via_url.strip_prefix("anthropic+") {
        (true, rest)
    } else {
        (false, via_url)
    };
    let ep = parse_http_url_endpoint(actual_url)?;
    let is_anthropic =
        forced_anthropic || ep.base_path.trim_end_matches('/').ends_with("/anthropic");
    let wire_protocol = if is_anthropic {
        ClaudeBridgeWireProtocol::AnthropicNative
    } else {
        ClaudeBridgeWireProtocol::OpenAiChatCompletions
    };
    let api_key = lookup_secret("AOS_VIA_API_KEY", harvested_secrets, env_lookup)
        .or_else(|| lookup_secret("OPENAI_API_KEY", harvested_secrets, env_lookup))
        .or_else(|| lookup_secret("ANTHROPIC_API_KEY", harvested_secrets, env_lookup));
    let auth_scheme = if api_key.is_some() {
        if is_anthropic && ep.domain == "api.anthropic.com" {
            ClaudeBridgeAuthScheme::XApiKey
        } else {
            ClaudeBridgeAuthScheme::Bearer
        }
    } else {
        ClaudeBridgeAuthScheme::None
    };

    if model.is_none() && !is_anthropic {
        let discovered = if !cfg!(test) && !ep.use_tls && ep.allow_local_upstream {
            probe_v1_models_blocking(
                &ep.addr,
                &ep.base_path,
                api_key.as_deref(),
                std::time::Duration::from_millis(250),
            )
        } else {
            Vec::new()
        };
        eprintln!(
            "{}",
            format_custom_url_missing_model_warning(actual_url, &discovered)
        );
    }

    Ok(ClaudeBridgeConfig {
        provider_label: ep.domain.clone(),
        wire_protocol,
        upstream_domain: ep.domain,
        upstream_addr: ep.addr,
        use_tls: ep.use_tls,
        allow_local_upstream: ep.allow_local_upstream,
        base_path: ep.base_path,
        auth_scheme,
        api_key,
        model_override: model,
        extra_headers: vec![],
        oauth_refresh: None,
    })
}

pub(crate) fn resolve_claude_bridge_with_env(
    via: &str,
    model: Option<&str>,
    host_home: &Path,
    harvested_secrets: &HashMap<String, String>,
    env_lookup: &dyn Fn(&str) -> Option<String>,
) -> anyhow::Result<ClaudeBridgeConfig> {
    let trimmed_via = via.trim();
    if trimmed_via.is_empty() {
        bail!("aos run --via: provider or URL must not be empty");
    }
    let model_opt = non_empty_trimmed(model);

    if trimmed_via.starts_with("http://")
        || trimmed_via.starts_with("https://")
        || trimmed_via.starts_with("anthropic+http://")
        || trimmed_via.starts_with("anthropic+https://")
    {
        return resolve_custom_url(trimmed_via, model_opt, harvested_secrets, env_lookup);
    }

    let low = trimmed_via.to_ascii_lowercase();
    if low == "opencode" {
        return resolve_via_opencode(model_opt, host_home, harvested_secrets, env_lookup);
    }

    let oc_auth = read_opencode_auth_map(host_home);
    resolve_builtin_provider(
        &low,
        model_opt,
        host_home,
        &oc_auth,
        harvested_secrets,
        env_lookup,
    )
}

pub(crate) fn resolve_claude_bridge(
    via: &str,
    model: Option<&str>,
    host_home: &Path,
    harvested_secrets: &HashMap<String, String>,
) -> anyhow::Result<ClaudeBridgeConfig> {
    resolve_claude_bridge_with_env(via, model, host_home, harvested_secrets, &|k| {
        std::env::var(k).ok()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_opencode_jsonc_default_model_and_auth_json_key() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        std::fs::create_dir_all(home.join(".config/opencode")).unwrap();
        std::fs::create_dir_all(home.join(".local/share/opencode")).unwrap();
        std::fs::write(
            home.join(".config/opencode/opencode.jsonc"),
            r#"{
              // Active OpenCode default model
              "model": "deepseek/deepseek-reasoner"
            }"#,
        )
        .unwrap();
        std::fs::write(
            home.join(".local/share/opencode/auth.json"),
            r#"{"deepseek":{"type":"api","key":"sk-ds-from-opencode"}}"#,
        )
        .unwrap();

        let cfg = resolve_claude_bridge_with_env(
            "opencode",
            None,
            home,
            &HashMap::new(),
            &|_| None,
        )
        .unwrap();
        assert_eq!(cfg.provider_label, "opencode:deepseek");
        assert_eq!(cfg.wire_protocol, ClaudeBridgeWireProtocol::AnthropicNative);
        assert_eq!(cfg.upstream_domain, "api.deepseek.com");
        assert_eq!(cfg.base_path, "/anthropic");
        assert_eq!(cfg.api_key.as_deref(), Some("sk-ds-from-opencode"));
        assert_eq!(cfg.model_override.as_deref(), Some("deepseek-reasoner"));
    }

    #[test]
    fn resolves_opencode_zen_and_custom_provider_with_env_expansion() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        std::fs::create_dir_all(home.join(".config/opencode")).unwrap();
        std::fs::create_dir_all(home.join(".local/share/opencode")).unwrap();
        std::fs::write(
            home.join(".local/share/opencode/auth.json"),
            r#"{"opencode":{"type":"api","key":"oc-zen-secret"}}"#,
        )
        .unwrap();
        std::fs::write(
            home.join(".config/opencode/opencode.json"),
            r#"{
              "provider": {
                "mycorp": {
                  "npm": "@ai-sdk/openai-compatible",
                  "options": {
                    "baseURL": "https://llm.internal.example.com:8443/v1",
                    "apiKey": "{env:MYCORP_LLM_KEY}",
                    "headers": { "X-Team": "platform" }
                  }
                }
              }
            }"#,
        )
        .unwrap();

        // 1. OpenCode Zen GPT model -> OpenAiChatCompletions
        let zen_gpt = resolve_claude_bridge_with_env(
            "opencode",
            Some("opencode/gpt-5.1-codex"),
            home,
            &HashMap::new(),
            &|_| None,
        )
        .unwrap();
        assert_eq!(zen_gpt.upstream_domain, "opencode.ai");
        assert_eq!(
            zen_gpt.wire_protocol,
            ClaudeBridgeWireProtocol::OpenAiChatCompletions
        );
        assert_eq!(zen_gpt.api_key.as_deref(), Some("oc-zen-secret"));
        assert_eq!(zen_gpt.model_override.as_deref(), Some("gpt-5.1-codex"));

        // 2. OpenCode Zen Claude model -> AnthropicNative + XApiKey
        let zen_claude = resolve_claude_bridge_with_env(
            "opencode",
            Some("claude-sonnet-4-6"),
            home,
            &HashMap::new(),
            &|_| None,
        )
        .unwrap();
        assert_eq!(
            zen_claude.wire_protocol,
            ClaudeBridgeWireProtocol::AnthropicNative
        );
        assert_eq!(zen_claude.auth_scheme, ClaudeBridgeAuthScheme::XApiKey);

        // 3. Custom OpenCode provider with `{env:MYCORP_LLM_KEY}`
        let custom = resolve_claude_bridge_with_env(
            "opencode",
            Some("mycorp/qwen3-235b"),
            home,
            &HashMap::new(),
            &|k| (k == "MYCORP_LLM_KEY").then(|| "corp-token-77".to_string()),
        )
        .unwrap();
        assert_eq!(custom.provider_label, "opencode:mycorp");
        assert_eq!(custom.upstream_domain, "llm.internal.example.com");
        assert_eq!(custom.upstream_addr, "llm.internal.example.com:8443");
        assert_eq!(custom.host_header(), "llm.internal.example.com:8443");
        assert_eq!(custom.api_key.as_deref(), Some("corp-token-77"));
        assert_eq!(
            custom.extra_headers,
            vec![("X-Team".to_string(), "platform".to_string())]
        );
    }

    #[test]
    fn resolves_builtin_providers_and_custom_urls_and_errors_cleanly() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let mut secrets = HashMap::new();
        secrets.insert("OPENROUTER_API_KEY".to_string(), "sk-or-123".to_string());
        secrets.insert("OPENAI_API_KEY".to_string(), "sk-proj-456".to_string());
        secrets.insert("GEMINI_API_KEY".to_string(), "AIza-789".to_string());

        let or_cfg = resolve_claude_bridge_with_env(
            "openrouter",
            Some("google/gemini-2.5-pro"),
            home,
            &secrets,
            &|_| None,
        )
        .unwrap();
        assert_eq!(or_cfg.wire_protocol, ClaudeBridgeWireProtocol::AnthropicNative);
        assert_eq!(or_cfg.upstream_domain, "openrouter.ai");
        assert_eq!(or_cfg.base_path, "/api");
        assert_eq!(or_cfg.model_override.as_deref(), Some("google/gemini-2.5-pro"));

        let oa_cfg =
            resolve_claude_bridge_with_env("openai", None, home, &secrets, &|_| None).unwrap();
        assert_eq!(
            oa_cfg.wire_protocol,
            ClaudeBridgeWireProtocol::OpenAiChatCompletions
        );
        assert_eq!(oa_cfg.model_override.as_deref(), Some("gpt-4.1"));

        let gem_cfg =
            resolve_claude_bridge_with_env("gemini", None, home, &secrets, &|_| None).unwrap();
        assert_eq!(
            gem_cfg.upstream_domain,
            "generativelanguage.googleapis.com"
        );
        assert_eq!(gem_cfg.base_path, "/v1beta/openai");

        let ollama_cfg = resolve_claude_bridge_with_env(
            "ollama",
            Some("qwen3-coder:32b"),
            home,
            &HashMap::new(),
            &|_| None,
        )
        .unwrap();
        assert!(ollama_cfg.allow_local_upstream);
        assert!(!ollama_cfg.use_tls);
        assert_eq!(ollama_cfg.upstream_addr, "127.0.0.1:11434");
        assert_eq!(ollama_cfg.auth_scheme, ClaudeBridgeAuthScheme::None);

        let custom_local = resolve_claude_bridge_with_env(
            "http://127.0.0.1:8000/v1",
            Some("local-model"),
            home,
            &HashMap::new(),
            &|_| None,
        )
        .unwrap();
        assert!(custom_local.allow_local_upstream);
        assert!(!custom_local.use_tls);
        assert_eq!(
            custom_local.wire_protocol,
            ClaudeBridgeWireProtocol::OpenAiChatCompletions
        );

        let custom_ant = resolve_claude_bridge_with_env(
            "anthropic+https://proxy.example.com/claude",
            None,
            home,
            &HashMap::new(),
            &|k| (k == "AOS_VIA_API_KEY").then(|| "tok-1".to_string()),
        )
        .unwrap();
        assert_eq!(
            custom_ant.wire_protocol,
            ClaudeBridgeWireProtocol::AnthropicNative
        );
        assert_eq!(custom_ant.base_path, "/claude");
        assert_eq!(custom_ant.api_key.as_deref(), Some("tok-1"));

        let err_key = resolve_claude_bridge_with_env(
            "deepseek",
            None,
            home,
            &HashMap::new(),
            &|_| None,
        )
        .unwrap_err()
        .to_string();
        assert!(err_key.contains("DEEPSEEK_API_KEY"), "{err_key}");

        let err_ollama =
            resolve_claude_bridge_with_env("ollama", None, home, &HashMap::new(), &|_| None)
                .unwrap_err()
                .to_string();
        assert!(err_ollama.contains("--model"), "{err_ollama}");
    }

    #[test]
    fn resolves_opencode_go_subscription_from_config_and_direct_flag() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        std::fs::create_dir_all(home.join(".config/opencode")).unwrap();
        std::fs::create_dir_all(home.join(".local/share/opencode")).unwrap();
        std::fs::write(
            home.join(".local/share/opencode/auth.json"),
            r#"{"opencode-go":{"type":"api","key":"oc-go-sub-secret"}}"#,
        )
        .unwrap();

        // 1. `--via opencode` with only auth.json["opencode-go"] (no opencode.json) auto-selects opencode-go.
        let auto_go =
            resolve_claude_bridge_with_env("opencode", None, home, &HashMap::new(), &|_| None)
                .unwrap();
        assert_eq!(auto_go.provider_label, "opencode-go");
        assert_eq!(auto_go.upstream_domain, "opencode.ai");
        assert_eq!(auto_go.base_path, "/zen/go/v1");
        assert_eq!(
            auto_go.wire_protocol,
            ClaudeBridgeWireProtocol::OpenAiChatCompletions
        );
        assert_eq!(auto_go.auth_scheme, ClaudeBridgeAuthScheme::Bearer);
        assert_eq!(auto_go.api_key.as_deref(), Some("oc-go-sub-secret"));
        assert_eq!(auto_go.model_override.as_deref(), Some("glm-5"));

        // 2. `--via opencode` with opencode.json `"model": "opencode-go/kimi-k2.5"`.
        std::fs::write(
            home.join(".config/opencode/opencode.json"),
            r#"{"model":"opencode-go/kimi-k2.5"}"#,
        )
        .unwrap();
        let cfg_go =
            resolve_claude_bridge_with_env("opencode", None, home, &HashMap::new(), &|_| None)
                .unwrap();
        assert_eq!(cfg_go.provider_label, "opencode-go");
        assert_eq!(cfg_go.base_path, "/zen/go/v1");
        assert_eq!(cfg_go.model_override.as_deref(), Some("kimi-k2.5"));

        // 3. Direct `--via opencode-go --model minimax-m2.5` falling back to OPENCODE_API_KEY.
        let empty_tmp = tempfile::tempdir().unwrap();
        let mm_go = resolve_claude_bridge_with_env(
            "opencode-go",
            Some("minimax-m2.5"),
            empty_tmp.path(),
            &HashMap::new(),
            &|k| (k == "OPENCODE_API_KEY").then(|| "oc-shared-key".to_string()),
        )
        .unwrap();
        assert_eq!(mm_go.provider_label, "opencode-go");
        assert_eq!(mm_go.base_path, "/zen/go/v1");
        assert_eq!(mm_go.wire_protocol, ClaudeBridgeWireProtocol::AnthropicNative);
        assert_eq!(mm_go.auth_scheme, ClaudeBridgeAuthScheme::XApiKey);
        assert_eq!(mm_go.api_key.as_deref(), Some("oc-shared-key"));
        assert_eq!(mm_go.model_override.as_deref(), Some("minimax-m2.5"));
    }

    #[test]
    fn resolves_chatgpt_codex_oauth_from_codex_cli_and_opencode_auth() {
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

        let claims = serde_json::json!({
            "exp": 1_950_000_000i64,
            "https://api.openai.com/auth": {
                "chatgpt_account_id": "acct-jwt-123"
            }
        });
        let jwt = format!(
            "{}.{}.sig",
            b64url_encode(b"{\"alg\":\"RS256\"}"),
            b64url_encode(claims.to_string().as_bytes())
        );

        // 1. `--via codex` reading `~/.codex/auth.json` (JWT claim extraction) + `--via chatgpt` alias.
        let tmp_codex = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp_codex.path().join(".codex")).unwrap();
        std::fs::write(
            tmp_codex.path().join(".codex/auth.json"),
            serde_json::json!({
                "tokens": {
                    "access_token": jwt,
                    "refresh_token": "rt-codex-1"
                }
            })
            .to_string(),
        )
        .unwrap();

        for via_flag in ["codex", "chatgpt"] {
            let cfg = resolve_claude_bridge_with_env(
                via_flag,
                None,
                tmp_codex.path(),
                &HashMap::new(),
                &|_| None,
            )
            .unwrap();
            assert_eq!(cfg.provider_label, "codex");
            assert_eq!(
                cfg.wire_protocol,
                ClaudeBridgeWireProtocol::OpenAiCodexResponses
            );
            assert_eq!(cfg.upstream_domain, "chatgpt.com");
            assert_eq!(cfg.base_path, "/backend-api/codex");
            assert_eq!(cfg.api_key.as_deref(), Some(jwt.as_str()));
            assert_eq!(cfg.model_override.as_deref(), Some("gpt-5.1-codex"));
            assert!(cfg
                .extra_headers
                .contains(&("chatgpt-account-id".to_string(), "acct-jwt-123".to_string())));
            let refresh = cfg.oauth_refresh.as_ref().unwrap();
            assert_eq!(refresh.refresh_token, "rt-codex-1");
            assert_eq!(refresh.expires_at_ms, Some(1_950_000_000_000));
            assert_eq!(refresh.persist_format.as_deref(), Some("codex_auth_json"));
        }

        // 2. `--via opencode` auto-detecting `~/.local/share/opencode/auth.json` `"openai": {"type": "oauth"}`
        //    with `opencode.json` `"model": "openai/gpt-5.3-codex"`.
        let tmp_oc = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp_oc.path().join(".config/opencode")).unwrap();
        std::fs::create_dir_all(tmp_oc.path().join(".local/share/opencode")).unwrap();
        std::fs::write(
            tmp_oc.path().join(".config/opencode/opencode.json"),
            r#"{"model":"openai/gpt-5.3-codex"}"#,
        )
        .unwrap();
        std::fs::write(
            tmp_oc.path().join(".local/share/opencode/auth.json"),
            serde_json::json!({
                "openai": {
                    "type": "oauth",
                    "access": jwt,
                    "refresh": "rt-oc-oauth-1",
                    "expires": 1_960_000_000_000i64,
                    "accountId": "acct-oc-77"
                }
            })
            .to_string(),
        )
        .unwrap();

        let oc_cfg = resolve_claude_bridge_with_env(
            "opencode",
            None,
            tmp_oc.path(),
            &HashMap::new(),
            &|_| None,
        )
        .unwrap();
        assert_eq!(oc_cfg.provider_label, "opencode:codex");
        assert_eq!(
            oc_cfg.wire_protocol,
            ClaudeBridgeWireProtocol::OpenAiCodexResponses
        );
        assert_eq!(oc_cfg.model_override.as_deref(), Some("gpt-5.3-codex"));
        assert!(oc_cfg
            .extra_headers
            .contains(&("chatgpt-account-id".to_string(), "acct-oc-77".to_string())));
        let oc_refresh = oc_cfg.oauth_refresh.as_ref().unwrap();
        assert_eq!(
            oc_refresh.persist_format.as_deref(),
            Some("opencode_auth_json:openai")
        );

        // 3. Missing credentials gives an actionable error.
        let empty = tempfile::tempdir().unwrap();
        let err = resolve_claude_bridge_with_env("codex", None, empty.path(), &HashMap::new(), &|_| None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("codex login"), "{err}");
        assert!(err.contains("opencode auth login"), "{err}");
    }

    #[test]
    fn rejects_metadata_and_non_routable_ips_and_allows_local_private_upstreams() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();

        for blocked_url in [
            "http://169.254.169.254/v1",
            "http://[::ffff:169.254.169.254]/v1",
            "http://[fe80::1]/v1",
            "http://0.0.0.0/v1",
            "http://[::]/v1",
            "http://[::ffff:0.0.0.0]/v1",
            "http://224.0.0.1/v1",
            "http://255.255.255.255/v1",
            "http://192.0.2.1/v1",
            "http://198.18.0.1/v1",
            "http://[2001:db8::1]/v1",
            "http://[fd00:ec2::254]/v1",
            "https://example.com/v1\r\nX-Injected: 1",
            "https://example.com/v1\0",
        ] {
            let err = resolve_claude_bridge_with_env(
                blocked_url,
                None,
                home,
                &HashMap::new(),
                &|_| None,
            )
            .unwrap_err();
            assert!(
                !err.to_string().is_empty(),
                "expected error for blocked URL {blocked_url}"
            );
        }

        for local_url in [
            "http://127.0.0.1:8080/v1",
            "http://10.0.0.5/v1",
            "http://172.16.0.1/v1",
            "http://192.168.1.5/v1",
            "http://[::1]:8080/v1",
            "http://[::ffff:127.0.0.1]:8080/v1",
            "http://[::ffff:10.0.0.5]/v1",
            "http://[fd12:3456::1]:8080/v1",
            "http://localhost:8080/v1",
            "http://mybox.local/v1",
        ] {
            let cfg = resolve_claude_bridge_with_env(
                local_url,
                None,
                home,
                &HashMap::new(),
                &|_| None,
            )
            .unwrap_or_else(|e| panic!("expected {local_url} to succeed: {e}"));
            assert!(
                cfg.allow_local_upstream,
                "expected allow_local_upstream == true for {local_url}"
            );
        }

        for public_url in ["https://api.example.com/v1", "https://8.8.8.8/v1"] {
            let cfg = resolve_claude_bridge_with_env(
                public_url,
                None,
                home,
                &HashMap::new(),
                &|_| None,
            )
            .unwrap();
            assert!(
                !cfg.allow_local_upstream,
                "expected allow_local_upstream == false for {public_url}"
            );
        }
    }

    #[test]
    fn ollama_allow_local_upstream_follows_ollama_host() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();

        let remote = resolve_claude_bridge_with_env(
            "ollama",
            Some("qwen3:32b"),
            home,
            &HashMap::new(),
            &|k| (k == "OLLAMA_HOST").then(|| "https://ollama.example.com".to_string()),
        )
        .unwrap();
        assert!(!remote.allow_local_upstream);
        assert!(remote.use_tls);
        assert_eq!(remote.upstream_domain, "ollama.example.com");

        let local = resolve_claude_bridge_with_env(
            "ollama",
            Some("qwen3:32b"),
            home,
            &HashMap::new(),
            &|k| (k == "OLLAMA_HOST").then(|| "127.0.0.1:11434".to_string()),
        )
        .unwrap();
        assert!(local.allow_local_upstream);
        assert!(!local.use_tls);
        assert_eq!(local.upstream_addr, "127.0.0.1:11434");

        let metadata_err = resolve_claude_bridge_with_env(
            "ollama",
            Some("qwen3:32b"),
            home,
            &HashMap::new(),
            &|k| (k == "OLLAMA_HOST").then(|| "http://169.254.169.254".to_string()),
        )
        .unwrap_err();
        assert!(
            metadata_err.to_string().contains("blocked upstream IP"),
            "{metadata_err}"
        );
    }

    #[test]
    fn opencode_extra_headers_drops_crlf_and_nul_injections() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        std::fs::create_dir_all(home.join(".config/opencode")).unwrap();
        std::fs::write(
            home.join(".config/opencode/opencode.json"),
            serde_json::json!({
                "provider": {
                    "custom": {
                        "options": {
                            "baseURL": "https://llm.example.com/v1",
                            "headers": {
                                "X-Safe": "ok",
                                "X-Literal-Crlf": "val\r\nX-Injected: evil",
                                "X-Env-Crlf": "{env:EVIL_HDR}",
                                "X-Nul": "val\0tail",
                                "Bad:Name": "nope"
                            }
                        }
                    }
                }
            })
            .to_string(),
        )
        .unwrap();

        let cfg = resolve_claude_bridge_with_env(
            "opencode",
            Some("custom/model-a"),
            home,
            &HashMap::new(),
            &|k| (k == "EVIL_HDR").then(|| "a\r\nX-Bypass: 1".to_string()),
        )
        .unwrap();
        assert_eq!(
            cfg.extra_headers,
            vec![("X-Safe".to_string(), "ok".to_string())]
        );
    }

    #[test]
    fn opencode_requires_credentials_unless_explicit_free_model_is_resolved() {
        let tmp = tempfile::tempdir().unwrap();
        let empty = tmp.path();

        // Missing auth + default model -> fails fast with clear login guidance.
        let err = resolve_claude_bridge_with_env("opencode", None, empty, &HashMap::new(), &|_| None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("opencode auth login"), "{err}");
        assert!(err.contains("OPENCODE_API_KEY"), "{err}");

        // Missing auth + explicit paid model -> fails fast.
        let err_paid = resolve_claude_bridge_with_env(
            "opencode",
            Some("claude-sonnet-4-6"),
            empty,
            &HashMap::new(),
            &|_| None,
        )
        .unwrap_err()
        .to_string();
        assert!(err_paid.contains("opencode auth login"), "{err_paid}");

        // Explicit anonymous/free models succeed with `ClaudeBridgeAuthScheme::None`.
        for free_model in ["minimax-m2.5-free", "opencode/big-pickle", "glm-4.7:free"] {
            let cfg = resolve_claude_bridge_with_env(
                "opencode",
                Some(free_model),
                empty,
                &HashMap::new(),
                &|_| None,
            )
            .unwrap_or_else(|e| panic!("free model {free_model} should resolve: {e}"));
            assert_eq!(cfg.auth_scheme, ClaudeBridgeAuthScheme::None);
        }
    }

    #[test]
    fn misplaced_claude_via_flags_and_non_claude_warnings_are_detected() {
        let hint = detect_misplaced_claude_via_flag(&[
            "claude".to_string(),
            "--opencode".to_string(),
        ])
        .expect("claude --opencode must produce hint");
        assert!(
            hint.contains("Did you mean: aegis-os run --via opencode -- claude?"),
            "{hint}"
        );

        let via_hint = detect_misplaced_claude_via_flag(&[
            "/usr/local/bin/claude".to_string(),
            "--via".to_string(),
            "deepseek".to_string(),
        ])
        .expect("claude --via must produce hint");
        assert!(via_hint.contains("--via"), "{via_hint}");

        assert!(
            detect_misplaced_claude_via_flag(&["opencode".to_string(), "--opencode".to_string()])
                .is_none()
        );
        assert!(
            detect_misplaced_claude_via_flag(&["claude".to_string(), "--model".to_string(), "sonnet".to_string()])
                .is_none()
        );

        let tmp = tempfile::tempdir().unwrap();
        let bridge = resolve_claude_bridge_with_env(
            "http://127.0.0.1:8000/v1",
            Some("qwen3"),
            tmp.path(),
            &HashMap::new(),
            &|_| None,
        )
        .unwrap();
        let warn = warn_via_with_non_claude_command(&["codex".to_string()], &bridge)
            .expect("non-claude binary with --via must warn");
        assert!(warn.contains("codex") && warn.contains("--via"), "{warn}");
        assert!(warn_via_with_non_claude_command(&["claude".to_string()], &bridge).is_none());
    }

    #[test]
    fn probes_openai_v1_models_and_formats_missing_model_warnings() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let mut bind_candidates = Vec::new();
        if let Ok(raw) = std::env::var("AOS_LOOPBACK_PORTS") {
            for p in raw.split(',').filter_map(|s| s.trim().parse::<u16>().ok()).filter(|p| *p > 0) {
                bind_candidates.push(format!("127.0.0.1:{p}"));
            }
        }
        bind_candidates.push("127.0.0.1:0".to_string());
        let listener = bind_candidates
            .into_iter()
            .find_map(|addr| TcpListener::bind(&addr).ok())
            .expect("bind loopback mock /v1/models server");
        let addr = listener.local_addr().unwrap();

        let srv = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut req_buf = [0u8; 512];
                let _ = stream.read(&mut req_buf);
                let body = r#"{"object":"list","data":[{"id":"qwen3-coder:32b"},{"id":"llama3.2"}]}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let models = probe_v1_models_blocking(
            &addr.to_string(),
            "/v1",
            None,
            std::time::Duration::from_millis(500),
        );
        let _ = srv.join();
        assert_eq!(models, vec!["qwen3-coder:32b", "llama3.2"]);

        let custom_warn = format_custom_url_missing_model_warning("http://127.0.0.1:8000/v1", &models);
        assert!(custom_warn.contains("--model"), "{custom_warn}");
        assert!(custom_warn.contains("qwen3-coder:32b"), "{custom_warn}");

        let ollama_err = format_ollama_missing_model_error("http://127.0.0.1:11434", &models);
        assert!(ollama_err.contains("--model"), "{ollama_err}");
        assert!(ollama_err.contains("qwen3-coder:32b"), "{ollama_err}");
    }
}
