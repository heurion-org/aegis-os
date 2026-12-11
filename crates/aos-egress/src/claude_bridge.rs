//! Claude Harness Model Bridge (`/__aegis/base/claude-bridge/...`)
//!
//! Enables running `claude` (Claude Code) inside an Aegis OS sandbox against any alternative
//! upstream provider or model without modifying host `~/.claude` configs or exposing real API keys
//! inside the sandbox:
//! - Tier 1 (`AnthropicNative`): forwards Anthropic `/v1/messages` natively with host-side auth,
//!   header sanitization, and optional model alias rewriting.
//! - Tier 2 (`OpenAiChatCompletions`): translates Anthropic `/v1/messages` requests (system blocks,
//!   images, tools, `tool_use`/`tool_result`, thinking/stop sequences) into OpenAI
//!   `/v1/chat/completions` and translates both buffered JSON and streaming SSE responses back into
//!   Anthropic Messages format.

use crate::breaker::UsageReport;
use crate::pseudonym::PseudonymSessionTable;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap};

pub const CLAUDE_BRIDGE_PREFIX: &str = "/__aegis/base/claude-bridge";
pub const OPENAI_CODEX_OAUTH_CLIENT_ID: &str = "app_EMoamEEZ73f0CkXaXp7hrann";
pub const OPENAI_CODEX_OAUTH_TOKEN_URL: &str = "https://auth.openai.com/oauth/token";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaudeBridgeWireProtocol {
    AnthropicNative,
    OpenAiChatCompletions,
    OpenAiCodexResponses,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaudeBridgeAuthScheme {
    Bearer,
    XApiKey,
    None,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaudeBridgeOAuthRefresh {
    pub token_url: String,
    pub client_id: String,
    pub refresh_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persist_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persist_format: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaudeBridgeConfig {
    pub provider_label: String,
    pub wire_protocol: ClaudeBridgeWireProtocol,
    pub upstream_domain: String,
    pub upstream_addr: String,
    pub use_tls: bool,
    pub allow_local_upstream: bool,
    pub base_path: String,
    pub auth_scheme: ClaudeBridgeAuthScheme,
    pub api_key: Option<String>,
    pub model_override: Option<String>,
    #[serde(default)]
    pub extra_headers: Vec<(String, String)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth_refresh: Option<ClaudeBridgeOAuthRefresh>,
}

impl ClaudeBridgeConfig {
    /// Returns the HTTP `Host` header value for the configured upstream.
    pub fn host_header(&self) -> String {
        let default_port = if self.use_tls { 443 } else { 80 };
        let expected_default = format!("{}:{default_port}", self.upstream_domain);
        if self.upstream_addr == expected_default {
            self.upstream_domain.clone()
        } else {
            self.upstream_addr.clone()
        }
    }
}

/// Extract origin path + optional query from an HTTP request target (`origin-form` or `absolute-form`).
fn extract_origin_path_and_query(raw_target: &str) -> String {
    let trimmed = raw_target.trim();
    if let Some(after_scheme) = trimmed.split_once("://").map(|(_, rest)| rest) {
        if let Some(slash_idx) = after_scheme.find('/') {
            return after_scheme[slash_idx..].to_string();
        }
        return "/".to_string();
    }
    if trimmed.is_empty() {
        "/".to_string()
    } else if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    }
}

/// Matches `/__aegis/base/claude-bridge` or `/__aegis/base/claude-bridge/...` and returns the
/// remaining subpath + optional query string (defaulting to `"/"`).
pub fn claude_bridge_route(raw_target: &str) -> Option<String> {
    let origin = extract_origin_path_and_query(raw_target);
    let (path_only, query_suffix) = match origin.split_once('?') {
        Some((p, q)) => (p, format!("?{q}")),
        None => (origin.as_str(), String::new()),
    };
    if path_only == CLAUDE_BRIDGE_PREFIX {
        return Some(format!("/{query_suffix}"));
    }
    if let Some(rest) = path_only.strip_prefix(&format!("{CLAUDE_BRIDGE_PREFIX}/")) {
        let sub = if rest.is_empty() {
            "/".to_string()
        } else {
            format!("/{rest}")
        };
        return Some(format!("{sub}{query_suffix}"));
    }
    None
}

/// Cleanly joins an upstream `base_path` and incoming Anthropic `subpath`, deduplicating `/v1` when
/// `base_path` already ends with `/v1` and `subpath` begins with `/v1/`.
pub fn join_anthropic_path(base_path: &str, incoming_subpath: &str) -> String {
    let (sub_path_only, query_suffix) = match incoming_subpath.split_once('?') {
        Some((p, q)) => (p, format!("?{q}")),
        None => (incoming_subpath, String::new()),
    };
    let base_trimmed = base_path.trim_end_matches('/');
    let sub_trimmed = sub_path_only.trim_start_matches('/');
    let effective_sub = if base_trimmed.ends_with("/v1") && sub_trimmed.starts_with("v1/") {
        &sub_trimmed[3..]
    } else if base_trimmed.ends_with("/v1") && sub_trimmed == "v1" {
        ""
    } else {
        sub_trimmed
    };

    let joined = match (base_trimmed.is_empty(), effective_sub.is_empty()) {
        (true, true) => "/".to_string(),
        (true, false) => format!("/{effective_sub}"),
        (false, true) => {
            if base_trimmed.starts_with('/') {
                base_trimmed.to_string()
            } else {
                format!("/{base_trimmed}")
            }
        }
        (false, false) => {
            let prefix = if base_trimmed.starts_with('/') {
                base_trimmed.to_string()
            } else {
                format!("/{base_trimmed}")
            };
            format!("{prefix}/{effective_sub}")
        }
    };
    format!("{joined}{query_suffix}")
}

/// Joins an OpenAI-compatible `base_path` with `/chat/completions`, defaulting empty/`/` to
/// `/v1/chat/completions`.
pub fn join_openai_chat_path(base_path: &str) -> String {
    let trimmed = base_path.trim_end_matches('/');
    if trimmed.is_empty() {
        return "/v1/chat/completions".to_string();
    }
    let normalized = if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    };
    if normalized.ends_with("/chat/completions") {
        normalized
    } else {
        format!("{normalized}/chat/completions")
    }
}

fn apply_bridge_auth_and_extra_headers(
    headers: &mut HashMap<String, String>,
    cfg: &ClaudeBridgeConfig,
) {
    if let Some(ref key) = cfg.api_key {
        let trimmed = key.trim();
        if !trimmed.is_empty() {
            match cfg.auth_scheme {
                ClaudeBridgeAuthScheme::Bearer => {
                    headers.insert("Authorization".to_string(), format!("Bearer {trimmed}"));
                }
                ClaudeBridgeAuthScheme::XApiKey => {
                    headers.insert("x-api-key".to_string(), trimmed.to_string());
                }
                ClaudeBridgeAuthScheme::None => {}
            }
        }
    }
    for (k, v) in &cfg.extra_headers {
        let key = k.trim();
        if !key.is_empty() {
            headers.insert(key.to_string(), v.clone());
        }
    }
}

/// Builds upstream HTTP headers for Tier 1 (`AnthropicNative`) requests, stripping client dummy
/// auth/OAuth beta flags and applying host-side provider credentials.
pub fn build_anthropic_upstream_headers(
    incoming: &HashMap<String, String>,
    cfg: &ClaudeBridgeConfig,
) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let mut has_anthropic_version = false;
    for (k, v) in incoming {
        let low = k.to_ascii_lowercase();
        if matches!(
            low.as_str(),
            "host"
                | "connection"
                | "proxy-connection"
                | "content-length"
                | "transfer-encoding"
                | "accept-encoding"
                | "authorization"
                | "x-api-key"
        ) || low.starts_with("x-aegis-")
        {
            continue;
        }
        if low == "anthropic-beta" {
            let filtered: Vec<&str> = v
                .split(',')
                .map(str::trim)
                .filter(|tok| !tok.is_empty() && !tok.eq_ignore_ascii_case("oauth-2025-04-20"))
                .collect();
            if !filtered.is_empty() {
                out.insert(k.clone(), filtered.join(","));
            }
            continue;
        }
        if low == "anthropic-version" {
            has_anthropic_version = true;
        }
        out.insert(k.clone(), v.clone());
    }
    if !has_anthropic_version {
        out.insert("anthropic-version".to_string(), "2023-06-01".to_string());
    }
    apply_bridge_auth_and_extra_headers(&mut out, cfg);
    out
}

/// Builds upstream HTTP headers for Tier 2 (`OpenAiChatCompletions`) requests.
pub fn build_openai_upstream_headers(cfg: &ClaudeBridgeConfig) -> HashMap<String, String> {
    let mut out = HashMap::new();
    out.insert("Content-Type".to_string(), "application/json".to_string());
    out.insert(
        "Accept".to_string(),
        "text/event-stream, application/json".to_string(),
    );
    apply_bridge_auth_and_extra_headers(&mut out, cfg);
    out
}

/// Joins a ChatGPT/Codex backend `base_path` with `/responses`, defaulting empty/`/` to
/// `/backend-api/codex/responses`.
pub fn join_codex_responses_path(base_path: &str) -> String {
    let trimmed = base_path.trim_end_matches('/');
    if trimmed.is_empty() {
        return "/backend-api/codex/responses".to_string();
    }
    let normalized = if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    };
    if normalized.ends_with("/responses") {
        normalized
    } else {
        format!("{normalized}/responses")
    }
}

/// Builds upstream HTTP headers for `OpenAiCodexResponses` (`chatgpt.com/backend-api/codex/responses`).
pub fn build_codex_responses_headers(cfg: &ClaudeBridgeConfig) -> HashMap<String, String> {
    let mut out = HashMap::new();
    out.insert("Content-Type".to_string(), "application/json".to_string());
    out.insert("Accept".to_string(), "text/event-stream".to_string());
    out.insert("originator".to_string(), "codex_cli_rs".to_string());
    out.insert("User-Agent".to_string(), "codex_cli_rs/0.1.0".to_string());
    out.insert(
        "OpenAI-Beta".to_string(),
        "responses=experimental".to_string(),
    );
    apply_bridge_auth_and_extra_headers(&mut out, cfg);
    out
}

fn decode_base64url_no_pad(input: &str) -> Option<Vec<u8>> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'-' | b'+' => Some(62),
            b'_' | b'/' => Some(63),
            _ => None,
        }
    }
    let clean: Vec<u8> = input
        .bytes()
        .filter(|&b| b != b'=' && !b.is_ascii_whitespace())
        .collect();
    if clean.is_empty() || clean.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity((clean.len() * 3) / 4);
    for chunk in clean.chunks(4) {
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        out.push((a << 2) | (b >> 4));
        if chunk.len() >= 3 {
            let c = val(chunk[2])?;
            out.push((b << 4) | (c >> 2));
            if chunk.len() == 4 {
                let d = val(chunk[3])?;
                out.push((c << 6) | d);
            }
        }
    }
    Some(out)
}

/// Decodes the JSON payload of a JWT without verifying signatures (for reading `exp` /
/// `chatgpt_account_id` claims from host-held OAuth tokens).
pub fn decode_jwt_payload_claims(jwt: &str) -> Option<Value> {
    let mut parts = jwt.trim().split('.');
    let _hdr = parts.next()?;
    let payload_b64 = parts.next()?;
    let decoded = decode_base64url_no_pad(payload_b64)?;
    serde_json::from_slice::<Value>(&decoded).ok()
}

pub fn extract_chatgpt_account_id_from_jwt(jwt: &str) -> Option<String> {
    let claims = decode_jwt_payload_claims(jwt)?;
    claims
        .pointer("/https:~1~1api.openai.com~1auth/chatgpt_account_id")
        .or_else(|| claims.get("chatgpt_account_id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

pub fn extract_jwt_exp_ms(jwt: &str) -> Option<i64> {
    let claims = decode_jwt_payload_claims(jwt)?;
    let exp_secs = claims.get("exp").and_then(Value::as_i64)?;
    exp_secs.checked_mul(1000)
}

/// Best-effort atomic `0600` persistence of refreshed OAuth tokens on the host (`~/.codex/auth.json`
/// or `~/.local/share/opencode/auth.json`), refusing symlinks.
pub fn persist_refreshed_oauth_tokens(
    refresh: &ClaudeBridgeOAuthRefresh,
    new_access: &str,
    new_refresh: Option<&str>,
    new_id_token: Option<&str>,
    new_expires_ms: Option<i64>,
    account_id: Option<&str>,
) {
    let Some(ref path_str) = refresh.persist_path else {
        return;
    };
    let Some(ref fmt) = refresh.persist_format else {
        return;
    };
    let path = std::path::Path::new(path_str);
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return;
    }
    let Ok(raw) = std::fs::read_to_string(path) else {
        return;
    };
    let Ok(mut root) = serde_json::from_str::<Value>(&raw) else {
        return;
    };

    let updated = if fmt == "codex_auth_json" {
        if let Some(tokens) = root.get_mut("tokens").and_then(Value::as_object_mut) {
            tokens.insert("access_token".to_string(), json!(new_access));
            if let Some(rt) = new_refresh {
                tokens.insert("refresh_token".to_string(), json!(rt));
            }
            if let Some(id_tok) = new_id_token {
                tokens.insert("id_token".to_string(), json!(id_tok));
            }
            if let Some(acct) = account_id {
                tokens.insert("account_id".to_string(), json!(acct));
            }
            if let Some(obj) = root.as_object_mut() {
                obj.insert(
                    "last_refresh".to_string(),
                    json!(chrono::Utc::now().to_rfc3339()),
                );
            }
            true
        } else {
            false
        }
    } else if let Some(prov_key) = fmt.strip_prefix("opencode_auth_json:") {
        if let Some(root_map) = root.as_object_mut() {
            let entry_opt = root_map
                .iter_mut()
                .find(|(k, _)| k.eq_ignore_ascii_case(prov_key))
                .map(|(_, v)| v);
            if let Some(entry) = entry_opt.and_then(Value::as_object_mut) {
                entry.insert("access".to_string(), json!(new_access));
                if let Some(rt) = new_refresh {
                    entry.insert("refresh".to_string(), json!(rt));
                }
                if let Some(exp) = new_expires_ms {
                    entry.insert("expires".to_string(), json!(exp));
                }
                if let Some(acct) = account_id {
                    entry.insert("accountId".to_string(), json!(acct));
                }
                true
            } else {
                false
            }
        } else {
            false
        }
    } else {
        false
    };

    if !updated {
        return;
    }
    let Ok(mut serialized) = serde_json::to_vec_pretty(&root) else {
        return;
    };
    serialized.push(b'\n');
    let tmp_path = path.with_extension("json.tmp.aos");
    if std::fs::symlink_metadata(&tmp_path).is_ok_and(|m| m.file_type().is_symlink()) {
        return;
    }
    if std::fs::write(&tmp_path, &serialized).is_ok() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600));
        }
        let _ = std::fs::rename(&tmp_path, path);
    }
}

/// Rewrites `"model"` inside an Anthropic JSON request body when `model_override` is configured.
pub fn rewrite_anthropic_model_in_body(body: &[u8], model_override: Option<&str>) -> Option<Vec<u8>> {
    let model = model_override.map(str::trim).filter(|m| !m.is_empty())?;
    let mut val: Value = serde_json::from_slice(body).ok()?;
    let obj = val.as_object_mut()?;
    obj.insert("model".to_string(), Value::String(model.to_string()));
    serde_json::to_vec(&val).ok()
}

/// Handles auxiliary Claude Code endpoints locally when targeting an OpenAI-compatible backend
/// so count_tokens / model listing / telemetry probes never fail with upstream 404s.
pub fn maybe_handle_auxiliary_endpoint(
    method: &str,
    subpath: &str,
    body: &[u8],
    cfg: &ClaudeBridgeConfig,
) -> Option<(u16, String)> {
    let path_only = subpath.split('?').next().unwrap_or(subpath);
    if path_only.starts_with("/api/event_logging") {
        return Some((200, "{}".to_string()));
    }
    if method.eq_ignore_ascii_case("POST")
        && matches!(path_only, "/v1/messages/count_tokens" | "/messages/count_tokens")
    {
        let est = (body.len() / 4).max(1);
        return Some((200, json!({ "input_tokens": est }).to_string()));
    }
    if method.eq_ignore_ascii_case("GET") && matches!(path_only, "/v1/models" | "/models") {
        let model_id = cfg
            .model_override
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("claude-bridge");
        let payload = json!({
            "data": [
                {
                    "id": model_id,
                    "type": "model",
                    "display_name": model_id,
                }
            ],
            "has_more": false,
            "first_id": model_id,
            "last_id": model_id,
        });
        return Some((200, payload.to_string()));
    }
    None
}

fn extract_text_from_anthropic_content(val: &Value) -> String {
    match val {
        Value::String(s) => s.clone(),
        Value::Array(arr) => {
            let mut parts = Vec::new();
            for item in arr {
                if let Some(s) = item.as_str() {
                    if !s.is_empty() {
                        parts.push(s.to_string());
                    }
                    continue;
                }
                let kind = item.get("type").and_then(Value::as_str).unwrap_or("");
                match kind {
                    "text" => {
                        if let Some(t) = item.get("text").and_then(Value::as_str) {
                            if !t.is_empty() {
                                parts.push(t.to_string());
                            }
                        }
                    }
                    "image" => parts.push("[image omitted]".to_string()),
                    _ => {
                        if let Some(t) = item.get("text").and_then(Value::as_str) {
                            if !t.is_empty() {
                                parts.push(t.to_string());
                            }
                        }
                    }
                }
            }
            parts.join("\n")
        }
        _ => String::new(),
    }
}

fn convert_anthropic_image_part_to_openai(block: &Value) -> Option<Value> {
    let source = block.get("source")?;
    let src_type = source.get("type").and_then(Value::as_str).unwrap_or("");
    let url = match src_type {
        "base64" => {
            let media = source
                .get("media_type")
                .and_then(Value::as_str)
                .unwrap_or("image/png");
            let data = source.get("data").and_then(Value::as_str)?;
            format!("data:{media};base64,{data}")
        }
        "url" => source.get("url").and_then(Value::as_str)?.to_string(),
        _ => return None,
    };
    Some(json!({
        "type": "image_url",
        "image_url": { "url": url }
    }))
}

fn uses_openai_max_completion_tokens(cfg: &ClaudeBridgeConfig, model: &str) -> bool {
    if !cfg.upstream_domain.eq_ignore_ascii_case("api.openai.com") {
        return false;
    }
    let m = model.trim().to_ascii_lowercase();
    m.starts_with("o1") || m.starts_with("o3") || m.starts_with("o4") || m.starts_with("gpt-5")
}

/// Translates an Anthropic `/v1/messages` JSON request into an OpenAI `/v1/chat/completions` JSON
/// payload, returning `(body_bytes, effective_model, is_stream)`.
pub fn translate_anthropic_request_to_openai(
    body: &[u8],
    cfg: &ClaudeBridgeConfig,
) -> anyhow::Result<(Vec<u8>, String, bool)> {
    let req: Value = serde_json::from_slice(body)
        .map_err(|e| anyhow::anyhow!("invalid Anthropic JSON request body: {e}"))?;
    let obj = req
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("Anthropic request body must be a JSON object"))?;

    let effective_model = cfg
        .model_override
        .as_deref()
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .or_else(|| obj.get("model").and_then(Value::as_str))
        .unwrap_or("gpt-4.1")
        .to_string();

    let mut messages_out: Vec<Value> = Vec::new();

    if let Some(sys_val) = obj.get("system") {
        let sys_text = extract_text_from_anthropic_content(sys_val);
        if !sys_text.trim().is_empty() {
            messages_out.push(json!({
                "role": "system",
                "content": sys_text,
            }));
        }
    }

    if let Some(msgs) = obj.get("messages").and_then(Value::as_array) {
        for msg in msgs {
            let role = msg.get("role").and_then(Value::as_str).unwrap_or("user");
            let content = match msg.get("content") {
                Some(c) => c,
                None => continue,
            };

            match role {
                "assistant" => match content {
                    Value::String(s) => {
                        messages_out.push(json!({ "role": "assistant", "content": s }));
                    }
                    Value::Array(blocks) => {
                        let mut text_parts: Vec<String> = Vec::new();
                        let mut tool_calls: Vec<Value> = Vec::new();
                        for block in blocks {
                            let btype = block.get("type").and_then(Value::as_str).unwrap_or("");
                            match btype {
                                "text" => {
                                    if let Some(t) = block.get("text").and_then(Value::as_str) {
                                        if !t.is_empty() {
                                            text_parts.push(t.to_string());
                                        }
                                    }
                                }
                                "tool_use" => {
                                    let id = block
                                        .get("id")
                                        .and_then(Value::as_str)
                                        .unwrap_or("call_0");
                                    let name =
                                        block.get("name").and_then(Value::as_str).unwrap_or("");
                                    let input_val = block.get("input").cloned().unwrap_or_else(|| json!({}));
                                    let args_str = serde_json::to_string(&input_val)
                                        .unwrap_or_else(|_| "{}".to_string());
                                    tool_calls.push(json!({
                                        "id": id,
                                        "type": "function",
                                        "function": {
                                            "name": name,
                                            "arguments": args_str,
                                        }
                                    }));
                                }
                                // Skip `thinking` / `redacted_thinking` blocks on OpenAI wire.
                                _ => {}
                            }
                        }
                        let mut assistant_msg = Map::new();
                        assistant_msg.insert("role".to_string(), json!("assistant"));
                        if text_parts.is_empty() {
                            if tool_calls.is_empty() {
                                assistant_msg.insert("content".to_string(), json!(""));
                            } else {
                                assistant_msg.insert("content".to_string(), Value::Null);
                            }
                        } else {
                            assistant_msg
                                .insert("content".to_string(), Value::String(text_parts.join("\n")));
                        }
                        if !tool_calls.is_empty() {
                            assistant_msg
                                .insert("tool_calls".to_string(), Value::Array(tool_calls));
                        }
                        messages_out.push(Value::Object(assistant_msg));
                    }
                    _ => {}
                },
                _ => match content {
                    Value::String(s) => {
                        messages_out.push(json!({ "role": role, "content": s }));
                    }
                    Value::Array(blocks) => {
                        let mut tool_msgs: Vec<Value> = Vec::new();
                        let mut user_parts: Vec<Value> = Vec::new();
                        let mut has_image = false;

                        for block in blocks {
                            let btype = block.get("type").and_then(Value::as_str).unwrap_or("");
                            match btype {
                                "tool_result" => {
                                    let tool_use_id = block
                                        .get("tool_use_id")
                                        .and_then(Value::as_str)
                                        .unwrap_or("");
                                    let is_err = block
                                        .get("is_error")
                                        .and_then(Value::as_bool)
                                        .unwrap_or(false);
                                    let raw_text = block
                                        .get("content")
                                        .map(extract_text_from_anthropic_content)
                                        .unwrap_or_default();
                                    let final_text = if is_err && !raw_text.starts_with("Error:") {
                                        if raw_text.is_empty() {
                                            "Error: tool execution failed".to_string()
                                        } else {
                                            format!("Error: {raw_text}")
                                        }
                                    } else {
                                        raw_text
                                    };
                                    tool_msgs.push(json!({
                                        "role": "tool",
                                        "tool_call_id": tool_use_id,
                                        "content": final_text,
                                    }));
                                }
                                "text" => {
                                    if let Some(t) = block.get("text").and_then(Value::as_str) {
                                        if !t.is_empty() {
                                            user_parts.push(json!({
                                                "type": "text",
                                                "text": t,
                                            }));
                                        }
                                    }
                                }
                                "image" => {
                                    if let Some(img) = convert_anthropic_image_part_to_openai(block) {
                                        has_image = true;
                                        user_parts.push(img);
                                    }
                                }
                                _ => {}
                            }
                        }

                        messages_out.extend(tool_msgs);
                        if !user_parts.is_empty() {
                            if has_image {
                                messages_out.push(json!({
                                    "role": role,
                                    "content": user_parts,
                                }));
                            } else {
                                let joined = user_parts
                                    .iter()
                                    .filter_map(|p| p.get("text").and_then(Value::as_str))
                                    .collect::<Vec<_>>()
                                    .join("\n");
                                messages_out.push(json!({
                                    "role": role,
                                    "content": joined,
                                }));
                            }
                        }
                    }
                    _ => {}
                },
            }
        }
    }

    let mut out = Map::new();
    out.insert("model".to_string(), Value::String(effective_model.clone()));
    out.insert("messages".to_string(), Value::Array(messages_out));

    if let Some(max_tok) = obj.get("max_tokens").and_then(Value::as_u64) {
        if uses_openai_max_completion_tokens(cfg, &effective_model) {
            out.insert("max_completion_tokens".to_string(), json!(max_tok));
        } else {
            out.insert("max_tokens".to_string(), json!(max_tok));
        }
    }
    if let Some(temp) = obj.get("temperature") {
        if temp.is_number() {
            out.insert("temperature".to_string(), temp.clone());
        }
    }
    if let Some(top_p) = obj.get("top_p") {
        if top_p.is_number() {
            out.insert("top_p".to_string(), top_p.clone());
        }
    }
    if let Some(stops) = obj.get("stop_sequences").and_then(Value::as_array) {
        if !stops.is_empty() {
            out.insert("stop".to_string(), Value::Array(stops.clone()));
        }
    }

    if let Some(tools) = obj.get("tools").and_then(Value::as_array) {
        let converted_tools: Vec<Value> = tools
            .iter()
            .filter_map(|tool| {
                let name = tool.get("name").and_then(Value::as_str)?;
                let mut fn_obj = Map::new();
                fn_obj.insert("name".to_string(), Value::String(name.to_string()));
                if let Some(desc) = tool.get("description").and_then(Value::as_str) {
                    fn_obj.insert("description".to_string(), Value::String(desc.to_string()));
                }
                let params = tool
                    .get("input_schema")
                    .cloned()
                    .unwrap_or_else(|| json!({ "type": "object", "properties": {} }));
                fn_obj.insert("parameters".to_string(), params);
                Some(json!({
                    "type": "function",
                    "function": Value::Object(fn_obj),
                }))
            })
            .collect();
        if !converted_tools.is_empty() {
            out.insert("tools".to_string(), Value::Array(converted_tools));
        }
    }

    if let Some(tc) = obj.get("tool_choice") {
        let mapped = match tc.get("type").and_then(Value::as_str) {
            Some("auto") => Some(json!("auto")),
            Some("any") => Some(json!("required")),
            Some("none") => Some(json!("none")),
            Some("tool") => tc.get("name").and_then(Value::as_str).map(|n| {
                json!({
                    "type": "function",
                    "function": { "name": n }
                })
            }),
            _ => None,
        };
        if let Some(val) = mapped {
            out.insert("tool_choice".to_string(), val);
        }
    }

    let is_stream = obj.get("stream").and_then(Value::as_bool).unwrap_or(false);
    out.insert("stream".to_string(), Value::Bool(is_stream));
    if is_stream {
        out.insert("stream_options".to_string(), json!({ "include_usage": true }));
    }

    let bytes = serde_json::to_vec(&Value::Object(out))?;
    Ok((bytes, effective_model, is_stream))
}

fn map_openai_finish_reason(reason: Option<&str>) -> &'static str {
    match reason {
        Some("length") => "max_tokens",
        Some("tool_calls") | Some("function_call") => "tool_use",
        _ => "end_turn",
    }
}

fn restore_str(s: &str, pseudo_table: Option<&PseudonymSessionTable>) -> String {
    match pseudo_table {
        Some(tbl) if tbl.active_count() > 0 => tbl.restore_all_in_str(s, false),
        _ => s.to_string(),
    }
}

fn parse_tool_arguments_value(raw: &str, pseudo_table: Option<&PseudonymSessionTable>) -> Value {
    let restored = restore_str(raw, pseudo_table);
    let trimmed = restored.trim();
    if trimmed.is_empty() {
        return json!({});
    }
    match serde_json::from_str::<Value>(trimmed) {
        Ok(Value::Object(map)) => Value::Object(map),
        Ok(other) => json!({ "value": other }),
        Err(_) => json!({ "raw": restored }),
    }
}

/// Translates a non-streaming OpenAI `/v1/chat/completions` JSON response into an Anthropic
/// `/v1/messages` JSON response + `UsageReport`.
pub fn translate_openai_response_to_anthropic(
    body: &[u8],
    fallback_model: &str,
    pseudo_table: Option<&PseudonymSessionTable>,
) -> anyhow::Result<(Vec<u8>, UsageReport)> {
    let parsed: Value = serde_json::from_slice(body)
        .map_err(|e| anyhow::anyhow!("invalid OpenAI JSON response body: {e}"))?;
    let id = parsed
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("msg_aegis_bridge");
    let model = parsed
        .get("model")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback_model)
        .to_string();

    let choice = parsed
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first());
    let finish_reason = choice
        .and_then(|c| c.get("finish_reason"))
        .and_then(Value::as_str);
    let msg = choice.and_then(|c| c.get("message"));

    let mut content_blocks: Vec<Value> = Vec::new();
    if let Some(m) = msg {
        if let Some(thinking) = m
            .get("reasoning_content")
            .or_else(|| m.get("reasoning"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            content_blocks.push(json!({
                "type": "thinking",
                "thinking": restore_str(thinking, pseudo_table),
            }));
        }
        if let Some(text) = m
            .get("content")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            content_blocks.push(json!({
                "type": "text",
                "text": restore_str(text, pseudo_table),
            }));
        }
        if let Some(tool_calls) = m.get("tool_calls").and_then(Value::as_array) {
            for (idx, tc) in tool_calls.iter().enumerate() {
                let tc_id = tc
                    .get("id")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("toolu_bridge_{idx}"));
                let name = tc
                    .pointer("/function/name")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let raw_args = tc
                    .pointer("/function/arguments")
                    .and_then(Value::as_str)
                    .unwrap_or("{}");
                let input = parse_tool_arguments_value(raw_args, pseudo_table);
                content_blocks.push(json!({
                    "type": "tool_use",
                    "id": tc_id,
                    "name": name,
                    "input": input,
                }));
            }
        }
    }
    if content_blocks.is_empty() {
        content_blocks.push(json!({ "type": "text", "text": "" }));
    }

    let input_tokens = parsed
        .pointer("/usage/prompt_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let output_tokens = parsed
        .pointer("/usage/completion_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let cached_input_tokens = parsed
        .pointer("/usage/prompt_tokens_details/cached_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(0);

    let stop_reason = map_openai_finish_reason(finish_reason);
    let anthropic_resp = json!({
        "id": id,
        "type": "message",
        "role": "assistant",
        "model": model,
        "content": content_blocks,
        "stop_reason": stop_reason,
        "stop_sequence": Value::Null,
        "usage": {
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
            "cache_read_input_tokens": cached_input_tokens,
        }
    });

    let report = UsageReport {
        model,
        input_tokens,
        output_tokens,
        cached_input_tokens,
    };
    Ok((serde_json::to_vec(&anthropic_resp)?, report))
}

/// Translates an OpenAI HTTP error payload into an Anthropic error payload.
pub fn translate_openai_error_to_anthropic(status: u16, body: &[u8]) -> Vec<u8> {
    let err_type = match status {
        401 | 403 => "authentication_error",
        404 => "not_found_error",
        429 => "rate_limit_error",
        400 | 422 => "invalid_request_error",
        500..=599 => "api_error",
        _ => "api_error",
    };
    let message = serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|v| {
            v.pointer("/error/message")
                .and_then(Value::as_str)
                .map(str::to_string)
                .or_else(|| v.get("message").and_then(Value::as_str).map(str::to_string))
        })
        .unwrap_or_else(|| {
            let text = String::from_utf8_lossy(body);
            let trimmed = text.trim();
            if trimmed.is_empty() {
                format!("Upstream HTTP {status}")
            } else {
                trimmed.chars().take(512).collect()
            }
        });
    serde_json::to_vec(&json!({
        "type": "error",
        "error": {
            "type": err_type,
            "message": message,
        }
    }))
    .unwrap_or_else(|_| b"{\"type\":\"error\",\"error\":{\"type\":\"api_error\",\"message\":\"upstream error\"}}".to_vec())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveBlockKind {
    Thinking,
    Text,
    ToolUse { oa_index: usize },
}

/// Stateful line-buffered SSE translator from OpenAI Chat Completions chunks to Anthropic
/// Messages SSE events (`message_start`, `content_block_*`, `message_delta`, `message_stop`).
pub struct OpenAiToAnthropicSseTranslator<'a> {
    model: String,
    message_id: String,
    pseudo_table: Option<&'a PseudonymSessionTable>,
    line_buf: Vec<u8>,
    started: bool,
    stopped: bool,
    next_block_index: usize,
    active_block: Option<(usize, ActiveBlockKind)>,
    tool_block_indices: BTreeMap<usize, usize>,
    saw_tool_calls: bool,
    finish_reason: Option<String>,
    input_tokens: u64,
    output_tokens: u64,
    cached_input_tokens: u64,
}

impl<'a> OpenAiToAnthropicSseTranslator<'a> {
    pub fn new(fallback_model: String, pseudo_table: Option<&'a PseudonymSessionTable>) -> Self {
        Self {
            model: fallback_model,
            message_id: "msg_aegis_bridge".to_string(),
            pseudo_table,
            line_buf: Vec::new(),
            started: false,
            stopped: false,
            next_block_index: 0,
            active_block: None,
            tool_block_indices: BTreeMap::new(),
            saw_tool_calls: false,
            finish_reason: None,
            input_tokens: 0,
            output_tokens: 0,
            cached_input_tokens: 0,
        }
    }

    pub fn usage_report(&self) -> UsageReport {
        UsageReport {
            model: self.model.clone(),
            input_tokens: self.input_tokens,
            output_tokens: self.output_tokens,
            cached_input_tokens: self.cached_input_tokens,
        }
    }

    fn emit_sse(out: &mut Vec<u8>, event_name: &str, data: &Value) {
        if let Ok(json_str) = serde_json::to_string(data) {
            out.extend_from_slice(format!("event: {event_name}\ndata: {json_str}\n\n").as_bytes());
        }
    }

    fn ensure_started(&mut self, out: &mut Vec<u8>) {
        if self.started {
            return;
        }
        self.started = true;
        Self::emit_sse(
            out,
            "message_start",
            &json!({
                "type": "message_start",
                "message": {
                    "id": self.message_id,
                    "type": "message",
                    "role": "assistant",
                    "model": self.model,
                    "content": [],
                    "stop_reason": Value::Null,
                    "stop_sequence": Value::Null,
                    "usage": {
                        "input_tokens": self.input_tokens,
                        "output_tokens": 0,
                    }
                }
            }),
        );
    }

    fn close_active_block(&mut self, out: &mut Vec<u8>) {
        if let Some((idx, _)) = self.active_block.take() {
            Self::emit_sse(
                out,
                "content_block_stop",
                &json!({
                    "type": "content_block_stop",
                    "index": idx,
                }),
            );
        }
    }

    fn ensure_thinking_block(&mut self, out: &mut Vec<u8>) -> usize {
        if let Some((idx, ActiveBlockKind::Thinking)) = self.active_block {
            return idx;
        }
        self.close_active_block(out);
        let idx = self.next_block_index;
        self.next_block_index += 1;
        self.active_block = Some((idx, ActiveBlockKind::Thinking));
        Self::emit_sse(
            out,
            "content_block_start",
            &json!({
                "type": "content_block_start",
                "index": idx,
                "content_block": {
                    "type": "thinking",
                    "thinking": "",
                }
            }),
        );
        idx
    }

    fn ensure_text_block(&mut self, out: &mut Vec<u8>) -> usize {
        if let Some((idx, ActiveBlockKind::Text)) = self.active_block {
            return idx;
        }
        self.close_active_block(out);
        let idx = self.next_block_index;
        self.next_block_index += 1;
        self.active_block = Some((idx, ActiveBlockKind::Text));
        Self::emit_sse(
            out,
            "content_block_start",
            &json!({
                "type": "content_block_start",
                "index": idx,
                "content_block": {
                    "type": "text",
                    "text": "",
                }
            }),
        );
        idx
    }

    fn ensure_tool_block(
        &mut self,
        out: &mut Vec<u8>,
        oa_index: usize,
        id: Option<&str>,
        name: Option<&str>,
    ) -> usize {
        if let Some(&existing_idx) = self.tool_block_indices.get(&oa_index) {
            return existing_idx;
        }
        self.close_active_block(out);
        let idx = self.next_block_index;
        self.next_block_index += 1;
        self.tool_block_indices.insert(oa_index, idx);
        self.active_block = Some((idx, ActiveBlockKind::ToolUse { oa_index }));
        self.saw_tool_calls = true;
        let tool_id = id
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("toolu_bridge_{oa_index}"));
        let tool_name = name.unwrap_or("");
        Self::emit_sse(
            out,
            "content_block_start",
            &json!({
                "type": "content_block_start",
                "index": idx,
                "content_block": {
                    "type": "tool_use",
                    "id": tool_id,
                    "name": tool_name,
                    "input": {},
                }
            }),
        );
        idx
    }

    fn emit_stop(&mut self, out: &mut Vec<u8>) {
        if self.stopped {
            return;
        }
        self.ensure_started(out);
        self.close_active_block(out);
        let mapped_stop = match self.finish_reason.as_deref() {
            Some("length") => "max_tokens",
            Some("tool_calls") | Some("function_call") => "tool_use",
            Some(_) => "end_turn",
            None if self.saw_tool_calls => "tool_use",
            None => "end_turn",
        };
        Self::emit_sse(
            out,
            "message_delta",
            &json!({
                "type": "message_delta",
                "delta": {
                    "stop_reason": mapped_stop,
                    "stop_sequence": Value::Null,
                },
                "usage": {
                    "input_tokens": self.input_tokens,
                    "output_tokens": self.output_tokens,
                    "cache_read_input_tokens": self.cached_input_tokens,
                }
            }),
        );
        Self::emit_sse(out, "message_stop", &json!({ "type": "message_stop" }));
        self.stopped = true;
    }

    fn process_line(&mut self, line: &str, out: &mut Vec<u8>) {
        let trimmed = line.trim_end_matches('\r');
        let Some(rest) = trimmed.strip_prefix("data:") else {
            return;
        };
        let payload = rest.trim();
        if payload.is_empty() {
            return;
        }
        if payload == "[DONE]" {
            self.emit_stop(out);
            return;
        }
        let Ok(chunk) = serde_json::from_str::<Value>(payload) else {
            return;
        };
        if let Some(id) = chunk.get("id").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            if !self.started {
                self.message_id = id.to_string();
            }
        }
        if let Some(m) = chunk
            .get("model")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            if !self.started {
                self.model = m.to_string();
            }
        }
        if let Some(usage) = chunk.get("usage") {
            if let Some(inp) = usage.get("prompt_tokens").and_then(Value::as_u64) {
                self.input_tokens = inp;
            }
            if let Some(out_tok) = usage.get("completion_tokens").and_then(Value::as_u64) {
                self.output_tokens = out_tok;
            }
            if let Some(cached) = usage
                .pointer("/prompt_tokens_details/cached_tokens")
                .and_then(Value::as_u64)
            {
                self.cached_input_tokens = cached;
            }
        }

        self.ensure_started(out);

        let Some(choice) = chunk
            .get("choices")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
        else {
            return;
        };

        if let Some(delta) = choice.get("delta") {
            if let Some(thinking) = delta
                .get("reasoning_content")
                .or_else(|| delta.get("reasoning"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                let idx = self.ensure_thinking_block(out);
                let restored = restore_str(thinking, self.pseudo_table);
                Self::emit_sse(
                    out,
                    "content_block_delta",
                    &json!({
                        "type": "content_block_delta",
                        "index": idx,
                        "delta": {
                            "type": "thinking_delta",
                            "thinking": restored,
                        }
                    }),
                );
            }

            if let Some(text) = delta
                .get("content")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                let idx = self.ensure_text_block(out);
                let restored = restore_str(text, self.pseudo_table);
                Self::emit_sse(
                    out,
                    "content_block_delta",
                    &json!({
                        "type": "content_block_delta",
                        "index": idx,
                        "delta": {
                            "type": "text_delta",
                            "text": restored,
                        }
                    }),
                );
            }

            if let Some(tool_calls) = delta.get("tool_calls").and_then(Value::as_array) {
                for (pos, tc) in tool_calls.iter().enumerate() {
                    let oa_index = tc
                        .get("index")
                        .and_then(Value::as_u64)
                        .map(|n| n as usize)
                        .unwrap_or(pos);
                    let id = tc.get("id").and_then(Value::as_str);
                    let name = tc.pointer("/function/name").and_then(Value::as_str);
                    let idx = self.ensure_tool_block(out, oa_index, id, name);
                    if let Some(partial_json) = tc
                        .pointer("/function/arguments")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        let restored = match self.pseudo_table {
                            Some(tbl) if tbl.active_count() > 0 => {
                                tbl.restore_all_in_str(partial_json, true)
                            }
                            _ => partial_json.to_string(),
                        };
                        Self::emit_sse(
                            out,
                            "content_block_delta",
                            &json!({
                                "type": "content_block_delta",
                                "index": idx,
                                "delta": {
                                    "type": "input_json_delta",
                                    "partial_json": restored,
                                }
                            }),
                        );
                    }
                }
            }
        }

        if let Some(fr) = choice.get("finish_reason").and_then(Value::as_str) {
            if !fr.is_empty() {
                self.finish_reason = Some(fr.to_string());
            }
        }
    }

    pub fn push_bytes(&mut self, bytes: &[u8]) -> Vec<u8> {
        self.line_buf.extend_from_slice(bytes);
        let mut out = Vec::new();
        while let Some(pos) = self.line_buf.iter().position(|&b| b == b'\n') {
            let line_bytes: Vec<u8> = self.line_buf.drain(..=pos).collect();
            let line_str = String::from_utf8_lossy(&line_bytes[..line_bytes.len() - 1]);
            self.process_line(&line_str, &mut out);
        }
        out
    }

    pub fn finish(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        if !self.line_buf.is_empty() {
            let rem = std::mem::take(&mut self.line_buf);
            let line_str = String::from_utf8_lossy(&rem);
            self.process_line(&line_str, &mut out);
        }
        self.emit_stop(&mut out);
        out
    }
}

/// Translates an Anthropic `/v1/messages` JSON request into an OpenAI ChatGPT/Codex Responses API
/// payload (`chatgpt.com/backend-api/codex/responses`), returning
/// `(codex_json_bytes, effective_model, client_wanted_stream)`.
pub fn translate_anthropic_request_to_codex_responses(
    body: &[u8],
    cfg: &ClaudeBridgeConfig,
) -> anyhow::Result<(Vec<u8>, String, bool)> {
    let req: Value = serde_json::from_slice(body)
        .map_err(|e| anyhow::anyhow!("invalid Anthropic JSON request body: {e}"))?;
    let obj = req
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("Anthropic request body must be a JSON object"))?;

    let effective_model = cfg
        .model_override
        .as_deref()
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .or_else(|| obj.get("model").and_then(Value::as_str))
        .unwrap_or("gpt-5.1-codex")
        .to_string();

    let sys_text = obj
        .get("system")
        .map(extract_text_from_anthropic_content)
        .unwrap_or_default();
    let instructions = if sys_text.trim().is_empty() {
        "You are a helpful coding assistant.".to_string()
    } else {
        sys_text
    };

    let mut input_items: Vec<Value> = Vec::new();
    if let Some(msgs) = obj.get("messages").and_then(Value::as_array) {
        for msg in msgs {
            let role = msg.get("role").and_then(Value::as_str).unwrap_or("user");
            let Some(content) = msg.get("content") else {
                continue;
            };
            match role {
                "assistant" => match content {
                    Value::String(s) => {
                        if !s.is_empty() {
                            input_items.push(json!({
                                "type": "message",
                                "role": "assistant",
                                "content": [{ "type": "output_text", "text": s }],
                            }));
                        }
                    }
                    Value::Array(blocks) => {
                        let mut text_parts: Vec<Value> = Vec::new();
                        let mut tool_calls: Vec<Value> = Vec::new();
                        for block in blocks {
                            let btype = block.get("type").and_then(Value::as_str).unwrap_or("");
                            match btype {
                                "text" => {
                                    if let Some(t) = block.get("text").and_then(Value::as_str) {
                                        if !t.is_empty() {
                                            text_parts.push(json!({
                                                "type": "output_text",
                                                "text": t,
                                            }));
                                        }
                                    }
                                }
                                "tool_use" => {
                                    let id = block
                                        .get("id")
                                        .and_then(Value::as_str)
                                        .unwrap_or("call_0");
                                    let name =
                                        block.get("name").and_then(Value::as_str).unwrap_or("");
                                    let input_val =
                                        block.get("input").cloned().unwrap_or_else(|| json!({}));
                                    let args_str = serde_json::to_string(&input_val)
                                        .unwrap_or_else(|_| "{}".to_string());
                                    tool_calls.push(json!({
                                        "type": "function_call",
                                        "call_id": id,
                                        "name": name,
                                        "arguments": args_str,
                                    }));
                                }
                                _ => {}
                            }
                        }
                        if !text_parts.is_empty() {
                            input_items.push(json!({
                                "type": "message",
                                "role": "assistant",
                                "content": text_parts,
                            }));
                        }
                        input_items.extend(tool_calls);
                    }
                    _ => {}
                },
                _ => match content {
                    Value::String(s) => {
                        input_items.push(json!({
                            "type": "message",
                            "role": "user",
                            "content": [{ "type": "input_text", "text": s }],
                        }));
                    }
                    Value::Array(blocks) => {
                        let mut tool_outputs: Vec<Value> = Vec::new();
                        let mut user_parts: Vec<Value> = Vec::new();
                        for block in blocks {
                            let btype = block.get("type").and_then(Value::as_str).unwrap_or("");
                            match btype {
                                "tool_result" => {
                                    let call_id = block
                                        .get("tool_use_id")
                                        .and_then(Value::as_str)
                                        .unwrap_or("");
                                    let is_err = block
                                        .get("is_error")
                                        .and_then(Value::as_bool)
                                        .unwrap_or(false);
                                    let raw_text = block
                                        .get("content")
                                        .map(extract_text_from_anthropic_content)
                                        .unwrap_or_default();
                                    let output = if is_err && !raw_text.starts_with("Error:") {
                                        if raw_text.is_empty() {
                                            "Error: tool execution failed".to_string()
                                        } else {
                                            format!("Error: {raw_text}")
                                        }
                                    } else {
                                        raw_text
                                    };
                                    tool_outputs.push(json!({
                                        "type": "function_call_output",
                                        "call_id": call_id,
                                        "output": output,
                                    }));
                                }
                                "text" => {
                                    if let Some(t) = block.get("text").and_then(Value::as_str) {
                                        if !t.is_empty() {
                                            user_parts.push(json!({
                                                "type": "input_text",
                                                "text": t,
                                            }));
                                        }
                                    }
                                }
                                "image" => {
                                    if let Some(img) = convert_anthropic_image_part_to_openai(block) {
                                        if let Some(url) =
                                            img.pointer("/image_url/url").and_then(Value::as_str)
                                        {
                                            user_parts.push(json!({
                                                "type": "input_image",
                                                "image_url": url,
                                            }));
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }
                        input_items.extend(tool_outputs);
                        if !user_parts.is_empty() {
                            input_items.push(json!({
                                "type": "message",
                                "role": "user",
                                "content": user_parts,
                            }));
                        }
                    }
                    _ => {}
                },
            }
        }
    }

    let mut out = Map::new();
    out.insert("model".to_string(), Value::String(effective_model.clone()));
    out.insert("instructions".to_string(), Value::String(instructions));
    out.insert("input".to_string(), Value::Array(input_items));
    out.insert("store".to_string(), Value::Bool(false));
    // Codex Responses backend requires `stream: true`; non-streaming callers are buffered at proxy.
    out.insert("stream".to_string(), Value::Bool(true));

    if let Some(tools) = obj.get("tools").and_then(Value::as_array) {
        let converted: Vec<Value> = tools
            .iter()
            .filter_map(|tool| {
                let name = tool.get("name").and_then(Value::as_str)?;
                let mut t_obj = Map::new();
                t_obj.insert("type".to_string(), json!("function"));
                t_obj.insert("name".to_string(), Value::String(name.to_string()));
                if let Some(desc) = tool.get("description").and_then(Value::as_str) {
                    t_obj.insert("description".to_string(), Value::String(desc.to_string()));
                }
                let params = tool
                    .get("input_schema")
                    .cloned()
                    .unwrap_or_else(|| json!({ "type": "object", "properties": {} }));
                t_obj.insert("parameters".to_string(), params);
                Some(Value::Object(t_obj))
            })
            .collect();
        if !converted.is_empty() {
            out.insert("tools".to_string(), Value::Array(converted));
            out.insert("parallel_tool_calls".to_string(), Value::Bool(true));
        }
    }

    if let Some(tc) = obj.get("tool_choice") {
        let mapped = match tc.get("type").and_then(Value::as_str) {
            Some("auto") => Some(json!("auto")),
            Some("any") => Some(json!("required")),
            Some("none") => Some(json!("none")),
            Some("tool") => tc
                .get("name")
                .and_then(Value::as_str)
                .map(|n| json!({ "type": "function", "name": n })),
            _ => None,
        };
        if let Some(val) = mapped {
            out.insert("tool_choice".to_string(), val);
        }
    }

    let client_wanted_stream = obj.get("stream").and_then(Value::as_bool).unwrap_or(false);
    Ok((
        serde_json::to_vec(&Value::Object(out))?,
        effective_model,
        client_wanted_stream,
    ))
}

#[derive(Debug, Clone)]
enum CodexAccBlock {
    Thinking(String),
    Text(String),
    ToolUse {
        id: String,
        name: String,
        args: String,
        saw_delta: bool,
    },
}

/// Stateful line-buffered SSE translator from OpenAI ChatGPT/Codex Responses API events to
/// Anthropic Messages SSE events (and buffered Anthropic JSON for non-streaming requests).
pub struct CodexResponsesToAnthropicSseTranslator<'a> {
    model: String,
    message_id: String,
    pseudo_table: Option<&'a PseudonymSessionTable>,
    line_buf: Vec<u8>,
    started: bool,
    stopped: bool,
    next_block_index: usize,
    active_block: Option<(usize, ActiveBlockKind)>,
    item_to_block: HashMap<String, usize>,
    accumulated_blocks: BTreeMap<usize, CodexAccBlock>,
    saw_tool_calls: bool,
    stop_reason: Option<String>,
    input_tokens: u64,
    output_tokens: u64,
    cached_input_tokens: u64,
}

impl<'a> CodexResponsesToAnthropicSseTranslator<'a> {
    pub fn new(fallback_model: String, pseudo_table: Option<&'a PseudonymSessionTable>) -> Self {
        Self {
            model: fallback_model,
            message_id: "msg_aegis_codex".to_string(),
            pseudo_table,
            line_buf: Vec::new(),
            started: false,
            stopped: false,
            next_block_index: 0,
            active_block: None,
            item_to_block: HashMap::new(),
            accumulated_blocks: BTreeMap::new(),
            saw_tool_calls: false,
            stop_reason: None,
            input_tokens: 0,
            output_tokens: 0,
            cached_input_tokens: 0,
        }
    }

    pub fn usage_report(&self) -> UsageReport {
        UsageReport {
            model: self.model.clone(),
            input_tokens: self.input_tokens,
            output_tokens: self.output_tokens,
            cached_input_tokens: self.cached_input_tokens,
        }
    }

    fn emit_sse(out: &mut Vec<u8>, event_name: &str, data: &Value) {
        if let Ok(json_str) = serde_json::to_string(data) {
            out.extend_from_slice(format!("event: {event_name}\ndata: {json_str}\n\n").as_bytes());
        }
    }

    fn ensure_started(&mut self, out: &mut Vec<u8>) {
        if self.started {
            return;
        }
        self.started = true;
        Self::emit_sse(
            out,
            "message_start",
            &json!({
                "type": "message_start",
                "message": {
                    "id": self.message_id,
                    "type": "message",
                    "role": "assistant",
                    "model": self.model,
                    "content": [],
                    "stop_reason": Value::Null,
                    "stop_sequence": Value::Null,
                    "usage": {
                        "input_tokens": self.input_tokens,
                        "output_tokens": 0,
                    }
                }
            }),
        );
    }

    fn close_active_block(&mut self, out: &mut Vec<u8>) {
        if let Some((idx, _)) = self.active_block.take() {
            Self::emit_sse(
                out,
                "content_block_stop",
                &json!({
                    "type": "content_block_stop",
                    "index": idx,
                }),
            );
        }
    }

    fn ensure_thinking_block(&mut self, out: &mut Vec<u8>) -> usize {
        if let Some((idx, ActiveBlockKind::Thinking)) = self.active_block {
            return idx;
        }
        self.close_active_block(out);
        let idx = self.next_block_index;
        self.next_block_index += 1;
        self.active_block = Some((idx, ActiveBlockKind::Thinking));
        self.accumulated_blocks
            .insert(idx, CodexAccBlock::Thinking(String::new()));
        Self::emit_sse(
            out,
            "content_block_start",
            &json!({
                "type": "content_block_start",
                "index": idx,
                "content_block": {
                    "type": "thinking",
                    "thinking": "",
                }
            }),
        );
        idx
    }

    fn ensure_text_block(&mut self, out: &mut Vec<u8>) -> usize {
        if let Some((idx, ActiveBlockKind::Text)) = self.active_block {
            return idx;
        }
        self.close_active_block(out);
        let idx = self.next_block_index;
        self.next_block_index += 1;
        self.active_block = Some((idx, ActiveBlockKind::Text));
        self.accumulated_blocks
            .insert(idx, CodexAccBlock::Text(String::new()));
        Self::emit_sse(
            out,
            "content_block_start",
            &json!({
                "type": "content_block_start",
                "index": idx,
                "content_block": {
                    "type": "text",
                    "text": "",
                }
            }),
        );
        idx
    }

    fn open_tool_block(
        &mut self,
        out: &mut Vec<u8>,
        item_key: &str,
        call_id: &str,
        name: &str,
    ) -> usize {
        if let Some(&existing) = self.item_to_block.get(item_key) {
            return existing;
        }
        self.close_active_block(out);
        let idx = self.next_block_index;
        self.next_block_index += 1;
        self.item_to_block.insert(item_key.to_string(), idx);
        self.active_block = Some((idx, ActiveBlockKind::ToolUse { oa_index: idx }));
        self.saw_tool_calls = true;
        self.accumulated_blocks.insert(
            idx,
            CodexAccBlock::ToolUse {
                id: call_id.to_string(),
                name: name.to_string(),
                args: String::new(),
                saw_delta: false,
            },
        );
        Self::emit_sse(
            out,
            "content_block_start",
            &json!({
                "type": "content_block_start",
                "index": idx,
                "content_block": {
                    "type": "tool_use",
                    "id": call_id,
                    "name": name,
                    "input": {},
                }
            }),
        );
        idx
    }

    fn resolved_stop_reason(&self) -> &str {
        if let Some(ref explicit) = self.stop_reason {
            if explicit == "max_tokens" {
                return "max_tokens";
            }
            if self.saw_tool_calls {
                return "tool_use";
            }
            return explicit.as_str();
        }
        if self.saw_tool_calls {
            "tool_use"
        } else {
            "end_turn"
        }
    }

    fn emit_stop(&mut self, out: &mut Vec<u8>) {
        if self.stopped {
            return;
        }
        self.ensure_started(out);
        self.close_active_block(out);
        let stop_reason = self.resolved_stop_reason().to_string();
        Self::emit_sse(
            out,
            "message_delta",
            &json!({
                "type": "message_delta",
                "delta": {
                    "stop_reason": stop_reason,
                    "stop_sequence": Value::Null,
                },
                "usage": {
                    "input_tokens": self.input_tokens,
                    "output_tokens": self.output_tokens,
                    "cache_read_input_tokens": self.cached_input_tokens,
                }
            }),
        );
        Self::emit_sse(out, "message_stop", &json!({ "type": "message_stop" }));
        self.stopped = true;
    }

    fn extract_usage_from_response(&mut self, resp_val: &Value) {
        if let Some(usage) = resp_val.get("usage") {
            if let Some(inp) = usage.get("input_tokens").and_then(Value::as_u64) {
                self.input_tokens = inp;
            }
            if let Some(out_tok) = usage.get("output_tokens").and_then(Value::as_u64) {
                self.output_tokens = out_tok;
            }
            if let Some(cached) = usage
                .pointer("/input_tokens_details/cached_tokens")
                .and_then(Value::as_u64)
            {
                self.cached_input_tokens = cached;
            }
        }
    }

    fn process_line(&mut self, line: &str, out: &mut Vec<u8>) {
        let trimmed = line.trim_end_matches('\r');
        let Some(rest) = trimmed.strip_prefix("data:") else {
            return;
        };
        let payload = rest.trim();
        if payload.is_empty() {
            return;
        }
        if payload == "[DONE]" {
            self.emit_stop(out);
            return;
        }
        let Ok(ev) = serde_json::from_str::<Value>(payload) else {
            return;
        };
        let ev_type = ev.get("type").and_then(Value::as_str).unwrap_or("");
        match ev_type {
            "response.created" => {
                if let Some(resp) = ev.get("response") {
                    if let Some(id) = resp.get("id").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                        if !self.started {
                            self.message_id = id.to_string();
                        }
                    }
                    if let Some(m) = resp
                        .get("model")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        if !self.started {
                            self.model = m.to_string();
                        }
                    }
                }
                self.ensure_started(out);
            }
            "response.reasoning_summary_text.delta" | "response.reasoning_text.delta" => {
                if let Some(delta) = ev.get("delta").and_then(Value::as_str).filter(|s| !s.is_empty())
                {
                    self.ensure_started(out);
                    let idx = self.ensure_thinking_block(out);
                    let restored = restore_str(delta, self.pseudo_table);
                    if let Some(CodexAccBlock::Thinking(buf)) = self.accumulated_blocks.get_mut(&idx)
                    {
                        buf.push_str(&restored);
                    }
                    Self::emit_sse(
                        out,
                        "content_block_delta",
                        &json!({
                            "type": "content_block_delta",
                            "index": idx,
                            "delta": {
                                "type": "thinking_delta",
                                "thinking": restored,
                            }
                        }),
                    );
                }
            }
            "response.output_text.delta" => {
                if let Some(delta) = ev.get("delta").and_then(Value::as_str).filter(|s| !s.is_empty())
                {
                    self.ensure_started(out);
                    let idx = self.ensure_text_block(out);
                    let restored = restore_str(delta, self.pseudo_table);
                    if let Some(CodexAccBlock::Text(buf)) = self.accumulated_blocks.get_mut(&idx) {
                        buf.push_str(&restored);
                    }
                    Self::emit_sse(
                        out,
                        "content_block_delta",
                        &json!({
                            "type": "content_block_delta",
                            "index": idx,
                            "delta": {
                                "type": "text_delta",
                                "text": restored,
                            }
                        }),
                    );
                }
            }
            "response.output_item.added" => {
                if let Some(item) = ev.get("item") {
                    if item.get("type").and_then(Value::as_str) == Some("function_call") {
                        self.ensure_started(out);
                        let item_id = item
                            .get("id")
                            .or_else(|| item.get("call_id"))
                            .and_then(Value::as_str)
                            .unwrap_or("fc_0");
                        let call_id = item
                            .get("call_id")
                            .or_else(|| item.get("id"))
                            .and_then(Value::as_str)
                            .unwrap_or(item_id);
                        let name = item.get("name").and_then(Value::as_str).unwrap_or("");
                        let idx = self.open_tool_block(out, item_id, call_id, name);
                        if let Some(init_args) = item
                            .get("arguments")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                        {
                            let restored = match self.pseudo_table {
                                Some(tbl) if tbl.active_count() > 0 => {
                                    tbl.restore_all_in_str(init_args, true)
                                }
                                _ => init_args.to_string(),
                            };
                            if let Some(CodexAccBlock::ToolUse {
                                args, saw_delta, ..
                            }) = self.accumulated_blocks.get_mut(&idx)
                            {
                                args.push_str(&restored);
                                *saw_delta = true;
                            }
                            Self::emit_sse(
                                out,
                                "content_block_delta",
                                &json!({
                                    "type": "content_block_delta",
                                    "index": idx,
                                    "delta": {
                                        "type": "input_json_delta",
                                        "partial_json": restored,
                                    }
                                }),
                            );
                        }
                    }
                }
            }
            "response.function_call_arguments.delta" => {
                if let Some(delta) = ev.get("delta").and_then(Value::as_str).filter(|s| !s.is_empty())
                {
                    self.ensure_started(out);
                    let item_id = ev
                        .get("item_id")
                        .or_else(|| ev.get("call_id"))
                        .and_then(Value::as_str);
                    let idx_opt = item_id
                        .and_then(|k| self.item_to_block.get(k).copied())
                        .or(match self.active_block {
                            Some((i, ActiveBlockKind::ToolUse { .. })) => Some(i),
                            _ => None,
                        });
                    if let Some(idx) = idx_opt {
                        let restored = match self.pseudo_table {
                            Some(tbl) if tbl.active_count() > 0 => {
                                tbl.restore_all_in_str(delta, true)
                            }
                            _ => delta.to_string(),
                        };
                        if let Some(CodexAccBlock::ToolUse {
                            args, saw_delta, ..
                        }) = self.accumulated_blocks.get_mut(&idx)
                        {
                            args.push_str(&restored);
                            *saw_delta = true;
                        }
                        Self::emit_sse(
                            out,
                            "content_block_delta",
                            &json!({
                                "type": "content_block_delta",
                                "index": idx,
                                "delta": {
                                    "type": "input_json_delta",
                                    "partial_json": restored,
                                }
                            }),
                        );
                    }
                }
            }
            "response.output_item.done" => {
                if let Some(item) = ev.get("item") {
                    if item.get("type").and_then(Value::as_str) == Some("function_call") {
                        self.ensure_started(out);
                        let item_id = item
                            .get("id")
                            .or_else(|| item.get("call_id"))
                            .and_then(Value::as_str)
                            .unwrap_or("fc_0");
                        let call_id = item
                            .get("call_id")
                            .or_else(|| item.get("id"))
                            .and_then(Value::as_str)
                            .unwrap_or(item_id);
                        let name = item.get("name").and_then(Value::as_str).unwrap_or("");
                        let idx = self.open_tool_block(out, item_id, call_id, name);
                        let already_saw_delta = matches!(
                            self.accumulated_blocks.get(&idx),
                            Some(CodexAccBlock::ToolUse { saw_delta: true, .. })
                        );
                        if !already_saw_delta {
                            if let Some(full_args) = item
                                .get("arguments")
                                .and_then(Value::as_str)
                                .filter(|s| !s.is_empty())
                            {
                                let restored = match self.pseudo_table {
                                    Some(tbl) if tbl.active_count() > 0 => {
                                        tbl.restore_all_in_str(full_args, true)
                                    }
                                    _ => full_args.to_string(),
                                };
                                if let Some(CodexAccBlock::ToolUse {
                                    args, saw_delta, ..
                                }) = self.accumulated_blocks.get_mut(&idx)
                                {
                                    args.push_str(&restored);
                                    *saw_delta = true;
                                }
                                Self::emit_sse(
                                    out,
                                    "content_block_delta",
                                    &json!({
                                        "type": "content_block_delta",
                                        "index": idx,
                                        "delta": {
                                            "type": "input_json_delta",
                                            "partial_json": restored,
                                        }
                                    }),
                                );
                            }
                        }
                        if matches!(self.active_block, Some((active_i, _)) if active_i == idx) {
                            self.close_active_block(out);
                        }
                    } else if item.get("type").and_then(Value::as_str) == Some("message")
                        && matches!(self.active_block, Some((_, ActiveBlockKind::Text)))
                    {
                        self.close_active_block(out);
                    }
                }
            }
            "response.completed" | "response.incomplete" | "response.done" => {
                if let Some(resp) = ev.get("response") {
                    self.extract_usage_from_response(resp);
                    if ev_type == "response.incomplete"
                        && resp.pointer("/incomplete_details/reason").and_then(Value::as_str)
                            == Some("max_output_tokens")
                    {
                        self.stop_reason = Some("max_tokens".to_string());
                    }
                }
                self.emit_stop(out);
            }
            "response.failed" | "error" => {
                let msg = ev
                    .pointer("/response/error/message")
                    .or_else(|| ev.pointer("/error/message"))
                    .or_else(|| ev.get("message"))
                    .and_then(Value::as_str)
                    .unwrap_or("Codex upstream error");
                Self::emit_sse(
                    out,
                    "error",
                    &json!({
                        "type": "error",
                        "error": {
                            "type": "api_error",
                            "message": msg,
                        }
                    }),
                );
            }
            _ => {}
        }
    }

    pub fn push_bytes(&mut self, bytes: &[u8]) -> Vec<u8> {
        self.line_buf.extend_from_slice(bytes);
        let mut out = Vec::new();
        while let Some(pos) = self.line_buf.iter().position(|&b| b == b'\n') {
            let line_bytes: Vec<u8> = self.line_buf.drain(..=pos).collect();
            let line_str = String::from_utf8_lossy(&line_bytes[..line_bytes.len() - 1]);
            self.process_line(&line_str, &mut out);
        }
        out
    }

    pub fn finish(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        if !self.line_buf.is_empty() {
            let rem = std::mem::take(&mut self.line_buf);
            let line_str = String::from_utf8_lossy(&rem);
            self.process_line(&line_str, &mut out);
        }
        self.emit_stop(&mut out);
        out
    }

    /// Materializes a buffered non-streaming Anthropic `/v1/messages` JSON response after
    /// consuming the upstream Codex Responses SSE stream.
    pub fn into_anthropic_json_response(mut self) -> anyhow::Result<(Vec<u8>, UsageReport)> {
        let _ = self.finish();
        let mut content: Vec<Value> = Vec::new();
        for block in self.accumulated_blocks.values() {
            match block {
                CodexAccBlock::Thinking(t) if !t.is_empty() => {
                    content.push(json!({ "type": "thinking", "thinking": t }));
                }
                CodexAccBlock::Text(t) if !t.is_empty() => {
                    content.push(json!({ "type": "text", "text": t }));
                }
                CodexAccBlock::ToolUse { id, name, args, .. } => {
                    content.push(json!({
                        "type": "tool_use",
                        "id": id,
                        "name": name,
                        "input": parse_tool_arguments_value(args, None),
                    }));
                }
                _ => {}
            }
        }
        if content.is_empty() {
            content.push(json!({ "type": "text", "text": "" }));
        }
        let report = self.usage_report();
        let resp = json!({
            "id": self.message_id,
            "type": "message",
            "role": "assistant",
            "model": report.model,
            "content": content,
            "stop_reason": self.resolved_stop_reason(),
            "stop_sequence": Value::Null,
            "usage": {
                "input_tokens": report.input_tokens,
                "output_tokens": report.output_tokens,
                "cache_read_input_tokens": report.cached_input_tokens,
            }
        });
        Ok((serde_json::to_vec(&resp)?, report))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_openai_cfg() -> ClaudeBridgeConfig {
        ClaudeBridgeConfig {
            provider_label: "openai".to_string(),
            wire_protocol: ClaudeBridgeWireProtocol::OpenAiChatCompletions,
            upstream_domain: "api.openai.com".to_string(),
            upstream_addr: "api.openai.com:443".to_string(),
            use_tls: true,
            allow_local_upstream: false,
            base_path: "/v1".to_string(),
            auth_scheme: ClaudeBridgeAuthScheme::Bearer,
            api_key: Some("sk-real-host-key".to_string()),
            model_override: Some("gpt-4.1".to_string()),
            extra_headers: vec![],
            oauth_refresh: None,
        }
    }

    #[test]
    fn route_and_path_joining_avoid_duplicate_v1() {
        assert_eq!(
            claude_bridge_route("/__aegis/base/claude-bridge/v1/messages?beta=true").as_deref(),
            Some("/v1/messages?beta=true")
        );
        assert_eq!(
            claude_bridge_route("http://127.0.0.1:8080/__aegis/base/claude-bridge/v1/messages")
                .as_deref(),
            Some("/v1/messages")
        );
        assert_eq!(
            claude_bridge_route("/__aegis/base/anthropic/v1/messages"),
            None
        );

        assert_eq!(
            join_anthropic_path("/zen/v1", "/v1/messages?beta=true"),
            "/zen/v1/messages?beta=true"
        );
        assert_eq!(
            join_anthropic_path("/anthropic", "/v1/messages"),
            "/anthropic/v1/messages"
        );
        assert_eq!(
            join_anthropic_path("/api", "/v1/messages"),
            "/api/v1/messages"
        );
        assert_eq!(join_openai_chat_path("/v1"), "/v1/chat/completions");
        assert_eq!(
            join_openai_chat_path("/v1beta/openai"),
            "/v1beta/openai/chat/completions"
        );
        assert_eq!(
            join_openai_chat_path("/v1/chat/completions"),
            "/v1/chat/completions"
        );
    }

    #[test]
    fn anthropic_request_translates_tools_system_images_and_tool_results() {
        let cfg = sample_openai_cfg();
        let anthropic_req = json!({
            "model": "claude-sonnet-4-6",
            "max_tokens": 2048,
            "temperature": 0.2,
            "stop_sequences": ["DONE"],
            "stream": true,
            "system": [
                { "type": "text", "text": "You are concise." },
                { "type": "text", "text": "Use tools carefully." }
            ],
            "tools": [
                {
                    "name": "read_file",
                    "description": "Reads a file",
                    "input_schema": {
                        "type": "object",
                        "properties": { "path": { "type": "string" } },
                        "required": ["path"]
                    }
                }
            ],
            "tool_choice": { "type": "any" },
            "messages": [
                {
                    "role": "user",
                    "content": [
                        { "type": "text", "text": "Inspect screenshot" },
                        {
                            "type": "image",
                            "source": { "type": "base64", "media_type": "image/png", "data": "AQID" }
                        }
                    ]
                },
                {
                    "role": "assistant",
                    "content": [
                        { "type": "text", "text": "Checking file." },
                        {
                            "type": "tool_use",
                            "id": "toolu_123",
                            "name": "read_file",
                            "input": { "path": "Cargo.toml" }
                        }
                    ]
                },
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "tool_result",
                            "tool_use_id": "toolu_123",
                            "content": [{ "type": "text", "text": "[package]" }]
                        },
                        { "type": "text", "text": "Continue" }
                    ]
                }
            ]
        });

        let (bytes, eff_model, is_stream) =
            translate_anthropic_request_to_openai(&serde_json::to_vec(&anthropic_req).unwrap(), &cfg)
                .unwrap();
        assert_eq!(eff_model, "gpt-4.1");
        assert!(is_stream);

        let oa: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(oa["model"], "gpt-4.1");
        assert_eq!(oa["max_tokens"], 2048);
        assert_eq!(oa["tool_choice"], "required");
        assert_eq!(oa["stop"], json!(["DONE"]));
        assert_eq!(oa["stream_options"]["include_usage"], true);

        let msgs = oa["messages"].as_array().unwrap();
        assert_eq!(msgs.len(), 5);
        assert_eq!(msgs[0]["role"], "system");
        assert!(msgs[0]["content"].as_str().unwrap().contains("You are concise."));
        assert_eq!(msgs[1]["role"], "user");
        assert_eq!(
            msgs[1]["content"][1]["image_url"]["url"],
            "data:image/png;base64,AQID"
        );
        assert_eq!(msgs[2]["role"], "assistant");
        assert_eq!(msgs[2]["tool_calls"][0]["id"], "toolu_123");
        assert_eq!(msgs[2]["tool_calls"][0]["function"]["name"], "read_file");
        assert_eq!(msgs[3]["role"], "tool");
        assert_eq!(msgs[3]["tool_call_id"], "toolu_123");
        assert_eq!(msgs[3]["content"], "[package]");
        assert_eq!(msgs[4]["role"], "user");
        assert_eq!(msgs[4]["content"], "Continue");
    }

    #[test]
    fn openai_non_streaming_response_translates_thinking_text_and_tools() {
        let oa_resp = json!({
            "id": "chatcmpl-xyz",
            "model": "deepseek-reasoner",
            "choices": [
                {
                    "index": 0,
                    "finish_reason": "tool_calls",
                    "message": {
                        "role": "assistant",
                        "reasoning_content": "Need to read Cargo.toml",
                        "content": "Let me inspect it.",
                        "tool_calls": [
                            {
                                "id": "call_1",
                                "type": "function",
                                "function": {
                                    "name": "read_file",
                                    "arguments": "{\"path\":\"Cargo.toml\"}"
                                }
                            }
                        ]
                    }
                }
            ],
            "usage": {
                "prompt_tokens": 120,
                "completion_tokens": 45,
                "prompt_tokens_details": { "cached_tokens": 30 }
            }
        });

        let (bytes, usage) = translate_openai_response_to_anthropic(
            &serde_json::to_vec(&oa_resp).unwrap(),
            "fallback",
            None,
        )
        .unwrap();
        let ant: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(ant["type"], "message");
        assert_eq!(ant["stop_reason"], "tool_use");
        assert_eq!(ant["content"][0]["type"], "thinking");
        assert_eq!(ant["content"][1]["type"], "text");
        assert_eq!(ant["content"][2]["type"], "tool_use");
        assert_eq!(ant["content"][2]["input"]["path"], "Cargo.toml");
        assert_eq!(usage.input_tokens, 120);
        assert_eq!(usage.output_tokens, 45);
        assert_eq!(usage.cached_input_tokens, 30);
    }

    #[test]
    fn openai_sse_stream_translates_thinking_text_parallel_tools_and_usage() {
        let mut tx = OpenAiToAnthropicSseTranslator::new("gpt-4.1".to_string(), None);
        let stream_chunks = concat!(
            "data: {\"id\":\"chatcmpl-1\",\"model\":\"gpt-4.1\",\"choices\":[{\"index\":0,\"delta\":{\"reasoning_content\":\"plan\"}}]}\n\n",
            "data: {\"id\":\"chatcmpl-1\",\"model\":\"gpt-4.1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Running \"}}]}\n\n",
            "data: {\"id\":\"chatcmpl-1\",\"model\":\"gpt-4.1\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_a\",\"type\":\"function\",\"function\":{\"name\":\"ls\",\"arguments\":\"{\\\"p\\\":\"}}]}}]}\n\n",
            "data: {\"id\":\"chatcmpl-1\",\"model\":\"gpt-4.1\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"\\\".\\\"}\"}}]}}]}\n\n",
            "data: {\"id\":\"chatcmpl-1\",\"model\":\"gpt-4.1\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":1,\"id\":\"call_b\",\"type\":\"function\",\"function\":{\"name\":\"pwd\",\"arguments\":\"{}\"}}]}}]}\n\n",
            "data: {\"id\":\"chatcmpl-1\",\"model\":\"gpt-4.1\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
            "data: {\"id\":\"chatcmpl-1\",\"model\":\"gpt-4.1\",\"choices\":[],\"usage\":{\"prompt_tokens\":88,\"completion_tokens\":22}}\n\n",
            "data: [DONE]\n\n"
        );

        let mut raw_out = Vec::new();
        // Feed in small slices to verify partial-line buffering.
        for chunk in stream_chunks.as_bytes().chunks(37) {
            raw_out.extend_from_slice(&tx.push_bytes(chunk));
        }
        raw_out.extend_from_slice(&tx.finish());

        let text = String::from_utf8(raw_out).unwrap();
        assert!(text.contains("event: message_start\n"), "{text}");
        assert!(text.contains("\"type\":\"thinking_delta\""), "{text}");
        assert!(text.contains("\"type\":\"text_delta\""), "{text}");
        assert!(text.contains("\"name\":\"ls\""), "{text}");
        assert!(text.contains("\"name\":\"pwd\""), "{text}");
        assert!(text.contains("\"type\":\"input_json_delta\""), "{text}");
        assert!(text.contains("\"stop_reason\":\"tool_use\""), "{text}");
        assert!(text.contains("event: message_stop\n"), "{text}");

        let usage = tx.usage_report();
        assert_eq!(usage.input_tokens, 88);
        assert_eq!(usage.output_tokens, 22);
    }

    #[test]
    fn auxiliary_endpoints_and_errors_are_handled_cleanly() {
        let cfg = sample_openai_cfg();
        let (status, body) = maybe_handle_auxiliary_endpoint(
            "POST",
            "/v1/messages/count_tokens",
            b"{\"messages\":[{\"role\":\"user\",\"content\":\"hello world\"}]}",
            &cfg,
        )
        .unwrap();
        assert_eq!(status, 200);
        let parsed: Value = serde_json::from_str(&body).unwrap();
        assert!(parsed["input_tokens"].as_u64().unwrap() >= 1);

        let err_bytes = translate_openai_error_to_anthropic(
            429,
            br#"{"error":{"message":"Rate limit exceeded"}}"#,
        );
        let err_val: Value = serde_json::from_slice(&err_bytes).unwrap();
        assert_eq!(err_val["error"]["type"], "rate_limit_error");
        assert_eq!(err_val["error"]["message"], "Rate limit exceeded");
    }

    #[test]
    fn anthropic_header_builder_strips_oauth_beta_and_injects_bridge_key() {
        let mut cfg = sample_openai_cfg();
        cfg.auth_scheme = ClaudeBridgeAuthScheme::XApiKey;
        cfg.extra_headers = vec![("X-Custom".to_string(), "1".to_string())];

        let mut incoming = HashMap::new();
        incoming.insert("Authorization".to_string(), "Bearer dummy".to_string());
        incoming.insert(
            "anthropic-beta".to_string(),
            "oauth-2025-04-20, interleaved-thinking-2025-05-14".to_string(),
        );
        incoming.insert("X-Aegis-Org".to_string(), "acme".to_string());

        let hdrs = build_anthropic_upstream_headers(&incoming, &cfg);
        assert_eq!(hdrs.get("x-api-key").map(String::as_str), Some("sk-real-host-key"));
        assert!(!hdrs.contains_key("Authorization"));
        assert!(!hdrs.contains_key("X-Aegis-Org"));
        assert_eq!(
            hdrs.get("anthropic-beta").map(String::as_str),
            Some("interleaved-thinking-2025-05-14")
        );
        assert_eq!(hdrs.get("anthropic-version").map(String::as_str), Some("2023-06-01"));
        assert_eq!(hdrs.get("X-Custom").map(String::as_str), Some("1"));
    }

    fn b64url_encode(data: &[u8]) -> String {
        const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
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

    #[test]
    fn jwt_decoder_extracts_chatgpt_account_id_and_exp() {
        let claims = json!({
            "exp": 1_900_000_000i64,
            "https://api.openai.com/auth": {
                "chatgpt_account_id": "acct-uuid-12345"
            }
        });
        let jwt = format!(
            "{}.{}.sig",
            b64url_encode(b"{\"alg\":\"RS256\"}"),
            b64url_encode(claims.to_string().as_bytes())
        );
        assert_eq!(
            extract_chatgpt_account_id_from_jwt(&jwt).as_deref(),
            Some("acct-uuid-12345")
        );
        assert_eq!(extract_jwt_exp_ms(&jwt), Some(1_900_000_000_000));
    }

    #[test]
    fn anthropic_request_translates_to_codex_responses_payload() {
        let mut cfg = sample_openai_cfg();
        cfg.provider_label = "codex".to_string();
        cfg.wire_protocol = ClaudeBridgeWireProtocol::OpenAiCodexResponses;
        cfg.upstream_domain = "chatgpt.com".to_string();
        cfg.upstream_addr = "chatgpt.com:443".to_string();
        cfg.base_path = "/backend-api/codex".to_string();
        cfg.model_override = Some("gpt-5.1-codex".to_string());

        let anthropic_req = json!({
            "model": "claude-sonnet-4-6",
            "max_tokens": 4096,
            "temperature": 0.3,
            "stream": false,
            "system": "Be terse.",
            "tools": [
                {
                    "name": "read_file",
                    "description": "Reads a file",
                    "input_schema": {
                        "type": "object",
                        "properties": { "path": { "type": "string" } },
                        "required": ["path"]
                    }
                }
            ],
            "tool_choice": { "type": "tool", "name": "read_file" },
            "messages": [
                {
                    "role": "assistant",
                    "content": [
                        { "type": "text", "text": "Reading file." },
                        {
                            "type": "tool_use",
                            "id": "call_1",
                            "name": "read_file",
                            "input": { "path": "Cargo.toml" }
                        }
                    ]
                },
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "tool_result",
                            "tool_use_id": "call_1",
                            "content": "[package]"
                        },
                        { "type": "text", "text": "Summarize" }
                    ]
                }
            ]
        });

        let (bytes, eff_model, client_stream) = translate_anthropic_request_to_codex_responses(
            &serde_json::to_vec(&anthropic_req).unwrap(),
            &cfg,
        )
        .unwrap();
        assert_eq!(eff_model, "gpt-5.1-codex");
        assert!(!client_stream);

        let codex: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(codex["model"], "gpt-5.1-codex");
        assert_eq!(codex["instructions"], "Be terse.");
        assert_eq!(codex["store"], false);
        assert_eq!(codex["stream"], true);
        assert!(codex.get("max_tokens").is_none());
        assert!(codex.get("temperature").is_none());
        assert_eq!(codex["tools"][0]["type"], "function");
        assert_eq!(codex["tools"][0]["name"], "read_file");
        assert_eq!(codex["tool_choice"]["name"], "read_file");

        let input = codex["input"].as_array().unwrap();
        assert_eq!(input[0]["role"], "assistant");
        assert_eq!(input[0]["content"][0]["type"], "output_text");
        assert_eq!(input[1]["type"], "function_call");
        assert_eq!(input[1]["call_id"], "call_1");
        assert_eq!(input[2]["type"], "function_call_output");
        assert_eq!(input[2]["call_id"], "call_1");
        assert_eq!(input[2]["output"], "[package]");
        assert_eq!(input[3]["role"], "user");
        assert_eq!(input[3]["content"][0]["type"], "input_text");
    }

    #[test]
    fn codex_responses_sse_translates_streaming_and_non_streaming() {
        let codex_sse = concat!(
            "event: response.created\n",
            "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_1\",\"model\":\"gpt-5.1-codex\"}}\n\n",
            "data: {\"type\":\"response.reasoning_summary_text.delta\",\"delta\":\"thinking...\"}\n\n",
            "data: {\"type\":\"response.output_text.delta\",\"delta\":\"Checking \"}\n\n",
            "data: {\"type\":\"response.output_item.added\",\"item\":{\"id\":\"fc_0\",\"type\":\"function_call\",\"call_id\":\"call_abc\",\"name\":\"ls\",\"arguments\":\"\"}}\n\n",
            "data: {\"type\":\"response.function_call_arguments.delta\",\"item_id\":\"fc_0\",\"delta\":\"{\\\"dir\\\":\"}\n\n",
            "data: {\"type\":\"response.function_call_arguments.delta\",\"item_id\":\"fc_0\",\"delta\":\"\\\".\\\"}\"}\n\n",
            "data: {\"type\":\"response.output_item.done\",\"item\":{\"id\":\"fc_0\",\"type\":\"function_call\",\"call_id\":\"call_abc\",\"name\":\"ls\",\"arguments\":\"{\\\"dir\\\":\\\".\\\"}\"}}\n\n",
            "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"usage\":{\"input_tokens\":90,\"output_tokens\":25,\"input_tokens_details\":{\"cached_tokens\":40}}}}\n\n"
        );

        let mut tx = CodexResponsesToAnthropicSseTranslator::new("gpt-5.1-codex".to_string(), None);
        let mut raw_out = Vec::new();
        for chunk in codex_sse.as_bytes().chunks(41) {
            raw_out.extend_from_slice(&tx.push_bytes(chunk));
        }
        raw_out.extend_from_slice(&tx.finish());

        let sse_text = String::from_utf8(raw_out).unwrap();
        assert!(sse_text.contains("event: message_start\n"), "{sse_text}");
        assert!(sse_text.contains("\"type\":\"thinking_delta\""), "{sse_text}");
        assert!(sse_text.contains("\"type\":\"text_delta\""), "{sse_text}");
        assert!(sse_text.contains("\"name\":\"ls\""), "{sse_text}");
        assert!(sse_text.contains("\"type\":\"input_json_delta\""), "{sse_text}");
        assert!(sse_text.contains("\"stop_reason\":\"tool_use\""), "{sse_text}");
        assert!(sse_text.contains("event: message_stop\n"), "{sse_text}");

        let (json_bytes, report) = tx.into_anthropic_json_response().unwrap();
        let ant: Value = serde_json::from_slice(&json_bytes).unwrap();
        assert_eq!(ant["type"], "message");
        assert_eq!(ant["stop_reason"], "tool_use");
        assert_eq!(ant["content"][0]["type"], "thinking");
        assert_eq!(ant["content"][1]["type"], "text");
        assert_eq!(ant["content"][2]["type"], "tool_use");
        assert_eq!(ant["content"][2]["id"], "call_abc");
        assert_eq!(ant["content"][2]["input"]["dir"], ".");
        assert_eq!(report.input_tokens, 90);
        assert_eq!(report.output_tokens, 25);
        assert_eq!(report.cached_input_tokens, 40);
    }
}
