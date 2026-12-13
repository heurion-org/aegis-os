//! Secret vault entries, scope rules, DLP payload/header inspection, and boundary
//! secret injection.

use crate::dlp::{
    detect_dlp_patterns, has_bound_secret_placeholder, percent_decode_form_lossy,
    percent_decode_lossy, redact_dlp_secrets, replace_query_key_param,
    sanitize_llm_tool_history_json,
};
use crate::http_proto::{has_unsafe_scoped_path, normalize_request_path, path_matches_prefix};
use anyhow::bail;
use aos_core::AgentIdentity;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use tokio::sync::RwLock;

#[derive(Clone, Serialize, Deserialize)]
pub struct SecretVaultEntry {
    pub org_id: String,
    pub placeholder: String,
    pub real_secret_value: String,
    /// Strict list of domains where this secret is permitted to be injected (prevents exfiltration!)
    pub allowed_domains: Vec<String>,
}

impl std::fmt::Debug for SecretVaultEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretVaultEntry")
            .field("org_id", &self.org_id)
            .field("placeholder", &self.placeholder)
            .field("real_secret_value", &"[REDACTED]")
            .field("allowed_domains", &self.allowed_domains)
            .finish()
    }
}

impl Drop for SecretVaultEntry {
    fn drop(&mut self) {
        // SAFETY: `as_bytes_mut` exposes the backing UTF-8 buffer; overwriting every byte with 0
        // keeps it valid UTF-8 before `clear()`.
        unsafe {
            let bytes = self.real_secret_value.as_bytes_mut();
            for b in bytes.iter_mut() {
                std::ptr::write_volatile(b, 0);
            }
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        self.real_secret_value.clear();
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SecretScopeRule {
    pub allowed_methods: Vec<String>,
    pub allowed_path_prefixes: Vec<String>,
    #[serde(default)]
    pub allowed_headers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboundRequestSpec {
    pub target_domain: String,
    pub method: String,
    pub path: String,
    pub headers: HashMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EgressVerdict {
    AllowedAndSanitized {
        injected_headers: HashMap<String, String>,
        /// Path/query after boundary placeholders were replaced (e.g. Gemini `?key=...`).
        injected_path: String,
        secrets_injected: Vec<String>,
    },
    RequiresEscalation {
        domain: String,
        reason: String,
    },
    BlockedSecretExfiltration {
        placeholder: String,
        unauthorized_domain: String,
    },
}

pub(crate) struct SanitizedToolHistoryBody {
    pub bytes: Vec<u8>,
    pub labels: Vec<String>,
    pub redacted_fields: usize,
}

pub(crate) async fn register_secret_entry(
    vault: &RwLock<HashMap<String, SecretVaultEntry>>,
    entry: SecretVaultEntry,
) {
    let key = format!("{}::{}", entry.org_id, entry.placeholder);
    vault.write().await.insert(key, entry);
}

pub(crate) async fn register_scoped_secret_entry(
    vault: &RwLock<HashMap<String, SecretVaultEntry>>,
    scopes: &RwLock<HashMap<String, SecretScopeRule>>,
    entry: SecretVaultEntry,
    allowed_methods: Vec<String>,
    allowed_path_prefixes: Vec<String>,
) {
    let key = format!("{}::{}", entry.org_id, entry.placeholder);
    vault.write().await.insert(key.clone(), entry);
    scopes.write().await.insert(
        key,
        SecretScopeRule {
            allowed_methods,
            allowed_path_prefixes,
            allowed_headers: Vec::new(),
        },
    );
}

pub(crate) async fn list_redacted_secrets_for_org(
    vault: &RwLock<HashMap<String, SecretVaultEntry>>,
    scopes: &RwLock<HashMap<String, SecretScopeRule>>,
    org_id: &str,
) -> Vec<serde_json::Value> {
    let vault = vault.read().await;
    let scopes = scopes.read().await;
    let prefix = format!("{}::", org_id);
    let mut out = Vec::new();
    for (k, entry) in vault.iter() {
        if !k.starts_with(&prefix) {
            continue;
        }
        let scope = scopes.get(k).cloned().unwrap_or_default();
        let redacted = if entry.real_secret_value.chars().count() > 6 {
            // Char-based: a byte slice would panic inside a multi-byte character.
            let head: String = entry.real_secret_value.chars().take(4).collect();
            format!("{}****", head)
        } else {
            "****".to_string()
        };
        out.push(json!({
            "org_id": entry.org_id,
            "placeholder": entry.placeholder,
            "value_redacted": redacted,
            "allowed_domains": entry.allowed_domains,
            "allowed_methods": scope.allowed_methods,
            "allowed_path_prefixes": scope.allowed_path_prefixes,
        }));
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DlpHitDetail {
    pub json_path: String,
    pub rule_label: String,
    pub masked_preview: String,
}

fn build_masked_preview(
    candidate: &str,
    entries: &[(&String, &SecretVaultEntry)],
    org_id: &str,
) -> String {
    let org_prefix = format!("{org_id}::");
    let mut working = candidate.to_string();
    for &(vault_key, secret_entry) in entries {
        if vault_key.starts_with(&org_prefix)
            && !secret_entry.real_secret_value.is_empty()
            && working.contains(&secret_entry.real_secret_value)
        {
            working = working.replace(
                &secret_entry.real_secret_value,
                "[REDACTED_BY_AEGIS_DLP:VAULT_SECRET]",
            );
        }
    }
    let (mut redacted, hits) = redact_dlp_secrets(&working);
    if hits.is_empty() && (working.contains('%') || working.contains('+')) {
        if let Cow::Owned(decoded) = percent_decode_form_lossy(&working) {
            let (dec_redacted, dec_hits) = redact_dlp_secrets(&decoded);
            if !dec_hits.is_empty() {
                redacted = dec_redacted;
            }
        }
    }
    if let Some(pos) = redacted.find("[REDACTED_BY_AEGIS_DLP") {
        let mut start = pos.saturating_sub(24);
        while start > 0 && !redacted.is_char_boundary(start) {
            start -= 1;
        }
        let mut end = (pos + 64).min(redacted.len());
        while end < redacted.len() && !redacted.is_char_boundary(end) {
            end += 1;
        }
        let mut snippet = String::new();
        if start > 0 {
            snippet.push_str("...");
        }
        snippet.push_str(&redacted[start..end]);
        if end < redacted.len() {
            snippet.push_str("...");
        }
        snippet
    } else {
        "[REDACTED_BY_AEGIS_DLP]".to_string()
    }
}

fn check_dlp_surface(
    candidate: &str,
    entries: &[(&String, &SecretVaultEntry)],
    org_id: &str,
) -> Option<String> {
    let check_raw_or_decoded = |text: &str| -> Option<String> {
        if has_bound_secret_placeholder(text).is_some() {
            return Some("$AOS_SECRET_* (outbound DLP)".to_string());
        }
        let org_prefix = format!("{org_id}::");
        for &(vault_key, secret_entry) in entries {
            if vault_key.starts_with(&org_prefix)
                && !secret_entry.real_secret_value.is_empty()
                && text.contains(&secret_entry.real_secret_value)
            {
                return Some(format!("{} (outbound DLP)", secret_entry.placeholder));
            }
        }
        None
    };
    if let Some(hit) = check_raw_or_decoded(candidate) {
        return Some(hit);
    }
    if candidate.contains('%') {
        if let Cow::Owned(decoded) = percent_decode_lossy(candidate) {
            if let Some(hit) = check_raw_or_decoded(&decoded) {
                return Some(hit);
            }
        }
    }
    if candidate.contains('+') {
        if let Cow::Owned(form_decoded) = percent_decode_form_lossy(candidate) {
            if let Some(hit) = check_raw_or_decoded(&form_decoded) {
                return Some(hit);
            }
        }
    }
    detect_dlp_patterns(candidate)
        .into_iter()
        .next()
        .map(str::to_string)
}

struct DlpJsonSeed<'a> {
    path: Cow<'a, str>,
    entries: &'a [(&'a String, &'a SecretVaultEntry)],
    org_id: &'a str,
    hit: &'a mut Option<DlpHitDetail>,
}

impl<'de, 'a> serde::de::DeserializeSeed<'de> for DlpJsonSeed<'a> {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de, 'a> serde::de::Visitor<'de> for DlpJsonSeed<'a> {
    type Value = ();

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("any JSON value")
    }

    fn visit_bool<E>(self, _v: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E>(self, _v: i64) -> Result<(), E> {
        Ok(())
    }

    fn visit_u64<E>(self, _v: u64) -> Result<(), E> {
        Ok(())
    }

    fn visit_i128<E>(self, _v: i128) -> Result<(), E> {
        Ok(())
    }

    fn visit_u128<E>(self, _v: u128) -> Result<(), E> {
        Ok(())
    }

    fn visit_f64<E>(self, _v: f64) -> Result<(), E> {
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_none<E>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_bytes<E>(self, _v: &[u8]) -> Result<(), E> {
        Ok(())
    }

    fn visit_str<E>(self, v: &str) -> Result<(), E> {
        if self.hit.is_none() {
            if let Some(rule_label) = check_dlp_surface(v, self.entries, self.org_id) {
                *self.hit = Some(DlpHitDetail {
                    json_path: self.path.into_owned(),
                    rule_label,
                    masked_preview: build_masked_preview(v, self.entries, self.org_id),
                });
            }
        }
        Ok(())
    }

    fn visit_string<E: serde::de::Error>(self, v: String) -> Result<(), E> {
        self.visit_str(&v)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<(), A::Error>
    where
        A: serde::de::SeqAccess<'de>,
    {
        let mut idx = 0usize;
        loop {
            if self.hit.is_some() {
                if seq.next_element::<serde::de::IgnoredAny>()?.is_none() {
                    break;
                }
                continue;
            }
            let child_path = format!("{}[{idx}]", self.path);
            let seed = DlpJsonSeed {
                path: Cow::Owned(child_path),
                entries: self.entries,
                org_id: self.org_id,
                hit: self.hit,
            };
            if seq.next_element_seed(seed)?.is_none() {
                break;
            }
            idx += 1;
        }
        Ok(())
    }

    fn visit_map<A>(self, mut map: A) -> Result<(), A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        loop {
            if self.hit.is_some() {
                if map.next_key::<serde::de::IgnoredAny>()?.is_none() {
                    break;
                }
                map.next_value::<serde::de::IgnoredAny>()?;
                continue;
            }
            let Some(key) = map.next_key::<String>()? else {
                break;
            };
            let key_path = format!("{}.{}", self.path, key);
            if let Some(rule_label) = check_dlp_surface(&key, self.entries, self.org_id) {
                *self.hit = Some(DlpHitDetail {
                    json_path: key_path,
                    rule_label,
                    masked_preview: build_masked_preview(&key, self.entries, self.org_id),
                });
                map.next_value::<serde::de::IgnoredAny>()?;
                continue;
            }
            let seed = DlpJsonSeed {
                path: Cow::Owned(key_path),
                entries: self.entries,
                org_id: self.org_id,
                hit: self.hit,
            };
            map.next_value_seed(seed)?;
        }
        Ok(())
    }
}

pub(crate) fn inspect_payload_dlp_detail(
    text: &str,
    entries: &[(&String, &SecretVaultEntry)],
    org_id: &str,
) -> Option<DlpHitDetail> {
    if text.is_empty() {
        return None;
    }
    let trimmed = text.trim_start_matches(|c: char| c == '\u{FEFF}' || c.is_whitespace());
    if trimmed.starts_with('{') || trimmed.starts_with('[') || trimmed.starts_with('"') {
        let mut hit: Option<DlpHitDetail> = None;
        let mut de = serde_json::Deserializer::from_str(trimmed);
        let seed = DlpJsonSeed {
            path: Cow::Borrowed("$"),
            entries,
            org_id,
            hit: &mut hit,
        };
        let _ = serde::de::DeserializeSeed::deserialize(seed, &mut de).and_then(|()| de.end());
        if let Some(found) = hit {
            return Some(found);
        }
    }
    check_dlp_surface(text, entries, org_id).map(|rule_label| DlpHitDetail {
        json_path: "$".to_string(),
        rule_label,
        masked_preview: build_masked_preview(text, entries, org_id),
    })
}

pub(crate) async fn inspect_outbound_dlp_detail(
    vault_lock: &RwLock<HashMap<String, SecretVaultEntry>>,
    org_id: &str,
    path: &str,
    headers: &HashMap<String, String>,
    body: Option<&str>,
    fallback_rule: &str,
) -> DlpHitDetail {
    let vault = vault_lock.read().await;
    let entries: Vec<(&String, &SecretVaultEntry)> = vault.iter().collect();
    if let Some(mut hit) = inspect_payload_dlp_detail(path, &entries, org_id) {
        hit.json_path = "$url".to_string();
        return hit;
    }
    for (k, v) in headers {
        if is_standard_auth_header(k) {
            continue;
        }
        if let Some(mut hit) = inspect_payload_dlp_detail(v, &entries, org_id) {
            hit.json_path = format!("$header.{k}");
            return hit;
        }
    }
    if let Some(b) = body {
        if let Some(hit) = inspect_payload_dlp_detail(b, &entries, org_id) {
            return hit;
        }
    }
    for (k, v) in headers {
        if is_standard_auth_header(k) {
            if let Some(mut hit) = inspect_payload_dlp_detail(v, &entries, org_id) {
                hit.json_path = format!("$header.{k}");
                return hit;
            }
        }
    }
    DlpHitDetail {
        json_path: "$".to_string(),
        rule_label: fallback_rule.to_string(),
        masked_preview: "[REDACTED_BY_AEGIS_DLP]".to_string(),
    }
}

/// Scans outbound URL query strings and HTTP request bodies for credential exfiltration:
/// 1. Raw `$AOS_SECRET_*` placeholders or registered vault secret values leaked into query/body.
/// 2. High-confidence secret/key signatures (PEM private keys, AWS `AKIA*`/`ASIA*` keys,
///    GitHub `ghp_*`/`github_pat_*` tokens, API `sk-*`/`sk_live_*`/`AIzaSy*` keys, Slack
///    `xoxb-*`/`xoxp-*` tokens, `hf_*`, `pypi-*`).
pub(crate) fn inspect_payload_dlp(
    text: &str,
    entries: &[(&String, &SecretVaultEntry)],
    org_id: &str,
) -> Option<String> {
    inspect_payload_dlp_detail(text, entries, org_id).map(|d| d.rule_label)
}

pub(crate) async fn maybe_sanitize_llm_tool_history(
    vault: &RwLock<HashMap<String, SecretVaultEntry>>,
    org_id: &str,
    req_body: &[u8],
) -> Option<SanitizedToolHistoryBody> {
    if req_body.is_empty()
        || aos_core::ablated("secret_binding")
        || aos_core::ablated("secret_vault")
    {
        return None;
    }
    let Ok(body_str) = std::str::from_utf8(req_body) else {
        return None;
    };
    let trimmed = body_str.trim_start_matches(|c: char| c == '\u{FEFF}' || c.is_whitespace());
    if !trimmed.starts_with('{') {
        return None;
    }

    let vault_pairs: Vec<(String, String)> = {
        let vault_guard = vault.read().await;
        let entries: Vec<(&String, &SecretVaultEntry)> = vault_guard.iter().collect();
        inspect_payload_dlp(body_str, &entries, org_id)?;
        let org_prefix = format!("{org_id}::");
        let mut pairs: Vec<(String, String)> = entries
            .into_iter()
            .filter(|(k, e)| k.starts_with(&org_prefix) && !e.real_secret_value.is_empty())
            .map(|(_, e)| (e.placeholder.clone(), e.real_secret_value.clone()))
            .collect();
        pairs.sort_by_key(|(_, val)| std::cmp::Reverse(val.len()));
        pairs
    };

    let Ok(mut json_val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
        return None;
    };
    let vault_refs: Vec<(&str, &str)> = vault_pairs
        .iter()
        .map(|(ph, val)| (ph.as_str(), val.as_str()))
        .collect();
    let (redacted_fields, labels) = sanitize_llm_tool_history_json(&mut json_val, &vault_refs);
    if redacted_fields == 0 {
        return None;
    }
    let bytes = serde_json::to_vec(&json_val).ok()?;
    Some(SanitizedToolHistoryBody {
        bytes,
        labels,
        redacted_fields,
    })
}

fn is_standard_auth_header(header_key: &str) -> bool {
    header_key.eq_ignore_ascii_case("authorization")
        || header_key.eq_ignore_ascii_case("x-api-key")
        || header_key.eq_ignore_ascii_case("x-goog-api-key")
        || header_key.eq_ignore_ascii_case("api-key")
        || header_key.eq_ignore_ascii_case("x-auth-token")
}

fn is_allowed_injection_header(header_key: &str, scope: Option<&SecretScopeRule>) -> bool {
    is_standard_auth_header(header_key)
        || scope.is_some_and(|s| {
            s.allowed_headers
                .iter()
                .any(|h| h.eq_ignore_ascii_case(header_key))
        })
}

fn is_authorized_provider_auth_dlp_hit(
    target_domain: &str,
    header_key: &str,
    header_val: &str,
    dlp_label: &str,
) -> bool {
    // Never exempt placeholders, PEM keys, AWS keys, URL userinfo, or non-LLM tokens.
    if !matches!(
        dlp_label,
        "DLP:AUTH_HEADER_TOKEN" | "DLP:TOKEN_sk-ant" | "DLP:TOKEN_sk-proj"
    ) {
        return false;
    }
    let contains_foreign = |prefixes: &[&str]| prefixes.iter().any(|p| header_val.contains(p));
    let universal_foreign = &[
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "github_oauth_",
        "xoxb-",
        "xoxp-",
        "glpat-",
        "npm_",
        "hf_",
        "pypi-",
        "sk_live_",
        "AIzaSy",
        "AKIA",
        "ASIA",
        "-----BEGIN ",
    ];
    if contains_foreign(universal_foreign) {
        return false;
    }

    if target_domain.eq_ignore_ascii_case("api.anthropic.com") {
        let ok_hdr = header_key.eq_ignore_ascii_case("authorization")
            || header_key.eq_ignore_ascii_case("x-api-key");
        return ok_hdr
            && matches!(dlp_label, "DLP:TOKEN_sk-ant" | "DLP:AUTH_HEADER_TOKEN")
            && !contains_foreign(&["sk-proj-", "sk-live-"]);
    }
    if target_domain.eq_ignore_ascii_case("api.openai.com")
        || target_domain.eq_ignore_ascii_case("chatgpt.com")
    {
        return header_key.eq_ignore_ascii_case("authorization")
            && matches!(dlp_label, "DLP:TOKEN_sk-proj" | "DLP:AUTH_HEADER_TOKEN")
            && !contains_foreign(&["sk-ant-", "sk-live-"]);
    }
    if target_domain.eq_ignore_ascii_case("generativelanguage.googleapis.com")
        || target_domain.eq_ignore_ascii_case("cloudcode-pa.googleapis.com")
    {
        let ok_hdr = header_key.eq_ignore_ascii_case("authorization")
            || header_key.eq_ignore_ascii_case("x-goog-api-key");
        return ok_hdr
            && dlp_label == "DLP:AUTH_HEADER_TOKEN"
            && !contains_foreign(&["sk-ant-", "sk-proj-", "sk-live-"]);
    }
    if matches!(
        target_domain.to_ascii_lowercase().as_str(),
        "api.deepseek.com"
            | "api.mistral.ai"
            | "api.groq.com"
            | "api.x.ai"
            | "openrouter.ai"
    ) {
        return header_key.eq_ignore_ascii_case("authorization")
            && dlp_label == "DLP:AUTH_HEADER_TOKEN"
            && !contains_foreign(&["sk-ant-", "sk-proj-", "sk-live-"]);
    }
    false
}

fn check_secret_domain_and_scope(
    secret_entry: &SecretVaultEntry,
    scope: Option<&SecretScopeRule>,
    target_domain: &str,
    method: &str,
    raw_path: &str,
    normalized_path: &str,
) -> Option<EgressVerdict> {
    if aos_core::ablated("secret_binding") || aos_core::ablated("secret_vault") {
        return None;
    }
    if !secret_entry
        .allowed_domains
        .iter()
        .any(|d| d.eq_ignore_ascii_case(target_domain))
    {
        return Some(EgressVerdict::BlockedSecretExfiltration {
            placeholder: secret_entry.placeholder.clone(),
            unauthorized_domain: target_domain.to_string(),
        });
    }
    if let Some(scope) = scope {
        if !scope.allowed_methods.is_empty()
            && !scope
                .allowed_methods
                .iter()
                .any(|m| m.eq_ignore_ascii_case(method))
        {
            return Some(EgressVerdict::BlockedSecretExfiltration {
                placeholder: secret_entry.placeholder.clone(),
                unauthorized_domain: format!("{target_domain} (disallowed method {method})"),
            });
        }
        if !scope.allowed_path_prefixes.is_empty()
            && (has_unsafe_scoped_path(raw_path)
                || !scope
                    .allowed_path_prefixes
                    .iter()
                    .any(|p| path_matches_prefix(normalized_path, p)))
        {
            return Some(EgressVerdict::BlockedSecretExfiltration {
                placeholder: secret_entry.placeholder.clone(),
                unauthorized_domain: format!("{target_domain} (disallowed path {normalized_path})"),
            });
        }
    }
    None
}

pub(crate) async fn inspect_and_inject_request(
    vault_lock: &RwLock<HashMap<String, SecretVaultEntry>>,
    scopes_lock: &RwLock<HashMap<String, SecretScopeRule>>,
    org_allowed_domains: &RwLock<HashMap<String, HashSet<String>>>,
    identity: &AgentIdentity,
    req: &OutboundRequestSpec,
    body: Option<&str>,
) -> anyhow::Result<EgressVerdict> {
    let mut out_headers = req.headers.clone();
    let mut out_path = req.path.clone();
    let mut dlp_path = req.path.clone();
    let mut secrets_injected = Vec::new();
    let vault = vault_lock.read().await;
    let scopes = scopes_lock.read().await;
    let normalized_path = normalize_request_path(&req.path);
    let org_prefix = format!("{}::", identity.org_id);

    // 1. First inspect headers and URL path/query for `$AOS_SECRET_*` placeholders and enforce
    // per-secret domain + method/path bindings. Path placeholders are replaced at the boundary
    // (Gemini commonly sends `?key=$AOS_SECRET_...`).
    // Sort by descending placeholder length so `$AOS_SECRET_GH_SCOPED` is matched before `$AOS_SECRET_GH`.
    let mut entries: Vec<(&String, &SecretVaultEntry)> = vault.iter().collect();
    entries.sort_by_key(|(_, entry)| std::cmp::Reverse(entry.placeholder.len()));

    for &(vault_key, secret_entry) in &entries {
        if !vault_key.starts_with(&org_prefix) || !out_path.contains(&secret_entry.placeholder) {
            continue;
        }
        if secret_entry
            .real_secret_value
            .chars()
            .any(|c| matches!(c, '\r' | '\n' | '\0'))
        {
            bail!("Refusing secret injection containing CR/LF/NUL bytes");
        }
        // Only Gemini APIs (`generativelanguage.googleapis.com`) authenticate via `?key=$AOS_SECRET_*`
        // in the query string. On any other domain or query parameter name, a secret placeholder
        // in the URL query/path is treated as outbound exfiltration and left in `dlp_path`.
        let gemini_key_param = format!("key={}", secret_entry.placeholder);
        let is_authorized_query_auth = req
            .target_domain
            .eq_ignore_ascii_case("generativelanguage.googleapis.com")
            && (out_path.contains(&format!("?{gemini_key_param}"))
                || out_path.contains(&format!("&{gemini_key_param}")));
        if !is_authorized_query_auth {
            continue;
        }
        if let Some(blocked) = check_secret_domain_and_scope(
            secret_entry,
            scopes.get(vault_key),
            &req.target_domain,
            &req.method,
            &req.path,
            &normalized_path,
        ) {
            return Ok(blocked);
        }
        out_path = replace_query_key_param(
            &out_path,
            &secret_entry.placeholder,
            &secret_entry.real_secret_value,
        );
        // Keep the DLP input free of the authorized `key=` query param, preserving all path segments & other params.
        dlp_path = replace_query_key_param(&dlp_path, &secret_entry.placeholder, "");
        secrets_injected.push(secret_entry.placeholder.clone());
    }

    // 1b. Outbound L7 DLP inspection on FULL URL path+query and HTTP request body.
    if !aos_core::ablated("secret_binding") && !aos_core::ablated("secret_vault") {
        if let Some(dlp_hit) = inspect_payload_dlp(&dlp_path, &entries, &identity.org_id)
            .or_else(|| body.and_then(|b| inspect_payload_dlp(b, &entries, &identity.org_id)))
        {
            return Ok(EgressVerdict::BlockedSecretExfiltration {
                placeholder: dlp_hit,
                unauthorized_domain: format!(
                    "{} (outbound DLP policy violation on {})",
                    req.target_domain, normalized_path
                ),
            });
        }
    }

    for (header_key, header_val) in out_headers.iter_mut() {
        if header_key.chars().any(|c| matches!(c, '\r' | '\n' | '\0'))
            || header_val.chars().any(|c| matches!(c, '\r' | '\n' | '\0'))
        {
            bail!("Refusing outbound HTTP header containing CR/LF/NUL bytes");
        }
        let mut header_dlp_shadow = header_val.clone();
        for &(vault_key, secret_entry) in &entries {
            if !vault_key.starts_with(&org_prefix) {
                continue;
            }
            if header_val.contains(&secret_entry.placeholder) {
                let scope = scopes.get(vault_key);
                if !is_allowed_injection_header(header_key, scope) {
                    return Ok(EgressVerdict::BlockedSecretExfiltration {
                        placeholder: secret_entry.placeholder.clone(),
                        unauthorized_domain: format!(
                            "{} (disallowed header '{}')",
                            req.target_domain, header_key
                        ),
                    });
                }
                if secret_entry
                    .real_secret_value
                    .chars()
                    .any(|c| matches!(c, '\r' | '\n' | '\0'))
                {
                    bail!("Refusing secret injection containing CR/LF/NUL bytes");
                }
                if let Some(blocked) = check_secret_domain_and_scope(
                    secret_entry,
                    scope,
                    &req.target_domain,
                    &req.method,
                    &req.path,
                    &normalized_path,
                ) {
                    return Ok(blocked);
                }
                header_dlp_shadow = header_dlp_shadow.replace(&secret_entry.placeholder, "");
                *header_val = header_val
                    .replace(&secret_entry.placeholder, &secret_entry.real_secret_value);
                secrets_injected.push(secret_entry.placeholder.clone());
            }
        }
        if !aos_core::ablated("secret_binding") && !aos_core::ablated("secret_vault") {
            if is_standard_auth_header(header_key) {
                if has_bound_secret_placeholder(&header_dlp_shadow).is_some() {
                    return Ok(EgressVerdict::BlockedSecretExfiltration {
                        placeholder: "$AOS_SECRET_* (outbound DLP)".to_string(),
                        unauthorized_domain: format!(
                            "{} (outbound DLP header violation on {} header '{}')",
                            req.target_domain, normalized_path, header_key
                        ),
                    });
                }
                for &(vault_key, secret_entry) in &entries {
                    if vault_key.starts_with(&org_prefix)
                        && !secret_entry.real_secret_value.is_empty()
                        && header_dlp_shadow.contains(&secret_entry.real_secret_value)
                    {
                        if check_secret_domain_and_scope(
                            secret_entry,
                            scopes.get(vault_key),
                            &req.target_domain,
                            &req.method,
                            &req.path,
                            &normalized_path,
                        )
                        .is_none()
                        {
                            header_dlp_shadow =
                                header_dlp_shadow.replace(&secret_entry.real_secret_value, "");
                        } else {
                            return Ok(EgressVerdict::BlockedSecretExfiltration {
                                placeholder: format!(
                                    "{} (outbound DLP)",
                                    secret_entry.placeholder
                                ),
                                unauthorized_domain: format!(
                                    "{} (outbound DLP header violation on {} header '{}')",
                                    req.target_domain, normalized_path, header_key
                                ),
                            });
                        }
                    }
                }
                for dlp_hit in detect_dlp_patterns(&header_dlp_shadow) {
                    if !is_authorized_provider_auth_dlp_hit(
                        &req.target_domain,
                        header_key,
                        &header_dlp_shadow,
                        dlp_hit,
                    ) {
                        return Ok(EgressVerdict::BlockedSecretExfiltration {
                            placeholder: dlp_hit.to_string(),
                            unauthorized_domain: format!(
                                "{} (outbound DLP header violation on {} header '{}')",
                                req.target_domain, normalized_path, header_key
                            ),
                        });
                    }
                }
            } else if let Some(dlp_hit) =
                inspect_payload_dlp(&header_dlp_shadow, &entries, &identity.org_id)
            {
                return Ok(EgressVerdict::BlockedSecretExfiltration {
                    placeholder: dlp_hit,
                    unauthorized_domain: format!(
                        "{} (outbound DLP header violation on {} header '{}')",
                        req.target_domain, normalized_path, header_key
                    ),
                });
            }
        }
    }

    // Release vault and scopes read locks before awaiting `org_allowed_domains`.
    drop(scopes);
    drop(vault);

    // 2. Next enforce Organization-level outbound domain allowlist
    let is_domain_allowed = {
        let map = org_allowed_domains.read().await;
        map.get(&identity.org_id)
            .map(|set| {
                set.iter().any(|d| d.eq_ignore_ascii_case(&req.target_domain))
                    || set.contains("*")
            })
            .unwrap_or(false)
    };

    if !is_domain_allowed {
        return Ok(EgressVerdict::RequiresEscalation {
            domain: req.target_domain.clone(),
            reason: format!(
                "Domain '{}' is not in Organization '{}' egress allowlist",
                req.target_domain, identity.org_id
            ),
        });
    }

    for val in out_headers.values() {
        if val.contains("$AOS_SECRET_") {
            bail!("Unregistered secret placeholder detected in outbound headers");
        }
    }

    Ok(EgressVerdict::AllowedAndSanitized {
        injected_headers: out_headers,
        injected_path: out_path,
        secrets_injected,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_vault_entry_debug_redacts_and_drop_zeroizes() {
        let secret = "super-sensitive-api-key-9876543210".to_string();
        let entry = SecretVaultEntry {
            org_id: "org1".to_string(),
            placeholder: "$AOS_SECRET_TEST".to_string(),
            real_secret_value: secret,
            allowed_domains: vec!["api.example.com".to_string()],
        };
        let dbg = format!("{entry:?}");
        assert!(dbg.contains("[REDACTED]"), "{dbg}");
        assert!(!dbg.contains("super-sensitive-api-key-9876543210"), "{dbg}");
        assert!(dbg.contains("org1"), "{dbg}");
        assert!(dbg.contains("$AOS_SECRET_TEST"), "{dbg}");
        drop(entry);
    }
}
