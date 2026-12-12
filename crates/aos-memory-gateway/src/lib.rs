//! Aegis Memory Gateway (`aos-memory-gateway`).
//!
//! Validates UOMP remote tokens and forwards scoped memory requests to the
//! local Memory Guard. TLS/mTLS termination, rate limiting, and production
//! connection management belong to the runtime around this crate; the core
//! here is the token/request policy boundary.

use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use aos_memory::{
    validate_remote_access, validate_remote_identity, MemoryAction, RemoteAccessError,
    RemoteProfile, RemoteTokenClaims,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::rustls::server::WebPkiClientVerifier;
use tokio_rustls::rustls::{RootCertStore, ServerConfig};
use tokio_rustls::TlsAcceptor;

#[derive(Debug, Error)]
pub enum GatewayError {
    #[error("malformed UOMP token")]
    MalformedToken,
    #[error("unsupported token algorithm")]
    UnsupportedAlgorithm,
    #[error("invalid token signature")]
    InvalidSignature,
    #[error("token is missing required claim '{0}'")]
    MissingClaim(&'static str),
    #[error("missing bearer token")]
    MissingBearerToken,
    #[error("unsupported memory endpoint")]
    UnsupportedEndpoint,
    #[error(transparent)]
    Access(#[from] RemoteAccessError),
}

#[derive(Debug, Clone, Deserialize)]
struct Ed25519Jwk {
    kty: String,
    crv: String,
    x: String,
}

#[derive(Debug, Clone)]
pub struct GatewayConfig {
    pub profile: RemoteProfile,
    pub verifying_key: VerifyingKey,
    /// Ask the local Guard whether the UOMP session is still active before
    /// forwarding. Enabled by default; tests may disable it to run a mock Guard.
    pub check_session: bool,
    /// Per-session request limit per 60-second window. `0` disables the limit.
    pub rate_limit_per_minute: u32,
    /// Optional JSONL audit log. `None` writes to stderr.
    pub audit_log: Option<std::path::PathBuf>,
}

impl GatewayConfig {
    /// Build a gateway config from an Ed25519 JWK (`kty=OKP`, `crv=Ed25519`).
    pub fn from_jwk(profile: RemoteProfile, jwk_json: &str) -> anyhow::Result<Self> {
        let jwk: Ed25519Jwk = serde_json::from_str(jwk_json)?;
        if jwk.kty != "OKP" || jwk.crv != "Ed25519" {
            anyhow::bail!("expected an Ed25519 OKP JWK");
        }
        let raw = URL_SAFE_NO_PAD.decode(jwk.x)?;
        let bytes: [u8; 32] = raw
            .as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("Ed25519 public key must be 32 bytes"))?;
        let verifying_key = VerifyingKey::from_bytes(&bytes)?;
        Ok(Self {
            profile,
            verifying_key,
            check_session: true,
            rate_limit_per_minute: 60,
            audit_log: None,
        })
    }
}

#[derive(Debug, Deserialize)]
struct JwtPayload {
    profile: Option<String>,
    audience: Option<String>,
    session_id: Option<String>,
    agent_id: Option<String>,
    exp: Option<i64>,
    scopes: Option<aos_memory::MemoryScopes>,
}

/// Verify an EdDSA UOMP JWT and return the claims the gateway needs.
pub fn verify_token(
    token: &str,
    config: &GatewayConfig,
) -> Result<RemoteTokenClaims, GatewayError> {
    let mut parts = token.split('.');
    let header_b64 = parts.next().ok_or(GatewayError::MalformedToken)?;
    let payload_b64 = parts.next().ok_or(GatewayError::MalformedToken)?;
    let signature_b64 = parts.next().ok_or(GatewayError::MalformedToken)?;
    if parts.next().is_some() {
        return Err(GatewayError::MalformedToken);
    }

    let header_bytes = URL_SAFE_NO_PAD
        .decode(header_b64)
        .map_err(|_| GatewayError::MalformedToken)?;
    let header: Value =
        serde_json::from_slice(&header_bytes).map_err(|_| GatewayError::MalformedToken)?;
    if header.get("alg").and_then(|v| v.as_str()) != Some("EdDSA") {
        return Err(GatewayError::UnsupportedAlgorithm);
    }

    let signature_bytes = URL_SAFE_NO_PAD
        .decode(signature_b64)
        .map_err(|_| GatewayError::MalformedToken)?;
    let signature =
        Signature::from_slice(&signature_bytes).map_err(|_| GatewayError::MalformedToken)?;
    let signed = format!("{header_b64}.{payload_b64}");
    config
        .verifying_key
        .verify_strict(signed.as_bytes(), &signature)
        .map_err(|_| GatewayError::InvalidSignature)?;

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| GatewayError::MalformedToken)?;
    let payload: JwtPayload =
        serde_json::from_slice(&payload_bytes).map_err(|_| GatewayError::MalformedToken)?;

    let profile = payload
        .profile
        .ok_or(GatewayError::MissingClaim("profile"))?;
    let audience = payload
        .audience
        .ok_or(GatewayError::MissingClaim("audience"))?;
    let session_id = payload
        .session_id
        .ok_or(GatewayError::MissingClaim("session_id"))?;
    let agent_id = payload
        .agent_id
        .ok_or(GatewayError::MissingClaim("agent_id"))?;
    let exp = payload.exp.ok_or(GatewayError::MissingClaim("exp"))?;
    let scopes = payload.scopes.ok_or(GatewayError::MissingClaim("scopes"))?;

    Ok(RemoteTokenClaims {
        profile,
        audience,
        session_id,
        agent_id,
        expires_at_ms: exp.saturating_mul(1000),
        scopes,
    })
}

#[derive(Debug, Clone)]
pub struct GatewayRequest {
    pub method: String,
    pub path: String,
    pub authorization: Option<String>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct AuthorizedRequest {
    pub claims: RemoteTokenClaims,
    pub action: MemoryAction,
    pub resource: String,
}

enum GatewayRoute {
    Memory(MemoryAction, String),
    Payload,
}

/// Validate a remote HTTP request before forwarding it to local Memory Guard.
pub fn authorize_request(
    config: &GatewayConfig,
    request: &GatewayRequest,
    session_revoked: bool,
    now_ms: i64,
) -> Result<AuthorizedRequest, GatewayError> {
    let authorization = request
        .authorization
        .as_deref()
        .ok_or(GatewayError::MissingBearerToken)?;
    let token = authorization
        .strip_prefix("Bearer ")
        .ok_or(GatewayError::MissingBearerToken)?;
    let claims = verify_token(token, config)?;

    match route_request(&request.method, &request.path)? {
        GatewayRoute::Memory(action, resource) => {
            validate_remote_access(
                &config.profile,
                &claims,
                session_revoked,
                &request.path,
                action,
                &resource,
                now_ms,
            )?;
            Ok(AuthorizedRequest {
                claims,
                action,
                resource,
            })
        }
        GatewayRoute::Payload => {
            // Payload envelopes are already end-to-end encrypted and are bound
            // to the session by Guard. They do not consume a memory scope.
            validate_remote_identity(
                &config.profile,
                &claims,
                session_revoked,
                &request.path,
                now_ms,
            )?;
            let (action, resource) = if request.method == "POST" {
                (MemoryAction::Write, "payload".to_string())
            } else {
                (MemoryAction::Read, "payload".to_string())
            };
            Ok(AuthorizedRequest {
                claims,
                action,
                resource,
            })
        }
    }
}

fn percent_decode(input: &str, plus_as_space: bool) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                if i + 2 >= bytes.len() {
                    return None;
                }
                let hi = (bytes[i + 1] as char).to_digit(16)?;
                let lo = (bytes[i + 2] as char).to_digit(16)?;
                out.push(((hi << 4) | lo) as u8);
                i += 3;
            }
            b'+' if plus_as_space => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

fn validate_decoded_key(key: &str) -> Result<(), GatewayError> {
    if key.is_empty()
        || key.contains('/')
        || key.contains('\\')
        || key.contains("..")
        || key.bytes().any(|b| b == 0 || b.is_ascii_control())
    {
        return Err(GatewayError::UnsupportedEndpoint);
    }
    Ok(())
}

fn route_request(method: &str, path: &str) -> Result<GatewayRoute, GatewayError> {
    let (path_only, query) = match path.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (path, None),
    };
    if method == "POST" && path_only == "/v1/payload" && query.is_none() {
        return Ok(GatewayRoute::Payload);
    }
    if method == "GET" && query.is_none() {
        if let Some(id) = path_only.strip_prefix("/v1/payload/") {
            let lower = id.to_ascii_lowercase();
            if id.is_empty()
                || id.contains('/')
                || id.contains("..")
                || lower.contains("%2e")
                || lower.contains("%2f")
                || lower.contains("%5c")
            {
                return Err(GatewayError::UnsupportedEndpoint);
            }
            return Ok(GatewayRoute::Payload);
        }
    }
    if method == "PUT" {
        if let Some(raw_key) = path_only.strip_prefix("/v1/memory/") {
            let key = percent_decode(raw_key, false).ok_or(GatewayError::UnsupportedEndpoint)?;
            validate_decoded_key(&key)?;
            return Ok(GatewayRoute::Memory(
                MemoryAction::Write,
                format!("memory:key:{key}"),
            ));
        }
        return Err(GatewayError::UnsupportedEndpoint);
    }
    if method != "GET" {
        return Err(GatewayError::UnsupportedEndpoint);
    }
    if let Some(raw_key) = path_only.strip_prefix("/v1/memory/") {
        let key = percent_decode(raw_key, false).ok_or(GatewayError::UnsupportedEndpoint)?;
        validate_decoded_key(&key)?;
        return Ok(GatewayRoute::Memory(
            MemoryAction::Read,
            format!("memory:key:{key}"),
        ));
    }
    if path_only == "/v1/memory" {
        let query_str = query.ok_or(GatewayError::UnsupportedEndpoint)?;
        let mut found_tag: Option<String> = None;
        for pair in query_str.split('&').filter(|p| !p.is_empty()) {
            let (raw_k, raw_v) = pair.split_once('=').unwrap_or((pair, ""));
            let k = percent_decode(raw_k, true).ok_or(GatewayError::UnsupportedEndpoint)?;
            if k == "tag" {
                if found_tag.is_some() {
                    return Err(GatewayError::UnsupportedEndpoint);
                }
                let v = percent_decode(raw_v, true).ok_or(GatewayError::UnsupportedEndpoint)?;
                if v.is_empty() || v.bytes().any(|b| b == 0 || b.is_ascii_control()) {
                    return Err(GatewayError::UnsupportedEndpoint);
                }
                found_tag = Some(v);
            }
        }
        let tag = found_tag.ok_or(GatewayError::UnsupportedEndpoint)?;
        return Ok(GatewayRoute::Memory(
            MemoryAction::Read,
            format!("memory:tag:{tag}"),
        ));
    }
    Err(GatewayError::UnsupportedEndpoint)
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

#[derive(Debug, Serialize)]
struct GatewayAuditEvent<'a> {
    timestamp_ms: i64,
    gateway_id: &'a str,
    session_id: &'a str,
    agent_id: &'a str,
    method: &'a str,
    path: &'a str,
    decision: &'a str,
    status: u16,
}

#[derive(Clone)]
struct AuditLog {
    path: Option<std::path::PathBuf>,
    gateway_id: String,
}

impl AuditLog {
    fn new(path: Option<std::path::PathBuf>, gateway_id: String) -> Self {
        Self { path, gateway_id }
    }

    async fn record(
        &self,
        session_id: &str,
        agent_id: &str,
        method: &str,
        path: &str,
        decision: &str,
        status: u16,
    ) {
        let event = GatewayAuditEvent {
            timestamp_ms: now_ms(),
            gateway_id: &self.gateway_id,
            session_id,
            agent_id,
            method,
            path,
            decision,
            status,
        };
        let Ok(line) = serde_json::to_string(&event) else {
            return;
        };
        if let Some(path) = &self.path {
            if let Ok(meta) = tokio::fs::symlink_metadata(path).await {
                if meta.file_type().is_symlink() {
                    return;
                }
            }
            let mut opts = tokio::fs::OpenOptions::new();
            opts.create(true).append(true);
            #[cfg(unix)]
            {
                opts.mode(0o600);
            }
            if let Ok(mut file) = opts.open(path).await {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::{MetadataExt, PermissionsExt};
                    let Ok(lmeta) = tokio::fs::symlink_metadata(path).await else {
                        return;
                    };
                    let Ok(fmeta) = file.metadata().await else {
                        return;
                    };
                    if lmeta.file_type().is_symlink()
                        || lmeta.dev() != fmeta.dev()
                        || lmeta.ino() != fmeta.ino()
                    {
                        return;
                    }
                    let _ = file
                        .set_permissions(std::fs::Permissions::from_mode(0o600))
                        .await;
                }
                let _ = file.write_all(format!("{line}\n").as_bytes()).await;
                let _ = file.flush().await;
            }
        } else {
            eprintln!("{line}");
        }
    }
}

/// Build a TLS 1.3 acceptor. When `client_ca_path` is provided, client
/// certificates are required and verified against that CA (mTLS).
pub fn tls_acceptor(
    cert_path: &Path,
    key_path: &Path,
    client_ca_path: Option<&Path>,
) -> anyhow::Result<TlsAcceptor> {
    let certs = load_certs(cert_path)?;
    let key = load_private_key(key_path)?;
    // Both `ureq` and `tokio-rustls` use `rustls/ring`. Selecting the provider explicitly keeps
    // `cargo test --workspace` (and release builds) deterministic.
    let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&tokio_rustls::rustls::version::TLS13])?;
    let config = if let Some(ca_path) = client_ca_path {
        let mut roots = RootCertStore::empty();
        for cert in load_certs(ca_path)? {
            roots.add(cert)?;
        }
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()?;
        builder
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)?
    } else {
        builder.with_no_client_auth().with_single_cert(certs, key)?
    };
    Ok(TlsAcceptor::from(Arc::new(config)))
}

fn load_certs(
    path: &Path,
) -> anyhow::Result<Vec<tokio_rustls::rustls::pki_types::CertificateDer<'static>>> {
    let file = std::fs::File::open(path)?;
    let mut reader = BufReader::new(file);
    let certs = rustls_pemfile::certs(&mut reader).collect::<Result<Vec<_>, _>>()?;
    if certs.is_empty() {
        anyhow::bail!("no certificates found in {}", path.display());
    }
    Ok(certs)
}

fn load_private_key(
    path: &Path,
) -> anyhow::Result<tokio_rustls::rustls::pki_types::PrivateKeyDer<'static>> {
    let file = std::fs::File::open(path)?;
    let mut reader = BufReader::new(file);
    rustls_pemfile::private_key(&mut reader)?
        .ok_or_else(|| anyhow::anyhow!("no private key found in {}", path.display()))
}

struct RateLimiter {
    limit: u32,
    windows: std::sync::Mutex<
        std::collections::HashMap<String, std::collections::VecDeque<std::time::Instant>>,
    >,
}

const MAX_RATE_LIMIT_ENTRIES: usize = 4096;
const CLIENT_WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

impl RateLimiter {
    fn new(limit: u32) -> Self {
        Self {
            limit,
            windows: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    fn allow(&self, key: &str) -> bool {
        if self.limit == 0 {
            return true;
        }
        let now = std::time::Instant::now();
        let mut windows = self
            .windows
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if windows.len() > 1024 {
            windows.retain(|_, w| {
                while let Some(front) = w.front() {
                    if now.duration_since(*front).as_secs() >= 60 {
                        w.pop_front();
                    } else {
                        break;
                    }
                }
                !w.is_empty()
            });
        }
        if !windows.contains_key(key) && windows.len() >= MAX_RATE_LIMIT_ENTRIES {
            if let Some(oldest_key) = windows
                .iter()
                .min_by_key(|(_, w)| w.back().copied())
                .map(|(k, _)| k.clone())
            {
                windows.remove(&oldest_key);
            }
        }
        let window = windows.entry(key.to_string()).or_default();
        while let Some(front) = window.front() {
            if now.duration_since(*front).as_secs() >= 60 {
                window.pop_front();
            } else {
                break;
            }
        }
        if window.len() >= self.limit as usize {
            false
        } else {
            window.push_back(now);
            true
        }
    }
}

/// Start a minimal HTTP gateway that forwards authorized requests to Guard.
///
/// This listener is intentionally plain HTTP. In production, use
/// [`serve_tls`] or put a TLS 1.3 / mTLS terminator in front.
pub async fn serve(config: GatewayConfig, listen: &str, guard_url: &str) -> anyhow::Result<()> {
    serve_inner(config, listen, guard_url, None).await
}

/// Start the gateway with native TLS 1.3 (and optional mTLS).
pub async fn serve_tls(
    config: GatewayConfig,
    listen: &str,
    guard_url: &str,
    tls: TlsAcceptor,
) -> anyhow::Result<()> {
    serve_inner(config, listen, guard_url, Some(tls)).await
}

async fn serve_inner(
    config: GatewayConfig,
    listen: &str,
    guard_url: &str,
    tls: Option<TlsAcceptor>,
) -> anyhow::Result<()> {
    let listener = TcpListener::bind(listen).await?;
    let guard = GuardTarget::parse(guard_url)?;
    let limiter = std::sync::Arc::new(RateLimiter::new(config.rate_limit_per_minute));
    let audit = std::sync::Arc::new(AuditLog::new(
        config.audit_log.clone(),
        config.profile.gateway_id.clone(),
    ));
    let conn_semaphore = std::sync::Arc::new(tokio::sync::Semaphore::new(256));
    loop {
        let (stream, peer_addr) = listener.accept().await?;
        let Ok(permit) = conn_semaphore.clone().try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let peer_ip = peer_addr.ip();
        let config = config.clone();
        let guard = guard.clone();
        let limiter = limiter.clone();
        let audit = audit.clone();
        let tls = tls.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let result = match tls {
                Some(acceptor) => match tokio::time::timeout(
                    std::time::Duration::from_secs(30),
                    acceptor.accept(stream),
                )
                .await
                {
                    Ok(Ok(stream)) => {
                        handle_connection(stream, peer_ip, &config, &guard, &limiter, &audit).await
                    }
                    Ok(Err(error)) => {
                        eprintln!("memory gateway TLS handshake failed: {error}");
                        return;
                    }
                    Err(_) => {
                        eprintln!("memory gateway TLS handshake timed out");
                        return;
                    }
                },
                None => handle_connection(stream, peer_ip, &config, &guard, &limiter, &audit).await,
            };
            if let Err(error) = result {
                eprintln!("memory gateway connection error: {error}");
            }
        });
    }
}

#[derive(Debug, Clone)]
struct GuardTarget {
    host: String,
    port: u16,
}

impl GuardTarget {
    fn parse(url: &str) -> anyhow::Result<Self> {
        let rest = url
            .strip_prefix("http://")
            .ok_or_else(|| anyhow::anyhow!("guard URL must start with http://"))?;
        let authority = rest.split('/').next().unwrap_or(rest);
        let (host, port) = authority
            .rsplit_once(':')
            .ok_or_else(|| anyhow::anyhow!("guard URL must include host:port"))?;
        Ok(Self {
            host: host.to_string(),
            port: port.parse()?,
        })
    }
}

fn validate_forward_request_line_and_headers(
    method: &str,
    path: &str,
    authorization: Option<&str>,
) -> bool {
    if method.is_empty() || method.len() > 16 || !method.bytes().all(|b| b.is_ascii_uppercase()) {
        return false;
    }
    if !path.starts_with('/') {
        return false;
    }
    if path.bytes().any(|b| {
        b == b'\r'
            || b == b'\n'
            || b == b'\0'
            || b.is_ascii_control()
            || b.is_ascii_whitespace()
            || b == b'\\'
    }) {
        return false;
    }
    let path_only = path.split('?').next().unwrap_or(path);
    if path_only.split('/').any(|s| s == "..") {
        return false;
    }
    let lower = path.to_ascii_lowercase();
    if lower.contains("%2e") || lower.contains("%2f") || lower.contains("%5c") {
        return false;
    }
    if let Some(a) = authorization {
        if a.bytes().any(|b| b == b'\r' || b == b'\n' || b == b'\0') {
            return false;
        }
    }
    true
}

fn is_public_route(method: &str, path: &str) -> bool {
    if method == "POST" && path == "/v1/remote/requests" {
        return true;
    }
    if method == "GET" {
        if let Some(id) = path.strip_prefix("/v1/remote/requests/") {
            return !id.is_empty()
                && id.len() <= 128
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        }
    }
    false
}

async fn write_gateway_error<S>(stream: &mut S, status: &str, error_msg: &str) -> anyhow::Result<()>
where
    S: AsyncWrite + Unpin,
{
    let body = serde_json::json!({ "error": error_msg }).to_string();
    let response = format!(
        "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    tokio::time::timeout(CLIENT_WRITE_TIMEOUT, async {
        stream.write_all(response.as_bytes()).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| anyhow::anyhow!("timed out writing gateway error response to client"))??;
    Ok(())
}

fn configured_bridge_token() -> Option<String> {
    std::env::var("AOS_MEMORY_BRIDGE_TOKEN")
        .or_else(|_| std::env::var("UOMP_BRIDGE_TOKEN"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

async fn handle_connection<S>(
    mut stream: S,
    peer_ip: std::net::IpAddr,
    config: &GatewayConfig,
    guard: &GuardTarget,
    limiter: &RateLimiter,
    audit: &AuditLog,
) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    const IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_read = tokio::time::timeout(IO_TIMEOUT, async {
        loop {
            let read = stream.read(&mut chunk).await?;
            if read == 0 {
                return Ok::<bool, std::io::Error>(false);
            }
            buffer.extend_from_slice(&chunk[..read]);
            if buffer.windows(4).any(|window| window == b"\r\n\r\n") {
                return Ok(true);
            }
            if buffer.len() > 1024 * 1024 {
                return Ok(false);
            }
        }
    })
    .await;
    match header_read {
        Ok(Ok(true)) => {}
        Ok(Ok(false)) => return Ok(()),
        Ok(Err(e)) => return Err(e.into()),
        Err(_) => {
            let _ = write_gateway_error(&mut stream, "408 Request Timeout", "header read timed out").await;
            return Ok(());
        }
    }

    let header_end = buffer
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .unwrap_or(buffer.len());
    let headers_text = String::from_utf8_lossy(&buffer[..header_end]);
    let mut lines = headers_text.lines();
    let request_line = lines.next().unwrap_or_default();
    let mut request_parts = request_line.split_whitespace();
    let method = request_parts.next().unwrap_or_default().to_string();
    let path = request_parts.next().unwrap_or_default().to_string();

    let mut authorization = None;
    let mut seen_content_length: Option<usize> = None;
    let mut malformed_framing = false;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim().to_ascii_lowercase();
            let value = value.trim();
            if name == "authorization" {
                authorization = Some(value.to_string());
            } else if name == "transfer-encoding" {
                malformed_framing = true;
            } else if name == "content-length" {
                match value.parse::<usize>() {
                    Ok(parsed) => {
                        if let Some(prev) = seen_content_length {
                            if prev != parsed {
                                malformed_framing = true;
                            }
                        } else {
                            seen_content_length = Some(parsed);
                        }
                    }
                    Err(_) => {
                        malformed_framing = true;
                    }
                }
            }
        }
    }

    if malformed_framing {
        return write_gateway_error(
            &mut stream,
            "400 Bad Request",
            "malformed or unsupported framing headers",
        )
        .await;
    }

    if !validate_forward_request_line_and_headers(&method, &path, authorization.as_deref()) {
        return write_gateway_error(
            &mut stream,
            "400 Bad Request",
            "malformed request target or headers",
        )
        .await;
    }

    let content_length = seen_content_length.unwrap_or(0);
    const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
    if content_length > MAX_BODY_BYTES {
        return write_gateway_error(
            &mut stream,
            "413 Payload Too Large",
            "request body exceeds maximum allowed size",
        )
        .await;
    }

    let body_start = header_end + 4;
    let mut body = buffer[body_start..].to_vec();
    let body_read = tokio::time::timeout(IO_TIMEOUT, async {
        while body.len() < content_length {
            let remaining = (content_length - body.len()).min(chunk.len());
            let read = stream.read(&mut chunk[..remaining]).await?;
            if read == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..read]);
        }
        Ok::<(), std::io::Error>(())
    })
    .await;
    if body_read.is_err() {
        return write_gateway_error(&mut stream, "408 Request Timeout", "body read timed out").await;
    }
    if body.len() < content_length {
        return write_gateway_error(&mut stream, "400 Bad Request", "truncated request body").await;
    }
    body.truncate(content_length);

    let request = GatewayRequest {
        method,
        path,
        authorization,
        body,
    };

    if is_public_route(&request.method, &request.path) {
        let public_rate_key = format!("public:{peer_ip}");
        if !limiter.allow(&public_rate_key) {
            audit
                .record("", "", &request.method, &request.path, "rate_limited", 429)
                .await;
            return write_gateway_error(&mut stream, "429 Too Many Requests", "rate limit exceeded")
                .await;
        }
        audit
            .record("", "", &request.method, &request.path, "allow", 200)
            .await;
        return forward(stream, request, guard, false).await;
    }

    match authorize_request(config, &request, false, now_ms()) {
        Ok(authorized) => {
            if !limiter.allow(&authorized.claims.session_id) {
                audit
                    .record(
                        &authorized.claims.session_id,
                        &authorized.claims.agent_id,
                        &request.method,
                        &request.path,
                        "rate_limited",
                        429,
                    )
                    .await;
                return write_gateway_error(
                    &mut stream,
                    "429 Too Many Requests",
                    "rate limit exceeded",
                )
                .await;
            }
            if config.check_session {
                let token = request
                    .authorization
                    .as_deref()
                    .and_then(|value| value.strip_prefix("Bearer "))
                    .unwrap_or_default();
                if !session_is_active(guard, token).await.unwrap_or(false) {
                    audit
                        .record(
                            &authorized.claims.session_id,
                            &authorized.claims.agent_id,
                            &request.method,
                            &request.path,
                            "deny",
                            401,
                        )
                        .await;
                    return write_gateway_error(
                        &mut stream,
                        "401 Unauthorized",
                        "session is not active",
                    )
                    .await;
                }
            }
            audit
                .record(
                    &authorized.claims.session_id,
                    &authorized.claims.agent_id,
                    &request.method,
                    &request.path,
                    "allow",
                    200,
                )
                .await;
            forward(stream, request, guard, true).await
        }
        Err(error) => {
            audit
                .record("", "", &request.method, &request.path, "deny", 401)
                .await;
            let status = match error {
                GatewayError::Access(_) | GatewayError::InvalidSignature => "403 Forbidden",
                _ => "401 Unauthorized",
            };
            write_gateway_error(&mut stream, status, &error.to_string()).await
        }
    }
}

async fn session_is_active(guard: &GuardTarget, token: &str) -> anyhow::Result<bool> {
    const IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
    let body = serde_json::json!({ "token": token }).to_string();
    let bridge_hdr = configured_bridge_token()
        .map(|t| format!("x-uomp-bridge-token: {t}\r\n"))
        .unwrap_or_default();
    tokio::time::timeout(IO_TIMEOUT, async {
        let mut upstream = TcpStream::connect((guard.host.as_str(), guard.port)).await?;
        let request = format!(
            "POST /v1/tokens/validate HTTP/1.1\r\nHost: {}:{}\r\n{bridge_hdr}content-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            guard.host,
            guard.port,
            body.len()
        );
        upstream.write_all(request.as_bytes()).await?;
        let mut response = Vec::new();
        upstream.take(1024 * 1024).read_to_end(&mut response).await?;
        let response = String::from_utf8_lossy(&response);
        let Some((head, body)) = response.split_once("\r\n\r\n") else {
            return Ok(false);
        };
        let status_line = head.lines().next().unwrap_or_default();
        if !(status_line.starts_with("HTTP/1.1 200") || status_line.starts_with("HTTP/1.0 200")) {
            return Ok(false);
        }
        let value: Value = serde_json::from_str(body).unwrap_or(Value::Null);
        Ok(value
            .get("valid")
            .and_then(|v| v.as_bool())
            .unwrap_or(false))
    })
    .await?
}

async fn forward<S>(
    mut client: S,
    request: GatewayRequest,
    guard: &GuardTarget,
    attach_bridge_token: bool,
) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    const IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
    const MAX_UPSTREAM_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
    let body = request.body;
    let content_type_header = if body.is_empty() {
        ""
    } else {
        "Content-Type: application/json\r\n"
    };
    let auth_hdr = request
        .authorization
        .as_deref()
        .map(|a| format!("Authorization: {a}\r\n"))
        .unwrap_or_default();
    let bridge_hdr = if attach_bridge_token {
        configured_bridge_token()
            .map(|t| format!("X-Uomp-Bridge-Token: {t}\r\n"))
            .unwrap_or_default()
    } else {
        String::new()
    };
    let request_head = format!(
        "{} {} HTTP/1.1\r\nHost: {}:{}\r\n{auth_hdr}{bridge_hdr}{content_type_header}Content-Length: {}\r\nConnection: close\r\n\r\n",
        request.method,
        request.path,
        guard.host,
        guard.port,
        body.len()
    );
    let response = tokio::time::timeout(IO_TIMEOUT, async {
        let mut upstream = TcpStream::connect((guard.host.as_str(), guard.port)).await?;
        upstream.write_all(request_head.as_bytes()).await?;
        upstream.write_all(&body).await?;
        let mut resp = Vec::new();
        upstream
            .take((MAX_UPSTREAM_RESPONSE_BYTES + 1) as u64)
            .read_to_end(&mut resp)
            .await?;
        Ok::<Vec<u8>, anyhow::Error>(resp)
    })
    .await??;
    if response.len() > MAX_UPSTREAM_RESPONSE_BYTES {
        return write_gateway_error(
            &mut client,
            "502 Bad Gateway",
            "upstream response exceeds maximum size",
        )
        .await;
    }
    tokio::time::timeout(CLIENT_WRITE_TIMEOUT, async {
        client.write_all(&response).await?;
        client.flush().await
    })
    .await
    .map_err(|_| anyhow::anyhow!("timed out writing forwarded response to client"))??;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use aos_memory::{MemoryScope, MemoryScopes, RemoteProfile};
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ed25519_dalek::{Signer, SigningKey};

    async fn read_full_http_request(sock: &mut tokio::net::TcpStream) -> String {
        use tokio::io::AsyncReadExt;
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
        String::from_utf8_lossy(&buf).to_string()
    }

    fn scopes(tag: &str) -> MemoryScopes {
        MemoryScopes {
            read: MemoryScope {
                tags: vec![tag.to_string()],
                ..Default::default()
            },
            write: MemoryScope::default(),
        }
    }

    fn token(
        signing_key: &SigningKey,
        profile: &str,
        audience: &str,
        exp: i64,
        scopes: MemoryScopes,
    ) -> String {
        let header = serde_json::json!({ "alg": "EdDSA", "typ": "JWT" });
        let payload = serde_json::json!({
            "profile": profile,
            "audience": audience,
            "session_id": "sess-1",
            "agent_id": "remote-agent",
            "exp": exp,
            "scopes": scopes,
        });
        let header_b64 = URL_SAFE_NO_PAD.encode(header.to_string());
        let payload_b64 = URL_SAFE_NO_PAD.encode(payload.to_string());
        let signed = format!("{header_b64}.{payload_b64}");
        let signature = signing_key.sign(signed.as_bytes());
        let signature_b64 = URL_SAFE_NO_PAD.encode(signature.to_bytes());
        format!("{signed}.{signature_b64}")
    }

    fn config(signing_key: &SigningKey) -> GatewayConfig {
        GatewayConfig {
            profile: RemoteProfile {
                gateway_id: "gw-1".to_string(),
                audience: "https://gateway.example.com".to_string(),
                allowed_endpoints: vec!["/v1/memory".to_string()],
                max_token_ttl_secs: 600,
            },
            verifying_key: signing_key.verifying_key(),
            check_session: false,
            rate_limit_per_minute: 0,
            audit_log: None,
        }
    }

    #[test]
    fn verifies_a_valid_remote_token() {
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let config = config(&signing_key);
        let token = token(
            &signing_key,
            "remote",
            "https://gateway.example.com",
            1_300,
            scopes("notes/projects"),
        );

        let claims = verify_token(&token, &config).expect("valid token");
        assert_eq!(claims.agent_id, "remote-agent");
        assert_eq!(claims.expires_at_ms, 1_300_000);
        assert_eq!(claims.scopes.read.tags, vec!["notes/projects"]);
    }

    #[test]
    fn rejects_wrong_audience_and_bad_signature() {
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let config = config(&signing_key);
        let wrong_audience = token(
            &signing_key,
            "remote",
            "https://other.example.com",
            1_300,
            scopes("notes/projects"),
        );
        assert!(matches!(
            authorize_request(
                &config,
                &GatewayRequest {
                    method: "GET".to_string(),
                    path: "/v1/memory?tag=notes/projects".to_string(),
                    authorization: Some(format!("Bearer {wrong_audience}")),
                    body: vec![],
                },
                false,
                1_000_000,
            ),
            Err(GatewayError::Access(RemoteAccessError::AudienceMismatch))
        ));

        let valid = token(
            &signing_key,
            "remote",
            "https://gateway.example.com",
            1_300,
            scopes("notes/projects"),
        );
        let mut tampered = valid.clone();
        tampered.push('x');
        assert!(matches!(
            verify_token(&tampered, &config),
            Err(GatewayError::MalformedToken) | Err(GatewayError::InvalidSignature)
        ));
    }

    #[tokio::test]
    async fn proxies_an_authorized_request_to_guard() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use tokio::time::{sleep, Duration};

        let guard = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let guard_addr = guard.local_addr().unwrap();
        let guard_task = tokio::spawn(async move {
            let (mut socket, _) = guard.accept().await.unwrap();
            let request = read_full_http_request(&mut socket).await;
            assert!(request.contains("GET /v1/memory?tag=notes/projects"));
            socket
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 11\r\nconnection: close\r\n\r\n{\"ok\":true}")
                .await
                .unwrap();
            socket.flush().await.unwrap();
            let _ = socket.shutdown().await;
        });

        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let config = config(&signing_key);
        let exp = now_ms() / 1000 + 600;
        let token = token(
            &signing_key,
            "remote",
            "https://gateway.example.com",
            exp,
            scopes("notes/projects"),
        );

        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gateway_addr = probe.local_addr().unwrap();
        drop(probe);
        let listen = gateway_addr.to_string();
        let guard_url = format!("http://{guard_addr}");
        tokio::spawn(async move {
            let _ = serve(config, &listen, &guard_url).await;
        });

        let mut stream = None;
        for _ in 0..50 {
            if let Ok(candidate) = TcpStream::connect(gateway_addr).await {
                stream = Some(candidate);
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
        let mut stream = stream.expect("gateway should accept connections");
        let request = format!(
            "GET /v1/memory?tag=notes/projects HTTP/1.1\r\nHost: {gateway_addr}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        let response = String::from_utf8_lossy(&response);
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        assert!(response.contains("{\"ok\":true}"), "{response}");

        guard_task.await.unwrap();
    }

    #[tokio::test]
    async fn checks_session_state_before_forwarding() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use tokio::time::{sleep, Duration};

        let guard = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let guard_addr = guard.local_addr().unwrap();
        let guard_task = tokio::spawn(async move {
            // 1. Session validation call.
            let (mut socket, _) = guard.accept().await.unwrap();
            let request = read_full_http_request(&mut socket).await;
            assert!(request.contains("POST /v1/tokens/validate"));
            socket
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 11\r\nconnection: close\r\n\r\n{\"valid\":true}")
                .await
                .unwrap();
            socket.flush().await.unwrap();
            let _ = socket.shutdown().await;
            drop(socket);

            // 2. Actual memory read.
            let (mut socket, _) = guard.accept().await.unwrap();
            let request = read_full_http_request(&mut socket).await;
            assert!(request.contains("GET /v1/memory?tag=notes/projects"));
            socket
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 11\r\nconnection: close\r\n\r\n{\"ok\":true}")
                .await
                .unwrap();
            socket.flush().await.unwrap();
            let _ = socket.shutdown().await;
        });

        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let mut config = config(&signing_key);
        config.check_session = true;
        let exp = now_ms() / 1000 + 600;
        let token = token(
            &signing_key,
            "remote",
            "https://gateway.example.com",
            exp,
            scopes("notes/projects"),
        );

        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gateway_addr = probe.local_addr().unwrap();
        drop(probe);
        let listen = gateway_addr.to_string();
        let guard_url = format!("http://{guard_addr}");
        tokio::spawn(async move {
            let _ = serve(config, &listen, &guard_url).await;
        });

        let mut stream = None;
        for _ in 0..50 {
            if let Ok(candidate) = TcpStream::connect(gateway_addr).await {
                stream = Some(candidate);
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
        let mut stream = stream.expect("gateway should accept connections");
        let request = format!(
            "GET /v1/memory?tag=notes/projects HTTP/1.1\r\nHost: {gateway_addr}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        let response = String::from_utf8_lossy(&response);
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        assert!(response.contains("{\"ok\":true}"), "{response}");

        guard_task.await.unwrap();
    }

    #[test]
    fn builds_tls_acceptor_from_pem_files() {
        let dir = tempfile::tempdir().unwrap();
        let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        std::fs::write(&cert_path, generated.cert.pem()).unwrap();
        std::fs::write(&key_path, generated.key_pair.serialize_pem()).unwrap();

        assert!(tls_acceptor(&cert_path, &key_path, None).is_ok());
        assert!(tls_acceptor(&cert_path, &key_path, Some(&cert_path)).is_ok());
    }

    #[test]
    fn rate_limiter_blocks_after_the_per_minute_budget() {
        let limiter = RateLimiter::new(2);
        assert!(limiter.allow("sess-1"));
        assert!(limiter.allow("sess-1"));
        assert!(!limiter.allow("sess-1"));
        assert!(limiter.allow("sess-2"));
    }

    #[test]
    fn remote_onboarding_routes_are_public() {
        assert!(is_public_route("POST", "/v1/remote/requests"));
        assert!(is_public_route("GET", "/v1/remote/requests/req-1"));
        assert!(!is_public_route("GET", "/v1/memory?tag=notes/projects"));
        assert!(!is_public_route("POST", "/v1/payload"));
    }

    #[test]
    fn routes_encrypted_payloads_without_a_memory_scope() {
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let mut config = config(&signing_key);
        config.profile.allowed_endpoints = vec![];
        let token = token(
            &signing_key,
            "remote",
            "https://gateway.example.com",
            1_300,
            MemoryScopes::default(),
        );

        let upload = GatewayRequest {
            method: "POST".to_string(),
            path: "/v1/payload".to_string(),
            authorization: Some(format!("Bearer {token}")),
            body: b"{}".to_vec(),
        };
        assert!(authorize_request(&config, &upload, false, 1_000_000).is_ok());

        let fetch = GatewayRequest {
            method: "GET".to_string(),
            path: "/v1/payload/pay_1".to_string(),
            ..upload
        };
        assert!(authorize_request(&config, &fetch, false, 1_000_000).is_ok());

        let memory = GatewayRequest {
            method: "GET".to_string(),
            path: "/v1/memory?tag=notes/projects".to_string(),
            ..fetch
        };
        assert!(matches!(
            authorize_request(&config, &memory, false, 1_000_000),
            Err(GatewayError::Access(RemoteAccessError::ScopeDenied))
        ));
    }

    #[test]
    fn routes_put_requests_with_write_scope() {
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let config = config(&signing_key);
        let token = token(
            &signing_key,
            "remote",
            "https://gateway.example.com",
            1_300,
            MemoryScopes {
                read: MemoryScope::default(),
                write: MemoryScope {
                    keys: vec!["note.projects.plan".to_string()],
                    ..Default::default()
                },
            },
        );

        let request = GatewayRequest {
            method: "PUT".to_string(),
            path: "/v1/memory/note.projects.plan".to_string(),
            authorization: Some(format!("Bearer {token}")),
            body: b"{\"value\":\"x\"}".to_vec(),
        };
        let authorized = authorize_request(&config, &request, false, 1_000_000).unwrap();
        assert_eq!(authorized.action, MemoryAction::Write);
        assert_eq!(authorized.resource, "memory:key:note.projects.plan");

        let read_request = GatewayRequest {
            method: "GET".to_string(),
            path: "/v1/memory/note.projects.plan".to_string(),
            ..request
        };
        assert!(matches!(
            authorize_request(&config, &read_request, false, 1_000_000),
            Err(GatewayError::Access(RemoteAccessError::ScopeDenied))
        ));
    }

    #[test]
    fn routes_tag_and_key_requests_and_enforces_scope() {
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let config = config(&signing_key);
        let token = token(
            &signing_key,
            "remote",
            "https://gateway.example.com",
            1_300,
            scopes("notes/projects"),
        );

        let tag_request = GatewayRequest {
            method: "GET".to_string(),
            path: "/v1/memory?tag=notes/projects".to_string(),
            authorization: Some(format!("Bearer {token}")),
            body: vec![],
        };
        let authorized = authorize_request(&config, &tag_request, false, 1_000_000).unwrap();
        assert_eq!(authorized.resource, "memory:tag:notes/projects");

        let key_request = GatewayRequest {
            path: "/v1/memory/note.projects.plan".to_string(),
            ..tag_request
        };
        assert!(matches!(
            authorize_request(&config, &key_request, false, 1_000_000),
            Err(GatewayError::Access(RemoteAccessError::ScopeDenied))
        ));
    }

    #[test]
    fn phase3_public_route_blocks_path_traversal_and_encoded_dots() {
        assert!(is_public_route("GET", "/v1/remote/requests/req-1"));
        assert!(!is_public_route("GET", "/v1/remote/requests/../../v1/audit"));
        assert!(!is_public_route(
            "GET",
            "/v1/remote/requests/%2e%2e/v1/sessions"
        ));
        assert!(!is_public_route("GET", "/v1/remote/requests/a/b"));
        assert!(!is_public_route("GET", "/v1/remote/requests/req-1?x=1"));
        assert!(!is_public_route("GET", "/v1/remote/requests/"));
    }

    #[test]
    fn phase3_forward_validator_blocks_crlf_and_traversal() {
        assert!(validate_forward_request_line_and_headers(
            "GET",
            "/v1/memory?tag=notes/projects",
            Some("Bearer tok-123"),
        ));
        assert!(!validate_forward_request_line_and_headers(
            "GET",
            "/v1/memory\rX-Evil: 1",
            None,
        ));
        assert!(!validate_forward_request_line_and_headers(
            "GET",
            "/v1/memory\nX-Evil: 1",
            None,
        ));
        assert!(!validate_forward_request_line_and_headers(
            "GET",
            "/v1/memory\0",
            None,
        ));
        assert!(!validate_forward_request_line_and_headers(
            "GET",
            "/v1/memory",
            Some("Bearer tok\rX-Evil: 1"),
        ));
        assert!(!validate_forward_request_line_and_headers(
            "GET",
            "/v1/memory",
            Some("Bearer tok\nX-Evil: 1"),
        ));
        assert!(!validate_forward_request_line_and_headers(
            "GET",
            "/v1/memory",
            Some("Bearer tok\0"),
        ));
        assert!(!validate_forward_request_line_and_headers(
            "GET",
            "/v1/remote/../audit",
            None,
        ));
        assert!(!validate_forward_request_line_and_headers(
            "GET",
            "/v1/remote/%2e%2e/audit",
            None,
        ));
        assert!(!validate_forward_request_line_and_headers(
            "GET",
            "/v1/remote/%2Faudit",
            None,
        ));
        assert!(!validate_forward_request_line_and_headers(
            "GET",
            "/v1/remote\\audit",
            None,
        ));
        assert!(!validate_forward_request_line_and_headers(
            "GET",
            "v1/memory",
            None,
        ));
    }

    #[test]
    fn route_request_parses_query_strictly_and_decodes_percent_encoding() {
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let config = config(&signing_key);
        let token = token(
            &signing_key,
            "remote",
            "https://gateway.example.com",
            1_300,
            scopes("notes/projects"),
        );

        // Non-`tag` query parameter containing `tag=` substring must not match.
        let xtag = GatewayRequest {
            method: "GET".to_string(),
            path: "/v1/memory?xtag=notes/projects".to_string(),
            authorization: Some(format!("Bearer {token}")),
            body: vec![],
        };
        assert!(matches!(
            authorize_request(&config, &xtag, false, 1_000_000),
            Err(GatewayError::UnsupportedEndpoint)
        ));

        // Duplicate `tag` parameters (HPP attempt) must be rejected.
        let dup_tag = GatewayRequest {
            path: "/v1/memory?tag=notes/projects&tag=private/secrets".to_string(),
            ..xtag.clone()
        };
        assert!(matches!(
            authorize_request(&config, &dup_tag, false, 1_000_000),
            Err(GatewayError::UnsupportedEndpoint)
        ));

        // Percent-encoded tag must be decoded before `scope_allows`.
        let encoded_forbidden_tag = GatewayRequest {
            path: "/v1/memory?tag=private%2Fsecrets".to_string(),
            ..xtag.clone()
        };
        assert!(matches!(
            authorize_request(&config, &encoded_forbidden_tag, false, 1_000_000),
            Err(GatewayError::Access(RemoteAccessError::ScopeDenied))
        ));

        let encoded_allowed_tag = GatewayRequest {
            path: "/v1/memory?foo=1&tag=notes%2Fprojects".to_string(),
            ..xtag
        };
        let auth = authorize_request(&config, &encoded_allowed_tag, false, 1_000_000).unwrap();
        assert_eq!(auth.resource, "memory:tag:notes/projects");
    }

    #[tokio::test]
    async fn public_route_omits_bridge_token_and_rate_limits_per_ip() {
        let mut guard_listener = None;
        if let Ok(raw) = std::env::var("AOS_LOOPBACK_PORTS") {
            for p in raw.split(',').filter_map(|s| s.trim().parse::<u16>().ok()) {
                if let Ok(l) = tokio::net::TcpListener::bind(("127.0.0.1", p)).await {
                    guard_listener = Some(l);
                    break;
                }
            }
        }
        let guard_listener = match guard_listener {
            Some(l) => l,
            None => tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(),
        };
        let guard_addr = guard_listener.local_addr().unwrap();
        let captured = std::sync::Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
        let captured_srv = captured.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = guard_listener.accept().await {
                let raw = read_full_http_request(&mut sock).await;
                captured_srv.lock().await.push(raw);
                let resp = "HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}";
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let mut cfg = config(&signing_key);
        cfg.rate_limit_per_minute = 1;
        let guard = GuardTarget {
            host: "127.0.0.1".to_string(),
            port: guard_addr.port(),
        };
        let limiter = std::sync::Arc::new(RateLimiter::new(1));
        let audit = std::sync::Arc::new(AuditLog::new(None, "gw".to_string()));
        std::env::set_var("AOS_MEMORY_BRIDGE_TOKEN", "bridge-secret-xyz");

        // IP 1 request 1 succeeds and omits X-Uomp-Bridge-Token.
        let ip1: std::net::IpAddr = "198.51.100.1".parse().unwrap();
        let ip2: std::net::IpAddr = "198.51.100.2".parse().unwrap();
        let req_bytes = b"POST /v1/remote/requests HTTP/1.1\r\nHost: gw\r\nContent-Length: 2\r\n\r\n{}";

        let (mut c1, s1) = tokio::io::duplex(4096);
        let h1 = tokio::spawn({
            let cfg = cfg.clone();
            let guard = guard.clone();
            let limiter = limiter.clone();
            let audit = audit.clone();
            async move { handle_connection(s1, ip1, &cfg, &guard, &limiter, &audit).await }
        });
        c1.write_all(req_bytes).await.unwrap();
        let mut r1 = Vec::new();
        c1.read_to_end(&mut r1).await.unwrap();
        h1.await.unwrap().unwrap();
        assert!(String::from_utf8_lossy(&r1).starts_with("HTTP/1.1 200 OK"));

        // IP 1 request 2 is rate-limited (429), while IP 2 request 1 still succeeds!
        let (mut c1_b, s1_b) = tokio::io::duplex(4096);
        let h1_b = tokio::spawn({
            let cfg = cfg.clone();
            let guard = guard.clone();
            let limiter = limiter.clone();
            let audit = audit.clone();
            async move { handle_connection(s1_b, ip1, &cfg, &guard, &limiter, &audit).await }
        });
        c1_b.write_all(req_bytes).await.unwrap();
        let mut r1_b = Vec::new();
        c1_b.read_to_end(&mut r1_b).await.unwrap();
        h1_b.await.unwrap().unwrap();
        assert!(String::from_utf8_lossy(&r1_b).starts_with("HTTP/1.1 429 Too Many Requests"));

        let (mut c2, s2) = tokio::io::duplex(4096);
        let h2 = tokio::spawn({
            let cfg = cfg.clone();
            let guard = guard.clone();
            let limiter = limiter.clone();
            let audit = audit.clone();
            async move { handle_connection(s2, ip2, &cfg, &guard, &limiter, &audit).await }
        });
        c2.write_all(req_bytes).await.unwrap();
        let mut r2 = Vec::new();
        c2.read_to_end(&mut r2).await.unwrap();
        h2.await.unwrap().unwrap();
        assert!(String::from_utf8_lossy(&r2).starts_with("HTTP/1.1 200 OK"));

        let seen = captured.lock().await;
        assert_eq!(seen.len(), 2);
        for req in seen.iter() {
            assert!(
                !req.to_ascii_lowercase().contains("x-uomp-bridge-token"),
                "public route leaked bridge token: {req}"
            );
        }
    }

    #[test]
    fn rate_limiter_bounds_map_size_under_key_flood() {
        let limiter = RateLimiter::new(5);
        for i in 0..(MAX_RATE_LIMIT_ENTRIES + 500) {
            assert!(limiter.allow(&format!("10.0.{}.{}", i / 256, i % 256)));
        }
        let guard = limiter.windows.lock().unwrap();
        assert!(guard.len() <= MAX_RATE_LIMIT_ENTRIES);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn audit_log_enforces_0600_and_skips_symlinks() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("gateway-audit.jsonl");
        let audit = AuditLog::new(Some(log_path.clone()), "gw-test".to_string());
        audit
            .record("ses-1", "agent-1", "GET", "/v1/memory", "allow", 200)
            .await;
        let mode = std::fs::metadata(&log_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let target = dir.path().join("target.txt");
        std::fs::write(&target, "keep").unwrap();
        let sym_path = dir.path().join("sym.jsonl");
        std::os::unix::fs::symlink(&target, &sym_path).unwrap();
        let sym_audit = AuditLog::new(Some(sym_path), "gw-test".to_string());
        sym_audit
            .record("ses-1", "agent-1", "GET", "/v1/memory", "allow", 200)
            .await;
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
    }
}
