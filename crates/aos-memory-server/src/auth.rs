use std::path::Path;

use aos_memory::{MemoryScopes, RemoteProfile, RemoteTokenClaims};
use aos_memory_gateway::{verify_token, GatewayConfig};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::Utc;
use ed25519_dalek::{Signer, SigningKey};
use rand::rngs::OsRng;
use rand::RngCore;
use serde_json::{json, Value};

pub struct TokenIssuer {
    signing_key: SigningKey,
    public_jwk: Value,
    verify_config: GatewayConfig,
}

#[derive(Debug, Clone)]
pub struct IssueClaims {
    pub session_id: String,
    pub agent_id: String,
    pub expires_at_ms: i64,
    pub scopes: MemoryScopes,
    pub profile: String,
    pub audience: String,
}

impl TokenIssuer {
    fn build_verify_config(signing_key: &SigningKey) -> GatewayConfig {
        GatewayConfig {
            profile: RemoteProfile {
                gateway_id: "local".to_string(),
                audience: "local".to_string(),
                allowed_endpoints: vec![],
                max_token_ttl_secs: 86_400,
            },
            verifying_key: signing_key.verifying_key(),
            check_session: false,
            rate_limit_per_minute: 0,
            audit_log: None,
        }
    }

    pub fn load_or_generate(secrets_dir: impl AsRef<Path>) -> anyhow::Result<Self> {
        let dir = secrets_dir.as_ref();
        aos_core::security::create_private_dir_0700(dir)?;
        let private_path = dir.join("ed25519-private.jwk");
        let public_path = dir.join("ed25519-public.jwk");

        if private_path.exists() {
            let private: Value = serde_json::from_str(&std::fs::read_to_string(&private_path)?)?;
            let d = private
                .get("d")
                .and_then(|value| value.as_str())
                .ok_or_else(|| anyhow::anyhow!("private JWK is missing 'd'"))?;
            let bytes: [u8; 32] = URL_SAFE_NO_PAD
                .decode(d)?
                .as_slice()
                .try_into()
                .map_err(|_| anyhow::anyhow!("Ed25519 private key must be 32 bytes"))?;
            let signing_key = SigningKey::from_bytes(&bytes);
            let public_jwk = public_jwk_for(&signing_key);
            let verify_config = Self::build_verify_config(&signing_key);
            return Ok(Self {
                signing_key,
                public_jwk,
                verify_config,
            });
        }

        let mut secret = [0u8; 32];
        OsRng.fill_bytes(&mut secret);
        let signing_key = SigningKey::from_bytes(&secret);
        let public_jwk = public_jwk_for(&signing_key);
        let mut private_jwk = public_jwk.clone();
        private_jwk["d"] = Value::String(URL_SAFE_NO_PAD.encode(signing_key.to_bytes()));
        aos_core::session::write_bytes_atomic_synced(
            &private_path,
            &serde_json::to_vec_pretty(&private_jwk)?,
        )?;
        aos_core::session::write_bytes_atomic_synced(
            &public_path,
            &serde_json::to_vec_pretty(&public_jwk)?,
        )?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&public_path, std::fs::Permissions::from_mode(0o644))?;
        }
        let verify_config = Self::build_verify_config(&signing_key);
        Ok(Self {
            signing_key,
            public_jwk,
            verify_config,
        })
    }

    pub fn public_jwk(&self) -> &Value {
        &self.public_jwk
    }

    pub fn issue(&self, claims: &IssueClaims) -> anyhow::Result<String> {
        let header = json!({ "alg": "EdDSA", "typ": "JWT", "kid": "aegis-memory-1" });
        let now = Utc::now();
        let payload = json!({
            "version": "1.0",
            "session_id": claims.session_id,
            "agent_id": claims.agent_id,
            "issued_at": now.to_rfc3339(),
            "expires_at": chrono::DateTime::from_timestamp_millis(claims.expires_at_ms)
                .map(|value| value.to_rfc3339())
                .unwrap_or_else(|| now.to_rfc3339()),
            "exp": claims.expires_at_ms / 1000,
            "scopes": claims.scopes,
            "profile": claims.profile,
            "audience": claims.audience,
        });
        let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header)?);
        let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload)?);
        let signed = format!("{header_b64}.{payload_b64}");
        let signature = self.signing_key.sign(signed.as_bytes());
        let signature_b64 = URL_SAFE_NO_PAD.encode(signature.to_bytes());
        Ok(format!("{signed}.{signature_b64}"))
    }

    pub fn verify(&self, token: &str) -> anyhow::Result<RemoteTokenClaims> {
        Ok(verify_token(token, &self.verify_config)?)
    }
}

fn public_jwk_for(signing_key: &SigningKey) -> Value {
    json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "kid": "aegis-memory-1",
        "x": URL_SAFE_NO_PAD.encode(signing_key.verifying_key().to_bytes()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn phase3_token_issuer_creates_0700_dir_and_0600_private_jwk() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let secrets_dir = dir.path().join("secrets");

        let issuer = TokenIssuer::load_or_generate(&secrets_dir).unwrap();
        let dir_mode = std::fs::metadata(&secrets_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);

        let priv_mode = std::fs::metadata(secrets_dir.join("ed25519-private.jwk"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(priv_mode, 0o600);

        let pub_mode = std::fs::metadata(secrets_dir.join("ed25519-public.jwk"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(pub_mode, 0o644);

        let reloaded = TokenIssuer::load_or_generate(&secrets_dir).unwrap();
        let token = issuer
            .issue(&IssueClaims {
                session_id: "sess-1".to_string(),
                agent_id: "agent-1".to_string(),
                expires_at_ms: Utc::now().timestamp_millis() + 60_000,
                scopes: MemoryScopes::default(),
                profile: "local".to_string(),
                audience: "local".to_string(),
            })
            .unwrap();
        let claims = reloaded.verify(&token).unwrap();
        assert_eq!(claims.session_id, "sess-1");
        assert_eq!(claims.agent_id, "agent-1");
    }
}
