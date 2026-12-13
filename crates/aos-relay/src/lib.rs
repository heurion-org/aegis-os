pub mod app_html;
pub mod crypto;
pub mod handoff;
pub mod hub;
pub mod protocol;
pub mod store;

use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Arc;

pub use crypto::{
    decode_sync_key_b64, decrypt_handoff_chunk, decrypt_handoff_core, derive_device_id_from_sec1,
    encrypt_handoff_chunk, encrypt_handoff_core, fingerprint_from_sec1, generate_sync_key_b64,
    host_accept_handshake, validate_p256_sec1_uncompressed, verify_p256_signature,
    ClientHandshakeState, DeviceIdentityKey, SessionCipher,
};
pub use handoff::{
    BlobStore, CommitHandoffRequest, HandoffManifestRecord, HandoffStore, LocalFsBlobStore,
    MAX_HANDOFF_CHUNK_BYTES, UNCOMMITTED_CHUNK_TTL_MS,
};
pub use hub::RelayHub;
pub use protocol::{
    ControlNotice, DeviceTrustCert, EncryptedFrame, FrameDirection, HandshakeAccept,
    HandshakeEnvelope, HandshakeInit, InnerPayload, RelayEnvelope, RelayRole, SessionAccessMode,
    SessionMode, SessionStatus, MAX_RELAY_FRAME_BYTES, PROTOCOL_VERSION,
};
pub use store::{
    ClaimedPairingInfo, PairedDeviceRecord, PendingPairingRecord, RelayStore, SharedSessionRecord,
    UpsertSessionRequest, WsTicketRecord,
};

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayPlanTier {
    #[default]
    Community,
    Pro,
    Team,
    Enterprise,
}

impl RelayPlanTier {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Community => "community",
            Self::Pro => "pro",
            Self::Team => "team",
            Self::Enterprise => "enterprise",
        }
    }

    pub fn max_paired_devices(&self) -> usize {
        match self {
            Self::Community => 1,
            Self::Pro => 5,
            Self::Team => 25,
            Self::Enterprise => usize::MAX,
        }
    }

    pub fn max_shared_sessions(&self) -> usize {
        match self {
            Self::Community => 0,
            Self::Pro => 8,
            Self::Team => 32,
            Self::Enterprise => 256,
        }
    }

    pub fn max_handoff_total_bytes(&self) -> u64 {
        match self {
            Self::Community => 0,
            Self::Pro => 5 * 1024 * 1024 * 1024,
            Self::Team => 25 * 1024 * 1024 * 1024,
            Self::Enterprise => 200 * 1024 * 1024 * 1024,
        }
    }

    pub fn max_handoff_core_bytes(&self) -> u64 {
        match self {
            Self::Community => 0,
            Self::Pro => 32 * 1024 * 1024,
            Self::Team => 64 * 1024 * 1024,
            Self::Enterprise => 128 * 1024 * 1024,
        }
    }

    pub fn max_handoff_bundle_bytes(&self) -> u64 {
        match self {
            Self::Community => 0,
            Self::Pro => 512 * 1024 * 1024,
            Self::Team => 1024 * 1024 * 1024,
            Self::Enterprise => 4 * 1024 * 1024 * 1024,
        }
    }

    pub fn handoff_ttl_secs(&self) -> i64 {
        match self {
            Self::Community => 0,
            Self::Pro => 14 * 86_400,
            Self::Team => 30 * 86_400,
            Self::Enterprise => 90 * 86_400,
        }
    }
}

pub struct RelayState {
    pub store: Arc<RelayStore>,
    pub hub: Arc<RelayHub>,
    pub handoff: Arc<HandoffStore>,
}

impl RelayState {
    pub fn new(paas_data_dir: impl AsRef<Path>) -> Self {
        let dir = paas_data_dir.as_ref();
        Self {
            store: Arc::new(RelayStore::new(dir)),
            hub: Arc::new(RelayHub::new()),
            handoff: Arc::new(HandoffStore::new(dir)),
        }
    }

    pub async fn purge_org(&self, org_id: &str) {
        self.hub.disconnect_org(org_id).await;
        let _ = self.store.purge_org(org_id).await;
        let _ = self.handoff.purge_org(org_id).await;
    }
}
