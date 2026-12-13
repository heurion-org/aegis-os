use crate::crypto::validate_relay_identifier;
use crate::RelayPlanTier;
use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::RwLock;
use uuid::Uuid;

pub const MAX_HANDOFF_CHUNK_BYTES: usize = 4 * 1024 * 1024;
pub const UNCOMMITTED_CHUNK_TTL_MS: i64 = 24 * 60 * 60 * 1000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandoffManifestRecord {
    pub handoff_id: String,
    pub org_id: String,
    pub session_id: String,
    pub source_device_id: String,
    pub created_at_ms: i64,
    pub expires_at_ms: i64,
    #[serde(default)]
    pub pinned: bool,
    pub core_bytes: u64,
    pub total_bytes: u64,
    #[serde(default)]
    pub chunk_hashes: Vec<String>,
    pub core_nonce_b64: String,
    pub encrypted_core_b64: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CommitHandoffRequest {
    pub handoff_id: Option<String>,
    pub session_id: String,
    pub source_device_id: String,
    #[serde(default)]
    pub pinned: bool,
    pub core_bytes: u64,
    pub total_bytes: u64,
    #[serde(default)]
    pub chunk_hashes: Vec<String>,
    pub core_nonce_b64: String,
    pub encrypted_core_b64: String,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct PersistedHandoffIndex {
    #[serde(default)]
    manifests: Vec<HandoffManifestRecord>,
}

#[async_trait]
pub trait BlobStore: Send + Sync {
    async fn put_chunk(&self, org_id: &str, sha256: &str, data: &[u8]) -> Result<u64>;
    async fn get_chunk(&self, org_id: &str, sha256: &str) -> Result<Option<Vec<u8>>>;
    async fn has_chunk(&self, org_id: &str, sha256: &str) -> Result<bool>;
    async fn chunk_size(&self, org_id: &str, sha256: &str) -> Result<Option<u64>>;
    async fn delete_chunk(&self, org_id: &str, sha256: &str) -> Result<u64>;
    async fn org_usage_bytes(&self, org_id: &str) -> Result<u64>;
    async fn list_chunks(&self, org_id: Option<&str>) -> Result<Vec<(String, String, i64)>>;
    async fn purge_org(&self, org_id: &str) -> Result<()>;
}

pub struct LocalFsBlobStore {
    base_dir: PathBuf,
}

impl LocalFsBlobStore {
    pub fn new(base_dir: impl AsRef<Path>) -> Self {
        Self {
            base_dir: base_dir.as_ref().to_path_buf(),
        }
    }

    fn validate_org(org_id: &str) -> Result<&str> {
        validate_relay_identifier("org_id", org_id)?;
        let trimmed = org_id.trim();
        if trimmed == "."
            || trimmed == ".."
            || trimmed.contains('/')
            || trimmed.contains('\\')
        {
            bail!("invalid org_id '{}'", org_id);
        }
        Ok(trimmed)
    }

    fn validate_sha256(sha256: &str) -> Result<String> {
        let clean = sha256.trim().to_ascii_lowercase();
        if clean.len() != 64 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!("invalid SHA-256 chunk hash '{}'", sha256);
        }
        Ok(clean)
    }

    fn chunk_path(&self, org_id: &str, sha256: &str) -> Result<PathBuf> {
        let org = Self::validate_org(org_id)?;
        let clean_sha = Self::validate_sha256(sha256)?;
        Ok(self.base_dir.join(org).join(clean_sha))
    }
}

#[async_trait]
impl BlobStore for LocalFsBlobStore {
    async fn put_chunk(&self, org_id: &str, sha256: &str, data: &[u8]) -> Result<u64> {
        let path = self.chunk_path(org_id, sha256)?;
        if let Ok(meta) = tokio::fs::metadata(&path).await {
            return Ok(meta.len());
        }
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        aos_core::session::write_bytes_atomic_synced_async(&path, data.to_vec()).await?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = tokio::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).await;
        }
        Ok(data.len() as u64)
    }

    async fn get_chunk(&self, org_id: &str, sha256: &str) -> Result<Option<Vec<u8>>> {
        let path = self.chunk_path(org_id, sha256)?;
        match tokio::fs::read(&path).await {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("reading chunk {}", path.display())),
        }
    }

    async fn has_chunk(&self, org_id: &str, sha256: &str) -> Result<bool> {
        let path = self.chunk_path(org_id, sha256)?;
        Ok(tokio::fs::try_exists(&path).await.unwrap_or(false))
    }

    async fn chunk_size(&self, org_id: &str, sha256: &str) -> Result<Option<u64>> {
        let path = self.chunk_path(org_id, sha256)?;
        match tokio::fs::metadata(&path).await {
            Ok(meta) if meta.is_file() => Ok(Some(meta.len())),
            Ok(_) => Ok(None),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("stating chunk {}", path.display())),
        }
    }

    async fn delete_chunk(&self, org_id: &str, sha256: &str) -> Result<u64> {
        let path = self.chunk_path(org_id, sha256)?;
        let size = tokio::fs::metadata(&path).await.map(|m| m.len()).unwrap_or(0);
        match tokio::fs::remove_file(&path).await {
            Ok(()) => Ok(size),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
            Err(e) => Err(e).with_context(|| format!("deleting chunk {}", path.display())),
        }
    }

    async fn org_usage_bytes(&self, org_id: &str) -> Result<u64> {
        let org = Self::validate_org(org_id)?;
        let org_dir = self.base_dir.join(org);
        let Ok(mut rd) = tokio::fs::read_dir(&org_dir).await else {
            return Ok(0);
        };
        let mut total = 0u64;
        while let Ok(Some(entry)) = rd.next_entry().await {
            if let Ok(meta) = entry.metadata().await {
                if meta.is_file() {
                    total = total.saturating_add(meta.len());
                }
            }
        }
        Ok(total)
    }

    async fn list_chunks(&self, org_id: Option<&str>) -> Result<Vec<(String, String, i64)>> {
        let mut out = Vec::new();
        let org_dirs: Vec<(String, PathBuf)> = if let Some(o) = org_id {
            let clean = Self::validate_org(o)?.to_string();
            let dir = self.base_dir.join(&clean);
            vec![(clean, dir)]
        } else {
            let Ok(mut rd) = tokio::fs::read_dir(&self.base_dir).await else {
                return Ok(out);
            };
            let mut dirs = Vec::new();
            while let Ok(Some(ent)) = rd.next_entry().await {
                if let Ok(meta) = tokio::fs::symlink_metadata(ent.path()).await {
                    if !meta.file_type().is_symlink() && meta.is_dir() {
                        if let Some(name) = ent.file_name().to_str() {
                            if Self::validate_org(name).is_ok() {
                                dirs.push((name.to_string(), ent.path()));
                            }
                        }
                    }
                }
            }
            dirs
        };
        for (org, dir) in org_dirs {
            let Ok(mut rd) = tokio::fs::read_dir(&dir).await else {
                continue;
            };
            while let Ok(Some(ent)) = rd.next_entry().await {
                let p = ent.path();
                let Ok(meta) = tokio::fs::symlink_metadata(&p).await else {
                    continue;
                };
                if meta.file_type().is_symlink() || !meta.is_file() {
                    continue;
                }
                let Some(fname) = ent.file_name().to_str().map(str::to_string) else {
                    continue;
                };
                let Ok(clean_sha) = Self::validate_sha256(&fname) else {
                    continue;
                };
                let modified_ms = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_millis() as i64)
                    .unwrap_or(0);
                out.push((org.clone(), clean_sha, modified_ms));
            }
        }
        Ok(out)
    }

    async fn purge_org(&self, org_id: &str) -> Result<()> {
        let org = Self::validate_org(org_id)?;
        let org_dir = self.base_dir.join(org);
        match tokio::fs::remove_dir_all(&org_dir).await {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e).with_context(|| format!("purging handoff blobs for org '{}'", org)),
        }
    }
}

pub struct HandoffStore {
    index_file: PathBuf,
    blobs: Arc<dyn BlobStore>,
    index: RwLock<PersistedHandoffIndex>,
    io_gate: tokio::sync::Mutex<()>,
}

impl HandoffStore {
    pub fn new(paas_data_dir: impl AsRef<Path>) -> Self {
        let dir = paas_data_dir.as_ref();
        let index_file = dir.join("handoff_manifests.json");
        let blobs = Arc::new(LocalFsBlobStore::new(dir.join("handoff_blobs")));
        let initial = std::fs::read(&index_file)
            .ok()
            .and_then(|b| serde_json::from_slice::<PersistedHandoffIndex>(&b).ok())
            .unwrap_or_default();
        Self {
            index_file,
            blobs,
            index: RwLock::new(initial),
            io_gate: tokio::sync::Mutex::new(()),
        }
    }

    async fn reload_unlocked(&self) {
        if let Ok(bytes) = tokio::fs::read(&self.index_file).await {
            if let Ok(parsed) = serde_json::from_slice::<PersistedHandoffIndex>(&bytes) {
                *self.index.write().await = parsed;
            }
        }
    }

    async fn flush_unlocked(&self) -> Result<()> {
        let snapshot = self.index.read().await.clone();
        aos_core::session::write_json_pretty_unlocked(&self.index_file, &snapshot).await
    }

    #[allow(dead_code)]
    async fn with_index_mut<R, F>(&self, f: F) -> Result<R>
    where
        F: FnOnce(&mut PersistedHandoffIndex) -> Result<R>,
    {
        let _io = self.io_gate.lock().await;
        if let Some(parent) = self.index_file.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let _flock = aos_core::session::acquire_file_lock(&self.index_file).await?;
        self.reload_unlocked().await;
        let out = {
            let mut guard = self.index.write().await;
            f(&mut guard)
        }?;
        self.flush_unlocked().await?;
        Ok(out)
    }

    pub async fn org_total_usage_bytes(&self, org_id: &str) -> Result<u64> {
        let _io = self.io_gate.lock().await;
        self.org_total_usage_bytes_unlocked(org_id).await
    }

    async fn org_total_usage_bytes_unlocked(&self, org_id: &str) -> Result<u64> {
        let blob_bytes = self.blobs.org_usage_bytes(org_id).await?;
        self.reload_unlocked().await;
        let core_bytes: u64 = self
            .index
            .read()
            .await
            .manifests
            .iter()
            .filter(|m| m.org_id == org_id)
            .map(|m| m.core_bytes)
            .sum();
        Ok(blob_bytes.saturating_add(core_bytes))
    }

    pub async fn check_missing_chunks(
        &self,
        org_id: &str,
        hashes: &[String],
    ) -> Result<Vec<String>> {
        let _io = self.io_gate.lock().await;
        let mut missing = Vec::new();
        for h in hashes {
            let clean = LocalFsBlobStore::validate_sha256(h)?;
            if !self.blobs.has_chunk(org_id, &clean).await? {
                missing.push(clean);
            }
        }
        Ok(missing)
    }

    pub async fn put_chunk(
        &self,
        org_id: &str,
        plan: impl Into<RelayPlanTier>,
        sha256: &str,
        data: &[u8],
    ) -> Result<u64> {
        let plan = plan.into();
        if plan.max_handoff_total_bytes() == 0 {
            bail!("PAYWALL_RELAY_UPGRADE_REQUIRED: Offline encrypted handoff requires Pro plan or higher");
        }
        if data.len() > MAX_HANDOFF_CHUNK_BYTES {
            bail!(
                "HANDOFF_SIZE_LIMIT: chunk exceeds {} byte limit",
                MAX_HANDOFF_CHUNK_BYTES
            );
        }
        let clean_sha = LocalFsBlobStore::validate_sha256(sha256)?;
        let actual_sha = hex::encode(Sha256::digest(data));
        if actual_sha != clean_sha {
            bail!(
                "HANDOFF_CHUNK_HASH_MISMATCH: expected {}, got {}",
                clean_sha,
                actual_sha
            );
        }

        let _io = self.io_gate.lock().await;
        if let Some(existing_size) = self.blobs.chunk_size(org_id, &clean_sha).await? {
            return Ok(existing_size);
        }

        let current_usage = self.org_total_usage_bytes_unlocked(org_id).await?;
        let limit = plan.max_handoff_total_bytes();
        if current_usage.saturating_add(data.len() as u64) > limit {
            bail!(
                "PAYWALL_HANDOFF_STORAGE_LIMIT: org '{}' handoff storage would exceed {} byte plan quota",
                org_id,
                limit
            );
        }

        self.blobs.put_chunk(org_id, &clean_sha, data).await
    }

    pub async fn put_chunk_for_session(
        &self,
        org_id: &str,
        session_id: &str,
        plan: impl Into<RelayPlanTier>,
        sha256: &str,
        data: &[u8],
    ) -> Result<u64> {
        validate_relay_identifier("session_id", session_id)?;
        if session_id.contains('/') || session_id.contains('\\') || session_id.contains("..") {
            bail!("invalid session_id '{}'", session_id);
        }
        self.put_chunk(org_id, plan, sha256, data).await
    }

    pub async fn get_chunk(&self, org_id: &str, sha256: &str) -> Result<Option<Vec<u8>>> {
        self.blobs.get_chunk(org_id, sha256).await
    }

    pub async fn commit_manifest_for_session(
        &self,
        org_id: &str,
        session_id: &str,
        plan: impl Into<RelayPlanTier>,
        req: CommitHandoffRequest,
    ) -> Result<HandoffManifestRecord> {
        validate_relay_identifier("session_id", session_id)?;
        if req.session_id.trim() != session_id.trim() {
            bail!(
                "HANDOFF_SESSION_MISMATCH: request session_id '{}' does not match target session '{}'",
                req.session_id,
                session_id
            );
        }
        self.commit_manifest(org_id, plan, req).await
    }

    pub async fn commit_manifest(
        &self,
        org_id: &str,
        plan: impl Into<RelayPlanTier>,
        req: CommitHandoffRequest,
    ) -> Result<HandoffManifestRecord> {
        validate_relay_identifier("org_id", org_id)?;
        validate_relay_identifier("session_id", &req.session_id)?;
        if req.session_id.contains('/') || req.session_id.contains('\\') || req.session_id.contains("..") {
            bail!("invalid session_id '{}'", req.session_id);
        }
        validate_relay_identifier("source_device_id", &req.source_device_id)?;
        let plan = plan.into();
        if plan.max_handoff_total_bytes() == 0 {
            bail!("PAYWALL_RELAY_UPGRADE_REQUIRED: Offline encrypted handoff requires Pro plan or higher");
        }
        if req.core_bytes > plan.max_handoff_core_bytes() {
            bail!(
                "HANDOFF_SIZE_LIMIT: core payload {} exceeds plan limit {} bytes",
                req.core_bytes,
                plan.max_handoff_core_bytes()
            );
        }
        if req.total_bytes > plan.max_handoff_bundle_bytes() {
            bail!(
                "HANDOFF_SIZE_LIMIT: bundle {} exceeds per-handoff limit {} bytes",
                req.total_bytes,
                plan.max_handoff_bundle_bytes()
            );
        }

        let nonce_bytes = B64
            .decode(req.core_nonce_b64.trim())
            .context("invalid base64 core_nonce_b64 in handoff manifest")?;
        if nonce_bytes.len() != 12 {
            bail!("invalid handoff core_nonce_b64 length (expected 12 bytes)");
        }
        let decoded_core = B64
            .decode(req.encrypted_core_b64.trim())
            .context("invalid base64 encrypted_core_b64 in handoff manifest")?;
        let actual_core_bytes = decoded_core.len() as u64;
        if actual_core_bytes > plan.max_handoff_core_bytes() {
            bail!(
                "HANDOFF_SIZE_LIMIT: decoded core payload {} exceeds plan limit {} bytes",
                actual_core_bytes,
                plan.max_handoff_core_bytes()
            );
        }

        let now = Utc::now().timestamp_millis();
        let expires_at_ms = now.saturating_add(plan.handoff_ttl_secs().saturating_mul(1000));
        let handoff_id = req
            .handoff_id
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("hnd_{}", &Uuid::new_v4().simple().to_string()[..16]));
        validate_relay_identifier("handoff_id", &handoff_id)?;
        if handoff_id.contains('/') || handoff_id.contains('\\') || handoff_id.contains("..") {
            bail!("invalid handoff_id '{}'", handoff_id);
        }

        let _io = self.io_gate.lock().await;
        if let Some(parent) = self.index_file.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let _flock = aos_core::session::acquire_file_lock(&self.index_file).await?;
        self.reload_unlocked().await;

        let mut seen_chunks = HashSet::new();
        let mut validated_chunks = Vec::with_capacity(req.chunk_hashes.len());
        let mut actual_chunks_bytes = 0u64;
        for h in &req.chunk_hashes {
            let clean = LocalFsBlobStore::validate_sha256(h)?;
            let Some(chunk_len) = self.blobs.chunk_size(org_id, &clean).await? else {
                bail!("missing encrypted chunk '{}' for handoff", clean);
            };
            if seen_chunks.insert(clean.clone()) {
                actual_chunks_bytes = actual_chunks_bytes.saturating_add(chunk_len);
                validated_chunks.push(clean);
            }
        }
        let actual_total_bytes = actual_core_bytes.saturating_add(actual_chunks_bytes);
        if actual_total_bytes > plan.max_handoff_bundle_bytes() {
            bail!(
                "HANDOFF_SIZE_LIMIT: actual bundle {} exceeds per-handoff limit {} bytes",
                actual_total_bytes,
                plan.max_handoff_bundle_bytes()
            );
        }

        let blob_usage = self.blobs.org_usage_bytes(org_id).await?;
        let total_limit = plan.max_handoff_total_bytes();
        let rec = {
            let mut idx = self.index.write().await;
            if let Some(existing) = idx
                .manifests
                .iter()
                .find(|m| m.org_id == org_id && m.handoff_id == handoff_id)
            {
                if existing.session_id != req.session_id {
                    bail!(
                        "HANDOFF_SESSION_MISMATCH: handoff_id '{}' already belongs to session '{}', not '{}'",
                        handoff_id,
                        existing.session_id,
                        req.session_id
                    );
                }
            }
            let existing_core: u64 = idx
                .manifests
                .iter()
                .filter(|m| m.org_id == org_id)
                .map(|m| m.core_bytes)
                .sum();
            if blob_usage
                .saturating_add(existing_core)
                .saturating_add(actual_core_bytes)
                > total_limit
            {
                bail!(
                    "PAYWALL_HANDOFF_STORAGE_LIMIT: org '{}' handoff storage would exceed {} byte plan quota",
                    org_id,
                    total_limit
                );
            }
            let rec = HandoffManifestRecord {
                handoff_id,
                org_id: org_id.to_string(),
                session_id: req.session_id,
                source_device_id: req.source_device_id,
                created_at_ms: now,
                expires_at_ms,
                pinned: req.pinned,
                core_bytes: actual_core_bytes,
                total_bytes: actual_total_bytes,
                chunk_hashes: validated_chunks,
                core_nonce_b64: req.core_nonce_b64,
                encrypted_core_b64: req.encrypted_core_b64,
            };
            idx.manifests.push(rec.clone());
            rec
        };
        self.flush_unlocked().await?;
        Ok(rec)
    }

    pub async fn get_latest_manifest(
        &self,
        org_id: &str,
        session_id: &str,
    ) -> Option<HandoffManifestRecord> {
        let _io = self.io_gate.lock().await;
        self.reload_unlocked().await;
        self.index
            .read()
            .await
            .manifests
            .iter()
            .filter(|m| m.org_id == org_id && (m.session_id == session_id || m.handoff_id == session_id))
            .max_by_key(|m| m.created_at_ms)
            .cloned()
    }

    pub async fn list_manifests(&self, org_id: &str) -> Vec<HandoffManifestRecord> {
        let _io = self.io_gate.lock().await;
        self.reload_unlocked().await;
        self.index
            .read()
            .await
            .manifests
            .iter()
            .filter(|m| m.org_id == org_id)
            .cloned()
            .collect()
    }

    pub async fn delete_manifest(&self, org_id: &str, handoff_id: &str) -> Result<bool> {
        let _io = self.io_gate.lock().await;
        if let Some(parent) = self.index_file.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let _flock = aos_core::session::acquire_file_lock(&self.index_file).await?;
        self.reload_unlocked().await;

        let candidate_chunks = {
            let mut idx = self.index.write().await;
            let Some(pos) = idx
                .manifests
                .iter()
                .position(|m| m.org_id == org_id && m.handoff_id == handoff_id)
            else {
                return Ok(false);
            };
            let removed = idx.manifests.remove(pos);
            let still_referenced: HashSet<String> = idx
                .manifests
                .iter()
                .filter(|m| m.org_id == org_id)
                .flat_map(|m| m.chunk_hashes.iter().cloned())
                .collect();
            removed
                .chunk_hashes
                .into_iter()
                .filter(|h| !still_referenced.contains(h))
                .collect::<Vec<String>>()
        };
        self.flush_unlocked().await?;
        for h in candidate_chunks {
            let _ = self.blobs.delete_chunk(org_id, &h).await;
        }
        Ok(true)
    }

    pub async fn gc_expired(&self, now_ms: i64) -> Result<(usize, usize)> {
        let _io = self.io_gate.lock().await;
        if let Some(parent) = self.index_file.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let _flock = aos_core::session::acquire_file_lock(&self.index_file).await?;
        self.reload_unlocked().await;

        let (removed_count, still_referenced, mut seen_orphans, mut orphan_pairs) = {
            let mut idx = self.index.write().await;
            let mut kept = Vec::with_capacity(idx.manifests.len());
            let mut expired = Vec::new();
            for m in std::mem::take(&mut idx.manifests) {
                if !m.pinned && m.expires_at_ms <= now_ms {
                    expired.push(m);
                } else {
                    kept.push(m);
                }
            }
            let removed_count = expired.len();
            let mut still_referenced: HashSet<(String, String)> = HashSet::new();
            for m in &kept {
                for h in &m.chunk_hashes {
                    still_referenced.insert((m.org_id.clone(), h.clone()));
                }
            }
            let mut seen_orphans = HashSet::new();
            let mut orphans: Vec<(String, String)> = Vec::new();
            for m in expired {
                for h in m.chunk_hashes {
                    let key = (m.org_id.clone(), h);
                    if !still_referenced.contains(&key) && seen_orphans.insert(key.clone()) {
                        orphans.push(key);
                    }
                }
            }
            idx.manifests = kept;
            (removed_count, still_referenced, seen_orphans, orphans)
        };
        self.flush_unlocked().await?;

        // Also sweep stale uncommitted chunks that are not referenced by any active manifest
        // and are older than `UNCOMMITTED_CHUNK_TTL_MS`.
        if let Ok(all_blobs) = self.blobs.list_chunks(None).await {
            for (org_id, sha, modified_ms) in all_blobs {
                let key = (org_id, sha);
                if !still_referenced.contains(&key)
                    && modified_ms.saturating_add(UNCOMMITTED_CHUNK_TTL_MS) <= now_ms
                    && seen_orphans.insert(key.clone())
                {
                    orphan_pairs.push(key);
                }
            }
        }

        let mut deleted_blobs = 0usize;
        for (org_id, sha) in orphan_pairs {
            if self.blobs.delete_chunk(&org_id, &sha).await.unwrap_or(0) > 0 {
                deleted_blobs += 1;
            }
        }
        Ok((removed_count, deleted_blobs))
    }

    pub async fn purge_org(&self, org_id: &str) -> Result<usize> {
        let _io = self.io_gate.lock().await;
        if let Some(parent) = self.index_file.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let _flock = aos_core::session::acquire_file_lock(&self.index_file).await?;
        self.reload_unlocked().await;
        let removed = {
            let mut idx = self.index.write().await;
            let before = idx.manifests.len();
            idx.manifests.retain(|m| m.org_id != org_id);
            before - idx.manifests.len()
        };
        self.flush_unlocked().await?;
        self.blobs.purge_org(org_id).await?;
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{
        decrypt_handoff_chunk, decrypt_handoff_core, encrypt_handoff_chunk, encrypt_handoff_core,
        generate_sync_key_b64, decode_sync_key_b64,
    };
    use crate::RelayPlanTier as PlanTier;

    #[tokio::test]
    async fn test_handoff_store_dedup_quotas_and_gc() {
        let dir = tempfile::tempdir().unwrap();
        let store = HandoffStore::new(dir.path());
        let key_b64 = generate_sync_key_b64().unwrap();
        let sync_key = decode_sync_key_b64(&key_b64).unwrap();

        let chunk_pt = vec![0xABu8; 8192];
        let (ct_sha, pt_sha, ct_bytes) = encrypt_handoff_chunk(&sync_key, "org1", &chunk_pt).unwrap();
        let decrypted = decrypt_handoff_chunk(&sync_key, "org1", &pt_sha, &ct_bytes).unwrap();
        assert_eq!(decrypted, chunk_pt);

        // Community tier blocked
        assert!(store
            .put_chunk("org1", PlanTier::Community, &ct_sha, &ct_bytes)
            .await
            .unwrap_err()
            .to_string()
            .contains("PAYWALL_RELAY_UPGRADE_REQUIRED"));

        // Pro tier uploads chunk once
        let missing = store
            .check_missing_chunks("org1", std::slice::from_ref(&ct_sha))
            .await
            .unwrap();
        assert_eq!(missing, vec![ct_sha.clone()]);
        store
            .put_chunk("org1", PlanTier::Pro, &ct_sha, &ct_bytes)
            .await
            .unwrap();
        // Deduplication check now reports 0 missing
        assert!(store
            .check_missing_chunks("org1", std::slice::from_ref(&ct_sha))
            .await
            .unwrap()
            .is_empty());

        // Over-4 MiB chunk rejected
        let oversized = vec![0u8; MAX_HANDOFF_CHUNK_BYTES + 1];
        let oversized_sha = hex::encode(Sha256::digest(&oversized));
        assert!(store
            .put_chunk("org1", PlanTier::Pro, &oversized_sha, &oversized)
            .await
            .unwrap_err()
            .to_string()
            .contains("HANDOFF_SIZE_LIMIT"));

        // Over-limit core payload rejected
        let err = store
            .commit_manifest(
                "org1",
                PlanTier::Pro,
                CommitHandoffRequest {
                    handoff_id: None,
                    session_id: "s1".to_string(),
                    source_device_id: "dev_1".to_string(),
                    pinned: false,
                    core_bytes: PlanTier::Pro.max_handoff_core_bytes() + 1,
                    total_bytes: PlanTier::Pro.max_handoff_core_bytes() + 1,
                    chunk_hashes: vec![],
                    core_nonce_b64: "n".to_string(),
                    encrypted_core_b64: "c".to_string(),
                },
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("HANDOFF_SIZE_LIMIT"));

        // Commit valid unpinned manifest & pinned manifest sharing the same chunk
        let (n1, c1) =
            encrypt_handoff_core(&sync_key, "org1", "s1", "h1", b"core-1").unwrap();
        assert_eq!(
            decrypt_handoff_core(&sync_key, "org1", "s1", "h1", &n1, &c1).unwrap(),
            b"core-1"
        );
        let m1 = store
            .commit_manifest(
                "org1",
                PlanTier::Pro,
                CommitHandoffRequest {
                    handoff_id: Some("h1".to_string()),
                    session_id: "s1".to_string(),
                    source_device_id: "dev_1".to_string(),
                    pinned: false,
                    core_bytes: 64,
                    total_bytes: ct_bytes.len() as u64 + 64,
                    chunk_hashes: vec![ct_sha.clone()],
                    core_nonce_b64: n1,
                    encrypted_core_b64: c1,
                },
            )
            .await
            .unwrap();

        let (n2, c2) =
            encrypt_handoff_core(&sync_key, "org1", "s2", "h2", b"core-2").unwrap();
        let _m2 = store
            .commit_manifest(
                "org1",
                PlanTier::Pro,
                CommitHandoffRequest {
                    handoff_id: Some("h2".to_string()),
                    session_id: "s2".to_string(),
                    source_device_id: "dev_1".to_string(),
                    pinned: true,
                    core_bytes: 64,
                    total_bytes: ct_bytes.len() as u64 + 64,
                    chunk_hashes: vec![ct_sha.clone()],
                    core_nonce_b64: n2,
                    encrypted_core_b64: c2,
                },
            )
            .await
            .unwrap();

        // GC after expiry removes h1 (unpinned), preserves pinned h2 AND keeps shared chunk!
        let (removed, swept_blobs) = store.gc_expired(m1.expires_at_ms + 1000).await.unwrap();
        assert_eq!(removed, 1);
        assert_eq!(swept_blobs, 0);
        assert!(store.get_latest_manifest("org1", "s1").await.is_none());
        assert!(store.get_latest_manifest("org1", "s2").await.is_some());
        assert!(store.get_chunk("org1", &ct_sha).await.unwrap().is_some());

        // Deleting pinned h2 now sweeps the orphaned chunk!
        assert!(store.delete_manifest("org1", "h2").await.unwrap());
        assert!(store.get_chunk("org1", &ct_sha).await.unwrap().is_none());

        // Spoofed small core_bytes/total_bytes in request is overridden by actual decoded/stored sizes
        store
            .put_chunk("org1", PlanTier::Pro, &ct_sha, &ct_bytes)
            .await
            .unwrap();
        let (n3, c3) =
            encrypt_handoff_core(&sync_key, "org1", "s3", "h3", b"actual-core-payload-bytes")
                .unwrap();
        let expected_core_len = B64.decode(&c3).unwrap().len() as u64;
        let m3 = store
            .commit_manifest(
                "org1",
                PlanTier::Pro,
                CommitHandoffRequest {
                    handoff_id: Some("h3".to_string()),
                    session_id: "s3".to_string(),
                    source_device_id: "dev_1".to_string(),
                    pinned: false,
                    core_bytes: 1,
                    total_bytes: 1,
                    chunk_hashes: vec![ct_sha.clone(), ct_sha.clone()],
                    core_nonce_b64: n3,
                    encrypted_core_b64: c3,
                },
            )
            .await
            .unwrap();
        assert_eq!(m3.core_bytes, expected_core_len);
        assert_eq!(m3.total_bytes, expected_core_len + ct_bytes.len() as u64);
        assert_eq!(m3.chunk_hashes, vec![ct_sha]);

        // Uncommitted stale chunks are swept by gc_expired after UNCOMMITTED_CHUNK_TTL_MS
        let stale_pt = vec![0xCDu8; 4096];
        let (stale_sha, _, stale_ct) = encrypt_handoff_chunk(&sync_key, "org1", &stale_pt).unwrap();
        store
            .put_chunk("org1", PlanTier::Pro, &stale_sha, &stale_ct)
            .await
            .unwrap();
        let now_ms = Utc::now().timestamp_millis();
        // Fresh uncommitted chunk is preserved before TTL
        let (_, swept_early) = store.gc_expired(now_ms + 1000).await.unwrap();
        assert_eq!(swept_early, 0);
        assert!(store.get_chunk("org1", &stale_sha).await.unwrap().is_some());
        // After UNCOMMITTED_CHUNK_TTL_MS, uncommitted chunk is swept
        let (_, swept_late) = store
            .gc_expired(now_ms + UNCOMMITTED_CHUNK_TTL_MS + 5000)
            .await
            .unwrap();
        assert_eq!(swept_late, 1);
        assert!(store.get_chunk("org1", &stale_sha).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn test_handoff_validates_session_id_and_rejects_delimiter_injection() {
        let dir = tempfile::tempdir().unwrap();
        let store = HandoffStore::new(dir.path());
        let key_b64 = generate_sync_key_b64().unwrap();
        let sync_key = decode_sync_key_b64(&key_b64).unwrap();
        let (ct_sha, _, ct_bytes) = encrypt_handoff_chunk(&sync_key, "org1", b"chunk-ok").unwrap();

        assert!(store
            .put_chunk("org|bad", PlanTier::Pro, &ct_sha, &ct_bytes)
            .await
            .is_err());
        assert!(store
            .put_chunk_for_session("org1", "sess|bad", PlanTier::Pro, &ct_sha, &ct_bytes)
            .await
            .is_err());

        store
            .put_chunk_for_session("org1", "sess-a", PlanTier::Pro, &ct_sha, &ct_bytes)
            .await
            .unwrap();
        let (n1, c1) = encrypt_handoff_core(&sync_key, "org1", "sess-a", "h-shared", b"core").unwrap();

        // Session mismatch on commit_manifest_for_session must be rejected
        let mismatch = store
            .commit_manifest_for_session(
                "org1",
                "sess-b",
                PlanTier::Pro,
                CommitHandoffRequest {
                    handoff_id: Some("h-shared".to_string()),
                    session_id: "sess-a".to_string(),
                    source_device_id: "dev_1".to_string(),
                    pinned: false,
                    core_bytes: 16,
                    total_bytes: 16 + ct_bytes.len() as u64,
                    chunk_hashes: vec![ct_sha.clone()],
                    core_nonce_b64: n1.clone(),
                    encrypted_core_b64: c1.clone(),
                },
            )
            .await
            .unwrap_err();
        assert!(mismatch.to_string().contains("HANDOFF_SESSION_MISMATCH"), "{mismatch}");

        // Valid commit succeeds, then reusing same handoff_id on a different session fails
        store
            .commit_manifest_for_session(
                "org1",
                "sess-a",
                PlanTier::Pro,
                CommitHandoffRequest {
                    handoff_id: Some("h-shared".to_string()),
                    session_id: "sess-a".to_string(),
                    source_device_id: "dev_1".to_string(),
                    pinned: false,
                    core_bytes: 16,
                    total_bytes: 16 + ct_bytes.len() as u64,
                    chunk_hashes: vec![ct_sha.clone()],
                    core_nonce_b64: n1.clone(),
                    encrypted_core_b64: c1.clone(),
                },
            )
            .await
            .unwrap();

        let reuse_err = store
            .commit_manifest_for_session(
                "org1",
                "sess-b",
                PlanTier::Pro,
                CommitHandoffRequest {
                    handoff_id: Some("h-shared".to_string()),
                    session_id: "sess-b".to_string(),
                    source_device_id: "dev_1".to_string(),
                    pinned: false,
                    core_bytes: 16,
                    total_bytes: 16 + ct_bytes.len() as u64,
                    chunk_hashes: vec![ct_sha],
                    core_nonce_b64: n1,
                    encrypted_core_b64: c1,
                },
            )
            .await
            .unwrap_err();
        assert!(reuse_err.to_string().contains("HANDOFF_SESSION_MISMATCH"), "{reuse_err}");
    }
}
