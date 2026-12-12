use super::*;

// ============================================================================
// 2. Organization Shared CAS & Versioned KV Store
// ============================================================================

/// Maximum allowed CAS artifact payload size (64 MiB).
pub const MAX_ORG_ARTIFACT_BYTES: usize = 64 * 1024 * 1024;

#[derive(Default, Serialize, Deserialize)]
struct PersistedOrgStoreIndex {
    artifacts: HashMap<String, Vec<ArtifactMeta>>,
    kv_store: HashMap<String, OrgKvEntry>,
}

fn read_regular_file_nofollow_opt(
    path: &Path,
    max_bytes: Option<usize>,
    missing_ok: bool,
) -> anyhow::Result<Option<Vec<u8>>> {
    use std::io::Read;

    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!("Refusing symlinked org store file '{}'", path.display());
            }
            if !meta.is_file() {
                bail!("Org store path '{}' is not a regular file", path.display());
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound && missing_ok => return Ok(None),
        Err(err) => {
            return Err(err)
                .with_context(|| format!("inspecting org store path '{}'", path.display()));
        }
    }

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound && missing_ok => return Ok(None),
        Err(err) => {
            return Err(err)
                .with_context(|| format!("opening org store file '{}'", path.display()));
        }
    };
    let meta = file
        .metadata()
        .with_context(|| format!("fstat org store file '{}'", path.display()))?;
    if !meta.file_type().is_file() {
        bail!("Org store path '{}' is not a regular file", path.display());
    }
    if let Some(limit) = max_bytes {
        if meta.len() > limit as u64 {
            bail!(
                "Org store payload '{}' exceeds maximum allowed size ({} > {} bytes)",
                path.display(),
                meta.len(),
                limit
            );
        }
    }
    let mut bytes = Vec::new();
    if let Some(limit) = max_bytes {
        file.take((limit as u64).saturating_add(1))
            .read_to_end(&mut bytes)
            .with_context(|| format!("reading org store file '{}'", path.display()))?;
        if bytes.len() > limit {
            bail!(
                "Org store payload '{}' exceeds maximum allowed size ({} > {} bytes)",
                path.display(),
                bytes.len(),
                limit
            );
        }
    } else {
        let mut f = file;
        f.read_to_end(&mut bytes)
            .with_context(|| format!("reading org store file '{}'", path.display()))?;
    }
    Ok(Some(bytes))
}

fn deduplicate_artifact_index(artifacts: &mut HashMap<String, Vec<ArtifactMeta>>) {
    for list in artifacts.values_mut() {
        let mut seen = std::collections::HashSet::new();
        let mut deduped = Vec::with_capacity(list.len());
        // Walk from newest to oldest so the most recent metadata entry for a SHA-256 wins.
        for item in list.drain(..).rev() {
            if seen.insert(item.sha256.clone()) {
                deduped.push(item);
            }
        }
        deduped.reverse();
        *list = deduped;
    }
}

async fn load_index_fail_closed(index_file: &Path) -> anyhow::Result<PersistedOrgStoreIndex> {
    let path = index_file.to_path_buf();
    tokio::task::spawn_blocking(move || -> anyhow::Result<PersistedOrgStoreIndex> {
        let Some(bytes) =
            read_regular_file_nofollow_opt(&path, Some(MAX_ORG_ARTIFACT_BYTES), true)?
        else {
            return Ok(PersistedOrgStoreIndex::default());
        };
        let mut parsed = serde_json::from_slice::<PersistedOrgStoreIndex>(&bytes).with_context(|| {
            format!(
                "corrupt or invalid JSON in org store index '{}'",
                path.display()
            )
        })?;
        deduplicate_artifact_index(&mut parsed.artifacts);
        Ok(parsed)
    })
    .await?
}

fn validate_sha256_hex(hash: &str) -> anyhow::Result<()> {
    if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("Invalid SHA-256 artifact hash '{}'", hash);
    }
    Ok(())
}

pub struct OrgCasAndKvStore {
    storage_root: PathBuf,
    index_file: PathBuf,
    state_mutex: Arc<tokio::sync::Mutex<()>>,
    artifacts: Arc<RwLock<HashMap<String, Vec<ArtifactMeta>>>>,
    kv_store: Arc<RwLock<HashMap<String, OrgKvEntry>>>,
}

impl OrgCasAndKvStore {
    pub async fn new(storage_root: impl AsRef<Path>) -> anyhow::Result<Self> {
        let root = storage_root.as_ref().to_path_buf();
        tokio::fs::create_dir_all(&root).await?;
        let index_file = root.join("org_store_index.json");

        let initial = load_index_fail_closed(&index_file).await?;

        Ok(Self {
            storage_root: root,
            index_file,
            state_mutex: Arc::new(tokio::sync::Mutex::new(())),
            artifacts: Arc::new(RwLock::new(initial.artifacts)),
            kv_store: Arc::new(RwLock::new(initial.kv_store)),
        })
    }

    async fn reload_from_disk(&self) -> anyhow::Result<()> {
        let parsed = load_index_fail_closed(&self.index_file).await?;
        *self.artifacts.write().await = parsed.artifacts;
        *self.kv_store.write().await = parsed.kv_store;
        Ok(())
    }

    async fn flush_to_disk_unlocked(&self) -> anyhow::Result<()> {
        let state = PersistedOrgStoreIndex {
            artifacts: self.artifacts.read().await.clone(),
            kv_store: self.kv_store.read().await.clone(),
        };
        aos_core::session::write_json_pretty_unlocked(&self.index_file, &state).await?;
        Ok(())
    }

    fn org_cas_dir(&self, org_id: &str) -> anyhow::Result<PathBuf> {
        let safe_org = crate::vault::sanitize_and_validate_org_id(org_id)?;
        Ok(self.storage_root.join(safe_org).join("cas"))
    }

    fn validated_kv_composite_key(
        org_id: &str,
        namespace: &str,
        key: &str,
    ) -> anyhow::Result<String> {
        let safe_org = crate::vault::sanitize_and_validate_org_id(org_id)?;
        if namespace.is_empty()
            || key.is_empty()
            || namespace.contains("::")
            || key.contains("::")
            || namespace.contains('\0')
            || key.contains('\0')
        {
            bail!(
                "Invalid KV namespace/key ('{}'/'{}'): must be non-empty and must not contain '::' or NUL",
                namespace,
                key
            );
        }
        Ok(format!("{}::{}::{}", safe_org, namespace, key))
    }
}

#[async_trait]
impl OrgSharedStorage for OrgCasAndKvStore {
    async fn publish_artifact(
        &self,
        identity: &AgentIdentity,
        name: &str,
        content: &[u8],
        content_type: &str,
        metadata: serde_json::Value,
    ) -> anyhow::Result<ArtifactMeta> {
        if content.len() > MAX_ORG_ARTIFACT_BYTES {
            bail!(
                "Artifact payload exceeds maximum allowed size ({} > {} bytes)",
                content.len(),
                MAX_ORG_ARTIFACT_BYTES
            );
        }
        let _guard = self.state_mutex.lock().await;
        let _file_lock = aos_core::session::acquire_file_lock(&self.index_file).await?;
        self.reload_from_disk().await?;
        let mut hasher = Sha256::new();
        hasher.update(content);
        let sha256 = hex::encode(hasher.finalize());

        let cas_dir = self.org_cas_dir(&identity.org_id)?;
        tokio::fs::create_dir_all(&cas_dir).await?;
        let blob_path = cas_dir.join(&sha256);
        match std::fs::symlink_metadata(&blob_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    bail!(
                        "Refusing symlink or non-regular CAS blob path '{}'",
                        blob_path.display()
                    );
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                aos_core::session::write_bytes_atomic_synced_async(&blob_path, content.to_vec())
                    .await?;
            }
            Err(err) => return Err(err.into()),
        }

        let uri = format!("artifact://{}/sha256:{}", identity.org_id, sha256);
        let meta = ArtifactMeta {
            uri: uri.clone(),
            sha256: sha256.clone(),
            name: name.to_string(),
            org_id: identity.org_id.clone(),
            publisher_agent_id: identity.agent_id.clone(),
            size_bytes: content.len() as u64,
            content_type: content_type.to_string(),
            metadata,
            created_at_ms: Utc::now().timestamp_millis(),
        };

        {
            let mut artifacts = self.artifacts.write().await;
            let list = artifacts.entry(identity.org_id.clone()).or_default();
            if let Some(existing) = list.iter_mut().find(|a| a.sha256 == sha256) {
                *existing = meta.clone();
            } else {
                list.push(meta.clone());
            }
        }

        self.flush_to_disk_unlocked().await?;
        Ok(meta)
    }

    async fn fetch_artifact(
        &self,
        identity: &AgentIdentity,
        uri_or_hash: &str,
    ) -> anyhow::Result<(ArtifactMeta, Vec<u8>)> {
        let cas_dir = self.org_cas_dir(&identity.org_id)?;
        let _guard = self.state_mutex.lock().await;
        let _file_lock = aos_core::session::acquire_file_lock(&self.index_file).await?;
        self.reload_from_disk().await?;
        let target_hash = if let Some(rest) = uri_or_hash.strip_prefix("artifact://") {
            let parts: Vec<&str> = rest.splitn(2, '/').collect();
            if parts.len() != 2 {
                bail!("Invalid artifact URI format: {}", uri_or_hash);
            }
            let uri_org = parts[0];
            if uri_org != identity.org_id {
                bail!(
                    "Cross-organization artifact fetch denied: '{}' != '{}'",
                    uri_org,
                    identity.org_id
                );
            }
            parts[1].strip_prefix("sha256:").unwrap_or(parts[1])
        } else {
            uri_or_hash.strip_prefix("sha256:").unwrap_or(uri_or_hash)
        };
        validate_sha256_hex(target_hash)?;

        let meta = {
            let org_artifacts = self.artifacts.read().await;
            let list = org_artifacts
                .get(&identity.org_id)
                .context("No artifacts found for organization")?;
            list.iter()
                .find(|a| a.sha256 == target_hash)
                .cloned()
                .with_context(|| {
                    format!(
                        "Artifact '{}' not found in org '{}'",
                        target_hash, identity.org_id
                    )
                })?
        };
        validate_sha256_hex(&meta.sha256)?;

        let blob_path = cas_dir.join(&meta.sha256);
        let bytes = tokio::task::spawn_blocking(move || {
            read_regular_file_nofollow_opt(&blob_path, Some(MAX_ORG_ARTIFACT_BYTES), false)?
                .context("CAS blob disappeared during read")
        })
        .await??;
        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        let actual_sha256 = hex::encode(hasher.finalize());
        if actual_sha256 != meta.sha256 {
            bail!(
                "CAS artifact integrity mismatch for '{}': expected {}, got {}",
                meta.sha256,
                meta.sha256,
                actual_sha256
            );
        }
        Ok((meta, bytes))
    }

    async fn list_artifacts(&self, org_id: &str) -> anyhow::Result<Vec<ArtifactMeta>> {
        let safe_org = crate::vault::sanitize_and_validate_org_id(org_id)?;
        let _guard = self.state_mutex.lock().await;
        let _file_lock = aos_core::session::acquire_file_lock(&self.index_file).await?;
        self.reload_from_disk().await?;
        let org_artifacts = self.artifacts.read().await;
        Ok(org_artifacts.get(&safe_org).cloned().unwrap_or_default())
    }

    async fn kv_put(
        &self,
        identity: &AgentIdentity,
        namespace: &str,
        key: &str,
        value: serde_json::Value,
        expected_version: Option<u64>,
    ) -> anyhow::Result<OrgKvEntry> {
        let composite_key =
            Self::validated_kv_composite_key(&identity.org_id, namespace, key)?;
        let _guard = self.state_mutex.lock().await;
        let _file_lock = aos_core::session::acquire_file_lock(&self.index_file).await?;
        self.reload_from_disk().await?;
        let entry = {
            let mut store = self.kv_store.write().await;
            let next_version = match store.get(&composite_key) {
                Some(existing) => {
                    if let Some(exp) = expected_version {
                        if existing.version != exp {
                            bail!(
                                "CAS version mismatch on key '{}/{}': expected v{}, found v{}",
                                namespace,
                                key,
                                exp,
                                existing.version
                            );
                        }
                    }
                    existing.version + 1
                }
                None => {
                    if let Some(exp) = expected_version {
                        if exp != 0 {
                            bail!(
                                "CAS version mismatch on new key '{}/{}': expected v{}, but key does not exist",
                                namespace,
                                key,
                                exp
                            );
                        }
                    }
                    1
                }
            };

            let entry = OrgKvEntry {
                namespace: namespace.to_string(),
                key: key.to_string(),
                value,
                version: next_version,
                updated_by_agent: identity.agent_id.clone(),
                updated_at_ms: Utc::now().timestamp_millis(),
            };
            store.insert(composite_key, entry.clone());
            entry
        };

        self.flush_to_disk_unlocked().await?;
        Ok(entry)
    }

    async fn kv_get(
        &self,
        org_id: &str,
        namespace: &str,
        key: &str,
    ) -> anyhow::Result<Option<OrgKvEntry>> {
        let composite_key = Self::validated_kv_composite_key(org_id, namespace, key)?;
        let _guard = self.state_mutex.lock().await;
        let _file_lock = aos_core::session::acquire_file_lock(&self.index_file).await?;
        self.reload_from_disk().await?;
        let store = self.kv_store.read().await;
        Ok(store.get(&composite_key).cloned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn kv_validates_org_id_and_rejects_separator_injection() {
        let tmp = tempfile::tempdir().unwrap();
        let store = OrgCasAndKvStore::new(tmp.path()).await.unwrap();
        let bad_org = AgentIdentity::new("../evil", "a1", "Dev");
        assert!(store
            .kv_put(&bad_org, "ns", "k", serde_json::json!(1), None)
            .await
            .is_err());
        assert!(store.kv_get("../evil", "ns", "k").await.is_err());

        let good_org = AgentIdentity::new("acme", "a1", "Dev");
        assert!(store
            .kv_put(&good_org, "ns::sub", "k", serde_json::json!(1), None)
            .await
            .is_err());
        assert!(store
            .kv_put(&good_org, "ns", "k::sub", serde_json::json!(1), None)
            .await
            .is_err());
        assert!(store.kv_get("acme", "ns::sub", "k").await.is_err());
        assert!(store.kv_get("acme", "ns", "k::sub").await.is_err());
    }

    #[tokio::test]
    async fn corrupt_index_fails_closed_without_overwriting_and_dedups_and_caps_size() {
        let tmp = tempfile::tempdir().unwrap();
        let index_path = tmp.path().join("org_store_index.json");

        // 1. Corrupt index on startup fails closed without overwriting.
        std::fs::write(&index_path, b"{corrupt json").unwrap();
        assert!(OrgCasAndKvStore::new(tmp.path()).await.is_err());
        assert_eq!(std::fs::read(&index_path).unwrap(), b"{corrupt json");
        std::fs::remove_file(&index_path).unwrap();

        // 2. Normal store: publish duplicate SHA-256 deduplicates metadata entries.
        let store = OrgCasAndKvStore::new(tmp.path()).await.unwrap();
        let agent = AgentIdentity::new("acme", "a1", "Dev");
        let first = store
            .publish_artifact(&agent, "v1.txt", b"same-payload", "text/plain", serde_json::json!({}))
            .await
            .unwrap();
        let second = store
            .publish_artifact(&agent, "v2.txt", b"same-payload", "text/plain", serde_json::json!({"v": 2}))
            .await
            .unwrap();
        assert_eq!(first.sha256, second.sha256);
        let listed = store.list_artifacts("acme").await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "v2.txt");

        // 3. Oversized artifact payload is rejected.
        let oversized = vec![0u8; MAX_ORG_ARTIFACT_BYTES + 1];
        assert!(store
            .publish_artifact(
                &agent,
                "huge.bin",
                &oversized,
                "application/octet-stream",
                serde_json::json!({})
            )
            .await
            .is_err());

        // 4. Symlinked CAS blob is rejected on fetch (O_NOFOLLOW).
        #[cfg(unix)]
        {
            let secret = tmp.path().join("secret.txt");
            std::fs::write(&secret, b"top-secret").unwrap();
            let blob_path = tmp.path().join("acme/cas").join(&first.sha256);
            std::fs::remove_file(&blob_path).unwrap();
            std::os::unix::fs::symlink(&secret, &blob_path).unwrap();
            assert!(store.fetch_artifact(&agent, &first.uri).await.is_err());
        }

        // 5. Corrupt index after startup fails closed on reload without overwriting.
        std::fs::write(&index_path, b"corrupt-after-init").unwrap();
        assert!(store.kv_get("acme", "ns", "k").await.is_err());
        assert!(store
            .kv_put(&agent, "ns", "k", serde_json::json!(1), None)
            .await
            .is_err());
        assert_eq!(std::fs::read(&index_path).unwrap(), b"corrupt-after-init");
    }
}
