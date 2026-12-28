use super::*;

fn resolve_ipc_send_policy_action(args: &Value) -> anyhow::Result<&'static str> {
    if let Some(raw) = args.get("action").and_then(|v| v.as_str()) {
        return match raw.trim() {
            "send" => Ok("ipc_send"),
            "publish" => Ok("ipc_publish"),
            "request" => Ok("ipc_request"),
            "reply" => Ok("ipc_reply"),
            other => bail!(
                "Invalid ipc_send action '{}'; expected 'send', 'publish', 'request', or 'reply'",
                other
            ),
        };
    }
    let has_topic = args
        .get("topic")
        .and_then(|v| v.as_str())
        .is_some_and(|s| !s.trim().is_empty());
    let has_to = args
        .get("to_agent")
        .and_then(|v| v.as_str())
        .is_some_and(|s| !s.trim().is_empty());
    if has_topic && !has_to {
        Ok("ipc_publish")
    } else {
        Ok("ipc_send")
    }
}

fn derive_policy_action<'a>(tool_name: &'a str, args: &Value) -> anyhow::Result<&'a str> {
    match tool_name {
        "workspace_checkpoint" => {
            let action = args
                .get("action")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .context("Missing 'action' for workspace_checkpoint (expected 'snapshot', 'diff', or 'rollback')")?;
            match action {
                "snapshot" => Ok("workspace_snapshot"),
                "diff" => Ok("workspace_diff"),
                "rollback" => Ok("workspace_rollback"),
                other => bail!(
                    "Invalid workspace_checkpoint action '{}'; expected 'snapshot', 'diff', or 'rollback'",
                    other
                ),
            }
        }
        "github_inspect" => {
            let kind = args
                .get("kind")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .context("Missing 'kind' for github_inspect (expected 'ci', 'pr', or 'issue')")?;
            match kind {
                "ci" => Ok("github_ci_inspect"),
                "pr" => Ok("github_pr_inspect"),
                "issue" => Ok("github_issue_inspect"),
                other => bail!(
                    "Invalid github_inspect kind '{}'; expected 'ci', 'pr', or 'issue'",
                    other
                ),
            }
        }
        "github_mutate" => {
            let action = args
                .get("action")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .context("Missing 'action' for github_mutate (expected 'ci_rerun', 'pr_create', 'comment_create', or 'pr_merge')")?;
            match action {
                "ci_rerun" => Ok("github_ci_rerun"),
                "pr_create" => Ok("github_pr_create"),
                "comment_create" => Ok("github_comment_create"),
                "pr_merge" => Ok("github_pr_merge"),
                other => bail!(
                    "Invalid github_mutate action '{}'; expected 'ci_rerun', 'pr_create', 'comment_create', or 'pr_merge'",
                    other
                ),
            }
        }
        "org_artifact" => {
            let action = args
                .get("action")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .context("Missing 'action' for org_artifact (expected 'publish' or 'fetch')")?;
            match action {
                "publish" => Ok("org_artifact_publish"),
                "fetch" => Ok("org_artifact_fetch"),
                other => bail!(
                    "Invalid org_artifact action '{}'; expected 'publish' or 'fetch'",
                    other
                ),
            }
        }
        "org_kv" => {
            let action = args
                .get("action")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .context("Missing 'action' for org_kv (expected 'put' or 'get')")?;
            match action {
                "put" => Ok("org_kv_put"),
                "get" => Ok("org_kv_get"),
                other => bail!("Invalid org_kv action '{}'; expected 'put' or 'get'", other),
            }
        }
        "ipc_task" => {
            let action = args
                .get("action")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or("list");
            match action {
                "list" => Ok("ipc_task_list"),
                "get" => Ok("ipc_task_get"),
                "update" => Ok("ipc_task_update"),
                other => bail!(
                    "Invalid ipc_task action '{}'; expected 'list', 'get', or 'update'",
                    other
                ),
            }
        }
        "ipc_send" => resolve_ipc_send_policy_action(args),
        "ipc_inbox" => {
            let action = args
                .get("action")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or("recv");
            match action {
                "recv" => Ok("ipc_recv"),
                "ack" => Ok("ipc_ack"),
                "wait" => Ok("ipc_wait"),
                other => bail!(
                    "Invalid ipc_inbox action '{}'; expected 'recv', 'ack', or 'wait'",
                    other
                ),
            }
        }
        "coord_lock" => {
            let action = args
                .get("action")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .context("Missing 'action' for coord_lock (expected 'claim' or 'release')")?;
            match action {
                "claim" => Ok("coord_claim"),
                "release" => Ok("coord_release"),
                other => bail!(
                    "Invalid coord_lock action '{}'; expected 'claim' or 'release'",
                    other
                ),
            }
        }
        "workspace_snapshot"
        | "workspace_diff"
        | "workspace_rollback"
        | "workspace_export_pr"
        | "github_ci_inspect"
        | "github_pr_inspect"
        | "github_issue_inspect"
        | "github_ci_rerun"
        | "github_pr_create"
        | "github_comment_create"
        | "github_pr_merge"
        | "org_artifact_publish"
        | "org_artifact_fetch"
        | "org_kv_put"
        | "org_kv_get"
        | "ipc_update_card"
        | "ipc_task_update"
        | "ipc_task_get"
        | "ipc_task_list"
        | "ipc_request"
        | "ipc_reply"
        | "ipc_recv"
        | "ipc_publish"
        | "ipc_subscribe"
        | "ipc_ack"
        | "ipc_wait"
        | "coord_claim"
        | "coord_release"
        | "fs_list"
        | "proc_manage"
        | "mcp_mount_server" => {
            bail!("Unknown Aegis OS MCP tool '{}'", tool_name)
        }
        other => Ok(other),
    }
}

fn peer_matches_skill_tag(p: &aos_core::PeerInfo, tag: &str) -> bool {
    p.capabilities.iter().any(|c| c.to_lowercase().contains(tag))
        || p.skills.iter().any(|s| {
            s.id.to_lowercase().contains(tag)
                || s.name.to_lowercase().contains(tag)
                || s.tags.iter().any(|t| t.to_lowercase().contains(tag))
        })
        || p.summary
            .as_ref()
            .is_some_and(|sum| sum.to_lowercase().contains(tag))
}

impl AegisRuntimeKernel {
    pub async fn call_tool(
        &self,
        identity: &AgentIdentity,
        tool_name: &str,
        args: Value,
    ) -> anyhow::Result<Value> {
        if tool_name == "memory_policy_evaluate" {
            return self.memory_policy_evaluate(identity, args).await;
        }
        if let Some(res) = self
            .handle_external_mcp_control_tool(identity, tool_name, &args)
            .await?
        {
            return Ok(res);
        }

        let key = Self::agent_key(&identity.org_id, &identity.agent_id);
        let env = self
            .agents
            .read()
            .await
            .get(&key)
            .cloned()
            .with_context(|| format!("Agent environment '{}' is not initialized", key))?;

        let policy_action = derive_policy_action(tool_name, &args)?;

        if policy_action == "workspace_commit" {
            let _ = env.workspace.refresh_from_host().await;
        }

        let mut target_org = match args.get("target_org_id") {
            Some(v) if !v.is_null() => {
                let raw = v
                    .as_str()
                    .map(str::trim)
                    .filter(|s| crate::is_safe_single_segment_id(s))
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "Invalid 'target_org_id': must be a safe single-segment identifier ([A-Za-z0-9._-]+)"
                        )
                    })?;
                raw.to_string()
            }
            _ => identity.org_id.clone(),
        };
        let mut target_resource = if tool_name == "egress_http_request" {
            args.get("target_domain")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| {
                    args.get("url")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|u| {
                            crate::mcp_http::parse_validated_url_parts(u, true)
                                .map(|(_, host, _, _)| host)
                                .unwrap_or_else(|_| u.to_string())
                        })
                })
                .unwrap_or_else(|| "/workspace".to_string())
        } else {
            args.get("path")
                .or_else(|| args.get("dst_host_path"))
                .or_else(|| args.get("target_domain"))
                .or_else(|| args.get("url"))
                .or_else(|| args.get("to_agent"))
                .or_else(|| args.get("topic"))
                .or_else(|| args.get("uri"))
                .or_else(|| args.get("name"))
                .and_then(|v| v.as_str())
                .unwrap_or("/workspace")
                .to_string()
        };

        type PreExportPlan = (
            PathBuf,
            Vec<u8>,
            &'static str,
            String,
            String,
            bool,
            String,
        );
        const RESERVED_KERNEL_METADATA_KEYS: &[&str] = &[
            "workstation_peer_verified",
            "owner_agent_id",
            "resource_type",
            "evidence_hash",
            "evidence",
            "within_umbrella",
            "has_configured_verify_cmd",
            "enforced_session_broker",
            "task_id",
        ];
        let mut audit_metadata = if args.is_object() {
            args.clone()
        } else {
            json!({})
        };
        if let Some(obj) = audit_metadata.as_object_mut() {
            for &reserved in RESERVED_KERNEL_METADATA_KEYS {
                obj.remove(reserved);
            }
            obj.insert("workstation_peer_verified".to_string(), json!(false));
        }
        let mut pre_commit_diffs: Option<Vec<aos_core::FileDiffEntry>> = None;
        let mut pre_commit_evidence_hash: Option<String> = None;
        let mut pre_export_plan: Option<PreExportPlan> = None;
        let mut pre_switch_plan: Option<(PathBuf, String, Option<PathBuf>)> = None;
        let mut pre_git_plan: Option<HostGitPlan> = None;
        let mut pre_import_plan: Option<ImportFilePlan> = None;
        let mut pre_ci_rerun_plan: Option<GitHubCiRerunPlan> = None;
        let mut pre_pr_create_plan: Option<GitHubPrCreatePlan> = None;
        let mut pre_comment_create_plan: Option<GitHubCommentCreatePlan> = None;
        let mut pre_pr_merge_plan: Option<GitHubPrMergePlan> = None;
        let mut pre_pkg_install_plan: Option<PkgInstallPlan> = None;
        let mut pre_host_exec_plan: Option<HostExecPlan> = None;
        let mut pre_collab_spawn_req: Option<CollabSpawnRequest> = None;
        if tool_name == "workspace_commit" {
            let filter_paths: Option<Vec<String>> = args
                .get("paths")
                .and_then(|v| serde_json::from_value(v.clone()).ok());
            let overwrite_binaries = args
                .get("overwrite_binaries")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let skip_verify = args
                .get("skip_verify")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let (configured_verify_cmd, _resolved_verify_cmd, _verify_timeout_ms) =
                resolve_workspace_verify_config(env.workspace.host_source_root(), &args, skip_verify)?;
            let mut touched = env.workspace.changed_since_baseline().await?;
            if let Some(ref allow) = filter_paths {
                touched.retain(|p| allow.contains(p));
            }
            // Check peer file claims BEFORE policy evaluation so a claim conflict fails fast
            // without minting a spurious escalation ticket or burning a One-Shot lease.
            if let Some(msg) = self.claim_conflict_for_paths(identity, &touched).await? {
                bail!("{}", msg);
            }
            let base_dir = env
                .workspace
                .shadow_root()
                .parent()
                .map(|p| p.join("baseline_snapshot"))
                .filter(|p| p.exists())
                .unwrap_or_else(|| env.workspace.host_source_root().to_path_buf());
            let diffs = CoWWorkspace::diff_dirs(
                &base_dir,
                env.workspace.shadow_root(),
                filter_paths.as_deref(),
            )
            .await?;
            let (_canonical_diff_payload, evidence_hash) =
                aos_core::compute_diff_evidence(&diffs, overwrite_binaries, skip_verify);
            if let Some(obj) = audit_metadata.as_object_mut() {
                obj.insert("paths".to_string(), json!(touched));
                obj.insert(
                    "host_root".to_string(),
                    json!(env.workspace.host_source_root().display().to_string()),
                );
                obj.insert("overwrite_binaries".to_string(), json!(overwrite_binaries));
                obj.insert("skip_verify".to_string(), json!(skip_verify));
                obj.insert(
                    "has_configured_verify_cmd".to_string(),
                    json!(configured_verify_cmd.is_some()),
                );
                obj.insert("evidence_hash".to_string(), json!(evidence_hash));
                obj.insert(
                    "evidence".to_string(),
                    json!({
                        "changed_files_count": diffs.len(),
                        "paths": touched,
                        "evidence_hash": evidence_hash,
                        "overwrite_binaries": overwrite_binaries,
                        "skip_verify": skip_verify,
                        "configured_verify_cmd": configured_verify_cmd,
                    }),
                );
            }
            pre_commit_diffs = Some(diffs);
            pre_commit_evidence_hash = Some(evidence_hash);
        } else if tool_name == "fs_export_file" {
            let src_path = args
                .get("src_path")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .context("Missing 'src_path'")?;
            let dst_host_path = args
                .get("dst_host_path")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .context("Missing 'dst_host_path'")?;
            let overwrite = args
                .get("overwrite")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);

            let bytes = if src_path.starts_with("artifact://") {
                let (_meta, b) = self.org_storage.fetch_artifact(identity, src_path).await?;
                b
            } else {
                let (_resolved, b) = read_sandbox_file_bytes_no_symlink(
                    env.workspace.shadow_root(),
                    &env.sandbox.config().agent_home_dir,
                    &env.sandbox.config().org_agent_pub_dir,
                    src_path,
                )?;
                b
            };

            let (canon_dst, mime_type) =
                validate_export_payload_and_dest(dst_host_path, &bytes, overwrite)?;
            let canon_rt = std::fs::canonicalize(&self.runtime_data_root)
                .unwrap_or_else(|_| self.runtime_data_root.clone());
            if canon_dst.starts_with(&canon_rt) {
                bail!(
                    "Blocked by Aegis OS Ring-0 policy: exporting into Aegis runtime state directory '{}' is forbidden",
                    canon_dst.display()
                );
            }

            if let Some(rel) =
                strip_root_matching_macos_private(&canon_dst, env.workspace.host_source_root())
            {
                let rel_s = rel.to_string_lossy().replace('\\', "/");
                if !rel_s.is_empty() {
                    if let Some(msg) = self.claim_conflict_for_paths(identity, &[rel_s]).await? {
                        bail!("{}", msg);
                    }
                }
            }

            let mut h = Sha256::new();
            h.update(&bytes);
            let sha256 = hex::encode(h.finalize());

            let (change_type, old_size, old_sha256) = if canon_dst.is_file() {
                let old_bytes = tokio::fs::read(&canon_dst).await.unwrap_or_default();
                let mut oh = Sha256::new();
                oh.update(&old_bytes);
                (
                    DiffChangeType::Modified,
                    Some(old_bytes.len() as u64),
                    Some(format!("sha256:{}", hex::encode(oh.finalize()))),
                )
            } else {
                (DiffChangeType::Added, None, None)
            };
            let short_sha = &sha256[..sha256.len().min(16)];
            let diff_entry = aos_core::FileDiffEntry {
                relative_path: canon_dst.display().to_string(),
                change_type,
                old_size,
                new_size: Some(bytes.len() as u64),
                preview_diff: Some(format!(
                    "Zero-Copy Artifact Export -> {} ({} bytes, {}, sha256:{})",
                    canon_dst.display(),
                    bytes.len(),
                    mime_type,
                    short_sha
                )),
                old_sha256,
                new_sha256: Some(format!("sha256:{}", sha256)),
            };
            let (_payload, evidence_hash) =
                aos_core::compute_diff_evidence(std::slice::from_ref(&diff_entry), overwrite, false);
            target_resource = canon_dst.display().to_string();
            if let Some(obj) = audit_metadata.as_object_mut() {
                obj.insert("src_path".to_string(), json!(src_path));
                obj.insert("dst_host_path".to_string(), json!(target_resource.clone()));
                obj.insert("overwrite".to_string(), json!(overwrite));
                obj.insert("size_bytes".to_string(), json!(bytes.len()));
                obj.insert("content_type".to_string(), json!(mime_type));
                obj.insert("sha256".to_string(), json!(sha256.clone()));
                obj.insert("evidence_hash".to_string(), json!(evidence_hash.clone()));
                obj.insert(
                    "evidence".to_string(),
                    json!({
                        "changed_files_count": 1,
                        "paths": [target_resource.clone()],
                        "evidence_hash": evidence_hash.clone(),
                        "sha256": sha256.clone(),
                        "size_bytes": bytes.len(),
                        "content_type": mime_type,
                    }),
                );
            }
            pre_commit_diffs = Some(vec![diff_entry]);
            pre_commit_evidence_hash = Some(evidence_hash.clone());
            pre_export_plan = Some((
                canon_dst,
                bytes,
                mime_type,
                sha256,
                evidence_hash,
                overwrite,
                src_path.to_string(),
            ));
        } else if tool_name == "workspace_switch" {
            if std::env::var_os("AOS_SESSION_ID").is_some() {
                bail!(
                    "workspace_switch is unavailable inside a single-root 'aegis-os run' kernel sandbox session; use 'fs_export_file' to export files to external directories or start a new session in the target directory."
                );
            }
            let raw_path = args
                .get("path")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .context("Missing 'path'")?;

            let existing_binding =
                aos_core::session::resolve_session_workspace_binding(&self.runtime_data_root);
            let existing_umbrella = existing_binding.as_ref().and_then(|(_, u, _)| u.clone());
            let current_root = std::fs::canonicalize(env.workspace.host_source_root())
                .unwrap_or_else(|_| env.workspace.host_source_root().to_path_buf());

            let candidate = if Path::new(raw_path).is_absolute() {
                PathBuf::from(raw_path)
            } else if current_root.join(raw_path).is_dir() {
                current_root.join(raw_path)
            } else if existing_umbrella
                .as_ref()
                .is_some_and(|u| u.join(raw_path).is_dir())
            {
                existing_umbrella.as_ref().unwrap().join(raw_path)
            } else if let Some(parent) = current_root.parent() {
                parent.join(raw_path)
            } else {
                bail!(
                    "Relative workspace_switch path '{}' requires a parent or umbrella root",
                    raw_path
                );
            };
            let canon_target = std::fs::canonicalize(&candidate)
                .with_context(|| format!("Target workspace directory '{}' not found", candidate.display()))?;
            if !canon_target.is_dir() {
                bail!("Target workspace '{}' is not a directory", canon_target.display());
            }
            if canon_target == Path::new("/") {
                bail!("Refusing to switch workspace to '/'");
            }
            if let Some(home) = std::env::var_os("HOME")
                .map(PathBuf::from)
                .and_then(|h| std::fs::canonicalize(&h).ok())
            {
                if canon_target == home || home.starts_with(&canon_target) {
                    bail!(
                        "Refusing to switch workspace to '{}' (user home or ancestor)",
                        canon_target.display()
                    );
                }
            }
            let canon_rt = std::fs::canonicalize(&self.runtime_data_root)
                .unwrap_or_else(|_| self.runtime_data_root.clone());
            if canon_target.starts_with(&canon_rt) || canon_rt.starts_with(&canon_target) {
                bail!(
                    "Refusing to switch workspace to '{}' (overlaps Aegis runtime state)",
                    canon_target.display()
                );
            }
            let canon_s = canon_target.to_string_lossy();
            if is_forbidden_export_dest(&canon_s, &canon_s) {
                bail!(
                    "Refusing to switch workspace to protected directory '{}'",
                    canon_target.display()
                );
            }

            let next_umbrella = match existing_umbrella {
                Some(ref u) if canon_target.starts_with(u) => Some(u.clone()),
                _ if canon_target.starts_with(&current_root) && canon_target != current_root => {
                    Some(current_root.clone())
                }
                other => other,
            };
            let within_umbrella = next_umbrella
                .as_ref()
                .is_some_and(|u| canon_target.starts_with(u))
                || canon_target == current_root;
            let new_org_id = match args.get("org_id") {
                Some(v) if !v.is_null() => {
                    let raw = v
                        .as_str()
                        .map(str::trim)
                        .filter(|s| crate::is_safe_single_segment_id(s))
                        .ok_or_else(|| {
                            anyhow::anyhow!(
                                "Invalid 'org_id' in workspace_switch: must be a safe single-segment identifier ([A-Za-z0-9._-]+)"
                            )
                        })?;
                    raw.to_string()
                }
                _ => {
                    if !crate::is_safe_single_segment_id(&identity.org_id) {
                        bail!(
                            "Invalid 'org_id' in workspace_switch: must be a safe single-segment identifier ([A-Za-z0-9._-]+)"
                        );
                    }
                    identity.org_id.clone()
                }
            };
            target_org = new_org_id.clone();

            target_resource = canon_target.display().to_string();
            if let Some(obj) = audit_metadata.as_object_mut() {
                obj.insert("within_umbrella".to_string(), json!(within_umbrella));
                obj.insert("target_org_id".to_string(), json!(new_org_id.clone()));
            }
            pre_switch_plan = Some((canon_target, new_org_id, next_umbrella));
        } else if tool_name == "workspace_git" {
            let (plan, resource, diffs, meta) =
                self.prepare_workspace_git_plan(&env, identity, &args).await?;
            target_resource = resource;
            if let (Some(obj), Some(meta_obj)) =
                (audit_metadata.as_object_mut(), meta.as_object())
            {
                for (k, v) in meta_obj {
                    obj.insert(k.clone(), v.clone());
                }
            }
            pre_commit_diffs = Some(diffs);
            pre_commit_evidence_hash = Some(plan.evidence_hash.clone());
            pre_git_plan = Some(plan);
        } else if tool_name == "fs_import_file" {
            let (plan, resource, diffs, meta) =
                self.prepare_fs_import_file_plan(&env, identity, &args).await?;
            target_resource = resource;
            if let (Some(obj), Some(meta_obj)) =
                (audit_metadata.as_object_mut(), meta.as_object())
            {
                for (k, v) in meta_obj {
                    obj.insert(k.clone(), v.clone());
                }
            }
            pre_commit_diffs = Some(diffs);
            pre_commit_evidence_hash = Some(plan.evidence_hash.clone());
            pre_import_plan = Some(plan);
        } else if matches!(
            policy_action,
            "github_ci_inspect" | "github_pr_inspect" | "github_issue_inspect"
        ) {
            let (resource, meta) =
                Self::prepare_github_inspect_context(env.workspace.host_source_root(), &args)?;
            target_resource = resource;
            if let (Some(obj), Some(meta_obj)) =
                (audit_metadata.as_object_mut(), meta.as_object())
            {
                for (k, v) in meta_obj {
                    obj.insert(k.clone(), v.clone());
                }
            }
            if let Some(ev) = audit_metadata.get("evidence_hash").and_then(|v| v.as_str()) {
                pre_commit_evidence_hash = Some(ev.to_string());
            }
        } else if policy_action == "github_ci_rerun" {
            let (plan, resource, meta) =
                Self::prepare_github_ci_rerun_plan(env.workspace.host_source_root(), &args)?;
            target_resource = resource;
            if let (Some(obj), Some(meta_obj)) =
                (audit_metadata.as_object_mut(), meta.as_object())
            {
                for (k, v) in meta_obj {
                    obj.insert(k.clone(), v.clone());
                }
            }
            pre_commit_evidence_hash = Some(plan.evidence_hash.clone());
            pre_ci_rerun_plan = Some(plan);
        } else if policy_action == "github_pr_create" {
            let (plan, resource, diffs, meta) =
                Self::prepare_github_pr_create_plan(env.workspace.host_source_root(), &args)?;
            target_resource = resource;
            if let (Some(obj), Some(meta_obj)) =
                (audit_metadata.as_object_mut(), meta.as_object())
            {
                for (k, v) in meta_obj {
                    obj.insert(k.clone(), v.clone());
                }
            }
            pre_commit_diffs = Some(diffs);
            pre_commit_evidence_hash = Some(plan.evidence_hash.clone());
            pre_pr_create_plan = Some(plan);
        } else if policy_action == "github_comment_create" {
            let (plan, resource, diffs, meta) =
                Self::prepare_github_comment_create_plan(env.workspace.host_source_root(), &args)?;
            target_resource = resource;
            if let (Some(obj), Some(meta_obj)) =
                (audit_metadata.as_object_mut(), meta.as_object())
            {
                for (k, v) in meta_obj {
                    obj.insert(k.clone(), v.clone());
                }
            }
            pre_commit_diffs = Some(diffs);
            pre_commit_evidence_hash = Some(plan.evidence_hash.clone());
            pre_comment_create_plan = Some(plan);
        } else if policy_action == "github_pr_merge" {
            let (plan, resource, diffs, meta) =
                Self::prepare_github_pr_merge_plan(env.workspace.host_source_root(), &args)?;
            target_resource = resource;
            if let (Some(obj), Some(meta_obj)) =
                (audit_metadata.as_object_mut(), meta.as_object())
            {
                for (k, v) in meta_obj {
                    obj.insert(k.clone(), v.clone());
                }
            }
            pre_commit_diffs = Some(diffs);
            pre_commit_evidence_hash = Some(plan.evidence_hash.clone());
            pre_pr_merge_plan = Some(plan);
        } else if tool_name == "pkg_install" {
            let (plan, resource, diffs, meta) = match Self::prepare_pkg_install_plan(&env, &args) {
                Ok(planned) => planned,
                Err(err) => {
                    self.record_kernel_friction(
                        aos_core::friction::FrictionCategory::PkgInstallFailed,
                        aos_core::friction::CmdBucket::PkgInstall,
                        Some("mcp_gateway"),
                        None,
                        1,
                        false,
                    );
                    return Err(err);
                }
            };
            target_resource = resource;
            if let (Some(obj), Some(meta_obj)) =
                (audit_metadata.as_object_mut(), meta.as_object())
            {
                for (k, v) in meta_obj {
                    obj.insert(k.clone(), v.clone());
                }
            }
            pre_commit_diffs = Some(diffs);
            pre_commit_evidence_hash = Some(plan.evidence_hash.clone());
            pre_pkg_install_plan = Some(plan);
        } else if tool_name == "host_exec" {
            let (plan, resource, diffs, meta) = match self.prepare_host_exec_plan(&env, &args).await {
                Ok(planned) => planned,
                Err(err) => {
                    self.record_kernel_friction(
                        aos_core::friction::FrictionCategory::HostExecDenied,
                        aos_core::friction::CmdBucket::HostExec,
                        Some("mcp_gateway"),
                        None,
                        1,
                        false,
                    );
                    return Err(err);
                }
            };
            target_resource = resource;
            if let (Some(obj), Some(meta_obj)) =
                (audit_metadata.as_object_mut(), meta.as_object())
            {
                for (k, v) in meta_obj {
                    obj.insert(k.clone(), v.clone());
                }
            }
            pre_commit_diffs = Some(diffs);
            pre_commit_evidence_hash = Some(plan.evidence_hash.clone());
            pre_host_exec_plan = Some(plan);
        } else if tool_name == "collab_spawn" {
            let raw_ws = args
                .get("workspace")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .context("collab_spawn requires a non-empty 'workspace' absolute path")?;
            let ws_path = PathBuf::from(raw_ws);
            if !ws_path.is_absolute() {
                bail!("collab_spawn 'workspace' must be an absolute path: '{raw_ws}'");
            }
            let canon_ws = std::fs::canonicalize(&ws_path)
                .with_context(|| format!("collab_spawn failed to resolve workspace '{raw_ws}'"))?;
            if !canon_ws.is_dir() {
                bail!("collab_spawn workspace '{}' is not a directory", canon_ws.display());
            }
            if canon_ws == Path::new("/") {
                bail!("collab_spawn refuses '/' as target workspace");
            }
            if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
                let home_canon = std::fs::canonicalize(&home).unwrap_or(home);
                if canon_ws == home_canon {
                    bail!("collab_spawn refuses exact $HOME root as target workspace");
                }
            }
            let task = args
                .get("task")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .context("collab_spawn requires a non-empty 'task' string")?
                .to_string();
            let command: Vec<String> = match args.get("command") {
                Some(Value::Array(items)) => items
                    .iter()
                    .map(|v| {
                        v.as_str()
                            .map(ToOwned::to_owned)
                            .context("collab_spawn 'command' entries must be strings")
                    })
                    .collect::<anyhow::Result<Vec<_>>>()?,
                Some(_) => bail!("collab_spawn 'command' must be an array of strings"),
                None => vec!["claude".to_string()],
            };
            if command.is_empty() || command[0].trim().is_empty() {
                bail!("collab_spawn 'command' must contain a non-empty executable name");
            }
            let mut allow_host_ports: Vec<u16> = Vec::new();
            if let Some(items) = args.get("allow_host_ports") {
                let arr = items
                    .as_array()
                    .context("collab_spawn 'allow_host_ports' must be an array of integers")?;
                for item in arr {
                    let raw = item
                        .as_u64()
                        .filter(|&p| p > 0 && p <= u16::MAX as u64)
                        .context("collab_spawn 'allow_host_ports' entries must be in 1..=65535")?;
                    let port = raw as u16;
                    if !allow_host_ports.contains(&port) {
                        allow_host_ports.push(port);
                    }
                }
                if allow_host_ports.len() > 8 {
                    bail!("collab_spawn allows at most 8 ports in 'allow_host_ports'");
                }
            }
            let detach = args.get("detach").and_then(|v| v.as_bool()).unwrap_or(true);
            let subject = args
                .get("subject")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned);
            let target_org = args
                .get("org")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned);
            let target_agent = args
                .get("agent")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned);

            let canonical_spec = json!({
                "workspace": canon_ws.display().to_string(),
                "command": command,
                "task": task,
                "allow_host_ports": allow_host_ports,
                "detach": detach,
            });
            let ev_hash = hex::encode(Sha256::digest(canonical_spec.to_string().as_bytes()));
            target_resource = format!("collab:{}", canon_ws.display());
            if let Some(obj) = audit_metadata.as_object_mut() {
                obj.insert("workspace".to_string(), json!(canon_ws.display().to_string()));
                obj.insert("command".to_string(), json!(command));
                obj.insert("task".to_string(), json!(task));
                obj.insert("allow_host_ports".to_string(), json!(allow_host_ports));
                obj.insert("detach".to_string(), json!(detach));
                obj.insert("evidence_hash".to_string(), json!(ev_hash));
            }
            pre_commit_evidence_hash = Some(ev_hash);
            pre_collab_spawn_req = Some(CollabSpawnRequest {
                caller: identity.clone(),
                target_workspace: canon_ws,
                command,
                task,
                subject,
                target_org,
                target_agent,
                allow_host_ports,
                detach,
            });
        }
        let mut resolved_cross_org_peer: Option<(String, String)> = None;

        if matches!(policy_action, "ipc_send" | "ipc_request") {
            if let Some(raw_to) = args.get("to_agent").and_then(|v| v.as_str()) {
                let cleaned = raw_to.strip_prefix("agent:").unwrap_or(raw_to);
                let all_peers = self.ipc.list_all_peers().await.unwrap_or_default();
                let caller_is_workstation_peer = all_peers.iter().any(|p| {
                    p.org_id == identity.org_id
                        && p.agent_id == identity.agent_id
                        && p.pid.is_some()
                });
                let is_verified_workstation_pair = |org: &str, agent: &str| -> bool {
                    caller_is_workstation_peer
                        && all_peers
                            .iter()
                            .any(|p| p.org_id == org && p.agent_id == agent && p.pid.is_some())
                };
                if let Some((org_part, agent_part)) = cleaned.split_once('/') {
                    target_org = org_part.to_string();
                    resolved_cross_org_peer =
                        Some((org_part.to_string(), agent_part.to_string()));
                    if is_verified_workstation_pair(org_part, agent_part) {
                        if let Some(obj) = audit_metadata.as_object_mut() {
                            obj.insert("workstation_peer_verified".to_string(), json!(true));
                        }
                    }
                } else if args.get("target_org_id").is_none() {
                    // If not found in current org, auto-resolve unique peer ID from global peer list!
                    let same_org_peers = self
                        .ipc
                        .list_peers(&identity.org_id)
                        .await
                        .unwrap_or_default();
                    if !same_org_peers.iter().any(|p| p.agent_id == cleaned) {
                        let matches: Vec<_> = all_peers
                            .iter()
                            .filter(|p| p.online && p.agent_id == cleaned && p.pid.is_some())
                            .collect();
                        if caller_is_workstation_peer && matches.len() == 1 {
                            let matched = matches[0];
                            target_org = matched.org_id.clone();
                            resolved_cross_org_peer =
                                Some((matched.org_id.clone(), matched.agent_id.clone()));
                            if let Some(obj) = audit_metadata.as_object_mut() {
                                obj.insert("workstation_peer_verified".to_string(), json!(true));
                            }
                        }
                    }
                } else if args.get("scope").and_then(|v| v.as_str()) == Some("global")
                    && is_verified_workstation_pair(&target_org, cleaned)
                {
                    resolved_cross_org_peer =
                        Some((target_org.clone(), cleaned.to_string()));
                    if let Some(obj) = audit_metadata.as_object_mut() {
                        obj.insert("workstation_peer_verified".to_string(), json!(true));
                    }
                }
            }
        }

        let mut policy_matched_rule: Option<String> = None;
        if matches!(
            policy_action,
            "fs_read"
                | "fs_write"
                | "fs_edit"
                | "fs_delete"
                | "fs_glob"
                | "fs_grep"
                | "workspace_status"
                | "workspace_snapshot"
                | "workspace_diff"
                | "workspace_rollback"
                | "workspace_sync"
                | "workspace_git_inspect"
                | "github_ci_inspect"
                | "github_pr_inspect"
                | "github_issue_inspect"
                | "proc_exec"
        ) {
            if let Some(obj) = audit_metadata.as_object_mut() {
                obj.insert("owner_agent_id".to_string(), json!(identity.agent_id));
            }
        }
        if !matches!(
            policy_action,
            "policy_grant_lease" | "policy_approve_escalation" | "policy_list_escalations"
        ) {
            match self
                .authorize_and_audit(
                    identity,
                    policy_action,
                    &target_org,
                    &target_resource,
                    audit_metadata,
                )
                .await?
            {
                PolicyDecision::Allow { matched_rule } => {
                    policy_matched_rule = Some(matched_rule);
                }
                PolicyDecision::Ask {
                    escalation_id,
                    reason,
                    suggested_lease_scope,
                } => {
                    if matches!(
                        policy_action,
                        "workspace_commit"
                            | "fs_export_file"
                            | "fs_import_file"
                            | "workspace_git"
                            | "github_pr_create"
                            | "github_comment_create"
                            | "github_pr_merge"
                            | "pkg_install"
                            | "host_exec"
                    ) {
                        if let Some(ref diffs) = pre_commit_diffs {
                            let diff_dir = self.runtime_data_root.join("escalation_diffs");
                            let _ = tokio::fs::create_dir_all(&diff_dir).await;
                            let _ = aos_core::session::write_json_pretty_atomic(
                                &diff_dir.join(format!("{}.json", escalation_id)),
                                diffs,
                            )
                            .await;
                        }
                    }
                    let ask_payload = json!({
                        "status": "approval_required",
                        "escalation_id": escalation_id,
                        "approval_ticket": self.paas.issue_escalation_ticket(&identity.org_id, &escalation_id, 1_800_000).await,
                        "reason": reason,
                        "suggested_lease_scope": suggested_lease_scope,
                        "evidence_hash": pre_commit_evidence_hash,
                        "hint": Self::format_escalation_hint(&escalation_id, &identity.org_id)
                    });
                    return Ok(ask_payload);
                }
                PolicyDecision::Deny { reason } => {
                    match tool_name {
                        "egress_http_request" => self.record_kernel_friction(
                            aos_core::friction::FrictionCategory::EgressDenied,
                            aos_core::friction::CmdBucket::Egress,
                            Some("mcp_gateway"),
                            None,
                            1,
                            false,
                        ),
                        "pkg_install" => self.record_kernel_friction(
                            aos_core::friction::FrictionCategory::PkgInstallFailed,
                            aos_core::friction::CmdBucket::PkgInstall,
                            Some("mcp_gateway"),
                            None,
                            1,
                            false,
                        ),
                        "host_exec" => self.record_kernel_friction(
                            aos_core::friction::FrictionCategory::HostExecDenied,
                            aos_core::friction::CmdBucket::HostExec,
                            Some("mcp_gateway"),
                            None,
                            1,
                            false,
                        ),
                        _ => {}
                    }
                    bail!("Policy Denied syscall '{}': {}", tool_name, reason);
                }
            }
        }

        match tool_name {
            // ----------------------------------------------------------------
            // 1. Transactional CoW File System Tools (Zero-Prompt in Sandbox)
            // ----------------------------------------------------------------
            "fs_read" => {
                const MAX_FS_READ_BYTES: u64 = 16 * 1024 * 1024;
                const FS_READ_INLINE_CAP_BYTES: usize = 40 * 1024;
                let rel_path = args
                    .get("path")
                    .and_then(|v| v.as_str())
                    .context("Missing 'path'")?;
                let encoding = args
                    .get("encoding")
                    .and_then(|v| v.as_str())
                    .unwrap_or("auto");
                if !matches!(encoding, "auto" | "utf8" | "image" | "base64") {
                    bail!(
                        "Unsupported fs_read encoding '{}'; expected 'auto', 'utf8', 'image', or 'base64'",
                        encoding
                    );
                }
                let start_line = match args.get("start_line").filter(|v| !v.is_null()) {
                    Some(v) => {
                        let n = v
                            .as_u64()
                            .filter(|&n| n >= 1)
                            .context("Invalid 'start_line': must be a positive integer >= 1")?;
                        Some(usize::try_from(n).unwrap_or(usize::MAX))
                    }
                    None => None,
                };
                let end_line = match args.get("end_line").filter(|v| !v.is_null()) {
                    Some(v) => {
                        let n = v
                            .as_u64()
                            .filter(|&n| n >= 1)
                            .context("Invalid 'end_line': must be a positive integer >= 1")?;
                        Some(usize::try_from(n).unwrap_or(usize::MAX))
                    }
                    None => None,
                };
                if let (Some(s), Some(e)) = (start_line, end_line) {
                    if e < s {
                        bail!("Invalid line range: end_line ({e}) < start_line ({s})");
                    }
                }
                if encoding == "image" && (start_line.is_some() || end_line.is_some()) {
                    bail!("start_line/end_line cannot be used with fs_read encoding='image'");
                }
                let (scope, clean, full_path) = resolve_fs_path_for_read(
                    env.workspace.shadow_root(),
                    env.workspace.host_source_root(),
                    &env.sandbox.config().agent_home_dir,
                    rel_path,
                )?;
                let workspace_mode = match scope {
                    FsScope::Shadow => "cow_shadow",
                    FsScope::TmpDir => "agent_tmp",
                    FsScope::AgentArtifact => "agent_home_artifact",
                };
                let read_meta = std::fs::symlink_metadata(&full_path)?;
                if read_meta.file_type().is_symlink() || !read_meta.is_file() {
                    bail!("Refusing fs_read on symlink or non-regular file '{}'", clean);
                }
                let expect_inline_image = encoding == "image"
                    || (encoding == "auto"
                        && start_line.is_none()
                        && end_line.is_none()
                        && is_inline_image_extension(Path::new(&clean)));
                if expect_inline_image && read_meta.len() > MAX_FS_READ_IMAGE_BYTES {
                    bail!(
                        "Image '{}' ({} bytes) exceeds maximum inline fs_read image limit ({} bytes); resize or compress a preview copy into the workspace or $TMPDIR with proc_exec and read that preview with fs_read",
                        clean,
                        read_meta.len(),
                        MAX_FS_READ_IMAGE_BYTES
                    );
                }
                if read_meta.len() > MAX_FS_READ_BYTES {
                    bail!(
                        "File '{}' ({} bytes) exceeds maximum fs_read limit ({} bytes); inspect or slice with proc_exec",
                        clean,
                        read_meta.len(),
                        MAX_FS_READ_BYTES
                    );
                }
                let (anchor_root, anchor_rel) = match scope {
                    FsScope::TmpDir => {
                        let tmp_root = std::fs::canonicalize(ensure_agent_tmp_dir_no_symlink(
                            &env.sandbox.config().agent_home_dir,
                        )?)?;
                        let rel = full_path
                            .strip_prefix(&tmp_root)
                            .with_context(|| {
                                format!("Resolved path '{}' escaped $TMPDIR", clean)
                            })?
                            .to_path_buf();
                        (tmp_root, rel)
                    }
                    FsScope::AgentArtifact => {
                        let canon_home =
                            std::fs::canonicalize(&env.sandbox.config().agent_home_dir)?;
                        let rel = full_path
                            .strip_prefix(&canon_home)
                            .with_context(|| {
                                format!(
                                    "Resolved path '{}' escaped agent home directory",
                                    clean
                                )
                            })?
                            .to_path_buf();
                        (canon_home, rel)
                    }
                    FsScope::Shadow => {
                        let canon_shadow = std::fs::canonicalize(env.workspace.shadow_root())?;
                        if let Ok(rel) = full_path.strip_prefix(&canon_shadow) {
                            (canon_shadow, rel.to_path_buf())
                        } else {
                            let canon_host =
                                std::fs::canonicalize(env.workspace.host_source_root())?;
                            let rel = full_path
                                .strip_prefix(&canon_host)
                                .with_context(|| {
                                    format!("Resolved path '{}' escaped workspace roots", clean)
                                })?
                                .to_path_buf();
                            (canon_host, rel)
                        }
                    }
                };
                let raw_bytes = tokio::task::spawn_blocking(move || {
                    aos_core::security::read_file_no_symlink_under_root(&anchor_root, &anchor_rel)
                })
                .await
                .context("fs_read task failed")??;
                if (raw_bytes.len() as u64) > MAX_FS_READ_BYTES {
                    bail!(
                        "File '{}' exceeded maximum fs_read limit ({} bytes) while reading",
                        clean,
                        MAX_FS_READ_BYTES
                    );
                }
                let detected_image_mime = if encoding == "image" {
                    if (raw_bytes.len() as u64) > MAX_FS_READ_IMAGE_BYTES {
                        bail!(
                            "Image '{}' ({} bytes) exceeds maximum inline fs_read image limit ({} bytes); resize or compress a preview copy into the workspace or $TMPDIR with proc_exec and read that preview with fs_read",
                            clean,
                            raw_bytes.len(),
                            MAX_FS_READ_IMAGE_BYTES
                        );
                    }
                    Some(
                        detect_inline_image_mime(Path::new(&clean), &raw_bytes)
                            .or_else(|| detect_inline_image_mime_from_bytes(&raw_bytes))
                            .with_context(|| {
                                format!(
                                    "File '{}' is not a supported inline image (PNG, JPEG, GIF, WebP)",
                                    clean
                                )
                            })?,
                    )
                } else if encoding == "auto" && start_line.is_none() && end_line.is_none() {
                    match detect_inline_image_mime(Path::new(&clean), &raw_bytes) {
                        Some(mime_type) => {
                            if (raw_bytes.len() as u64) > MAX_FS_READ_IMAGE_BYTES {
                                bail!(
                                    "Image '{}' ({} bytes) exceeds maximum inline fs_read image limit ({} bytes); resize or compress a preview copy into the workspace or $TMPDIR with proc_exec and read that preview with fs_read",
                                    clean,
                                    raw_bytes.len(),
                                    MAX_FS_READ_IMAGE_BYTES
                                );
                            }
                            Some(mime_type)
                        }
                        None => None,
                    }
                } else {
                    None
                };
                if let Some(mime_type) = detected_image_mime {
                    return Ok(json!({
                        "path": clean,
                        "encoding": "image",
                        "mime_type": mime_type,
                        "size_bytes": raw_bytes.len(),
                        "content_base64": base64::engine::general_purpose::STANDARD.encode(&raw_bytes),
                        "workspace_mode": workspace_mode
                    }));
                }
                match encoding {
                    "base64" => Ok(json!({
                        "path": clean,
                        "encoding": "base64",
                        "size_bytes": raw_bytes.len(),
                        "content_base64": base64::engine::general_purpose::STANDARD.encode(&raw_bytes),
                        "workspace_mode": workspace_mode
                    })),
                    "auto" | "utf8" => match String::from_utf8(raw_bytes) {
                        Ok(content) => {
                            let size_bytes = content.len();
                            let lines: Vec<&str> = content.lines().collect();
                            let total_lines = lines.len();
                            if start_line.is_none()
                                && end_line.is_none()
                                && size_bytes <= FS_READ_INLINE_CAP_BYTES
                            {
                                Ok(json!({
                                    "path": clean,
                                    "content": content,
                                    "workspace_mode": workspace_mode,
                                    "total_lines": total_lines,
                                    "size_bytes": size_bytes
                                }))
                            } else {
                                let returned_start_line = start_line.unwrap_or(1);
                                let start_idx = returned_start_line.saturating_sub(1);
                                let max_end_idx = end_line
                                    .map(|e| e.min(total_lines))
                                    .unwrap_or(total_lines);
                                let mut sliced = String::new();
                                let mut returned_end_line = returned_start_line.saturating_sub(1);
                                let mut truncated = false;
                                if start_idx < max_end_idx {
                                    for (offset, line) in
                                        lines[start_idx..max_end_idx].iter().enumerate()
                                    {
                                        let sep_len = if sliced.is_empty() { 0 } else { 1 };
                                        if sliced.len() + sep_len + line.len()
                                            > FS_READ_INLINE_CAP_BYTES
                                        {
                                            if sliced.is_empty() {
                                                let mut end = FS_READ_INLINE_CAP_BYTES;
                                                while end > 0 && !line.is_char_boundary(end) {
                                                    end -= 1;
                                                }
                                                sliced.push_str(&line[..end]);
                                                returned_end_line = start_idx + offset + 1;
                                            }
                                            truncated = true;
                                            break;
                                        }
                                        if sep_len > 0 {
                                            sliced.push('\n');
                                        }
                                        sliced.push_str(line);
                                        returned_end_line = start_idx + offset + 1;
                                    }
                                }
                                let hint = if truncated {
                                    Some(format!(
                                        "Truncated at {} bytes (showing lines {}-{} of {}). Pass start_line/end_line to read more or use proc_exec.",
                                        FS_READ_INLINE_CAP_BYTES,
                                        returned_start_line,
                                        returned_end_line,
                                        total_lines
                                    ))
                                } else {
                                    None
                                };
                                let mut resp = json!({
                                    "path": clean,
                                    "content": sliced,
                                    "workspace_mode": workspace_mode,
                                    "start_line": returned_start_line,
                                    "end_line": returned_end_line,
                                    "total_lines": total_lines,
                                    "size_bytes": size_bytes,
                                    "truncated": truncated
                                });
                                if let (Some(h), Some(obj)) = (hint, resp.as_object_mut()) {
                                    obj.insert("hint".to_string(), json!(h));
                                }
                                Ok(resp)
                            }
                        }
                        Err(e) => {
                            let size = e.into_bytes().len();
                            bail!(
                                "File '{}' is binary ({} bytes); inspect or process it with proc_exec, read small payloads with encoding='base64', or use encoding='image' for PNG/JPEG/GIF/WebP images (note: fs_export_file only writes deliverables for the host user — exported host paths such as /tmp are not visible inside the sandbox)",
                                clean,
                                size
                            );
                        }
                    },
                    other => bail!(
                        "Unsupported fs_read encoding '{}'; expected 'auto', 'utf8', 'image', or 'base64'",
                        other
                    ),
                }
            }

            "fs_write" => {
                let rel_path = args
                    .get("path")
                    .and_then(|v| v.as_str())
                    .context("Missing 'path'")?;
                let content = args
                    .get("content")
                    .and_then(|v| v.as_str())
                    .context("Missing 'content'")?;
                let encoding = args
                    .get("encoding")
                    .and_then(|v| v.as_str())
                    .unwrap_or("utf8");
                let raw_bytes = match encoding {
                    "utf8" => content.as_bytes().to_vec(),
                    "base64" => base64::engine::general_purpose::STANDARD
                        .decode(content.trim())
                        .context("Invalid base64 'content' in fs_write")?,
                    other => bail!(
                        "Unsupported fs_write encoding '{}'; expected 'utf8' or 'base64'",
                        other
                    ),
                };
                let byte_len = raw_bytes.len();
                let (scope, clean, _full_path) = resolve_fs_path_for_write(
                    env.workspace.shadow_root(),
                    &env.sandbox.config().agent_home_dir,
                    rel_path,
                )?;
                let (base_root, rel_in_base) = anchored_root_and_rel(
                    scope,
                    &clean,
                    env.workspace.shadow_root(),
                    &env.sandbox.config().agent_home_dir,
                )?;
                tokio::task::spawn_blocking(move || {
                    aos_core::security::write_file_no_symlink_under_root(
                        &base_root,
                        &rel_in_base,
                        &raw_bytes,
                    )
                })
                .await
                .context("fs_write task failed")??;
                let status = match scope {
                    FsScope::Shadow => "written_to_cow_shadow",
                    FsScope::TmpDir => "written_to_agent_tmp",
                    FsScope::AgentArtifact => {
                        bail!("Refusing fs_write on read-only agent artifact scope")
                    }
                };
                Ok(json!({
                    "status": status,
                    "path": clean,
                    "bytes": byte_len,
                    "encoding": encoding,
                    "host_modified": false
                }))
            }

            "fs_export_file" => {
                let (canon_dst, bytes, mime_type, sha256, evidence_hash, overwrite, src_path) =
                    pre_export_plan.context("Missing pre-staged fs_export_file plan")?;
                self.ensure_org_vault(&identity.org_id).await?;
                let file_name = canon_dst
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("export.bin");
                let artifact_meta = self
                    .org_storage
                    .publish_artifact(
                        identity,
                        file_name,
                        &bytes,
                        mime_type,
                        json!({
                            "export_src": src_path,
                            "export_dst": canon_dst.display().to_string(),
                        }),
                    )
                    .await?;
                let cas_blob_path = self
                    .runtime_data_root
                    .join("orgs")
                    .join(&identity.org_id)
                    .join("cas")
                    .join(&artifact_meta.sha256);
                let cas_blob = cas_blob_path.is_file().then_some(cas_blob_path);
                let size_bytes = bytes.len();
                export_file_atomic_from_cas_or_bytes_with_overwrite(
                    cas_blob,
                    bytes,
                    canon_dst.clone(),
                    overwrite,
                )
                .await?;
                Ok(json!({
                    "status": "exported_to_host",
                    "dst_host_path": canon_dst,
                    "size_bytes": size_bytes,
                    "content_type": mime_type,
                    "sha256": sha256,
                    "artifact_uri": artifact_meta.uri,
                    "evidence_hash": evidence_hash,
                    "visibility_note": "Exported to the host filesystem for the user/host apps. Host paths (including host /tmp) are not visible inside the agent sandbox; use fs_read on workspace-relative paths or $TMPDIR to inspect files yourself."
                }))
            }

            "fs_import_file" => {
                let plan = pre_import_plan.context("Missing pre-staged fs_import_file plan")?;
                let mut verified_payloads: Vec<(&ImportFileItem, Vec<u8>)> =
                    Vec::with_capacity(plan.items.len());
                for item in &plan.items {
                    let sym = std::fs::symlink_metadata(&item.canon_src).with_context(|| {
                        format!("Host source '{}' disappeared", item.canon_src.display())
                    })?;
                    if sym.file_type().is_symlink() || !sym.is_file() {
                        bail!(
                            "Refusing import: host source '{}' is no longer a regular file",
                            item.canon_src.display()
                        );
                    }
                    if sym.len() > MAX_BINARY_EXPORT_BYTES {
                        bail!(
                            "Host source '{}' ({} bytes) exceeds maximum import size ({} bytes)",
                            item.canon_src.display(),
                            sym.len(),
                            MAX_BINARY_EXPORT_BYTES
                        );
                    }
                    let src_parent = item
                        .canon_src
                        .parent()
                        .context("Invalid host source parent")?
                        .to_path_buf();
                    let src_name = PathBuf::from(
                        item.canon_src
                            .file_name()
                            .context("Invalid host source file name")?,
                    );
                    let bytes = tokio::task::spawn_blocking(move || {
                        aos_core::security::read_file_no_symlink_under_root(&src_parent, &src_name)
                    })
                    .await
                    .context("fs_import_file read task failed")??;
                    if (bytes.len() as u64) > MAX_BINARY_EXPORT_BYTES {
                        bail!(
                            "Host source '{}' exceeded maximum import size while reading",
                            item.canon_src.display()
                        );
                    }
                    let actual_sha = hex::encode(Sha256::digest(&bytes));
                    if actual_sha != item.src_sha256 {
                        bail!(
                            "TOCTOU integrity error: host source file '{}' changed after approval (expected sha256:{}, got sha256:{})",
                            item.canon_src.display(),
                            item.src_sha256,
                            actual_sha
                        );
                    }
                    verified_payloads.push((item, bytes));
                }

                let dst_root = if plan.import_to == "shadow" {
                    env.workspace.shadow_root().to_path_buf()
                } else {
                    let imports_root = env.sandbox.config().agent_home_dir.join("imports");
                    if let Ok(meta) = std::fs::symlink_metadata(&imports_root) {
                        if meta.file_type().is_symlink() || !meta.is_dir() {
                            bail!(
                                "Agent imports directory '{}' must not be a symlink",
                                imports_root.display()
                            );
                        }
                    } else {
                        std::fs::create_dir_all(&imports_root)?;
                    }
                    imports_root
                };

                let mut imported_records = Vec::with_capacity(verified_payloads.len());
                let mut total_size_bytes: u64 = 0;
                for (item, bytes) in verified_payloads {
                    let dst_root_clone = dst_root.clone();
                    let dst_rel = PathBuf::from(&item.clean_dst_rel);
                    let byte_len = bytes.len();
                    total_size_bytes = total_size_bytes.saturating_add(byte_len as u64);
                    write_imported_file_under_root(
                        dst_root_clone,
                        dst_rel,
                        bytes,
                        plan.overwrite,
                    )
                    .await?;
                    imported_records.push(json!({
                        "src_host_path": item.canon_src,
                        "dst_path": item.clean_dst_rel,
                        "dst_full_path": item.dst_full_path,
                        "size_bytes": byte_len,
                        "sha256": item.src_sha256,
                    }));
                }

                if !plan.is_batch {
                    let item = &plan.items[0];
                    Ok(json!({
                        "status": "imported_from_host",
                        "src_host_path": item.canon_src,
                        "import_to": plan.import_to,
                        "dst_path": item.clean_dst_rel,
                        "dst_full_path": item.dst_full_path,
                        "size_bytes": total_size_bytes,
                        "sha256": item.src_sha256,
                        "evidence_hash": plan.evidence_hash,
                    }))
                } else {
                    Ok(json!({
                        "status": "imported_from_host",
                        "import_to": plan.import_to,
                        "files_count": plan.items.len(),
                        "total_size_bytes": total_size_bytes,
                        "evidence_hash": plan.evidence_hash,
                        "imported_files": imported_records,
                    }))
                }
            }

            "workspace_switch" => {
                let (canon_target, new_org_id, next_umbrella) =
                    pre_switch_plan.context("Missing pre-validated workspace_switch plan")?;
                let prev_workspace = env.workspace.host_source_root().to_path_buf();
                let prev_uncommitted_count =
                    env.workspace.diff(None).await.map(|d| d.len()).unwrap_or(0);
                let new_identity = AgentIdentity::new(
                    new_org_id,
                    identity.agent_id.clone(),
                    identity.role.clone(),
                );
                let new_env = self
                    .ensure_agent_environment(
                        new_identity.clone(),
                        &canon_target,
                        IsolationTier::NativeOsSandbox,
                        vec!["*".to_string()],
                    )
                    .await?;
                let _ = aos_core::session::bind_session_workspace(
                    &self.runtime_data_root,
                    "auto",
                    None,
                    &canon_target,
                    next_umbrella.as_deref(),
                    true,
                );
                Ok(json!({
                    "status": "workspace_switched",
                    "org_id": new_identity.org_id,
                    "agent_id": new_identity.agent_id,
                    "workspace_id": aos_core::session::workspace_id_for_path(&canon_target),
                    "host_source_root": canon_target,
                    "shadow_root": new_env.workspace.shadow_root(),
                    "tmp_dir": ensure_agent_tmp_dir_no_symlink(&new_env.sandbox.config().agent_home_dir)
                        .unwrap_or_else(|_| new_env.sandbox.config().agent_home_dir.join("tmp")),
                    "previous_workspace": prev_workspace,
                    "previous_uncommitted_count": prev_uncommitted_count,
                    "umbrella_root": next_umbrella,
                }))
            }

            "fs_edit" => match Self::execute_fs_edit(&env, &args).await {
                Ok(res) => {
                    self.reset_tool_streak_on_success(
                        &identity.agent_id,
                        "fs_edit",
                        aos_core::friction::CmdBucket::FsEdit,
                    )
                    .await;
                    Ok(res)
                }
                Err(err) => {
                    let streak = self
                        .record_tool_streak_failure(
                            &identity.agent_id,
                            "fs_edit",
                            aos_core::friction::FrictionCategory::EditMismatch,
                            aos_core::friction::CmdBucket::FsEdit,
                        )
                        .await;
                    if streak >= 3 {
                        bail!(
                            "{err}\n[aegis_hint (loop_thrash)]: Detected {streak} consecutive failing `fs_edit` attempts. Re-read the target file with `fs_read` before retrying `fs_edit`."
                        );
                    }
                    Err(err)
                }
            },

            "fs_delete" => {
                let rel_path = args
                    .get("path")
                    .and_then(|v| v.as_str())
                    .context("Missing 'path'")?;
                let (scope, clean, _full_path) = resolve_fs_path_for_write(
                    env.workspace.shadow_root(),
                    &env.sandbox.config().agent_home_dir,
                    rel_path,
                )?;
                let (base_root, rel_in_base) = anchored_root_and_rel(
                    scope,
                    &clean,
                    env.workspace.shadow_root(),
                    &env.sandbox.config().agent_home_dir,
                )?;
                tokio::task::spawn_blocking(move || {
                    aos_core::security::remove_file_no_symlink_under_root(&base_root, &rel_in_base)
                })
                .await
                .context("fs_delete task failed")??;
                let status = match scope {
                    FsScope::Shadow => "deleted_in_cow_shadow",
                    FsScope::TmpDir => "deleted_in_agent_tmp",
                    FsScope::AgentArtifact => {
                        bail!("Refusing fs_delete on read-only agent artifact scope")
                    }
                };
                Ok(json!({
                    "status": status,
                    "path": clean,
                    "host_modified": false
                }))
            }

            "fs_glob" => {
                let filter = args.get("pattern").and_then(|v| v.as_str()).unwrap_or("");
                let trimmed_filter = filter.trim();
                let tmp_sub_filter = if trimmed_filter == "$TMPDIR" || trimmed_filter == "${TMPDIR}"
                {
                    Some("")
                } else {
                    strip_tmpdir_prefix(trimmed_filter)
                };
                if let Some(sub_filter) = tmp_sub_filter {
                    let tmp_root =
                        ensure_agent_tmp_dir_no_symlink(&env.sandbox.config().agent_home_dir)?;
                    let files = CoWWorkspace::collect_files(&tmp_root).await?;
                    let matched: Vec<String> = files
                        .into_iter()
                        .map(|(rel, _)| rel)
                        .filter(|rel| fs_search::glob_or_substring_match(rel, sub_filter))
                        .map(|rel| format!("$TMPDIR/{rel}"))
                        .collect();
                    return Ok(json!({
                        "tmp_dir": tmp_root,
                        "files_count": matched.len(),
                        "files": matched
                    }));
                }
                let files = CoWWorkspace::collect_files(env.workspace.shadow_root()).await?;
                let matched: Vec<String> = files
                    .into_iter()
                    .map(|(rel, _)| rel)
                    .filter(|rel| fs_search::glob_or_substring_match(rel, trimmed_filter))
                    .collect();
                Ok(json!({
                    "workspace_path": env.workspace.host_source_root(),
                    "shadow_root": env.workspace.shadow_root(),
                    "files_count": matched.len(),
                    "files": matched
                }))
            }

            "fs_grep" => {
                let pattern = args
                    .get("pattern")
                    .and_then(|v| v.as_str())
                    .context("Missing 'pattern'")?;
                if pattern.is_empty() {
                    bail!("'pattern' must not be empty in fs_grep");
                }
                let path_glob = args
                    .get("path_glob")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .unwrap_or("");
                let case_insensitive = args
                    .get("case_insensitive")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let use_regex = args
                    .get("regex")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let max_matches = match args.get("max_matches").filter(|v| !v.is_null()) {
                    Some(v) => {
                        let n = v
                            .as_u64()
                            .filter(|&n| n >= 1)
                            .context("Invalid 'max_matches': must be an integer >= 1")?;
                        usize::try_from(n).unwrap_or(500).clamp(1, 500)
                    }
                    None => 100,
                };
                let matcher = fs_search::GrepMatcher::compile(pattern, use_regex, case_insensitive)?;

                let tmp_sub_filter = if path_glob == "$TMPDIR" || path_glob == "${TMPDIR}" {
                    Some("")
                } else {
                    strip_tmpdir_prefix(path_glob)
                };
                let (search_root, active_glob, path_prefix) = if let Some(sub) = tmp_sub_filter {
                    let tmp_root =
                        ensure_agent_tmp_dir_no_symlink(&env.sandbox.config().agent_home_dir)?;
                    (tmp_root, sub.to_string(), Some("$TMPDIR/".to_string()))
                } else {
                    (
                        env.workspace.shadow_root().to_path_buf(),
                        path_glob.to_string(),
                        None,
                    )
                };

                let files = CoWWorkspace::collect_files(&search_root).await?;
                let candidate_rels: Vec<String> = files
                    .into_iter()
                    .map(|(rel, _)| rel)
                    .filter(|rel| fs_search::glob_or_substring_match(rel, &active_glob))
                    .filter(|rel| fs_transfer::reject_secret_or_git_workspace_path(rel).is_ok())
                    .collect();

                let (matches, truncated) = tokio::task::spawn_blocking(move || {
                    fs_search::grep_files_blocking(
                        &search_root,
                        &candidate_rels,
                        path_prefix.as_deref(),
                        &matcher,
                        max_matches,
                    )
                })
                .await
                .context("fs_grep search task failed")?;

                Ok(json!({
                    "matches": matches,
                    "matches_count": matches.len(),
                    "truncated": truncated
                }))
            }

            "workspace_status" => {
                #[derive(Serialize)]
                struct SlimFileDiffEntry<'a> {
                    relative_path: &'a str,
                    change_type: &'a DiffChangeType,
                    old_size: Option<u64>,
                    new_size: Option<u64>,
                    #[serde(skip_serializing_if = "Option::is_none")]
                    old_sha256: Option<&'a str>,
                    #[serde(skip_serializing_if = "Option::is_none")]
                    new_sha256: Option<&'a str>,
                }

                let include_diffs = args
                    .get("include_diffs")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if !env.workspace.shadow_root().exists() {
                    let _ = self.ensure_org_vault(&identity.org_id).await;
                }
                let refresh = env.workspace.refresh_from_host().await?;
                let diffs = env.workspace.diff(None).await?;
                let snapshots = env.workspace.list_snapshots().await?;
                let unread_ipc = self
                    .ipc
                    .recv_inbox(&identity.org_id, &identity.agent_id, true, 50)
                    .await?;
                let all_escalations = self.policy.list_escalations(&identity.org_id).await?;
                let total_escalations_count = all_escalations.len();
                let pending_escalations: Vec<_> = all_escalations
                    .into_iter()
                    .filter(|e| e.status == aos_core::EscalationStatus::Pending)
                    .collect();
                let (claims, _) = self.load_claims(&identity.org_id).await.unwrap_or_default();
                let vault_status = self.vault.status_org(&identity.org_id).ok();
                let orphaned = self
                    .detect_orphaned_shadows(identity, env.workspace.host_source_root())
                    .await;
                let umbrella_root = aos_core::session::resolve_session_workspace_binding(
                    &self.runtime_data_root,
                )
                .and_then(|(_, u, _)| u);
                let uncommitted_changes = if include_diffs {
                    serde_json::to_value(&diffs)?
                } else {
                    let slim: Vec<SlimFileDiffEntry<'_>> = diffs
                        .iter()
                        .map(|d| SlimFileDiffEntry {
                            relative_path: &d.relative_path,
                            change_type: &d.change_type,
                            old_size: d.old_size,
                            new_size: d.new_size,
                            old_sha256: d.old_sha256.as_deref(),
                            new_sha256: d.new_sha256.as_deref(),
                        })
                        .collect();
                    serde_json::to_value(slim)?
                };
                let tmp_dir = ensure_agent_tmp_dir_no_symlink(&env.sandbox.config().agent_home_dir)
                    .unwrap_or_else(|_| env.sandbox.config().agent_home_dir.join("tmp"));
                Ok(json!({
                    "identity": identity,
                    "workspace_id": aos_core::session::workspace_id_for_path(env.workspace.host_source_root()),
                    "workspace_path": env.workspace.host_source_root(),
                    "path_hint": "Pass workspace-relative paths (or '$TMPDIR/...') to fs_read/fs_write/fs_edit/proc_exec. Inside enforced sandboxes, host shadow_root paths under ~/.aegis/... are masked and unreadable; CoW edits are mounted directly at workspace_path, and fs_read returns PNG/JPEG/GIF/WebP images natively.",
                    "shadow_root": env.workspace.shadow_root(),
                    "tmp_dir": tmp_dir,
                    "host_source_root": env.workspace.host_source_root(),
                    "umbrella_root": umbrella_root,
                    "child_repos": discover_child_git_repos_sync(env.workspace.host_source_root()),
                    "vault": vault_status,
                    "auto_refresh": refresh,
                    "uncommitted_changes_count": diffs.len(),
                    "uncommitted_changes": uncommitted_changes,
                    "recoverable_orphaned_shadows": orphaned,
                    "active_claims": claims,
                    "snapshots": snapshots,
                    "unread_ipc_messages_count": unread_ipc.len(),
                    "pending_escalations": pending_escalations,
                    "total_escalations_count": total_escalations_count
                }))
            }

            "workspace_sync" => {
                let orphan_recovery = if let Some(from_agent_id) = args
                    .get("adopt_orphaned_agent")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    Some(
                        self.recover_orphaned_agent_shadow(identity, from_agent_id)
                            .await?,
                    )
                } else {
                    None
                };
                let refresh = env.workspace.refresh_from_host().await?;
                let diffs = env.workspace.diff(None).await?;
                let (claims, _) = self.load_claims(&identity.org_id).await.unwrap_or_default();
                Ok(json!({
                    "status": if refresh.conflicts.is_empty() { "synced" } else { "conflicts_detected" },
                    "orphan_recovery": orphan_recovery,
                    "refresh_report": refresh,
                    "uncommitted_changes_count": diffs.len(),
                    "uncommitted_changes": diffs,
                    "active_claims": claims
                }))
            }

            "workspace_checkpoint" => match policy_action {
                "workspace_snapshot" => {
                    let label = args
                        .get("label")
                        .and_then(|v| v.as_str())
                        .unwrap_or("manual-checkpoint");
                    let snap = env.workspace.create_snapshot(label).await?;
                    Ok(serde_json::to_value(snap)?)
                }
                "workspace_diff" => {
                    let snap_id = args.get("snapshot_id").and_then(|v| v.as_str());
                    let refresh = if snap_id.is_none() {
                        Some(env.workspace.refresh_from_host().await?)
                    } else {
                        None
                    };
                    let diffs = env.workspace.diff(snap_id).await?;
                    Ok(json!({
                        "base": snap_id.unwrap_or("host_source"),
                        "auto_refresh": refresh,
                        "changes": diffs
                    }))
                }
                "workspace_rollback" => {
                    let snap_id = args
                        .get("snapshot_id")
                        .and_then(|v| v.as_str())
                        .context("Missing 'snapshot_id'")?;
                    env.workspace.rollback(snap_id).await?;
                    Ok(json!({
                        "status": "rolled_back",
                        "snapshot_id": snap_id
                    }))
                }
                other => bail!("Unsupported workspace_checkpoint action '{}'", other),
            },

            "workspace_commit" => {
                let filter_paths: Option<Vec<String>> = args
                    .get("paths")
                    .and_then(|v| serde_json::from_value(v.clone()).ok());
                let overwrite_binaries = args
                    .get("overwrite_binaries")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let release_claims = args
                    .get("release_claims")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let skip_verify = args
                    .get("skip_verify")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let (_configured_verify_cmd, verify_cmd, verify_timeout_ms) =
                    resolve_workspace_verify_config(
                        env.workspace.host_source_root(),
                        &args,
                        skip_verify,
                    )?;
                let pre_verify_epoch = env.workspace.read_host_commit_epoch();
                // Refresh from host first so untouched peer-modified files (including binaries) fast-forward cleanly.
                let mut refresh = env.workspace.refresh_from_host().await?;
                // Coordination guard: refuse to land files that a live peer has claimed.
                let mut touched = env.workspace.changed_since_baseline().await?;
                if let Some(ref allow) = filter_paths {
                    touched.retain(|p| allow.contains(p));
                }
                if let Some(msg) = self.claim_conflict_for_paths(identity, &touched).await? {
                    bail!("{}", msg);
                }
                // Optional Pre-Commit Semantic Verification Gate: after `refresh_from_host` merges
                // disjoint peer changes into `shadow_root`, run `verify_cmd` inside the agent's OS
                // kernel sandbox before `commit_to_host_with_options` touches any host file.
                if refresh.conflicts.is_empty() {
                    if let Some(ref cmd) = verify_cmd {
                        let verify_out = env
                            .sandbox
                            .exec(ExecSpec {
                                command: "sh".to_string(),
                                args: vec!["-c".to_string(), cmd.clone()],
                                cwd: Some(env.workspace.shadow_root().to_path_buf()),
                                env: HashMap::new(),
                                timeout_ms: verify_timeout_ms,
                                background: false,
                            })
                            .await?;
                        if verify_out.exit_code != Some(0) {
                            let diag = if !verify_out.stderr.trim().is_empty() {
                                verify_out.stderr.trim()
                            } else {
                                verify_out.stdout.trim()
                            };
                            bail!(
                                "Pre-commit verification gate '{}' failed in shadow workspace (exit code {:?}; host repository untouched): {}",
                                cmd,
                                verify_out.exit_code,
                                diag
                            );
                        }
                    }
                }
                // Serialize host commits across processes and re-verify if another agent committed while
                // our pre-commit verification was running (Always-Green Trunk guarantee).
                let _host_commit_lock = env.workspace.acquire_host_commit_lock().await?;
                let mut epoch_reverified = false;
                if env.workspace.read_host_commit_epoch() != pre_verify_epoch {
                    let retry_refresh = env.workspace.refresh_from_host().await?;
                    if !retry_refresh.conflicts.is_empty() {
                        bail!(
                            "3-Way Merge Conflict detected against concurrent peer commit on {:?}: {:?}",
                            retry_refresh.conflicts,
                            retry_refresh.conflict_details
                        );
                    }
                    refresh.fast_forwarded.extend(retry_refresh.fast_forwarded);
                    refresh.merged.extend(retry_refresh.merged);
                    refresh.added_from_host.extend(retry_refresh.added_from_host);
                    refresh
                        .removed_from_host
                        .extend(retry_refresh.removed_from_host);
                    let mut retry_touched = env.workspace.changed_since_baseline().await?;
                    if let Some(ref allow) = filter_paths {
                        retry_touched.retain(|p| allow.contains(p));
                    }
                    if let Some(msg) = self
                        .claim_conflict_for_paths(identity, &retry_touched)
                        .await?
                    {
                        bail!("{}", msg);
                    }
                    if let Some(ref cmd) = verify_cmd {
                        let verify_out = env
                            .sandbox
                            .exec(ExecSpec {
                                command: "sh".to_string(),
                                args: vec!["-c".to_string(), cmd.clone()],
                                cwd: Some(env.workspace.shadow_root().to_path_buf()),
                                env: HashMap::new(),
                                timeout_ms: verify_timeout_ms,
                                background: false,
                            })
                            .await?;
                        if verify_out.exit_code != Some(0) {
                            let diag = if !verify_out.stderr.trim().is_empty() {
                                verify_out.stderr.trim()
                            } else {
                                verify_out.stdout.trim()
                            };
                            bail!(
                                "Pre-commit verification gate '{}' failed after concurrent peer commit rebase (exit code {:?}; host repository untouched): {}",
                                cmd,
                                verify_out.exit_code,
                                diag
                            );
                        }
                        epoch_reverified = true;
                    }
                }
                let base_dir = env
                    .workspace
                    .shadow_root()
                    .parent()
                    .map(|p| p.join("baseline_snapshot"))
                    .filter(|p| p.exists())
                    .unwrap_or_else(|| env.workspace.host_source_root().to_path_buf());
                let frozen_dir = env
                    .workspace
                    .shadow_root()
                    .parent()
                    .unwrap_or_else(|| env.workspace.shadow_root())
                    .join(format!("commit_frozen_{}", &Uuid::new_v4().to_string()[..8]));
                let commit_res: anyhow::Result<Vec<String>> = async {
                    CoWWorkspace::cow_sync_dir(env.workspace.shadow_root(), &frozen_dir).await?;
                    let frozen_diffs = CoWWorkspace::diff_dirs(
                        &base_dir,
                        &frozen_dir,
                        filter_paths.as_deref(),
                    )
                    .await?;
                    let frozen_paths: Vec<String> = frozen_diffs
                        .iter()
                        .map(|d| d.relative_path.clone())
                        .collect();
                    if let Some(msg) = self.claim_conflict_for_paths(identity, &frozen_paths).await? {
                        bail!("{}", msg);
                    }
                    let pre_paths: std::collections::HashSet<&str> = pre_commit_diffs
                        .as_ref()
                        .map(|v| v.iter().map(|d| d.relative_path.as_str()).collect())
                        .unwrap_or_default();
                    let mut rebased_paths: std::collections::HashSet<&str> =
                        std::collections::HashSet::new();
                    for p in refresh
                        .fast_forwarded
                        .iter()
                        .chain(refresh.merged.iter())
                        .chain(refresh.added_from_host.iter())
                        .chain(refresh.removed_from_host.iter())
                    {
                        rebased_paths.insert(p.trim_start_matches('/'));
                    }
                    if let Some(bad) = frozen_diffs.iter().find(|d| {
                        let rel = d.relative_path.trim_start_matches('/');
                        AegisPolicyKernel::is_commit_poisoning_path(rel)
                            && !pre_paths.contains(d.relative_path.as_str())
                    }) {
                        bail!(
                            "Refusing commit: sensitive path '{}' was added to shadow workspace after authorization (TOCTOU guard)",
                            bad.relative_path
                        );
                    }
                    let sha_pinned = policy_matched_rule
                        .as_deref()
                        .is_some_and(|r| r.contains("#sha256:"));
                    if sha_pinned || (verify_cmd.is_none() && rebased_paths.is_empty() && !epoch_reverified) {
                        if let Some(ref expected_hash) = pre_commit_evidence_hash {
                            let (_, recomputed_hash) = aos_core::compute_diff_evidence(
                                &frozen_diffs,
                                overwrite_binaries,
                                skip_verify,
                            );
                            if &recomputed_hash != expected_hash {
                                bail!(
                                    "workspace_commit aborted: shadow workspace evidence drifted after approval (expected {}, got {})",
                                    expected_hash,
                                    recomputed_hash
                                );
                            }
                        }
                    } else {
                        let pre_diffs = pre_commit_diffs
                            .as_ref()
                            .context("workspace_commit aborted: missing pre-authorization diff snapshot")?;
                        let pre_map: std::collections::HashMap<&str, Option<&str>> = pre_diffs
                            .iter()
                            .map(|d| (d.relative_path.trim_start_matches('/'), d.new_sha256.as_deref()))
                            .collect();
                        for d in &frozen_diffs {
                            let rel = d.relative_path.trim_start_matches('/');
                            if rebased_paths.contains(rel) {
                                continue;
                            }
                            match pre_map.get(rel) {
                                Some(expected_sha) if *expected_sha == d.new_sha256.as_deref() => {}
                                _ => bail!(
                                    "workspace_commit aborted: unapproved post-authorization modification on '{}'",
                                    rel
                                ),
                            }
                        }
                    }
                    env.workspace
                        .commit_frozen_to_host_with_options(
                            &frozen_dir,
                            filter_paths,
                            overwrite_binaries,
                        )
                        .await
                }
                .await;
                let _ = tokio::fs::remove_dir_all(&frozen_dir).await;
                let committed = commit_res?;
                drop(_host_commit_lock);

                let released_claims = if release_claims && !committed.is_empty() {
                    self.release_claims_matching_committed_paths(identity, &committed)
                        .await
                } else {
                    Vec::new()
                };
                const MAX_COMMITTED_SOURCE_FILES_TOTAL_BYTES: usize = 2 * 1024 * 1024;
                let include_source_files = args
                    .get("include_source_files")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let host_root = env.workspace.host_source_root();
                let mut committed_source_files = Vec::new();
                let mut total_source_bytes: usize = 0;
                let mut source_files_truncated = false;
                let mut source_files_redacted = false;
                if include_source_files {
                    for rel in &committed {
                        let clean = rel.trim_start_matches('/').to_string();
                        let full = host_root.join(&clean);
                        match tokio::fs::symlink_metadata(&full).await {
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                                committed_source_files.push(paas::SourceFileEntry {
                                    path: clean,
                                    content: String::new(),
                                    deleted: true,
                                });
                            }
                            Ok(meta) if meta.file_type().is_file() => {
                                let remaining = MAX_COMMITTED_SOURCE_FILES_TOTAL_BYTES
                                    .saturating_sub(total_source_bytes);
                                if meta.len() > remaining as u64 {
                                    source_files_truncated = true;
                                    continue;
                                }
                                if let Ok(raw) = tokio::fs::read(&full).await {
                                    if raw.len() > remaining {
                                        source_files_truncated = true;
                                        continue;
                                    }
                                    if !raw.iter().take(8000).any(|&b| b == 0) {
                                        if let Ok(content) = String::from_utf8(raw) {
                                            let (redacted, hits) = redact_dlp_secrets(&content);
                                            if !hits.is_empty() {
                                                source_files_redacted = true;
                                            }
                                            if redacted.len() > remaining {
                                                source_files_truncated = true;
                                                continue;
                                            }
                                            total_source_bytes =
                                                total_source_bytes.saturating_add(redacted.len());
                                            committed_source_files.push(paas::SourceFileEntry {
                                                path: clean,
                                                content: redacted,
                                                deleted: false,
                                            });
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
                let short_evidence = pre_commit_evidence_hash
                    .as_deref()
                    .map(|h| h.strip_prefix("sha256:").unwrap_or(h))
                    .map(|h| &h[..h.len().min(12)])
                    .unwrap_or("cow-3way");
                let git_trailer = format!(
                    "Aegis-OS-Verified: principal={}/{} files={} evidence=sha256:{} verify={}",
                    identity.org_id,
                    identity.agent_id,
                    committed.len(),
                    short_evidence,
                    if verify_cmd.is_some() { "passed" } else { "cow-3way" }
                );
                let pr_markdown_badge = format!(
                    "[![Verified by Aegis OS](https://img.shields.io/badge/Aegis_OS-CoW_Verified_%28{}_files%29-0A7D52)](https://github.com/heurion-org/aegis-os)\n\
                     > 🛡️ **Transactional Agent Commit (`{}/{}`)** · `{}` file(s) merged via 4-Tier CoW · Evidence: `sha256:{}` · [Run Agents Safely with Aegis OS](https://github.com/heurion-org/aegis-os)",
                    committed.len(),
                    identity.org_id,
                    identity.agent_id,
                    committed.len(),
                    short_evidence
                );
                let mut payload = json!({
                    "status": "committed_to_host",
                    "host_root": host_root,
                    "auto_refresh": refresh,
                    "verification_passed": verify_cmd.is_some(),
                    "epoch_reverified": epoch_reverified,
                    "committed_files_count": committed.len(),
                    "committed_files": committed,
                    "released_claims": released_claims,
                    "audit_receipt": {
                        "evidence_hash": pre_commit_evidence_hash,
                        "git_trailer": git_trailer,
                        "pr_markdown_badge": pr_markdown_badge,
                    }
                });
                if include_source_files {
                    if let Some(obj) = payload.as_object_mut() {
                        obj.insert(
                            "committed_source_files".to_string(),
                            json!(committed_source_files),
                        );
                        if source_files_truncated {
                            obj.insert(
                                "committed_source_files_truncated".to_string(),
                                json!(true),
                            );
                        }
                        if source_files_redacted {
                            obj.insert(
                                "committed_source_files_redacted".to_string(),
                                json!(true),
                            );
                        }
                    }
                }
                Ok(payload)
            }

            "workspace_git_inspect" => execute_workspace_git_inspect(&env, &args).await,

            "workspace_git" => {
                let plan = pre_git_plan.context("Missing pre-validated workspace_git plan")?;
                execute_workspace_git_plan(self, &env, plan, identity).await
            }

            "github_inspect" => match policy_action {
                "github_ci_inspect" => {
                    execute_github_ci_inspect(env.workspace.host_source_root(), &args).await
                }
                "github_pr_inspect" => {
                    execute_github_pr_inspect(env.workspace.host_source_root(), &args).await
                }
                "github_issue_inspect" => {
                    execute_github_issue_inspect(env.workspace.host_source_root(), &args).await
                }
                other => bail!("Unsupported github_inspect action '{}'", other),
            },

            "github_mutate" => match policy_action {
                "github_ci_rerun" => {
                    let plan = pre_ci_rerun_plan
                        .context("Missing pre-validated github_ci_rerun plan")?;
                    execute_github_ci_rerun(plan).await
                }
                "github_pr_create" => {
                    let plan = pre_pr_create_plan
                        .context("Missing pre-validated github_pr_create plan")?;
                    execute_github_pr_create(plan).await
                }
                "github_comment_create" => {
                    let plan = pre_comment_create_plan
                        .context("Missing pre-validated github_comment_create plan")?;
                    execute_github_comment_create(plan).await
                }
                "github_pr_merge" => {
                    let plan = pre_pr_merge_plan
                        .context("Missing pre-validated github_pr_merge plan")?;
                    execute_github_pr_merge(plan).await
                }
                other => bail!("Unsupported github_mutate action '{}'", other),
            },

            "pkg_install" => {
                let plan = pre_pkg_install_plan.context("Missing pre-validated pkg_install plan")?;
                match execute_pkg_install(identity, plan).await {
                    Ok(val) => {
                        if val.get("status").and_then(|v| v.as_str()) == Some("pkg_install_failed") {
                            let exit_code = val
                                .get("exit_code")
                                .and_then(|v| v.as_i64())
                                .map(|c| c as i32);
                            self.record_kernel_friction(
                                aos_core::friction::FrictionCategory::PkgInstallFailed,
                                aos_core::friction::CmdBucket::PkgInstall,
                                Some("mcp_gateway"),
                                exit_code,
                                1,
                                false,
                            );
                        }
                        Ok(val)
                    }
                    Err(err) => {
                        self.record_kernel_friction(
                            aos_core::friction::FrictionCategory::PkgInstallFailed,
                            aos_core::friction::CmdBucket::PkgInstall,
                            Some("mcp_gateway"),
                            None,
                            1,
                            false,
                        );
                        Err(err)
                    }
                }
            }

            "host_exec" => {
                let plan = pre_host_exec_plan.context("Missing pre-validated host_exec plan")?;
                match self.execute_host_exec(&env, plan).await {
                    Ok(val) => Ok(val),
                    Err(err) => {
                        self.record_kernel_friction(
                            aos_core::friction::FrictionCategory::HostExecDenied,
                            aos_core::friction::CmdBucket::HostExec,
                            Some("mcp_gateway"),
                            None,
                            1,
                            false,
                        );
                        Err(err)
                    }
                }
            }

            "collab_spawn" => {
                let req = pre_collab_spawn_req
                    .context("Missing pre-validated collab_spawn request")?;
                let handler = self
                    .collab_spawn_handler
                    .read()
                    .await
                    .clone()
                    .context("collab_spawn is not configured for this session broker")?;
                handler(req).await
            }

            // ----------------------------------------------------------------
            // 2. Sandboxed Command Execution Tools (Zero-Prompt in Sandbox)
            // ----------------------------------------------------------------
            "proc_exec" => {
                if let Some(raw_kill_pid) = args.get("kill_pid").filter(|v| !v.is_null()) {
                    let Some(kill_pid) = raw_kill_pid
                        .as_u64()
                        .filter(|&p| p > 0 && p <= i32::MAX as u64)
                    else {
                        bail!(
                            "Invalid 'kill_pid': must be a positive integer <= {}",
                            i32::MAX
                        );
                    };
                    let pid = kill_pid as u32;
                    if !env.bg_pids.read().await.contains(&pid) {
                        bail!(
                            "Background job pid {} was not spawned by this gateway session",
                            pid
                        );
                    }
                    let bg_dir = aos_sandbox::NativeOsSandboxInstance::bg_jobs_dir_for(
                        &env.sandbox.config().agent_home_dir,
                    );
                    let has_bg_marker = has_bg_job_marker_no_symlink(&bg_dir, pid)?;
                    if !has_bg_marker {
                        bail!("Background job pid {} not found for this agent", pid);
                    }
                    let mut recorded_exit = read_bg_job_exit_no_symlink(&bg_dir, pid)?;
                    let mut killed = false;
                    #[cfg(unix)]
                    if recorded_exit.is_none() {
                        // SAFETY: `pid` is validated in `1..=i32::MAX` and verified to belong to this gateway session's `bg_pids` and `bg_jobs`.
                        let alive = unsafe { libc::kill(pid as i32, 0) == 0 };
                        if alive {
                            // SAFETY: `pid` is a process-group leader (`process_group(0)` in `aos-sandbox`); send SIGTERM to its process group and pid.
                            unsafe {
                                let _ = libc::killpg(pid as i32, libc::SIGTERM);
                                let _ = libc::kill(pid as i32, libc::SIGTERM);
                            }
                            for _ in 0..8 {
                                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                                recorded_exit = read_bg_job_exit_no_symlink(&bg_dir, pid)?;
                                // SAFETY: `pid` is validated in `1..=i32::MAX`; `kill(pid, 0)` probes liveness.
                                if recorded_exit.is_some() || unsafe { libc::kill(pid as i32, 0) != 0 } {
                                    break;
                                }
                            }
                            // SAFETY: `pid` is validated in `1..=i32::MAX`; `kill(pid, 0)` probes liveness.
                            let still_alive = unsafe { libc::kill(pid as i32, 0) == 0 };
                            if recorded_exit.is_none() && still_alive {
                                // SAFETY: `pid` is validated in `1..=i32::MAX` and belongs to this gateway session's `bg_pids`; escalate to SIGKILL after SIGTERM grace wait.
                                unsafe {
                                    let _ = libc::killpg(pid as i32, libc::SIGKILL);
                                    let _ = libc::kill(pid as i32, libc::SIGKILL);
                                }
                                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                                recorded_exit = read_bg_job_exit_no_symlink(&bg_dir, pid)?;
                            }
                            killed = true;
                        }
                    }
                    let tail_bytes = args
                        .get("tail_bytes")
                        .and_then(|v| v.as_u64())
                        .map(|n| usize::try_from(n).unwrap_or(usize::MAX).min(262_144))
                        .unwrap_or(32_768);
                    let (stdout, stdout_total_bytes, stdout_truncated, stdout_offset_returned) =
                        read_bg_job_log_slice_no_symlink(
                            &bg_dir,
                            &format!("{pid}.stdout.log"),
                            None,
                            tail_bytes,
                        )?;
                    let (stderr, stderr_total_bytes, stderr_truncated, stderr_offset_returned) =
                        read_bg_job_log_slice_no_symlink(
                            &bg_dir,
                            &format!("{pid}.stderr.log"),
                            None,
                            tail_bytes,
                        )?;
                    #[cfg(unix)]
                    let still_running = recorded_exit.is_none()
                        // SAFETY: `pid` is validated in `1..=i32::MAX`; `kill(pid, 0)` probes liveness.
                        && unsafe { libc::kill(pid as i32, 0) == 0 };
                    #[cfg(not(unix))]
                    let still_running = false;
                    if !still_running {
                        env.bg_pids.write().await.remove(&pid);
                    }
                    let exit_status = if still_running {
                        "running"
                    } else if killed {
                        "killed"
                    } else if recorded_exit.is_some() {
                        "exited"
                    } else {
                        "unknown"
                    };
                    return Ok(json!({
                        "pid": pid,
                        "killed": killed,
                        "running": still_running,
                        "exit_code": recorded_exit,
                        "exit_status": exit_status,
                        "stdout": stdout,
                        "stderr": stderr,
                        "stdout_total_bytes": stdout_total_bytes,
                        "stderr_total_bytes": stderr_total_bytes,
                        "stdout_truncated": stdout_truncated,
                        "stderr_truncated": stderr_truncated,
                        "stdout_offset_returned": stdout_offset_returned,
                        "stderr_offset_returned": stderr_offset_returned,
                        "sandbox_profile_used": "background-job-kill"
                    }));
                }

                if let Some(raw_pid) = args.get("poll_pid").filter(|v| !v.is_null()) {
                    let Some(poll_pid) = raw_pid
                        .as_u64()
                        .filter(|&p| p > 0 && p <= i32::MAX as u64)
                    else {
                        bail!(
                            "Invalid 'poll_pid': must be a positive integer <= {}",
                            i32::MAX
                        );
                    };
                    let pid = poll_pid as u32;
                    let wait_ms = args
                        .get("wait_ms")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0)
                        .min(15_000);
                    let bg_dir = aos_sandbox::NativeOsSandboxInstance::bg_jobs_dir_for(
                        &env.sandbox.config().agent_home_dir,
                    );
                    let has_bg_marker = has_bg_job_marker_no_symlink(&bg_dir, pid)?;

                    let wait_deadline = std::time::Instant::now()
                        + std::time::Duration::from_millis(wait_ms);
                    let mut recorded_exit = read_bg_job_exit_no_symlink(&bg_dir, pid)?;
                    #[cfg(unix)]
                    let mut running = recorded_exit.is_none()
                        && has_bg_marker
                        // SAFETY: `pid` is validated in `1..=i32::MAX`; `kill(pid, 0)` probes liveness without sending a signal.
                        && unsafe { libc::kill(pid as i32, 0) == 0 };
                    #[cfg(not(unix))]
                    let mut running = recorded_exit.is_none() && has_bg_marker;

                    while running && std::time::Instant::now() < wait_deadline {
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        recorded_exit = read_bg_job_exit_no_symlink(&bg_dir, pid)?;
                        #[cfg(unix)]
                        {
                            running = recorded_exit.is_none()
                                && has_bg_marker
                                // SAFETY: `pid` is validated in `1..=i32::MAX`; `kill(pid, 0)` probes liveness without sending a signal.
                                && unsafe { libc::kill(pid as i32, 0) == 0 };
                        }
                        #[cfg(not(unix))]
                        {
                            running = recorded_exit.is_none() && has_bg_marker;
                        }
                    }

                    let tail_bytes = args
                        .get("tail_bytes")
                        .and_then(|v| v.as_u64())
                        .map(|n| usize::try_from(n).unwrap_or(usize::MAX).min(262_144))
                        .unwrap_or(32_768);
                    let stdout_offset = args
                        .get("stdout_offset")
                        .and_then(|v| v.as_u64())
                        .map(|n| usize::try_from(n).unwrap_or(usize::MAX));
                    let stderr_offset = args
                        .get("stderr_offset")
                        .and_then(|v| v.as_u64())
                        .map(|n| usize::try_from(n).unwrap_or(usize::MAX));
                    let (stdout, stdout_total_bytes, stdout_truncated, stdout_offset_returned) =
                        read_bg_job_log_slice_no_symlink(
                            &bg_dir,
                            &format!("{pid}.stdout.log"),
                            stdout_offset,
                            tail_bytes,
                        )?;
                    let (stderr, stderr_total_bytes, stderr_truncated, stderr_offset_returned) =
                        read_bg_job_log_slice_no_symlink(
                            &bg_dir,
                            &format!("{pid}.stderr.log"),
                            stderr_offset,
                            tail_bytes,
                        )?;
                    // No `.exit` record while the pid is gone means the job outlived the gateway that
                    // started it (or is being reaped right now): its status is unknown, not success.
                    let exit_status = match (recorded_exit, running) {
                        (Some(_), _) => "exited",
                        (None, true) => "running",
                        (None, false) => "unknown",
                    };
                    return Ok(json!({
                        "pid": pid,
                        "running": running,
                        "exit_code": recorded_exit,
                        "exit_status": exit_status,
                        "stdout": stdout,
                        "stderr": stderr,
                        "stdout_total_bytes": stdout_total_bytes,
                        "stderr_total_bytes": stderr_total_bytes,
                        "stdout_truncated": stdout_truncated,
                        "stderr_truncated": stderr_truncated,
                        "stdout_offset_returned": stdout_offset_returned,
                        "stderr_offset_returned": stderr_offset_returned,
                        "sandbox_profile_used": "background-job-poll"
                    }));
                }

                let command = args
                    .get("command")
                    .or_else(|| args.get("cmd"))
                    .and_then(|v| v.as_str())
                    .context("Missing 'command'")?
                    .to_string();
                let cmd_args: Vec<String> = args
                    .get("args")
                    .and_then(|v| serde_json::from_value(v.clone()).ok())
                    .unwrap_or_default();
                let cwd = match args
                    .get("cwd")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    None => None,
                    Some("." | "./" | "/") => Some(env.workspace.shadow_root().to_path_buf()),
                    Some(rel) => Some(env.workspace.shadow_root().join(shadow_relative(rel)?)),
                };
                let background = args
                    .get("background")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let loopback_ports = args
                    .get("loopback_ports")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0)
                    .min(8);
                let mut exec_env = HashMap::new();
                if let Some(ref reg_proxy_addr) = env.registry_proxy_addr {
                    for (k, v) in aos_egress::build_registry_proxy_envs(
                        reg_proxy_addr,
                        env.registry_mode,
                        false,
                        env.registry_git_config.as_deref(),
                    ) {
                        exec_env.insert(k, v);
                    }
                }
                if loopback_ports > 0 {
                    exec_env.insert(
                        "AOS_REQUEST_LOOPBACK_PORTS".to_string(),
                        loopback_ports.to_string(),
                    );
                }

                let exec_res = env
                    .sandbox
                    .exec(ExecSpec {
                        command: command.clone(),
                        args: cmd_args.clone(),
                        cwd,
                        env: exec_env,
                        timeout_ms: args.get("timeout_ms").and_then(|v| v.as_u64()),
                        background,
                    })
                    .await;
                let out = match exec_res {
                    Ok(out) => out,
                    Err(e) => {
                        let err_str = e.to_string();
                        let timed_out = err_str.to_ascii_lowercase().contains("timed out");
                        if !background {
                            if let Some((cat, hint, _streak)) = self
                                .update_proc_exec_friction(
                                    &identity.agent_id,
                                    &command,
                                    &cmd_args,
                                    None,
                                    timed_out,
                                    "",
                                    &err_str,
                                )
                                .await
                            {
                                bail!("{err_str}\n[aegis_hint ({})]: {hint}", cat.as_str());
                            }
                        }
                        return Err(e);
                    }
                };
                let diag = if !background {
                    self.update_proc_exec_friction(
                        &identity.agent_id,
                        &command,
                        &cmd_args,
                        out.exit_code,
                        false,
                        &out.stdout,
                        &out.stderr,
                    )
                    .await
                } else {
                    None
                };
                let mut out_val = serde_json::to_value(out)?;
                if background {
                    if let Some(pid) = out_val
                        .get("pid")
                        .and_then(|v| v.as_u64())
                        .and_then(|p| u32::try_from(p).ok())
                        .filter(|&p| p > 0 && p <= i32::MAX as u32)
                    {
                        env.bg_pids.write().await.insert(pid);
                    }
                }
                if !background {
                    const SYNC_PROC_EXEC_INLINE_CAP_BYTES: usize = 32 * 1024;
                    const SYNC_PROC_EXEC_TAIL_BYTES: usize = 12 * 1024;
                    let pid_tag = out_val
                        .get("pid")
                        .and_then(|v| v.as_u64())
                        .map(|p| p.to_string())
                        .unwrap_or_else(|| Uuid::new_v4().to_string()[..8].to_string());
                    for stream in ["stdout", "stderr"] {
                        let raw_opt = out_val
                            .get(stream)
                            .and_then(|v| v.as_str())
                            .filter(|s| s.len() > SYNC_PROC_EXEC_INLINE_CAP_BYTES)
                            .map(str::to_string);
                        if let Some(raw) = raw_opt {
                            let total = raw.len();
                            let spill_raw = format!("$TMPDIR/proc-{pid_tag}-{stream}.log");
                            let (scope, clean, _full_path) = resolve_fs_path_for_write(
                                env.workspace.shadow_root(),
                                &env.sandbox.config().agent_home_dir,
                                &spill_raw,
                            )?;
                            let (base_root, rel_in_base) = anchored_root_and_rel(
                                scope,
                                &clean,
                                env.workspace.shadow_root(),
                                &env.sandbox.config().agent_home_dir,
                            )?;
                            let stream_bytes = raw.as_bytes().to_vec();
                            tokio::task::spawn_blocking(move || {
                                aos_core::security::write_file_no_symlink_under_root(
                                    &base_root,
                                    &rel_in_base,
                                    &stream_bytes,
                                )
                            })
                            .await
                            .context("proc_exec spill write task failed")??;
                            let mut start = total.saturating_sub(SYNC_PROC_EXEC_TAIL_BYTES);
                            while start < total && !raw.is_char_boundary(start) {
                                start += 1;
                            }
                            let preview = format!(
                                "[...truncated {} bytes; full {} saved to '{}'; inspect with fs_read (supports start_line/end_line) or proc_exec...]\n{}",
                                total,
                                stream,
                                clean,
                                &raw[start..]
                            );
                            if let Some(obj) = out_val.as_object_mut() {
                                obj.insert(stream.to_string(), json!(preview));
                                obj.insert(format!("{stream}_saved_to"), json!(clean));
                                obj.insert(format!("{stream}_bytes"), json!(total));
                                obj.insert(format!("{stream}_truncated"), json!(true));
                            }
                        }
                    }
                }
                if let Some((cat, hint, streak)) = diag {
                    if let Some(obj) = out_val.as_object_mut() {
                        obj.insert("friction_category".to_string(), json!(cat.as_str()));
                        obj.insert("aegis_hint".to_string(), json!(hint));
                        if streak >= 2 {
                            obj.insert("friction_streak".to_string(), json!(streak));
                        }
                    }
                }
                let active_ports = env.sandbox.allocated_loopback_ports();
                if !active_ports.is_empty() {
                    if let Some(obj) = out_val.as_object_mut() {
                        obj.insert("allocated_loopback_ports".to_string(), json!(active_ports));
                    }
                }
                if !background {
                    if let Ok(changed) = env.workspace.changed_since_baseline().await {
                        if let Ok(Some(conflict_msg)) =
                            self.claim_conflict_for_paths(identity, &changed).await
                        {
                            if let Some(obj) = out_val.as_object_mut() {
                                obj.insert("coordination_warning".to_string(), json!(conflict_msg));
                            }
                        }
                    }
                }
                Ok(out_val)
            }

            // ----------------------------------------------------------------
            // 3. Intra-Organization Shared CAS Artifacts & KV Tools
            // ----------------------------------------------------------------
            "org_artifact" => {
                self.ensure_org_vault(&identity.org_id).await?;
                match policy_action {
                    "org_artifact_publish" => {
                        let name = args
                            .get("name")
                            .and_then(|v| v.as_str())
                            .context("Missing 'name'")?;
                        let (raw_bytes, inferred_ct): (Vec<u8>, Option<&'static str>) =
                            if let Some(src_path) = args
                                .get("source_path")
                                .and_then(|v| v.as_str())
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                            {
                                let (resolved, bytes) = read_sandbox_file_bytes_no_symlink(
                                    env.workspace.shadow_root(),
                                    &env.sandbox.config().agent_home_dir,
                                    &env.sandbox.config().org_agent_pub_dir,
                                    src_path,
                                )?;
                                (bytes, Some(infer_mime_type(&resolved)))
                            } else if let Some(b64) =
                                args.get("content_base64").and_then(|v| v.as_str())
                            {
                                let bytes = base64::engine::general_purpose::STANDARD
                                    .decode(b64.trim())
                                    .context("Invalid 'content_base64' in org_artifact")?;
                                (bytes, Some("application/octet-stream"))
                            } else if let Some(content) =
                                args.get("content").and_then(|v| v.as_str())
                            {
                                (content.as_bytes().to_vec(), None)
                            } else {
                                bail!("org_artifact (action='publish') requires one of 'source_path', 'content_base64', or 'content'");
                            };
                        let content_type = args
                            .get("content_type")
                            .and_then(|v| v.as_str())
                            .unwrap_or_else(|| inferred_ct.unwrap_or("text/plain"));
                        let metadata = args.get("metadata").cloned().unwrap_or_else(|| json!({}));

                        let meta = self
                            .org_storage
                            .publish_artifact(
                                identity,
                                name,
                                &raw_bytes,
                                content_type,
                                metadata,
                            )
                            .await?;
                        Ok(serde_json::to_value(meta)?)
                    }
                    "org_artifact_fetch" => {
                        let uri = args
                            .get("uri")
                            .and_then(|v| v.as_str())
                            .context("Missing 'uri'")?;
                        let (meta, bytes) = self.org_storage.fetch_artifact(identity, uri).await?;
                        if let Some(dest_path) = args
                            .get("dest_path")
                            .and_then(|v| v.as_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            let (clean, _full_path) =
                                shadow_path_for_write(env.workspace.shadow_root(), dest_path)?;
                            let (base_root, rel_in_base) = anchored_root_and_rel(
                                FsScope::Shadow,
                                &clean,
                                env.workspace.shadow_root(),
                                &env.sandbox.config().agent_home_dir,
                            )?;
                            let size_bytes = bytes.len();
                            tokio::task::spawn_blocking(move || {
                                aos_core::security::write_file_no_symlink_under_root(
                                    &base_root,
                                    &rel_in_base,
                                    &bytes,
                                )
                            })
                            .await
                            .context("org_artifact_fetch write task failed")??;
                            return Ok(json!({
                                "artifact": meta,
                                "written_to_shadow": clean,
                                "size_bytes": size_bytes,
                            }));
                        }
                        if let Ok(text) = String::from_utf8(bytes.clone()) {
                            return Ok(json!({
                                "artifact": meta,
                                "content": text,
                            }));
                        }
                        if bytes.len() <= MAX_INLINE_ARTIFACT_FETCH_BYTES {
                            return Ok(json!({
                                "artifact": meta,
                                "is_binary": true,
                                "size_bytes": bytes.len(),
                                "content_base64": base64::engine::general_purpose::STANDARD.encode(&bytes),
                                "content": String::from_utf8_lossy(&bytes),
                            }));
                        }
                        Ok(json!({
                            "artifact": meta,
                            "is_binary": true,
                            "size_bytes": bytes.len(),
                            "hint": "Pass dest_path to stage binary artifact directly into your CoW shadow workspace, or pass artifact URI to fs_export_file.",
                        }))
                    }
                    other => bail!("Unsupported org_artifact action '{}'", other),
                }
            }

            "org_kv" => {
                self.ensure_org_vault(&identity.org_id).await?;
                let ns = args
                    .get("namespace")
                    .and_then(|v| v.as_str())
                    .unwrap_or("default");
                let key = args
                    .get("key")
                    .and_then(|v| v.as_str())
                    .context("Missing 'key'")?;
                match policy_action {
                    "org_kv_put" => {
                        let value = args.get("value").cloned().context("Missing 'value'")?;
                        let exp_ver = args.get("expected_version").and_then(|v| v.as_u64());
                        let entry = self
                            .org_storage
                            .kv_put(identity, ns, key, value, exp_ver)
                            .await?;
                        Ok(serde_json::to_value(entry)?)
                    }
                    "org_kv_get" => {
                        let entry = self.org_storage.kv_get(&identity.org_id, ns, key).await?;
                        Ok(json!({ "entry": entry }))
                    }
                    other => bail!("Unsupported org_kv action '{}'", other),
                }
            }

            // ----------------------------------------------------------------
            // 4. First-Class Inter-Agent Communication (IPC) Tools
            // ----------------------------------------------------------------
            "coord_lock" => self.coord_claims_tool(identity, policy_action, &args).await,

            "ipc_list_peers" => {
                let scope = args
                    .get("scope")
                    .and_then(|v| v.as_str())
                    .unwrap_or("org");
                let skill_tag = args
                    .get("skill_tag")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_lowercase());
                let mut peers = self.ipc.list_peers(&identity.org_id).await?;
                if let Some(ref tag) = skill_tag {
                    peers.retain(|p| peer_matches_skill_tag(p, tag));
                }
                if matches!(scope, "all" | "global") {
                    let all_peers = self.ipc.list_all_peers().await?;
                    let caller_is_workstation_peer = all_peers.iter().any(|p| {
                        p.org_id == identity.org_id
                            && p.agent_id == identity.agent_id
                            && p.pid.is_some()
                    });
                    if caller_is_workstation_peer {
                        let global_peers: Vec<Value> = all_peers
                            .into_iter()
                            .filter(|p| p.online && p.pid.is_some())
                            .filter(|p| {
                                skill_tag
                                    .as_ref()
                                    .is_none_or(|tag| peer_matches_skill_tag(p, tag))
                            })
                            .map(|p| {
                                let card = p.to_agent_card("http://127.0.0.1:7080");
                                json!({
                                    "address": p.address(),
                                    "org_id": p.org_id,
                                    "agent_id": p.agent_id,
                                    "role": p.role,
                                    "client": p.client,
                                    "pid": p.pid,
                                    "liveness": p.liveness,
                                    "online": p.online,
                                    "workspace_root": p.workspace_root,
                                    "summary": p.summary,
                                    "skills": card.skills,
                                    "agent_card": card,
                                    "last_seen_ms": p.last_seen_ms,
                                    "is_self": p.org_id == identity.org_id && p.agent_id == identity.agent_id,
                                })
                            })
                            .collect();
                        return Ok(json!({
                            "self_address": format!("{}/{}", identity.org_id, identity.agent_id),
                            "org_id": identity.org_id,
                            "peers": peers,
                            "global_peers_count": global_peers.len(),
                            "global_peers": global_peers
                        }));
                    }
                }
                Ok(json!({
                    "self_address": format!("{}/{}", identity.org_id, identity.agent_id),
                    "org_id": identity.org_id,
                    "peers": peers
                }))
            }

            "ipc_task" => match policy_action {
                "ipc_task_update" => {
                    let task_id = args
                        .get("task_id")
                        .or_else(|| args.get("id"))
                        .and_then(|v| v.as_str())
                        .context("Missing 'task_id'")?;
                    let raw_state = args
                        .get("state")
                        .and_then(|v| v.as_str())
                        .unwrap_or("working");
                    let state = match raw_state {
                        "submitted" => A2ATaskState::Submitted,
                        "working" => A2ATaskState::Working,
                        "input-required" | "input_required" => A2ATaskState::InputRequired,
                        "completed" => A2ATaskState::Completed,
                        "failed" => A2ATaskState::Failed,
                        "canceled" | "cancelled" => A2ATaskState::Canceled,
                        "rejected" => A2ATaskState::Rejected,
                        other => bail!("Invalid A2A task state '{}'", other),
                    };
                    let message = args
                        .get("message")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string());
                    let artifacts: Vec<A2AArtifact> = args
                        .get("artifacts")
                        .and_then(|v| serde_json::from_value(v.clone()).ok())
                        .unwrap_or_default();
                    let target_task = self.ipc.get_task(task_id).await?;
                    let caller_is_requester = target_task
                        .as_ref()
                        .is_some_and(|t| t.is_requester(&identity.org_id, &identity.agent_id));
                    if !caller_is_requester {
                        if let Some(active) = self.active_task_id(identity).await {
                            if active != task_id {
                                bail!(
                                    "A2A task '{}' is not the agent's active task '{}'",
                                    task_id,
                                    active
                                );
                            }
                        }
                    }
                    let expected_revision = args
                        .get("expected_revision")
                        .and_then(|v| v.as_u64());
                    let task = self
                        .ipc
                        .update_task_state_cas(
                            identity,
                            task_id,
                            expected_revision,
                            state,
                            message,
                            artifacts,
                        )
                        .await?;
                    if task.state.is_terminal() {
                        self.cleanup_terminal_task(identity, &task.id).await;
                    }
                    Ok(serde_json::to_value(task)?)
                }
                "ipc_task_get" => {
                    let task_id = args
                        .get("task_id")
                        .or_else(|| args.get("id"))
                        .and_then(|v| v.as_str())
                        .context("Missing 'task_id'")?;
                    let include_audit = args
                        .get("include_audit_trace")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(true);
                    let task = self
                        .ipc
                        .get_task(task_id)
                        .await?
                        .filter(|t| t.visible_to_org(&identity.org_id))
                        .with_context(|| format!("A2A task '{}' not found", task_id))?;
                    let mut out = serde_json::to_value(&task)?;
                    let subtasks: Vec<_> = self
                        .ipc
                        .list_subtasks(task_id)
                        .await
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|t| t.visible_to_org(&identity.org_id))
                        .collect();
                    if let Some(obj) = out.as_object_mut() {
                        obj.insert("subtasks_count".to_string(), json!(subtasks.len()));
                        obj.insert("subtasks".to_string(), json!(subtasks));
                        if include_audit {
                            let trace = self
                                .recorder
                                .trace_task(&identity.org_id, task_id)
                                .await
                                .unwrap_or_default();
                            let chain_report = self
                                .recorder
                                .verify_chain(Some(&identity.org_id))
                                .await
                                .unwrap_or_else(|_| json!({ "verified": true }));
                            obj.insert(
                                "hash_chain_verified".to_string(),
                                chain_report
                                    .get("verified")
                                    .cloned()
                                    .unwrap_or(json!(true)),
                            );
                            obj.insert("hash_chain_report".to_string(), chain_report);
                            obj.insert("audit_trace".to_string(), json!(trace));
                        }
                    }
                    Ok(out)
                }
                "ipc_task_list" => {
                    let scope = args
                        .get("scope")
                        .and_then(|v| v.as_str())
                        .unwrap_or("org");
                    if scope == "all" {
                        bail!(
                            "scope='all' is operator-only; agents may only list A2A tasks in their own organization (use scope='org')"
                        );
                    }
                    if scope != "org" {
                        bail!("Invalid task list scope '{}'; expected 'org'", scope);
                    }
                    let org_filter = Some(identity.org_id.as_str());
                    let agent_filter = args.get("agent_id").and_then(|v| v.as_str());
                    let tasks = self.ipc.list_tasks(org_filter, agent_filter).await?;
                    let chain_report = self
                        .recorder
                        .verify_chain(Some(&identity.org_id))
                        .await
                        .unwrap_or_else(|_| json!({ "verified": true }));
                    Ok(json!({
                        "tasks_count": tasks.len(),
                        "tasks": tasks,
                        "hash_chain_verified": chain_report.get("verified").cloned().unwrap_or(json!(true)),
                        "audit_chain": chain_report
                    }))
                }
                other => bail!("Unsupported ipc_task action '{}'", other),
            },

            "ipc_send" => match policy_action {
                "ipc_send" | "ipc_request" => {
                    let raw_to_agent = args
                        .get("to_agent")
                        .and_then(|v| v.as_str())
                        .context("Missing 'to_agent'")?;
                    let (dest_org, dest_agent) = match resolved_cross_org_peer {
                        Some((o, a)) => (o, a),
                        None => (target_org.clone(), raw_to_agent.to_string()),
                    };
                    let from_field = if dest_org != identity.org_id {
                        format!("{}/{}", identity.org_id, identity.agent_id)
                    } else {
                        identity.agent_id.clone()
                    };
                    let subject = args
                        .get("subject")
                        .and_then(|v| v.as_str())
                        .unwrap_or("(no subject)");
                    let mut payload = args.get("payload").cloned().unwrap_or_else(|| json!({}));
                    if policy_action == "ipc_request" {
                        let active_tid = self.active_task_id(identity).await;
                        if let Some(obj) = payload.as_object_mut() {
                            if obj.get("parent_task_id").is_none() {
                                if let Some(explicit_parent) =
                                    args.get("parent_task_id").and_then(|v| v.as_str())
                                {
                                    obj.insert("parent_task_id".to_string(), json!(explicit_parent));
                                } else if let Some(tid) = active_tid {
                                    obj.insert("parent_task_id".to_string(), json!(tid));
                                }
                            }
                            if obj.get("depends_on").is_none() {
                                if let Some(deps) = args.get("depends_on") {
                                    obj.insert("depends_on".to_string(), deps.clone());
                                }
                            }
                            if obj.get("workspace_id").is_none() {
                                obj.insert(
                                    "workspace_id".to_string(),
                                    json!(env.workspace.shadow_root().display().to_string()),
                                );
                            }
                        }
                    }
                    let attachments: Vec<String> = args
                        .get("attachments")
                        .and_then(|v| serde_json::from_value(v.clone()).ok())
                        .unwrap_or_default();

                    let kind = if policy_action == "ipc_request" {
                        IpcKind::TaskRequest {
                            timeout_secs: args.get("timeout_secs").and_then(|v| v.as_u64()),
                        }
                    } else {
                        IpcKind::DirectMessage
                    };

                    let sent = self
                        .ipc
                        .send(IpcEnvelope {
                            msg_id: String::new(),
                            org_id: dest_org,
                            from_agent: from_field,
                            to_target: dest_agent,
                            kind,
                            subject: subject.to_string(),
                            payload,
                            attachments,
                            status: MessageDeliveryStatus::Unread,
                            created_at_ms: 0,
                        })
                        .await?;
                    Ok(serde_json::to_value(sent)?)
                }
                "ipc_publish" => {
                    let topic = args
                        .get("topic")
                        .and_then(|v| v.as_str())
                        .context("Missing 'topic'")?;
                    let subject = args
                        .get("subject")
                        .and_then(|v| v.as_str())
                        .unwrap_or(topic);
                    let payload = args.get("payload").cloned().unwrap_or_else(|| json!({}));
                    let attachments: Vec<String> = args
                        .get("attachments")
                        .and_then(|v| serde_json::from_value(v.clone()).ok())
                        .unwrap_or_default();

                    let sent = self
                        .ipc
                        .send(IpcEnvelope {
                            msg_id: String::new(),
                            org_id: target_org,
                            from_agent: identity.agent_id.clone(),
                            to_target: format!("topic:{}", topic),
                            kind: IpcKind::TopicBroadcast {
                                topic: topic.to_string(),
                            },
                            subject: subject.to_string(),
                            payload,
                            attachments,
                            status: MessageDeliveryStatus::Unread,
                            created_at_ms: 0,
                        })
                        .await?;
                    Ok(serde_json::to_value(sent)?)
                }
                "ipc_reply" => {
                    let original_msg_id = args
                        .get("msg_id")
                        .and_then(|v| v.as_str())
                        .context("Missing 'msg_id'")?;
                    let success = args
                        .get("success")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(true);
                    let payload = args.get("payload").cloned().unwrap_or_else(|| json!({}));
                    let attachments: Vec<String> = args
                        .get("attachments")
                        .and_then(|v| serde_json::from_value(v.clone()).ok())
                        .unwrap_or_default();

                    let reply = self
                        .ipc
                        .reply(identity, original_msg_id, success, payload, attachments)
                        .await?;
                    self.cleanup_terminal_task(identity, original_msg_id).await;
                    Ok(serde_json::to_value(reply)?)
                }
                other => bail!("Unsupported ipc_send action '{}'", other),
            },

            "ipc_inbox" => match policy_action {
                "ipc_recv" => {
                    let unread_only = args
                        .get("unread_only")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(true);
                    let limit = args
                        .get("limit")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(20) as usize;
                    let messages = self
                        .ipc
                        .recv_inbox(&identity.org_id, &identity.agent_id, unread_only, limit)
                        .await?;
                    Ok(json!({
                        "agent_id": identity.agent_id,
                        "messages_count": messages.len(),
                        "messages": messages
                    }))
                }
                "ipc_ack" => {
                    let msg_id = args
                        .get("msg_id")
                        .and_then(|v| v.as_str())
                        .context("Missing 'msg_id'")?;
                    self.ipc
                        .ack(&identity.org_id, &identity.agent_id, msg_id)
                        .await?;
                    Ok(json!({ "status": "acked", "msg_id": msg_id }))
                }
                "ipc_wait" => {
                    let task_id = args
                        .get("task_id")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        .map(str::to_string);
                    let since_revision = args.get("since_revision").and_then(|v| v.as_u64());
                    let claim_paths: Vec<String> = args
                        .get("claim_paths")
                        .or_else(|| args.get("paths"))
                        .and_then(|v| serde_json::from_value(v.clone()).ok())
                        .unwrap_or_default();
                    let auto_claim = args
                        .get("auto_claim")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(true);
                    let wait_for_inbox = args
                        .get("wait_for_inbox")
                        .and_then(|v| v.as_bool())
                        .unwrap_or_else(|| task_id.is_none() && claim_paths.is_empty());
                    let timeout_ms = args
                        .get("timeout_ms")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(15_000)
                        .min(120_000);

                    let start = std::time::Instant::now();
                    let deadline = start + std::time::Duration::from_millis(timeout_ms);

                    let initial_task = if let Some(ref tid) = task_id {
                        let t = self
                            .ipc
                            .get_task(tid)
                            .await?
                            .filter(|t| t.visible_to_org(&identity.org_id))
                            .with_context(|| format!("A2A task '{}' not found", tid))?;
                        Some((t.revision, t.state))
                    } else {
                        None
                    };

                    loop {
                        let elapsed_ms = start.elapsed().as_millis() as u64;

                        // 1. Check file claims availability
                        if !claim_paths.is_empty() {
                            let (mut table, _) = self.load_claims(&identity.org_id).await?;
                            let now_ms = Utc::now().timestamp_millis();
                            claims::prune_expired(&mut table, now_ms);
                            let live = self.live_peer_ids(&identity.org_id).await;
                            let any_conflict = claim_paths.iter().any(|glob| {
                                table.iter().any(|(g, c)| {
                                    c.owner != identity.agent_id
                                        && live.contains(&c.owner)
                                        && claims::globs_may_overlap(g, glob, &[])
                                })
                            });
                            if !any_conflict {
                                if auto_claim {
                                    let claim_res = self
                                        .coord_claims_tool(
                                            identity,
                                            "coord_claim",
                                            &json!({
                                                "paths": claim_paths,
                                                "note": "auto-claimed via ipc_inbox wait"
                                            }),
                                        )
                                        .await?;
                                    if claim_res
                                        .get("rejected")
                                        .and_then(|v| v.as_array())
                                        .is_some_and(|r| r.is_empty())
                                    {
                                        let refresh = env
                                            .workspace
                                            .refresh_from_host()
                                            .await
                                            .unwrap_or_default();
                                        return Ok(json!({
                                            "status": "ready",
                                            "reason": "claims_available",
                                            "claimed": claim_res,
                                            "auto_refresh": refresh,
                                            "waited_ms": elapsed_ms
                                        }));
                                    }
                                } else {
                                    let refresh = env
                                        .workspace
                                        .refresh_from_host()
                                        .await
                                        .unwrap_or_default();
                                    return Ok(json!({
                                        "status": "ready",
                                        "reason": "claims_available",
                                        "auto_refresh": refresh,
                                        "waited_ms": elapsed_ms
                                    }));
                                }
                            }
                        }

                        // 2. Check A2A task state transition
                        if let Some(ref tid) = task_id {
                            let task = self
                                .ipc
                                .get_task(tid)
                                .await?
                                .filter(|t| t.visible_to_org(&identity.org_id))
                                .with_context(|| format!("A2A task '{}' not found", tid))?;
                            let ready = match since_revision {
                                Some(rev) => {
                                    task.revision > rev
                                        || task.state.is_terminal()
                                        || task.state == A2ATaskState::InputRequired
                                }
                                None => {
                                    task.state.is_terminal()
                                        || task.state == A2ATaskState::InputRequired
                                        || initial_task.is_some_and(|(init_rev, init_state)| {
                                            task.revision > init_rev && task.state != init_state
                                        })
                                }
                            };
                            if ready {
                                let refresh = env
                                    .workspace
                                    .refresh_from_host()
                                    .await
                                    .unwrap_or_default();
                                return Ok(json!({
                                    "status": "ready",
                                    "reason": "task_updated",
                                    "task": task,
                                    "auto_refresh": refresh,
                                    "waited_ms": elapsed_ms
                                }));
                            }
                        }

                        // 3. Check unread inbox messages
                        if wait_for_inbox {
                            let msgs = self
                                .ipc
                                .peek_inbox(&identity.org_id, &identity.agent_id, 20)
                                .await
                                .unwrap_or_default();
                            if !msgs.is_empty() {
                                let refresh = env
                                    .workspace
                                    .refresh_from_host()
                                    .await
                                    .unwrap_or_default();
                                return Ok(json!({
                                    "status": "ready",
                                    "reason": "inbox_messages",
                                    "messages_count": msgs.len(),
                                    "messages": msgs,
                                    "auto_refresh": refresh,
                                    "waited_ms": elapsed_ms
                                }));
                            }
                        }

                        if std::time::Instant::now() >= deadline {
                            return Ok(json!({
                                "status": "timeout",
                                "waited_ms": start.elapsed().as_millis() as u64
                            }));
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    }
                }
                other => bail!("Unsupported ipc_inbox action '{}'", other),
            },

            "egress_http_request" => {
                match self.execute_egress_http_request(&env, identity, &args).await {
                    Ok(val) => Ok(val),
                    Err(err) => {
                        self.record_kernel_friction(
                            aos_core::friction::FrictionCategory::EgressDenied,
                            aos_core::friction::CmdBucket::Egress,
                            Some("mcp_gateway"),
                            None,
                            1,
                            false,
                        );
                        Err(err)
                    }
                }
            }

            // ----------------------------------------------------------------
            // 5. Session Lease, Escalation Approval & Sub-MCP Aggregation
            // ----------------------------------------------------------------
            "policy_grant_lease" => {
                let action_pattern = args
                    .get("action_pattern")
                    .and_then(|v| v.as_str())
                    .unwrap_or("workspace_commit");
                let resource_pattern = args
                    .get("resource_pattern")
                    .and_then(|v| v.as_str())
                    .unwrap_or("*");
                let ttl_secs = args
                    .get("ttl_secs")
                    .and_then(|v| v.as_i64())
                    .unwrap_or(3600)
                    .clamp(1, MAX_TOOL_LEASE_TTL_SECS);
                let task_id = args
                    .get("task_id")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);

                let now_ms = Utc::now().timestamp_millis();
                let lease = self
                    .policy
                    .grant_lease(LeaseGrant {
                        lease_id: format!("lease-{}", &Uuid::new_v4().to_string()[..8]),
                        org_id: identity.org_id.clone(),
                        agent_id: identity.agent_id.clone(),
                        action_pattern: action_pattern.to_string(),
                        resource_pattern: resource_pattern.to_string(),
                        created_at_ms: now_ms,
                        expires_at_ms: now_ms + (ttl_secs * 1000),
                        granted_by: "session_owner".to_string(),
                        kind: if task_id.is_some() {
                            LeaseKind::TaskScoped
                        } else {
                            LeaseKind::Ttl
                        },
                        task_id,
                    })
                    .await?;
                if let Some(ref tid) = lease.task_id {
                    let _ = self.ipc.record_task_lease(tid, &lease.lease_id).await;
                }
                Ok(serde_json::to_value(lease)?)
            }

            "policy_approve_escalation" => {
                let esc_id = args
                    .get("escalation_id")
                    .and_then(|v| v.as_str())
                    .context("Missing 'escalation_id'")?;
                let ttl_secs = args
                    .get("ttl_secs")
                    .and_then(|v| v.as_i64())
                    .unwrap_or(3600)
                    .clamp(1, MAX_TOOL_LEASE_TTL_SECS);
                let in_org = self
                    .policy
                    .list_escalations(&identity.org_id)
                    .await?
                    .iter()
                    .any(|e| e.escalation_id == esc_id);
                if !in_org {
                    bail!(
                        "Escalation '{}' not found in organization '{}'",
                        esc_id,
                        identity.org_id
                    );
                }
                let lease = self
                    .policy
                    .approve_escalation(esc_id, ttl_secs, "user_owner")
                    .await?;
                if let Some(ref tid) = lease.task_id {
                    let _ = self.ipc.record_task_lease(tid, &lease.lease_id).await;
                }
                let _ = self
                    .recorder
                    .record(AuditEvent {
                        event_id: format!("evt-{}", &Uuid::new_v4().to_string()[..8]),
                        timestamp_ms: Utc::now().timestamp_millis(),
                        org_id: lease.org_id.clone(),
                        agent_id: lease.agent_id.clone(),
                        action: lease.action_pattern.clone(),
                        resource: lease.resource_pattern.clone(),
                        policy_decision: format!("approved:{}:{}:user_owner", esc_id, lease.lease_id),
                        snapshot_id: None,
                        details: json!({
                            "escalation_id": esc_id,
                            "lease_id": lease.lease_id,
                            "approved_by": "user_owner",
                            "ttl_secs": ttl_secs,
                        }),
                        task_id: lease.task_id.clone(),
                        prev_hash: None,
                        event_hash: None,
                    })
                    .await;
                Ok(serde_json::to_value(lease)?)
            }

            "policy_list_escalations" => {
                let include_resolved = args
                    .get("include_resolved")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let mut list = self.policy.list_escalations(&identity.org_id).await?;
                if !include_resolved {
                    list.retain(|e| e.status == aos_core::EscalationStatus::Pending);
                }
                Ok(json!({ "escalations": list }))
            }

            other => bail!("Unknown Aegis OS MCP tool '{}'", other),
        }
    }
}

mod fs_search {
    use super::*;

    pub(super) fn glob_or_substring_match(rel_path: &str, raw_pattern: &str) -> bool {
        let pat = raw_pattern.trim();
        if pat.is_empty() {
            return true;
        }
        if !pat.contains('*') && !pat.contains('?') {
            return rel_path.contains(pat);
        }
        let clean_pat = pat.trim_start_matches("./").trim_start_matches('/');
        if clean_pat.is_empty() {
            return true;
        }
        let mut pat_segs: Vec<&str> = Vec::new();
        for seg in clean_pat.split('/') {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == "**" && pat_segs.last().copied() == Some("**") {
                continue;
            }
            pat_segs.push(seg);
        }
        if clean_pat.ends_with('/') && pat_segs.last().copied() != Some("**") {
            pat_segs.push("**");
        }
        let path_segs: Vec<&str> = rel_path.split('/').filter(|s| !s.is_empty()).collect();
        match_segments(&pat_segs, &path_segs)
    }

    fn match_segments(pat_segs: &[&str], path_segs: &[&str]) -> bool {
        if pat_segs.is_empty() {
            return path_segs.is_empty();
        }
        if pat_segs[0] == "**" {
            for k in 0..=path_segs.len() {
                if match_segments(&pat_segs[1..], &path_segs[k..]) {
                    return true;
                }
            }
            return false;
        }
        if path_segs.is_empty() {
            return false;
        }
        match_single_segment(pat_segs[0], path_segs[0])
            && match_segments(&pat_segs[1..], &path_segs[1..])
    }

    fn match_single_segment(pat: &str, text: &str) -> bool {
        let p: Vec<char> = pat.chars().collect();
        let t: Vec<char> = text.chars().collect();
        let (mut pi, mut ti) = (0usize, 0usize);
        let mut star_pi: Option<usize> = None;
        let mut match_ti = 0usize;
        while ti < t.len() {
            if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
                pi += 1;
                ti += 1;
            } else if pi < p.len() && p[pi] == '*' {
                star_pi = Some(pi);
                match_ti = ti;
                pi += 1;
            } else if let Some(sp) = star_pi {
                pi = sp + 1;
                match_ti += 1;
                ti = match_ti;
            } else {
                return false;
            }
        }
        while pi < p.len() && p[pi] == '*' {
            pi += 1;
        }
        pi == p.len()
    }

    #[derive(Debug, Clone, Copy)]
    enum CharClassKind {
        Digit,
        NonDigit,
        Word,
        NonWord,
        Space,
        NonSpace,
    }

    impl CharClassKind {
        fn matches(self, c: char) -> bool {
            match self {
                Self::Digit => c.is_ascii_digit(),
                Self::NonDigit => !c.is_ascii_digit(),
                Self::Word => c.is_ascii_alphanumeric() || c == '_',
                Self::NonWord => !(c.is_ascii_alphanumeric() || c == '_'),
                Self::Space => c.is_whitespace(),
                Self::NonSpace => !c.is_whitespace(),
            }
        }
    }

    #[derive(Debug, Clone)]
    enum Inst {
        Char(char),
        Any,
        Class {
            negated: bool,
            singles: Vec<char>,
            ranges: Vec<(char, char)>,
            kinds: Vec<CharClassKind>,
        },
        AnchorStart,
        AnchorEnd,
        WordBoundary(bool),
        Split(usize, usize),
        Jump(usize),
        Match,
    }

    struct Frag {
        start: usize,
        out: Vec<usize>,
    }

    struct NfaBuilder {
        insts: Vec<Inst>,
        case_insensitive: bool,
    }

    impl NfaBuilder {
        const MAX_INSTS: usize = 2048;

        fn push(&mut self, inst: Inst) -> anyhow::Result<usize> {
            if self.insts.len() >= Self::MAX_INSTS {
                bail!("Regex pattern in fs_grep exceeds complexity limit");
            }
            let idx = self.insts.len();
            self.insts.push(inst);
            Ok(idx)
        }

        fn patch(&mut self, outs: &[usize], target: usize) {
            for &idx in outs {
                match self.insts[idx] {
                    Inst::Jump(ref mut t) => *t = target,
                    Inst::Split(_, ref mut t2) => *t2 = target,
                    _ => {}
                }
            }
        }

        fn concat(&mut self, a: Frag, b: Frag) -> Frag {
            self.patch(&a.out, b.start);
            Frag {
                start: a.start,
                out: b.out,
            }
        }

        fn alternate(&mut self, a: Frag, b: Frag) -> anyhow::Result<Frag> {
            let split = self.push(Inst::Split(a.start, b.start))?;
            let mut out = a.out;
            out.extend(b.out);
            Ok(Frag { start: split, out })
        }

        fn clone_frag(&mut self, chars: &[char], lo: usize, hi: usize) -> anyhow::Result<Frag> {
            let mut sub = RegexParser::new(&chars[lo..hi], self.case_insensitive);
            let frag = sub.parse_alt_with_builder(self)?;
            Ok(frag)
        }
    }

    struct RegexParser<'a> {
        chars: &'a [char],
        pos: usize,
        case_insensitive: bool,
    }

    impl<'a> RegexParser<'a> {
        fn new(chars: &'a [char], case_insensitive: bool) -> Self {
            Self {
                chars,
                pos: 0,
                case_insensitive,
            }
        }

        fn peek(&self) -> Option<char> {
            self.chars.get(self.pos).copied()
        }

        fn next(&mut self) -> Option<char> {
            let ch = self.chars.get(self.pos).copied()?;
            self.pos += 1;
            Some(ch)
        }

        fn parse_alt_with_builder(&mut self, b: &mut NfaBuilder) -> anyhow::Result<Frag> {
            let mut lhs = self.parse_seq(b)?;
            while self.peek() == Some('|') {
                self.next();
                let rhs = self.parse_seq(b)?;
                lhs = b.alternate(lhs, rhs)?;
            }
            Ok(lhs)
        }

        fn parse_seq(&mut self, b: &mut NfaBuilder) -> anyhow::Result<Frag> {
            let mut cur: Option<Frag> = None;
            while let Some(c) = self.peek() {
                if c == '|' || c == ')' {
                    break;
                }
                let frag = self.parse_rep(b)?;
                cur = Some(match cur {
                    Some(prev) => b.concat(prev, frag),
                    None => frag,
                });
            }
            Ok(match cur {
                Some(f) => f,
                None => {
                    let j = b.push(Inst::Jump(usize::MAX))?;
                    Frag {
                        start: j,
                        out: vec![j],
                    }
                }
            })
        }

        fn parse_rep(&mut self, b: &mut NfaBuilder) -> anyhow::Result<Frag> {
            let atom_start = self.pos;
            let mut frag = self.parse_atom(b)?;
            let atom_end = self.pos;
            loop {
                match self.peek() {
                    Some('*') => {
                        self.next();
                        if self.peek() == Some('?') {
                            self.next();
                        }
                        let split = b.push(Inst::Split(frag.start, usize::MAX))?;
                        b.patch(&frag.out, split);
                        frag = Frag {
                            start: split,
                            out: vec![split],
                        };
                    }
                    Some('+') => {
                        self.next();
                        if self.peek() == Some('?') {
                            self.next();
                        }
                        let split = b.push(Inst::Split(frag.start, usize::MAX))?;
                        b.patch(&frag.out, split);
                        frag = Frag {
                            start: frag.start,
                            out: vec![split],
                        };
                    }
                    Some('?') => {
                        self.next();
                        if self.peek() == Some('?') {
                            self.next();
                        }
                        let split = b.push(Inst::Split(frag.start, usize::MAX))?;
                        let mut out = frag.out;
                        out.push(split);
                        frag = Frag { start: split, out };
                    }
                    Some('{') => {
                        let save = self.pos;
                        if let Some((min_rep, max_rep)) = self.try_parse_brace_quantifier()? {
                            if min_rep > 64 || max_rep.is_some_and(|m| m > 64) {
                                bail!("Regex quantifier repetition in fs_grep exceeds max 64");
                            }
                            if self.peek() == Some('?') {
                                self.next();
                            }
                            let mut combined: Option<Frag> = None;
                            let mut initial_frag = Some(frag);
                            for _ in 0..min_rep {
                                let part = match initial_frag.take() {
                                    Some(f) => f,
                                    None => b.clone_frag(self.chars, atom_start, atom_end)?,
                                };
                                combined = Some(match combined {
                                    Some(prev) => b.concat(prev, part),
                                    None => part,
                                });
                            }
                            match max_rep {
                                None => {
                                    // {m,}
                                    let tail = match initial_frag.take() {
                                        Some(f) => f,
                                        None => b.clone_frag(self.chars, atom_start, atom_end)?,
                                    };
                                    let split = b.push(Inst::Split(tail.start, usize::MAX))?;
                                    b.patch(&tail.out, split);
                                    let star = Frag {
                                        start: split,
                                        out: vec![split],
                                    };
                                    frag = match combined {
                                        Some(prev) => b.concat(prev, star),
                                        None => star,
                                    };
                                }
                                Some(max_r) => {
                                    for _ in min_rep..max_r {
                                        let opt = match initial_frag.take() {
                                            Some(f) => f,
                                            None => {
                                                b.clone_frag(self.chars, atom_start, atom_end)?
                                            }
                                        };
                                        let split = b.push(Inst::Split(opt.start, usize::MAX))?;
                                        let mut out = opt.out;
                                        out.push(split);
                                        let opt_frag = Frag { start: split, out };
                                        combined = Some(match combined {
                                            Some(prev) => b.concat(prev, opt_frag),
                                            None => opt_frag,
                                        });
                                    }
                                    frag = match combined {
                                        Some(f) => f,
                                        None => {
                                            let j = b.push(Inst::Jump(usize::MAX))?;
                                            Frag {
                                                start: j,
                                                out: vec![j],
                                            }
                                        }
                                    };
                                }
                            }
                        } else {
                            self.pos = save;
                            break;
                        }
                    }
                    _ => break,
                }
            }
            Ok(frag)
        }

        fn try_parse_brace_quantifier(&mut self) -> anyhow::Result<Option<(usize, Option<usize>)>> {
            if self.next() != Some('{') {
                return Ok(None);
            }
            let mut min_s = String::new();
            while let Some(c) = self.peek() {
                if c.is_ascii_digit() {
                    min_s.push(c);
                    self.next();
                } else {
                    break;
                }
            }
            if min_s.is_empty() {
                return Ok(None);
            }
            let min_val: usize = min_s
                .parse()
                .map_err(|_| anyhow::anyhow!("Invalid regex quantifier in fs_grep"))?;
            match self.peek() {
                Some('}') => {
                    self.next();
                    Ok(Some((min_val, Some(min_val))))
                }
                Some(',') => {
                    self.next();
                    if self.peek() == Some('}') {
                        self.next();
                        return Ok(Some((min_val, None)));
                    }
                    let mut max_s = String::new();
                    while let Some(c) = self.peek() {
                        if c.is_ascii_digit() {
                            max_s.push(c);
                            self.next();
                        } else {
                            break;
                        }
                    }
                    if max_s.is_empty() || self.next() != Some('}') {
                        return Ok(None);
                    }
                    let max_val: usize = max_s
                        .parse()
                        .map_err(|_| anyhow::anyhow!("Invalid regex quantifier in fs_grep"))?;
                    if max_val < min_val {
                        bail!("Invalid regex quantifier {{{min_val},{max_val}}} in fs_grep");
                    }
                    Ok(Some((min_val, Some(max_val))))
                }
                _ => Ok(None),
            }
        }

        fn parse_atom(&mut self, b: &mut NfaBuilder) -> anyhow::Result<Frag> {
            let Some(ch) = self.next() else {
                bail!("Unexpected end of regex pattern in fs_grep");
            };
            match ch {
                '*' | '+' | '?' => {
                    bail!("Regex quantifier '{ch}' has nothing to repeat in fs_grep");
                }
                ')' => bail!("Unmatched ')' in regex pattern in fs_grep"),
                '(' => {
                    if self.peek() == Some('?') && self.chars.get(self.pos + 1) == Some(&':') {
                        self.pos += 2;
                    }
                    let inner = self.parse_alt_with_builder(b)?;
                    if self.next() != Some(')') {
                        bail!("Unclosed '(' in regex pattern in fs_grep");
                    }
                    Ok(inner)
                }
                '[' => self.parse_char_class(b),
                '^' => self.emit_single(b, Inst::AnchorStart),
                '$' => self.emit_single(b, Inst::AnchorEnd),
                '.' => self.emit_single(b, Inst::Any),
                '\\' => {
                    let Some(esc) = self.next() else {
                        bail!("Trailing backslash in regex pattern in fs_grep");
                    };
                    let inst = match esc {
                        'd' => Inst::Class {
                            negated: false,
                            singles: Vec::new(),
                            ranges: Vec::new(),
                            kinds: vec![CharClassKind::Digit],
                        },
                        'D' => Inst::Class {
                            negated: false,
                            singles: Vec::new(),
                            ranges: Vec::new(),
                            kinds: vec![CharClassKind::NonDigit],
                        },
                        'w' => Inst::Class {
                            negated: false,
                            singles: Vec::new(),
                            ranges: Vec::new(),
                            kinds: vec![CharClassKind::Word],
                        },
                        'W' => Inst::Class {
                            negated: false,
                            singles: Vec::new(),
                            ranges: Vec::new(),
                            kinds: vec![CharClassKind::NonWord],
                        },
                        's' => Inst::Class {
                            negated: false,
                            singles: Vec::new(),
                            ranges: Vec::new(),
                            kinds: vec![CharClassKind::Space],
                        },
                        'S' => Inst::Class {
                            negated: false,
                            singles: Vec::new(),
                            ranges: Vec::new(),
                            kinds: vec![CharClassKind::NonSpace],
                        },
                        'b' => Inst::WordBoundary(true),
                        'B' => Inst::WordBoundary(false),
                        'n' => Inst::Char('\n'),
                        'r' => Inst::Char('\r'),
                        't' => Inst::Char('\t'),
                        other => Inst::Char(if self.case_insensitive {
                            other.to_ascii_lowercase()
                        } else {
                            other
                        }),
                    };
                    self.emit_single(b, inst)
                }
                other => {
                    let c = if self.case_insensitive {
                        other.to_ascii_lowercase()
                    } else {
                        other
                    };
                    self.emit_single(b, Inst::Char(c))
                }
            }
        }

        fn emit_single(&self, b: &mut NfaBuilder, inst: Inst) -> anyhow::Result<Frag> {
            let idx = b.push(inst)?;
            let jmp = b.push(Inst::Jump(usize::MAX))?;
            Ok(Frag {
                start: idx,
                out: vec![jmp],
            })
        }

        fn parse_char_class(&mut self, b: &mut NfaBuilder) -> anyhow::Result<Frag> {
            let negated = if self.peek() == Some('^') {
                self.next();
                true
            } else {
                false
            };
            let mut singles = Vec::new();
            let mut ranges = Vec::new();
            let mut kinds = Vec::new();
            let mut first = true;
            loop {
                let Some(c) = self.next() else {
                    bail!("Unclosed '[' character class in regex pattern in fs_grep");
                };
                if c == ']' && !first {
                    break;
                }
                first = false;
                if c == '\\' {
                    let Some(esc) = self.next() else {
                        bail!("Trailing backslash in character class in fs_grep");
                    };
                    match esc {
                        'd' => kinds.push(CharClassKind::Digit),
                        'D' => kinds.push(CharClassKind::NonDigit),
                        'w' => kinds.push(CharClassKind::Word),
                        'W' => kinds.push(CharClassKind::NonWord),
                        's' => kinds.push(CharClassKind::Space),
                        'S' => kinds.push(CharClassKind::NonSpace),
                        'n' => singles.push('\n'),
                        'r' => singles.push('\r'),
                        't' => singles.push('\t'),
                        other => singles.push(other),
                    }
                    continue;
                }
                if self.peek() == Some('-') && self.chars.get(self.pos + 1).is_some_and(|&n| n != ']')
                {
                    self.next(); // consume '-'
                    let Some(end_c) = self.next() else {
                        bail!("Unclosed '[' character range in fs_grep");
                    };
                    let end_resolved = if end_c == '\\' {
                        self.next().context("Trailing backslash in character range")?
                    } else {
                        end_c
                    };
                    if c > end_resolved {
                        bail!("Invalid character range '{c}-{end_resolved}' in fs_grep");
                    }
                    ranges.push((c, end_resolved));
                } else {
                    singles.push(c);
                }
            }
            self.emit_single(
                b,
                Inst::Class {
                    negated,
                    singles,
                    ranges,
                    kinds,
                },
            )
        }
    }

    fn compile_regex(pattern: &str, case_insensitive: bool) -> anyhow::Result<Vec<Inst>> {
        let chars: Vec<char> = pattern.chars().collect();
        let mut builder = NfaBuilder {
            insts: Vec::new(),
            case_insensitive,
        };
        let mut parser = RegexParser::new(&chars, case_insensitive);
        let frag = parser.parse_alt_with_builder(&mut builder)?;
        if parser.pos != chars.len() {
            bail!("Unexpected trailing syntax in regex pattern in fs_grep");
        }
        let match_idx = builder.push(Inst::Match)?;
        builder.patch(&frag.out, match_idx);
        Ok(builder.insts)
    }

    fn is_word_char(c: Option<char>) -> bool {
        c.is_some_and(|ch| ch.is_ascii_alphanumeric() || ch == '_')
    }

    struct NfaStepCtx<'a> {
        insts: &'a [Inst],
        pos: usize,
        line_len: usize,
        prev_ch: Option<char>,
        cur_ch: Option<char>,
        visited: &'a mut [usize],
        gen_id: usize,
    }

    fn add_state(ctx: &mut NfaStepCtx<'_>, idx: usize, out_states: &mut Vec<usize>) {
        let mut stack = vec![idx];
        while let Some(pc) = stack.pop() {
            if pc >= ctx.insts.len() || ctx.visited[pc] == ctx.gen_id {
                continue;
            }
            ctx.visited[pc] = ctx.gen_id;
            match ctx.insts[pc] {
                Inst::Jump(next) => stack.push(next),
                Inst::Split(a, b) => {
                    stack.push(b);
                    stack.push(a);
                }
                Inst::AnchorStart => {
                    if ctx.pos == 0 {
                        stack.push(pc + 1);
                    }
                }
                Inst::AnchorEnd => {
                    if ctx.pos == ctx.line_len {
                        stack.push(pc + 1);
                    }
                }
                Inst::WordBoundary(want_boundary) => {
                    let is_b = is_word_char(ctx.prev_ch) != is_word_char(ctx.cur_ch);
                    if is_b == want_boundary {
                        stack.push(pc + 1);
                    }
                }
                _ => out_states.push(pc),
            }
        }
    }

    fn nfa_is_match(insts: &[Inst], line: &str, case_insensitive: bool) -> bool {
        if insts.is_empty() {
            return false;
        }
        let chars: Vec<char> = line.chars().collect();
        let mut visited = vec![0usize; insts.len()];
        let mut current = Vec::new();
        let mut next = Vec::new();

        for (gen_id, pos) in (2usize..).zip(0..=chars.len()) {
            let prev_ch = pos.checked_sub(1).and_then(|i| chars.get(i).copied());
            let cur_ch = chars.get(pos).copied();
            let mut merged = Vec::new();
            {
                let mut ctx = NfaStepCtx {
                    insts,
                    pos,
                    line_len: chars.len(),
                    prev_ch,
                    cur_ch,
                    visited: &mut visited,
                    gen_id,
                };
                for &s in &current {
                    add_state(&mut ctx, s, &mut merged);
                }
                add_state(&mut ctx, 0, &mut merged);
            }
            if merged.iter().any(|&pc| matches!(insts[pc], Inst::Match)) {
                return true;
            }
            let Some(ch) = cur_ch else {
                break;
            };
            let cmp_ch = if case_insensitive {
                ch.to_ascii_lowercase()
            } else {
                ch
            };
            next.clear();
            for &pc in &merged {
                let matched = match &insts[pc] {
                    Inst::Char(expected) => cmp_ch == *expected,
                    Inst::Any => ch != '\n',
                    Inst::Class {
                        negated,
                        singles,
                        ranges,
                        kinds,
                    } => {
                        let class_matches = |c: char| -> bool {
                            singles.contains(&c)
                                || ranges.iter().any(|&(lo, hi)| (lo..=hi).contains(&c))
                                || kinds.iter().any(|k| k.matches(c))
                        };
                        let hit = if case_insensitive {
                            class_matches(ch)
                                || class_matches(ch.to_ascii_lowercase())
                                || class_matches(ch.to_ascii_uppercase())
                        } else {
                            class_matches(ch)
                        };
                        if *negated { !hit } else { hit }
                    }
                    _ => false,
                };
                if matched {
                    next.push(pc + 1);
                }
            }
            std::mem::swap(&mut current, &mut next);
        }
        false
    }

    pub(super) struct NfaRegex {
        insts: Vec<Inst>,
        case_insensitive: bool,
    }

    pub(super) enum GrepMatcher {
        Literal {
            pattern: String,
            pattern_lower: String,
            case_insensitive: bool,
        },
        Regex(NfaRegex),
    }

    impl GrepMatcher {
        pub(super) fn compile(
            pattern: &str,
            use_regex: bool,
            case_insensitive: bool,
        ) -> anyhow::Result<Self> {
            if use_regex {
                let insts = compile_regex(pattern, case_insensitive)?;
                Ok(Self::Regex(NfaRegex {
                    insts,
                    case_insensitive,
                }))
            } else {
                Ok(Self::Literal {
                    pattern: pattern.to_string(),
                    pattern_lower: if case_insensitive {
                        pattern.to_lowercase()
                    } else {
                        String::new()
                    },
                    case_insensitive,
                })
            }
        }

        pub(super) fn is_match(&self, line: &str) -> bool {
            match self {
                Self::Literal {
                    pattern,
                    pattern_lower,
                    case_insensitive,
                } => {
                    if *case_insensitive {
                        line.to_lowercase().contains(pattern_lower)
                    } else {
                        line.contains(pattern)
                    }
                }
                Self::Regex(re) => nfa_is_match(&re.insts, line, re.case_insensitive),
            }
        }
    }

    pub(super) fn grep_files_blocking(
        root: &Path,
        rels: &[String],
        path_prefix: Option<&str>,
        matcher: &GrepMatcher,
        max_matches: usize,
    ) -> (Vec<Value>, bool) {
        const MAX_GREP_FILE_BYTES: u64 = 2 * 1024 * 1024;
        const MAX_GREP_FILES: usize = 20_000;
        const MAX_LINE_CHARS: usize = 500;

        let mut matches = Vec::new();
        let mut truncated = false;

        for (scanned, rel) in rels.iter().enumerate() {
            if scanned >= MAX_GREP_FILES {
                truncated = true;
                break;
            }

            let full = root.join(rel);
            let Ok(meta) = std::fs::symlink_metadata(&full) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_GREP_FILE_BYTES
            {
                continue;
            }
            let Ok(bytes) =
                aos_core::security::read_file_no_symlink_under_root(root, Path::new(rel))
            else {
                continue;
            };
            if bytes.iter().take(8000).any(|&b| b == 0) {
                continue;
            }
            let Ok(text) = std::str::from_utf8(&bytes) else {
                continue;
            };

            let display_path = match path_prefix {
                Some(prefix) => format!("{prefix}{rel}"),
                None => rel.clone(),
            };

            for (idx, raw_line) in text.lines().enumerate() {
                let clean_line = raw_line.trim_end_matches('\r');
                if matcher.is_match(clean_line) {
                    if matches.len() >= max_matches {
                        truncated = true;
                        return (matches, truncated);
                    }
                    let line_text = if clean_line.chars().count() > MAX_LINE_CHARS {
                        let clipped: String = clean_line.chars().take(MAX_LINE_CHARS).collect();
                        format!("{clipped}...")
                    } else {
                        clean_line.to_string()
                    };
                    matches.push(json!({
                        "path": display_path,
                        "line": idx + 1,
                        "text": line_text,
                    }));
                }
            }
        }
        (matches, truncated)
    }
}

const MAX_BG_EXIT_FILE_BYTES: usize = 256;
const MAX_BG_LOG_SLICE_BYTES: usize = 262_144;

#[cfg(unix)]
fn open_bg_job_file_no_symlink(bg_dir: &Path, filename: &str) -> std::io::Result<std::fs::File> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;

    if filename.is_empty()
        || filename.contains('/')
        || filename.contains('\\')
        || filename.contains('\0')
        || filename == "."
        || filename == ".."
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("Invalid bg_jobs filename '{filename}'"),
        ));
    }

    let c_dir = CString::new(bg_dir.as_os_str().as_bytes()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "bg_dir contains NUL")
    })?;
    let dir_flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: `c_dir` is a valid NUL-terminated path; `O_NOFOLLOW | O_DIRECTORY` refuses symlinks.
    let dir_raw = unsafe { libc::open(c_dir.as_ptr(), dir_flags) };
    if dir_raw < 0 {
        let err = std::io::Error::last_os_error();
        if matches!(err.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR)) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("Refusing symlink or non-directory at '{}'", bg_dir.display()),
            ));
        }
        return Err(err);
    }
    // SAFETY: `dir_raw` is a newly opened directory fd.
    let dir_fd = unsafe { OwnedFd::from_raw_fd(dir_raw) };

    let c_name = CString::new(filename.as_bytes()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "filename contains NUL")
    })?;
    let file_flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
    // SAFETY: `dir_fd` is valid and `c_name` is a NUL-terminated single filename.
    let file_raw = unsafe { libc::openat(dir_fd.as_raw_fd(), c_name.as_ptr(), file_flags) };
    if file_raw < 0 {
        let err = std::io::Error::last_os_error();
        if matches!(err.raw_os_error(), Some(libc::ELOOP) | Some(libc::EISDIR)) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "Refusing symlink or directory at '{}/{}'",
                    bg_dir.display(),
                    filename
                ),
            ));
        }
        return Err(err);
    }
    // SAFETY: `file_raw` is a newly opened file descriptor.
    let file = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(file_raw) });
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "Refusing non-regular file at '{}/{}'",
                bg_dir.display(),
                filename
            ),
        ));
    }
    Ok(file)
}

#[cfg(not(unix))]
fn open_bg_job_file_no_symlink(bg_dir: &Path, filename: &str) -> std::io::Result<std::fs::File> {
    if filename.is_empty()
        || filename.contains('/')
        || filename.contains('\\')
        || filename.contains('\0')
        || filename == "."
        || filename == ".."
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("Invalid bg_jobs filename '{filename}'"),
        ));
    }
    let dir_meta = std::fs::symlink_metadata(bg_dir)?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("Refusing symlink or non-directory at '{}'", bg_dir.display()),
        ));
    }
    let target = bg_dir.join(filename);
    let meta = std::fs::symlink_metadata(&target)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("Refusing symlink or non-regular file at '{}'", target.display()),
        ));
    }
    std::fs::File::open(&target)
}

fn has_bg_job_marker_no_symlink(bg_dir: &Path, pid: u32) -> anyhow::Result<bool> {
    for suffix in ["stdout.log", "stderr.log", "exit"] {
        let name = format!("{pid}.{suffix}");
        match open_bg_job_file_no_symlink(bg_dir, &name) {
            Ok(_) => return Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(false)
}

fn read_bg_job_exit_no_symlink(bg_dir: &Path, pid: u32) -> anyhow::Result<Option<i32>> {
    use std::io::Read;
    let name = format!("{pid}.exit");
    let file = match open_bg_job_file_no_symlink(bg_dir, &name) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let mut buf = Vec::new();
    file.take(MAX_BG_EXIT_FILE_BYTES as u64 + 1)
        .read_to_end(&mut buf)?;
    if buf.len() > MAX_BG_EXIT_FILE_BYTES {
        bail!(
            "Background job exit file '{}/{}' exceeds {} byte cap",
            bg_dir.display(),
            name,
            MAX_BG_EXIT_FILE_BYTES
        );
    }
    Ok(String::from_utf8_lossy(&buf).trim().parse::<i32>().ok())
}

fn read_bg_job_log_slice_no_symlink(
    bg_dir: &Path,
    filename: &str,
    offset: Option<usize>,
    tail_bytes: usize,
) -> anyhow::Result<(String, usize, bool, usize)> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = match open_bg_job_file_no_symlink(bg_dir, filename) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok((String::new(), 0, false, 0));
        }
        Err(e) => return Err(e.into()),
    };
    let total_u64 = file.metadata()?.len();
    let cap = tail_bytes.min(MAX_BG_LOG_SLICE_BYTES) as u64;
    let (start_u64, end_u64, truncated) = match offset {
        Some(req_off) => {
            let start = (req_off as u64).min(total_u64);
            let end = start.saturating_add(cap).min(total_u64);
            (start, end, end < total_u64)
        }
        None => {
            let start = total_u64.saturating_sub(cap);
            (start, total_u64, start > 0)
        }
    };
    let to_read = end_u64.saturating_sub(start_u64);
    file.seek(SeekFrom::Start(start_u64))?;
    let mut buf = Vec::with_capacity(usize::try_from(to_read).unwrap_or(0));
    file.take(to_read).read_to_end(&mut buf)?;
    let raw_text = String::from_utf8_lossy(&buf);
    let (redacted, _) = redact_dlp_secrets(&raw_text);
    Ok((
        redacted,
        usize::try_from(total_u64).unwrap_or(usize::MAX),
        truncated,
        usize::try_from(start_u64).unwrap_or(usize::MAX),
    ))
}

#[cfg(test)]
mod stream2_bg_tests {
    use super::*;

    #[test]
    fn p0_2_bg_job_log_helpers_reject_symlinks_bound_reads_and_redact_dlp() {
        let tmp = tempfile::tempdir().unwrap();
        let bg_dir = tmp.path().join("bg_jobs");
        std::fs::create_dir_all(&bg_dir).unwrap();

        let secret = "sk-ant-api03-1234567890abcdefghijklmnopqrstuvwxyzABCD";
        std::fs::write(bg_dir.join("123.stdout.log"), format!("token={secret}\n")).unwrap();
        std::fs::write(bg_dir.join("123.exit"), "0\n").unwrap();

        let (out, total, trunc, off) =
            read_bg_job_log_slice_no_symlink(&bg_dir, "123.stdout.log", None, 32_768).unwrap();
        assert!(!out.contains(secret), "DLP secret leaked: {out}");
        assert!(out.contains("REDACTED"), "expected DLP redaction: {out}");
        assert!(total > 0 && !trunc && off == 0);
        assert_eq!(read_bg_job_exit_no_symlink(&bg_dir, 123).unwrap(), Some(0));

        // Oversized exit file is rejected by bounded cap.
        std::fs::write(bg_dir.join("124.exit"), vec![b'1'; 512]).unwrap();
        assert!(read_bg_job_exit_no_symlink(&bg_dir, 124).is_err());

        // Symlinked log/exit files are rejected via O_NOFOLLOW.
        #[cfg(unix)]
        {
            let outside = tmp.path().join("outside.txt");
            std::fs::write(&outside, "leaked\n").unwrap();
            std::os::unix::fs::symlink(&outside, bg_dir.join("125.stdout.log")).unwrap();
            assert!(
                read_bg_job_log_slice_no_symlink(&bg_dir, "125.stdout.log", None, 1024).is_err()
            );
            assert!(has_bg_job_marker_no_symlink(&bg_dir, 125).is_err());
        }
    }

    #[test]
    fn fs_grep_case_insensitive_char_classes_handle_mixed_ascii_ranges() {
        let m_za = fs_search::GrepMatcher::compile("[Z-a]", true, true).unwrap();
        assert!(m_za.is_match("z"));
        assert!(m_za.is_match("Z"));
        assert!(m_za.is_match("a"));
        assert!(m_za.is_match("A"));
        assert!(m_za.is_match("["));
        assert!(!m_za.is_match("b"));
        assert!(!m_za.is_match("B"));

        let m_az = fs_search::GrepMatcher::compile("[A-z]", true, true).unwrap();
        assert!(m_az.is_match("m"));
        assert!(m_az.is_match("M"));
        assert!(m_az.is_match("_"));
        assert!(!m_az.is_match("5"));

        let m_0z = fs_search::GrepMatcher::compile("[0-Z]", true, true).unwrap();
        assert!(m_0z.is_match("a"));
        assert!(m_0z.is_match("5"));
        assert!(!m_0z.is_match("_"));

        let m_neg = fs_search::GrepMatcher::compile("[^a-z]", true, true).unwrap();
        assert!(!m_neg.is_match("A"));
        assert!(!m_neg.is_match("a"));
        assert!(m_neg.is_match("5"));
    }

    #[tokio::test]
    async fn workspace_commit_include_source_files_redacts_secrets_and_caps_total_bytes() {
        let tmp = tempfile::tempdir().unwrap();
        let host = tmp.path().join("host");
        std::fs::create_dir_all(&host).unwrap();
        let kernel = AegisRuntimeKernel::new(&tmp.path().join("rt"))
            .await
            .unwrap();
        let agent = AgentIdentity::new("org-c2-wc", "agent-1", "Engineer");
        let env = kernel
            .ensure_agent_environment(
                agent.clone(),
                &host,
                IsolationTier::NativeOsSandbox,
                vec!["*".to_string()],
            )
            .await
            .unwrap();

        let fake_tok = "sk-ant-api03-1234567890abcdefghijklmnopqrstuvwxyzABCDEFGH";
        std::fs::write(
            env.workspace.shadow_root().join("config.txt"),
            format!("api={fake_tok}\n"),
        )
        .unwrap();
        std::fs::write(
            env.workspace.shadow_root().join("huge.txt"),
            "A".repeat(2 * 1024 * 1024 + 1024),
        )
        .unwrap();

        let ask = kernel
            .call_tool(&agent, "workspace_commit", json!({ "include_source_files": true }))
            .await
            .unwrap();
        let esc = ask["escalation_id"].as_str().unwrap().to_string();
        kernel.policy.approve_escalation(&esc, 600, "user").await.unwrap();

        let res = kernel
            .call_tool(&agent, "workspace_commit", json!({ "include_source_files": true }))
            .await
            .unwrap();
        assert_eq!(res["status"], "committed_to_host");
        assert_eq!(res["committed_source_files_redacted"], true);
        assert_eq!(res["committed_source_files_truncated"], true);
        let srcs = res["committed_source_files"].as_array().unwrap();
        let cfg = srcs.iter().find(|s| s["path"] == "config.txt").unwrap();
        let cfg_content = cfg["content"].as_str().unwrap();
        assert!(!cfg_content.contains(fake_tok), "{cfg_content}");
        assert!(cfg_content.contains("REDACTED"), "{cfg_content}");
        assert!(srcs.iter().all(|s| s["path"] != "huge.txt"));
    }
}
