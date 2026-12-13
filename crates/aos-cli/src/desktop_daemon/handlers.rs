use super::*;

pub(super) async fn require_human_token(
    State(state): State<DesktopDaemonState>,
    req: Request,
    next: Next,
) -> Response {
    let mut host_headers = req.headers().get_all(header::HOST).iter();
    let host_ok = match (host_headers.next(), host_headers.next()) {
        (Some(host_val), None) => host_val
            .to_str()
            .ok()
            .is_some_and(aos_core::security::is_loopback_host_header),
        _ => false,
    };
    if !host_ok {
        drain_tiny_rejected_body(req).await;
        return error_response(
            StatusCode::FORBIDDEN,
            "FORBIDDEN_HOST",
            "forbidden: loopback Host header required",
        )
        .into_response();
    }
    let auth = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let expected = format!("Bearer {}", state.human_token);
    if !aos_core::security::ct_eq_str(&auth, &expected) {
        drain_tiny_rejected_body(req).await;
        return error_response(
            StatusCode::UNAUTHORIZED,
            "UNAUTHORIZED",
            "unauthorized: valid human_token Bearer header required",
        )
        .into_response();
    }
    next.run(req).await
}

pub(super) async fn health_handler(State(state): State<DesktopDaemonState>) -> Json<Value> {
    Json(json!({
        "status": "ok",
        "protocol": "aos-desktop/v1",
        "version": env!("CARGO_PKG_VERSION"),
        "runtime_dir": state.runtime_dir.display().to_string(),
    }))
}

pub(super) async fn sandbox_health_handler() -> Json<Value> {
    #[cfg(target_os = "linux")]
    let (ready, driver, hint) = {
        let has_bwrap = tokio::process::Command::new("which")
            .arg("bwrap")
            .output()
            .await
            .is_ok_and(|o| o.status.success());
        if has_bwrap {
            (true, "linux-bwrap", "Linux bwrap kernel sandbox is ready")
        } else {
            (
                false,
                "linux-bwrap",
                "bubblewrap (bwrap >= 0.10) not found; install with `sudo apt install bubblewrap`",
            )
        }
    };
    #[cfg(target_os = "macos")]
    let (ready, driver, hint) = {
        let exists = Path::new("/usr/bin/sandbox-exec").is_file();
        (
            exists,
            "macos-seatbelt",
            if exists {
                "macOS Seatbelt kernel sandbox is ready"
            } else {
                "/usr/bin/sandbox-exec is missing"
            },
        )
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let (ready, driver, hint) = (false, "unsupported", "Only macOS and Linux are supported");

    Json(json!({
        "ready": ready,
        "driver": driver,
        "hint": hint,
        "documents_crdt_profile": DomainProfile::for_documents_crdt(),
    }))
}

pub(super) async fn list_agents_handler(State(state): State<DesktopDaemonState>) -> Json<Value> {
    let home_dir = state.home_dir.clone();
    let agents = tokio::task::spawn_blocking(move || probe_desktop_agents_with(&home_dir, true))
        .await
        .unwrap_or_default();
    Json(json!({ "agents": agents }))
}

#[derive(Deserialize)]
pub(super) struct InstallAgentRequest {
    #[serde(default)]
    dry_run: bool,
}

pub(super) async fn install_agent_handler(
    AxumPath(id): AxumPath<String>,
    Json(body): Json<InstallAgentRequest>,
) -> impl IntoResponse {
    let Some(spec) = builtin_desktop_agents().into_iter().find(|s| s.id == id) else {
        return error_response(
            StatusCode::NOT_FOUND,
            "UNKNOWN_AGENT",
            format!("unknown agent '{id}'"),
        );
    };
    let cmd_vec = if cfg!(target_os = "macos") {
        spec.install_recipe.macos.clone()
    } else {
        spec.install_recipe.linux.clone()
    };
    if body.dry_run || cmd_vec.is_empty() {
        return (
            StatusCode::OK,
            Json(json!({
                "agent": spec.id,
                "status": "planned",
                "command": cmd_vec,
                "docs_url": spec.install_recipe.docs_url,
            })),
        );
    }
    let prog = cmd_vec[0].clone();
    let args = cmd_vec[1..].to_vec();
    match tokio::process::Command::new(&prog).args(&args).output().await {
        Ok(out) if out.status.success() => (
            StatusCode::OK,
            Json(json!({
                "agent": spec.id,
                "status": "installed",
                "stdout": String::from_utf8_lossy(&out.stdout).to_string(),
            })),
        ),
        Ok(out) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({
                "agent": spec.id,
                "status": "failed",
                "code": "AGENT_INSTALL_FAILED",
                "error": format!("agent install failed with status {}", out.status),
                "stderr": String::from_utf8_lossy(&out.stderr).to_string(),
                "command": cmd_vec,
            })),
        ),
        Err(err) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({
                "agent": spec.id,
                "status": "failed",
                "code": "AGENT_INSTALL_FAILED",
                "error": err.to_string(),
                "command": cmd_vec,
            })),
        ),
    }
}

#[derive(Deserialize)]
pub(super) struct CreateWorkspaceRequest {
    name: Option<String>,
    path: PathBuf,
    org_id: Option<String>,
    #[serde(default = "default_local_mode")]
    mode: String,
}

fn default_local_mode() -> String {
    "local".to_string()
}

pub(super) async fn list_workspaces_handler(State(state): State<DesktopDaemonState>) -> Json<Value> {
    let guard = state.workspaces.read().await;
    let items: Vec<&DesktopWorkspace> = guard.values().collect();
    Json(json!({ "workspaces": items }))
}

pub(super) async fn create_workspace_handler(
    State(state): State<DesktopDaemonState>,
    Json(req): Json<CreateWorkspaceRequest>,
) -> impl IntoResponse {
    let req_path = req.path.clone();
    let home_dir = state.home_dir.clone();
    let (is_dir, is_unsafe) = tokio::task::spawn_blocking(move || {
        (req_path.is_dir(), is_unsafe_workspace_root(&req_path, &home_dir))
    })
    .await
    .unwrap_or((false, true));
    if !is_dir {
        return error_response(
            StatusCode::BAD_REQUEST,
            "WORKSPACE_PATH_INVALID",
            format!("workspace path does not exist: {}", req.path.display()),
        );
    }
    if is_unsafe {
        return error_response(
            StatusCode::BAD_REQUEST,
            "WORKSPACE_UNSAFE_ROOT",
            "please select a specific project folder rather than your home directory or filesystem root",
        );
    }
    let ws = match state
        .build_workspace_async(req.path, req.name, req.org_id, req.mode, None)
        .await
    {
        Ok(ws) => ws,
        Err(err) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "WORKSPACE_CREATE_FAILED",
                err.to_string(),
            );
        }
    };
    state.workspaces.write().await.insert(ws.id.clone(), ws.clone());
    let _ = state.save_workspace_registry().await;
    (StatusCode::CREATED, Json(json!({ "workspace": ws })))
}

pub(super) async fn delete_workspace_handler(
    State(state): State<DesktopDaemonState>,
    AxumPath(id): AxumPath<String>,
) -> impl IntoResponse {
    let removed = state.workspaces.write().await.remove(&id);
    if removed.is_none() {
        return error_response(
            StatusCode::NOT_FOUND,
            "WORKSPACE_NOT_FOUND",
            "workspace not found",
        );
    }
    let _ = state.save_workspace_registry().await;
    (StatusCode::OK, Json(json!({ "ok": true, "removed_id": id })))
}

pub(super) fn classify_tier_for_ext(ext: &str) -> &'static str {
    match ext.to_ascii_lowercase().as_str() {
        "docx" | "pptx" | "pdf" | "tex" | "bib" => "cloud_pro",
        _ => "free",
    }
}

fn collect_tree_entries(
    root: &Path,
    cur: &Path,
    policy: &SyncPolicy,
    out: &mut Vec<Value>,
    budget: &mut usize,
) {
    if *budget == 0 {
        return;
    }
    let Ok(cur_meta) = std::fs::symlink_metadata(cur) else {
        return;
    };
    if cur_meta.file_type().is_symlink() || !cur_meta.is_dir() {
        return;
    }
    let Ok(rd) = std::fs::read_dir(cur) else {
        return;
    };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for ent in entries {
        if *budget == 0 {
            break;
        }
        let name = ent.file_name().to_string_lossy().to_string();
        if is_ignored_dir_name(&name) {
            continue;
        }
        let path = ent.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let Ok(rel) = path.strip_prefix(root) else {
            continue;
        };
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        let is_dir = meta.is_dir();
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string();
        let sync_mode = policy.mode_for_path(&rel_str);
        *budget -= 1;
        out.push(json!({
            "path": rel_str,
            "name": name,
            "is_dir": is_dir,
            "ext": ext,
            "sync_mode": sync_mode,
            "tier_required": if is_dir { "free" } else { classify_tier_for_ext(&ext) },
        }));
        if is_dir {
            collect_tree_entries(root, &path, policy, out, budget);
        }
    }
}

#[derive(Debug, Deserialize, Default)]
pub(super) struct RepoQuery {
    repo: Option<String>,
}

pub(super) fn resolve_repo_root(
    ws: &DesktopWorkspace,
    repo: Option<&str>,
) -> Result<(PathBuf, Option<String>), (StatusCode, Json<Value>)> {
    let trimmed = repo.map(str::trim).filter(|s| !s.is_empty());
    let Some(repo_rel) = trimmed else {
        let meta = std::fs::symlink_metadata(&ws.path).map_err(|e| {
            error_response(
                StatusCode::NOT_FOUND,
                "WORKSPACE_UNAVAILABLE",
                format!("workspace root unavailable: {e}"),
            )
        })?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(error_response(
                StatusCode::FORBIDDEN,
                "FORBIDDEN_SYMLINK",
                "workspace root must be a real directory (not a symlink)",
            ));
        }
        let canon = ws.path.canonicalize().map_err(|e| {
            error_response(
                StatusCode::NOT_FOUND,
                "WORKSPACE_UNAVAILABLE",
                format!("workspace root unavailable: {e}"),
            )
        })?;
        return Ok((canon, None));
    };
    let candidate = resolve_workspace_file_path(&ws.path, repo_rel)?;
    let meta = std::fs::symlink_metadata(&candidate).map_err(|_| {
        error_response(
            StatusCode::BAD_REQUEST,
            "REPO_NOT_FOUND",
            format!("repo directory not found: {repo_rel}"),
        )
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            "REPO_NOT_FOUND",
            format!("repo directory not found or is a symlink: {repo_rel}"),
        ));
    }
    let norm = repo_rel.trim_start_matches("./").trim_end_matches('/').to_string();
    Ok((candidate, Some(norm)))
}

pub(super) async fn resolve_repo_root_async(
    ws: &DesktopWorkspace,
    repo: Option<&str>,
) -> Result<(PathBuf, Option<String>), (StatusCode, Json<Value>)> {
    let ws_owned = ws.clone();
    let repo_owned = repo.map(str::to_string);
    tokio::task::spawn_blocking(move || resolve_repo_root(&ws_owned, repo_owned.as_deref()))
        .await
        .map_err(|e| {
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "INTERNAL_ERROR",
                format!("resolve_repo_root task failed: {e}"),
            )
        })?
}

pub(super) async fn workspace_tree_handler(
    State(state): State<DesktopDaemonState>,
    AxumPath(ws_id): AxumPath<String>,
    Query(q): Query<RepoQuery>,
) -> impl IntoResponse {
    let ws = {
        let guard = state.workspaces.read().await;
        guard.get(&ws_id).cloned()
    };
    let Some(ws) = ws else {
        return error_response(
            StatusCode::NOT_FOUND,
            "WORKSPACE_NOT_FOUND",
            "workspace not found",
        );
    };
    let (scan_root, active_repo) = match resolve_repo_root_async(&ws, q.repo.as_deref()).await {
        Ok(res) => res,
        Err(resp) => return resp,
    };
    let ws_path = ws.path.clone();
    let sync_policy = ws.sync_policy.clone();
    let entries = match tokio::task::spawn_blocking(move || {
        let mut entries = Vec::new();
        let mut budget = 1000usize;
        collect_tree_entries(&ws_path, &scan_root, &sync_policy, &mut entries, &mut budget);
        entries
    })
    .await
    {
        Ok(entries) => entries,
        Err(err) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "TREE_SCAN_FAILED",
                format!("workspace tree scan failed: {err}"),
            );
        }
    };
    (
        StatusCode::OK,
        Json(json!({
            "workspace_id": ws.id,
            "repo": active_repo,
            "sync_policy": ws.sync_policy,
            "entries": entries,
        })),
    )
}

pub(super) async fn get_sync_policy_handler(
    State(state): State<DesktopDaemonState>,
    AxumPath(ws_id): AxumPath<String>,
) -> impl IntoResponse {
    let guard = state.workspaces.read().await;
    let Some(ws) = guard.get(&ws_id) else {
        return error_response(
            StatusCode::NOT_FOUND,
            "WORKSPACE_NOT_FOUND",
            "workspace not found",
        );
    };
    (
        StatusCode::OK,
        Json(json!({ "workspace_id": ws.id, "sync_policy": ws.sync_policy })),
    )
}

pub(super) async fn patch_sync_policy_handler(
    State(state): State<DesktopDaemonState>,
    AxumPath(ws_id): AxumPath<String>,
    Json(policy): Json<SyncPolicy>,
) -> impl IntoResponse {
    let previous_policy = {
        let mut guard = state.workspaces.write().await;
        let Some(ws) = guard.get_mut(&ws_id) else {
            return error_response(
                StatusCode::NOT_FOUND,
                "WORKSPACE_NOT_FOUND",
                "workspace not found",
            );
        };
        let prev = ws.sync_policy.clone();
        ws.sync_policy = policy.clone();
        prev
    };
    let state_save = state.clone();
    let ws_id_save = ws_id.clone();
    let policy_save = policy.clone();
    let save_res = tokio::task::spawn_blocking(move || {
        state_save.save_sync_policy(&ws_id_save, &policy_save)
    })
    .await;
    match save_res {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            let mut guard = state.workspaces.write().await;
            if let Some(ws) = guard.get_mut(&ws_id) {
                ws.sync_policy = previous_policy;
            }
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "SYNC_POLICY_SAVE_FAILED",
                err.to_string(),
            );
        }
        Err(err) => {
            let mut guard = state.workspaces.write().await;
            if let Some(ws) = guard.get_mut(&ws_id) {
                ws.sync_policy = previous_policy;
            }
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "SYNC_POLICY_SAVE_FAILED",
                err.to_string(),
            );
        }
    }
    (
        StatusCode::OK,
        Json(json!({ "workspace_id": ws_id, "sync_policy": policy })),
    )
}

pub(super) async fn workspace_cloud_status_handler(
    State(state): State<DesktopDaemonState>,
    AxumPath(ws_id): AxumPath<String>,
) -> impl IntoResponse {
    let ws = {
        let guard = state.workspaces.read().await;
        guard.get(&ws_id).cloned()
    };
    let Some(ws) = ws else {
        return error_response(
            StatusCode::NOT_FOUND,
            "WORKSPACE_NOT_FOUND",
            "workspace not found",
        );
    };

    let rt_dir = state.runtime_dir.clone();
    let ws_path = ws.path.clone();
    let binding = tokio::task::spawn_blocking(move || {
        resolve_cloud_binding_for_workspace(&rt_dir, &ws_path)
    })
    .await
    .ok()
    .flatten();
    let (remote_status, remote_error) = if let Some(ref b) = binding {
        match crate::cloud::client::cloud_http_json_checked(
            "GET",
            &b.endpoint,
            &format!("/v1/status?org_id={}", b.org_id),
            Some(&b.api_key),
            &[
                ("X-Aegis-Org", &b.org_id),
                ("X-Aegis-Workspace", &b.workspace_id),
            ],
            None,
        )
        .await
        {
            Ok(val) => (Some(val), None),
            Err(err) => (None, Some(err.to_string())),
        }
    } else {
        (None, None)
    };

    (
        StatusCode::OK,
        Json(json!({
            "workspace_id": ws.id,
            "mode": ws.mode,
            "cloud_bound": binding.is_some(),
            "cloud_endpoint": binding.as_ref().map(|b| b.endpoint.clone()),
            "cloud_org_id": binding.as_ref().map(|b| b.org_id.clone()),
            "cloud_workspace_id": binding.as_ref().map(|b| b.workspace_id.clone()),
            "sync_policy": ws.sync_policy,
            "remote_status": remote_status,
            "remote_error": remote_error,
        })),
    )
}

pub(super) async fn workspace_cloud_sync_handler(
    State(state): State<DesktopDaemonState>,
    AxumPath(ws_id): AxumPath<String>,
    _body: axum::body::Bytes,
) -> impl IntoResponse {
    let ws = {
        let guard = state.workspaces.read().await;
        guard.get(&ws_id).cloned()
    };
    let Some(ws) = ws else {
        return error_response(
            StatusCode::NOT_FOUND,
            "WORKSPACE_NOT_FOUND",
            "workspace not found",
        );
    };
    let rt_dir = state.runtime_dir.clone();
    let ws_path = ws.path.clone();
    let binding = tokio::task::spawn_blocking(move || {
        resolve_cloud_binding_for_workspace(&rt_dir, &ws_path)
    })
    .await
    .ok()
    .flatten();
    let Some(binding) = binding else {
        return error_response(
            StatusCode::BAD_REQUEST,
            "WORKSPACE_NOT_CLOUD_BOUND",
            "workspace is not bound to Aegis Cloud",
        );
    };

    match sync_workspace_bundle_to_cloud(&ws, &binding).await {
        Ok(outcome) => (
            StatusCode::OK,
            Json(json!({
                "status": "synced",
                "workspace_id": ws.id,
                "cloud_workspace_id": binding.workspace_id,
                "uploaded_files_count": outcome.uploaded_files_count,
                "cloud_crdt_count": outcome.stats.cloud_crdt,
                "cloud_blob_count": outcome.stats.cloud_blob,
                "skipped_local_only_count": outcome.stats.skipped_local_only,
                "remote": outcome.remote,
            })),
        ),
        Err(err) => error_response(
            StatusCode::BAD_GATEWAY,
            "CLOUD_SYNC_FAILED",
            err.to_string(),
        ),
    }
}

#[derive(Debug, Deserialize)]
pub(super) struct FilePathQuery {
    path: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct WriteFileRequest {
    path: String,
    content: String,
}

fn validate_workspace_rel_path(rel: &str) -> Result<PathBuf, (StatusCode, Json<Value>)> {
    let trimmed = rel.trim();
    if trimmed.is_empty() || Path::new(trimmed).is_absolute() {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            "INVALID_PATH",
            "relative workspace path required",
        ));
    }
    if trimmed.contains('\\') || trimmed.starts_with('/') {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            "INVALID_PATH",
            "relative workspace path required",
        ));
    }
    for seg in trimmed.split('/') {
        if seg.is_empty() {
            return Err(error_response(
                StatusCode::BAD_REQUEST,
                "INVALID_PATH",
                "empty path component is forbidden",
            ));
        }
        if seg == "." || seg == ".." {
            return Err(error_response(
                StatusCode::FORBIDDEN,
                "FORBIDDEN_PATH",
                "path traversal is forbidden",
            ));
        }
    }
    let mut clean = PathBuf::new();
    for comp in Path::new(trimmed).components() {
        match comp {
            std::path::Component::Normal(seg) => {
                if seg.is_empty() {
                    return Err(error_response(
                        StatusCode::BAD_REQUEST,
                        "INVALID_PATH",
                        "empty path component is forbidden",
                    ));
                }
                clean.push(seg);
            }
            std::path::Component::ParentDir
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_)
            | std::path::Component::CurDir => {
                return Err(error_response(
                    StatusCode::FORBIDDEN,
                    "FORBIDDEN_PATH",
                    "path traversal is forbidden",
                ));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            "INVALID_PATH",
            "relative workspace path required",
        ));
    }
    if aos_core::security::is_dotenv_secret_path(trimmed)
        || aos_core::security::is_git_internal_path(trimmed)
    {
        return Err(error_response(
            StatusCode::FORBIDDEN,
            "FORBIDDEN_PATH",
            "access to .env secrets or .git internals is forbidden",
        ));
    }
    Ok(clean)
}

fn resolve_workspace_file_path(
    ws_root: &Path,
    rel: &str,
) -> Result<PathBuf, (StatusCode, Json<Value>)> {
    let clean_rel = validate_workspace_rel_path(rel)?;
    let root_meta = std::fs::symlink_metadata(ws_root).map_err(|e| {
        error_response(
            StatusCode::NOT_FOUND,
            "WORKSPACE_UNAVAILABLE",
            format!("workspace root unavailable: {e}"),
        )
    })?;
    if root_meta.file_type().is_symlink() {
        return Err(error_response(
            StatusCode::FORBIDDEN,
            "FORBIDDEN_SYMLINK",
            "workspace root must not be a symlink",
        ));
    }
    let root_canon = ws_root.canonicalize().map_err(|e| {
        error_response(
            StatusCode::NOT_FOUND,
            "WORKSPACE_UNAVAILABLE",
            format!("workspace root unavailable: {e}"),
        )
    })?;
    let mut cur = root_canon.clone();
    let mut remaining = Vec::new();
    let mut hit_missing = false;
    for comp in clean_rel.components() {
        if hit_missing {
            remaining.push(comp);
            continue;
        }
        cur.push(comp);
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(error_response(
                        StatusCode::FORBIDDEN,
                        "FORBIDDEN_SYMLINK",
                        "symlinked path component forbidden",
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                cur.pop();
                remaining.push(comp);
                hit_missing = true;
            }
            Err(e) => {
                return Err(error_response(
                    StatusCode::BAD_REQUEST,
                    "INVALID_PATH",
                    format!("invalid target path: {e}"),
                ));
            }
        }
    }
    let resolved_base = cur.canonicalize().map_err(|e| {
        error_response(
            StatusCode::FORBIDDEN,
            "FORBIDDEN_PATH",
            format!("failed canonicalizing path: {e}"),
        )
    })?;
    if !resolved_base.starts_with(&root_canon) {
        return Err(error_response(
            StatusCode::FORBIDDEN,
            "FORBIDDEN_PATH",
            "resolved path escapes workspace root",
        ));
    }
    let mut out = resolved_base;
    for comp in remaining {
        out.push(comp);
    }
    Ok(out)
}

pub(super) async fn read_workspace_file_handler(
    State(state): State<DesktopDaemonState>,
    AxumPath(id): AxumPath<String>,
    Query(q): Query<FilePathQuery>,
) -> Response {
    let ws = {
        let guard = state.workspaces.read().await;
        guard.get(&id).cloned()
    };
    let Some(ws) = ws else {
        return error_response(
            StatusCode::NOT_FOUND,
            "WORKSPACE_NOT_FOUND",
            "workspace not found",
        )
        .into_response();
    };
    let rel_path = match validate_workspace_rel_path(&q.path) {
        Ok(p) => p,
        Err(resp) => return resp.into_response(),
    };
    let ws_path = ws.path.clone();
    let read_res = tokio::task::spawn_blocking(move || {
        aos_core::security::read_file_no_symlink_under_root(&ws_path, &rel_path)
    })
    .await;
    let bytes = match read_res {
        Ok(Ok(b)) => b,
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            return error_response(
                StatusCode::FORBIDDEN,
                "FILE_FORBIDDEN",
                format!("forbidden reading file: {e}"),
            )
            .into_response();
        }
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            return error_response(
                StatusCode::NOT_FOUND,
                "FILE_NOT_FOUND",
                format!("failed reading file: {e}"),
            )
            .into_response();
        }
        Ok(Err(e)) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "FILE_READ_FAILED",
                format!("failed reading file: {e}"),
            )
            .into_response();
        }
        Err(e) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "FILE_READ_FAILED",
                format!("failed reading file: {e}"),
            )
            .into_response();
        }
    };
    match String::from_utf8(bytes) {
        Ok(content) => Json(json!({ "path": q.path, "content": content })).into_response(),
        Err(e) => error_response(
            StatusCode::BAD_REQUEST,
            "FILE_NOT_UTF8",
            format!("file is not valid UTF-8: {e}"),
        )
        .into_response(),
    }
}

pub(super) async fn write_workspace_file_handler(
    State(state): State<DesktopDaemonState>,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<WriteFileRequest>,
) -> Response {
    let ws = {
        let guard = state.workspaces.read().await;
        guard.get(&id).cloned()
    };
    let Some(ws) = ws else {
        return error_response(
            StatusCode::NOT_FOUND,
            "WORKSPACE_NOT_FOUND",
            "workspace not found",
        )
        .into_response();
    };
    let rel_path = match validate_workspace_rel_path(&req.path) {
        Ok(p) => p,
        Err(resp) => return resp.into_response(),
    };
    let ws_path = ws.path.clone();
    let bytes = req.content.into_bytes();
    let write_res = tokio::task::spawn_blocking(move || {
        aos_core::security::write_file_no_symlink_under_root(&ws_path, &rel_path, &bytes)
    })
    .await;
    match write_res {
        Ok(Ok(())) => Json(json!({ "ok": true, "path": req.path })).into_response(),
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::PermissionDenied => error_response(
            StatusCode::FORBIDDEN,
            "FILE_FORBIDDEN",
            format!("forbidden writing file: {e}"),
        )
        .into_response(),
        Ok(Err(e)) => error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "FILE_WRITE_FAILED",
            format!("failed writing file: {e}"),
        )
        .into_response(),
        Err(e) => error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "FILE_WRITE_FAILED",
            format!("failed writing file: {e}"),
        )
        .into_response(),
    }
}

pub(super) async fn find_pending_cow_session(
    state: &DesktopDaemonState,
    target_dir: &Path,
    explicit_session_id: Option<&str>,
) -> Option<(String, PathBuf, Vec<aos_core::FileDiffEntry>, String)> {
    let (canon_target, candidates) = if let Some(sid) =
        explicit_session_id.map(str::trim).filter(|s| !s.is_empty())
    {
        let rt_dir = state.runtime_dir.clone();
        let tdir = target_dir.to_path_buf();
        let sid_owned = sid.to_string();
        tokio::task::spawn_blocking(move || {
            let canon_target = std::fs::canonicalize(&tdir).unwrap_or(tdir);
            let mut candidates = Vec::new();
            if let Ok(Some((_dir, val))) = crate::launcher::load_session_by_id(&rt_dir, &sid_owned)
            {
                candidates.push((sid_owned, val));
            }
            (canon_target, candidates)
        })
        .await
        .ok()?
    } else {
        let tracked_sid = {
            let tdir = target_dir.to_path_buf();
            let canon = tokio::task::spawn_blocking(move || {
                std::fs::canonicalize(&tdir).unwrap_or(tdir)
            })
            .await
            .ok()?;
            state.workspace_sessions.read().await.get(&canon).cloned()
        };
        let rt_dir = state.runtime_dir.clone();
        let tdir = target_dir.to_path_buf();
        tokio::task::spawn_blocking(move || {
            let canon_target = std::fs::canonicalize(&tdir).unwrap_or(tdir);
            let mut candidates: Vec<(String, Value)> = Vec::new();
            let mut seen = BTreeSet::new();
            if let Some(tracked_sid) = tracked_sid {
                if let Ok(Some((_dir, val))) =
                    crate::launcher::load_session_by_id(&rt_dir, &tracked_sid)
                {
                    if seen.insert(tracked_sid.clone()) {
                        candidates.push((tracked_sid, val));
                    }
                }
            }
            for (_dir, val) in
                crate::launcher::list_sessions_for_workspace(&rt_dir, &canon_target)
            {
                let Some(sid) = val.get("session_id").and_then(|v| v.as_str()) else {
                    continue;
                };
                if seen.insert(sid.to_string()) {
                    candidates.push((sid.to_string(), val));
                }
            }
            (canon_target, candidates)
        })
        .await
        .ok()?
    };

    for (sid, val) in candidates {
        let status = val.get("status").and_then(|v| v.as_str()).unwrap_or("");
        if status == "committed" || status == "discarded" {
            continue;
        }
        let Some(shadow_str) = val.get("shadow").and_then(|v| v.as_str()) else {
            continue;
        };
        let shadow_path = PathBuf::from(shadow_str);
        if !shadow_path.is_dir() {
            continue;
        }
        let Ok(diffs) = CoWWorkspace::diff_dirs(&canon_target, &shadow_path, None).await else {
            continue;
        };
        if diffs.is_empty() && explicit_session_id.is_none() {
            continue;
        }
        let Ok((_ev, evidence_hash)) = crate::launcher::approval_evidence(&diffs) else {
            continue;
        };
        return Some((sid, shadow_path, diffs, evidence_hash));
    }
    None
}

pub(super) async fn workspace_sessions_handler(
    State(state): State<DesktopDaemonState>,
    AxumPath(id): AxumPath<String>,
    Query(q): Query<RepoQuery>,
) -> Response {
    let ws = {
        let guard = state.workspaces.read().await;
        guard.get(&id).cloned()
    };
    let Some(ws) = ws else {
        return error_response(
            StatusCode::NOT_FOUND,
            "WORKSPACE_NOT_FOUND",
            "workspace not found",
        )
        .into_response();
    };
    let (target_dir, active_repo) = match resolve_repo_root_async(&ws, q.repo.as_deref()).await {
        Ok(res) => res,
        Err(resp) => return resp.into_response(),
    };
    let rt_dir = state.runtime_dir.clone();
    let tdir = target_dir.clone();
    let items: Vec<Value> = tokio::task::spawn_blocking(move || {
        crate::launcher::list_sessions_for_workspace(&rt_dir, &tdir)
            .into_iter()
            .take(20)
            .map(|(_dir, val)| {
                json!({
                    "session_id": val.get("session_id").cloned().unwrap_or(Value::Null),
                    "status": val.get("status").cloned().unwrap_or(Value::Null),
                    "enforcement": val.get("enforcement").cloned().unwrap_or(Value::Null),
                    "agent_id": val.get("agent_id").cloned().unwrap_or(Value::Null),
                    "created_at_ms": val.get("created_at_ms").cloned().unwrap_or(Value::Null),
                    "shadow": val.get("shadow").cloned().unwrap_or(Value::Null),
                })
            })
            .collect()
    })
    .await
    .unwrap_or_default();
    Json(json!({
        "workspace_id": id,
        "repo": active_repo,
        "sessions": items,
    }))
    .into_response()
}

pub(super) async fn workspace_diff_handler(
    State(state): State<DesktopDaemonState>,
    AxumPath(id): AxumPath<String>,
    Query(q): Query<RepoQuery>,
) -> Response {
    let ws = {
        let guard = state.workspaces.read().await;
        guard.get(&id).cloned()
    };
    let Some(ws) = ws else {
        return error_response(
            StatusCode::NOT_FOUND,
            "WORKSPACE_NOT_FOUND",
            "workspace not found",
        )
        .into_response();
    };
    let (target_dir, active_repo) = match resolve_repo_root_async(&ws, q.repo.as_deref()).await {
        Ok(res) => res,
        Err(resp) => return resp.into_response(),
    };
    let tdir_git = target_dir.clone();
    let is_git_repo = tokio::task::spawn_blocking(move || tdir_git.join(".git").exists())
        .await
        .unwrap_or(false);

    if let Some((sid, _shadow, diffs, evidence_hash)) =
        find_pending_cow_session(&state, &target_dir, None).await
    {
        let changed_files: Vec<String> = diffs
            .iter()
            .map(|d| format!("{} {}", d.change_type.short_label(), d.relative_path))
            .collect();
        let diff_text = diffs
            .iter()
            .filter_map(|d| d.preview_diff.as_deref())
            .collect::<Vec<_>>()
            .join("\n");
        return Json(json!({
            "repo": active_repo,
            "source": "cow_shadow",
            "session_id": sid,
            "evidence_hash": format!("sha256:{evidence_hash}"),
            "is_git_repo": is_git_repo,
            "changed_files": changed_files,
            "diff_text": diff_text,
        }))
        .into_response();
    }

    if !is_git_repo {
        return Json(json!({
            "repo": active_repo,
            "source": "git",
            "session_id": null,
            "evidence_hash": null,
            "is_git_repo": false,
            "changed_files": Vec::<String>::new(),
            "diff_text": "",
        }))
        .into_response();
    }
    let output = tokio::process::Command::new("git")
        .args(["diff", "--no-color"])
        .current_dir(&target_dir)
        .output()
        .await;
    let status_out = tokio::process::Command::new("git")
        .args(["status", "--short"])
        .current_dir(&target_dir)
        .output()
        .await;
    let diff_text = output
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();
    let changed_files: Vec<String> = status_out
        .ok()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty())
                .collect()
        })
        .unwrap_or_default();
    Json(json!({
        "repo": active_repo,
        "source": "git",
        "session_id": null,
        "evidence_hash": null,
        "is_git_repo": true,
        "changed_files": changed_files,
        "diff_text": diff_text,
    }))
    .into_response()
}

#[derive(Debug, Deserialize, Default)]
pub(super) struct CommitWorkspaceRequest {
    repo: Option<String>,
    message: Option<String>,
    #[serde(default)]
    paths: Vec<String>,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    expected_diff_hash: Option<String>,
    #[serde(default)]
    allow_sensitive: bool,
}

#[derive(Debug, Deserialize, Default)]
pub(super) struct RollbackWorkspaceRequest {
    repo: Option<String>,
    #[serde(default)]
    paths: Vec<String>,
    #[serde(default)]
    session_id: Option<String>,
}

fn sanitize_repo_rel_paths(
    target_dir: &Path,
    active_repo: Option<&str>,
    paths: &[String],
) -> Result<Vec<String>, (StatusCode, Json<Value>)> {
    let mut sanitized = Vec::with_capacity(paths.len());
    for raw in paths {
        let mut rel = raw.trim().trim_start_matches("./").to_string();
        if let Some(repo_prefix) = active_repo {
            let prefix = format!("{repo_prefix}/");
            if let Some(stripped) = rel.strip_prefix(&prefix) {
                rel = stripped.to_string();
            }
        }
        let _ = resolve_workspace_file_path(target_dir, &rel)?;
        sanitized.push(rel);
    }
    Ok(sanitized)
}

pub(super) async fn workspace_commit_handler(
    State(state): State<DesktopDaemonState>,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<CommitWorkspaceRequest>,
) -> Response {
    let ws = {
        let guard = state.workspaces.read().await;
        guard.get(&id).cloned()
    };
    let Some(ws) = ws else {
        return error_response(
            StatusCode::NOT_FOUND,
            "WORKSPACE_NOT_FOUND",
            "workspace not found",
        )
        .into_response();
    };
    let (target_dir, active_repo) = match resolve_repo_root_async(&ws, req.repo.as_deref()).await {
        Ok(res) => res,
        Err(resp) => return resp.into_response(),
    };
    let tdir_san = target_dir.clone();
    let repo_san = active_repo.clone();
    let paths_san = req.paths.clone();
    let clean_paths = match tokio::task::spawn_blocking(move || {
        sanitize_repo_rel_paths(&tdir_san, repo_san.as_deref(), &paths_san)
    })
    .await
    {
        Ok(Ok(p)) => p,
        Ok(Err(resp)) => return resp.into_response(),
        Err(e) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "PATH_VALIDATION_FAILED",
                format!("path validation failed: {e}"),
            )
            .into_response();
        }
    };

    if let Some((sid, _shadow, diffs, _hash)) =
        find_pending_cow_session(&state, &target_dir, req.session_id.as_deref()).await
    {
        if diffs.is_empty() {
            return Json(json!({
                "ok": true,
                "committed": false,
                "source": "cow_shadow",
                "session_id": sid,
                "repo": active_repo,
                "summary": "No CoW shadow changes to land",
            }))
            .into_response();
        }
        let filter = (!clean_paths.is_empty()).then_some(clean_paths);
        match crate::launcher::commit_with_expected_hash(
            &state.runtime_dir,
            Some(&sid),
            filter,
            req.allow_sensitive,
            true,
            req.expected_diff_hash.as_deref(),
        )
        .await
        {
            Ok(()) => {
                let tdir_canon = target_dir.clone();
                let canon_target = tokio::task::spawn_blocking(move || {
                    std::fs::canonicalize(&tdir_canon).unwrap_or(tdir_canon)
                })
                .await
                .unwrap_or_else(|_| target_dir.clone());
                let mut sessions_guard = state.workspace_sessions.write().await;
                if sessions_guard.get(&canon_target).map(String::as_str) == Some(sid.as_str()) {
                    sessions_guard.remove(&canon_target);
                }
                return Json(json!({
                    "ok": true,
                    "committed": true,
                    "source": "cow_shadow",
                    "session_id": sid,
                    "repo": active_repo,
                    "summary": format!("Landed {} CoW shadow change(s) to host ({sid})", diffs.len()),
                }))
                .into_response();
            }
            Err(e) => {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "COW_COMMIT_FAILED",
                    e.to_string(),
                )
                .into_response();
            }
        }
    }

    if !target_dir.join(".git").exists() {
        return error_response(
            StatusCode::BAD_REQUEST,
            "NOT_A_GIT_REPO",
            "no pending CoW shadow session and target directory is not a git repository",
        )
        .into_response();
    }

    let mut add_cmd = tokio::process::Command::new("git");
    if clean_paths.is_empty() {
        add_cmd.args(["add", "-A"]);
    } else {
        add_cmd.arg("add").arg("--").args(&clean_paths);
    }
    let add_out = add_cmd.current_dir(&target_dir).output().await;
    match add_out {
        Ok(out) if out.status.success() => {}
        Ok(out) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "GIT_ADD_FAILED",
                format!("git add failed: {}", String::from_utf8_lossy(&out.stderr)),
            )
            .into_response();
        }
        Err(e) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "GIT_ADD_FAILED",
                format!("git add failed: {e}"),
            )
            .into_response();
        }
    }

    let status_out = tokio::process::Command::new("git")
        .args(["status", "--porcelain"])
        .current_dir(&target_dir)
        .output()
        .await;
    let has_changes = status_out
        .as_ref()
        .is_ok_and(|o| !String::from_utf8_lossy(&o.stdout).trim().is_empty());
    if !has_changes {
        return Json(json!({
            "ok": true,
            "committed": false,
            "source": "git",
            "repo": active_repo,
            "summary": "No changes to commit",
        }))
        .into_response();
    }

    let message = req
        .message
        .as_deref()
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .unwrap_or("Aegis Desktop: accept workspace changes");
    let commit_out = tokio::process::Command::new("git")
        .args(["commit", "-m", message])
        .current_dir(&target_dir)
        .output()
        .await;
    match commit_out {
        Ok(out) if out.status.success() => {
            let head_out = tokio::process::Command::new("git")
                .args(["rev-parse", "--short", "HEAD"])
                .current_dir(&target_dir)
                .output()
                .await;
            let commit_hash = head_out
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
            Json(json!({
                "ok": true,
                "committed": true,
                "source": "git",
                "repo": active_repo,
                "commit_hash": commit_hash,
                "summary": String::from_utf8_lossy(&out.stdout).trim().to_string(),
            }))
            .into_response()
        }
        Ok(out) => error_response(
            StatusCode::BAD_REQUEST,
            "GIT_COMMIT_FAILED",
            format!(
                "git commit failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        )
        .into_response(),
        Err(e) => error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "GIT_COMMIT_FAILED",
            format!("git commit failed: {e}"),
        )
        .into_response(),
    }
}

pub(super) async fn workspace_rollback_handler(
    State(state): State<DesktopDaemonState>,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<RollbackWorkspaceRequest>,
) -> Response {
    let ws = {
        let guard = state.workspaces.read().await;
        guard.get(&id).cloned()
    };
    let Some(ws) = ws else {
        return error_response(
            StatusCode::NOT_FOUND,
            "WORKSPACE_NOT_FOUND",
            "workspace not found",
        )
        .into_response();
    };
    let (target_dir, active_repo) = match resolve_repo_root_async(&ws, req.repo.as_deref()).await {
        Ok(res) => res,
        Err(resp) => return resp.into_response(),
    };

    if let Some((sid, _shadow, diffs, _hash)) =
        find_pending_cow_session(&state, &target_dir, req.session_id.as_deref()).await
    {
        let rt_dir = state.runtime_dir.clone();
        let sid_discard = sid.clone();
        let discard_res =
            tokio::task::spawn_blocking(move || crate::launcher::discard(&rt_dir, Some(&sid_discard)))
                .await;
        match discard_res {
            Ok(Ok(())) => {
                let tdir_canon = target_dir.clone();
                let canon_target = tokio::task::spawn_blocking(move || {
                    std::fs::canonicalize(&tdir_canon).unwrap_or(tdir_canon)
                })
                .await
                .unwrap_or_else(|_| target_dir.clone());
                let mut sessions_guard = state.workspace_sessions.write().await;
                if sessions_guard.get(&canon_target).map(String::as_str) == Some(sid.as_str()) {
                    sessions_guard.remove(&canon_target);
                }
                return Json(json!({
                    "ok": true,
                    "source": "cow_shadow",
                    "session_id": sid,
                    "repo": active_repo,
                    "restored_paths": diffs.into_iter().map(|d| d.relative_path).collect::<Vec<_>>(),
                }))
                .into_response();
            }
            Ok(Err(e)) => {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "COW_DISCARD_FAILED",
                    format!("discard CoW shadow failed: {e}"),
                )
                .into_response();
            }
            Err(e) => {
                return error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "COW_DISCARD_FAILED",
                    format!("discard CoW shadow task failed: {e}"),
                )
                .into_response();
            }
        }
    }

    let tdir_git = target_dir.clone();
    let is_git_repo = tokio::task::spawn_blocking(move || tdir_git.join(".git").exists())
        .await
        .unwrap_or(false);
    if !is_git_repo {
        return error_response(
            StatusCode::BAD_REQUEST,
            "NOT_A_GIT_REPO",
            "no pending CoW shadow session and target directory is not a git repository",
        )
        .into_response();
    }
    let tdir_san = target_dir.clone();
    let repo_san = active_repo.clone();
    let paths_san = req.paths.clone();
    let clean_paths = match tokio::task::spawn_blocking(move || {
        sanitize_repo_rel_paths(&tdir_san, repo_san.as_deref(), &paths_san)
    })
    .await
    {
        Ok(Ok(p)) => p,
        Ok(Err(resp)) => return resp.into_response(),
        Err(e) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "PATH_VALIDATION_FAILED",
                format!("path validation failed: {e}"),
            )
            .into_response();
        }
    };

    let mut checkout_cmd = tokio::process::Command::new("git");
    checkout_cmd.arg("checkout").arg("--");
    if clean_paths.is_empty() {
        checkout_cmd.arg(".");
    } else {
        checkout_cmd.args(&clean_paths);
    }
    match checkout_cmd.current_dir(&target_dir).output().await {
        Ok(out) if out.status.success() => Json(json!({
            "ok": true,
            "source": "git",
            "repo": active_repo,
            "restored_paths": if clean_paths.is_empty() { vec![".".to_string()] } else { clean_paths },
        }))
        .into_response(),
        Ok(out) => error_response(
            StatusCode::BAD_REQUEST,
            "GIT_ROLLBACK_FAILED",
            format!(
                "git rollback failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        )
        .into_response(),
        Err(e) => error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "GIT_ROLLBACK_FAILED",
            format!("git rollback failed: {e}"),
        )
        .into_response(),
    }
}

pub(super) async fn approvals_handler(State(state): State<DesktopDaemonState>) -> Json<Value> {
    let mut org_ids: BTreeSet<String> = BTreeSet::new();
    org_ids.insert(DEFAULT_PERSONAL_ORG_ID.to_string());
    org_ids.insert("default".to_string());
    {
        let guard = state.workspaces.read().await;
        for ws in guard.values() {
            if !ws.org_id.trim().is_empty() {
                org_ids.insert(ws.org_id.clone());
            }
        }
    }
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut seen_history: BTreeSet<String> = BTreeSet::new();
    let mut combined: Vec<PendingEscalation> = Vec::new();
    for org in org_ids {
        let list = state
            .kernel
            .policy
            .list_escalations(&org)
            .await
            .unwrap_or_default();
        for item in list {
            if item.status != EscalationStatus::Pending {
                seen_history.insert(item.escalation_id);
                continue;
            }
            if seen.insert(item.escalation_id.clone()) {
                combined.push(item);
            }
        }
    }
    combined.sort_by_key(|item| std::cmp::Reverse(item.created_at_ms));
    let pending_count = combined.len();
    let history_count = seen_history.len();
    Json(json!({
        "escalations": combined,
        "pending_count": pending_count,
        "history_count": history_count,
    }))
}

#[derive(Debug, Deserialize)]
pub(super) struct DecideApprovalRequest {
    decision: String,
    ttl_secs: Option<i64>,
    approved_by: Option<String>,
}

pub(super) async fn decide_approval_handler(
    State(state): State<DesktopDaemonState>,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<DecideApprovalRequest>,
) -> Response {
    let actor = req
        .approved_by
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("desktop-user");
    match req.decision.trim().to_ascii_lowercase().as_str() {
        "approve" | "approved" => {
            let ttl_secs = match req.ttl_secs {
                Some(v) if v < 0 => {
                    return error_response(
                        StatusCode::BAD_REQUEST,
                        "INVALID_TTL",
                        "ttl_secs must be >= 0 (use 0 for a one-shot lease)",
                    )
                    .into_response();
                }
                Some(0) => 0,
                Some(v) => v.clamp(60, 86_400),
                None => 900,
            };
            match state
                .kernel
                .policy
                .approve_escalation(&id, ttl_secs, actor)
                .await
            {
                Ok(lease) => Json(json!({
                    "ok": true,
                    "decision": "approved",
                    "ttl_secs": ttl_secs,
                    "one_shot": ttl_secs == 0,
                    "lease": lease,
                }))
                .into_response(),
                Err(e) => {
                    let msg = e.to_string();
                    let (status, code) = if msg.to_ascii_lowercase().contains("not found") {
                        (StatusCode::NOT_FOUND, "APPROVAL_NOT_FOUND")
                    } else {
                        (StatusCode::BAD_REQUEST, "APPROVAL_DECIDE_FAILED")
                    };
                    error_response(status, code, msg).into_response()
                }
            }
        }
        "deny" | "denied" | "reject" => {
            match state.kernel.policy.deny_escalation(&id, actor).await {
                Ok(escalation) => Json(json!({
                    "ok": true,
                    "decision": "denied",
                    "escalation": escalation,
                }))
                .into_response(),
                Err(e) => {
                    let msg = e.to_string();
                    let (status, code) = if msg.to_ascii_lowercase().contains("not found") {
                        (StatusCode::NOT_FOUND, "APPROVAL_NOT_FOUND")
                    } else {
                        (StatusCode::BAD_REQUEST, "APPROVAL_DECIDE_FAILED")
                    };
                    error_response(status, code, msg).into_response()
                }
            }
        }
        other => error_response(
            StatusCode::BAD_REQUEST,
            "INVALID_DECISION",
            format!("invalid decision '{other}': expected 'approve' or 'deny'"),
        )
        .into_response(),
    }
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct McpInventoryQuery {
    org_id: Option<String>,
    agent_id: Option<String>,
}

fn is_valid_org_id(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 128
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

pub(super) async fn mcp_inventory_handler(
    State(state): State<DesktopDaemonState>,
    Query(q): Query<McpInventoryQuery>,
) -> Response {
    let org_id = match q.org_id.as_deref() {
        Some(raw) => {
            let trimmed = raw.trim();
            if !is_valid_org_id(trimmed) {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "INVALID_ORG_ID",
                    "org_id must be a non-empty identifier (ASCII alphanumeric, '-', '_', '.', max 128 chars)",
                )
                .into_response();
            }
            trimmed.to_string()
        }
        None => {
            let guard = state.workspaces.read().await;
            guard
                .values()
                .map(|ws| ws.org_id.trim())
                .find(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| DEFAULT_PERSONAL_ORG_ID.to_string())
        }
    };
    let agent_id = q
        .agent_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let mut inventory = state
        .kernel
        .build_installed_mcp_inventory(&org_id, agent_id)
        .await;
    if let Some(obj) = inventory.as_object_mut() {
        let servers = obj.get("servers").cloned().unwrap_or_else(|| json!([]));
        obj.insert("entries".to_string(), servers);
    }
    (StatusCode::OK, Json(inventory)).into_response()
}

#[derive(Debug, Default, Deserialize)]
struct DiskGcRequest {
    older_than_days: Option<u64>,
    include_shadows: Option<bool>,
    force_dirty: Option<bool>,
    compact_vaults: Option<bool>,
    #[serde(default)]
    keep_last: Option<usize>,
    #[serde(default)]
    max_gb: Option<f64>,
    #[serde(default)]
    compact_only: Option<bool>,
    apply: Option<bool>,
}

pub(super) async fn disk_report_handler(State(state): State<DesktopDaemonState>) -> Response {
    match crate::disk::analyze_runtime_disk(&state.runtime_dir).await {
        Ok(report) => (StatusCode::OK, Json(report)).into_response(),
        Err(err) => error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "DISK_REPORT_FAILED",
            err.to_string(),
        )
        .into_response(),
    }
}

pub(super) async fn disk_gc_handler(State(state): State<DesktopDaemonState>, body: Bytes) -> Response {
    // Allow empty body (with or without Content-Type) or `{}`/`null` as safe dry-run defaults,
    // while still rejecting malformed JSON instead of silently ignoring caller input.
    let req: DiskGcRequest = if body.iter().all(|b| b.is_ascii_whitespace()) {
        DiskGcRequest::default()
    } else {
        match serde_json::from_slice::<Option<DiskGcRequest>>(&body) {
            Ok(Some(req)) => req,
            Ok(None) => DiskGcRequest::default(),
            Err(err) => {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "INVALID_REQUEST_BODY",
                    format!("invalid request body: {err}"),
                )
                .into_response();
            }
        }
    };

    let opts = crate::disk::GcOptions {
        runtime_dir: state.runtime_dir.clone(),
        older_than_days: req
            .older_than_days
            .unwrap_or(crate::disk::DEFAULT_GC_OLDER_THAN_DAYS),
        include_shadows: req.include_shadows.unwrap_or(false),
        force_dirty: req.force_dirty.unwrap_or(false),
        compact_vaults: req.compact_vaults.unwrap_or(false),
        keep_last: req.keep_last,
        max_gb: req.max_gb,
        compact_only: req.compact_only.unwrap_or(false),
        apply: req.apply.unwrap_or(false),
        json: true,
    };

    match crate::disk::run_gc_plan(&opts).await {
        Ok(report) => (StatusCode::OK, Json(report)).into_response(),
        Err(err) => error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "DISK_GC_FAILED",
            err.to_string(),
        )
        .into_response(),
    }
}

