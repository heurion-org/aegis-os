use super::*;
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub(crate) struct SessionDiskInfo {
    pub session_id: String,
    pub raw_status: String,
    pub effective_status: String,
    pub live_running: bool,
    pub stale: bool,
    pub compacted: bool,
    pub dirty: bool,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    pub age_days: u64,
    pub session_dir_bytes: u64,
    pub cow_bytes: u64,
    pub cow_in_vault: bool,
    pub agent_home_bytes: u64,
    pub audit_bytes: u64,
    pub payload_bytes: u64,
    pub total_bytes: u64,
    pub reclaimable_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct CompactOutcome {
    pub session_id: String,
    pub path: PathBuf,
    pub reclaimed_bytes: u64,
    pub applied: bool,
    pub already_compacted: bool,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct RemoveOutcome {
    pub session_id: String,
    pub path: PathBuf,
    pub reclaimed_bytes: u64,
    pub applied: bool,
}

pub(crate) fn session_running_liveness(value: &Value) -> (bool, bool) {
    let status = value
        .get("status")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    if !status.eq_ignore_ascii_case("running") {
        return (false, false);
    }
    if let Some(pid_u64) = value.get("launcher_pid").and_then(|v| v.as_u64()) {
        if let Ok(pid) = u32::try_from(pid_u64) {
            let start_time = value.get("launcher_start_time").and_then(|v| v.as_u64());
            if aos_core::session::is_pid_alive(pid, start_time) {
                return (true, false);
            }
            return (false, true);
        }
    }
    // Legacy sessions without `launcher_pid` are treated conservatively as live.
    (true, false)
}

pub(crate) fn session_vault_cow_cleanup_dir(
    runtime_dir: &Path,
    session_dir: &Path,
) -> Option<(PathBuf, PathBuf)> {
    let cow_link = session_dir.join("cow_workspace");
    let link_meta = std::fs::symlink_metadata(&cow_link).ok()?;
    if !link_meta.file_type().is_symlink() {
        return None;
    }
    let raw_target = std::fs::read_link(&cow_link).ok()?;
    let resolved = if raw_target.is_relative() {
        session_dir.join(&raw_target)
    } else {
        raw_target
    };
    let rt_canon = std::fs::canonicalize(runtime_dir).unwrap_or_else(|_| runtime_dir.to_path_buf());
    let target_canon = std::fs::canonicalize(&resolved).ok()?;
    if !target_canon.starts_with(&rt_canon) {
        return None;
    }
    let parent = target_canon.parent()?;
    let is_launcher_session = parent
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        == Some("launcher_sessions");
    if !is_launcher_session {
        return None;
    }
    Some((target_canon.clone(), parent.to_path_buf()))
}

pub(crate) fn session_cow_dir_for_diff(runtime_dir: &Path, session_dir: &Path) -> Option<PathBuf> {
    let cow_path = session_dir.join("cow_workspace");
    let meta = std::fs::symlink_metadata(&cow_path).ok()?;
    if meta.is_dir() && !meta.file_type().is_symlink() {
        return Some(cow_path);
    }
    if meta.file_type().is_symlink() {
        if let Some((target, _)) = session_vault_cow_cleanup_dir(runtime_dir, session_dir) {
            if target.is_dir() {
                return Some(target);
            }
        }
    }
    None
}

pub(crate) fn inspect_session_disk(
    runtime_dir: &Path,
    session_dir: &Path,
    value: &Value,
) -> SessionDiskInfo {
    let session_id = value
        .get("session_id")
        .and_then(|v| v.as_str())
        .map(ToString::to_string)
        .unwrap_or_else(|| {
            session_dir
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "-".to_string())
        });
    let raw_status = value
        .get("status")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_ascii_lowercase();
    let (live_running, stale) = session_running_liveness(value);

    let created_at_ms = value
        .get("created_at_ms")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let updated_at_ms = value
        .get("updated_at_ms")
        .and_then(|v| v.as_i64())
        .unwrap_or(created_at_ms);

    let now_ms = chrono::Utc::now().timestamp_millis();
    let ref_ms = if updated_at_ms > 0 {
        updated_at_ms
    } else {
        created_at_ms
    };
    let age_days = if ref_ms > 0 && now_ms >= ref_ms {
        ((now_ms - ref_ms) as u64) / 86_400_000
    } else {
        std::fs::symlink_metadata(session_dir)
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|mt| std::time::SystemTime::now().duration_since(mt).ok())
            .map(|d| d.as_secs() / 86_400)
            .unwrap_or(0)
    };

    let session_dir_bytes = crate::disk::dir_bytes_no_symlinks(session_dir);
    let cow_path = session_dir.join("cow_workspace");
    let cow_meta = std::fs::symlink_metadata(&cow_path).ok();
    let (cow_bytes, cow_in_vault, cow_exists) = match cow_meta {
        Some(ref m) if m.file_type().is_symlink() => {
            if let Some((target, _)) = session_vault_cow_cleanup_dir(runtime_dir, session_dir) {
                (crate::disk::dir_bytes_no_symlinks(&target), true, true)
            } else {
                (0, false, false)
            }
        }
        Some(ref m) if m.is_dir() => (crate::disk::dir_bytes_no_symlinks(&cow_path), false, true),
        _ => (0, false, false),
    };

    let agent_home_path = session_dir.join("agent_home");
    let legacy_home_path = session_dir.join("home");
    let agent_home_exists = std::fs::symlink_metadata(&agent_home_path).is_ok()
        || std::fs::symlink_metadata(&legacy_home_path).is_ok();
    let agent_home_bytes = crate::disk::dir_bytes_no_symlinks(&agent_home_path)
        .saturating_add(crate::disk::dir_bytes_no_symlinks(&legacy_home_path));

    let compacted = value
        .get("compacted")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
        || (!live_running && !cow_exists && !agent_home_exists);

    let effective_status = if stale {
        "stale".to_string()
    } else if compacted && matches!(raw_status.as_str(), "exited" | "committed" | "discarded" | "failed") {
        // Keep `raw_status` accurate while marking `compacted` explicitly;
        // if status was already `compacted` or user filters by `compacted`, both work.
        raw_status.clone()
    } else {
        raw_status.clone()
    };

    let dirty = if compacted || matches!(raw_status.as_str(), "committed" | "discarded") {
        false
    } else if let Some(cow_dir) = session_cow_dir_for_diff(runtime_dir, session_dir) {
        crate::disk::shadow_has_uncommitted_diffs(&cow_dir)
    } else {
        false
    };

    let payload_bytes = cow_bytes.saturating_add(agent_home_bytes);
    let total_bytes = if cow_in_vault {
        session_dir_bytes.saturating_add(cow_bytes)
    } else {
        session_dir_bytes
    };
    let audit_bytes = if cow_in_vault {
        session_dir_bytes.saturating_sub(agent_home_bytes)
    } else {
        session_dir_bytes.saturating_sub(payload_bytes)
    };
    let reclaimable_bytes = if !live_running && !dirty && !compacted {
        payload_bytes
    } else {
        0
    };

    SessionDiskInfo {
        session_id,
        raw_status,
        effective_status,
        live_running,
        stale,
        compacted,
        dirty,
        created_at_ms,
        updated_at_ms,
        age_days,
        session_dir_bytes,
        cow_bytes,
        cow_in_vault,
        agent_home_bytes,
        audit_bytes,
        payload_bytes,
        total_bytes,
        reclaimable_bytes,
    }
}

pub(crate) fn relax_session_readonly_shims(session_dir: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let aegis_bin = session_dir.join("agent_home/.aegis-bin");
        let _ = std::fs::set_permissions(&aegis_bin, std::fs::Permissions::from_mode(0o755));
        let _ =
            std::fs::set_permissions(aegis_bin.join("git"), std::fs::Permissions::from_mode(0o755));
    }
}

pub(crate) fn remove_session_vault_cow(runtime_dir: &Path, session_dir: &Path) -> u64 {
    if let Some((target, parent)) = session_vault_cow_cleanup_dir(runtime_dir, session_dir) {
        let bytes = crate::disk::dir_bytes_no_symlinks(&target);
        let _ = std::fs::remove_dir_all(&target);
        let _ = std::fs::remove_dir_all(&parent);
        return bytes;
    }
    0
}

pub(crate) fn compact_session_dir(
    runtime_dir: &Path,
    session_dir: &Path,
    force: bool,
    dry_run: bool,
) -> anyhow::Result<CompactOutcome> {
    let meta_path = session_dir.join("session.json");
    let raw = std::fs::read_to_string(&meta_path)
        .with_context(|| format!("reading session {}", meta_path.display()))?;
    let mut value: Value = serde_json::from_str(&raw)
        .with_context(|| format!("parsing session {}", meta_path.display()))?;
    let info = inspect_session_disk(runtime_dir, session_dir, &value);

    if info.live_running {
        bail!("refusing to compact live running session '{}'", info.session_id);
    }
    if info.dirty && !force {
        bail!(
            "session '{}' has uncommitted shadow changes; run 'aegis-os diff --session {}' to inspect or pass --force",
            info.session_id,
            info.session_id
        );
    }
    if info.compacted && info.payload_bytes == 0 {
        return Ok(CompactOutcome {
            session_id: info.session_id,
            path: session_dir.to_path_buf(),
            reclaimed_bytes: 0,
            applied: false,
            already_compacted: true,
        });
    }

    if !dry_run {
        relax_session_readonly_shims(session_dir);
        let _ = remove_session_vault_cow(runtime_dir, session_dir);
        let cow_path = session_dir.join("cow_workspace");
        if let Ok(meta) = std::fs::symlink_metadata(&cow_path) {
            if meta.file_type().is_symlink() || meta.is_file() {
                std::fs::remove_file(&cow_path)
                    .with_context(|| format!("removing symlink {}", cow_path.display()))?;
            } else if meta.is_dir() {
                std::fs::remove_dir_all(&cow_path)
                    .with_context(|| format!("removing {}", cow_path.display()))?;
            }
        }
        for home_name in ["agent_home", "home"] {
            let home_path = session_dir.join(home_name);
            if let Ok(meta) = std::fs::symlink_metadata(&home_path) {
                if meta.file_type().is_symlink() || meta.is_file() {
                    std::fs::remove_file(&home_path)?;
                } else if meta.is_dir() {
                    std::fs::remove_dir_all(&home_path)
                        .with_context(|| format!("removing {}", home_path.display()))?;
                }
            }
        }
        let now_ms = chrono::Utc::now().timestamp_millis();
        value["compacted"] = json!(true);
        value["compacted_at_ms"] = json!(now_ms);
        value["reclaimed_bytes"] = json!(info.payload_bytes);
        value["updated_at_ms"] = json!(now_ms);
        if info.stale {
            value["status"] = json!("stale");
        }
        let bytes = serde_json::to_vec_pretty(&value)?;
        aos_core::session::write_bytes_atomic_synced(&meta_path, &bytes)?;
    }

    Ok(CompactOutcome {
        session_id: info.session_id,
        path: session_dir.to_path_buf(),
        reclaimed_bytes: info.payload_bytes,
        applied: !dry_run,
        already_compacted: false,
    })
}

pub(crate) fn remove_session_by_id(
    runtime_dir: &Path,
    session_id: &str,
    force: bool,
    dry_run: bool,
) -> anyhow::Result<RemoveOutcome> {
    let clean = session_id.trim();
    if clean.is_empty() || clean.contains('/') || clean.contains('\\') || clean.contains("..") {
        bail!("invalid session_id '{session_id}'");
    }
    let session_dir = runtime_dir.join("sessions").join(clean);
    let meta_path = session_dir.join("session.json");
    if !meta_path.is_file() {
        bail!("session '{}' not found under {}", clean, runtime_dir.display());
    }
    let raw = std::fs::read_to_string(&meta_path)?;
    let value: Value = serde_json::from_str(&raw)?;
    let info = inspect_session_disk(runtime_dir, &session_dir, &value);

    if info.live_running {
        bail!("refusing to remove live running session '{}'", info.session_id);
    }
    if info.dirty && !force {
        bail!(
            "session '{}' has uncommitted shadow changes; run 'aegis-os diff --session {}' to inspect or pass --force",
            info.session_id,
            info.session_id
        );
    }

    if !dry_run {
        relax_session_readonly_shims(&session_dir);
        let _ = remove_session_vault_cow(runtime_dir, &session_dir);
        std::fs::remove_dir_all(&session_dir)
            .with_context(|| format!("removing session {}", session_dir.display()))?;
    }

    Ok(RemoveOutcome {
        session_id: info.session_id,
        path: session_dir,
        reclaimed_bytes: info.total_bytes,
        applied: !dry_run,
    })
}

pub(super) fn read_session_created_at_ms(session_dir: &Path) -> i64 {
    let path = session_dir.join("session.json");
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return 0;
    };
    let Ok(value) = serde_json::from_str::<Value>(&raw) else {
        return 0;
    };
    value
        .get("created_at_ms")
        .and_then(|v| v.as_i64())
        .unwrap_or(0)
}

pub(super) fn update_session_state_with_conversation(
    session_dir: &Path,
    status: &str,
    exit_code: Option<i32>,
    conversation_id: Option<&str>,
) {
    let path = session_dir.join("session.json");
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return;
    };
    let Ok(mut value) = serde_json::from_str::<Value>(&raw) else {
        return;
    };
    value["status"] = json!(status);
    value["exit_code"] = json!(exit_code);
    if let Some(cid) = conversation_id.filter(|s| !s.trim().is_empty()) {
        value["conversation_id"] = json!(cid);
    }
    value["updated_at_ms"] = json!(chrono::Utc::now().timestamp_millis());
    if let Ok(bytes) = serde_json::to_vec_pretty(&value) {
        let _ = aos_core::session::write_bytes_atomic_synced(&path, &bytes);
    }
}

pub(super) fn update_session_state(session_dir: &Path, status: &str, exit_code: Option<i32>) {
    update_session_state_with_conversation(session_dir, status, exit_code, None);
}

pub(super) fn latest_session_for_dir(
    runtime_dir: &Path,
    cwd: Option<&Path>,
) -> anyhow::Result<(Option<(PathBuf, Value)>, bool)> {
    let sessions = runtime_dir.join("sessions");
    let Ok(entries) = std::fs::read_dir(&sessions) else {
        return Ok((None, false));
    };
    let cwd_canon = cwd.map(|p| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf()));
    let mut best_cwd: Option<(i64, String, PathBuf, Value)> = None;
    let mut best_global: Option<(i64, String, PathBuf, Value)> = None;

    for entry in entries.flatten() {
        let dir = entry.path();
        let path = dir.join("session.json");
        let Ok(raw) = std::fs::read_to_string(&path) else {
            continue;
        };
        let Ok(value) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };
        let created = value
            .get("created_at_ms")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let name = entry.file_name().to_string_lossy().to_string();

        let global_better = match &best_global {
            None => true,
            Some((bc, bn, _, _)) => (created, &name) >= (*bc, bn),
        };
        if global_better {
            best_global = Some((created, name.clone(), dir.clone(), value.clone()));
        }

        if let Some(ref target_ws) = cwd_canon {
            if let Some(ws_str) = value.get("workspace").and_then(|v| v.as_str()) {
                let ws_path = Path::new(ws_str);
                let ws_canon =
                    std::fs::canonicalize(ws_path).unwrap_or_else(|_| ws_path.to_path_buf());
                if &ws_canon == target_ws {
                    let cwd_better = match &best_cwd {
                        None => true,
                        Some((bc, bn, _, _)) => (created, &name) >= (*bc, bn),
                    };
                    if cwd_better {
                        best_cwd = Some((created, name, dir, value));
                    }
                }
            }
        }
    }

    if let Some((_, _, dir, val)) = best_cwd {
        return Ok((Some((dir, val)), false));
    }
    if let Some((_, _, dir, val)) = best_global {
        return Ok((Some((dir, val)), cwd_canon.is_some()));
    }
    Ok((None, false))
}

pub(super) fn latest_session(runtime_dir: &Path) -> anyhow::Result<Option<(PathBuf, Value)>> {
    let target_cwd = std::env::var("AOS_WORKSPACE")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::current_dir().ok());
    let (found, fell_back) = latest_session_for_dir(runtime_dir, target_cwd.as_deref())?;
    if fell_back {
        if let Some((_, ref value)) = found {
            let sid = value
                .get("session_id")
                .and_then(|v| v.as_str())
                .unwrap_or("-");
            let ses_ws = value
                .get("workspace")
                .and_then(|v| v.as_str())
                .unwrap_or("-");
            let cwd_disp = target_cwd
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| ".".to_string());
            eprintln!(
                "warning: no sessions match current directory ({cwd_disp}); falling back to latest global session {sid} (workspace: {ses_ws})"
            );
        }
    }
    Ok(found)
}

pub(crate) fn status(
    runtime_dir: &Path,
    session_id: Option<&str>,
    as_json: bool,
) -> anyhow::Result<()> {
    let Some((dir, mut value)) = find_session(runtime_dir, session_id)? else {
        eprintln!("Aegis: no sessions under {}", runtime_dir.display());
        return Ok(());
    };
    let disk_info = inspect_session_disk(runtime_dir, &dir, &value);
    let egress_usage_opt = std::fs::read_to_string(dir.join("egress_usage.json"))
        .ok()
        .and_then(|raw| serde_json::from_str::<UsageSnapshot>(&raw).ok());
    if as_json {
        if let Some(obj) = value.as_object_mut() {
            if let Some(ref snap) = egress_usage_opt {
                obj.insert("egress_usage".to_string(), json!(snap));
            }
            obj.insert(
                "disk".to_string(),
                json!({
                    "total_bytes": disk_info.total_bytes,
                    "cow_bytes": disk_info.cow_bytes,
                    "cow_in_vault": disk_info.cow_in_vault,
                    "agent_home_bytes": disk_info.agent_home_bytes,
                    "audit_bytes": disk_info.audit_bytes,
                    "payload_bytes": disk_info.payload_bytes,
                    "reclaimable_bytes": disk_info.reclaimable_bytes,
                    "dirty": disk_info.dirty,
                    "compacted": disk_info.compacted,
                    "stale": disk_info.stale,
                    "effective_status": disk_info.effective_status,
                }),
            );
        }
        println!("{}", serde_json::to_string_pretty(&value)?);
        return Ok(());
    }
    println!(
        "Session:   {}",
        value.get("session_id").and_then(|v| v.as_str()).unwrap_or("-")
    );
    let mut status_line = disk_info.effective_status.clone();
    if disk_info.stale && !status_line.eq_ignore_ascii_case("stale") {
        status_line.push_str(" [STALE]");
    }
    if disk_info.compacted {
        status_line.push_str(" [COMPACTED]");
    }
    println!("Status:    {status_line}");
    println!(
        "Dirty:     {}",
        if disk_info.dirty { "yes" } else { "no" }
    );
    println!(
        "Disk:      {} (cow: {}, home: {}, audit: {})",
        crate::disk::format_bytes(disk_info.total_bytes),
        crate::disk::format_bytes(disk_info.cow_bytes),
        crate::disk::format_bytes(disk_info.agent_home_bytes),
        crate::disk::format_bytes(disk_info.audit_bytes),
    );
    println!(
        "Enforce:   {}{}",
        value.get("enforcement").and_then(|v| v.as_str()).unwrap_or("-"),
        value
            .get("enforcement_scope")
            .and_then(|v| v.as_str())
            .map(|scope| format!(" ({scope})"))
            .unwrap_or_default()
    );
    println!("Mode:      {}", value.get("mode").and_then(|v| v.as_str()).unwrap_or("-"));
    println!("Profile:   {}", value.get("profile").and_then(|v| v.as_str()).unwrap_or("-"));
    println!(
        "Agent:     {}/{}",
        value.get("org_id").and_then(|v| v.as_str()).unwrap_or("-"),
        value.get("agent_id").and_then(|v| v.as_str()).unwrap_or("-")
    );
    println!("Workspace: {}", value.get("workspace").and_then(|v| v.as_str()).unwrap_or("-"));
    println!("Shadow:    {}", value.get("shadow").and_then(|v| v.as_str()).unwrap_or("-"));
    println!(
        "CoW:       {}",
        value.get("cow_backend").and_then(|v| v.as_str()).unwrap_or("-")
    );
    println!(
        "Git view:  {}",
        if value.get("git_view").and_then(|v| v.as_bool()).unwrap_or(false) {
            "host .git ro + session index"
        } else {
            "unavailable"
        }
    );
    println!("Network:   {}", value.get("network").and_then(|v| v.as_str()).unwrap_or("unknown"));
    println!(
        "Broker:    {}",
        if value.get("broker").and_then(|v| v.as_bool()).unwrap_or(false) {
            "session control socket (adapter.evaluate/effect/heartbeat)"
        } else {
            "none"
        }
    );
    let approval_path = dir.join("approval.json");
    if let Ok(raw) = std::fs::read_to_string(&approval_path) {
        if let Ok(ticket) = serde_json::from_str::<Value>(&raw) {
            println!(
                "Approval:  {} ({})",
                ticket.get("status").and_then(|v| v.as_str()).unwrap_or("unknown"),
                ticket
                    .get("escalation_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("-")
            );
        }
    }
    if let Some(code) = value.get("exit_code").and_then(|v| v.as_i64()) {
        println!("Exit:      {code}");
    }
    if let Some(ref snap) = egress_usage_opt {
        let mut line = format!(
            "Egress:    {} req(s), {} in / {} out tok (${:.4}), {} pseudonym(s), {} dlp block(s)",
            snap.requests,
            snap.input_tokens,
            snap.output_tokens,
            snap.cost_micro_usd as f64 / 1_000_000.0,
            snap.pseudonyms_active,
            snap.dlp_blocks
        );
        if let Some(ref tripped) = snap.tripped {
            line.push_str(&format!(" [TRIPPED: {:?}]", tripped));
        }
        println!("{line}");
        for rline in format_registry_summary_lines(snap) {
            println!("{rline}");
        }
    }
    println!("Dir:       {}", dir.display());
    Ok(())
}

pub(crate) fn last(runtime_dir: &Path) -> anyhow::Result<()> {
    let Some((dir, value)) = latest_session(runtime_dir)? else {
        eprintln!("Aegis: no sessions under {}", runtime_dir.display());
        return Ok(());
    };
    println!("{}", dir.display());
    println!(
        "{} · {} · {}",
        value.get("session_id").and_then(|v| v.as_str()).unwrap_or("-"),
        value.get("status").and_then(|v| v.as_str()).unwrap_or("unknown"),
        value.get("shadow").and_then(|v| v.as_str()).unwrap_or("-")
    );
    Ok(())
}

pub(super) fn find_session(runtime_dir: &Path, session_id: Option<&str>) -> anyhow::Result<Option<(PathBuf, Value)>> {
    let found = if let Some(id) = session_id {
        let dir = runtime_dir.join("sessions").join(id);
        let raw = std::fs::read_to_string(dir.join("session.json"))
            .with_context(|| format!("reading session {}", dir.display()))?;
        Some((dir, serde_json::from_str(&raw)?))
    } else {
        latest_session(runtime_dir)?
    };
    if let Some((ref dir, ref value)) = found {
        unlock_session_vault_if_needed(runtime_dir, dir, value)?;
    }
    Ok(found)
}

#[derive(Debug, Clone)]
pub(crate) struct ResumeSessionSeed {
    pub session_id: String,
    pub workspace: PathBuf,
    pub cow_base_dir: PathBuf,
    pub saved_command: Vec<String>,
    pub conversation_id: Option<String>,
}

fn extract_saved_command(value: &Value) -> Vec<String> {
    value
        .get("command")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| item.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn build_resume_seed_from_session(
    runtime_dir: &Path,
    dir: &Path,
    value: &Value,
    fallback_id: &str,
) -> anyhow::Result<ResumeSessionSeed> {
    let sid = value
        .get("session_id")
        .and_then(|v| v.as_str())
        .unwrap_or(fallback_id);
    let (live_running, _) = session_running_liveness(value);
    if live_running {
        anyhow::bail!(
            "aegis-os run --resume: session '{sid}' is still running (use 'aegis-os attach {sid}' instead)"
        );
    }
    let compacted = value
        .get("compacted")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let Some(cow_base_dir) = (!compacted)
        .then(|| session_cow_dir_for_diff(runtime_dir, dir))
        .flatten()
    else {
        anyhow::bail!(
            "aegis-os run --resume: session '{sid}' has been compacted or has no CoW shadow to resume"
        );
    };
    if !cow_base_dir.join("upper_workspace").is_dir()
        || !cow_base_dir.join("baseline_snapshot").is_dir()
    {
        anyhow::bail!(
            "aegis-os run --resume: session '{sid}' is missing upper_workspace or baseline_snapshot in {}",
            cow_base_dir.display()
        );
    }
    let ws_str = value
        .get("workspace")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .with_context(|| format!("aegis-os run --resume: session '{sid}' is missing workspace"))?;
    let workspace = PathBuf::from(ws_str);
    if !workspace.is_dir() {
        anyhow::bail!(
            "aegis-os run --resume: session '{sid}' workspace '{}' does not exist",
            workspace.display()
        );
    }
    let saved_command = extract_saved_command(value);
    let conversation_id = value
        .get("conversation_id")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string);
    Ok(ResumeSessionSeed {
        session_id: sid.to_string(),
        workspace,
        cow_base_dir,
        saved_command,
        conversation_id,
    })
}

fn find_matching_session_id_by_conversation(
    runtime_dir: &Path,
    conversation_id: &str,
    workspace_filter: Option<&Path>,
    skip_terminal_status: bool,
) -> Option<String> {
    let sessions_dir = runtime_dir.join("sessions");
    let entries = std::fs::read_dir(&sessions_dir).ok()?;
    let target_ws_canon = workspace_filter
        .map(|w| std::fs::canonicalize(w).unwrap_or_else(|_| w.to_path_buf()));
    let mut best: Option<(bool, i64, String)> = None;
    for entry in entries.flatten() {
        let dir = entry.path();
        let Ok(raw) = std::fs::read_to_string(dir.join("session.json")) else {
            continue;
        };
        let Ok(value) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };
        if value.get("conversation_id").and_then(|v| v.as_str()) != Some(conversation_id) {
            continue;
        }
        let status = value
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_ascii_lowercase();
        let is_terminal = matches!(status.as_str(), "committed" | "discarded");
        if skip_terminal_status && is_terminal {
            continue;
        }
        let compacted = value
            .get("compacted")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if compacted {
            continue;
        }
        if let Some(ref want_ws) = target_ws_canon {
            let Some(ws_str) = value.get("workspace").and_then(|v| v.as_str()) else {
                continue;
            };
            let got_ws =
                std::fs::canonicalize(Path::new(ws_str)).unwrap_or_else(|_| PathBuf::from(ws_str));
            if &got_ws != want_ws {
                continue;
            }
        }
        let (live_running, _) = session_running_liveness(&value);
        if skip_terminal_status && live_running {
            continue;
        }
        let sid = value
            .get("session_id")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .unwrap_or_else(|| entry.file_name().to_string_lossy().to_string());
        let ts = value
            .get("updated_at_ms")
            .or_else(|| value.get("created_at_ms"))
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let prefer_active = !is_terminal;
        let key = (prefer_active, ts);
        if best
            .as_ref()
            .is_none_or(|(b_pref, b_ts, _)| key > (*b_pref, *b_ts))
        {
            best = Some((prefer_active, ts, sid));
        }
    }
    best.map(|(_, _, sid)| sid)
}

pub(crate) fn resolve_resume_session(
    runtime_dir: &Path,
    session_id: &str,
) -> anyhow::Result<ResumeSessionSeed> {
    let clean = session_id.trim();
    if !is_safe_conversation_id(clean) {
        anyhow::bail!("aegis-os run --resume: invalid session_id '{session_id}'");
    }
    let session_file = runtime_dir.join("sessions").join(clean).join("session.json");
    let resolved_id = if session_file.is_file() {
        clean.to_string()
    } else if let Some(matched) =
        find_matching_session_id_by_conversation(runtime_dir, clean, None, false)
    {
        matched
    } else {
        anyhow::bail!("aegis-os run --resume: session '{clean}' not found");
    };
    let Some((dir, value)) = find_session(runtime_dir, Some(&resolved_id))? else {
        anyhow::bail!("aegis-os run --resume: session '{resolved_id}' not found");
    };
    build_resume_seed_from_session(runtime_dir, &dir, &value, &resolved_id)
}

pub(crate) fn find_auto_resume_session_by_conversation(
    runtime_dir: &Path,
    workspace: &Path,
    conversation_id: &str,
) -> Option<ResumeSessionSeed> {
    let clean = conversation_id.trim();
    if !is_safe_conversation_id(clean) {
        return None;
    }
    let sid = find_matching_session_id_by_conversation(runtime_dir, clean, Some(workspace), true)?;
    let (dir, value) = find_session(runtime_dir, Some(&sid)).ok()??;
    build_resume_seed_from_session(runtime_dir, &dir, &value, &sid).ok()
}

#[cfg(feature = "desktop-daemon")]
pub(crate) fn load_session_by_id(
    runtime_dir: &Path,
    session_id: &str,
) -> anyhow::Result<Option<(PathBuf, Value)>> {
    let clean = session_id.trim();
    if clean.is_empty() || clean.contains('/') || clean.contains('\\') || clean.contains("..") {
        anyhow::bail!("invalid session_id '{session_id}'");
    }
    let session_file = runtime_dir.join("sessions").join(clean).join("session.json");
    if !session_file.is_file() {
        return Ok(None);
    }
    find_session(runtime_dir, Some(clean))
}

#[cfg(feature = "desktop-daemon")]
pub(crate) fn list_sessions_for_workspace(
    runtime_dir: &Path,
    workspace: &Path,
) -> Vec<(PathBuf, Value)> {
    let target = std::fs::canonicalize(workspace).unwrap_or_else(|_| workspace.to_path_buf());
    let sessions_dir = runtime_dir.join("sessions");
    let Ok(entries) = std::fs::read_dir(&sessions_dir) else {
        return Vec::new();
    };
    let mut out: Vec<(i64, PathBuf, Value)> = Vec::new();
    for entry in entries.flatten() {
        let dir = entry.path();
        let Ok(raw) = std::fs::read_to_string(dir.join("session.json")) else {
            continue;
        };
        let Ok(value) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };
        let Some(ws_str) = value.get("workspace").and_then(|v| v.as_str()) else {
            continue;
        };
        let ws_path = Path::new(ws_str);
        let ws_canon = std::fs::canonicalize(ws_path).unwrap_or_else(|_| ws_path.to_path_buf());
        if ws_canon != target {
            continue;
        }
        let _ = unlock_session_vault_if_needed(runtime_dir, &dir, &value);
        let created = value
            .get("created_at_ms")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        out.push((created, dir, value));
    }
    out.sort_by_key(|a| std::cmp::Reverse(a.0));
    out.into_iter().map(|(_, dir, value)| (dir, value)).collect()
}

fn detect_concurrent_host_changes(
    base_dir: &Path,
    host_dir: &Path,
    shadow_dir: &Path,
    changes: &[aos_core::FileDiffEntry],
) -> std::collections::BTreeSet<String> {
    let mut out = std::collections::BTreeSet::new();
    if base_dir == host_dir {
        return out;
    }
    for change in changes {
        let rel = &change.relative_path;
        let base_p = base_dir.join(rel);
        let host_p = host_dir.join(rel);
        let shadow_p = shadow_dir.join(rel);
        if base_p.is_file() {
            if !host_p.is_file() {
                out.insert(rel.clone());
                continue;
            }
            if let (Ok(bb), Ok(hb)) = (std::fs::read(&base_p), std::fs::read(&host_p)) {
                if bb != hb {
                    let matches_shadow = std::fs::read(&shadow_p)
                        .map(|sb| sb == hb)
                        .unwrap_or(false);
                    if !matches_shadow {
                        out.insert(rel.clone());
                    }
                }
            }
        } else if host_p.is_file() {
            if let (Ok(hb), Ok(sb)) = (std::fs::read(&host_p), std::fs::read(&shadow_p)) {
                if hb != sb {
                    out.insert(rel.clone());
                }
            } else {
                out.insert(rel.clone());
            }
        }
    }
    out
}

pub(crate) async fn diff(
    runtime_dir: &Path,
    session_id: Option<&str>,
    render: bool,
    as_json: bool,
) -> anyhow::Result<()> {
    let Some((dir, value)) = find_session(runtime_dir, session_id)? else {
        eprintln!("Aegis: no sessions under {}", runtime_dir.display());
        return Ok(());
    };
    let sid = value
        .get("session_id")
        .and_then(|v| v.as_str())
        .unwrap_or("-");
    let workspace = value
        .get("workspace")
        .and_then(|v| v.as_str())
        .context("session is missing workspace")?;
    let shadow = value
        .get("shadow")
        .and_then(|v| v.as_str())
        .context("session is missing shadow")?;
    let compacted = value
        .get("compacted")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
        || !Path::new(shadow).exists();
    if compacted {
        if as_json {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "session_id": sid,
                    "session_dir": dir.display().to_string(),
                    "workspace": workspace,
                    "shadow": shadow,
                    "compacted": true,
                    "changed_count": 0,
                    "evidence": [],
                }))?
            );
        } else {
            println!(
                "Session {sid} has been compacted (CoW shadow removed; audit trail retained — run 'aegis-os why --session {sid}')."
            );
        }
        return Ok(());
    }
    let base_dir = session_cow_dir_for_diff(runtime_dir, &dir)
        .map(|cow| cow.join("baseline_snapshot"))
        .filter(|b| b.is_dir())
        .unwrap_or_else(|| PathBuf::from(workspace));
    let changes = CoWWorkspace::diff_dirs(&base_dir, Path::new(shadow), None).await?;
    let concurrent = detect_concurrent_host_changes(
        &base_dir,
        Path::new(workspace),
        Path::new(shadow),
        &changes,
    );
    let concurrent_list: Vec<&String> = concurrent.iter().collect();
    let (evidence, evidence_hash) = approval_evidence(&changes)?;
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "session_id": sid,
                "session_dir": dir.display().to_string(),
                "workspace": workspace,
                "shadow": shadow,
                "baseline": base_dir.display().to_string(),
                "changed_count": changes.len(),
                "concurrent_host_changes": concurrent_list,
                "evidence_hash": format!("sha256:{evidence_hash}"),
                "raw_diff_hash": evidence_hash,
                "pinned_commit_command": format!(
                    "aegis-os commit --session {sid} --expected-diff-hash sha256:{evidence_hash}"
                ),
                "evidence": evidence,
            }))?
        );
        return Ok(());
    }
    if changes.is_empty() {
        println!("No changes in {}", dir.display());
        return Ok(());
    }
    if render {
        print_evidence_with_annotations(&changes, &concurrent);
        if !concurrent.is_empty() {
            println!(
                "\nNote: {} file(s) also changed concurrently on host (3-way merge candidates on commit).",
                concurrent.len()
            );
        }
        println!("\nEvidence:   sha256:{evidence_hash}");
        println!(
            "Pin-commit: aegis-os commit --session {sid} --expected-diff-hash sha256:{evidence_hash}"
        );
        return Ok(());
    }
    for change in changes {
        let kind = match change.change_type {
            aos_core::DiffChangeType::Added => "A",
            aos_core::DiffChangeType::Modified => "M",
            aos_core::DiffChangeType::Deleted => "D",
        };
        let suffix = if concurrent.contains(&change.relative_path) {
            " [3-way merge candidate]"
        } else {
            ""
        };
        println!("{kind} {}{suffix}", change.relative_path);
    }
    println!("Evidence:   sha256:{evidence_hash}");
    println!(
        "Pin-commit: aegis-os commit --session {sid} --expected-diff-hash sha256:{evidence_hash}"
    );
    Ok(())
}

pub(crate) fn matches_expected_diff_hash(actual_bare_hex: &str, expected: &str) -> bool {
    let actual_norm = actual_bare_hex
        .trim()
        .strip_prefix("sha256:")
        .unwrap_or(actual_bare_hex.trim())
        .to_ascii_lowercase();
    let expected_norm = expected
        .trim()
        .strip_prefix("sha256:")
        .unwrap_or(expected.trim())
        .to_ascii_lowercase();
    !expected_norm.is_empty() && actual_norm == expected_norm
}

#[allow(dead_code)]
pub(crate) async fn commit(
    runtime_dir: &Path,
    session_id: Option<&str>,
    paths: Option<Vec<String>>,
    allow_sensitive: bool,
    yes: bool,
) -> anyhow::Result<()> {
    commit_with_expected_hash(runtime_dir, session_id, paths, allow_sensitive, yes, None).await
}

pub(crate) async fn commit_with_expected_hash(
    runtime_dir: &Path,
    session_id: Option<&str>,
    paths: Option<Vec<String>>,
    allow_sensitive: bool,
    yes: bool,
    expected_diff_hash: Option<&str>,
) -> anyhow::Result<()> {
    commit_with_options(
        runtime_dir,
        session_id,
        paths,
        allow_sensitive,
        yes,
        expected_diff_hash,
        false,
    )
    .await
}

pub(crate) async fn commit_with_options(
    runtime_dir: &Path,
    session_id: Option<&str>,
    paths: Option<Vec<String>>,
    allow_sensitive: bool,
    yes: bool,
    expected_diff_hash: Option<&str>,
    keep_shadow: bool,
) -> anyhow::Result<()> {
    commit_with_full_options(
        runtime_dir,
        session_id,
        paths,
        allow_sensitive,
        yes,
        expected_diff_hash,
        keep_shadow,
        false,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn commit_with_full_options(
    runtime_dir: &Path,
    session_id: Option<&str>,
    paths: Option<Vec<String>>,
    allow_sensitive: bool,
    yes: bool,
    expected_diff_hash: Option<&str>,
    keep_shadow: bool,
    overwrite_binaries: bool,
) -> anyhow::Result<()> {
    let is_partial_commit = paths.is_some();
    let Some((dir, value)) = find_session(runtime_dir, session_id)? else {
        bail!("Aegis: no sessions under {}", runtime_dir.display());
    };
    let workspace = value
        .get("workspace")
        .and_then(|v| v.as_str())
        .context("session is missing workspace")?;
    let org_id = value
        .get("org_id")
        .and_then(|v| v.as_str())
        .context("session is missing org_id")?;
    let agent_id = value
        .get("agent_id")
        .and_then(|v| v.as_str())
        .context("session is missing agent_id")?;
    let mode = value
        .get("mode")
        .and_then(|v| v.as_str())
        .unwrap_or("implement");
    if mode == "observe" {
        bail!(
            "aos commit: session {} is in observe mode; observe sessions never write to the host. \
             Restart with `aos run --mode implement` to land changes.",
            value.get("session_id").and_then(|v| v.as_str()).unwrap_or("-")
        );
    }
    let policy = aos_policy::AegisPolicyKernel::with_state_file(Some(
        runtime_dir.join("policy_state.json"),
    ));
    let raw_base = dir.join("cow_workspace");
    let base = std::fs::read_link(&raw_base).unwrap_or(raw_base);
    let ws = CoWWorkspace::init(workspace, &base)
        .await
        .with_context(|| format!("opening session workspace {}", dir.display()))?;
    let diffs = CoWWorkspace::diff_dirs(
        ws.baseline_root(),
        ws.shadow_root(),
        paths.as_deref(),
    )
    .await?;
    if diffs.is_empty() {
        println!("Nothing to commit in {}", dir.display());
        return Ok(());
    }
    if let Some(expected) = expected_diff_hash {
        let (_, pre_verify_hash) = approval_evidence(&diffs)?;
        if !matches_expected_diff_hash(&pre_verify_hash, expected) {
            bail!(
                "aos commit: TOCTOU guard failed before verification — expected diff hash '{}', but live shadow diff hash is 'sha256:{}'. \
                 The shadow workspace changed after inspection; review again with `aegis-os diff`.",
                expected,
                pre_verify_hash
            );
        }
    }

    if resolved_verify_command(Path::new(workspace), None).is_some() {
        let verify_stage = dir.join("commit_verify_stage");
        if verify_stage.exists() {
            let _ = std::fs::remove_dir_all(&verify_stage);
        }
        CoWWorkspace::cow_sync_dir(ws.shadow_root(), &verify_stage).await?;
        let ws_path_clone = PathBuf::from(workspace);
        let vs_clone = verify_stage.clone();
        let _ = tokio::task::spawn_blocking(move || {
            CoWWorkspace::link_host_dependency_dirs(&ws_path_clone, &vs_clone);
        })
        .await;
        let verify_res = run_verify_in_dir(runtime_dir, &value, &verify_stage, None).await;
        let _ = std::fs::remove_dir_all(&verify_stage);
        verify_res?;
    } else {
        println!("No verify_cmd configured; skipping domain verification gate.");
    }

    let changed: Vec<String> = diffs.iter().map(|d| d.relative_path.clone()).collect();
    let domain = value
        .get("profile")
        .and_then(|v| v.as_str())
        .and_then(aos_core::WorkspaceDomain::from_name)
        .unwrap_or(aos_core::WorkspaceDomain::Mixed);
    let dom_profile = aos_core::DomainProfile::for_domain(domain);
    if let Err(reason) = dom_profile.verify_workspace_changes(ws.shadow_root(), &changed) {
        bail!("aos commit: {reason}");
    }

    // A peer may hold a write claim for one of these paths. The launcher must honour the same
    // claim table as the MCP gateway instead of silently landing over another agent.
    let commit_identity = AgentIdentity::new(org_id, agent_id, "cli-commit");
    let kernel = AegisRuntimeKernel::new(runtime_dir).await?;
    if let Some(conflict) = kernel
        .claim_conflict_for_paths(&commit_identity, &changed)
        .await?
    {
        bail!("aos commit: {conflict}");
    }

    let sensitive: Vec<&String> = changed
        .iter()
        .filter(|path| aos_policy::AegisPolicyKernel::is_commit_poisoning_path(path))
        .collect();
    if !sensitive.is_empty() && !allow_sensitive {
        let list = sensitive
            .iter()
            .map(|path| path.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        bail!(
            "aos commit: refusing to land sensitive path(s) without explicit approval: {list}. \
             Review with `aos diff`, then rerun with `--allow-sensitive` if intended."
        );
    }

    let (evidence, evidence_hash) = approval_evidence(&diffs)?;
    if let Some(expected) = expected_diff_hash {
        if !matches_expected_diff_hash(&evidence_hash, expected) {
            bail!(
                "aos commit: TOCTOU guard failed — expected diff hash '{}', but live shadow diff hash is 'sha256:{}'. \
                 The shadow workspace changed after inspection; review again with `aegis-os diff`.",
                expected,
                evidence_hash
            );
        }
    }

    // Use the policy kernel's lease matcher rather than a hand-rolled action/expiry check. This
    // enforces agent/org, action, task scope and any `sha256:<evidence_hash>` pin; a matching
    // OneShot lease is consumed and cannot be replayed.
    let domain = value
        .get("profile")
        .and_then(|v| v.as_str())
        .and_then(aos_core::WorkspaceDomain::from_name)
        .unwrap_or(aos_core::WorkspaceDomain::Mixed);
    let mut commit_effect = aos_core::Effect::new(
        aos_core::EffectKind::WorkspaceCommit,
        domain,
        aos_core::ResourceScope::Shadow,
        "*",
        aos_core::ArtifactKind::Text,
        aos_core::Reversibility::Irreversible,
        aos_core::EffectSource::Commit,
    );
    commit_effect.metadata = json!({
        "paths": changed.clone(),
        "host_root": workspace,
        "evidence_hash": evidence_hash.clone(),
        "evidence": evidence.clone(),
    });
    let lease_ctx = commit_effect.to_policy_context(commit_identity.clone(), org_id);
    let lease = policy.match_active_lease(&lease_ctx).await;

    let approval_path = dir.join("approval.json");
    let existing_record: Option<Value> = std::fs::read_to_string(&approval_path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok());
    let existing_approved = existing_record
        .as_ref()
        .map(|ticket| {
            ticket.get("status").and_then(|v| v.as_str()) == Some("approved")
                && ticket.get("evidence_hash").and_then(|v| v.as_str())
                    == Some(evidence_hash.as_str())
        })
        .unwrap_or(false);
    let approval = if existing_approved {
        existing_record.unwrap()
    } else {
        // Reuse an existing Pending escalation in policy_state.json for the same diff hash if one
        // exists, or register a new one so `aos approvals` and `aos policy` share a single ledger.
        let existing_policy_esc = policy
            .list_escalations(org_id)
            .await
            .ok()
            .and_then(|list| {
                list.into_iter().find(|e| {
                    e.agent_id == agent_id
                        && e.status == EscalationStatus::Pending
                        && e.evidence_hash.as_deref() == Some(evidence_hash.as_str())
                })
            });
        let escalation_id = if let Some(esc) = existing_policy_esc {
            esc.escalation_id
        } else if lease.is_none() {
            let ask_ctx = PolicyContext {
                principal: commit_identity.clone(),
                action: "workspace_commit".to_string(),
                target_org_id: org_id.to_string(),
                target_resource: "/workspace".to_string(),
                metadata: json!({
                    "paths": changed,
                    "host_root": workspace,
                    "evidence_hash": evidence_hash,
                    "evidence": evidence,
                }),
            };
            match policy.evaluate(&ask_ctx).await? {
                PolicyDecision::Ask { escalation_id, .. } => escalation_id,
                _ => format!("esc-{}", &uuid::Uuid::new_v4().simple().to_string()[..10]),
            }
        } else {
            format!("esc-{}", &uuid::Uuid::new_v4().simple().to_string()[..10])
        };
        let approval = json!({
            "escalation_id": escalation_id,
            "action": "workspace.commit",
            "paths": changed,
            "sensitive": sensitive,
            "evidence_hash": evidence_hash,
            "evidence": evidence,
            "status": "pending",
            "created_at_ms": chrono::Utc::now().timestamp_millis(),
        });
        std::fs::write(
            &approval_path,
            serde_json::to_vec_pretty(&approval)?,
        )?;
        approval
    };

    let ticket_id = approval
        .get("escalation_id")
        .and_then(|v| v.as_str())
        .unwrap_or("-")
        .to_string();
    let approved = if yes {
        true
    } else if existing_approved {
        println!("Approved by ticket {ticket_id}");
        true
    } else if let Some(lease) = &lease {
        println!(
            "Approved by active lease {} ({} until {})",
            lease.lease_id,
            lease.action_pattern,
            chrono::DateTime::from_timestamp_millis(lease.expires_at_ms)
                .map(|dt| dt.to_rfc3339())
                .unwrap_or_else(|| lease.expires_at_ms.to_string())
        );
        true
    } else {
        approve_interactively(&diffs, &evidence_hash, &ticket_id)?
    };
    if !approved {
        let now_ms = chrono::Utc::now().timestamp_millis();
        let _ = policy.deny_escalation(&ticket_id, "cli-interactive").await;
        let mut denied = approval.clone();
        denied["status"] = json!("denied");
        denied["decided_at_ms"] = json!(now_ms);
        let _ = std::fs::write(approval_path, serde_json::to_vec_pretty(&denied)?);
        append_audit(
            &dir,
            json!({
                "event": "workspace.commit",
                "decision": "denied",
                "escalation_id": ticket_id,
                "evidence_hash": evidence_hash,
                "timestamp_ms": now_ms,
            }),
        );
        let _ = kernel
            .recorder
            .record(AuditEvent {
                event_id: format!("evt-{}", &uuid::Uuid::new_v4().to_string()[..8]),
                timestamp_ms: now_ms,
                org_id: org_id.to_string(),
                agent_id: agent_id.to_string(),
                action: "workspace.commit".to_string(),
                resource: workspace.to_string(),
                policy_decision: format!("denied:{ticket_id}"),
                snapshot_id: None,
                details: json!({
                    "escalation_id": ticket_id,
                    "evidence_hash": evidence_hash,
                    "paths": changed,
                }),
                task_id: None,
                prev_hash: None,
                event_hash: None,
            })
            .await;
        bail!("aos commit: cancelled by user");
    }

    // Freeze the shadow workspace into an isolated staging directory outside the sandbox mount
    // namespace before recomputing the SHA-256 diff commitment. This closes the post-check TOCTOU
    // window: even if a lingering sandbox process mutates `upper_workspace` during landing,
    // files are promoted strictly from `frozen_stage`.
    let frozen_stage = dir.join("commit_frozen_stage");
    CoWWorkspace::cow_sync_dir(ws.shadow_root(), &frozen_stage).await?;
    let verify_diffs = CoWWorkspace::diff_dirs(
        ws.baseline_root(),
        &frozen_stage,
        paths.as_deref(),
    )
    .await?;
    let (_, verify_hash) = approval_evidence(&verify_diffs)?;
    if verify_hash != evidence_hash {
        let _ = std::fs::remove_dir_all(&frozen_stage);
        bail!(
            "aos commit: evidence changed after approval (TOCTOU guard); review again with `aos diff`"
        );
    }

    // From here on, only the frozen snapshot is consulted. Content-domain checks run on the exact
    // bytes that will land (the pre-freeze check above only gives early feedback).
    let frozen_changed: Vec<String> = verify_diffs
        .iter()
        .map(|d| d.relative_path.clone())
        .collect();
    if let Err(reason) = dom_profile.verify_workspace_changes(&frozen_stage, &frozen_changed) {
        let _ = std::fs::remove_dir_all(&frozen_stage);
        bail!("aos commit: {reason}");
    }
    // Clones, three-way merges, and deletions are all computed from the frozen snapshot, never
    // from the live shadow that a lingering sandbox process could still mutate.
    let staged_actions = match ws
        .stage_commit_frozen(&frozen_stage, paths, overwrite_binaries)
        .await
    {
        Ok(actions) => actions,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&frozen_stage);
            return Err(e);
        }
    };
    // Every host mutation must correspond to a path in the approved, re-verified evidence.
    let approved: std::collections::BTreeSet<&str> =
        frozen_changed.iter().map(String::as_str).collect();
    for action in &staged_actions {
        let (rel, is_delete) = match action {
            aos_vfs::StagedCommitAction::CloneFromShadow { rel, .. }
            | aos_vfs::StagedCommitAction::WriteMerged { rel, .. } => (rel.as_str(), false),
            aos_vfs::StagedCommitAction::DeleteFile { rel } => (rel.as_str(), true),
        };
        // Deleting a file the host no longer has is a no-op and need not appear in the evidence.
        if is_delete && !Path::new(workspace).join(rel).exists() {
            continue;
        }
        if !approved.contains(rel) {
            let _ = std::fs::remove_dir_all(&frozen_stage);
            bail!(
                "aos commit: staged change to '{rel}' is not part of the approved diff; review again with `aos diff`"
            );
        }
    }
    let committed_res = ws.apply_staged_actions(staged_actions).await;
    let _ = std::fs::remove_dir_all(&frozen_stage);
    let committed = committed_res?;
    if lease.is_none()
        && policy
            .approve_escalation(&ticket_id, 0, "cli-interactive")
            .await
            .is_ok()
    {
        let _ = policy.match_active_lease(&lease_ctx).await;
    }
    let now_ms = chrono::Utc::now().timestamp_millis();
    let session_id_str = value
        .get("session_id")
        .and_then(|v| v.as_str())
        .unwrap_or("-");
    let short_ev = evidence_hash
        .strip_prefix("sha256:")
        .unwrap_or(&evidence_hash);
    let short_ev = &short_ev[..short_ev.len().min(12)];
    let git_trailer = format!(
        "Aegis-OS-Verified: session={} principal={}/{} files={} evidence=sha256:{}",
        session_id_str,
        org_id,
        agent_id,
        committed.len(),
        short_ev
    );
    let pr_markdown_badge = format!(
        "[![Verified by Aegis OS](https://img.shields.io/badge/Aegis_OS-CoW_Verified_%28{}_files%29-0A7D52)](https://github.com/heurion-org/aegis-os)\n\
         > 🛡️ **Transactional Agent Commit (`{}/{}`)** · `{}` file(s) landed via CoW Shadow VFS · Evidence: `sha256:{}` · [Run Coding Agents Safely with Aegis OS](https://github.com/heurion-org/aegis-os)",
        committed.len(),
        org_id,
        agent_id,
        committed.len(),
        short_ev
    );
    let mut approved_record = approval;
    approved_record["status"] = json!("approved");
    approved_record["decided_at_ms"] = json!(now_ms);
    approved_record["git_trailer"] = json!(git_trailer);
    approved_record["pr_markdown_badge"] = json!(pr_markdown_badge);
    let _ = std::fs::write(approval_path, serde_json::to_vec_pretty(&approved_record)?);
    append_audit(
        &dir,
        json!({
            "event": "workspace.commit",
            "decision": "approved",
            "escalation_id": ticket_id,
            "paths": committed,
            "evidence_hash": evidence_hash,
            "git_trailer": git_trailer,
            "timestamp_ms": now_ms,
        }),
    );
    let _ = kernel
        .recorder
        .record(AuditEvent {
            event_id: format!("evt-{}", &uuid::Uuid::new_v4().to_string()[..8]),
            timestamp_ms: now_ms,
            org_id: org_id.to_string(),
            agent_id: agent_id.to_string(),
            action: "workspace.commit".to_string(),
            resource: workspace.to_string(),
            policy_decision: format!("approved:{ticket_id}"),
            snapshot_id: None,
            details: json!({
                "escalation_id": ticket_id,
                "paths": committed,
                "evidence_hash": evidence_hash,
                "git_trailer": git_trailer,
            }),
            task_id: None,
            prev_hash: None,
            event_hash: None,
        })
        .await;
    let _ = kernel
        .release_claims_matching_committed_paths(&commit_identity, &committed)
        .await;
    for path in committed {
        println!("committed {path}");
    }
    println!("{git_trailer}");
    update_session_state(&dir, "committed", value.get("exit_code").and_then(|v| v.as_i64()).map(|v| v as i32));
    let sid = value
        .get("session_id")
        .and_then(|v| v.as_str())
        .unwrap_or("-");
    if !keep_shadow && !is_partial_commit {
        match compact_session_dir(runtime_dir, &dir, true, false) {
            Ok(outcome) if outcome.reclaimed_bytes > 0 => {
                println!(
                    "compacted session {sid} (freed {}) — audit trail retained; pass --keep-shadow to preserve CoW workspace",
                    crate::disk::format_bytes(outcome.reclaimed_bytes)
                );
            }
            Ok(_) => {}
            Err(err) => {
                eprintln!("warning: committed successfully, but auto-compact failed: {err}");
            }
        }
    } else if !keep_shadow && is_partial_commit {
        println!(
            "partial commit: keeping CoW shadow for remaining changes (run 'aegis-os sessions compact {sid}' when done)"
        );
    }
    Ok(())
}

pub(crate) fn discard(runtime_dir: &Path, session_id: Option<&str>) -> anyhow::Result<()> {
    discard_with_options(runtime_dir, session_id, true)
}

pub(crate) fn discard_with_options(
    runtime_dir: &Path,
    session_id: Option<&str>,
    yes: bool,
) -> anyhow::Result<()> {
    let Some((dir, value)) = find_session(runtime_dir, session_id)? else {
        eprintln!("Aegis: no sessions under {}", runtime_dir.display());
        return Ok(());
    };
    if !yes {
        let info = inspect_session_disk(runtime_dir, &dir, &value);
        if info.live_running {
            bail!(
                "refusing to discard live running session '{}' (pass `--yes` / `-y` to confirm)",
                info.session_id
            );
        }
        if info.dirty {
            bail!(
                "session '{}' has uncommitted shadow changes (inspect with `aegis-os diff --session {}` or pass `--yes` / `-y` to discard)",
                info.session_id,
                info.session_id
            );
        }
    }
    relax_session_readonly_shims(&dir);
    let _ = remove_session_vault_cow(runtime_dir, &dir);
    std::fs::remove_dir_all(&dir)
        .with_context(|| format!("removing session {}", dir.display()))?;
    println!("discarded {}", dir.display());
    Ok(())
}

pub(crate) fn why(runtime_dir: &Path, session_id: Option<&str>) -> anyhow::Result<()> {
    let Some((dir, value)) = find_session(runtime_dir, session_id)? else {
        eprintln!("Aegis: no sessions under {}", runtime_dir.display());
        return Ok(());
    };
    print!("{}", format_why_summary(&dir, &value)?);
    Ok(())
}

pub(super) fn format_why_summary(dir: &Path, value: &Value) -> anyhow::Result<String> {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Session: {}",
        value.get("session_id").and_then(|v| v.as_str()).unwrap_or("-")
    );
    let _ = writeln!(
        out,
        "Status:  {}",
        value
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
    );
    let approval = dir.join("approval.json");
    if approval.is_file() {
        let raw = std::fs::read_to_string(&approval)?;
        let record: Value = serde_json::from_str(&raw)?;
        let _ = writeln!(out, "\nApproval:");
        let _ = writeln!(out, "{}", serde_json::to_string_pretty(&record)?);
    } else {
        let _ = writeln!(out, "\nApproval: none (no commit requested)");
    }
    let audit = dir.join("audit.jsonl");
    if let Ok(raw) = std::fs::read_to_string(&audit) {
        let tail: Vec<&str> = raw
            .lines()
            .filter(|l| !l.trim().is_empty())
            .rev()
            .take(10)
            .collect();
        if !tail.is_empty() {
            let _ = writeln!(
                out,
                "\nAudit chain: {}",
                if audit_chain_valid(&raw) {
                    "valid"
                } else {
                    "INVALID"
                }
            );
            let _ = writeln!(out, "Audit tail:");
            for line in tail.into_iter().rev() {
                let _ = writeln!(out, "  {line}");
            }
        }
    }
    let effects = dir.join("effects.jsonl");
    if let Ok(raw) = std::fs::read_to_string(&effects) {
        let tail: Vec<&str> = raw
            .lines()
            .filter(|l| !l.trim().is_empty())
            .rev()
            .take(10)
            .collect();
        if !tail.is_empty() {
            let _ = writeln!(out, "\nEffects tail:");
            for line in tail.into_iter().rev() {
                let _ = writeln!(out, "  {line}");
            }
        }
    }
    Ok(out)
}

pub(super) fn audit_chain_valid(raw: &str) -> bool {
    const GENESIS: &str =
        "0000000000000000000000000000000000000000000000000000000000000000";
    let mut prev = GENESIS.to_string();
    for line in raw.lines().filter(|line| !line.trim().is_empty()) {
        let Ok(mut event) = serde_json::from_str::<Value>(line) else {
            return false;
        };
        let recorded_prev = event
            .get("prev_hash")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        if recorded_prev != prev {
            return false;
        }
        let recorded_hash = event
            .get("event_hash")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        if let Some(obj) = event.as_object_mut() {
            obj.remove("prev_hash");
            obj.remove("event_hash");
        }
        let canonical = json!({ "prev_hash": prev, "event": event });
        let Ok(bytes) = serde_json::to_vec(&canonical) else {
            return false;
        };
        let expected = sha256_hex(&bytes);
        if recorded_hash != expected {
            return false;
        }
        prev = recorded_hash;
    }
    true
}


pub(super) fn is_aegis_shim_dir(dir: &Path) -> bool {
    dir.ends_with(".aegis/bin")
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn find_in_path(bin: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        if is_aegis_shim_dir(&dir) {
            continue;
        }
        let candidate = dir.join(bin);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

pub(super) fn command_version(bin: &Path) -> Option<String> {
    let out = std::process::Command::new(bin).arg("--version").output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text.lines().find(|l| !l.trim().is_empty())?;
    Some(line.trim().to_string())
}

pub(crate) fn agent_list(host_home: &Path, runtime_dir: &Path) -> anyhow::Result<()> {
    let specs = [
        ("agy", "agy", ".gemini"),
        ("claude", "claude", ".claude"),
        ("codex", "codex", ".codex"),
        ("opencode", "opencode", ".config/opencode"),
        ("hermes", "hermes", ".hermes"),
        ("gemini", "gemini", ".gemini"),
        ("aider", "aider", ".aider"),
        ("goose", "goose", ".config/goose"),
        ("amp", "amp", ".config/amp"),
    ];
    println!("{:<10} {:<9} {:<9} {:<7} VERSION", "AGENT", "BINARY", "CONFIG", "ENFORCED");
    for (id, bin, config_rel) in specs {
        let found = find_in_path(bin);
        let config = host_home.join(config_rel).exists();
        let version = found
            .as_deref()
            .and_then(command_version)
            .unwrap_or_else(|| "-".to_string());
        println!(
            "{:<10} {:<9} {:<9} {:<7} {}",
            id,
            if found.is_some() { "found" } else { "missing" },
            if config { "found" } else { "missing" },
            if found.is_some() { "yes" } else { "-" },
            version
        );
    }
    let manifests = crate::adapter_manifest::list_manifests(runtime_dir);
    if !manifests.is_empty() {
        println!("\nCustom adapter manifests:");
        for manifest in manifests {
            println!(
                "  {:<12} {:<24} bin={}",
                manifest.id,
                manifest.display_name,
                manifest.bin.join(",")
            );
        }
    }
    println!("\nUse `aegis-os run -- <agent>` to launch under the Phase 1 Linux sandbox.");
    Ok(())
}

pub(crate) fn agent_doctor(host_home: &Path, agent: &str, runtime_dir: &Path) -> anyhow::Result<()> {
    println!("Aegis agent doctor: {agent}");
    match agent {
        "agy" | "claude" | "codex" | "opencode" | "hermes" | "gemini" | "aider" | "goose" | "amp" => {}
        other => bail!("unknown agent '{other}'"),
    }
    match find_in_path(agent) {
        Some(path) => {
            println!("  binary: {}", path.display());
            println!("  version: {}", command_version(&path).unwrap_or_else(|| "-".into()));
        }
        None => println!("  binary: missing"),
    }
    let bwrap = aos_sandbox::linux_bwrap_path();
    match bwrap {
        Some(path) => {
            let version = std::process::Command::new(path)
                .arg("--version")
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .unwrap_or_else(|_| "-".into());
            println!("  bubblewrap: {path} ({version})");
            println!("  bind-fd: {}", if bwrap_supports_bind_fd(Path::new(path)) { "yes" } else { "no" });
            match probe_bwrap_userns(Path::new(path)) {
                Ok(()) => println!("  userns: ok"),
                Err(reason) => println!("  userns: blocked ({reason})"),
            }
        }
        None => println!("  bubblewrap: missing"),
    }
    if let Some((dir, value)) = latest_session(runtime_dir)? {
        println!(
            "  latest session: {} ({})",
            value.get("session_id").and_then(|v| v.as_str()).unwrap_or("-"),
            value.get("status").and_then(|v| v.as_str()).unwrap_or("unknown")
        );
        println!("  session dir: {}", dir.display());
    }
    let _ = host_home;
    Ok(())
}

#[cfg(target_os = "linux")]
pub(super) fn agent_mounts(
    host_home: &Path,
    command: &mut [String],
) -> anyhow::Result<(Vec<FdMount>, Option<String>)> {
    let Some(program) = command.first().cloned() else {
        bail!("aos run: no agent command given");
    };
    let found = if program.contains('/') {
        let candidate = PathBuf::from(&program);
        if candidate.parent().is_some_and(is_aegis_shim_dir) {
            candidate
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(find_in_path)
        } else {
            Some(candidate)
        }
    } else {
        find_in_path(&program)
    };
    let Some(binary) = found else {
        bail!("aos run: agent binary '{program}' was not found on the host PATH");
    };
    let canonical = std::fs::canonicalize(&binary).unwrap_or_else(|_| binary.clone());
    let mut mounts = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for path in [binary.parent(), canonical.parent()].into_iter().flatten() {
        if !path.starts_with(host_home) || !path.is_dir() {
            continue;
        }
        if path == host_home {
            bail!(
                "aos run: agent binary {} lives directly in the home directory; \
                 install it in a subdirectory so Aegis can mount only that directory",
                binary.display()
            );
        }
        let path = path.to_path_buf();
        if seen.insert(path.clone()) {
            mounts.push(fd_mount(&path, path.clone(), true)?);
        }
    }
    command[0] = binary.display().to_string();
    let home_prefix = host_home.to_string_lossy().to_string();
    let extra_path = binary
        .parent()
        .map(|p| p.display().to_string())
        .filter(|p| p.starts_with(&home_prefix));
    Ok((mounts, extra_path))
}


#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(super) fn canonicalize_allowing_missing(path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }
    for ancestor in path.ancestors() {
        if let Ok(canon_anc) = std::fs::canonicalize(ancestor) {
            if let Ok(rel) = path.strip_prefix(ancestor) {
                return if rel.as_os_str().is_empty() {
                    canon_anc
                } else {
                    canon_anc.join(rel)
                };
            }
        }
    }
    path.to_path_buf()
}

pub(crate) fn workspace_profile_name(root: &Path) -> Option<String> {
    let raw = std::fs::read_to_string(root.join(".aegis/workspace.json")).ok()?;
    let value: Value = serde_json::from_str(&raw).ok()?;
    let name = value.get("profile")?.as_str()?;
    let profile = aos_core::DomainProfile::for_name(name)?;
    Some(profile.domain.as_str().to_string())
}

pub(crate) fn detect_profile(root: &Path) -> &'static str {
    if root.join(".git").exists()
        || root.join("Cargo.toml").exists()
        || root.join("package.json").exists()
        || root.join("pyproject.toml").exists()
        || root.join("go.mod").exists()
    {
        return "code";
    }

    let mut docs = 0usize;
    let mut data = 0usize;
    let mut binary = 0usize;
    fn walk(dir: &Path, depth: usize, docs: &mut usize, data: &mut usize, binary: &mut usize) {
        if depth > 3 {
            return;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_dir() {
                if matches!(
                    entry.file_name().to_string_lossy().as_ref(),
                    "node_modules"
                        | "target"
                        | ".git"
                        | ".venv"
                        | "dist"
                        | "build"
                        | ".aegis"
                        | ".claude"
                        | ".codex"
                        | ".gemini"
                        | ".opencode"
                ) {
                    continue;
                }
                walk(&path, depth + 1, docs, data, binary);
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            match path
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase()
                .as_str()
            {
                "md" | "mdx" | "tex" | "bib" | "docx" | "pptx" => *docs += 1,
                "csv" | "tsv" | "parquet" | "json" | "jsonl" | "sql" | "ipynb" => *data += 1,
                "png" | "jpg" | "jpeg" | "tiff" | "pdf" | "psd" | "cad" | "svg" => *binary += 1,
                _ => {}
            }
        }
    }
    walk(root, 0, &mut docs, &mut data, &mut binary);
    match (docs > 0, data > 0, binary > 0) {
        (true, false, false) => "docs",
        (false, true, false) => "data",
        (false, false, true) => "binary",
        (false, false, false) => "code",
        _ => "mixed",
    }
}


pub(super) fn sha256_hex(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
}

pub(super) fn diff_label(kind: &aos_core::DiffChangeType) -> &'static str {
    kind.short_label()
}

pub(crate) fn approval_evidence(diffs: &[aos_core::FileDiffEntry]) -> anyhow::Result<(Value, String)> {
    Ok(aos_core::compute_diff_evidence(diffs, false, false))
}

pub(crate) fn sanitize_terminal_line(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    for ch in line.chars() {
        match ch {
            '\x1b' => out.push_str("\\u001b"),
            '\r' => out.push_str("\\r"),
            '\x00'..='\x08' | '\x0b'..='\x1f' | '\x7f' => {
                out.push_str(&format!("\\u{:04x}", ch as u32));
            }
            '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => {
                out.push_str(&format!("\\u{:04x}", ch as u32));
            }
            _ => out.push(ch),
        }
    }
    out
}

pub(super) fn print_evidence(diffs: &[aos_core::FileDiffEntry]) {
    let empty = std::collections::BTreeSet::new();
    print_evidence_with_annotations(diffs, &empty);
}

pub(super) fn print_evidence_with_annotations(
    diffs: &[aos_core::FileDiffEntry],
    concurrent_host_changes: &std::collections::BTreeSet<String>,
) {
    for diff in diffs.iter().take(20) {
        let note = if concurrent_host_changes.contains(&diff.relative_path) {
            " [3-way merge candidate: host also modified]"
        } else {
            ""
        };
        println!(
            "{} {}{}",
            diff_label(&diff.change_type),
            sanitize_terminal_line(&diff.relative_path),
            note
        );
        if let Some(preview) = &diff.preview_diff {
            for line in preview.lines().take(40) {
                println!("  {}", sanitize_terminal_line(line));
            }
        }
    }
    if diffs.len() > 20 {
        println!("... {} more file(s)", diffs.len() - 20);
    }
}

pub(super) fn approve_interactively(
    diffs: &[aos_core::FileDiffEntry],
    evidence_hash: &str,
    escalation_id: &str,
) -> anyhow::Result<bool> {
    print_evidence(diffs);
    println!("\nEvidence: {evidence_hash}");
    if !io::stdin().is_terminal() {
        bail!(
            "aos commit: approval required ({escalation_id}); run `aegis-os approvals approve {escalation_id}` \
             or rerun with `--yes` after reviewing `aos diff`"
        );
    }
    print!("Approve commit? [y/N] ");
    io::stdout().flush()?;
    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    Ok(matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes"))
}

pub(super) fn append_audit(session_dir: &Path, mut event: Value) {
    const GENESIS: &str =
        "0000000000000000000000000000000000000000000000000000000000000000";
    let path = session_dir.join("audit.jsonl");
    let prev_hash = std::fs::read_to_string(&path)
        .ok()
        .and_then(|raw| {
            raw.lines()
                .rev()
                .find(|line| !line.trim().is_empty())
                .and_then(|line| serde_json::from_str::<Value>(line).ok())
                .and_then(|value| {
                    value
                        .get("event_hash")
                        .and_then(|v| v.as_str())
                        .map(str::to_string)
                })
        })
        .unwrap_or_else(|| GENESIS.to_string());

    let canonical = json!({
        "prev_hash": prev_hash,
        "event": event.clone(),
    });
    let event_hash = serde_json::to_vec(&canonical)
        .ok()
        .map(|bytes| sha256_hex(&bytes));
    if let Some(hash) = event_hash {
        event["prev_hash"] = json!(prev_hash);
        event["event_hash"] = json!(hash);
    }

    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        let _ = writeln!(file, "{}", event);
    }
}

pub(crate) fn resolved_verify_command(host_project: &Path, override_cmd: Option<&str>) -> Option<(String, u64)> {
    if let Some(cmd) = override_cmd.map(str::trim).filter(|c| !c.is_empty()) {
        return Some((cmd.to_string(), 60_000));
    }
    if let Ok(cmd) = std::env::var("AOS_VERIFY_CMD") {
        let cmd = cmd.trim();
        if !cmd.is_empty() {
            return Some((cmd.to_string(), 60_000));
        }
    }
    // `workspace.json` is the domain-profile configuration; `verify.json` is the legacy
    // single-gate file kept for existing projects.
    if let Ok(raw) = std::fs::read_to_string(host_project.join(".aegis/workspace.json")) {
        if let Ok(value) = serde_json::from_str::<Value>(&raw) {
            if let Some(cmd) = value
                .pointer("/verify/cmd")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|c| !c.is_empty())
            {
                let timeout = value
                    .pointer("/verify/timeout_ms")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(60_000);
                return Some((cmd.to_string(), timeout));
            }
        }
    }
    let cfg = host_project.join(".aegis/verify.json");
    let raw = std::fs::read_to_string(cfg).ok()?;
    let value: Value = serde_json::from_str(&raw).ok()?;
    let cmd = value
        .get("verify_cmd")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|c| !c.is_empty())?
        .to_string();
    let timeout = value
        .get("timeout_ms")
        .and_then(|v| v.as_u64())
        .unwrap_or(60_000);
    Some((cmd, timeout))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn cmd_sessions_compact(
    runtime_dir: &Path,
    sessions: Vec<String>,
    all_clean: bool,
    workspace_filter: Option<&Path>,
    older_than_days: Option<u64>,
    force: bool,
    apply: bool,
    as_json: bool,
) -> anyhow::Result<()> {
    if sessions.is_empty() && !all_clean {
        bail!("specify session ID(s) to compact, or pass --all-clean");
    }

    let mut outcomes: Vec<CompactOutcome> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    if !sessions.is_empty() {
        for raw_id in sessions {
            let clean = raw_id.trim();
            if clean.is_empty() || clean.contains('/') || clean.contains('\\') || clean.contains("..")
            {
                bail!("invalid session_id '{raw_id}'");
            }
            let dir = runtime_dir.join("sessions").join(clean);
            if !dir.join("session.json").is_file() {
                bail!("session '{}' not found under {}", clean, runtime_dir.display());
            }
            outcomes.push(compact_session_dir(runtime_dir, &dir, force, !apply)?);
        }
    } else {
        let ws_canon = workspace_filter
            .map(|p| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf()));
        let sessions_dir = runtime_dir.join("sessions");
        if let Ok(entries) = std::fs::read_dir(&sessions_dir) {
            let mut dirs: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
            dirs.sort();
            for dir in dirs {
                let meta_path = dir.join("session.json");
                let Ok(raw) = std::fs::read_to_string(&meta_path) else {
                    continue;
                };
                let Ok(value) = serde_json::from_str::<Value>(&raw) else {
                    continue;
                };
                if let Some(ref target_ws) = ws_canon {
                    let Some(ws_str) = value.get("workspace").and_then(|v| v.as_str()) else {
                        continue;
                    };
                    let ses_ws = std::fs::canonicalize(ws_str)
                        .unwrap_or_else(|_| PathBuf::from(ws_str));
                    if &ses_ws != target_ws {
                        continue;
                    }
                }
                let info = inspect_session_disk(runtime_dir, &dir, &value);
                if info.live_running {
                    continue;
                }
                if info.compacted && info.payload_bytes == 0 {
                    continue;
                }
                if let Some(min_days) = older_than_days {
                    if info.age_days < min_days {
                        continue;
                    }
                }
                if info.dirty && !force {
                    warnings.push(format!(
                        "skipped dirty session '{}' ({} payload; inspect with `aegis-os diff --session {}`)",
                        info.session_id,
                        crate::disk::format_bytes(info.payload_bytes),
                        info.session_id
                    ));
                    continue;
                }
                if info.payload_bytes == 0 {
                    continue;
                }
                outcomes.push(compact_session_dir(runtime_dir, &dir, force, !apply)?);
            }
        }
    }

    let total_bytes: u64 = outcomes.iter().map(|o| o.reclaimed_bytes).sum();
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "dry_run": !apply,
                "count": outcomes.len(),
                "reclaimable_bytes": if apply { 0 } else { total_bytes },
                "reclaimed_bytes": if apply { total_bytes } else { 0 },
                "sessions": outcomes,
                "warnings": warnings,
            }))?
        );
        return Ok(());
    }

    println!(
        "Aegis Session Compaction ({})",
        if apply { "APPLIED" } else { "DRY RUN" }
    );
    if outcomes.is_empty() {
        println!("  No eligible sessions to compact.");
    } else {
        for o in &outcomes {
            let tag = if o.already_compacted {
                "already compacted"
            } else if o.applied {
                "compacted"
            } else {
                "would compact"
            };
            println!(
                "  {:<18} {:>10}  {}",
                o.session_id,
                crate::disk::format_bytes(o.reclaimed_bytes),
                tag
            );
        }
        println!(
            "  Total {}: {}",
            if apply { "reclaimed" } else { "reclaimable" },
            crate::disk::format_bytes(total_bytes)
        );
    }
    for w in &warnings {
        println!("  ! {w}");
    }
    if !apply && total_bytes > 0 {
        println!("Dry-run complete. Re-run with `--yes` to apply.");
    }
    Ok(())
}

pub(crate) fn cmd_sessions_rm(
    runtime_dir: &Path,
    sessions: Vec<String>,
    force: bool,
    apply: bool,
    as_json: bool,
) -> anyhow::Result<()> {
    let mut outcomes: Vec<RemoveOutcome> = Vec::with_capacity(sessions.len());
    for id in &sessions {
        outcomes.push(remove_session_by_id(runtime_dir, id, force, !apply)?);
    }
    let total_bytes: u64 = outcomes.iter().map(|o| o.reclaimed_bytes).sum();
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "dry_run": !apply,
                "count": outcomes.len(),
                "reclaimable_bytes": if apply { 0 } else { total_bytes },
                "reclaimed_bytes": if apply { total_bytes } else { 0 },
                "sessions": outcomes,
            }))?
        );
        return Ok(());
    }

    println!(
        "Aegis Session Removal ({})",
        if apply { "APPLIED" } else { "DRY RUN" }
    );
    for o in &outcomes {
        println!(
            "  {:<18} {:>10}  {}",
            o.session_id,
            crate::disk::format_bytes(o.reclaimed_bytes),
            if o.applied { "removed" } else { "would remove" }
        );
    }
    println!(
        "  Total {}: {}",
        if apply { "reclaimed" } else { "reclaimable" },
        crate::disk::format_bytes(total_bytes)
    );
    if !apply && total_bytes > 0 {
        println!("Dry-run complete. Re-run with `--yes` to apply.");
    }
    Ok(())
}
