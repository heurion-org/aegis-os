//! Phase 1 enforced launcher: run an agent process tree inside a bwrap sandbox.
//!
//! The launcher intentionally does not reuse `SandboxInstance::exec`: that path is built for
//! non-interactive MCP `proc_exec` (stdin=null, piped stdout/stderr, `--new-session`). An agent
//! TUI needs the terminal, so this module builds a separate bwrap command line and lets the
//! child inherit the caller's stdio.
//!
//! Scope notes for Phase 1:
//! - Linux only; macOS Seatbelt is Phase 4.
//! - No egress proxy yet: network is shared and the banner says so.
//! - No policy broker/approvals yet: this is the containment layer, not the full approval UX.
//!
//! Shadow / home / project sources are passed as inherited file descriptors (`--bind-fd` /
//! `--ro-bind-fd`) because bwrap resolves *path* sources in the host namespace. Once `/home`
//! or `/tmp` is replaced by tmpfs, a path source under those trees is no longer resolvable.

use aos_core::{
    AgentIdentity, AuditEvent, EscalationStatus, ExecSpec, IsolationTier, LeaseGrant, LeaseKind,
    PolicyContext, PolicyDecision, PolicyEngine, ResourceLimits, SandboxConfig, SandboxDriver,
    TransactionalWorkspace,
};
use aos_egress::{
    AegisEgressGateway, BudgetPolicy, CustomRedactionRule, DlpGatewayConfig, EgressGuardEvent,
    ModelRate, PseudonymMode, SecretVaultEntry, UsageSnapshot,
};
use aos_mcp_gateway::AegisRuntimeKernel;
use aos_sandbox::NativeOsSandboxDriver;
use axum::{
    extract::{Path as AxumPath, Query, State},
    response::Html,
    routing::{get, post},
    Form, Router,
};
use serde::Deserialize;
use aos_vfs::CoWWorkspace;
use anyhow::{bail, Context};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
#[cfg(any(target_os = "linux", test))]
use std::fs::File;
use std::io::{self, IsTerminal, Write};
#[cfg(any(target_os = "linux", test))]
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::process::Command;

mod approvals;
mod artifacts;
mod claude_via;
mod credentials;
mod egress;
mod lifecycle;
#[cfg(target_os = "macos")]
mod listen_guard;
pub(crate) mod pty;
pub(crate) mod pty_hub;
mod session_ops;
mod staging;
pub(crate) use approvals::{approval_decide, approval_show, approvals_list, approvals_serve};
use credentials::*;
pub(crate) use credentials::{
    backfill_host_agy_credentials_from_sessions, build_resume_command,
    extract_native_conversation_id, restore_native_oauth_store_for_agent,
    restore_or_seed_agy_oauth_cache, restore_or_seed_claude_oauth_cache, sync_credentials,
};
#[cfg(test)]
pub(crate) use credentials::extract_agy_conversation_id;
use egress::*;
pub(crate) use egress::{
    build_configured_registry_engine, build_egress_event_sink,
    default_egress_allow_domains_with_registry, harvest_host_secrets, l7_base_url_envs,
    register_boundary_secrets, resolve_session_dlp_settings,
};
#[cfg(test)]
pub(crate) use egress::resolve_session_dlp_settings_with_env;
use lifecycle::*;
use artifacts::*;
use pty::*;
use session_ops::*;
pub(crate) use artifacts::{artifacts_fetch, artifacts_list, publish, verify};
pub(crate) use session_ops::{
    agent_doctor, agent_list, approval_evidence, cmd_sessions_compact, cmd_sessions_rm,
    commit_with_expected_hash, commit_with_full_options, compact_session_dir,
    detect_profile, diff, discard, discard_with_options, find_in_path, inspect_session_disk, last,
    relax_session_readonly_shims, remove_session_vault_cow, resolve_resume_session,
    resolved_verify_command, sanitize_terminal_line, session_cow_dir_for_diff,
    session_running_liveness, status, why, workspace_profile_name,
    find_auto_resume_session_by_conversation,
    SessionDiskInfo,
};
#[cfg(feature = "desktop-daemon")]
pub(crate) use session_ops::{list_sessions_for_workspace, load_session_by_id};

fn current_launcher_process_info() -> (u32, Option<u64>) {
    let pid = std::process::id();
    let start_time = aos_core::session::proc_info(pid).map(|p| p.start_time);
    (pid, start_time)
}
use staging::*;
pub(crate) use staging::{ConfinedMcpTransport, install_git_shim, rewrite_hermes_config_for_l7, rewrite_opencode_config_for_l7, seed_agent_home, stage_confined_mcp_configs};

#[cfg(any(target_os = "linux", test))]
pub(super) const STAGE_ROOT: &str = "/run/aegis";
#[cfg(any(target_os = "linux", test))]
pub(super) const HOST_STAGE: &str = "/run/aegis/host";
#[cfg(any(target_os = "linux", test))]
pub(super) const AGENT_STAGE: &str = "/run/aegis/agent";
#[cfg(any(target_os = "linux", test))]
pub(super) const TOOLCHAIN_STAGE: &str = "/run/aegis/toolchain";

/// Sensitive agent configuration files that must stay host-owned and read-only in the sandbox.
/// They are seeded into the session home first, then over-mounted read-only.
pub(super) const PROTECTED_AGENT_CONFIGS: &[&str] = &[
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".codex/config.toml",
    ".gemini/config/hooks.json",
    ".gemini/config/mcp_config.json",
    ".gemini/antigravity-cli/mcp_config.json",
    ".cursor/mcp.json",
    ".hermes/config.yaml",
    ".config/opencode/opencode.json",
    ".config/opencode/opencode.jsonc",
    ".run/aegis-broker.json",
    ".aegis/git-ro.gitconfig",
    ".m2/settings.xml",
    ".gradle/init.d/aegis-registry.gradle",
    ".nuget/NuGet/NuGet.Config",
];

pub(super) const PROTECTED_AGENT_PLUGIN_DIRS: &[&str] = &[
    ".claude/hooks",
    ".claude/plugins",
    ".gemini/hooks",
    ".gemini/extensions",
    ".hermes/hooks",
    ".hermes/plugins",
    ".config/opencode/plugins",
    ".config/opencode/plugin",
];

/// Project-relative agent/MCP configuration files protected from in-session self-modification.
pub(super) const PROJECT_PROTECTED_CONFIGS: &[&str] = &[
    ".mcp.json",
    "opencode.json",
    "opencode.jsonc",
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".codex/config.toml",
    ".gemini/config/hooks.json",
    ".gemini/settings.json",
    ".cursor/mcp.json",
    ".aegis/registries.json",
    ".agents/hooks.json",
    ".agents/mcp_config.json",
    ".agents/plugins.json",
    ".agent/hooks.json",
    ".agent/mcp_config.json",
    ".agent/plugins.json",
    "_agents/hooks.json",
    "_agents/mcp_config.json",
    "_agents/plugins.json",
    "_agent/hooks.json",
    "_agent/mcp_config.json",
    "_agent/plugins.json",
];

/// Project-relative executable plugin subdirectories protected from in-session self-modification.
/// Skills (`skills/`) and rules (`rules/`) remain writable inside the CoW shadow and gated by R0b.
pub(super) const PROJECT_PROTECTED_SUBDIRS: &[&str] = &[
    ".agents/plugins",
    ".agent/plugins",
    "_agents/plugins",
    "_agent/plugins",
];

/// Agent state/config roots seeded from the host home into the session home. Writes stay in the
/// session copy; host files are never bind-mounted read-write.
pub(super) const SEEDED_AGENT_DIRS: &[&str] = &[
    ".claude",
    ".codex",
    ".gemini",
    // `SEED_SKIP_NAMES` skips `"projects"` (bulk `.claude/projects` transcripts), so seed
    // Gemini/Antigravity's tiny project registry (`default-cli-project.json`) explicitly.
    ".gemini/config/projects",
    ".hermes",
    ".config/opencode",
];

pub(super) const SEEDED_AGENT_FILES: &[&str] = &[
    ".claude.json",
    ".rustup/settings.toml",
    ".local/share/opencode/auth.json",
    ".cache/opencode/models.json",
    ".config/opencode/package.json",
    ".config/opencode/package-lock.json",
    ".hermes/models_dev_cache.json",
    ".hermes/models_dev_cache.etag",
    ".hermes/install_id",
    ".gemini/antigravity-cli/cache/onboarding.json",
];

/// Runtime state that must survive across sessions (conversation history, todos).
/// Note: `.local/share/opencode` root is intentionally excluded because it stores plaintext API keys
/// in `auth.json` and `opencode.db`; only the `storage/` subdirectory (session transcripts) is mounted.
/// `seed_agent_home` seeds a placeholder-sanitized copy of `auth.json` instead.
#[cfg(target_os = "linux")]
pub(super) const PERSISTED_AGENT_STATE_DIRS: &[&str] = &[
    ".claude/projects",
    ".claude/todos",
    ".codex/sessions",
    ".codex/log",
    ".local/share/opencode/storage",
    ".gemini/antigravity-cli/brain",
    ".gemini/antigravity/brain",
    ".gemini/antigravity-ide/brain",
    ".gemini/antigravity-cli/conversations",
    ".gemini/antigravity/conversations",
    ".gemini/antigravity-ide/conversations",
    ".gemini/config/projects",
];

/// Session databases, virtualenvs, and caches can be multi-GB; do not copy them into every session.
pub(super) const SEED_SKIP_NAMES: &[&str] = &[
    "projects",
    "sessions",
    "logs",
    "log",
    "brain",
    "conversations",
    "annotations",
    "implicit",
    "presence",
    "crashes",
    "conversation_summaries.db",
    "conversation_summaries.db-wal",
    "conversation_summaries.db-shm",
    "cache",
    "tmp",
    "hermes-agent",
    "runtime",
    "installs",
    "tools",
    "gateway.lock",
    "gateway.pid",
    "gateway_state.json",
    ".hermes-update-in-progress",
    ".hermes-update-in-progress.lock",
    "kanban.db",
    "kanban.db-wal",
    "kanban.db-shm",
    "projects.db",
    "venv",
    ".venv",
    "node_modules",
    "opencode.db",
    "opencode.db-wal",
    "opencode.db-shm",
    "state.db",
    "state.db-wal",
    "state.db-shm",
    "image_cache",
    "audio_cache",
    "document_cache",
    "browser_profile",
    "whatsapp",
];

pub(super) const MAX_SEED_FILE_BYTES: u64 = 8 * 1024 * 1024;

#[cfg(any(target_os = "linux", test))]
pub(super) struct FdMount {
    pub(super) file: File,
    pub(super) dest: PathBuf,
    pub(super) readonly: bool,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct RunEgressOptions {
    pub dlp_mode: Option<String>,
    pub dlp_config: Option<PathBuf>,
    pub budget_usd: Option<f64>,
    pub max_tokens: Option<u64>,
    pub max_loop_streak: Option<u32>,
    pub registry_mode: aos_egress::RegistryMode,
    pub registry_allow: Vec<String>,
    pub allow_install_scripts: bool,
    pub allow_host_ports: Vec<u16>,
    pub seed_from_cow_base: Option<PathBuf>,
    pub isolated: bool,
    pub vcpus: u32,
    pub mem_mb: u64,
    pub tool_profile: Option<String>,
    pub share: bool,
    pub local_only: bool,
    pub detach: bool,
    pub exit_code_on_changes: bool,
    pub internal_detached_host: bool,
    pub internal_session_id: Option<String>,
    pub via: Option<String>,
    pub via_from_env: bool,
    pub model: Option<String>,
    pub workspace_override: Option<PathBuf>,
}

/// Validates explicit `--allow-host-port` entries: rejects port `0`, deduplicates preserving
/// order, caps at 8 ports, and rejects collisions with internal `forbidden_ports`.
pub(crate) fn validate_allow_host_ports(
    ports: &[u16],
    forbidden_ports: &[u16],
) -> anyhow::Result<Vec<u16>> {
    let mut out = Vec::new();
    for &port in ports {
        if port == 0 {
            bail!("aos run: --allow-host-port 0 is invalid");
        }
        if forbidden_ports.contains(&port) {
            bail!(
                "aos run: --allow-host-port {port} collides with an internal Aegis proxy/broker port"
            );
        }
        if !out.contains(&port) {
            out.push(port);
        }
    }
    if out.len() > 8 {
        bail!("aos run: at most 8 --allow-host-port entries are allowed");
    }
    Ok(out)
}

pub(super) fn resolve_optional_claude_bridge(
    host_home: &Path,
    harvested_secrets: &std::collections::HashMap<String, String>,
    command: &[String],
    egress_opts: &RunEgressOptions,
) -> anyhow::Result<Option<aos_egress::ClaudeBridgeConfig>> {
    let Some(ref via) = egress_opts.via else {
        return Ok(None);
    };
    if egress_opts.via_from_env && !is_claude_command(command) {
        return Ok(None);
    }
    let cfg = claude_via::resolve_claude_bridge(
        via,
        egress_opts.model.as_deref(),
        host_home,
        harvested_secrets,
    )?;
    Ok(Some(cfg))
}

pub(super) fn format_claude_bridge_banner_line(cfg: &aos_egress::ClaudeBridgeConfig) -> String {
    let model_disp = cfg.model_override.as_deref().unwrap_or("<request-model>");
    format!(
        "  model-via: {} -> {} ({:?} via /__aegis/base/claude-bridge)",
        cfg.provider_label, model_disp, cfg.wire_protocol
    )
}

pub(super) async fn stage_registry_for_gateway(
    gateway: &AegisEgressGateway,
    agent_home: &Path,
    proxy_for_agent: &str,
) -> Option<(aos_egress::RegistryMode, PathBuf)> {
    let engine = gateway.registry_engine().await?;
    let extra_git_hosts: Vec<String> = engine.config.extra_git_hosts.iter().cloned().collect();
    let host_git_cfg =
        aos_egress::stage_readonly_registry_configs(agent_home, proxy_for_agent, &extra_git_hosts)
            .ok()?;
    Some((engine.mode(), host_git_cfg))
}

pub(super) fn format_registry_banner_line(
    mode: aos_egress::RegistryMode,
    allow_scripts: bool,
) -> String {
    format!(
        "  registry: mode={}, ro-proxy=/__aegis/reg/<eco> (install-scripts={})",
        mode,
        if allow_scripts { "allowed" } else { "blocked" }
    )
}

/// Seeds a fresh session's `dst_cow_base` zero-copy from an existing CoW workspace base
/// (`upper_workspace` + `baseline_snapshot`) without mutating the source snapshot.
pub(crate) async fn seed_cow_base_from_existing(
    src_cow_base: &Path,
    dst_cow_base: &Path,
) -> anyhow::Result<()> {
    let src_real = std::fs::read_link(src_cow_base).unwrap_or_else(|_| src_cow_base.to_path_buf());
    let src_upper = CoWWorkspace::ensure_no_symlink_components(&src_real, Path::new("upper_workspace"))?;
    let src_baseline =
        CoWWorkspace::ensure_no_symlink_components(&src_real, Path::new("baseline_snapshot"))?;
    if !src_upper.is_dir() || !src_baseline.is_dir() {
        bail!(
            "cannot seed CoW workspace from {}: missing upper_workspace or baseline_snapshot",
            src_real.display()
        );
    }
    CoWWorkspace::cow_sync_dir(&src_upper, &dst_cow_base.join("upper_workspace")).await?;
    CoWWorkspace::cow_sync_dir(&src_baseline, &dst_cow_base.join("baseline_snapshot")).await?;
    let init_marker = dst_cow_base.join(".initialized");
    aos_core::session::write_bytes_atomic_synced_async(
        &init_marker,
        chrono::Utc::now().to_rfc3339().into_bytes(),
    )
    .await?;
    Ok(())
}

#[derive(Clone)]
pub(super) struct ExitTelemetryContext {
    pub(super) gateway: Arc<AegisEgressGateway>,
    pub(super) identity: AgentIdentity,
}


#[cfg(any(target_os = "linux", test))]
pub(super) struct LauncherPlan {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(super) bwrap: PathBuf,
    pub(super) project: PathBuf,
    pub(super) host_name: String,
    pub(super) fds: Vec<FdMount>,
    pub(super) network_shared: bool,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    project_readonly: bool,
    command: Vec<String>,
    session_id: String,
    extra_path: Option<String>,
    toolchain_paths: Vec<String>,
}

#[cfg(any(target_os = "linux", test))]
pub(super) fn push_dir_chain(args: &mut Vec<String>, path: &Path) {
    let mut chain: Vec<&Path> = path.ancestors().collect();
    chain.reverse();
    for ancestor in chain {
        if ancestor == Path::new("/") || ancestor.as_os_str().is_empty() {
            continue;
        }
        args.push("--dir".to_string());
        args.push(ancestor.display().to_string());
    }
}

#[cfg(any(target_os = "linux", test))]
pub(super) fn mask_sensitive_host_paths(args: &mut Vec<String>) {
    const SENSITIVE_PATHS: &[&str] = &[
        "/etc/shadow",
        "/etc/gshadow",
        "/etc/sudoers",
        "/etc/sudoers.d",
        "/etc/ssl/private",
        "/etc/kubernetes",
        "/etc/wireguard",
        "/etc/letsencrypt",
        "/etc/openvpn",
        "/etc/docker",
        "/etc/containerd",
        "/etc/gitlab",
    ];
    for path in SENSITIVE_PATHS {
        let p = Path::new(path);
        let Ok(meta) = std::fs::symlink_metadata(p) else {
            continue;
        };
        let target = if meta.file_type().is_symlink() {
            std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
        } else {
            p.to_path_buf()
        };
        let Ok(meta) = std::fs::metadata(&target) else {
            continue;
        };
        if meta.is_dir() {
            args.extend([
                "--tmpfs".to_string(),
                target.display().to_string(),
            ]);
        } else if meta.is_file() {
            args.extend([
                "--ro-bind".to_string(),
                "/dev/null".to_string(),
                target.display().to_string(),
            ]);
        }
    }

    // Host SSH private keys are files, not a directory we can mask wholesale (ssh_config is
    // harmless). Hide only the host key files.
    if let Ok(entries) = std::fs::read_dir("/etc/ssh") {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.starts_with("ssh_host_") {
                let path = std::fs::canonicalize(entry.path()).unwrap_or_else(|_| entry.path());
                if path.is_file() {
                    args.extend([
                        "--ro-bind".to_string(),
                        "/dev/null".to_string(),
                        path.display().to_string(),
                    ]);
                }
            }
        }
    }
}

#[cfg(any(target_os = "linux", test))]
impl LauncherPlan {
    fn linux_args(&self) -> Vec<String> {
        let mut args = vec![
            "--die-with-parent".to_string(),
            // `--unshare-all` keeps the existing sandbox posture; Phase 1 adds `--share-net`
            // because the egress proxy is not part of this slice.
            "--unshare-all".to_string(),
            "--ro-bind".to_string(),
            "/".to_string(),
            "/".to_string(),
            "--proc".to_string(),
            "/proc".to_string(),
            "--dev".to_string(),
            "/dev".to_string(),
            // Detach from the caller's controlling terminal so TIOCSTI cannot inject keystrokes
            // into the host shell. TUI clients still inherit the tty fds; verify per client.
            "--new-session".to_string(),
        ];

        mask_sensitive_host_paths(&mut args);

        // Hide host user data while keeping system/toolchain paths visible read-only.
        let mut mask_targets: Vec<PathBuf> = Vec::new();
        for dir in ["/tmp", "/home", "/root", "/run", "/var", "/mnt", "/media", "/srv", "/sys"] {
            let path = Path::new(dir);
            if !path.exists() {
                continue;
            }
            // Fedora Silverblue/ostree makes /home a symlink to /var/home. bwrap cannot mount
            // tmpfs on a symlink destination, so mask the resolved directory instead.
            let target = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
            if !mask_targets.contains(&target) {
                mask_targets.push(target);
            }
        }
        // Mask broad parents before nested symlink targets (/var before /var/home).
        mask_targets.sort_by_key(|p| p.components().count());
        for target in mask_targets {
            args.extend(["--tmpfs".to_string(), target.display().to_string()]);
        }

        // /run is now a private tmpfs; create the writable staging tree there.
        args.extend([
            "--dir".to_string(),
            STAGE_ROOT.to_string(),
            "--dir".to_string(),
            HOST_STAGE.to_string(),
            "--dir".to_string(),
            TOOLCHAIN_STAGE.to_string(),
            "--dir".to_string(),
            AGENT_STAGE.to_string(),
        ]);

        // Mount points for the fd-backed binds. Sources are inherited fds, so they remain valid
        // regardless of which host paths have already been masked.
        push_dir_chain(&mut args, Path::new(STAGE_ROOT));
        push_dir_chain(&mut args, Path::new(HOST_STAGE));
        push_dir_chain(&mut args, Path::new(TOOLCHAIN_STAGE));
        push_dir_chain(&mut args, Path::new(AGENT_STAGE));
        push_dir_chain(&mut args, &self.project);
        push_dir_chain(&mut args, &self.project.join(".git"));

        for mount in &self.fds {
            if let Some(parent) = mount.dest.parent() {
                push_dir_chain(&mut args, parent);
            }
            args.push(if mount.readonly {
                "--ro-bind-fd".to_string()
            } else {
                "--bind-fd".to_string()
            });
            args.push(mount.file.as_raw_fd().to_string());
            args.push(mount.dest.display().to_string());
        }

        args.extend([
            "--chdir".to_string(),
            self.project.display().to_string(),
        ]);
        if self.network_shared {
            args.push("--share-net".to_string());
        }
        args.push("--".to_string());
        args.extend(self.command.iter().cloned());
        args
    }

    fn envs(&self) -> Vec<(String, String)> {
        let mut path = vec![
            format!("{AGENT_STAGE}/.aegis-bin"),
            format!("{STAGE_ROOT}/bin"),
        ];
        if let Some(extra) = &self.extra_path {
            path.push(extra.clone());
        }
        path.extend([
            format!("{TOOLCHAIN_STAGE}/local/bin"),
            format!("{TOOLCHAIN_STAGE}/cargo/bin"),
            format!("{TOOLCHAIN_STAGE}/bun/bin"),
            format!("{TOOLCHAIN_STAGE}/volta/bin"),
        ]);
        path.extend(self.toolchain_paths.iter().cloned());
        path.extend([
            "/home/linuxbrew/.linuxbrew/bin".to_string(),
            "/home/linuxbrew/.linuxbrew/sbin".to_string(),
            "/run/current-system/sw/bin".to_string(),
            "/nix/var/nix/profiles/default/bin".to_string(),
            "/usr/local/bin".to_string(),
            "/usr/bin".to_string(),
            "/bin".to_string(),
            "/usr/sbin".to_string(),
            "/sbin".to_string(),
        ]);
        path.dedup();

        let agent_tmp = format!("{AGENT_STAGE}/tmp");
        let mut envs = vec![
            ("HOME".to_string(), AGENT_STAGE.to_string()),
            ("TMPDIR".to_string(), agent_tmp.clone()),
            ("TMP".to_string(), agent_tmp.clone()),
            ("TEMP".to_string(), agent_tmp.clone()),
            ("PATH".to_string(), path.join(":")),
            ("XDG_CONFIG_HOME".to_string(), format!("{AGENT_STAGE}/.config")),
            ("XDG_DATA_HOME".to_string(), format!("{AGENT_STAGE}/.local/share")),
            ("XDG_STATE_HOME".to_string(), format!("{AGENT_STAGE}/.local/state")),
            ("XDG_CACHE_HOME".to_string(), format!("{AGENT_STAGE}/.cache")),
            ("XDG_RUNTIME_DIR".to_string(), format!("{AGENT_STAGE}/.run")),
            ("CLAUDE_CODE_TMPDIR".to_string(), agent_tmp),
            ("HERMES_HOME".to_string(), format!("{AGENT_STAGE}/.hermes")),
            ("HERMES_DISABLE_LAZY_INSTALLS".to_string(), "1".to_string()),
            ("CARGO_HOME".to_string(), format!("{AGENT_STAGE}/.cargo")),
            ("RUSTUP_HOME".to_string(), format!("{AGENT_STAGE}/.rustup")),
            ("BUN_INSTALL".to_string(), format!("{AGENT_STAGE}/.bun")),
            ("PYTHONDONTWRITEBYTECODE".to_string(), "1".to_string()),
            ("AOS_SESSION_ID".to_string(), self.session_id.clone()),
            ("AOS_ENFORCEMENT".to_string(), "enforced".to_string()),
            ("AOS_WORKSPACE".to_string(), self.project.display().to_string()),
            (
                "AOS_HOST_ROOT".to_string(),
                format!("{HOST_STAGE}/{}", self.host_name),
            ),
            ("AOS_GIT_VIEW".to_string(), self.git_view_enabled().to_string()),
            ("GIT_OPTIONAL_LOCKS".to_string(), "0".to_string()),
            ("GIT_CONFIG_NOSYSTEM".to_string(), "1".to_string()),
            ("GIT_CONFIG_GLOBAL".to_string(), "/dev/null".to_string()),
            (
                "GIT_INDEX_FILE".to_string(),
                format!("{AGENT_STAGE}/.aegis-git-index"),
            ),
        ];

        for key in ["TERM", "LANG", "LC_ALL", "SHELL", "USER", "LOGNAME"] {
            if let Ok(value) = std::env::var(key) {
                envs.push((key.to_string(), value));
            }
        }
        envs
    }

    fn git_view_enabled(&self) -> bool {
        self.fds
            .iter()
            .any(|m| m.dest == self.project.join(".git"))
    }

    #[cfg(target_os = "linux")]
    pub(super) fn mount_fds(&self) -> Vec<libc::c_int> {
        self.fds.iter().map(|m| m.file.as_raw_fd()).collect()
    }
}

pub(crate) fn host_home() -> anyhow::Result<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .context("HOME is not set; cannot locate agent configuration")
}

#[cfg(any(target_os = "linux", test))]
pub(super) fn fd_mount(path: &Path, dest: impl Into<PathBuf>, readonly: bool) -> anyhow::Result<FdMount> {
    let file = File::open(path)
        .with_context(|| format!("opening {} for sandbox mount", path.display()))?;
    let raw = file.as_raw_fd();
    // Guarantee fd >= 3 even if the caller closed stdin/stdout/stderr; otherwise bwrap could
    // interpret the mount fd as the agent's stdin. Use F_DUPFD_CLOEXEC so unrelated child
    // processes never inherit mount descriptors; the bwrap pre_exec hook clears FD_CLOEXEC
    // exclusively inside the bwrap child before exec.
    // SAFETY: `raw` is an open `File` descriptor; `F_DUPFD_CLOEXEC` duplicates it atomically with `FD_CLOEXEC`.
    let dup = unsafe { libc::fcntl(raw, libc::F_DUPFD_CLOEXEC, 3) };
    if dup < 0 {
        bail!("duplicating fd {raw} for {} failed", path.display());
    }
    drop(file);
    // SAFETY: `dup` is a newly created, uniquely owned file descriptor (`>= 3`).
    let file = unsafe { <File as std::os::fd::FromRawFd>::from_raw_fd(dup) };
    Ok(FdMount {
        file,
        dest: dest.into(),
        readonly,
    })
}


#[cfg(target_os = "linux")]
pub(super) fn git_view(
    host_project: &Path,
    shadow_root: &Path,
    agent_home: &Path,
) -> anyhow::Result<Option<FdMount>> {
    let host_git = host_project.join(".git");
    if !host_git.is_dir() {
        return Ok(None);
    }
    // `git status` refreshes the index; keep that write out of the host repo.
    let host_index = host_git.join("index");
    let session_index = agent_home.join(".aegis-git-index");
    if host_index.is_file() {
        std::fs::copy(&host_index, &session_index).with_context(|| {
            format!(
                "copying git index {} -> {}",
                host_index.display(),
                session_index.display()
            )
        })?;
    }

    // bwrap needs a mount point at the destination.
    std::fs::create_dir_all(shadow_root.join(".git"))?;
    Ok(Some(fd_mount(
        &host_git,
        host_project.join(".git"),
        !aos_core::ablated("git_guard"),
    )?))
}

pub(super) const DEFAULT_NON_REFLINK_MAX_FILES: usize = 25_000;
pub(super) const DEFAULT_NON_REFLINK_MAX_BYTES: u64 = 1024 * 1024 * 1024; // 1 GiB

pub(super) fn allow_large_workspace_override() -> bool {
    std::env::var("AOS_ALLOW_LARGE_WORKSPACE")
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

pub(super) fn allow_umbrella_workspace_override() -> bool {
    std::env::var("AOS_ALLOW_UMBRELLA_WORKSPACE")
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

pub(super) fn env_usize(key: &str, default: usize) -> usize {
    std::env::var(key)
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(default)
}

pub(super) fn env_u64(key: &str, default: u64) -> u64 {
    std::env::var(key)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(default)
}

pub(crate) fn detect_umbrella_workspace(project: &Path) -> Option<Vec<String>> {
    if !project.is_dir() {
        return None;
    }
    const PROJECT_ROOT_MARKERS: &[&str] = &[
        ".git",
        ".hg",
        ".svn",
        ".jj",
        ".aegis",
        "Cargo.toml",
        "package.json",
        "pyproject.toml",
        "setup.py",
        "setup.cfg",
        "go.mod",
        "Makefile",
        "GNUmakefile",
        "CMakeLists.txt",
        "meson.build",
        "BUILD",
        "BUILD.bazel",
        "WORKSPACE",
        "WORKSPACE.bazel",
        "MODULE.bazel",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "settings.gradle",
        "settings.gradle.kts",
        "Gemfile",
        "composer.json",
        "mix.exs",
        "flake.nix",
        "deno.json",
        "deno.jsonc",
        "bun.lock",
        "pnpm-workspace.yaml",
        "lerna.json",
        "nx.json",
        "turbo.json",
        "justfile",
        "Justfile",
    ];
    if PROJECT_ROOT_MARKERS
        .iter()
        .any(|marker| project.join(marker).exists())
    {
        return None;
    }
    let Ok(rd) = std::fs::read_dir(project) else {
        return None;
    };
    let mut has_root_regular_file = false;
    let mut child_repos = Vec::new();
    for entry in rd.take(512).flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with('.') || CoWWorkspace::is_ignored_dir_name(&name) {
            continue;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        if ft.is_file() {
            has_root_regular_file = true;
        } else if ft.is_dir() && child_repos.len() < 6 && entry.path().join(".git").exists() {
            child_repos.push(name);
        }
    }
    child_repos.sort();
    if child_repos.len() >= 2 || (child_repos.len() == 1 && !has_root_regular_file) {
        Some(child_repos)
    } else {
        None
    }
}

pub(crate) fn validate_workspace_roots(
    project: &Path,
    host_home: &Path,
    runtime_dir: &Path,
) -> anyhow::Result<()> {
    validate_workspace_roots_inner(
        project,
        host_home,
        runtime_dir,
        allow_large_workspace_override() || allow_umbrella_workspace_override(),
    )
}

pub(crate) fn validate_workspace_roots_inner(
    project: &Path,
    host_home: &Path,
    runtime_dir: &Path,
    allow_large: bool,
) -> anyhow::Result<()> {
    if project == Path::new("/") {
        bail!("aos run: refusing to use / as the workspace; choose a project directory");
    }
    let home = std::fs::canonicalize(host_home).unwrap_or_else(|_| host_home.to_path_buf());
    if project == home || home.starts_with(project) {
        bail!(
            "aos run: workspace {} is the user home or an ancestor of it; \
             shadowing it would copy ~/.ssh / ~/.aws and other credentials. Choose a project directory.",
            project.display()
        );
    }

    let runtime_abs = if runtime_dir.is_absolute() {
        runtime_dir.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(runtime_dir)
    };
    let runtime = std::fs::canonicalize(&runtime_abs).unwrap_or(runtime_abs);
    if project.starts_with(&runtime) || runtime.starts_with(project) {
        bail!(
            "aos run: workspace {} and runtime dir {} overlap; put the runtime outside the project.",
            project.display(),
            runtime.display()
        );
    }
    if !allow_large {
        if let Some(child_repos) = detect_umbrella_workspace(project) {
            let sample = child_repos.join(", ");
            let hint_repo = child_repos
                .first()
                .map(|r| project.join(r).display().to_string())
                .unwrap_or_else(|| project.join("<repo>").display().to_string());
            bail!(
                "aos run: workspace {} looks like a multi-repo parent directory (no project root marker; found child git repos: {sample}). \
                 Initializing a CoW shadow over a parent folder copies all child repos; run inside a specific repository (e.g. `cd {hint_repo}`) \
                 or set `AOS_ALLOW_LARGE_WORKSPACE=1` to override.",
                project.display()
            );
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum InteractiveWorkspaceChoice {
    UseCurrent(PathBuf),
    Selected(PathBuf),
    Cancelled,
}

fn format_workspace_validation_notice(err: &anyhow::Error) -> String {
    let raw = err.to_string();
    let msg = raw.strip_prefix("aos run: ").unwrap_or(&raw);
    if let Some(trimmed) = msg.strip_suffix(" Choose a project directory.") {
        return trimmed.to_string();
    }
    if let Some(trimmed) = msg.strip_suffix("; choose a project directory") {
        return format!("{trimmed}.");
    }
    msg.to_string()
}

pub(super) fn resolve_user_workspace_input(
    raw: &str,
    base_dir: &Path,
    host_home: &Path,
) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let unquoted = if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    };
    let unquoted = unquoted.trim();
    if unquoted.is_empty() {
        return None;
    }
    let expanded = if unquoted == "~" {
        host_home.to_path_buf()
    } else if let Some(rest) = unquoted
        .strip_prefix("~/")
        .or_else(|| cfg!(windows).then(|| unquoted.strip_prefix("~\\")).flatten())
    {
        host_home.join(rest)
    } else {
        PathBuf::from(unquoted)
    };
    if expanded.is_absolute() {
        Some(expanded)
    } else {
        Some(base_dir.join(expanded))
    }
}

pub(super) fn prompt_workspace_interactively_with_io<R: std::io::BufRead, W: std::io::Write>(
    initial_workspace: &Path,
    initial_reason: &str,
    host_home: &Path,
    runtime_dir: &Path,
    allow_large: bool,
    reader: &mut R,
    writer: &mut W,
) -> anyhow::Result<InteractiveWorkspaceChoice> {
    writeln!(writer, "Notice: {initial_reason}")?;
    let mut first_prompt = true;
    loop {
        if first_prompt {
            write!(
                writer,
                "Enter a project directory (supports ~ and relative paths; leave blank to cancel): "
            )?;
            first_prompt = false;
        } else {
            write!(writer, "Project directory (leave blank to cancel): ")?;
        }
        writer.flush()?;

        let mut line = String::new();
        let bytes = reader.read_line(&mut line)?;
        if bytes == 0 {
            writeln!(writer)?;
            writeln!(
                writer,
                "Cancelled. Run inside a project directory or pass `aegis-os --workspace <dir> run -- ...`."
            )?;
            return Ok(InteractiveWorkspaceChoice::Cancelled);
        }
        let Some(candidate) = resolve_user_workspace_input(&line, initial_workspace, host_home)
        else {
            writeln!(
                writer,
                "Cancelled. Run inside a project directory or pass `aegis-os --workspace <dir> run -- ...`."
            )?;
            return Ok(InteractiveWorkspaceChoice::Cancelled);
        };
        let canonical = match std::fs::canonicalize(&candidate) {
            Ok(path) => path,
            Err(e) => {
                writeln!(writer, "  Cannot access '{}': {e}", candidate.display())?;
                continue;
            }
        };
        if !canonical.is_dir() {
            writeln!(writer, "  '{}' is not a directory.", canonical.display())?;
            continue;
        }
        if let Err(err) =
            validate_workspace_roots_inner(&canonical, host_home, runtime_dir, allow_large)
        {
            writeln!(writer, "  {}", format_workspace_validation_notice(&err))?;
            continue;
        }
        writeln!(writer, "Using workspace: {}", canonical.display())?;
        return Ok(InteractiveWorkspaceChoice::Selected(canonical));
    }
}

pub(crate) fn resolve_interactive_run_workspace(
    workspace: &Path,
    runtime_dir: &Path,
    enforcement: &str,
    detach: bool,
    internal_detached_host: bool,
    command: &[String],
) -> anyhow::Result<InteractiveWorkspaceChoice> {
    if internal_detached_host
        || detach
        || enforcement.eq_ignore_ascii_case("unsandboxed")
        || command.is_empty()
        || command[0].trim().is_empty()
        || std::env::var_os("AOS_SESSION_ID").is_some()
        || std::env::var("AOS_CONTROL_SOCKET").is_ok_and(|s| !s.trim().is_empty())
        || classify_host_lifecycle_subcommand(command).is_some()
        || classify_pure_info_subcommand(command).is_some()
        || !std::io::stdin().is_terminal()
        || !std::io::stderr().is_terminal()
    {
        return Ok(InteractiveWorkspaceChoice::UseCurrent(
            workspace.to_path_buf(),
        ));
    }
    let Ok(canonical) = std::fs::canonicalize(workspace) else {
        return Ok(InteractiveWorkspaceChoice::UseCurrent(
            workspace.to_path_buf(),
        ));
    };
    if !canonical.is_dir() {
        return Ok(InteractiveWorkspaceChoice::UseCurrent(
            workspace.to_path_buf(),
        ));
    }
    let host_home = host_home()?;
    if let Err(err) = validate_workspace_roots(&canonical, &host_home, runtime_dir) {
        let stdin = std::io::stdin();
        let mut stdin_lock = stdin.lock();
        let mut stderr = std::io::stderr();
        return prompt_workspace_interactively_with_io(
            &canonical,
            &format_workspace_validation_notice(&err),
            &host_home,
            runtime_dir,
            allow_large_workspace_override() || allow_umbrella_workspace_override(),
            &mut stdin_lock,
            &mut stderr,
        );
    }
    Ok(InteractiveWorkspaceChoice::UseCurrent(canonical))
}

pub(crate) fn preflight_cow_workspace(project: &Path, runtime_dir: &Path) -> anyhow::Result<()> {
    preflight_cow_workspace_with_limits(
        project,
        runtime_dir,
        env_usize("AOS_MAX_COW_FILES", DEFAULT_NON_REFLINK_MAX_FILES),
        env_u64("AOS_MAX_COW_BYTES", DEFAULT_NON_REFLINK_MAX_BYTES),
        allow_large_workspace_override(),
    )
}

pub(crate) fn preflight_cow_workspace_with_limits(
    project: &Path,
    runtime_dir: &Path,
    max_files: usize,
    max_bytes: u64,
    allow_large: bool,
) -> anyhow::Result<()> {
    if allow_large || !project.is_dir() {
        return Ok(());
    }
    let stats = CoWWorkspace::preflight_cow_footprint(project, runtime_dir, max_files, max_bytes)?;
    if !stats.reflink_supported && stats.limit_exceeded {
        let size_mib = stats.total_bytes / (1024 * 1024);
        let max_mib = max_bytes / (1024 * 1024);
        bail!(
            "aos run: workspace {} exceeds CoW copy preflight limits on a non-reflink filesystem \
             (>= {} files, >= {} MiB; limit: {} files / {} MiB). \
             Run inside a specific project directory, use `AOS_UNSANDBOXED=1`, \
             or set `AOS_ALLOW_LARGE_WORKSPACE=1` (or adjust `AOS_MAX_COW_FILES` / `AOS_MAX_COW_BYTES`) to override.",
            project.display(),
            stats.file_count,
            size_mib,
            max_files,
            max_mib
        );
    }
    Ok(())
}

pub(super) struct SessionInitCleanupGuard {
    session_dir: PathBuf,
    vault_session_dir: Option<PathBuf>,
    armed: bool,
}

impl SessionInitCleanupGuard {
    fn new(session_dir: PathBuf) -> Self {
        Self {
            session_dir,
            vault_session_dir: None,
            armed: true,
        }
    }

    fn track_vault_cow_base(&mut self, cow_base: &Path, encrypted: bool) {
        if encrypted {
            self.vault_session_dir = cow_base.parent().map(Path::to_path_buf);
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for SessionInitCleanupGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let _ = std::fs::remove_dir_all(&self.session_dir);
        if let Some(ref vault_dir) = self.vault_session_dir {
            let _ = std::fs::remove_dir_all(vault_dir);
        }
    }
}

pub(super) async fn init_cow_workspace_with_progress(
    project: &Path,
    cow_base: &Path,
) -> anyhow::Result<CoWWorkspace> {
    let cancel = Arc::new(AtomicBool::new(false));
    let progress = Arc::new(AtomicUsize::new(0));
    let is_tty = std::io::stderr().is_terminal();
    if is_tty {
        let mut err = io::stderr().lock();
        let _ = write!(
            err,
            "\rAegis · preparing CoW shadow workspace for {}...",
            project.display()
        );
        let _ = err.flush();
    }

    let mut init_fut = Box::pin(CoWWorkspace::init_with_cancel_and_progress(
        project,
        cow_base,
        Some(cancel.clone()),
        Some(progress.clone()),
    ));
    let mut ctrl_c = Box::pin(tokio::signal::ctrl_c());
    let mut ctrl_c_enabled = true;
    let mut ticker = tokio::time::interval(Duration::from_millis(250));
    ticker.tick().await;
    let started = Instant::now();
    let mut logged_slow = false;

    loop {
        tokio::select! {
            res = &mut init_fut => {
                if is_tty {
                    let mut err = io::stderr().lock();
                    let _ = write!(err, "\r\x1b[2K");
                    let _ = err.flush();
                }
                return res.with_context(|| format!("creating CoW workspace for {}", project.display()));
            }
            _ = ticker.tick() => {
                let n = progress.load(Ordering::Relaxed);
                if is_tty {
                    let mut err = io::stderr().lock();
                    let _ = write!(
                        err,
                        "\r\x1b[2KAegis · preparing CoW shadow workspace ({n} files, Ctrl-C to cancel)..."
                    );
                    let _ = err.flush();
                } else if !logged_slow && started.elapsed() >= Duration::from_secs(2) {
                    eprintln!(
                        "Aegis · preparing CoW shadow workspace for {} ({n} files so far)...",
                        project.display()
                    );
                    logged_slow = true;
                }
            }
            sig = &mut ctrl_c, if ctrl_c_enabled => {
                match sig {
                    Ok(()) => {
                        cancel.store(true, Ordering::SeqCst);
                        if is_tty {
                            let mut err = io::stderr().lock();
                            let _ = writeln!(
                                err,
                                "\r\x1b[2KAegis · startup cancelled (Ctrl-C); cleaning up partial workspace..."
                            );
                            let _ = err.flush();
                        } else {
                            eprintln!(
                                "Aegis · startup cancelled (Ctrl-C); cleaning up partial workspace..."
                            );
                        }
                        let _ = tokio::time::timeout(Duration::from_secs(5), &mut init_fut).await;
                        anyhow::bail!(
                            "aos run: startup interrupted while preparing CoW shadow workspace for {}",
                            project.display()
                        );
                    }
                    Err(_) => {
                        ctrl_c_enabled = false;
                    }
                }
            }
        }
    }
}

pub(super) fn set_fd_cloexec(fd: libc::c_int) {
    // SAFETY: `fd` is a newly opened descriptor; `fcntl` returns `-1` if invalid.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD);
        if flags != -1 {
            let _ = libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
        }
    }
}

pub(super) fn infer_identity(identity: &AgentIdentity, command: &[String]) -> AgentIdentity {
    // The global --client defaults to agy. When the user invokes `aos run -- claude`, keep the
    // runtime identity aligned with the actual binary instead of silently using agy-agent.
    let binary = command
        .first()
        .and_then(|c| Path::new(c).file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let client = if binary.contains("claude") {
        "claude"
    } else if binary.contains("codex") {
        "codex"
    } else if binary.contains("opencode") {
        "opencode"
    } else if binary.contains("hermes") {
        "hermes"
    } else if binary.contains("agy") {
        "agy"
    } else {
        return identity.clone();
    };

    if identity.agent_id == "agy-agent" || identity.agent_id.is_empty() {
        let agent_id = match client {
            "claude" => "claude-code".to_string(),
            "codex" => "codex-cli".to_string(),
            other => format!("{other}-agent"),
        };
        AgentIdentity::new(identity.org_id.clone(), agent_id, identity.role.clone())
    } else {
        identity.clone()
    }
}

pub(super) struct RunInnerParams<'a> {
    pub workspace: &'a Path,
    pub identity: &'a AgentIdentity,
    pub runtime_dir: &'a Path,
    pub mode: &'a str,
    pub profile: &'a str,
    pub enforcement: &'a str,
    pub command: &'a [String],
    pub host_home: &'a Path,
    pub egress_opts: &'a RunEgressOptions,
}

pub(super) struct RunRequest<'a> {
    pub project: &'a Path,
    pub identity: &'a AgentIdentity,
    pub runtime_dir: &'a Path,
    pub mode: &'a str,
    pub profile: &'a str,
    pub command: &'a [String],
    pub host_home: &'a Path,
    pub dlp_cfg: &'a DlpGatewayConfig,
    pub pricing_overrides: &'a std::collections::HashMap<String, ModelRate>,
    pub egress_opts: &'a RunEgressOptions,
    pub team_binding: Option<&'a crate::team::TeamBindingState>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SandboxBackend {
    LinuxBwrap,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    MacOsSeatbelt,
}

pub(super) struct PreparedSession {
    pub session_id: String,
    pub session_dir: PathBuf,
    pub agent_home: PathBuf,
    pub cleanup_guard: SessionInitCleanupGuard,
    pub harvested_secrets: std::collections::HashMap<String, String>,
    pub claude_bridge: Option<aos_egress::ClaudeBridgeConfig>,
    #[allow(dead_code)]
    pub cow_base: PathBuf,
    pub vault_status: aos_vfs::vault::VaultStatus,
    pub _cow: CoWWorkspace,
    pub shadow: PathBuf,
}

impl PreparedSession {
    async fn prepare(
        req: &RunRequest<'_>,
        backend: Option<SandboxBackend>,
    ) -> anyhow::Result<Self> {
        let harvested_secrets = harvest_host_secrets(req.host_home, req.command);
        let claude_bridge = resolve_optional_claude_bridge(
            req.host_home,
            &harvested_secrets,
            req.command,
            req.egress_opts,
        )?;
        let session_id = match req.egress_opts.internal_session_id.as_deref() {
            Some(id)
                if !id.is_empty()
                    && !id.contains('/')
                    && !id.contains('\\')
                    && !id.contains("..") =>
            {
                id.to_string()
            }
            _ => format!("ses_{}", &uuid::Uuid::new_v4().simple().to_string()[..12]),
        };
        let session_dir = req.runtime_dir.join("sessions").join(&session_id);
        let agent_home = session_dir.join("agent_home");
        std::fs::create_dir_all(&agent_home)?;
        let mut cleanup_guard = SessionInitCleanupGuard::new(session_dir.clone());
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(req.runtime_dir, std::fs::Permissions::from_mode(0o700));
        let _ = std::fs::set_permissions(&session_dir, std::fs::Permissions::from_mode(0o700));
        let _ = std::fs::set_permissions(&agent_home, std::fs::Permissions::from_mode(0o700));
        seed_agent_home(req.host_home, &agent_home)?;
        restore_native_oauth_store_for_agent(
            req.host_home,
            &agent_home,
            req.command,
            &harvested_secrets,
        );
        if claude_bridge.is_some() {
            let _ = std::fs::remove_file(agent_home.join(".claude/.credentials.json"));
        } else {
            restore_or_seed_claude_oauth_cache(
                req.runtime_dir,
                &agent_home,
                req.command,
                &harvested_secrets,
            );
        }
        restore_or_seed_agy_oauth_cache(req.runtime_dir, req.host_home, &agent_home, req.command);
        if backend == Some(SandboxBackend::MacOsSeatbelt) {
            stage_agy_conversation_for_resume(
                req.runtime_dir,
                req.host_home,
                &agent_home,
                req.command,
            );
            stage_claude_conversation_for_resume(
                req.runtime_dir,
                req.host_home,
                &agent_home,
                req.command,
            );
            stage_opencode_conversation_for_resume(
                req.runtime_dir,
                req.host_home,
                &agent_home,
                req.command,
            );
        }
        let extra_dirs: &[&str] = match backend {
            Some(SandboxBackend::LinuxBwrap) => &[
                ".run",
                ".cache",
                ".local/share",
                ".local/state",
                ".cargo/registry",
                ".cargo/git",
                ".rustup/toolchains",
                "tmp",
            ],
            Some(SandboxBackend::MacOsSeatbelt) | None => {
                &[".run", ".cache", ".local/share", ".local/state", "tmp"]
            }
        };
        for rel in extra_dirs {
            std::fs::create_dir_all(agent_home.join(rel))?;
        }
        if backend == Some(SandboxBackend::LinuxBwrap) {
            let _ = std::fs::set_permissions(
                agent_home.join(".run"),
                std::fs::Permissions::from_mode(0o700),
            );
        }
        if backend.is_some() && !aos_core::ablated("git_guard") {
            install_git_shim(&agent_home)?;
        }

        let (cow_base, vault_status) = prepare_session_cow_base(
            req.runtime_dir,
            &req.identity.org_id,
            &session_id,
            &session_dir,
        )?;
        cleanup_guard.track_vault_cow_base(&cow_base, vault_status.encrypted);
        if let Some(src_base) = req.egress_opts.seed_from_cow_base.as_deref() {
            seed_cow_base_from_existing(src_base, &cow_base).await?;
        }
        let cow = init_cow_workspace_with_progress(req.project, &cow_base).await?;
        let shadow = cow.shadow_root().to_path_buf();

        Ok(Self {
            session_id,
            session_dir,
            agent_home,
            cleanup_guard,
            harvested_secrets,
            claude_bridge,
            cow_base,
            vault_status,
            _cow: cow,
            shadow,
        })
    }

    async fn start_egress(&self, req: &RunRequest<'_>) -> anyhow::Result<(EgressGuard, String, String)> {
        let extra_allowed_domains = req
            .team_binding
            .map(crate::team::team_allowed_egress_domains)
            .unwrap_or_default();
        start_egress(StartEgressRequest {
            identity: req.identity,
            workspace_root: req.project,
            runtime_dir: req.runtime_dir,
            session_dir: &self.session_dir,
            agent_home: &self.agent_home,
            host_home: req.host_home,
            command: req.command,
            harvested_secrets: &self.harvested_secrets,
            dlp_cfg: req.dlp_cfg,
            pricing_overrides: req.pricing_overrides,
            registry_mode: req.egress_opts.registry_mode,
            registry_allow: &req.egress_opts.registry_allow,
            claude_bridge: self.claude_bridge.as_ref(),
            extra_allowed_domains: &extra_allowed_domains,
        })
        .await
    }

    fn persist_session_metadata(&mut self, meta: &Value) -> anyhow::Result<()> {
        aos_core::session::write_bytes_atomic_synced(
            &self.session_dir.join("session.json"),
            &serde_json::to_vec_pretty(meta)?,
        )?;
        self.cleanup_guard.disarm();
        Ok(())
    }

    async fn finalize_exit(
        &self,
        req: &RunRequest<'_>,
        telemetry: Option<&ExitTelemetryContext>,
        code: i32,
    ) -> i32 {
        finalize_command_exit(
            code,
            &CommandExitContext {
                session_dir: &self.session_dir,
                agent_home: &self.agent_home,
                host_home: req.host_home,
                orig_command: req.command,
                host_project: req.project,
                shadow: &self.shadow,
                telemetry,
                exit_code_on_changes: req.egress_opts.exit_code_on_changes,
            },
        )
        .await
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_with_options(
    workspace: &Path,
    identity: &AgentIdentity,
    runtime_dir: &Path,
    mode: &str,
    profile: &str,
    enforcement: &str,
    command: &[String],
    egress_opts: &RunEgressOptions,
) -> anyhow::Result<i32> {
    if egress_opts.detach && !egress_opts.internal_detached_host {
        return spawn_detached_run_host(runtime_dir, egress_opts.workspace_override.as_deref())
            .await;
    }
    if !egress_opts.internal_detached_host
        && !egress_opts.isolated
        && !enforcement.eq_ignore_ascii_case("isolated")
        && !enforcement.eq_ignore_ascii_case("unsandboxed")
        && classify_host_lifecycle_subcommand(command).is_none()
        && std::io::stdin().is_terminal()
        && std::io::stdout().is_terminal()
    {
        return run_interactive_pty_via_detached_host(
            runtime_dir,
            egress_opts.workspace_override.as_deref(),
        )
        .await;
    }
    let host_home = host_home()?;
    run_inner(RunInnerParams {
        workspace,
        identity,
        runtime_dir,
        mode,
        profile,
        enforcement,
        command,
        host_home: &host_home,
        egress_opts,
    })
    .await
}

pub(super) fn build_detached_host_args_from_iter<I>(
    args: I,
    session_id: &str,
    workspace_override: Option<&Path>,
) -> Vec<std::ffi::OsString>
where
    I: IntoIterator<Item = std::ffi::OsString>,
{
    let mut child_args: Vec<std::ffi::OsString> = Vec::new();
    if let Some(ws) = workspace_override {
        child_args.push("--workspace".into());
        child_args.push(ws.as_os_str().to_os_string());
    }
    let mut inserted_internal = false;
    let mut after_double_dash = false;
    let mut skip_next_session_id = false;
    let mut skip_next_workspace = false;
    for arg in args {
        if skip_next_session_id {
            skip_next_session_id = false;
            continue;
        }
        if skip_next_workspace {
            skip_next_workspace = false;
            continue;
        }
        if !after_double_dash && arg == "--" {
            if !inserted_internal {
                child_args.push("--internal-detached-host".into());
                child_args.push("--internal-session-id".into());
                child_args.push(session_id.into());
                inserted_internal = true;
            }
            after_double_dash = true;
            child_args.push(arg);
            continue;
        }
        if !after_double_dash && workspace_override.is_some() {
            if arg == "--workspace" {
                skip_next_workspace = true;
                continue;
            }
            if arg.as_encoded_bytes().starts_with(b"--workspace=") {
                continue;
            }
        }
        if !after_double_dash && arg == "--detach" {
            continue;
        }
        if !after_double_dash && arg == "--internal-session-id" {
            skip_next_session_id = true;
            continue;
        }
        if !after_double_dash && !inserted_internal && arg == "run" {
            child_args.push(arg);
            child_args.push("--internal-detached-host".into());
            child_args.push("--internal-session-id".into());
            child_args.push(session_id.into());
            inserted_internal = true;
            continue;
        }
        child_args.push(arg);
    }
    child_args
}

fn build_detached_host_args(
    session_id: &str,
    workspace_override: Option<&Path>,
) -> Vec<std::ffi::OsString> {
    build_detached_host_args_from_iter(std::env::args_os().skip(1), session_id, workspace_override)
}

fn spawn_detached_host_process(
    runtime_dir: &Path,
    session_id: &str,
    workspace_override: Option<&Path>,
) -> anyhow::Result<(std::process::Child, PathBuf)> {
    let exe = std::env::current_exe().context("locating current aegis-os executable")?;
    let child_args = build_detached_host_args(session_id, workspace_override);

    let logs_dir = runtime_dir.join("logs");
    std::fs::create_dir_all(&logs_dir)?;
    let log_path = logs_dir.join(format!("detached-{session_id}.log"));
    let stdout_file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)?;
    let stderr_file = stdout_file.try_clone()?;

    let mut cmd = std::process::Command::new(exe);
    cmd.args(&child_args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout_file))
        .stderr(Stdio::from(stderr_file));
    // SAFETY: `pre_exec` only calls async-signal-safe `libc::setsid()`.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = cmd.spawn().context("spawning detached background session")?;
    Ok((child, log_path))
}

async fn spawn_detached_run_host(
    runtime_dir: &Path,
    workspace_override: Option<&Path>,
) -> anyhow::Result<i32> {
    let session_id = format!("ses_{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let (mut child, log_path) =
        spawn_detached_host_process(runtime_dir, &session_id, workspace_override)?;

    if let Ok(Some(status)) = child.try_wait() {
        let log_tail = std::fs::read_to_string(&log_path).unwrap_or_default();
        if !log_tail.trim().is_empty() {
            eprint!("{log_tail}");
        }
        return Ok(exit_code(status));
    }

    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "status": "detached",
            "session_id": session_id,
            "log_file": log_path.display().to_string(),
            "attach_cmd": format!("aegis-os attach {session_id}"),
        }))?
    );
    Ok(0)
}

fn flush_log_tail_to_stderr(log_path: &Path, offset: &mut u64) {
    use std::io::{Read, Seek};
    let Ok(mut file) = std::fs::File::open(log_path) else {
        return;
    };
    let Ok(len) = file.metadata().map(|m| m.len()) else {
        return;
    };
    if len <= *offset {
        return;
    }
    if file.seek(std::io::SeekFrom::Start(*offset)).is_err() {
        return;
    }
    let mut buf = Vec::with_capacity((len - *offset) as usize);
    if file.read_to_end(&mut buf).is_ok() && !buf.is_empty() {
        *offset += buf.len() as u64;
        let mut stderr = std::io::stderr();
        let _ = stderr.write_all(&buf);
        let _ = stderr.flush();
    }
}

async fn run_interactive_pty_via_detached_host(
    runtime_dir: &Path,
    workspace_override: Option<&Path>,
) -> anyhow::Result<i32> {
    let session_id = format!("ses_{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let (mut child, log_path) =
        spawn_detached_host_process(runtime_dir, &session_id, workspace_override)?;
    let sock_path = runtime_dir.join("sessions").join(&session_id).join("pty.sock");
    let mut log_offset = 0u64;

    let startup_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        flush_log_tail_to_stderr(&log_path, &mut log_offset);
        if sock_path.exists() {
            break;
        }
        if let Ok(Some(status)) = child.try_wait() {
            flush_log_tail_to_stderr(&log_path, &mut log_offset);
            return Ok(exit_code(status));
        }
        if tokio::time::Instant::now() >= startup_deadline {
            flush_log_tail_to_stderr(&log_path, &mut log_offset);
            let _ = child.kill();
            let _ = child.wait();
            bail!(
                "timed out waiting for session '{}' PTY socket at {}",
                session_id,
                sock_path.display()
            );
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }

    flush_log_tail_to_stderr(&log_path, &mut log_offset);
    match run_local_pty_socket_client(&session_id, &sock_path).await? {
        LocalPtyClientOutcome::Detached => Ok(0),
        LocalPtyClientOutcome::Exited(maybe_code) => {
            let status_res = tokio::task::spawn_blocking(move || child.wait()).await?;
            flush_log_tail_to_stderr(&log_path, &mut log_offset);
            match status_res {
                Ok(st) => Ok(exit_code(st)),
                Err(_) => Ok(maybe_code.unwrap_or(1)),
            }
        }
    }
}


pub(crate) fn prepare_session_cow_base(
    runtime_dir: &Path,
    org_id: &str,
    session_id: &str,
    session_dir: &Path,
) -> anyhow::Result<(PathBuf, aos_vfs::vault::VaultStatus)> {
    let vault_status = aos_vfs::vault::OrgVaultManager::new(runtime_dir)
        .ensure_org_unlocked(org_id)
        .with_context(|| format!("unlocking OrgVault for organization '{}'", org_id))?;
    let session_cow_link = session_dir.join("cow_workspace");
    if vault_status.encrypted {
        let launcher_sessions_dir = vault_status.mount_dir.join("launcher_sessions");
        let vault_session_dir = launcher_sessions_dir.join(session_id);
        let vault_cow_base = vault_session_dir.join("cow_workspace");
        std::fs::create_dir_all(&vault_cow_base).with_context(|| {
            format!(
                "creating encrypted session CoW workspace at {}",
                vault_cow_base.display()
            )
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(
                &launcher_sessions_dir,
                std::fs::Permissions::from_mode(0o700),
            );
            let _ = std::fs::set_permissions(
                &vault_session_dir,
                std::fs::Permissions::from_mode(0o700),
            );
            let _ =
                std::fs::set_permissions(&vault_cow_base, std::fs::Permissions::from_mode(0o700));
            if session_cow_link.symlink_metadata().is_err() {
                std::os::unix::fs::symlink(&vault_cow_base, &session_cow_link).with_context(
                    || {
                        format!(
                            "symlinking {} -> {}",
                            session_cow_link.display(),
                            vault_cow_base.display()
                        )
                    },
                )?;
            }
        }
        #[cfg(not(unix))]
        {
            let _ = &session_cow_link;
        }
        return Ok((vault_cow_base, vault_status));
    }

    std::fs::create_dir_all(&session_cow_link)?;
    Ok((session_cow_link, vault_status))
}

pub(super) fn unlock_session_vault_if_needed(
    runtime_dir: &Path,
    session_dir: &Path,
    value: &Value,
) -> anyhow::Result<()> {
    let cow_is_symlink = session_dir
        .join("cow_workspace")
        .symlink_metadata()
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false);
    let flagged_encrypted = value
        .get("vault_encrypted")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if cow_is_symlink || flagged_encrypted {
        if let Some(org_id) = value.get("org_id").and_then(|v| v.as_str()) {
            aos_vfs::vault::OrgVaultManager::new(runtime_dir)
                .ensure_org_unlocked(org_id)
                .with_context(|| format!("unlocking OrgVault for organization '{}'", org_id))?;
        }
    }
    Ok(())
}

pub(crate) fn append_credential_and_tls_envs(
    envs: &mut Vec<(String, String)>,
    proxy: Option<&str>,
    harvested_secrets: &std::collections::HashMap<String, String>,
    command: &[String],
    claude_bridge: Option<&aos_egress::ClaudeBridgeConfig>,
) {
    let vault_active = proxy.is_some() && !aos_core::ablated("secret_vault");
    let bridge_active = vault_active && claude_bridge.is_some();
    if let Some(proxy_addr) = proxy {
        if vault_active {
            for (key, value) in l7_base_url_envs(proxy_addr) {
                if bridge_active && key == "ANTHROPIC_BASE_URL" {
                    envs.push((
                        key.to_string(),
                        format!("http://{proxy_addr}/__aegis/base/claude-bridge"),
                    ));
                } else {
                    envs.push((key.to_string(), value));
                }
            }
            if is_opencode_command(command) {
                let existing = std::env::var("OPENCODE_CONFIG_CONTENT").ok();
                envs.push((
                    "OPENCODE_CONFIG_CONTENT".to_string(),
                    opencode_l7_config_content(proxy_addr, existing.as_deref()),
                ));
            }
        }
    }
    for &(env_key, placeholder, _, _) in BOUNDARY_SECRET_SPECS {
        if bridge_active
            && matches!(
                env_key,
                "ANTHROPIC_API_KEY" | "ANTHROPIC_AUTH_TOKEN" | "CLAUDE_CODE_OAUTH_TOKEN"
            )
        {
            continue;
        }
        if let Some(real_val) = harvested_secrets.get(env_key) {
            if !real_val.trim().is_empty() {
                let exposed = if vault_active {
                    placeholder.to_string()
                } else {
                    real_val.clone()
                };
                envs.push((env_key.to_string(), exposed));
            }
        }
    }
    if let Some(bridge) = claude_bridge.filter(|_| vault_active) {
        envs.push((
            "ANTHROPIC_AUTH_TOKEN".to_string(),
            "aos-claude-bridge-session".to_string(),
        ));
        envs.push((
            "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC".to_string(),
            "1".to_string(),
        ));
        if let Some(ref model) = bridge.model_override {
            let trimmed = model.trim();
            if !trimmed.is_empty() {
                for var in [
                    "ANTHROPIC_MODEL",
                    "ANTHROPIC_DEFAULT_OPUS_MODEL",
                    "ANTHROPIC_DEFAULT_SONNET_MODEL",
                    "ANTHROPIC_DEFAULT_HAIKU_MODEL",
                    "CLAUDE_CODE_SUBAGENT_MODEL",
                ] {
                    envs.push((var.to_string(), trimmed.to_string()));
                }
            }
        }
    }
    for key in [
        "OPENAI_ORG_ID",
        "NODE_EXTRA_CA_CERTS",
        "SSL_CERT_FILE",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
    ] {
        if let Ok(value) = std::env::var(key) {
            envs.push((key.to_string(), value));
        }
    }
}

#[cfg_attr(
    not(target_os = "linux"),
    allow(unreachable_code, unused_variables)
)]
pub(super) async fn run_inner(params: RunInnerParams<'_>) -> anyhow::Result<i32> {
    let workspace = params.workspace;
    let identity = params.identity;
    let runtime_dir = params.runtime_dir;
    let mode = params.mode;
    let profile = params.profile;
    let enforcement = params.enforcement;
    let command = params.command;
    let host_home = params.host_home;
    let egress_opts = params.egress_opts;

    let Some((program, _args)) = command.split_first() else {
        bail!("aos run: no agent command given; usage: aegis-os run -- <agent> [args...]");
    };
    if program.trim().is_empty() {
        bail!("aos run: empty agent command");
    }
    if std::env::var_os("AOS_SESSION_ID").is_some()
        || std::env::var("AOS_CONTROL_SOCKET").is_ok_and(|s| !s.trim().is_empty())
    {
        bail!("aos run: refusing to nest an enforced session inside another Aegis session");
    }

    let mode = mode.to_ascii_lowercase();
    if !matches!(mode.as_str(), "implement" | "observe") {
        bail!("aos run: mode '{mode}' is not implemented; use 'implement' or 'observe'");
    }
    if !matches!(
        profile,
        "auto" | "code" | "docs" | "data" | "binary" | "app_state" | "memory" | "mixed"
    ) {
        bail!("aos run: unknown profile '{profile}'");
    }
    let enforcement = enforcement.to_ascii_lowercase();
    if enforcement == "advisory" {
        bail!(
            "aos run: enforcement 'advisory' has been removed; use 'enforced', 'isolated', or '--unsandboxed' / 'AOS_UNSANDBOXED=1' for break-glass bypass"
        );
    }
    let is_isolated = egress_opts.isolated || enforcement == "isolated";
    if !matches!(enforcement.as_str(), "unsandboxed" | "enforced" | "isolated") {
        bail!(
            "aos run: enforcement '{enforcement}' is not implemented; use 'enforced', 'isolated', or 'unsandboxed'"
        );
    }

    let identity = infer_identity(identity, command);
    if let Some(lifecycle) = classify_host_lifecycle_subcommand(command) {
        return run_host_lifecycle_command(
            &identity,
            runtime_dir,
            command,
            host_home,
            &lifecycle,
        )
        .await;
    }

    let mut command = command.to_vec();
    if is_isolated {
        if let Some(first) = command.first() {
            let p = Path::new(first);
            if p.parent().is_some_and(is_aegis_shim_dir) {
                if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
                    command[0] = name.to_string();
                }
            }
        }
    } else {
        refresh_stale_agent_binary_path(&mut command);
    }

    let project = std::fs::canonicalize(workspace)
        .with_context(|| format!("canonicalizing workspace {}", workspace.display()))?;
    if !project.is_dir() {
        bail!("aos run: workspace {} is not a directory", project.display());
    }
    let profile = if profile.eq_ignore_ascii_case("auto") {
        workspace_profile_name(&project).unwrap_or_else(|| detect_profile(&project).to_string())
    } else {
        profile.to_ascii_lowercase()
    };

    if enforcement == "unsandboxed"
        && egress_opts.via.is_some()
        && (!egress_opts.via_from_env || is_claude_command(&command))
    {
        bail!(
            "aos run: --via / AOS_VIA requires the sandbox egress proxy and cannot be combined with --unsandboxed"
        );
    }

    let team_binding =
        crate::team::preflight_team_for_run(runtime_dir, &project, &enforcement).await?;

    if enforcement == "unsandboxed" {
        let audit_dir = runtime_dir.join("audit");
        let _ = std::fs::create_dir_all(&audit_dir);
        let _ = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(audit_dir.join("unsandboxed.jsonl"))
            .and_then(|mut file| {
                writeln!(
                    file,
                    "{}",
                    json!({
                        "event": "session.start",
                        "enforcement": "unsandboxed",
                        "org_id": identity.org_id.clone(),
                        "agent_id": identity.agent_id.clone(),
                        "workspace": project.display().to_string(),
                        "pid": std::process::id(),
                        "timestamp_ms": chrono::Utc::now().timestamp_millis(),
                    })
                )
            });
        eprintln!(
            "Aegis · UNSANDBOXED (break-glass) · {}/{} (WARNING: NOT a security boundary; running directly on host)",
            identity.org_id, identity.agent_id
        );
        eprintln!("  project: {}", project.display());
        eprintln!("  profile: {profile}");
        let mut cmd = Command::new(&command[0]);
        cmd.args(&command[1..])
            .current_dir(&project)
            .env("AOS_ENFORCEMENT", "unsandboxed")
            .env("AOS_UNSANDBOXED", "1")
            .env("AOS_MODE", &mode)
            .env("AOS_PROFILE", &profile)
            .env("AOS_ORG_ID", &identity.org_id)
            .env("AOS_AGENT_ID", &identity.agent_id);
        let mut child = cmd.spawn()?;
        let status = child.wait().await?;
        return Ok(exit_code(status));
    }

    let preflight_project = project.clone();
    let preflight_runtime = runtime_dir.to_path_buf();
    let check_workspace = async {
        validate_workspace_roots(&project, host_home, runtime_dir)?;
        if egress_opts.seed_from_cow_base.is_none() {
            tokio::task::spawn_blocking(move || {
                preflight_cow_workspace(&preflight_project, &preflight_runtime)
            })
            .await??;
        }
        anyhow::Ok(())
    };
    if let Err(ws_err) = check_workspace.await {
        if let Some(info) = classify_pure_info_subcommand(&command) {
            return run_host_lifecycle_command(
                &identity,
                runtime_dir,
                &command,
                host_home,
                &info,
            )
            .await;
        }
        return Err(ws_err);
    }

    if is_opencode_command(&command)
        && command
            .iter()
            .any(|arg| arg == "--server" || arg.starts_with("--server=") || arg == "attach")
    {
        bail!(
            "aos run: OpenCode --server / attach can connect to the host's shared background service \
             and bypass the sandbox"
        );
    }

    let (dlp_cfg, pricing_overrides) = resolve_session_dlp_settings(&project, egress_opts)?;
    let req = RunRequest {
        project: &project,
        identity: &identity,
        runtime_dir,
        mode: &mode,
        profile: &profile,
        command: &command,
        host_home,
        dlp_cfg: &dlp_cfg,
        pricing_overrides: &pricing_overrides,
        egress_opts,
        team_binding: team_binding.as_ref(),
    };

    if is_isolated {
        return run_isolated_inner(&req).await;
    }

    launch_backend_session(
        &req,
        if cfg!(target_os = "macos") {
            SandboxBackend::MacOsSeatbelt
        } else {
            SandboxBackend::LinuxBwrap
        },
    )
    .await
}

#[cfg_attr(not(target_os = "linux"), allow(unreachable_code, unused_variables))]
async fn launch_backend_session(
    req: &RunRequest<'_>,
    backend: SandboxBackend,
) -> anyhow::Result<i32> {
    match backend {
        SandboxBackend::MacOsSeatbelt => {
            #[cfg(target_os = "macos")]
            {
                return run_macos_inner(req).await;
            }
            #[cfg(not(target_os = "macos"))]
            bail!("aos run: macOS Seatbelt backend is only available on macOS")
        }
        SandboxBackend::LinuxBwrap => {
            #[cfg(not(target_os = "linux"))]
            {
                bail!("aos run: Linux bwrap backend is only available on Linux");
            }
            #[cfg(target_os = "linux")]
            run_linux_bwrap_inner(req).await
        }
    }
}

#[cfg(target_os = "linux")]
async fn run_linux_bwrap_inner(req: &RunRequest<'_>) -> anyhow::Result<i32> {
    let project = req.project;
    let identity = req.identity;
    let runtime_dir = req.runtime_dir;
    let mode = req.mode;
    let profile = req.profile;
    let host_home = req.host_home;
    let egress_opts = req.egress_opts;
    let host_name = project
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("workspace")
        .to_string();

    let bwrap = aos_sandbox::linux_bwrap_path()
        .context("aos run: bubblewrap not found at /usr/bin/bwrap, /usr/local/bin/bwrap or /bin/bwrap; install bubblewrap")?;
    let bwrap = PathBuf::from(bwrap);
    if !bwrap_supports_bind_fd(&bwrap) {
        bail!(
            "aos run: {} is too old for the Phase 1 launcher (missing --bind-fd/--ro-bind-fd). \
             Upgrade bubblewrap to >= 0.9.0 (Ubuntu 24.04+, Debian 12+, or build from source).",
            bwrap.display()
        );
    }
    if let Err(reason) = probe_bwrap_userns(&bwrap) {
        bail!("aos run: bubblewrap user namespace probe failed: {reason}");
    }

    let mut command = req.command.to_vec();
    let (agent_bin_mounts, extra_path) = agent_mounts(host_home, &mut command)?;
    let mut prepared = PreparedSession::prepare(req, Some(SandboxBackend::LinuxBwrap)).await?;

    // Phase 1 egress: a private netns plus the existing identity-pinned CONNECT proxy, relayed
    // through a Unix-socket bridge. `curl --noproxy '*'` has no route out of the namespace.
    // Skip the shim when `run_inner` is called from a test harness (current_exe is not the CLI).
    let exe = std::env::current_exe().context("locating the aegis-os binary")?;
    let egress_enabled = exe
        .file_name()
        .and_then(|s| s.to_str())
        .map(|name| {
            matches!(name, "aegis-os" | "aos" | "aegis-os.exe") || name.starts_with("aegis-os-")
        })
        .unwrap_or(false);
    let (egress_guard, proxy, bridge_token, network_shared, command, staged_reg) = if egress_enabled {
        let (guard, proxy, token) = prepared.start_egress(req).await?;
        let staged_reg =
            stage_registry_for_gateway(&guard.gateway, &prepared.agent_home, &proxy).await;
        rewrite_hermes_config_for_l7(&prepared.agent_home, &proxy, None);
        rewrite_opencode_config_for_l7(&prepared.agent_home, &proxy);
        let exe_name = exe
            .file_name()
            .and_then(|s| s.to_str())
            .context("aegis-os binary name is not UTF-8")?;
        let mut wrapped = vec![
            format!("/run/aegis/bin/{exe_name}"),
            "egress-shim".to_string(),
            "--listen".to_string(),
            proxy.clone(),
            "--unix".to_string(),
            "/run/aegis/egress/bridge.sock".to_string(),
            "--".to_string(),
        ];
        wrapped.extend(command);
        (Some(guard), Some(proxy), Some(token), false, wrapped, staged_reg)
    } else {
        (None, None, None, true, command, None)
    };
    let egress_gateway_opt = egress_guard.as_ref().map(|g| g.gateway.clone());
    let exit_telemetry = egress_gateway_opt
        .as_ref()
        .map(|gateway| ExitTelemetryContext {
            gateway: gateway.clone(),
            identity: identity.clone(),
        });
    let _egress_guard = egress_guard;

    let mut exclude_preview_ports: Vec<u16> = proxy
        .as_deref()
        .and_then(|s| s.rsplit(':').next())
        .and_then(|p| p.trim_end_matches('/').parse::<u16>().ok())
        .into_iter()
        .collect();
    let allowed_host_ports =
        validate_allow_host_ports(&egress_opts.allow_host_ports, &exclude_preview_ports)?;
    for &port in &allowed_host_ports {
        if !exclude_preview_ports.contains(&port) {
            exclude_preview_ports.push(port);
        }
    }
    let dev_loopback_ports = aos_sandbox::allocate_loopback_ports(2, &exclude_preview_ports);
    let (host_port_guard, host_port_token, host_port_flags) = if egress_enabled
        && !allowed_host_ports.is_empty()
    {
        let fallback_egress = prepared.session_dir.join("egress");
        let host_egress_dir = _egress_guard
            .as_ref()
            .map(|g| g.egress_dir.as_path())
            .unwrap_or(&fallback_egress);
        aos_core::security::create_private_dir_0700(host_egress_dir)?;
        let hptoken = aos_sandbox::bridge::new_token();
        let mut handles = Vec::new();
        let mut sockets = Vec::new();
        let mut flags = Vec::new();
        for &port in &allowed_host_ports {
            let host_sock = host_egress_dir.join(format!("hp{port}.s"));
            let sandbox_sock = format!("/run/aegis/egress/hp{port}.s");
            let h = aos_sandbox::bridge::spawn_host_bridge(
                &host_sock,
                format!("127.0.0.1:{port}"),
                hptoken.clone(),
            )
            .with_context(|| format!("spawning host-port bridge for 127.0.0.1:{port}"))?;
            handles.push(h);
            sockets.push(host_sock);
            flags.push("--host-port".to_string());
            flags.push(format!("{port}:{sandbox_sock}"));
        }
        (
            Some(HostPortGuard { handles, sockets }),
            Some(hptoken),
            flags,
        )
    } else {
        (None, None, Vec::new())
    };
    let _host_port_guard = host_port_guard;
    let (preview_guard, preview_token, preview_dir_host, preview_flags) = if egress_enabled
        && !dev_loopback_ports.is_empty()
    {
        let pdir = PathBuf::from(format!(
            "/tmp/aos-lprv-{}",
            &uuid::Uuid::new_v4().simple().to_string()[..12]
        ));
        std::fs::create_dir_all(&pdir)?;
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&pdir, std::fs::Permissions::from_mode(0o700));
        let ptoken = aos_sandbox::bridge::new_token();
        let mut handles = Vec::new();
        let mut flags = Vec::new();
        for &port in &dev_loopback_ports {
            let host_sock = pdir.join(format!("p{port}.s"));
            let sandbox_sock = format!("/run/aegis/preview/p{port}.s");
            if let Ok((_bound, h)) =
                aos_sandbox::bridge::spawn_host_preview_bridge(port, host_sock, ptoken.clone())
            {
                handles.push(h);
                flags.push("--preview".to_string());
                flags.push(format!("{port}:{sandbox_sock}"));
            }
        }
        if handles.is_empty() {
            let _ = std::fs::remove_dir_all(&pdir);
            (None, None, None, Vec::new())
        } else {
            (
                Some(PreviewGuard {
                    handles,
                    dir: pdir.clone(),
                }),
                Some(ptoken),
                Some(pdir),
                flags,
            )
        }
    } else {
        (None, None, None, Vec::new())
    };
    let _preview_guard = preview_guard;
    let mut command = command;
    if !preview_flags.is_empty() {
        if let Some(sep_pos) = command.iter().position(|a| a == "--") {
            command.splice(sep_pos..sep_pos, preview_flags);
        }
    }
    if !host_port_flags.is_empty() {
        if let Some(sep_pos) = command.iter().position(|a| a == "--") {
            command.splice(sep_pos..sep_pos, host_port_flags);
        }
    }

    let broker = crate::session_broker::SessionBroker::start_with_egress(
        runtime_dir,
        &prepared.session_dir,
        prepared.session_dir.join("control"),
        crate::session_broker::BrokerSession {
            session_id: prepared.session_id.clone(),
            mode: mode.to_string(),
            enforcement: "enforced".to_string(),
            workspace: project.display().to_string(),
            shadow: prepared.shadow.display().to_string(),
            agent_home: prepared.agent_home.display().to_string(),
        },
        identity.clone(),
        proxy.clone(),
        false,
        egress_gateway_opt,
    )
    .await?;

    let org_mcp_servers = broker
        .kernel
        .mcp_firewall
        .list_servers(Some(&identity.org_id))
        .await;
    let sandbox_bin_path = if proxy.is_some() {
        let exe_name = exe
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("aegis-os");
        format!("/run/aegis/bin/{exe_name}")
    } else {
        exe.display().to_string()
    };
    stage_confined_mcp_configs(
        &prepared.agent_home,
        identity,
        &org_mcp_servers,
        &broker.agent_token,
        egress_opts.tool_profile.as_deref(),
        ConfinedMcpTransport::EnforcedStdio {
            bin_path: &sandbox_bin_path,
            runtime_dir,
            control_socket: crate::session_broker::CONTROL_SOCKET_IN_SANDBOX,
        },
    )?;
    register_confined_mcp_post_install_hook(
        broker.kernel.clone(),
        prepared.agent_home.clone(),
        identity.clone(),
        broker.agent_token.clone(),
        egress_opts.tool_profile.clone(),
        OwnedConfinedMcpTransport::EnforcedStdio {
            bin_path: sandbox_bin_path.clone(),
            runtime_dir: runtime_dir.to_path_buf(),
            control_socket: crate::session_broker::CONTROL_SOCKET_IN_SANDBOX.to_string(),
        },
    )
    .await;

    let mut fds = Vec::new();
    fds.push(fd_mount(project, format!("{HOST_STAGE}/{host_name}"), true)?);
    fds.push(fd_mount(&prepared.shadow, project.to_path_buf(), mode == "observe")?);
    fds.push(fd_mount(&prepared.agent_home, AGENT_STAGE, false)?);
    fds.push(fd_mount(
        &broker.control_dir,
        crate::session_broker::CONTROL_DIR_IN_SANDBOX,
        true,
    )?);
    if proxy.is_some() {
        let fallback_egress = prepared.session_dir.join("egress");
        let host_egress_dir = _egress_guard
            .as_ref()
            .map(|g| g.egress_dir.as_path())
            .unwrap_or(&fallback_egress);
        fds.push(fd_mount(host_egress_dir, "/run/aegis/egress", true)?);
        if let Some(ref pdir) = preview_dir_host {
            fds.push(fd_mount(pdir, "/run/aegis/preview", false)?);
        }
        let exe_dir = exe.parent().context("aegis-os binary has no parent directory")?;
        fds.push(fd_mount(exe_dir, "/run/aegis/bin", true)?);
        fds.push(fd_mount(&exe, exe.clone(), true)?);
    }

    let git = git_view(project, &prepared.shadow, &prepared.agent_home)?;
    if git.is_none() {
        eprintln!(
            "aos run: warning: {} is not a normal Git repository; git status/diff will be unavailable",
            project.display()
        );
    }
    if let Some(git_mount) = git {
        fds.push(git_mount);
    }
    fds.extend(dependency_mounts(project, &prepared.shadow)?);
    fds.extend(collect_project_configs(project, &prepared.shadow)?);
    fds.extend(agent_bin_mounts);
    fds.extend(collect_toolchains(host_home)?);
    fds.extend(collect_state_dirs(host_home)?);
    fds.extend(collect_configs(host_home, &prepared.agent_home, &command)?);
    fds.extend(resolv_conf_mounts()?);
    fds.extend(nixos_mounts()?);

    let toolchain_paths =
        resolve_toolchain_path_entries(host_home, std::env::var("PATH").ok().as_deref());
    let plan = LauncherPlan {
        bwrap: bwrap.clone(),
        project: project.to_path_buf(),
        host_name: host_name.clone(),
        fds,
        network_shared,
        project_readonly: mode == "observe",
        command,
        session_id: prepared.session_id.clone(),
        extra_path,
        toolchain_paths,
    };

    let (launcher_pid, launcher_start_time) = current_launcher_process_info();
    let session_meta = json!({
        "session_id": prepared.session_id.clone(),
        "command": req.command,
        "agent_kind": detect_agent_kind(req.command),
        "mode": mode,
        "enforcement": "enforced",
        "enforcement_scope": "filesystem+egress+broker (commit + live policy)",
        "profile": profile,
        "org_id": identity.org_id.clone(),
        "agent_id": identity.agent_id.clone(),
        "workspace": project.display().to_string(),
        "shadow": prepared.shadow.display().to_string(),
        "agent_home": prepared.agent_home.display().to_string(),
        "cow_backend": "reflink-or-copy",
        "vault_encrypted": prepared.vault_status.encrypted,
        "vault_backend": prepared.vault_status.backend.as_str(),
        "broker": true,
        "control_socket": crate::session_broker::CONTROL_SOCKET_IN_SANDBOX,
        "git_view": plan.git_view_enabled(),
        "network": if network_shared {
            "shared"
        } else {
            "egress-allowlist+l7-base-url"
        },
        "status": "running",
        "launcher_pid": launcher_pid,
        "launcher_start_time": launcher_start_time,
        "created_at_ms": chrono::Utc::now().timestamp_millis(),
    });
    prepared.persist_session_metadata(&session_meta)?;

    eprintln!(
        "Aegis · enforced (filesystem) · {}/{}",
        identity.org_id, identity.agent_id
    );
    eprintln!("  session: {}", prepared.session_id);
    eprintln!("  project: {}", project.display());
    eprintln!("  shadow:  {}", prepared.shadow.display());
    eprintln!(
        "  git:     {}",
        if plan.git_view_enabled() {
            "host .git read-only + writable session index"
        } else {
            "unavailable"
        }
    );
    if network_shared {
        eprintln!("  network: shared (test harness / egress shim disabled)");
    } else {
        eprintln!("  network: egress allowlist (CONNECT for general traffic; model API Base URL L7 DLP)");
    }
    if let Some(ref bridge) = prepared.claude_bridge {
        eprintln!("{}", format_claude_bridge_banner_line(bridge));
    }
    if !allowed_host_ports.is_empty() {
        let csv = allowed_host_ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(",");
        eprintln!(
            "  host-ports: 127.0.0.1:{csv} (port-pinned bridge; all other host ports denied)"
        );
    }
    if let Some((reg_mode, _)) = staged_reg {
        eprintln!(
            "{}",
            format_registry_banner_line(reg_mode, egress_opts.allow_install_scripts)
        );
    }
    eprintln!("  profile: {profile}");
    eprintln!(
        "  mode:    {mode}{}",
        if plan.project_readonly { " (project read-only)" } else { "" }
    );
    eprintln!("  broker:  session control socket (adapter.evaluate / effect / heartbeat)");
    print_mcp_startup_banner(&broker.kernel, &identity.org_id, project).await;
    eprintln!("  approvals: commit-time tickets + live policy escalations");

    let mut envs: Vec<(String, String)> = plan.envs();
    if let (Some(proxy), Some(bridge_token)) = (&proxy, &bridge_token) {
        let proxy_url = format!("http://{proxy}");
        envs.push(("HTTP_PROXY".to_string(), proxy_url.clone()));
        envs.push(("HTTPS_PROXY".to_string(), proxy_url.clone()));
        envs.push(("http_proxy".to_string(), proxy_url.clone()));
        envs.push(("https_proxy".to_string(), proxy_url));
        envs.push(("NO_PROXY".to_string(), "127.0.0.1,localhost".to_string()));
        envs.push(("no_proxy".to_string(), "127.0.0.1,localhost".to_string()));
        envs.push(("AOS_BRIDGE_TOKEN".to_string(), bridge_token.clone()));
    }
    if !dev_loopback_ports.is_empty() {
        let csv = dev_loopback_ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(",");
        envs.push(("AOS_LOOPBACK_PORTS".to_string(), csv));
        envs.push(("AOS_DEV_PORT".to_string(), dev_loopback_ports[0].to_string()));
    }
    if let Some(ref ptoken) = preview_token {
        envs.push((
            aos_sandbox::bridge::PREVIEW_TOKEN_ENV.to_string(),
            ptoken.clone(),
        ));
    }
    if let Some(ref hptoken) = host_port_token {
        envs.push((
            aos_sandbox::bridge::HOST_PORT_TOKEN_ENV.to_string(),
            hptoken.clone(),
        ));
    }
    if !allowed_host_ports.is_empty() {
        let csv = allowed_host_ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(",");
        envs.push(("AOS_ALLOWED_HOST_PORTS".to_string(), csv));
    }
    envs.push((
        "AOS_EGRESS".to_string(),
        if network_shared {
            "not-enforced"
        } else if proxy.is_some() {
            "connect-allowlist+l7-base-url"
        } else {
            "connect-allowlist"
        }
        .to_string(),
    ));
    envs.push(("AOS_PROFILE".to_string(), profile.to_string()));
    envs.push(("AOS_MODE".to_string(), mode.to_string()));
    envs.push(("AOS_ORG_ID".to_string(), identity.org_id.clone()));
    envs.push(("AOS_AGENT_ID".to_string(), identity.agent_id.clone()));
    envs.push(("AOS_SESSION_TOKEN".to_string(), broker.agent_token.clone()));
    envs.push((
        "AOS_CONTROL_SOCKET".to_string(),
        crate::session_broker::CONTROL_SOCKET_IN_SANDBOX.to_string(),
    ));
    if let Some(ref tp) = egress_opts.tool_profile {
        envs.push(("AOS_MCP_TOOL_PROFILE".to_string(), tp.clone()));
    }
    append_credential_and_tls_envs(
        &mut envs,
        proxy.as_deref(),
        &prepared.harvested_secrets,
        req.command,
        prepared.claude_bridge.as_ref(),
    );
    crate::team::apply_team_gateway_envs(&mut envs, req.team_binding);
    if let (Some(ref p), Some((reg_mode, _))) = (&proxy, &staged_reg) {
        let sandbox_git_cfg = PathBuf::from(format!("{AGENT_STAGE}/.aegis/git-ro.gitconfig"));
        envs.retain(|(k, _)| k != "GIT_CONFIG_GLOBAL");
        envs.extend(aos_egress::build_registry_proxy_envs(
            p,
            *reg_mode,
            egress_opts.allow_install_scripts,
            Some(&sandbox_git_cfg),
        ));
    }

    // Real terminals get a PTY so TUI clients keep raw mode, mouse input and window resizing.
    // `--share` also needs the PTY hub so remote E2EE relay clients can attach even when stdout/stdin are piped.
    // Pipes / CI without `--share` keep the inherited-stdio path to avoid injecting terminal control sequences.
    if should_use_pty_runner(
        egress_opts.internal_detached_host,
        egress_opts.share,
        std::io::stdin().is_terminal(),
        std::io::stdout().is_terminal(),
    ) {
        let mut args = plan.linux_args();
        // `run_pty_command` allocates a dedicated PTY pair (`openpty`) and calls `setsid()` +
        // `TIOCSCTTY` on the child's slave fd, which already isolates the host terminal from
        // `TIOCSTI`. Stripping `--new-session` prevents `bwrap` from calling `setsid()` a second
        // time and detaching `/dev/tty` inside the sandbox.
        args.retain(|a| a != "--new-session");
        let share_opts = PtyShareOptions {
            runtime_dir: runtime_dir.to_path_buf(),
            session_id: prepared.session_id.clone(),
            project_name: host_name,
            agent_kind: identity.agent_id.clone(),
            share: egress_opts.share,
            local_only: egress_opts.local_only,
            headless_detached: egress_opts.internal_detached_host,
        };
        let mount_fds = plan.mount_fds();
        let bwrap_str = plan.bwrap.to_string_lossy().into_owned();
        return run_pty_command(
            CommandLaunchContext {
                program: &bwrap_str,
                args: &args,
                cwd: project,
                envs: &envs,
                inherit_fds: &mount_fds,
                session_dir: &prepared.session_dir,
                agent_home: &prepared.agent_home,
                host_home,
                orig_command: req.command,
                host_project: project,
                shadow: &prepared.shadow,
                telemetry: exit_telemetry.as_ref(),
                exit_code_on_changes: egress_opts.exit_code_on_changes,
            },
            &share_opts,
        )
        .await;
    }

    let mount_fds = plan.mount_fds();
    let mut cmd = Command::new(&plan.bwrap);
    cmd.args(plan.linux_args())
        .current_dir(project)
        .env_clear();
    for (key, value) in &envs {
        cmd.env(key, value);
    }
    // SAFETY: `mount_fds` is moved before fork and `pre_exec` only calls async-signal-safe `libc::fcntl`.
    unsafe {
        cmd.pre_exec(move || {
            for &fd in &mount_fds {
                if libc::fcntl(fd, libc::F_SETFD, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    cmd.kill_on_drop(true);

    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(err) => {
            update_session_state(&prepared.session_dir, "failed", None);
            return Err(err)
                .with_context(|| format!("spawning bwrap ({})", plan.bwrap.display()));
        }
    };
    let pid = child.id().unwrap_or(0);
    let mut wait = Box::pin(child.wait());
    let mut first_interrupt = true;
    let mut sigwinch = tokio::signal::unix::signal(
        tokio::signal::unix::SignalKind::window_change(),
    )?;
    let mut sigterm = tokio::signal::unix::signal(
        tokio::signal::unix::SignalKind::terminate(),
    )?;
    loop {
        tokio::select! {
            status = &mut wait => {
                let code = exit_code(status?);
                return Ok(prepared.finalize_exit(req, exit_telemetry.as_ref(), code).await);
            }
            signal = tokio::signal::ctrl_c() => {
                if signal.is_err() {
                    let status = wait.await?;
                    let code = exit_code(status);
                    return Ok(prepared.finalize_exit(req, exit_telemetry.as_ref(), code).await);
                }
                if pid > 0 {
                    let sig = if first_interrupt { libc::SIGINT } else { libc::SIGKILL };
                    first_interrupt = false;
                    // bwrap is PID 1 in its namespace; forward the first Ctrl-C so the agent can
                    // cancel a turn. A second Ctrl-C force-kills the session.
                    // SAFETY: `pid > 0` is verified and `child` has not been reaped yet.
                    unsafe {
                        libc::kill(pid as libc::pid_t, sig);
                    }
                }
            }
            _ = sigwinch.recv() => {
                // bwrap runs in a new session, so the kernel does not deliver terminal resize
                // events to the agent's process group. Forward them explicitly.
                if pid > 0 {
                    // SAFETY: `pid > 0` is verified and `child` has not been reaped yet.
                    unsafe {
                        libc::kill(pid as libc::pid_t, libc::SIGWINCH);
                    }
                }
            }
            _ = sigterm.recv() => {
                if pid > 0 {
                    // SAFETY: `pid > 0` is verified and `child` has not been reaped yet.
                    unsafe {
                        libc::kill(pid as libc::pid_t, libc::SIGTERM);
                    }
                }
            }
        }
    }
}

pub(super) fn terminal_size() -> libc::winsize {
    // SAFETY: `libc::winsize` is a C POD struct valid when zero-initialized.
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    // SAFETY: `STDIN_FILENO` is standard FD 0 and `&mut ws` is a valid `libc::winsize` buffer.
    let ok = unsafe {
        libc::ioctl(
            libc::STDIN_FILENO,
            libc::TIOCGWINSZ as libc::c_ulong,
            &mut ws,
        )
    } == 0;
    if !ok || ws.ws_col == 0 || ws.ws_row == 0 {
        ws.ws_col = 80;
        ws.ws_row = 24;
    }
    ws
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(super) fn sbpl_quote(p: &Path) -> String {
    canonicalize_allowing_missing(p)
        .display()
        .to_string()
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(super) fn macos_protected_config_seatbelt_rules(
    agent_home: &Path,
    shadow: &Path,
    command: &[String],
) -> String {
    let mut seatbelt = String::new();
    let allow_hermes_cfg_write = is_hermes_config_subcommand(command);
    for rel in PROTECTED_AGENT_CONFIGS {
        if *rel == ".hermes/config.yaml" && allow_hermes_cfg_write {
            continue;
        }
        seatbelt.push_str(&format!(
            "(deny file-write* (literal \"{}\"))\n",
            sbpl_quote(&agent_home.join(rel))
        ));
    }
    for rel_dir in PROTECTED_AGENT_PLUGIN_DIRS {
        seatbelt.push_str(&format!(
            "(deny file-write* (subpath \"{}\"))\n",
            sbpl_quote(&agent_home.join(rel_dir))
        ));
    }
    let mut agent_parent_dirs = std::collections::BTreeSet::<String>::new();
    for rel in PROTECTED_AGENT_CONFIGS
        .iter()
        .chain(PROTECTED_AGENT_PLUGIN_DIRS.iter())
    {
        let mut cur = Path::new(rel).parent();
        while let Some(p) = cur {
            if p.as_os_str().is_empty() {
                break;
            }
            agent_parent_dirs.insert(p.to_string_lossy().into_owned());
            cur = p.parent();
        }
    }
    for rel_dir in agent_parent_dirs {
        seatbelt.push_str(&format!(
            "(deny file-write-unlink (literal \"{}\"))\n",
            sbpl_quote(&agent_home.join(&rel_dir))
        ));
    }
    for rel in PROJECT_PROTECTED_CONFIGS {
        seatbelt.push_str(&format!(
            "(deny file-write* (literal \"{}\"))\n",
            sbpl_quote(&shadow.join(rel))
        ));
    }
    for rel_dir in PROJECT_PROTECTED_SUBDIRS {
        seatbelt.push_str(&format!(
            "(deny file-write* (subpath \"{}\"))\n",
            sbpl_quote(&shadow.join(rel_dir))
        ));
    }
    for rel_dir in [".claude", ".gemini", ".codex", ".cursor", ".opencode"] {
        seatbelt.push_str(&format!(
            "(deny file-write* (subpath \"{}\"))\n",
            sbpl_quote(&shadow.join(rel_dir))
        ));
    }
    let mut shadow_parent_dirs = std::collections::BTreeSet::<String>::new();
    for rel_dir in [
        ".claude",
        ".gemini",
        ".gemini/config",
        ".codex",
        ".config",
        ".config/opencode",
    ] {
        shadow_parent_dirs.insert(rel_dir.to_string());
    }
    for rel in PROJECT_PROTECTED_CONFIGS
        .iter()
        .chain(PROJECT_PROTECTED_SUBDIRS.iter())
    {
        let mut cur = Path::new(rel).parent();
        while let Some(p) = cur {
            if p.as_os_str().is_empty() {
                break;
            }
            shadow_parent_dirs.insert(p.to_string_lossy().into_owned());
            cur = p.parent();
        }
    }
    for rel_dir in shadow_parent_dirs {
        seatbelt.push_str(&format!(
            "(deny file-write-unlink (literal \"{}\"))\n",
            sbpl_quote(&shadow.join(&rel_dir))
        ));
    }
    seatbelt
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(super) fn resolve_macos_opencode_binary(raw_prog: &str, host_path: &str) -> PathBuf {
    let raw_path = Path::new(raw_prog);
    let search_name = if raw_prog.contains('/') {
        if !raw_path.parent().is_some_and(is_aegis_shim_dir) {
            return PathBuf::from(raw_prog);
        }
        raw_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(raw_prog)
    } else {
        raw_prog
    };
    std::env::split_paths(host_path)
        .filter(|d| !d.as_os_str().is_empty() && d.is_absolute() && !is_aegis_shim_dir(d))
        .map(|d| d.join(search_name))
        .find(|p| p.is_file())
        .unwrap_or_else(|| PathBuf::from(search_name))
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(super) fn build_macos_agent_path(
    agent_home: &Path,
    current_exe: Option<&Path>,
    host_path: &str,
) -> String {
    let mut parts = Vec::new();
    if !aos_core::ablated("git_guard") {
        parts.push(agent_home.join(".aegis-bin").display().to_string());
    }
    if let Some(parent) = current_exe.and_then(|exe| exe.parent()) {
        let dir = parent.display().to_string();
        if !dir.is_empty() && !parts.contains(&dir) {
            parts.push(dir);
        }
    }
    if !host_path.is_empty() {
        parts.push(host_path.to_string());
    }
    parts.join(":")
}

pub(super) async fn run_isolated_inner(req: &RunRequest<'_>) -> anyhow::Result<i32> {
    let project = req.project;
    let identity = req.identity;
    let runtime_dir = req.runtime_dir;
    let mode = req.mode;
    let profile = req.profile;
    let command = req.command;
    let egress_opts = req.egress_opts;

    let vcpus = if egress_opts.vcpus == 0 {
        2
    } else {
        egress_opts.vcpus
    };
    let mem_mb = if egress_opts.mem_mb == 0 {
        2048
    } else {
        egress_opts.mem_mb
    };

    let mut prepared = PreparedSession::prepare(req, None).await?;
    let session_id = prepared.session_id.clone();
    let session_dir = prepared.session_dir.clone();
    let agent_home = prepared.agent_home.clone();
    let shadow = prepared.shadow.clone();

    let (egress_guard, proxy, _bridge_token) = prepared.start_egress(req).await?;
    let exit_telemetry = ExitTelemetryContext {
        gateway: egress_guard.gateway.clone(),
        identity: identity.clone(),
    };
    let _egress_guard = egress_guard;

    let broker = crate::session_broker::SessionBroker::start_with_egress(
        runtime_dir,
        &session_dir,
        agent_home.join("control"),
        crate::session_broker::BrokerSession {
            session_id: session_id.clone(),
            mode: mode.to_string(),
            enforcement: "isolated".to_string(),
            workspace: project.display().to_string(),
            shadow: shadow.display().to_string(),
            agent_home: agent_home.display().to_string(),
        },
        identity.clone(),
        Some(proxy.clone()),
        false,
        Some(exit_telemetry.gateway.clone()),
    )
    .await?;

    let org_shared = runtime_dir
        .join("orgs")
        .join(&identity.org_id)
        .join("shared_ro");
    let org_pub = runtime_dir
        .join("orgs")
        .join(&identity.org_id)
        .join("pub")
        .join(&identity.agent_id);
    std::fs::create_dir_all(&org_shared)?;
    std::fs::create_dir_all(&org_pub)?;

    let sandbox = aos_sandbox::microvm::MicroVmSandboxInstance::launch_real(
        SandboxConfig {
            identity: identity.clone(),
            tier: IsolationTier::MicroVm,
            limits: ResourceLimits {
                cpu_millicores: vcpus.max(1).saturating_mul(1000),
                memory_mb: mem_mb.max(256),
                ..ResourceLimits::default()
            },
            workspace_dir: shadow.clone(),
            agent_home_dir: agent_home.clone(),
            org_shared_ro_dir: org_shared,
            org_agent_pub_dir: org_pub,
            egress_proxy_addr: Some(proxy.clone()),
            host_source_dir: Some(project.to_path_buf()),
            tighten_home_read: true,
            allowed_loopback_ports: Vec::new(),
            isolate_loopback_only: true,
        },
        runtime_dir,
    )
    .await?;

    let guest_proxy = format!("127.0.0.1:{}", sandbox.guest_proxy_port());
    let org_mcp_servers = broker
        .kernel
        .mcp_firewall
        .list_servers(Some(&identity.org_id))
        .await;
    stage_confined_mcp_configs(
        &agent_home,
        identity,
        &org_mcp_servers,
        &broker.agent_token,
        egress_opts.tool_profile.as_deref(),
        ConfinedMcpTransport::IsolatedHttp { proxy_addr: &guest_proxy },
    )?;
    register_confined_mcp_post_install_hook(
        broker.kernel.clone(),
        agent_home.clone(),
        identity.clone(),
        broker.agent_token.clone(),
        egress_opts.tool_profile.clone(),
        OwnedConfinedMcpTransport::IsolatedHttp {
            proxy_addr: guest_proxy.clone(),
        },
    )
    .await;
    rewrite_hermes_config_for_l7(&agent_home, &guest_proxy, None);
    rewrite_opencode_config_for_l7(&agent_home, &guest_proxy);
    let staged_reg =
        stage_registry_for_gateway(&exit_telemetry.gateway, &agent_home, &guest_proxy).await;

    let mut env = std::collections::HashMap::new();
    let mut cred_envs = Vec::new();
    append_credential_and_tls_envs(
        &mut cred_envs,
        Some(&guest_proxy),
        &prepared.harvested_secrets,
        command,
        prepared.claude_bridge.as_ref(),
    );
    crate::team::apply_team_gateway_envs(&mut cred_envs, req.team_binding);
    for (k, v) in cred_envs {
        env.insert(k, v);
    }
    env.insert(
        "TERM".to_string(),
        std::env::var("TERM").unwrap_or_else(|_| "xterm-256color".to_string()),
    );
    for key in ["LANG", "LC_ALL"] {
        if let Ok(val) = std::env::var(key) {
            env.insert(key.to_string(), val);
        }
    }
    let proxy_url = format!("http://{guest_proxy}");
    for key in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"] {
        env.insert(key.to_string(), proxy_url.clone());
    }
    env.insert("NO_PROXY".to_string(), "127.0.0.1,localhost".to_string());
    env.insert("no_proxy".to_string(), "127.0.0.1,localhost".to_string());
    env.insert("AOS_SESSION_ID".to_string(), session_id.clone());
    env.insert("AOS_ENFORCEMENT".to_string(), "isolated".to_string());
    env.insert("AOS_MODE".to_string(), mode.to_string());
    env.insert("AOS_PROFILE".to_string(), profile.to_string());
    env.insert("AOS_ORG_ID".to_string(), identity.org_id.clone());
    env.insert("AOS_AGENT_ID".to_string(), identity.agent_id.clone());
    env.insert("AOS_SESSION_TOKEN".to_string(), broker.agent_token.clone());
    if let Some(ref tp) = egress_opts.tool_profile {
        env.insert("AOS_MCP_TOOL_PROFILE".to_string(), tp.clone());
    }
    env.insert(
        "AOS_EGRESS".to_string(),
        "vsock-egress-allowlist+l7-base-url".to_string(),
    );
    env.insert("GIT_OPTIONAL_LOCKS".to_string(), "0".to_string());
    env.insert("GIT_CONFIG_NOSYSTEM".to_string(), "1".to_string());
    env.insert("GIT_CONFIG_GLOBAL".to_string(), "/dev/null".to_string());
    if let Some((reg_mode, ref git_cfg)) = staged_reg {
        for (k, v) in aos_egress::build_registry_proxy_envs(
            &guest_proxy,
            reg_mode,
            egress_opts.allow_install_scripts,
            Some(git_cfg),
        ) {
            env.insert(k, v);
        }
    }

    let (launcher_pid, launcher_start_time) = current_launcher_process_info();
    let meta = json!({
        "session_id": session_id,
        "command": command,
        "agent_kind": detect_agent_kind(command),
        "mode": mode,
        "enforcement": "isolated",
        "enforcement_scope": "hardware-microvm (zero-nic + virtio-fs + virtio-vsock)",
        "sandbox": "microvm",
        "vcpus": vcpus,
        "memory_mb": mem_mb,
        "profile": profile,
        "org_id": identity.org_id,
        "agent_id": identity.agent_id,
        "workspace": project.display().to_string(),
        "shadow": shadow.display().to_string(),
        "agent_home": agent_home.display().to_string(),
        "cow_backend": "reflink-or-copy",
        "vault_encrypted": prepared.vault_status.encrypted,
        "vault_backend": prepared.vault_status.backend.as_str(),
        "broker": true,
        "network": "vsock-egress-allowlist+l7-base-url",
        "status": "running",
        "launcher_pid": launcher_pid,
        "launcher_start_time": launcher_start_time,
        "created_at_ms": chrono::Utc::now().timestamp_millis(),
    });
    prepared.persist_session_metadata(&meta)?;

    eprintln!(
        "Aegis · isolated (MicroVM {} vCPU / {} MiB) · {}/{}",
        vcpus, mem_mb, identity.org_id, identity.agent_id
    );
    eprintln!("  session: {session_id}");
    eprintln!("  shadow:  {}", shadow.display());
    eprintln!("  network: zero-NIC virtio-vsock -> Stage 1 egress + L7 DLP gateway");
    if let Some(ref bridge) = prepared.claude_bridge {
        eprintln!("{}", format_claude_bridge_banner_line(bridge));
    }
    if let Some((reg_mode, _)) = staged_reg {
        eprintln!(
            "{}",
            format_registry_banner_line(reg_mode, egress_opts.allow_install_scripts)
        );
    }
    print_mcp_startup_banner(&broker.kernel, &identity.org_id, project).await;

    if std::io::stdin().is_terminal() && std::io::stdout().is_terminal() {
        use aos_core::SandboxInstance;
        use aos_sandbox::microvm::vsock_proto::{GuestPtyClientFrame, GuestPtyServerFrame};
        use base64::{engine::general_purpose::STANDARD as B64_STD, Engine as _};
        use std::io::Read;

        let ws = terminal_size();
        let raw_guard = RawTerminalGuard::enter(libc::STDIN_FILENO);
        let started = sandbox
            .start_pty(
                command[0].clone(),
                command[1..].to_vec(),
                Some(shadow.clone()),
                env,
                ws.ws_col,
                ws.ws_row,
            )
            .await;
        let (_pid, mut pty_reader, mut pty_writer) = match started {
            Ok(tuple) => tuple,
            Err(err) => {
                drop(raw_guard);
                let _ = sandbox.destroy().await;
                update_session_state(&session_dir, "failed", None);
                return Err(err);
            }
        };

        let (frame_tx, mut frame_rx) = tokio::sync::mpsc::unbounded_channel::<GuestPtyClientFrame>();
        let writer_handle = tokio::spawn(async move {
            while let Some(frame) = frame_rx.recv().await {
                if pty_writer.send(&frame).await.is_err() {
                    break;
                }
            }
        });

        let stdin_tx = frame_tx.clone();
        std::thread::spawn(move || {
            let mut stdin = std::io::stdin();
            let mut buf = [0u8; 1024];
            while let Ok(n) = stdin.read(&mut buf) {
                if n == 0 {
                    let _ = stdin_tx.send(GuestPtyClientFrame::Eof);
                    break;
                }
                if stdin_tx
                    .send(GuestPtyClientFrame::Stdin {
                        data_b64: B64_STD.encode(&buf[..n]),
                    })
                    .is_err()
                {
                    break;
                }
            }
        });

        let mut sigwinch = tokio::signal::unix::signal(
            tokio::signal::unix::SignalKind::window_change(),
        )?;
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;

        let mut exited_code: Option<i32> = None;
        let mut pty_err: Option<anyhow::Error> = None;
        loop {
            tokio::select! {
                ev = pty_reader.next_event() => {
                    match ev {
                        Ok(Some(GuestPtyServerFrame::Output { data_b64 })) => {
                            if let Ok(bytes) = B64_STD.decode(data_b64.as_bytes()) {
                                let mut stdout = io::stdout();
                                let _ = stdout.write_all(&bytes);
                                let _ = stdout.flush();
                            }
                        }
                        Ok(Some(GuestPtyServerFrame::Exited { exit_code })) => {
                            exited_code = Some(exit_code);
                            break;
                        }
                        Ok(Some(GuestPtyServerFrame::Error { message })) => {
                            pty_err = Some(anyhow::anyhow!("MicroVM PTY error: {message}"));
                            break;
                        }
                        Ok(None) => {
                            exited_code = Some(1);
                            break;
                        }
                        Err(err) => {
                            pty_err = Some(err);
                            break;
                        }
                    }
                }
                _ = sigwinch.recv() => {
                    let ws = terminal_size();
                    let _ = frame_tx.send(GuestPtyClientFrame::Resize {
                        cols: ws.ws_col,
                        rows: ws.ws_row,
                    });
                }
                _ = sigterm.recv() => {
                    let _ = frame_tx.send(GuestPtyClientFrame::Signal {
                        signal: libc::SIGTERM,
                    });
                }
            }
        }

        drop(frame_tx);
        writer_handle.abort();
        drop(raw_guard);
        let _ = sandbox.destroy().await;
        if let Some(err) = pty_err {
            update_session_state(&session_dir, "failed", None);
            return Err(err);
        }
        let code = exited_code.unwrap_or(1);
        return Ok(prepared.finalize_exit(req, Some(&exit_telemetry), code).await);
    }

    use aos_core::SandboxInstance;
    let exec_fut = sandbox.exec(ExecSpec {
        command: command[0].clone(),
        args: command[1..].to_vec(),
        cwd: Some(shadow.clone()),
        env,
        timeout_ms: Some(86_400_000),
        background: false,
    });
    tokio::pin!(exec_fut);

    tokio::select! {
        res = &mut exec_fut => {
            let out = match res {
                Ok(out) => out,
                Err(err) => {
                    let _ = sandbox.destroy().await;
                    update_session_state(&session_dir, "failed", None);
                    return Err(err);
                }
            };
            if !out.stdout.is_empty() {
                let mut stdout = io::stdout();
                let _ = stdout.write_all(out.stdout.as_bytes());
                let _ = stdout.flush();
            }
            if !out.stderr.is_empty() {
                let mut stderr = io::stderr();
                let _ = stderr.write_all(out.stderr.as_bytes());
                let _ = stderr.flush();
            }
            let _ = sandbox.destroy().await;
            let code = out.exit_code.unwrap_or(1);
            Ok(prepared.finalize_exit(req, Some(&exit_telemetry), code).await)
        }
        _ = tokio::signal::ctrl_c() => {
            let _ = sandbox.destroy().await;
            update_session_state(&session_dir, "failed", Some(130));
            Ok(130)
        }
    }
}

#[cfg(target_os = "macos")]
pub(super) async fn run_macos_inner(req: &RunRequest<'_>) -> anyhow::Result<i32> {
    let project = req.project;
    let identity = req.identity;
    let runtime_dir = req.runtime_dir;
    let mode = req.mode;
    let profile = req.profile;
    let command = req.command;
    let host_home = req.host_home;
    let dlp_cfg = req.dlp_cfg;
    let egress_opts = req.egress_opts;

    let tool_profile = egress_opts.tool_profile.as_deref();
    let mut prepared = PreparedSession::prepare(req, Some(SandboxBackend::MacOsSeatbelt)).await?;
    let session_id = prepared.session_id.clone();
    let session_dir = prepared.session_dir.clone();
    let agent_home = prepared.agent_home.clone();
    let shadow = prepared.shadow.clone();

    let short_xdg_rt = ShortTempDir::create("aos-xr")?;
    let informational = is_informational_agent_invocation(command);
    let hermes_pinned_port = if !informational && is_hermes_command(command) {
        reserve_loopback_port()
    } else {
        None
    };
    let opencode_pinned_port = if !informational && is_opencode_command(command) {
        reserve_loopback_port()
    } else {
        None
    };
    let opencode_wrapper = if opencode_pinned_port.is_some() {
        Some(install_macos_opencode_wrapper(&agent_home)?)
    } else {
        None
    };

    // macOS has no mount namespace; keep the agent cwd in the shadow and use GIT_DIR for
    // read-only host Git metadata. The Git index is written inside agent_home.
    let host_git = project.join(".git");
    let session_index = agent_home.join(".aegis-git-index");
    if let Ok(index) = std::fs::read(host_git.join("index")) {
        let _ = std::fs::write(&session_index, index);
    }

    let (egress_guard, proxy, _bridge_token) = prepared.start_egress(req).await?;
    let exit_telemetry = ExitTelemetryContext {
        gateway: egress_guard.gateway.clone(),
        identity: identity.clone(),
    };
    rewrite_hermes_config_for_l7(&agent_home, &proxy, hermes_pinned_port);
    rewrite_opencode_config_for_l7(&agent_home, &proxy);
    let staged_reg = stage_registry_for_gateway(&egress_guard.gateway, &agent_home, &proxy).await;
    let broker = crate::session_broker::SessionBroker::start_with_egress(
        runtime_dir,
        &session_dir,
        agent_home.join("control"),
        crate::session_broker::BrokerSession {
            session_id: session_id.clone(),
            mode: mode.to_string(),
            enforcement: "enforced".to_string(),
            workspace: project.display().to_string(),
            shadow: shadow.display().to_string(),
            agent_home: agent_home.display().to_string(),
        },
        identity.clone(),
        Some(proxy.clone()),
        true,
        Some(egress_guard.gateway.clone()),
    )
    .await?;

    let current_exe = std::env::current_exe().ok();
    let org_mcp_servers = broker
        .kernel
        .mcp_firewall
        .list_servers(Some(&identity.org_id))
        .await;
    let sandbox_bin_path = current_exe
        .as_deref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "aegis-os".to_string());
    let broker_ep = broker.control_endpoint();
    stage_confined_mcp_configs(
        &agent_home,
        identity,
        &org_mcp_servers,
        &broker.agent_token,
        tool_profile,
        ConfinedMcpTransport::EnforcedStdio {
            bin_path: &sandbox_bin_path,
            runtime_dir,
            control_socket: &broker_ep,
        },
    )?;
    register_confined_mcp_post_install_hook(
        broker.kernel.clone(),
        agent_home.clone(),
        identity.clone(),
        broker.agent_token.clone(),
        tool_profile.map(str::to_string),
        OwnedConfinedMcpTransport::EnforcedStdio {
            bin_path: sandbox_bin_path.clone(),
            runtime_dir: runtime_dir.to_path_buf(),
            control_socket: broker_ep.clone(),
        },
    )
    .await;

    let org_shared = runtime_dir
        .join("orgs")
        .join(&identity.org_id)
        .join("shared_ro");
    let org_pub = runtime_dir
        .join("orgs")
        .join(&identity.org_id)
        .join("pub")
        .join(&identity.agent_id);
    std::fs::create_dir_all(&org_shared)?;
    std::fs::create_dir_all(&org_pub)?;
    let mut excluded_loopback_ports: Vec<u16> = [hermes_pinned_port, opencode_pinned_port]
        .into_iter()
        .flatten()
        .collect();
    if let Some(port) = proxy
        .rsplit(':')
        .next()
        .and_then(|p| p.trim_end_matches('/').parse::<u16>().ok())
    {
        excluded_loopback_ports.push(port);
    }
    if let Some(addr) = broker.tcp_addr {
        excluded_loopback_ports.push(addr.port());
    }
    let allowed_host_ports =
        validate_allow_host_ports(&egress_opts.allow_host_ports, &excluded_loopback_ports)?;
    for &port in &allowed_host_ports {
        if !excluded_loopback_ports.contains(&port) {
            excluded_loopback_ports.push(port);
        }
    }
    let dev_loopback_ports = aos_sandbox::allocate_loopback_ports(2, &excluded_loopback_ports);
    let mut allowed_loopback_ports = dev_loopback_ports.clone();
    for pinned_port in [hermes_pinned_port, opencode_pinned_port]
        .into_iter()
        .flatten()
    {
        if !allowed_loopback_ports.contains(&pinned_port) {
            allowed_loopback_ports.push(pinned_port);
        }
    }
    let sandbox = NativeOsSandboxDriver
        .create_sandbox(SandboxConfig {
            identity: identity.clone(),
            tier: IsolationTier::NativeOsSandbox,
            limits: ResourceLimits::default(),
            workspace_dir: shadow.clone(),
            agent_home_dir: agent_home.clone(),
            org_shared_ro_dir: org_shared,
            org_agent_pub_dir: org_pub,
            egress_proxy_addr: Some(proxy.clone()),
            host_source_dir: Some(project.to_path_buf()),
            tighten_home_read: true,
            allowed_loopback_ports: allowed_loopback_ports.clone(),
            isolate_loopback_only: true,
        })
        .await?;
    let mut seatbelt = sandbox.confinement_profile();
    let listen_guard_marker = listen_guard::create_marker(&session_dir)?;
    if !aos_core::ablated("git_guard") {
        seatbelt.push_str(&format!(
            "\n(deny file-write* (subpath \"{}\"))\n",
            sbpl_quote(&agent_home.join(".aegis-bin"))
        ));
    } else if host_git.is_dir() {
        seatbelt.push_str(&format!(
            "\n(allow file-write* (subpath \"{}\"))\n",
            sbpl_quote(&host_git)
        ));
    }
    if !aos_core::ablated("config_overmount") {
        seatbelt.push_str(&macos_protected_config_seatbelt_rules(
            &agent_home,
            &shadow,
            command,
        ));
    }
    if let Some(addr) = broker.tcp_addr {
        seatbelt.push_str(&format!(
            "\n(allow network-outbound (remote ip \"localhost:{}\"))\n",
            addr.port()
        ));
    }
    let short_xdg_sbpl = sbpl_quote(&short_xdg_rt.0);
    seatbelt.push_str(&format!(
        "\n(allow file-write* (subpath \"{short_xdg_sbpl}\"))\n(allow file-read-data (subpath \"{short_xdg_sbpl}\"))\n(allow network-outbound (remote unix-socket (subpath \"{short_xdg_sbpl}\")))\n"
    ));
    for pinned_port in [hermes_pinned_port, opencode_pinned_port].into_iter().flatten() {
        seatbelt.push_str(&format!(
            "(allow network-outbound (remote ip \"localhost:{pinned_port}\"))\n"
        ));
    }
    for &port in &allowed_host_ports {
        seatbelt.push_str(&format!(
            "(allow network-outbound (remote ip \"localhost:{port}\"))\n"
        ));
    }
    seatbelt.push_str(&lifecycle::macos_agy_loopback_listen_rules(command));
    if let Some(ref exe_path) = current_exe {
        seatbelt.push_str(&format!(
            "\n(allow file-read* process-exec (literal \"{}\"))\n",
            sbpl_quote(exe_path)
        ));
    }

    let mut envs: Vec<(String, String)> = Vec::new();
    let push = |envs: &mut Vec<(String, String)>, key: &str, value: String| {
        envs.push((key.to_string(), value));
    };
    push(&mut envs, "HOME", agent_home.display().to_string());
    if !dev_loopback_ports.is_empty() {
        let csv = dev_loopback_ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(",");
        push(&mut envs, "AOS_LOOPBACK_PORTS", csv);
        push(&mut envs, "AOS_DEV_PORT", dev_loopback_ports[0].to_string());
    }
    if !allowed_host_ports.is_empty() {
        let csv = allowed_host_ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(",");
        eprintln!(
            "  host-ports: 127.0.0.1:{csv} (port-pinned bridge; all other host ports denied)"
        );
        push(&mut envs, "AOS_ALLOWED_HOST_PORTS", csv);
    }
    let agent_tmp = agent_home.join("tmp").display().to_string();
    push(&mut envs, "TMPDIR", agent_tmp.clone());
    push(&mut envs, "TMP", agent_tmp.clone());
    push(&mut envs, "TEMP", agent_tmp.clone());
    push(&mut envs, "CLAUDE_CODE_TMPDIR", agent_tmp);
    push(&mut envs, "HERMES_HOME", agent_home.join(".hermes").display().to_string());
    push(&mut envs, "HERMES_DISABLE_LAZY_INSTALLS", "1".to_string());
    push(&mut envs, "XDG_CONFIG_HOME", agent_home.join(".config").display().to_string());
    push(&mut envs, "XDG_DATA_HOME", agent_home.join(".local/share").display().to_string());
    push(&mut envs, "XDG_STATE_HOME", agent_home.join(".local/state").display().to_string());
    push(&mut envs, "XDG_CACHE_HOME", agent_home.join(".cache").display().to_string());
    push(&mut envs, "XDG_RUNTIME_DIR", short_xdg_rt.0.display().to_string());
    let host_path = std::env::var("PATH").unwrap_or_default();
    let path = build_macos_agent_path(&agent_home, current_exe.as_deref(), &host_path);
    push(&mut envs, "PATH", path);
    let mut exec_command: Vec<String> = command.to_vec();
    if let (Some(oc_port), Some(wrapper)) = (opencode_pinned_port, opencode_wrapper.as_ref()) {
        let resolved_oc = resolve_macos_opencode_binary(&command[0], &host_path);
        let oc_pw = format!(
            "{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        );
        push(&mut envs, "AOS_REAL_OPENCODE", resolved_oc.display().to_string());
        push(&mut envs, "AOS_OPENCODE_PORT", oc_port.to_string());
        push(&mut envs, "OPENCODE_SERVER_PASSWORD", oc_pw.clone());
        push(&mut envs, "OPENCODE_PASSWORD", oc_pw);
        let mut rewritten = vec![
            wrapper.display().to_string(),
            "--server".to_string(),
            format!("http://127.0.0.1:{oc_port}"),
        ];
        rewritten.extend(
            command[1..]
                .iter()
                .filter(|a| a.as_str() != "--standalone")
                .cloned(),
        );
        exec_command = rewritten;
    }
    for key in ["TERM", "LANG", "LC_ALL", "SHELL", "USER", "LOGNAME"] {
        if let Ok(value) = std::env::var(key) {
            push(&mut envs, key, value);
        }
    }
    push(&mut envs, "AOS_SESSION_ID", session_id.clone());
    push(&mut envs, "AOS_SESSION_TOKEN", broker.agent_token.clone());
    push(&mut envs, "AOS_CONTROL_SOCKET", broker.control_endpoint());
    if let Some(tp) = tool_profile {
        push(&mut envs, "AOS_MCP_TOOL_PROFILE", tp.to_string());
    }
    push(&mut envs, "AOS_ENFORCEMENT", "enforced".to_string());
    push(&mut envs, "AOS_MODE", mode.to_string());
    push(&mut envs, "AOS_PROFILE", profile.to_string());
    push(&mut envs, "AOS_ORG_ID", identity.org_id.clone());
    push(&mut envs, "AOS_AGENT_ID", identity.agent_id.clone());
    push(&mut envs, "AOS_WORKSPACE", shadow.display().to_string());
    push(&mut envs, "AOS_HOST_ROOT", project.display().to_string());
    push(
        &mut envs,
        "AOS_EGRESS",
        "connect-allowlist+l7-base-url".to_string(),
    );
    push(&mut envs, "AOS_GIT_VIEW", host_git.is_dir().to_string());
    push(&mut envs, "GIT_OPTIONAL_LOCKS", "0".to_string());
    push(&mut envs, "GIT_CONFIG_NOSYSTEM", "1".to_string());
    push(&mut envs, "GIT_CONFIG_GLOBAL", "/dev/null".to_string());
    push(&mut envs, "GIT_INDEX_FILE", session_index.display().to_string());
    if host_git.is_dir() {
        push(&mut envs, "GIT_DIR", host_git.display().to_string());
        push(&mut envs, "GIT_WORK_TREE", shadow.display().to_string());
    }
    let proxy_url = format!("http://{proxy}");
    for key in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"] {
        push(&mut envs, key, proxy_url.clone());
    }
    push(&mut envs, "NO_PROXY", "127.0.0.1,localhost".to_string());
    push(&mut envs, "no_proxy", "127.0.0.1,localhost".to_string());
    append_credential_and_tls_envs(
        &mut envs,
        Some(&proxy),
        &prepared.harvested_secrets,
        command,
        prepared.claude_bridge.as_ref(),
    );
    crate::team::apply_team_gateway_envs(&mut envs, req.team_binding);
    if let Some((reg_mode, ref git_cfg)) = staged_reg {
        envs.retain(|(k, _)| k != "GIT_CONFIG_GLOBAL");
        for (k, v) in aos_egress::build_registry_proxy_envs(
            &proxy,
            reg_mode,
            egress_opts.allow_install_scripts,
            Some(git_cfg),
        ) {
            push(&mut envs, &k, v);
        }
    }

    let (launcher_pid, launcher_start_time) = current_launcher_process_info();
    let meta = json!({
        "session_id": session_id,
        "command": command,
        "agent_kind": detect_agent_kind(command),
        "mode": mode,
        "enforcement": "enforced",
        "enforcement_scope": "macos-seatbelt (shadow cwd; no path remapping)",
        "profile": profile,
        "org_id": identity.org_id,
        "agent_id": identity.agent_id,
        "workspace": project.display().to_string(),
        "shadow": shadow.display().to_string(),
        "agent_home": agent_home.display().to_string(),
        "cow_backend": "apfs-clone-or-copy",
        "vault_encrypted": prepared.vault_status.encrypted,
        "vault_backend": prepared.vault_status.backend.as_str(),
        "broker": true,
        "control_socket": broker.control_endpoint(),
        "git_view": host_git.is_dir(),
        "network": "egress-allowlist+l7-base-url",
        "sandbox": "seatbelt",
        "status": "running",
        "launcher_pid": launcher_pid,
        "launcher_start_time": launcher_start_time,
        "created_at_ms": chrono::Utc::now().timestamp_millis(),
    });
    prepared.persist_session_metadata(&meta)?;

    eprintln!(
        "Aegis · enforced (macOS Seatbelt) · {}/{}",
        identity.org_id, identity.agent_id
    );
    eprintln!("  session: {}", prepared.session_id);
    eprintln!("  shadow:  {}", shadow.display());
    eprintln!("  host:    {} (read-only; use AOS_HOST_ROOT)", project.display());
    eprintln!("  git:     {}", if host_git.is_dir() { "host .git read-only + session index" } else { "unavailable" });
    eprintln!("  network: egress allowlist (CONNECT + model API Base URL L7 DLP)");
    if let Some(ref bridge) = prepared.claude_bridge {
        eprintln!("{}", format_claude_bridge_banner_line(bridge));
    }
    if let Some((reg_mode, _)) = staged_reg {
        eprintln!(
            "{}",
            format_registry_banner_line(reg_mode, egress_opts.allow_install_scripts)
        );
    }
    if dlp_cfg.pseudonym_mode != PseudonymMode::Block || dlp_cfg.budget.is_some() {
        eprintln!(
            "  dlp:     mode={:?}, budget={}",
            dlp_cfg.pseudonym_mode,
            dlp_cfg
                .budget
                .as_ref()
                .and_then(|b| b.max_cost_micro_usd)
                .map(|m| format!("${:.2}", m as f64 / 1_000_000.0))
                .unwrap_or_else(|| "unlimited".to_string())
        );
    }
    eprintln!("  broker:  {}", broker.control_endpoint());
    print_mcp_startup_banner(&broker.kernel, &identity.org_id, project).await;
    eprintln!("  warning: macOS v1 uses the shadow as cwd (no path remapping)");

    // Last rule in the profile so no later allow can shadow it; it identifies this session's
    // processes to the listen guard.
    seatbelt.push_str(&listen_guard::marker_seatbelt_rule(&listen_guard_marker));
    let _listen_guard = if aos_core::ablated("net_isolation") {
        None
    } else {
        let mut guard_ports = allowed_loopback_ports.clone();
        guard_ports.extend([hermes_pinned_port, opencode_pinned_port].into_iter().flatten());
        Some(listen_guard::spawn(listen_guard::ListenGuardConfig {
            member_probe: agent_home.clone(),
            marker: listen_guard_marker.clone(),
            allowed_ports: guard_ports,
            audit_path: runtime_dir.join("audit").join("listen_guard.jsonl"),
            session_id: session_id.clone(),
        })?)
    };

    let mut args = vec!["-p".to_string(), seatbelt];
    args.extend(exec_command);
    let launch_ctx = CommandLaunchContext {
        program: "/usr/bin/sandbox-exec",
        args: &args,
        cwd: &shadow,
        envs: &envs,
        inherit_fds: &[],
        session_dir: &session_dir,
        agent_home: &agent_home,
        host_home,
        orig_command: command,
        host_project: project,
        shadow: &shadow,
        telemetry: Some(&exit_telemetry),
        exit_code_on_changes: egress_opts.exit_code_on_changes,
    };
    if should_use_pty_runner(
        egress_opts.internal_detached_host,
        egress_opts.share,
        std::io::stdin().is_terminal(),
        std::io::stdout().is_terminal(),
    ) {
        let project_name = project
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("workspace")
            .to_string();
        let share_opts = PtyShareOptions {
            runtime_dir: runtime_dir.to_path_buf(),
            session_id: prepared.session_id.clone(),
            project_name,
            agent_kind: identity.agent_id.clone(),
            share: egress_opts.share,
            local_only: egress_opts.local_only,
            headless_detached: egress_opts.internal_detached_host,
        };
        run_pty_command(launch_ctx, &share_opts).await
    } else {
        run_plain_command(launch_ctx).await
    }
}

pub(super) fn should_use_pty_runner(
    internal_detached_host: bool,
    share: bool,
    stdin_is_tty: bool,
    stdout_is_tty: bool,
) -> bool {
    internal_detached_host || share || (stdin_is_tty && stdout_is_tty)
}

#[cfg(test)]
mod tests;
