//! Aegis OS CLI, Zero-Config Multi-Client Installer (`agy` / `claude` / `codex`) & Control Plane
//!
//! Streamlines user onboarding to two commands:
//!   1. `brew install aegis-os`
//!   2. `aegis-os install`
//!
//! After that, launching `agy`, `claude` (Claude Code), or `codex` (OpenAI Codex CLI) in ANY
//! directory automatically attaches to Aegis OS with:
//! - Auto-inferred Organization ID (by project/repo directory name)
//! - Auto-inferred Agent Identity (`agy`, `claude-code`, `codex-cli`)
//! - Isolated Copy-on-Write Shadow Workspace per Agent
//! - Cross-Agent IPC across `agy`, `claude`, and `codex` within the same project!

mod adapter_manifest;
mod cli_args;
mod cloud;
mod collab;
mod coord;
#[cfg(feature = "desktop-daemon")]
mod desktop_daemon;
mod disk;
mod explore;
mod hooks;
mod installer;
mod launcher;
mod mcp_guard;
mod memory_cli;
mod memory_ui;
mod mission_control;
#[cfg(feature = "relay")]
mod relay;
#[cfg(not(feature = "relay"))]
mod relay {
    pub mod host {
        use crate::cloud::client::CloudAuthConfig;
        use crate::launcher::pty_hub::PtyHub;
        use aos_mcp_gateway::relay::SessionMode;
        use std::path::{Path, PathBuf};
        use std::sync::Arc;

        pub struct RelayHostHandle;

        impl RelayHostHandle {
            #[allow(clippy::too_many_arguments)]
            pub async fn start(
                _runtime_dir: &Path,
                _auth: CloudAuthConfig,
                _hub: Arc<PtyHub>,
                _session_id: String,
                _agent_kind: String,
                _project_name: String,
                _git_branch: Option<String>,
                _mode: SessionMode,
            ) -> anyhow::Result<Self> {
                anyhow::bail!(
                    "E2EE relay support is disabled (built without the `relay` feature)"
                )
            }

            pub async fn shutdown(self) {}
        }

        pub fn spawn_mcp_session_registration(
            _runtime_dir: PathBuf,
            _session_id: String,
            _agent_id: String,
            _workspace: PathBuf,
        ) {
        }
    }

    pub mod device {
        use std::path::Path;

        pub struct TrustedPeerStub {
            pub is_root: bool,
            pub revoked: bool,
        }

        pub struct LocalDeviceStoreStub {
            pub trusted_peers: Vec<TrustedPeerStub>,
        }

        pub fn load_local_device_store(_runtime_dir: &Path) -> Option<LocalDeviceStoreStub> {
            None
        }
    }
}
mod routing;
mod session_broker;
mod team;
mod telemetry;
mod vm;

use aos_core::{A2ATaskState, AgentIdentity, IpcBus, IsolationTier};
use aos_mcp_gateway::AegisRuntimeKernel;
use aos_memory::{MemoryScope, MemoryScopes, RemoteProfile, RemoteTokenClaims};
use aos_memory_gateway::{
    serve as serve_memory_gateway, serve_tls as serve_memory_gateway_tls, tls_acceptor, verify_token,
    GatewayConfig,
};
use aos_memory_server::{run_server, ServerConfig};
use aos_ipc::AegisIpcBus;
use aos_memory_store::SqliteMemoryStore;
use chrono::Utc;
use clap::{Parser, Subcommand};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

use cli_args::*;
use memory_cli::*;
use mission_control::*;

pub(crate) struct DoctorInvocationOptions {
    pub(crate) runtime_dir: PathBuf,
    pub(crate) json: bool,
}

tokio::task_local! {
    pub(crate) static DOCTOR_OPTIONS: DoctorInvocationOptions;
}

fn parse_adapter_input(input: Option<String>) -> anyhow::Result<Value> {
    match input {
        Some(raw) if !raw.trim().is_empty() => Ok(serde_json::from_str(&raw)?),
        _ => Ok(json!({})),
    }
}

fn default_runtime_dir() -> PathBuf {
    if let Some(path) = std::env::var_os("AOS_RUNTIME_DIR") {
        return PathBuf::from(path);
    }
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .map(|home| home.join(".aegis"))
        .unwrap_or_else(|| PathBuf::from("/tmp/aegis-os-runtime"))
}

fn is_legacy_volatile_tmp_runtime(raw: &Path) -> bool {
    raw == Path::new("/tmp/aegis-os-runtime") || raw == Path::new("/private/tmp/aegis-os-runtime")
}

/// Best-effort recursive copy that preserves symlinks (as symlinks, never following cycles)
/// without overwriting already-present destination entries.
fn copy_dir_missing_preserving_symlinks(src: &Path, dst: &Path) -> std::io::Result<()> {
    let meta = std::fs::symlink_metadata(src)?;
    let ft = meta.file_type();
    if ft.is_symlink() {
        if std::fs::symlink_metadata(dst).is_ok() {
            return Ok(());
        }
        if let Some(parent) = dst.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let target = std::fs::read_link(src)?;
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&target, dst)?;
        }
        #[cfg(not(unix))]
        {
            let _ = target;
        }
        return Ok(());
    }
    if ft.is_dir() {
        std::fs::create_dir_all(dst)?;
        for entry in std::fs::read_dir(src)? {
            let entry = entry?;
            let dst_child = dst.join(entry.file_name());
            let _ = copy_dir_missing_preserving_symlinks(&entry.path(), &dst_child);
        }
        return Ok(());
    }
    if ft.is_file() {
        if std::fs::symlink_metadata(dst).is_ok() {
            return Ok(());
        }
        if let Some(parent) = dst.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::copy(src, dst)?;
        let _ = std::fs::set_permissions(dst, meta.permissions());
    }
    Ok(())
}

/// Opportunistically rescues legacy volatile shadows/CAS/session bindings from `/tmp/aegis-os-runtime`
/// into `target_root` (e.g. `~/.aegis`) without ever writing to `stdout` (which breaks JSON stdio
/// hooks and MCP transports).
fn rescue_legacy_tmp_runtime(
    legacy_root: &Path,
    target_root: &Path,
    vault_mode_override: Option<aos_vfs::vault::VaultMode>,
) {
    if !legacy_root.is_dir() || legacy_root == target_root {
        return;
    }

    let legacy_bindings = legacy_root.join("session_bindings.json");
    let target_bindings = target_root.join("session_bindings.json");
    if legacy_bindings.is_file() && !target_bindings.exists() {
        if let Some(parent) = target_bindings.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::copy(&legacy_bindings, &target_bindings);
    }

    let legacy_orgs = legacy_root.join("orgs");
    let Ok(org_entries) = std::fs::read_dir(&legacy_orgs) else {
        return;
    };
    for org_entry in org_entries.flatten() {
        let org_path = org_entry.path();
        if !org_path.is_dir() {
            continue;
        }
        let org_id = org_entry.file_name().to_string_lossy().to_string();
        if org_id.starts_with('.') || org_id.is_empty() {
            continue;
        }
        let has_agents = org_path.join("agents").is_dir();
        let has_cas = org_path.join("cas").is_dir();
        let has_kv = org_path.join("kv.json").is_file();
        if !has_agents && !has_cas && !has_kv {
            continue;
        }

        let mut mgr = aos_vfs::vault::OrgVaultManager::new(target_root);
        if let Some(mode) = vault_mode_override {
            mgr = mgr.with_mode(mode);
        }
        let target_org = match mgr.ensure_org_unlocked(&org_id) {
            Ok(st) => st.mount_dir,
            Err(_) => target_root.join("orgs").join(&org_id),
        };

        if has_agents {
            if let Ok(agent_entries) = std::fs::read_dir(org_path.join("agents")) {
                for agent_entry in agent_entries.flatten() {
                    let agent_src = agent_entry.path();
                    if !agent_src.is_dir() {
                        continue;
                    }
                    let agent_id = agent_entry.file_name();
                    if agent_id.to_string_lossy().starts_with('.') {
                        continue;
                    }
                    let agent_dst = target_org.join("agents").join(&agent_id);
                    if !agent_dst.join("cow_workspace/.initialized").exists() {
                        let _ = copy_dir_missing_preserving_symlinks(&agent_src, &agent_dst);
                    }
                }
            }
        }

        if has_cas {
            let _ = copy_dir_missing_preserving_symlinks(
                &org_path.join("cas"),
                &target_org.join("cas"),
            );
        }

        if has_kv {
            let dst_kv = target_org.join("kv.json");
            if !dst_kv.exists() {
                if let Some(parent) = dst_kv.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                let _ = std::fs::copy(org_path.join("kv.json"), dst_kv);
            }
        }
    }
}

pub(crate) fn normalize_runtime_dir_with(
    raw: PathBuf,
    home: Option<&Path>,
    explicit_env_runtime: Option<&std::ffi::OsStr>,
    allow_volatile_tmp: bool,
    vault_mode_override: Option<aos_vfs::vault::VaultMode>,
) -> PathBuf {
    if !is_legacy_volatile_tmp_runtime(&raw) || explicit_env_runtime.is_some() || allow_volatile_tmp {
        return raw;
    }
    let Some(h) = home.filter(|p| !p.as_os_str().is_empty()) else {
        return raw;
    };
    let target = h.join(".aegis");
    rescue_legacy_tmp_runtime(&raw, &target, vault_mode_override);
    target
}

fn normalize_runtime_dir(raw: PathBuf) -> PathBuf {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let explicit_env = std::env::var_os("AOS_RUNTIME_DIR");
    let allow_volatile = std::env::var_os("AOS_ALLOW_VOLATILE_TMP_RUNTIME")
        .map(|v| {
            let s = v.to_string_lossy();
            let t = s.trim();
            !t.is_empty() && t != "0" && !t.eq_ignore_ascii_case("false")
        })
        .unwrap_or(false);
    normalize_runtime_dir_with(raw, home.as_deref(), explicit_env.as_deref(), allow_volatile, None)
}

fn resolve_target_home_and_runtime(
    home_dir: Option<PathBuf>,
    cli_runtime_dir: &Path,
) -> (bool, PathBuf, PathBuf) {
    let custom_home = home_dir.is_some();
    let target_home = home_dir.unwrap_or_else(|| {
        std::env::var("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("."))
    });
    let effective_runtime_dir = if custom_home
        && std::env::var_os("AOS_RUNTIME_DIR").is_none()
        && cli_runtime_dir == default_runtime_dir()
    {
        target_home.join(".aegis")
    } else {
        cli_runtime_dir.to_path_buf()
    };
    (custom_home, target_home, effective_runtime_dir)
}
/// Automatically resolves `(org_id, agent_id, role)` when `--org auto` or `--agent auto` is used.
/// - `org_id` resolves via `AOS_ORG`/`AOS_ORG_ID`, Cloud workspace binding, `~/.aegis/config.toml`,
///   Cloud auth fallback, trusted `.aegis/project.toml`, or `personal`.
/// - `agent_id` defaults to session-bound ID or `<client>-agent` / `claude-code` / `codex-cli`.
pub(crate) fn resolve_identity_with_org_info(
    raw_org: &str,
    raw_agent: &str,
    client: &str,
    raw_role: &str,
    canonical_workspace: &Path,
    runtime_dir: &Path,
) -> (AgentIdentity, Option<aos_core::session::ResolvedOrgInfo>) {
    let (org_id, org_info) = if raw_org == "auto" || raw_org.is_empty() {
        let info = aos_core::session::resolve_auto_org_detailed(runtime_dir, canonical_workspace);
        (info.org_id.clone(), Some(info))
    } else {
        (raw_org.to_string(), None)
    };

    let agent_id = if raw_agent == "auto" || raw_agent.is_empty() {
        if let Ok(env_agent) = std::env::var("AOS_AGENT_ID") {
            if !env_agent.trim().is_empty() {
                env_agent.trim().to_string()
            } else {
                aos_core::session::resolve_session_agent_id_for_workspace(
                    runtime_dir,
                    client,
                    canonical_workspace,
                )
                .unwrap_or_else(
                    || match client {
                        "agy" => "agy-agent".to_string(),
                        "claude" => "claude-code".to_string(),
                        "codex" => "codex-cli".to_string(),
                        other => format!("{}-agent", other),
                    },
                )
            }
        } else {
            aos_core::session::resolve_session_agent_id_for_workspace(
                runtime_dir,
                client,
                canonical_workspace,
            )
            .unwrap_or_else(|| {
                match client {
                    "agy" => "agy-agent".to_string(),
                    "claude" => "claude-code".to_string(),
                    "codex" => "codex-cli".to_string(),
                    other => format!("{}-agent", other),
                }
            })
        }
    } else {
        raw_agent.to_string()
    };

    let role = if raw_role == "Autonomous Coding Agent" {
        match client {
            "agy" => "Antigravity (AGY) Lead Agent".to_string(),
            "claude" => "Claude Code Specialist Agent".to_string(),
            "codex" => "OpenAI Codex Engineering Agent".to_string(),
            _ => raw_role.to_string(),
        }
    } else {
        raw_role.to_string()
    };

    (AgentIdentity::new(org_id, agent_id, role), org_info)
}

#[allow(dead_code)]
pub(crate) fn resolve_identity(
    raw_org: &str,
    raw_agent: &str,
    client: &str,
    raw_role: &str,
    canonical_workspace: &Path,
    runtime_dir: &Path,
) -> AgentIdentity {
    resolve_identity_with_org_info(
        raw_org,
        raw_agent,
        client,
        raw_role,
        canonical_workspace,
        runtime_dir,
    )
    .0
}

fn a2a_state_label(value: A2ATaskState) -> &'static str {
    match value {
        A2ATaskState::Submitted => "submitted",
        A2ATaskState::Working => "working",
        A2ATaskState::InputRequired => "input-required",
        A2ATaskState::Completed => "completed",
        A2ATaskState::Failed => "failed",
        A2ATaskState::Canceled => "canceled",
        A2ATaskState::Rejected => "rejected",
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut cli = Cli::parse();
    // The in-sandbox shim must not resolve identities or touch runtime state; it only relays a port
    // and runs the user's command, then exits with that command's status.
    if let Commands::EgressShim {
        listen,
        unix,
        preview,
        host_port,
        cmd,
    } = &cli.command
    {
        let mut parsed_previews = Vec::with_capacity(preview.len());
        for spec in preview {
            let Some((port_str, sock_str)) = spec.split_once(':') else {
                anyhow::bail!("egress-shim: invalid --preview specifier '{spec}' (expected <port>:<sock>)");
            };
            let port: u16 = port_str
                .parse()
                .map_err(|e| anyhow::anyhow!("egress-shim: invalid preview port '{port_str}': {e}"))?;
            parsed_previews.push((port, PathBuf::from(sock_str)));
        }
        let mut parsed_host_ports = Vec::with_capacity(host_port.len());
        for spec in host_port {
            let Some((port_str, sock_str)) = spec.split_once(':') else {
                anyhow::bail!("egress-shim: invalid --host-port specifier '{spec}' (expected <port>:<sock>)");
            };
            let port: u16 = port_str
                .parse()
                .map_err(|e| anyhow::anyhow!("egress-shim: invalid host port '{port_str}': {e}"))?;
            parsed_host_ports.push((port, PathBuf::from(sock_str)));
        }
        let code = aos_sandbox::bridge::run_shim_with_bridges(
            listen.as_deref(),
            unix.as_deref(),
            &parsed_previews,
            &parsed_host_ports,
            cmd,
        )
        .await?;
        std::process::exit(code);
    }
    if let Commands::McpBridge = &cli.command {
        session_broker::serve_mcp_stdio().await?;
        std::process::exit(0);
    }
    if let Commands::McpStdio = &cli.command {
        if session_broker::has_broker_credentials() {
            session_broker::serve_mcp_stdio().await?;
            std::process::exit(0);
        }
    }
    cli.runtime_dir = normalize_runtime_dir(cli.runtime_dir);
    if cli.workspace == Path::new(".") {
        if let Ok(env_ws) = std::env::var("AOS_WORKSPACE") {
            if !env_ws.trim().is_empty() {
                cli.workspace = PathBuf::from(env_ws.trim());
            }
        }
    }
    let workspace = std::fs::canonicalize(&cli.workspace).unwrap_or_else(|_| cli.workspace.clone());
    let (identity, org_info) = resolve_identity_with_org_info(
        &cli.org,
        &cli.agent,
        &cli.client,
        &cli.role,
        &workspace,
        &cli.runtime_dir,
    );
    let suppress_org_hint = matches!(
        cli.command,
        Commands::McpStdio
            | Commands::McpBridge
            | Commands::AgyHook { .. }
            | Commands::EgressShim { .. }
            | Commands::Config { .. }
            | Commands::Mcp {
                action: mcp_guard::McpAction::Proxy { .. }
            }
            | Commands::Memory {
                action: MemoryAction::Mcp { .. }
            }
    );
    if !suppress_org_hint {
        if let Some(ref info) = org_info {
            if let Some(ref untrusted_path) = info.untrusted_project_toml {
                eprintln!(
                    "aegis-os: ignoring untrusted {} (set `trust_project_org = true` in {} or `AOS_TRUST_PROJECT_ORG=1` to use repo org_id)",
                    untrusted_path.display(),
                    info.host_config_path.display()
                );
            }
        }
    }
    let runtime_dir = cli.runtime_dir.clone();

    match cli.command {
        Commands::Status {
            session_id,
            session,
            json,
        } => {
            let session = session.or(session_id);
            launcher::status(&runtime_dir, session.as_deref(), json)?;
        }

        Commands::Last => {
            launcher::last(&runtime_dir)?;
        }

        Commands::Diff {
            session_id,
            session,
            render,
            names_only,
            json,
        } => {
            let session = session.or(session_id);
            let show_unified = render || !names_only;
            launcher::diff(&runtime_dir, session.as_deref(), show_unified, json).await?;
        }

        Commands::Verify {
            session_id,
            session,
            cmd,
        } => {
            let session = session.or(session_id);
            launcher::verify(&runtime_dir, session.as_deref(), cmd.as_deref()).await?;
        }

        Commands::Publish { session, paths } => {
            launcher::publish(&runtime_dir, session.as_deref(), paths).await?;
        }

        Commands::Artifacts { action } => match action {
            ArtifactAction::List => launcher::artifacts_list(&runtime_dir, &identity).await?,
            ArtifactAction::Fetch { uri, out } => {
                launcher::artifacts_fetch(&runtime_dir, &identity, &uri, out).await?
            }
        },

        Commands::Commit {
            session_id,
            session,
            paths,
            allow_sensitive,
            yes,
            expected_diff_hash,
            keep_shadow,
            overwrite_binaries,
        } => {
            let session = session.or(session_id);
            let filter = if paths.is_empty() { None } else { Some(paths) };
            launcher::commit_with_full_options(
                &runtime_dir,
                session.as_deref(),
                filter,
                allow_sensitive,
                yes,
                expected_diff_hash.as_deref(),
                keep_shadow,
                overwrite_binaries,
            )
            .await?;
        }

        Commands::Discard {
            session_id,
            session,
            yes,
        } => {
            let session = session.or(session_id);
            launcher::discard_with_options(&runtime_dir, session.as_deref(), yes)?;
        }

        Commands::Why {
            session_id,
            session,
        } => {
            let session = session.or(session_id);
            launcher::why(&runtime_dir, session.as_deref())?;
        }

        Commands::Agent { action } => {
            let home = std::env::var_os("HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("."));
            match action {
                AgentAction::List => launcher::agent_list(&home, &runtime_dir)?,
                AgentAction::Add { manifest } => {
                    adapter_manifest::add_manifest(&runtime_dir, &manifest)?;
                }
                AgentAction::Doctor { id } => {
                    launcher::agent_doctor(&home, &id, &runtime_dir)?;
                }
                AgentAction::Test { id } => {
                    adapter_manifest::test_agent(&runtime_dir, &home, &id).await?;
                }
            }
        }

        Commands::Adapter { action } => {
            let print = |value: Value| -> anyhow::Result<()> {
                println!("{}", serde_json::to_string_pretty(&value)?);
                Ok(())
            };
            match action {
                AdapterAction::Hello {
                    client,
                    version,
                    capabilities,
                } => {
                    let capabilities = parse_adapter_input(capabilities)?;
                    let payload = json!({
                        "client": client,
                        "version": version,
                        "capabilities": capabilities,
                    });
                    print(
                        session_broker::control_request(
                            "POST",
                            "/v1/adapter/hello",
                            Some(&payload),
                        )
                        .await?,
                    )?;
                }
                AdapterAction::Capabilities => {
                    print(
                        session_broker::control_request(
                            "GET",
                            "/v1/adapter/capabilities",
                            None,
                        )
                        .await?,
                    )?;
                }
                AdapterAction::Evaluate { tool, input } => {
                    let payload = json!({
                        "tool": tool,
                        "input": parse_adapter_input(input)?,
                    });
                    print(
                        session_broker::control_request(
                            "POST",
                            "/v1/adapter/evaluate",
                            Some(&payload),
                        )
                        .await?,
                    )?;
                }
                AdapterAction::Effect { tool, effect, input } => {
                    let payload = json!({
                        "tool": tool,
                        "effect": effect,
                        "input": parse_adapter_input(input)?,
                    });
                    print(
                        session_broker::control_request(
                            "POST",
                            "/v1/adapter/effect",
                            Some(&payload),
                        )
                        .await?,
                    )?;
                }
                AdapterAction::Heartbeat => {
                    print(
                        session_broker::control_request(
                            "POST",
                            "/v1/adapter/heartbeat",
                            Some(&json!({})),
                        )
                        .await?,
                    )?;
                }
                AdapterAction::Session => {
                    print(session_broker::control_request("GET", "/v1/session", None).await?)?;
                }
            }
        }

        Commands::Approvals { action } => match action {
            ApprovalAction::List => launcher::approvals_list(&runtime_dir)?,
            ApprovalAction::Show { id } => launcher::approval_show(&runtime_dir, &id)?,
            ApprovalAction::Approve { id } => {
                launcher::approval_decide(&runtime_dir, &id, true).await?
            }
            ApprovalAction::Deny { id } => {
                launcher::approval_decide(&runtime_dir, &id, false).await?
            }
            ApprovalAction::Serve { port, token } => {
                launcher::approvals_serve(&runtime_dir, port, token).await?
            }
        },

        Commands::Run {
            mode,
            profile,
            read_only,
            enforcement,
            unsandboxed,
            budget_usd,
            max_tokens,
            dlp_mode,
            dlp_config,
            max_loop_streak,
            registry_mode,
            registry_allow,
            allow_install_scripts,
            allow_host_ports,
            isolated,
            vcpus,
            mem_mb,
            tool_profile,
            share,
            local_only,
            detach,
            resume_session,
            exit_code_on_changes,
            internal_detached_host,
            internal_session_id,
            via,
            model,
            cmd,
        } => {
            if isolated && unsandboxed {
                anyhow::bail!(
                    "aegis-os run: --isolated and --unsandboxed (--no-enforce) are mutually exclusive"
                );
            }
            let parsed_registry_mode = aos_egress::RegistryMode::parse(&registry_mode).ok_or_else(|| {
                anyhow::anyhow!(
                    "aegis-os run: invalid --registry-mode '{}' (expected open-ro, lockfile, or off)",
                    registry_mode
                )
            })?;
            let tool_profile = if let Some(tp) = tool_profile {
                let norm = tp.trim().to_ascii_lowercase();
                if !matches!(
                    norm.as_str(),
                    "core" | "full" | "minimal" | "collab" | "standard"
                ) {
                    anyhow::bail!(
                        "aegis-os run: invalid --tool-profile '{}' (expected core, full, minimal, collab, or standard)",
                        tp
                    );
                }
                Some(norm)
            } else {
                None
            };
            let mode = if read_only {
                "observe".to_string()
            } else {
                mode
            };
            let enforcement = if isolated {
                "isolated".to_string()
            } else if unsandboxed {
                "unsandboxed".to_string()
            } else {
                enforcement
            };
            let (via, via_from_env) = match via {
                Some(v) => (Some(v), false),
                None => {
                    let env_via = std::env::var("AOS_VIA")
                        .ok()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty());
                    let from_env = env_via.is_some();
                    (env_via, from_env)
                }
            };
            let model = model.or_else(|| {
                std::env::var("AOS_MODEL")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            });
            let (run_workspace, run_identity, workspace_override, seed_from_cow_base, effective_cmd) =
                if let Some(ref sid) = resume_session {
                    let seed = launcher::resolve_resume_session(&runtime_dir, sid)?;
                    if cli.workspace != Path::new(".") {
                        let req_ws = std::fs::canonicalize(&workspace)
                            .unwrap_or_else(|_| workspace.clone());
                        let seed_ws = std::fs::canonicalize(&seed.workspace)
                            .unwrap_or_else(|_| seed.workspace.clone());
                        if req_ws != seed_ws {
                            anyhow::bail!(
                                "aegis-os run --resume: session '{}' belongs to workspace '{}', not '{}'",
                                seed.session_id,
                                seed.workspace.display(),
                                workspace.display()
                            );
                        }
                    }
                    let effective_cmd = if cmd.is_empty() {
                        let built = launcher::build_resume_command(
                            &seed.saved_command,
                            seed.conversation_id.as_deref(),
                        );
                        if built.is_empty() {
                            anyhow::bail!(
                                "aegis-os run --resume: session '{}' has no recorded command; pass one after `--` (e.g. `aegis-os run --resume {} -- claude`)",
                                seed.session_id,
                                seed.session_id
                            );
                        }
                        built
                    } else {
                        cmd.clone()
                    };
                    let (re_identity, re_org_info) = resolve_identity_with_org_info(
                        &cli.org,
                        &cli.agent,
                        &cli.client,
                        &cli.role,
                        &seed.workspace,
                        &runtime_dir,
                    );
                    if let Some(ref info) = re_org_info {
                        if let Some(ref untrusted_path) = info.untrusted_project_toml {
                            eprintln!(
                                "aegis-os: ignoring untrusted {} (set `trust_project_org = true` in {} or `AOS_TRUST_PROJECT_ORG=1` to use repo org_id)",
                                untrusted_path.display(),
                                info.host_config_path.display()
                            );
                        }
                    }
                    if !internal_detached_host {
                        eprintln!(
                            "Aegis · resuming CoW shadow from {} ({})",
                            seed.session_id,
                            seed.workspace.display()
                        );
                    }
                    (
                        seed.workspace.clone(),
                        re_identity,
                        Some(seed.workspace),
                        Some(seed.cow_base_dir),
                        effective_cmd,
                    )
                } else {
                    let (rw, ri, wo) = match launcher::resolve_interactive_run_workspace(
                        &workspace,
                        &runtime_dir,
                        &enforcement,
                        detach,
                        internal_detached_host,
                        &cmd,
                    )? {
                        launcher::InteractiveWorkspaceChoice::Cancelled => {
                            std::process::exit(130);
                        }
                        launcher::InteractiveWorkspaceChoice::UseCurrent(_) => {
                            (workspace.clone(), identity.clone(), None)
                        }
                        launcher::InteractiveWorkspaceChoice::Selected(selected) => {
                            let (re_identity, re_org_info) = resolve_identity_with_org_info(
                                &cli.org,
                                &cli.agent,
                                &cli.client,
                                &cli.role,
                                &selected,
                                &runtime_dir,
                            );
                            if let Some(ref info) = re_org_info {
                                if let Some(ref untrusted_path) = info.untrusted_project_toml {
                                    eprintln!(
                                        "aegis-os: ignoring untrusted {} (set `trust_project_org = true` in {} or `AOS_TRUST_PROJECT_ORG=1` to use repo org_id)",
                                        untrusted_path.display(),
                                        info.host_config_path.display()
                                    );
                                }
                            }
                            (selected.clone(), re_identity, Some(selected))
                        }
                    };
                    let auto_seed = launcher::extract_native_conversation_id(&cmd).and_then(
                        |conv_id| {
                            launcher::find_auto_resume_session_by_conversation(
                                &runtime_dir,
                                &rw,
                                &conv_id,
                            )
                            .map(|seed| (conv_id, seed))
                        },
                    );
                    let seed_cow = auto_seed.map(|(conv_id, seed)| {
                        if !internal_detached_host {
                            eprintln!(
                                "Aegis · auto-resuming CoW shadow from {} (matched conversation {})",
                                seed.session_id, conv_id
                            );
                        }
                        seed.cow_base_dir
                    });
                    (rw, ri, wo, seed_cow, cmd.clone())
                };
            let mut merged_allow_host_ports = allow_host_ports;
            if let Ok(raw) = std::env::var("AOS_ALLOW_HOST_PORTS") {
                for part in raw.split(',') {
                    let trimmed = part.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let port: u16 = trimmed.parse().map_err(|e| {
                        anyhow::anyhow!(
                            "aegis-os run: invalid port '{trimmed}' in AOS_ALLOW_HOST_PORTS: {e}"
                        )
                    })?;
                    merged_allow_host_ports.push(port);
                }
            }
            let validated_allow_host_ports =
                launcher::validate_allow_host_ports(&merged_allow_host_ports, &[])?;
            let egress_opts = launcher::RunEgressOptions {
                dlp_mode,
                dlp_config,
                budget_usd,
                max_tokens,
                max_loop_streak,
                registry_mode: parsed_registry_mode,
                registry_allow,
                allow_install_scripts,
                allow_host_ports: validated_allow_host_ports,
                seed_from_cow_base,
                isolated: isolated || enforcement.eq_ignore_ascii_case("isolated"),
                vcpus,
                mem_mb,
                tool_profile,
                share,
                local_only,
                detach,
                exit_code_on_changes,
                internal_detached_host,
                internal_session_id,
                via,
                via_from_env,
                model,
                workspace_override,
            };
            let code = launcher::run_with_options(
                &run_workspace,
                &run_identity,
                &runtime_dir,
                &mode,
                &profile,
                &enforcement,
                &effective_cmd,
                &egress_opts,
            )
            .await?;
            std::process::exit(code);
        }

        Commands::Install {
            home_dir,
            dry_run,
            enforce: _,
            no_shim,
            quiet,
            all_clients,
            client,
        } => {
            let target_home = home_dir.unwrap_or_else(|| {
                std::env::var("HOME")
                    .map(PathBuf::from)
                    .unwrap_or_else(|_| PathBuf::from("."))
            });
            let selection = if all_clients {
                installer::ClientInstallSelection::All
            } else if !client.is_empty() {
                let parsed = installer::parse_install_clients(&client)?;
                installer::ClientInstallSelection::Only(parsed)
            } else {
                installer::ClientInstallSelection::Detected
            };
            installer::install_global_clients_with_selection(
                &target_home,
                &cli.runtime_dir,
                dry_run,
                quiet,
                selection,
            )
            .await?;
            if !no_shim {
                installer::install_enforced_shims_with_options(&target_home, dry_run, None, quiet)?;
            }
            if !dry_run {
                telemetry::emit_telemetry_ping(&cli.runtime_dir, "install", "installer", "local_cow")
                    .await;
            }
        }

        Commands::Uninstall {
            shim_only,
            purge,
            workspace_clean,
            dry_run,
            yes,
            home_dir,
        } => {
            let (custom_home, target_home, effective_runtime_dir) =
                resolve_target_home_and_runtime(home_dir, &cli.runtime_dir);
            installer::run_uninstall(installer::UninstallOptions {
                home_dir: &target_home,
                runtime_dir: &effective_runtime_dir,
                workspace: &workspace,
                shim_only,
                purge,
                workspace_clean,
                dry_run,
                yes,
                purge_host_credentials: !custom_home,
            })
            .await?;
        }

        Commands::Doctor { home_dir, json } => {
            let (_custom_home, target_home, effective_runtime_dir) =
                resolve_target_home_and_runtime(home_dir, &cli.runtime_dir);
            DOCTOR_OPTIONS
                .scope(
                    DoctorInvocationOptions {
                        runtime_dir: effective_runtime_dir,
                        json,
                    },
                    installer::run_doctor(&target_home),
                )
                .await?;
        }

        Commands::Config { action } => match action {
            ConfigAction::Show { json } => {
                render_config_show(
                    &identity,
                    &cli.org,
                    &cli.client,
                    &workspace,
                    &runtime_dir,
                    org_info.as_ref(),
                    json,
                )?;
            }
        },

        Commands::Upgrade {
            check,
            method,
            tag,
            source_dir,
            offline,
            refresh_only,
            no_refresh,
            dry_run,
            verbose,
            home_dir,
        } => {
            let (_custom_home, target_home, effective_runtime_dir) =
                resolve_target_home_and_runtime(home_dir, &cli.runtime_dir);
            installer::run_upgrade(installer::UpgradeOptions {
                home_dir: &target_home,
                runtime_dir: &effective_runtime_dir,
                workspace: &workspace,
                check,
                method: &method,
                tag: tag.as_deref(),
                source_dir: source_dir.as_deref(),
                offline,
                refresh_only,
                no_refresh,
                dry_run,
                verbose,
            })
            .await?;
        }

        Commands::Console {
            port,
            tab,
            no_browser,
            allow_local_http,
        } => {
            mcp_guard::run_local_console(
                &cli.runtime_dir,
                &workspace,
                &identity,
                port,
                &tab,
                no_browser,
                allow_local_http,
            )
            .await?;
        }

        Commands::Approve {
            escalation_id,
            grant_lease,
            ttl_secs,
            deny,
            list,
            code,
            web,
        } => {
            handle_approve_command(
                escalation_id,
                grant_lease,
                ttl_secs,
                deny,
                list,
                code,
                web,
                &identity,
                &workspace,
                &cli.runtime_dir,
            )
            .await?;
        }

        Commands::Insights { days, json } => {
            telemetry::render_insights(&cli.runtime_dir, days, json)?;
        }

        Commands::Feedback {
            days,
            dry_run: _,
            send,
            endpoint,
        } => {
            telemetry::run_feedback_command(&cli.runtime_dir, days, send, endpoint.as_deref())
                .await?;
        }

        Commands::Disk { top, json } => {
            disk::render_disk_report(&cli.runtime_dir, top, json).await?;
        }

        Commands::Gc {
            older_than_days,
            include_shadows,
            force_dirty,
            dry_run,
            yes,
            compact_vaults,
            keep_last,
            max_gb,
            compact_only,
            json,
        } => {
            let apply = yes && !dry_run;
            disk::render_gc_command(disk::GcOptions {
                runtime_dir: cli.runtime_dir.clone(),
                older_than_days,
                include_shadows,
                force_dirty,
                compact_vaults,
                keep_last,
                max_gb,
                compact_only,
                apply,
                json,
            })
            .await?;
        }

        Commands::Stats {
            endpoint,
            admin_secret,
            repo,
            fleet,
            json,
        } => {
            telemetry::render_growth_analytics(
                &cli.runtime_dir,
                endpoint.as_deref(),
                admin_secret.as_deref(),
                &repo,
                fleet,
                json,
            )
            .await?;
        }

        Commands::AuditMe {
            home_dir,
            share,
            json,
        } => {
            let target_home = home_dir.unwrap_or_else(|| {
                std::env::var("HOME")
                    .map(PathBuf::from)
                    .unwrap_or_else(|_| PathBuf::from("."))
            });
            telemetry::render_audit_me_report(
                &target_home,
                &workspace,
                &cli.runtime_dir,
                share,
                json,
            )
            .await?;
        }

        Commands::Init { strict_cow } => {
            installer::setup_agy_workspace(
                &workspace,
                &identity.org_id,
                &identity.agent_id,
                &identity.role,
                &cli.runtime_dir,
                strict_cow,
            )
            .await?;
        }

        Commands::McpStdio => {
            let auto_org = cli.org == "auto" || cli.org.is_empty();
            let auto_agent_client = if cli.agent == "auto"
                || cli.agent.is_empty()
                || cli.agent == "agy-agent"
                || cli.agent == "claude-code"
                || cli.agent == "codex-cli"
            {
                Some(cli.client.clone())
            } else {
                None
            };
            cloud::serve_unified_stdio(
                cli.runtime_dir,
                workspace,
                identity,
                auto_org,
                auto_agent_client,
            )
            .await?;
        }

        Commands::Devices { action } => {
            #[cfg(feature = "relay")]
            relay::handle_devices_command(action, &cli.runtime_dir, &identity).await?;
            #[cfg(not(feature = "relay"))]
            {
                let _ = action;
                anyhow::bail!(
                    "E2EE relay support is disabled (built without the `relay` feature)"
                );
            }
        }

        Commands::Sessions {
            json,
            sort,
            project,
            here,
            status,
            dirty,
            limit,
            all,
            local_only,
            action,
        } => match action {
            Some(SessionsAction::Show { session_id, json }) => {
                launcher::status(&runtime_dir, Some(&session_id), json)?;
            }
            Some(SessionsAction::Compact {
                sessions,
                all_clean,
                project: compact_project,
                here: compact_here,
                older_than_days,
                force,
                dry_run,
                yes,
                json,
            }) => {
                let ws_filter = if let Some(p) = compact_project {
                    Some(p)
                } else if compact_here {
                    Some(workspace.clone())
                } else {
                    None
                };
                launcher::cmd_sessions_compact(
                    &runtime_dir,
                    sessions,
                    all_clean,
                    ws_filter.as_deref(),
                    older_than_days,
                    force,
                    yes && !dry_run,
                    json,
                )?;
            }
            Some(SessionsAction::Rm {
                sessions,
                force,
                dry_run,
                yes,
                json,
            }) => {
                launcher::cmd_sessions_rm(&runtime_dir, sessions, force, yes && !dry_run, json)?;
            }
            None => {
                #[cfg(feature = "relay")]
                {
                    let ws_filter = if let Some(p) = project {
                        Some(p)
                    } else if here {
                        Some(workspace.clone())
                    } else {
                        None
                    };
                    relay::client::cmd_sessions(
                        &cli.runtime_dir,
                        relay::client::SessionListOptions {
                            as_json: json,
                            sort,
                            workspace: ws_filter,
                            status,
                            dirty_only: dirty,
                            limit: if all { None } else { Some(limit) },
                            local_only,
                        },
                    )
                    .await?;
                }
                #[cfg(not(feature = "relay"))]
                {
                    let _ = (json, sort, project, here, status, dirty, limit, all, local_only);
                    anyhow::bail!(
                        "E2EE relay session listing is disabled (built without the `relay` feature); pass `sessions show`, `sessions compact`, or `sessions rm`"
                    );
                }
            }
        },

        Commands::Attach {
            session_id,
            observe,
        } => {
            #[cfg(feature = "relay")]
            relay::client::cmd_attach(&cli.runtime_dir, &session_id, observe).await?;
            #[cfg(not(feature = "relay"))]
            {
                let _ = (session_id, observe);
                anyhow::bail!(
                    "E2EE relay support is disabled (built without the `relay` feature)"
                );
            }
        }

        Commands::Handoff { action } => {
            #[cfg(feature = "relay")]
            relay::handle_handoff_command(action, &cli.runtime_dir, &workspace, &identity).await?;
            #[cfg(not(feature = "relay"))]
            {
                let _ = action;
                anyhow::bail!(
                    "E2EE relay handoff support is disabled (built without the `relay` feature)"
                );
            }
        }

        Commands::Cloud { action } => {
            cloud::handle_cloud_command(action, &identity, &workspace, &cli.runtime_dir).await?;
        }

        Commands::Team { action } => {
            team::handle_team_command(action, &workspace, &cli.runtime_dir).await?;
        }

        Commands::Collab { action } => {
            collab::handle_collab_command(action, &identity, &workspace, &cli.runtime_dir).await?;
        }

        Commands::Explore { action } => {
            explore::handle_explore_command(action, &identity, &workspace, &cli.runtime_dir)
                .await?;
        }

        Commands::Vm { action } => {
            vm::handle_vm_command(action, &cli.runtime_dir).await?;
        }

        Commands::Mcp { action } => {
            mcp_guard::handle_mcp_command(action, &identity, &workspace, &cli.runtime_dir)
                .await?;
        }

        Commands::AgyHook { ref event, strict_cow } => {
            hooks::handle_agy_hook(event, strict_cow, &cli, &workspace).await?;
        }

        Commands::Workspace { action } => {
            let kernel = AegisRuntimeKernel::new(&cli.runtime_dir).await?;
            kernel
                .ensure_agent_environment(
                    identity.clone(),
                    &workspace,
                    IsolationTier::NativeOsSandbox,
                    vec!["*".to_string()],
                )
                .await?;

            match action {
                WorkspaceAction::Status => {
                    let res = kernel.call_tool(&identity, "workspace_status", json!({})).await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                WorkspaceAction::Diff { snapshot } => {
                    let res = kernel
                        .call_tool(
                            &identity,
                            "workspace_checkpoint",
                            json!({ "action": "diff", "snapshot_id": snapshot }),
                        )
                        .await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                WorkspaceAction::Snapshot { label } => {
                    let res = kernel
                        .call_tool(
                            &identity,
                            "workspace_checkpoint",
                            json!({ "action": "snapshot", "label": label }),
                        )
                        .await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                WorkspaceAction::Rollback { snapshot_id } => {
                    let res = kernel
                        .call_tool(
                            &identity,
                            "workspace_checkpoint",
                            json!({ "action": "rollback", "snapshot_id": snapshot_id }),
                        )
                        .await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                WorkspaceAction::Profile { profile } => {
                    let cfg = workspace.join(".aegis/workspace.json");
                    if let Some(name) = profile {
                        let parsed = aos_core::DomainProfile::for_name(&name)
                            .ok_or_else(|| anyhow::anyhow!("unknown profile '{name}'"))?;
                        let mut value: Value = std::fs::read_to_string(&cfg)
                            .ok()
                            .and_then(|raw| serde_json::from_str(&raw).ok())
                            .unwrap_or_else(|| json!({}));
                        if !value.is_object() {
                            value = json!({});
                        }
                        value["profile"] = json!(parsed.domain.as_str());
                        if let Some(parent) = cfg.parent() {
                            std::fs::create_dir_all(parent)?;
                        }
                        std::fs::write(&cfg, serde_json::to_vec_pretty(&value)?)?;
                        println!("workspace profile: {} ({})", parsed.domain.as_str(), cfg.display());
                    } else {
                        let current = std::fs::read_to_string(&cfg)
                            .ok()
                            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
                            .and_then(|value| value.get("profile").and_then(|v| v.as_str()).map(str::to_string))
                            .unwrap_or_else(|| "auto".to_string());
                        println!("workspace profile: {current}");
                    }
                }
                WorkspaceAction::Commit => {
                    let res = kernel.call_tool(&identity, "workspace_commit", json!({})).await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
            }
        }

        Commands::Memory { action } => match action {
            MemoryAction::Import { path, tag, db } => native_memory_import(&path, &tag, db.as_deref())?,
            MemoryAction::Add {
                key,
                value,
                tags,
                sensitivity,
                description,
                db,
            } => native_memory_add(
                &key,
                &value,
                &tags,
                &sensitivity,
                description.as_deref(),
                db.as_deref(),
            )?,
            MemoryAction::Delete { key, db } => native_memory_delete(&key, db.as_deref())?,
            MemoryAction::Read { key, json, db } => native_memory_read(&key, json, db.as_deref())?,
            MemoryAction::List { tag, db } => native_memory_list(tag.as_deref(), db.as_deref())?,
            MemoryAction::Search { query, tag, db } => native_memory_search(&query, tag.as_deref(), db.as_deref())?,
            MemoryAction::Status { db } => native_memory_status(db.as_deref())?,
            MemoryAction::Mcp { store, public_key, token } => {
                run_memory_mcp(store.as_deref(), public_key.as_deref(), token)?
            }
            MemoryAction::Serve {
                listen,
                store,
                auth_db,
                secrets,
                admin_token,
                bridge_token,
                public_url,
            } => {
                let secrets = secrets.unwrap_or_else(default_secrets_dir);
                let admin_token = match admin_token {
                    Some(token) => token,
                    None => load_or_create_secret(&secrets.join("admin-token"))?,
                };
                let bridge_token = match bridge_token {
                    Some(token) => token,
                    None => load_or_create_secret(&secrets.join("bridge-token"))?,
                };
                let config = ServerConfig {
                    listen: listen.clone(),
                    store_path: memory_db_path(store.as_deref()),
                    auth_db_path: auth_db.unwrap_or_else(default_auth_db_path),
                    secrets_dir: secrets,
                    admin_token,
                    bridge_token,
                    public_url: public_url.unwrap_or_else(|| format!("http://{listen}")),
                };
                run_server(config).await?;
            }
            MemoryAction::Setup {
                client,
                vault,
                tag,
                config,
                listen,
                no_server,
            } => memory_setup(&client, vault.as_deref(), &tag, config.as_deref(), listen.as_deref(), no_server)?,
            MemoryAction::Pending { url, admin_token } => memory_pending(&url, admin_token.as_deref())?,
            MemoryAction::Approve { id, url, admin_token } => memory_approve(&id, &url, admin_token.as_deref())?,
            MemoryAction::Deny { id, url, admin_token } => memory_deny(&id, &url, admin_token.as_deref())?,
            MemoryAction::Connect { client, scope, config, listen, no_server } => {
                memory_connect(&client, &scope, config.as_deref(), listen.as_deref(), no_server)?
            }
            MemoryAction::Disconnect { client, config } => memory_disconnect(&client, config.as_deref())?,
            MemoryAction::Sessions { url, admin_token, task_id } => memory_sessions(&url, admin_token.as_deref(), task_id.as_deref())?,
            MemoryAction::Revoke { id, url, admin_token } => memory_revoke(&id, &url, admin_token.as_deref(), &cli.runtime_dir).await?,
            MemoryAction::Audit { url, admin_token, limit } => memory_audit(&url, admin_token.as_deref(), limit)?,
            MemoryAction::Approvals { url, admin_token } => memory_pending(&url, admin_token.as_deref())?,
            MemoryAction::Stop { pid_file } => memory_stop(pid_file.as_deref())?,
            MemoryAction::Ui {
                listen,
                url,
                admin_token,
                no_open,
            } => {
                let admin_token = read_admin_token(admin_token.as_deref())?;
                memory_ui::run(memory_ui::UiConfig {
                    listen,
                    memory_url: url,
                    admin_token,
                    pid_file: default_ui_pid_file(),
                    url_file: default_ui_url_file(),
                    open_on_start: !no_open,
                })
                .await?;
            }
            MemoryAction::Staged { action } => match action {
                StagedAction::List { status, db } => native_memory_staged_list(status.as_deref(), db.as_deref())?,
                StagedAction::Approve { id, reviewed_by, db } => native_memory_staged_approve(&id, &reviewed_by, db.as_deref())?,
                StagedAction::Deny { id, reviewed_by, db } => native_memory_staged_deny(&id, &reviewed_by, db.as_deref())?,
            },
            MemoryAction::Payload { action } => match action {
                PayloadAction::List { db } => native_memory_payload_list(db.as_deref())?,
                PayloadAction::Get { id, output, db } => native_memory_payload_get(&id, output.as_deref(), db.as_deref())?,
                PayloadAction::Delete { id, db } => native_memory_payload_delete(&id, db.as_deref())?,
            },
            MemoryAction::Gateway {
                listen,
                guard_url,
                public_key,
                audience,
                allowed_endpoints,
                max_token_ttl_secs,
                audit_log,
                tls_cert,
                tls_key,
                client_ca,
            } => {
                run_memory_gateway_command(
                    &identity,
                    &listen,
                    &guard_url,
                    &public_key,
                    audience,
                    allowed_endpoints,
                    max_token_ttl_secs,
                    audit_log,
                    tls_cert.as_deref(),
                    tls_key.as_deref(),
                    client_ca.as_deref(),
                )
                .await?;
            }
        },

        Commands::MemoryGateway {
            listen,
            guard_url,
            public_key,
            audience,
            allowed_endpoints,
            max_token_ttl_secs,
            audit_log,
            tls_cert,
            tls_key,
            client_ca,
        } => {
            run_memory_gateway_command(
                &identity,
                &listen,
                &guard_url,
                &public_key,
                audience,
                allowed_endpoints,
                max_token_ttl_secs,
                audit_log,
                tls_cert.as_deref(),
                tls_key.as_deref(),
                client_ca.as_deref(),
            )
            .await?;
        }

        Commands::Policy { action } => {
            let kernel = AegisRuntimeKernel::new(&cli.runtime_dir).await?;

            match action {
                PolicyAction::Status => {
                    let escalations = kernel.policy.list_escalations(&identity.org_id).await?;
                    let leases = kernel.policy.list_leases(&identity.org_id, None).await?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "org_id": identity.org_id,
                            "pending_escalations": escalations,
                            "active_leases": leases
                        }))?
                    );
                }
                PolicyAction::Diff {
                    escalation_id,
                    json,
                } => {
                    inspect_policy_escalation(
                        &kernel,
                        &cli.runtime_dir,
                        &identity.org_id,
                        escalation_id.as_deref(),
                        json,
                    )
                    .await?;
                }
                PolicyAction::Approve {
                    escalation_id,
                    ttl_secs,
                } => {
                    let resolved_id = match escalation_id.filter(|s| !s.trim().is_empty()) {
                        Some(id) => id,
                        None => {
                            let mut list = kernel.policy.list_escalations(&identity.org_id).await?;
                            if list.is_empty() {
                                list = kernel.policy.list_escalations("*").await?;
                            }
                            list.last()
                                .map(|e| e.escalation_id.clone())
                                .ok_or_else(|| anyhow::anyhow!("No pending escalations found"))?
                        }
                    };
                    let lease = if let Some(broker_lease) =
                        session_broker::try_approve_via_live_session_broker(
                            &cli.runtime_dir,
                            &resolved_id,
                            ttl_secs,
                        )
                        .await?
                    {
                        broker_lease
                    } else {
                        kernel
                            .policy
                            .approve_escalation(&resolved_id, ttl_secs, "cli_human_operator")
                            .await?
                    };
                    let _ = kernel
                        .recorder
                        .record(aos_core::AuditEvent {
                            event_id: format!("evt-{}", &uuid::Uuid::new_v4().to_string()[..8]),
                            timestamp_ms: chrono::Utc::now().timestamp_millis(),
                            org_id: lease.org_id.clone(),
                            agent_id: lease.agent_id.clone(),
                            action: lease.action_pattern.clone(),
                            resource: lease.resource_pattern.clone(),
                            policy_decision: format!(
                                "approved:{}:{}:cli_human_operator",
                                resolved_id, lease.lease_id
                            ),
                            snapshot_id: None,
                            details: json!({
                                "escalation_id": resolved_id,
                                "lease_id": lease.lease_id,
                                "approved_by": "cli_human_operator",
                                "ttl_secs": ttl_secs,
                            }),
                            task_id: lease.task_id.clone(),
                            prev_hash: None,
                            event_hash: None,
                        })
                        .await;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "status": "escalation_approved",
                            "escalation_id": resolved_id,
                            "lease": lease
                        }))?
                    );
                }
                PolicyAction::Watch { interval_secs } => {
                    let mut seen = std::collections::BTreeSet::new();
                    eprintln!(
                        "Watching for Aegis escalations in org '{}' (Ctrl-C to stop)...",
                        identity.org_id
                    );
                    loop {
                        let escalations = kernel
                            .policy
                            .list_escalations(&identity.org_id)
                            .await?;
                        for escalation in escalations {
                            if escalation.status != aos_core::EscalationStatus::Pending
                                || !seen.insert(escalation.escalation_id.clone())
                            {
                                continue;
                            }
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&json!({
                                    "escalation_id": escalation.escalation_id,
                                    "agent_id": escalation.agent_id,
                                    "action": escalation.action,
                                    "resource": escalation.target_resource,
                                    "reason": escalation.reason,
                                    "approve": format!("aegis-os policy approve {}", escalation.escalation_id),
                                }))?
                            );
                        }
                        tokio::select! {
                            _ = tokio::time::sleep(std::time::Duration::from_secs(interval_secs.max(1))) => {}
                            _ = tokio::signal::ctrl_c() => break,
                        }
                    }
                }
                PolicyAction::Lease {
                    action_pattern,
                    ttl_secs,
                    task_id,
                } => {
                    kernel
                        .ensure_agent_environment(
                            identity.clone(),
                            &workspace,
                            IsolationTier::NativeOsSandbox,
                            vec!["*".to_string()],
                        )
                        .await?;
                    let res = kernel
                        .call_tool(
                            &identity,
                            "policy_grant_lease",
                            json!({
                                "action_pattern": action_pattern,
                                "ttl_secs": ttl_secs,
                                "task_id": task_id
                            }),
                        )
                        .await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
            }
        }

        Commands::A2a { action } => {
            let bus = AegisIpcBus::with_state_file(Some(cli.runtime_dir.join("ipc_state.json")));
            match action {
                A2aAction::Board { all, json } => {
                    let mut tasks = bus.list_tasks(Some(&identity.org_id), None).await?;
                    let now = Utc::now().timestamp_millis();
                    if !all {
                        tasks.retain(|task| {
                            !task.state.is_terminal() || now - task.updated_at_ms < 24 * 60 * 60 * 1000
                        });
                    }
                    tasks.sort_by(|a, b| {
                        let a_blocked = a.state == A2ATaskState::InputRequired;
                        let b_blocked = b.state == A2ATaskState::InputRequired;
                        b_blocked
                            .cmp(&a_blocked)
                            .then_with(|| b.updated_at_ms.cmp(&a.updated_at_ms))
                    });
                    if json {
                        println!("{}", serde_json::to_string_pretty(&json!({ "tasks": tasks }))?);
                    } else if tasks.is_empty() {
                        println!("No A2A tasks.");
                    } else {
                        println!(
                            "{:<30} {:<14} {:<34} {:<8} {:<8} SUBJECT",
                            "TASK", "STATE", "FROM -> TO", "AGE", "FLAGS"
                        );
                        for task in tasks {
                            let age = now.saturating_sub(task.updated_at_ms) / 1000;
                            let age = if age < 60 {
                                format!("{age}s")
                            } else if age < 3600 {
                                format!("{}m", age / 60)
                            } else {
                                format!("{}h", age / 3600)
                            };
                            let mut flags = Vec::new();
                            if task.state == A2ATaskState::InputRequired {
                                flags.push("BLOCKED");
                            }
                            if task.stale {
                                flags.push("STALE");
                            }
                            println!(
                                "{:<30} {:<14} {:<34} {:<8} {:<8} {}",
                                task.id,
                                a2a_state_label(task.state),
                                format!("{} -> {}", task.from_agent, task.to_agent),
                                age,
                                flags.join(","),
                                task.subject
                            );
                        }
                    }
                }
                A2aAction::Show { id, json } => {
                    let task = bus
                        .get_task(&id)
                        .await?
                        .filter(|task| task.visible_to_org(&identity.org_id))
                        .ok_or_else(|| anyhow::anyhow!("A2A task '{id}' not found"))?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&task)?);
                    } else {
                        println!("Task      {}", task.id);
                        println!("State     {:?}", task.state);
                        println!("From      {}", task.from_agent);
                        println!("To        {}", task.to_agent);
                        println!("Context   {}", task.context_id);
                        println!("Subject   {}", task.subject);
                        if let Some(parent_id) = &task.parent_task_id {
                            println!("Parent    {}", parent_id);
                        }
                        if !task.depends_on.is_empty() {
                            println!("DependsOn {}", task.depends_on.join(", "));
                        }
                        if !task.claimed_paths.is_empty() {
                            println!("Claims    {}", task.claimed_paths.join(", "));
                        }
                        println!("Revision  {}", task.revision);
                        println!("Stale     {}", task.stale);
                        if let Some(kind) = &task.failure_kind {
                            println!("Failure   {kind}");
                        }
                        println!("History");
                        for update in &task.history {
                            let ts = chrono::DateTime::from_timestamp_millis(update.timestamp_ms)
                                .map(|dt| dt.format("%Y-%m-%d %H:%M:%S UTC").to_string())
                                .unwrap_or_else(|| format!("{}ms", update.timestamp_ms));
                            println!(
                                "  {ts}  {:<14} {}  {}",
                                a2a_state_label(update.state),
                                update.actor,
                                update.message.as_deref().unwrap_or("")
                            );
                        }
                        if !task.artifacts.is_empty() {
                            println!("Artifacts {}", task.artifacts.len());
                        }
                    }
                }
            }
        }

        Commands::Ipc { action } => {
            let kernel = AegisRuntimeKernel::new(&cli.runtime_dir).await?;
            match action {
                // Read-only IPC commands must not materialize a CoW workspace.
                IpcAction::Peers { org_only } => {
                    kernel
                        .ipc
                        .register_peer(&identity, vec!["*".to_string()])
                        .await?;
                    let peers = kernel.ipc.list_peers(&identity.org_id).await?;
                    let global_peers = if org_only {
                        Vec::new()
                    } else {
                        kernel.ipc.list_all_peers().await?
                    };
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "org_id": identity.org_id,
                            "peers": peers,
                            "global_peers": global_peers
                        }))?
                    );
                }
                IpcAction::Inbox { all } => {
                    kernel
                        .ipc
                        .register_peer(&identity, vec!["*".to_string()])
                        .await?;
                    let messages = kernel
                        .ipc
                        .recv_inbox(&identity.org_id, &identity.agent_id, !all, 20)
                        .await?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "agent_id": identity.agent_id,
                            "messages_count": messages.len(),
                            "messages": messages
                        }))?
                    );
                }
                IpcAction::Send {
                    to,
                    subject,
                    message,
                } => {
                    kernel
                        .ensure_agent_environment(
                            identity.clone(),
                            &workspace,
                            IsolationTier::NativeOsSandbox,
                            vec!["*".to_string()],
                        )
                        .await?;
                    let res = kernel
                        .call_tool(
                            &identity,
                            "ipc_send",
                            json!({
                                "to_agent": to,
                                "subject": subject,
                                "payload": { "text": message }
                            }),
                        )
                        .await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                IpcAction::Request {
                    to,
                    subject,
                    message,
                    timeout_secs,
                } => {
                    kernel
                        .ensure_agent_environment(
                            identity.clone(),
                            &workspace,
                            IsolationTier::NativeOsSandbox,
                            vec!["*".to_string()],
                        )
                        .await?;
                    let res = kernel
                        .call_tool(
                            &identity,
                            "ipc_send",
                            json!({
                                "action": "request",
                                "to_agent": to,
                                "subject": subject,
                                "payload": { "text": message },
                                "timeout_secs": timeout_secs
                            }),
                        )
                        .await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
            }
        }

        Commands::Daemon {
            listen,
            egress_listen,
            insecure_no_auth,
        } => {
            let kernel = std::sync::Arc::new(AegisRuntimeKernel::new(&cli.runtime_dir).await?);
            let egress_addr = kernel
                .egress
                .clone()
                .start_local_proxy(&egress_listen)
                .await?;
            let admin_from_env = !kernel.operator_token().is_empty();
            let auth_mode = if insecure_no_auth {
                aos_mcp_gateway::DaemonAuth::Disabled
            } else {
                aos_mcp_gateway::DaemonAuth::Required
            };
            let daemon_addr = kernel
                .clone()
                .start_http_daemon_with_auth(&listen, workspace.clone(), auth_mode)
                .await?;
            println!("=========================================================================");
            println!("  Aegis Cloud PaaS & Runtime Daemon (v{}) Started", env!("CARGO_PKG_VERSION"));
            println!("  Web Mission Control: http://{}/dashboard", daemon_addr);
            println!("  MCP Streamable HTTP: http://{}/v1/mcp (or /mcp)", daemon_addr);
            println!("  Google A2A Hub:      http://{}/v1/a2a (Card: /.well-known/agent.json)", daemon_addr);
            println!("  PaaS Workspaces API: http://{}/v1/workspaces", daemon_addr);
            println!("  Tenant API Keys:     http://{}/v1/tenants/keys", daemon_addr);
            println!("  Secret Vault API:    http://{}/v1/vault/secrets", daemon_addr);
            println!("  HITL Approvals API:  http://{}/v1/approvals/decide", daemon_addr);
            println!("  Zero-Trust Egress:   http://{}", egress_addr);
            if insecure_no_auth {
                println!("  Auth:                DISABLED (--insecure-no-auth): anything that can reach this port,");
                println!("                       including sandboxed agents, can approve escalations and act as any org.");
            } else if admin_from_env {
                println!("  Operator auth:       AOS_ADMIN_SECRET (send as `Authorization: Bearer <secret>`)");
            } else {
                println!("  Operator token:      {}", kernel.operator_token());
                println!("                       (send as `Authorization: Bearer <token>`; regenerated on every start)");
            }
            println!("=========================================================================");
            tokio::signal::ctrl_c().await?;
        }

        Commands::DesktopDaemon { listen } => {
            #[cfg(feature = "desktop-daemon")]
            {
                let home_dir = std::env::var("HOME")
                    .map(PathBuf::from)
                    .unwrap_or_else(|_| PathBuf::from("."));
                let initial_workspace =
                    (cli.workspace != Path::new(".")).then_some(workspace.as_path());
                desktop_daemon::run_desktop_daemon(
                    &listen,
                    &cli.runtime_dir,
                    &home_dir,
                    initial_workspace,
                )
                .await?;
            }
            #[cfg(not(feature = "desktop-daemon"))]
            {
                let _ = listen;
                anyhow::bail!(
                    "desktop-daemon support is disabled (built without the `desktop-daemon` feature)"
                );
            }
        }

        Commands::Top => {
            let kernel = AegisRuntimeKernel::new(&cli.runtime_dir).await?;
            render_mission_control_top(&kernel, &identity.org_id, &workspace, &cli.runtime_dir).await?;
        }

        Commands::Bench { report_out } => {
            #[cfg(feature = "bench")]
            aos_bench::run_full_benchmark_suite(Some(report_out)).await?;
            #[cfg(not(feature = "bench"))]
            {
                let _ = report_out;
                anyhow::bail!(
                    "benchmark suite is disabled (built without the `bench` feature)"
                );
            }
        }

        Commands::Vault { action } => match action {
            VaultAction::Status { json: as_json } => {
                let mgr = aos_vfs::vault::OrgVaultManager::new(&runtime_dir);
                let current = mgr.status_org(&identity.org_id)?;
                let orgs = mgr.list_org_statuses()?;
                let orphaned = if current.mounted || !current.encrypted {
                    let kernel = AegisRuntimeKernel::new(&runtime_dir).await?;
                    kernel.detect_orphaned_shadows(&identity, &workspace).await
                } else {
                    Vec::new()
                };
                if as_json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "runtime_dir": runtime_dir,
                            "org": current,
                            "all_orgs": orgs,
                            "recoverable_orphaned_shadows": orphaned,
                        }))?
                    );
                } else {
                    println!("Runtime:   {}", runtime_dir.display());
                    println!(
                        "OrgVault:  {} (backend={}, encrypted={}, mounted={}, key_source={})",
                        current.org_id,
                        current.backend.as_str(),
                        current.encrypted,
                        current.mounted,
                        current.key_source
                    );
                    println!("MountDir:  {}", current.mount_dir.display());
                    if let Some(ref backing) = current.backing_path {
                        println!("Backing:   {}", backing.display());
                    }
                    if orgs.len() > 1 {
                        println!("\nAll Organizations ({}):", orgs.len());
                        for st in &orgs {
                            println!(
                                "  - {} [{}] encrypted={} mounted={} key={}",
                                st.org_id,
                                st.backend.as_str(),
                                st.encrypted,
                                st.mounted,
                                st.key_source
                            );
                        }
                    }
                    if !orphaned.is_empty() {
                        println!("\nRecoverable Orphaned Shadows ({}):", orphaned.len());
                        for item in &orphaned {
                            let aid = item
                                .get("agent_id")
                                .and_then(|v| v.as_str())
                                .unwrap_or("unknown");
                            let count = item
                                .get("changed_files_count")
                                .and_then(|v| v.as_u64())
                                .unwrap_or(0);
                            println!(
                                "  - {} ({} changed file(s)) -> recover with: aegis-os vault recover --from-agent {}",
                                aid, count, aid
                            );
                        }
                    }
                }
            }
            VaultAction::Unlock => {
                let st = aos_vfs::vault::OrgVaultManager::new(&runtime_dir)
                    .ensure_org_unlocked(&identity.org_id)?;
                println!(
                    "OrgVault '{}' unlocked (backend={}, encrypted={}, mounted={}, mount_dir={})",
                    st.org_id,
                    st.backend.as_str(),
                    st.encrypted,
                    st.mounted,
                    st.mount_dir.display()
                );
            }
            VaultAction::Lock => {
                let st = aos_vfs::vault::OrgVaultManager::new(&runtime_dir)
                    .lock_org(&identity.org_id)?;
                println!(
                    "OrgVault '{}' locked (backend={}, encrypted={}, mounted={})",
                    st.org_id,
                    st.backend.as_str(),
                    st.encrypted,
                    st.mounted
                );
            }
            VaultAction::Recover { from_agent, org } => {
                let target_identity = match org.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    Some(explicit_org) => AgentIdentity::new(
                        explicit_org.to_string(),
                        identity.agent_id.clone(),
                        identity.role.clone(),
                    ),
                    None => identity.clone(),
                };
                let kernel = AegisRuntimeKernel::new(&runtime_dir).await?;
                kernel
                    .ensure_agent_environment(
                        target_identity.clone(),
                        &workspace,
                        IsolationTier::NativeOsSandbox,
                        vec!["*".to_string()],
                    )
                    .await?;
                let res = kernel
                    .recover_orphaned_agent_shadow(&target_identity, &from_agent)
                    .await?;
                println!("{}", serde_json::to_string_pretty(&res)?);
            }
        },

        Commands::Demo => {
            run_end_to_end_multi_client_demo().await?;
        }

        Commands::EgressShim { .. } => unreachable!("handled before identity resolution"),
        Commands::McpBridge => unreachable!("handled before identity resolution"),
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_memory_gateway_command(
    identity: &AgentIdentity,
    listen: &str,
    guard_url: &str,
    public_key: &Path,
    audience: String,
    allowed_endpoints: Vec<String>,
    max_token_ttl_secs: i64,
    audit_log: Option<PathBuf>,
    tls_cert: Option<&Path>,
    tls_key: Option<&Path>,
    client_ca: Option<&Path>,
) -> anyhow::Result<()> {
    let jwk = tokio::fs::read_to_string(public_key).await?;
    let mut config = GatewayConfig::from_jwk(
        RemoteProfile {
            gateway_id: format!("{}:{}", identity.org_id, identity.agent_id),
            audience,
            allowed_endpoints,
            max_token_ttl_secs,
        },
        &jwk,
    )?;
    config.audit_log = audit_log;
    validate_memory_gateway_tls_args(tls_cert, tls_key, client_ca)?;
    let tls = match (tls_cert, tls_key) {
        (Some(cert), Some(key)) => Some(tls_acceptor(cert, key, client_ca)?),
        (None, None) => None,
        _ => anyhow::bail!("--tls-cert and --tls-key must be provided together"),
    };
    println!("Aegis Memory Gateway listening on {listen} -> {guard_url}");
    match tls {
        Some(tls) => serve_memory_gateway_tls(config, listen, guard_url, tls).await?,
        None => serve_memory_gateway(config, listen, guard_url).await?,
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingApprovalItem {
    kind: &'static str,
    id: String,
    scope: String,
    action: String,
    detail: String,
}

fn collect_session_commit_tickets(runtime_dir: &Path) -> Vec<(String, i64, Value)> {
    let mut out = Vec::new();
    let sessions_dir = runtime_dir.join("sessions");
    let Ok(entries) = std::fs::read_dir(&sessions_dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let approval_path = entry.path().join("approval.json");
        let Ok(raw) = std::fs::read_to_string(&approval_path) else {
            continue;
        };
        let Ok(ticket) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };
        let ses_name = entry.file_name().to_string_lossy().to_string();
        let created_at_ms = ticket
            .get("created_at_ms")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        out.push((ses_name, created_at_ms, ticket));
    }
    out.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
    out
}

fn has_session_commit_ticket(runtime_dir: &Path, id: &str) -> bool {
    collect_session_commit_tickets(runtime_dir)
        .into_iter()
        .any(|(_, _, ticket)| {
            ticket.get("escalation_id").and_then(|v| v.as_str()) == Some(id)
        })
}

fn latest_pending_session_commit_ticket_id(runtime_dir: &Path) -> Option<String> {
    collect_session_commit_tickets(runtime_dir)
        .into_iter()
        .rev()
        .find_map(|(_, _, ticket)| {
            let pending = ticket
                .get("status")
                .and_then(|v| v.as_str())
                .unwrap_or("pending")
                .eq_ignore_ascii_case("pending");
            if !pending {
                return None;
            }
            ticket
                .get("escalation_id")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })
}

async fn collect_local_pending_approvals(
    runtime_dir: &Path,
    org_id: &str,
) -> anyhow::Result<Vec<PendingApprovalItem>> {
    let kernel = AegisRuntimeKernel::new(runtime_dir).await?;
    let mut items = Vec::new();
    let mut seen_ids = std::collections::HashSet::new();

    for (ses_name, _, ticket) in collect_session_commit_tickets(runtime_dir) {
        let status = ticket
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("pending");
        if !status.eq_ignore_ascii_case("pending") {
            continue;
        }
        let Some(id) = ticket
            .get("escalation_id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let action = ticket
            .get("action")
            .and_then(|v| v.as_str())
            .unwrap_or("workspace.commit")
            .to_string();
        let path_count = ticket
            .get("paths")
            .and_then(|v| v.as_array())
            .map(|a| a.len())
            .unwrap_or(0);
        let evidence = ticket
            .get("evidence_hash")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .map(|h| {
                let short: String = h.chars().take(16).collect();
                format!("{path_count} path(s), hash={short}")
            })
            .unwrap_or_else(|| format!("{path_count} path(s)"));
        seen_ids.insert(id.to_string());
        items.push(PendingApprovalItem {
            kind: "commit",
            id: id.to_string(),
            scope: ses_name,
            action,
            detail: evidence,
        });
    }

    for esc in kernel.policy.list_escalations("*").await? {
        if esc.status != aos_core::EscalationStatus::Pending {
            continue;
        }
        if seen_ids.contains(&esc.escalation_id) {
            continue;
        }
        seen_ids.insert(esc.escalation_id.clone());
        let detail = if esc.reason.trim().is_empty() {
            esc.target_resource.clone()
        } else {
            format!("{} ({})", esc.target_resource, esc.reason)
        };
        items.push(PendingApprovalItem {
            kind: "policy",
            id: esc.escalation_id,
            scope: format!("{}/{}", esc.org_id, esc.agent_id),
            action: esc.action,
            detail,
        });
    }

    for ticket in kernel
        .mcp_firewall
        .list_outbox_tickets(
            Some(org_id),
            Some(aos_mcp_gateway::mcp_firewall::OutboxStatus::Pending),
        )
        .await
    {
        items.push(PendingApprovalItem {
            kind: "outbox",
            id: ticket.ticket_id,
            scope: format!("{}/{}", ticket.org_id, ticket.server_id),
            action: ticket.tool_name,
            detail: ticket.payload_sha256.chars().take(16).collect(),
        });
    }

    Ok(items)
}

#[allow(clippy::too_many_arguments)]
async fn handle_approve_command(
    escalation_id: Option<String>,
    grant_lease: bool,
    ttl_secs: u64,
    deny: bool,
    list: bool,
    code: Option<String>,
    web: bool,
    identity: &AgentIdentity,
    workspace: &Path,
    runtime_dir: &Path,
) -> anyhow::Result<()> {
    let canon = std::fs::canonicalize(workspace).unwrap_or_else(|_| workspace.to_path_buf());
    let is_cloud = cloud::resolve_active_cloud_binding(runtime_dir, &canon).is_some();

    if list {
        if is_cloud {
            return cloud::handle_cloud_command(
                cloud::CloudAction::Approvals,
                identity,
                &canon,
                runtime_dir,
            )
            .await;
        }
        let items = collect_local_pending_approvals(runtime_dir, &identity.org_id).await?;
        if items.is_empty() {
            println!("No pending policy escalations or commit approval tickets.");
            return Ok(());
        }
        println!(
            "{:<10} {:<18} {:<22} {:<20} DETAIL",
            "KIND", "ID", "SCOPE", "ACTION"
        );
        for item in items {
            println!(
                "{:<10} {:<18} {:<22} {:<20} {}",
                item.kind, item.id, item.scope, item.action, item.detail
            );
        }
        return Ok(());
    }

    if !is_cloud {
        if web {
            return mcp_guard::run_local_console(
                runtime_dir,
                &canon,
                identity,
                7819,
                "approve",
                false,
                false,
            )
            .await;
        }

        let explicit_id = escalation_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let Some(id) = explicit_id {
            if !id.starts_with("esc-") && !id.starts_with("outbox-") {
                return launcher::approval_decide(runtime_dir, id, !deny).await;
            }
            if id.starts_with("esc-") && has_session_commit_ticket(runtime_dir, id) {
                let kernel = AegisRuntimeKernel::new(runtime_dir).await?;
                let in_policy = kernel
                    .policy
                    .list_escalations("*")
                    .await?
                    .iter()
                    .any(|e| e.escalation_id == id);
                if !in_policy {
                    return launcher::approval_decide(runtime_dir, id, !deny).await;
                }
            }
        } else {
            let kernel = AegisRuntimeKernel::new(runtime_dir).await?;
            let has_pending_esc = kernel
                .policy
                .list_escalations("*")
                .await?
                .iter()
                .any(|e| e.status == aos_core::EscalationStatus::Pending);
            let has_pending_outbox = !kernel
                .mcp_firewall
                .list_outbox_tickets(
                    Some(&identity.org_id),
                    Some(aos_mcp_gateway::mcp_firewall::OutboxStatus::Pending),
                )
                .await
                .is_empty();
            if !has_pending_esc && !has_pending_outbox {
                if let Some(ticket_id) = latest_pending_session_commit_ticket_id(runtime_dir) {
                    return launcher::approval_decide(runtime_dir, &ticket_id, !deny).await;
                }
            }
        }
    }

    cloud::handle_unified_approve(
        escalation_id,
        grant_lease,
        ttl_secs,
        deny,
        code,
        web,
        identity,
        workspace,
        runtime_dir,
    )
    .await
}

const LEGACY_ENV_REPLACEMENTS: &[(&str, &str)] = &[
    ("AEGIS_VM_IMAGE_BASE_URL", "AOS_VM_IMAGE_BASE_URL"),
    ("AEGIS_VM_REQUIRE_SIGNATURE", "AOS_VM_REQUIRE_SIGNATURE"),
    ("AEGIS_GITHUB_API_BASE", "AOS_GITHUB_API_BASE"),
    ("AEGIS_RELEASE_BASE_URL", "AOS_RELEASE_BASE_URL"),
    ("AEGIS_CLOUD_ENDPOINT", "AOS_CLOUD_ENDPOINT"),
    (
        "AEGIS_ALLOW_NESTED_TEST_SANDBOX",
        "AOS_ALLOW_NESTED_TEST_SANDBOX",
    ),
];

fn detect_deprecated_env_vars_with<F>(get_var: F) -> Vec<Value>
where
    F: Fn(&str) -> Option<String>,
{
    let mut warnings = Vec::new();
    for (legacy, canonical) in LEGACY_ENV_REPLACEMENTS {
        if get_var(legacy).is_some_and(|v| !v.trim().is_empty()) {
            let canonical_set = get_var(canonical).is_some_and(|v| !v.trim().is_empty());
            let message = if canonical_set {
                format!(
                    "Legacy `{legacy}` is set and ignored because canonical `{canonical}` is set; unset `{legacy}`."
                )
            } else {
                format!("Legacy `{legacy}` is deprecated; use canonical `{canonical}` instead.")
            };
            warnings.push(json!({
                "legacy": legacy,
                "canonical": canonical,
                "canonical_set": canonical_set,
                "message": message,
            }));
        }
    }
    warnings
}

fn build_config_show_report_with_env<F>(
    identity: &AgentIdentity,
    raw_org: &str,
    client: &str,
    workspace: &Path,
    runtime_dir: &Path,
    org_info: Option<&aos_core::session::ResolvedOrgInfo>,
    get_var: F,
) -> Value
where
    F: Fn(&str) -> Option<String>,
{
    let workspace_id = aos_core::session::workspace_id_for_path(workspace);
    let ws_cfg_path = workspace.join(".aegis/workspace.json");
    let workspace_profile = std::fs::read_to_string(&ws_cfg_path)
        .ok()
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .and_then(|v| v.get("profile").and_then(|p| p.as_str()).map(str::to_string))
        .unwrap_or_else(|| "auto".to_string());
    let cloud_binding = cloud::resolve_active_cloud_binding(runtime_dir, workspace);
    let execution_mode = if cloud_binding.is_some() {
        "cloud"
    } else {
        "local"
    };
    let host_config_path = runtime_dir.join("config.toml");
    let cloud_bindings_path = runtime_dir.join("cloud_bindings.json");
    let mcp_tool_profile = get_var("AOS_MCP_TOOL_PROFILE")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "core".to_string());
    let deprecated_env_vars = detect_deprecated_env_vars_with(&get_var);
    let org_source = if raw_org != "auto" && !raw_org.is_empty() {
        "cli:--org".to_string()
    } else {
        org_info
            .map(|i| i.source.clone())
            .unwrap_or_else(|| "auto".to_string())
    };
    json!({
        "org_id": identity.org_id,
        "org_source": org_source,
        "agent_id": identity.agent_id,
        "client": client,
        "role": identity.role,
        "workspace": workspace,
        "workspace_id": workspace_id,
        "workspace_profile": workspace_profile,
        "runtime_dir": runtime_dir,
        "execution_mode": execution_mode,
        "cloud_binding": cloud_binding.as_ref().map(|b| json!({
            "endpoint": b.endpoint,
            "workspace_id": b.workspace_id,
            "org_id": b.org_id,
        })),
        "sources": {
            "host_config": {
                "path": host_config_path,
                "exists": host_config_path.is_file(),
            },
            "cloud_bindings": {
                "path": cloud_bindings_path,
                "exists": cloud_bindings_path.is_file(),
            },
            "trusted_project_toml": org_info.and_then(|i| i.project_toml_path.clone()),
            "ignored_untrusted_project_toml": org_info.and_then(|i| i.untrusted_project_toml.clone()),
        },
        "mcp_tool_profile": mcp_tool_profile,
        "telemetry_disabled": telemetry::is_telemetry_disabled(),
        "deprecated_env_vars": deprecated_env_vars,
    })
}

fn build_config_show_report(
    identity: &AgentIdentity,
    raw_org: &str,
    client: &str,
    workspace: &Path,
    runtime_dir: &Path,
    org_info: Option<&aos_core::session::ResolvedOrgInfo>,
) -> Value {
    build_config_show_report_with_env(
        identity,
        raw_org,
        client,
        workspace,
        runtime_dir,
        org_info,
        |key| std::env::var(key).ok(),
    )
}

fn render_config_show(
    identity: &AgentIdentity,
    raw_org: &str,
    client: &str,
    workspace: &Path,
    runtime_dir: &Path,
    org_info: Option<&aos_core::session::ResolvedOrgInfo>,
    json_out: bool,
) -> anyhow::Result<()> {
    let report = build_config_show_report(
        identity,
        raw_org,
        client,
        workspace,
        runtime_dir,
        org_info,
    );
    if json_out {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    println!("Aegis OS Effective Configuration (`aegis-os config show`):");
    println!(
        "  Organization:   {} (source: {})",
        report["org_id"].as_str().unwrap_or("-"),
        report["org_source"].as_str().unwrap_or("-")
    );
    println!(
        "  Agent / Client: {} (client={}, role={})",
        report["agent_id"].as_str().unwrap_or("-"),
        report["client"].as_str().unwrap_or("-"),
        report["role"].as_str().unwrap_or("-")
    );
    println!(
        "  Workspace:      {} (id={}, profile={})",
        report["workspace"].as_str().unwrap_or("-"),
        report["workspace_id"].as_str().unwrap_or("-"),
        report["workspace_profile"].as_str().unwrap_or("-")
    );
    println!(
        "  Runtime Dir:    {}",
        report["runtime_dir"].as_str().unwrap_or("-")
    );
    if let Some(cb) = report.get("cloud_binding").filter(|v| !v.is_null()) {
        println!(
            "  Execution Mode: cloud (endpoint={}, remote_ws={})",
            cb["endpoint"].as_str().unwrap_or("-"),
            cb["workspace_id"].as_str().unwrap_or("-")
        );
    } else {
        println!("  Execution Mode: local");
    }
    println!(
        "  MCP Profile:    {}",
        report["mcp_tool_profile"].as_str().unwrap_or("core")
    );
    println!(
        "  Telemetry:      {}",
        if report["telemetry_disabled"].as_bool().unwrap_or(false) {
            "disabled (opted out)"
        } else {
            "local-only (zero outbound without AOS_TELEMETRY_URL)"
        }
    );
    println!("\nConfig Sources:");
    let hc = &report["sources"]["host_config"];
    println!(
        "  - host config:    {} ({})",
        hc["path"].as_str().unwrap_or("-"),
        if hc["exists"].as_bool().unwrap_or(false) { "present" } else { "absent" }
    );
    let cb = &report["sources"]["cloud_bindings"];
    println!(
        "  - cloud bindings: {} ({})",
        cb["path"].as_str().unwrap_or("-"),
        if cb["exists"].as_bool().unwrap_or(false) { "present" } else { "absent" }
    );
    if let Some(p) = report["sources"]["trusted_project_toml"].as_str() {
        println!("  - project.toml:   {p} (trusted)");
    }
    if let Some(p) = report["sources"]["ignored_untrusted_project_toml"].as_str() {
        println!(
            "  - project.toml:   {p} (IGNORED — untrusted; set `trust_project_org = true` in {} or `AOS_TRUST_PROJECT_ORG=1`)",
            hc["path"].as_str().unwrap_or("config.toml")
        );
    }
    if let Some(warnings) = report.get("deprecated_env_vars").and_then(|v| v.as_array()) {
        if !warnings.is_empty() {
            println!("\nDeprecated Environment Variables:");
            for warning in warnings {
                if let Some(msg) = warning.get("message").and_then(|v| v.as_str()) {
                    println!("  - WARNING: {msg}");
                }
            }
        }
    }
    Ok(())
}

fn validate_memory_gateway_tls_args(
    tls_cert: Option<&Path>,
    tls_key: Option<&Path>,
    client_ca: Option<&Path>,
) -> anyhow::Result<()> {
    if client_ca.is_some() && (tls_cert.is_none() || tls_key.is_none()) {
        anyhow::bail!("--client-ca requires --tls-cert and --tls-key");
    }
    if tls_cert.is_some() != tls_key.is_some() {
        anyhow::bail!("--tls-cert and --tls-key must be provided together");
    }
    Ok(())
}

#[cfg(test)]
mod vault_cli_tests {
    use super::*;
    use std::ffi::OsStr;

    #[test]
    fn test_normalize_runtime_dir_rescues_legacy_tmp_path() {
        let tmp = tempfile::tempdir().unwrap();
        let fake_home = tmp.path().join("home");
        std::fs::create_dir_all(&fake_home).unwrap();

        let legacy_tmp = PathBuf::from("/tmp/aegis-os-runtime");
        let legacy_priv_tmp = PathBuf::from("/private/tmp/aegis-os-runtime");

        // 1. Default auto-redirect when neither AOS_RUNTIME_DIR nor opt-out env is set.
        let redirected = normalize_runtime_dir_with(
            legacy_tmp.clone(),
            Some(&fake_home),
            None,
            false,
            Some(aos_vfs::vault::VaultMode::Off),
        );
        assert_eq!(redirected, fake_home.join(".aegis"));

        let redirected_priv = normalize_runtime_dir_with(
            legacy_priv_tmp.clone(),
            Some(&fake_home),
            None,
            false,
            Some(aos_vfs::vault::VaultMode::Off),
        );
        assert_eq!(redirected_priv, fake_home.join(".aegis"));

        // 2. Explicit AOS_RUNTIME_DIR preserves user override.
        let env_preserved = normalize_runtime_dir_with(
            legacy_tmp.clone(),
            Some(&fake_home),
            Some(OsStr::new("/tmp/aegis-os-runtime")),
            false,
            Some(aos_vfs::vault::VaultMode::Off),
        );
        assert_eq!(env_preserved, legacy_tmp);

        // 3. Explicit AOS_ALLOW_VOLATILE_TMP_RUNTIME=1 preserves legacy path.
        let opt_out_preserved = normalize_runtime_dir_with(
            legacy_tmp.clone(),
            Some(&fake_home),
            None,
            true,
            Some(aos_vfs::vault::VaultMode::Off),
        );
        assert_eq!(opt_out_preserved, legacy_tmp);

        // 4. Custom non-legacy runtime dir is untouched.
        let custom = tmp.path().join("custom-rt");
        let unchanged = normalize_runtime_dir_with(
            custom.clone(),
            Some(&fake_home),
            None,
            false,
            Some(aos_vfs::vault::VaultMode::Off),
        );
        assert_eq!(unchanged, custom);
    }

    #[test]
    fn test_rescue_legacy_tmp_runtime_migrates_without_clobbering() {
        let tmp = tempfile::tempdir().unwrap();
        let legacy_root = tmp.path().join("legacy_tmp");
        let target_root = tmp.path().join("persistent_home_aegis");

        let legacy_draft = legacy_root.join("orgs/demo-org/agents/agy-old/cow_workspace/upper_workspace/draft.rs");
        std::fs::create_dir_all(legacy_draft.parent().unwrap()).unwrap();
        std::fs::write(&legacy_draft, "fn recovered_experiment() {}\n").unwrap();
        std::fs::write(
            legacy_root.join("orgs/demo-org/agents/agy-old/cow_workspace/.initialized"),
            "2026-11-14T00:00:00Z",
        )
        .unwrap();

        // Pre-populate an already-initialized agent in target_root that must NOT be overwritten.
        let existing_base = target_root.join("orgs/demo-org/agents/agy-live/cow_workspace");
        std::fs::create_dir_all(existing_base.join("upper_workspace")).unwrap();
        std::fs::write(existing_base.join(".initialized"), "2026-11-14T01:00:00Z").unwrap();
        std::fs::write(existing_base.join("upper_workspace/live.rs"), "fn live() {}\n").unwrap();

        let legacy_live = legacy_root.join("orgs/demo-org/agents/agy-live/cow_workspace/upper_workspace");
        std::fs::create_dir_all(&legacy_live).unwrap();
        std::fs::write(legacy_live.join("live.rs"), "fn stale_overwrite() {}\n").unwrap();

        rescue_legacy_tmp_runtime(
            &legacy_root,
            &target_root,
            Some(aos_vfs::vault::VaultMode::Off),
        );

        let rescued = target_root.join("orgs/demo-org/agents/agy-old/cow_workspace/upper_workspace/draft.rs");
        assert_eq!(
            std::fs::read_to_string(&rescued).unwrap(),
            "fn recovered_experiment() {}\n"
        );
        assert_eq!(
            std::fs::read_to_string(existing_base.join("upper_workspace/live.rs")).unwrap(),
            "fn live() {}\n"
        );
    }

    #[test]
    fn memory_gateway_rejects_client_ca_without_tls_cert_and_key() {
        let ca = Path::new("/tmp/ca.pem");
        let cert = Path::new("/tmp/cert.pem");
        let key = Path::new("/tmp/key.pem");

        let err_both_missing = validate_memory_gateway_tls_args(None, None, Some(ca))
            .expect_err("--client-ca without cert/key must fail");
        assert!(err_both_missing
            .to_string()
            .contains("--client-ca requires --tls-cert and --tls-key"));

        let err_missing_key = validate_memory_gateway_tls_args(Some(cert), None, Some(ca))
            .expect_err("--client-ca without key must fail");
        assert!(err_missing_key
            .to_string()
            .contains("--client-ca requires --tls-cert and --tls-key"));

        let err_missing_cert = validate_memory_gateway_tls_args(None, Some(key), Some(ca))
            .expect_err("--client-ca without cert must fail");
        assert!(err_missing_cert
            .to_string()
            .contains("--client-ca requires --tls-cert and --tls-key"));

        assert!(validate_memory_gateway_tls_args(None, None, None).is_ok());
        assert!(validate_memory_gateway_tls_args(Some(cert), Some(key), Some(ca)).is_ok());
    }

    #[test]
    fn config_show_reports_effective_org_mode_and_untrusted_project_toml() {
        let tmp = tempfile::tempdir().unwrap();
        let rt = tmp.path().join("rt");
        let ws = tmp.path().join("proj");
        std::fs::create_dir_all(&rt).unwrap();
        std::fs::create_dir_all(ws.join(".aegis")).unwrap();
        let proj_toml = ws.join(".aegis/project.toml");
        std::fs::write(&proj_toml, "org_id = \"acme\"\n").unwrap();
        std::fs::write(rt.join("config.toml"), "org_id = \"host-org\"\n").unwrap();

        let (explicit_id, _) = resolve_identity_with_org_info(
            "cli-org",
            "auto",
            "claude",
            "Autonomous Coding Agent",
            &ws,
            &rt,
        );
        let explicit_report =
            build_config_show_report(&explicit_id, "cli-org", "claude", &ws, &rt, None);
        assert_eq!(explicit_report["org_id"], "cli-org");
        assert_eq!(explicit_report["org_source"], "cli:--org");

        let auto_info = aos_core::session::ResolvedOrgInfo {
            org_id: "host-org".to_string(),
            source: "config.toml".to_string(),
            untrusted_project_toml: Some(proj_toml),
            project_toml_path: None,
            host_config_path: rt.join("config.toml"),
            cloud_bindings_path: rt.join("cloud_bindings.json"),
        };
        let auto_id = AgentIdentity::new("host-org", "claude-code", "Claude Code Specialist Agent");
        let report = build_config_show_report(
            &auto_id,
            "auto",
            "claude",
            &ws,
            &rt,
            Some(&auto_info),
        );
        assert_eq!(report["org_id"], "host-org");
        assert_eq!(report["org_source"], "config.toml");
        assert_eq!(report["execution_mode"], "local");
        assert!(report["sources"]["host_config"]["exists"].as_bool().unwrap());
        assert!(report["sources"]["ignored_untrusted_project_toml"]
            .as_str()
            .unwrap()
            .ends_with(".aegis/project.toml"));
    }

    #[test]
    fn config_show_detects_deprecated_aegis_env_vars() {
        let tmp = tempfile::tempdir().unwrap();
        let rt = tmp.path().join("rt");
        let ws = tmp.path().join("proj");
        std::fs::create_dir_all(&rt).unwrap();
        std::fs::create_dir_all(&ws).unwrap();
        let id = AgentIdentity::new("acme", "claude-code", "Claude Code Specialist Agent");

        let report = build_config_show_report_with_env(&id, "acme", "claude", &ws, &rt, None, |k| {
            match k {
                "AEGIS_CLOUD_ENDPOINT" => Some("https://legacy.example".to_string()),
                "AEGIS_VM_IMAGE_BASE_URL" => Some("https://vm.example".to_string()),
                "AOS_VM_IMAGE_BASE_URL" => Some("https://canonical-vm.example".to_string()),
                "AEGIS_GITHUB_API_BASE" => Some("   ".to_string()), // blank ignored
                _ => None,
            }
        });

        let warnings = report["deprecated_env_vars"]
            .as_array()
            .expect("deprecated_env_vars array");
        assert_eq!(warnings.len(), 2);
        assert_eq!(warnings[0]["legacy"], "AEGIS_VM_IMAGE_BASE_URL");
        assert_eq!(warnings[0]["canonical"], "AOS_VM_IMAGE_BASE_URL");
        assert_eq!(warnings[0]["canonical_set"], true);
        assert_eq!(warnings[1]["legacy"], "AEGIS_CLOUD_ENDPOINT");
        assert_eq!(warnings[1]["canonical"], "AOS_CLOUD_ENDPOINT");
        assert_eq!(warnings[1]["canonical_set"], false);
    }

    #[tokio::test]
    async fn unified_approve_lists_and_decides_policy_and_commit_tickets() {
        let tmp = tempfile::tempdir().unwrap();
        let rt = tmp.path().join("rt");
        let ws = tmp.path().join("ws");
        std::fs::create_dir_all(&rt).unwrap();
        std::fs::create_dir_all(&ws).unwrap();

        let kernel = AegisRuntimeKernel::new(&rt).await.unwrap();
        let id = AgentIdentity::new("acme", "claude-code", "Lead");
        let ask = kernel
            .policy
            .evaluate(&aos_core::PolicyContext {
                principal: id.clone(),
                action: "fs_write".to_string(),
                target_org_id: "acme".to_string(),
                target_resource: "/tmp/file.rs".to_string(),
                metadata: json!({}),
            })
            .await
            .unwrap();
        let aos_core::PolicyDecision::Ask { escalation_id, .. } = ask else {
            panic!("expected Ask");
        };

        let ses_dir = rt.join("sessions/ses_commit_1");
        std::fs::create_dir_all(&ses_dir).unwrap();
        std::fs::write(
            ses_dir.join("session.json"),
            serde_json::to_vec_pretty(&json!({
                "session_id": "ses_commit_1",
                "org_id": "acme",
                "agent_id": "claude-code",
            }))
            .unwrap(),
        )
        .unwrap();
        std::fs::write(
            ses_dir.join("approval.json"),
            serde_json::to_vec_pretty(&json!({
                "escalation_id": "commit-ticket-1",
                "action": "workspace.commit",
                "paths": ["src/lib.rs"],
                "evidence_hash": "sha256:0123456789abcdef",
                "status": "pending",
                "created_at_ms": 100,
            }))
            .unwrap(),
        )
        .unwrap();

        // 1. --list collector returns BOTH policy escalation (`esc-*`) and commit ticket (`commit-ticket-1`).
        let pending = collect_local_pending_approvals(&rt, "acme").await.unwrap();
        assert!(pending
            .iter()
            .any(|p| p.kind == "policy" && p.id == escalation_id));
        assert!(pending
            .iter()
            .any(|p| p.kind == "commit" && p.id == "commit-ticket-1"));

        // 2. Explicit non-`esc-` ID approves the launcher commit ticket cleanly.
        handle_approve_command(
            Some("commit-ticket-1".to_string()),
            true,
            3600,
            false,
            false,
            None,
            false,
            &id,
            &ws,
            &rt,
        )
        .await
        .unwrap();
        let saved: Value =
            serde_json::from_str(&std::fs::read_to_string(ses_dir.join("approval.json")).unwrap())
                .unwrap();
        assert_eq!(saved["status"], "approved");

        // 3. With no pending `esc-*`, omitted ID auto-picks the latest pending commit ticket.
        kernel
            .policy
            .deny_escalation(&escalation_id, "test")
            .await
            .unwrap();
        let ses_dir2 = rt.join("sessions/ses_commit_2");
        std::fs::create_dir_all(&ses_dir2).unwrap();
        std::fs::write(
            ses_dir2.join("approval.json"),
            serde_json::to_vec_pretty(&json!({
                "escalation_id": "commit-ticket-2",
                "action": "workspace.commit",
                "paths": ["src/main.rs"],
                "evidence_hash": "sha256:fedcba9876543210",
                "status": "pending",
                "created_at_ms": 200,
            }))
            .unwrap(),
        )
        .unwrap();

        handle_approve_command(None, true, 3600, true, false, None, false, &id, &ws, &rt)
            .await
            .unwrap();
        let saved2: Value = serde_json::from_str(
            &std::fs::read_to_string(ses_dir2.join("approval.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(saved2["status"], "denied");
    }
}



