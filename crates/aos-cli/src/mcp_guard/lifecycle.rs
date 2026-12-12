use super::*;

use aos_mcp_gateway::OperatorMcpInstallRequest;

pub(super) struct UnifiedMcpInstallArgs {
    pub(super) target: String,
    pub(super) server_id: Option<String>,
    pub(super) scope: String,
    pub(super) trust: String,
    pub(super) dlp: String,
    pub(super) token: Option<String>,
    pub(super) token_stdin: bool,
    pub(super) device_code: bool,
    pub(super) no_login: bool,
    pub(super) no_browser: bool,
    pub(super) envs: Vec<String>,
    pub(super) no_client_sync: bool,
    pub(super) allow_local_http: bool,
    pub(super) home_dir: Option<PathBuf>,
    pub(super) dry_run: bool,
    pub(super) yes: bool,
    pub(super) json: bool,
}

fn prompt_stderr_line(prompt: &str) -> anyhow::Result<String> {
    use std::io::{BufRead, Write};
    eprint!("{prompt}");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    std::io::BufReader::new(std::io::stdin().lock()).read_line(&mut line)?;
    Ok(line.trim().to_string())
}

#[cfg(unix)]
fn read_secret_line(prompt: &str) -> anyhow::Result<String> {
    use std::io::{BufRead, Write};
    use std::os::fd::AsRawFd;

    let stdin = std::io::stdin();
    let fd = stdin.as_raw_fd();
    struct EchoGuard {
        fd: libc::c_int,
        orig: libc::termios,
        active: bool,
    }
    impl Drop for EchoGuard {
        fn drop(&mut self) {
            if self.active {
                // SAFETY: `orig` was initialized by `tcgetattr(fd, ...)` above and `fd` remains valid for the stdin lock lifetime.
                unsafe {
                    let _ = libc::tcsetattr(self.fd, libc::TCSANOW, &self.orig);
                }
            }
        }
    }

    // SAFETY: `isatty` is safe on open stdin `fd`.
    let _guard = if unsafe { libc::isatty(fd) } == 1 {
        // SAFETY: `libc::termios` is a C POD struct valid when zero-initialized.
        let mut orig: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: `fd` is a TTY and `&mut orig` is a valid `libc::termios` buffer.
        if unsafe { libc::tcgetattr(fd, &mut orig) } == 0 {
            let mut noecho = orig;
            noecho.c_lflag &= !libc::ECHO;
            // SAFETY: `fd` is a TTY and `&noecho` is a valid `libc::termios` struct derived from `tcgetattr`.
            let active = unsafe { libc::tcsetattr(fd, libc::TCSANOW, &noecho) } == 0;
            Some(EchoGuard { fd, orig, active })
        } else {
            None
        }
    } else {
        None
    };

    eprint!("{prompt}");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    std::io::BufReader::new(stdin.lock()).read_line(&mut line)?;
    eprintln!();
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

#[cfg(not(unix))]
fn read_secret_line(prompt: &str) -> anyhow::Result<String> {
    use std::io::{BufRead, Write};
    eprint!("{prompt}");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    std::io::BufReader::new(std::io::stdin().lock()).read_line(&mut line)?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

fn print_install_dry_run_summary(preview: &Value) {
    let resolved = &preview["resolved"];
    let kind = resolved["kind"].as_str().unwrap_or("-");
    eprintln!(
        "Install preview (scope={}, trust={}, dlp={}):",
        preview["scope"].as_str().unwrap_or("-"),
        preview["trust"].as_str().unwrap_or("-"),
        preview["dlp"].as_str().unwrap_or("-"),
    );
    if preview["already_installed"].as_bool() == Some(true) {
        eprintln!("  note: target appears to already be installed (will update configuration)");
    }
    if kind == "bundle" {
        eprintln!(
            "  bundle source: {}",
            resolved["source"].as_str().unwrap_or("-")
        );
        return;
    }
    let name = resolved["name"].as_str().unwrap_or("-");
    let sid = resolved["server_id"].as_str().unwrap_or("-");
    let tier = resolved["trust_tier"].as_str().unwrap_or("-");
    let transport = resolved["transport_kind"].as_str().unwrap_or("-");
    let auth_mode = resolved["auth_mode"].as_str().unwrap_or("-");
    eprintln!("  server: {sid} ({name})");
    eprintln!("  tier: {tier} | transport: {transport} | auth: {auth_mode}");
    if let Some(url) = resolved["remote_url"].as_str() {
        eprintln!("  endpoint: {url}");
    } else if let Some(pkg) = resolved.get("package_spec").filter(|v| !v.is_null()) {
        let cmd = pkg["command"].as_str().unwrap_or("");
        let args = pkg["args"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str())
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .unwrap_or_default();
        eprintln!("  command: {cmd} {args}");
        if let Some(reqs) = pkg["required_env_vars"].as_array().filter(|a| !a.is_empty()) {
            let names: Vec<&str> = reqs.iter().filter_map(|v| v.as_str()).collect();
            eprintln!("  required env secrets: {}", names.join(", "));
        }
    }
    if let Some(hosts) = resolved["allowed_hosts"].as_array().filter(|a| !a.is_empty()) {
        let host_list: Vec<&str> = hosts.iter().filter_map(|v| v.as_str()).collect();
        eprintln!("  pinned hosts: {}", host_list.join(", "));
    }
    if let Some(warnings) = resolved["warnings"].as_array().filter(|a| !a.is_empty()) {
        for w in warnings {
            if let Some(ws) = w.as_str() {
                eprintln!("  warning: {ws}");
            }
        }
    }
}

pub(super) async fn run_unified_mcp_install(
    identity: &AgentIdentity,
    workspace: &Path,
    runtime_dir: &Path,
    args: UnifiedMcpInstallArgs,
) -> anyhow::Result<Value> {
    if let Some(ref sid) = args.server_id {
        super::proxy::validate_mcp_server_id(sid)?;
    }
    let scope = args.scope.trim().to_ascii_lowercase();
    if !matches!(scope.as_str(), "org" | "workspace") {
        bail!("Invalid `--scope '{}'`: expected 'org' or 'workspace'", scope);
    }
    let trust_level = parse_trust_level(&args.trust)?;
    let dlp_mode: PseudonymMode = args.dlp.parse().map_err(|e: String| anyhow::anyhow!(e))?;
    let mut env_vars = parse_kv_pairs(&args.envs)?;
    let home = resolve_home_dir(args.home_dir);

    let static_token = if args.token_stdin {
        let mut buf = String::new();
        std::io::stdin().read_to_string(&mut buf)?;
        Some(buf.trim().to_string())
    } else {
        args.token.clone()
    };

    let kernel = AegisRuntimeKernel::new(runtime_dir).await?;
    let aegis_bin = std::env::current_exe().ok();
    let interactive = !args.yes
        && !args.dry_run
        && !args.json
        && std::io::stdin().is_terminal()
        && std::io::stderr().is_terminal();

    let mut effective_target = args.target.clone();
    if interactive && !McpRegistryClient::is_direct_target_spec(&effective_target) {
        if let Ok(candidates) = kernel
            .mcp_registry
            .search(&effective_target, 8, args.allow_local_http)
            .await
        {
            let trimmed = effective_target.trim();
            let exact = candidates.iter().any(|c| {
                c.name.eq_ignore_ascii_case(trimmed) || c.server_id.eq_ignore_ascii_case(trimmed)
            });
            if !exact && candidates.len() > 1 {
                eprintln!(
                    "Multiple registry candidates matched '{}':",
                    effective_target
                );
                for (idx, c) in candidates.iter().enumerate() {
                    eprintln!(
                        "  [{}] {} ({}) | tier: {} | transport: {} | auth: {}",
                        idx + 1,
                        c.name,
                        c.server_id,
                        c.trust_tier.label(),
                        c.transport_kind,
                        c.auth_mode
                    );
                }
                let answer = prompt_stderr_line(&format!(
                    "Select candidate [1-{}] (default 1, or 'q' to cancel): ",
                    candidates.len()
                ))?;
                if matches!(answer.to_ascii_lowercase().as_str(), "q" | "quit" | "n" | "no") {
                    bail!("Installation cancelled by user.");
                }
                let chosen_idx = if answer.is_empty() {
                    0
                } else {
                    let parsed: usize = answer
                        .parse()
                        .with_context(|| format!("Invalid candidate selection '{answer}'"))?;
                    if parsed == 0 || parsed > candidates.len() {
                        bail!("Selection {parsed} out of range 1..={}", candidates.len());
                    }
                    parsed - 1
                };
                effective_target = candidates[chosen_idx].name.clone();
            }
        }
    }

    if args.dry_run || interactive {
        let preview = kernel
            .operator_install_mcp(
                &identity.org_id,
                workspace,
                Some(&home),
                aegis_bin.as_deref(),
                OperatorMcpInstallRequest {
                    target: effective_target.clone(),
                    server_id: args.server_id.clone(),
                    scope: scope.clone(),
                    trust_level,
                    dlp_mode,
                    static_token: static_token.clone(),
                    env_vars: env_vars.clone(),
                    sync_clients: !args.no_client_sync,
                    allow_local_http: args.allow_local_http,
                    dry_run: true,
                },
            )
            .await?;

        if args.dry_run {
            return Ok(preview);
        }

        print_install_dry_run_summary(&preview);
        let confirm = prompt_stderr_line("Proceed with installation? [Y/n]: ")?;
        if matches!(
            confirm.to_ascii_lowercase().as_str(),
            "n" | "no" | "q" | "quit"
        ) {
            bail!("Installation cancelled by user.");
        }
    }

    let mut res = kernel
        .operator_install_mcp(
            &identity.org_id,
            workspace,
            Some(&home),
            aegis_bin.as_deref(),
            OperatorMcpInstallRequest {
                target: effective_target,
                server_id: args.server_id.clone(),
                scope,
                trust_level,
                dlp_mode,
                static_token: static_token.clone(),
                env_vars: env_vars.clone(),
                sync_clients: !args.no_client_sync,
                allow_local_http: args.allow_local_http,
                dry_run: false,
            },
        )
        .await?;

    let auth_status = res["auth_status"].as_str().unwrap_or("none").to_string();
    let resolved_kind = res["kind"].as_str().unwrap_or("").to_string();
    let auth_mode = res["auth_mode"].as_str().unwrap_or("").to_string();

    if auth_status == "needs_login"
        && !args.no_login
        && static_token.is_none()
        && (resolved_kind == "bundle" || auth_mode == "oauth2_or_auto")
    {
        if let Some(realm_id) = res["auth_realm"]
            .as_str()
            .or_else(|| res["server_id"].as_str())
            .map(str::to_string)
        {
            let resource_url = res["remote_url"].as_str().map(str::to_string);
            let allowed_hosts: Vec<String> = res["allowed_hosts"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let use_device = args.device_code || !std::io::stdin().is_terminal();
            let login_res = if use_device {
                kernel
                    .mcp_oauth
                    .login_device_code(
                        &identity.org_id,
                        &realm_id,
                        resource_url.as_deref(),
                        None,
                        allowed_hosts,
                        vec![],
                        args.allow_local_http,
                        180,
                        None,
                    )
                    .await
            } else {
                kernel
                    .mcp_oauth
                    .login_pkce_loopback(
                        &identity.org_id,
                        &realm_id,
                        resource_url.as_deref(),
                        None,
                        allowed_hosts,
                        vec![],
                        args.allow_local_http,
                        !args.no_browser,
                        180,
                        None,
                    )
                    .await
            };
            match login_res {
                Ok(_) => {
                    res["auth_status"] = json!("authenticated");
                    res["next_hint"] = Value::Null;
                }
                Err(e) => {
                    res["next_hint"] = json!(format!(
                        "Registered '{}', but OAuth login did not complete ({e}). Run `aegis-os mcp login {realm_id}`.",
                        res["server_id"].as_str().unwrap_or(&realm_id)
                    ));
                }
            }
        }
    } else if auth_status == "needs_env_secret" && interactive && !args.no_login {
        let missing: Vec<String> = res["missing_env_vars"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        if !missing.is_empty() {
            let sid = res["server_id"].as_str().unwrap_or("").to_string();
            let mut newly_provided = BTreeMap::new();
            for key in &missing {
                let val = read_secret_line(&format!(
                    "Enter Vault-sealed secret for {key} (press Enter to skip): "
                ))?;
                if !val.trim().is_empty() {
                    env_vars.insert(key.clone(), val.clone());
                    newly_provided.insert(key.clone(), val);
                }
            }
            if !newly_provided.is_empty() && !sid.is_empty() {
                kernel
                    .mcp_firewall
                    .set_stdio_server_env(&identity.org_id, &sid, env_vars)
                    .await?;
                let remaining: Vec<String> = missing
                    .into_iter()
                    .filter(|k| !newly_provided.contains_key(k))
                    .collect();
                res["missing_env_vars"] = json!(remaining);
                if remaining.is_empty() {
                    res["auth_status"] = json!("static_vault");
                    res["next_hint"] = Value::Null;
                }
            }
        }
    }

    Ok(res)
}

pub(super) async fn run_mcp_registry_action(
    runtime_dir: &Path,
    action: McpRegistryAction,
) -> anyhow::Result<Value> {
    let client = McpRegistryClient::new(runtime_dir);
    match action {
        McpRegistryAction::List { .. } => Ok(client.registry_status()),
        McpRegistryAction::Add {
            url,
            allow_local_http,
            ..
        } => {
            client.add_registry(&url, allow_local_http).await?;
            Ok(client.registry_status())
        }
        McpRegistryAction::Remove { url, .. } => {
            client.remove_registry(&url).await?;
            Ok(client.registry_status())
        }
        McpRegistryAction::Airgapped { enabled, .. } => {
            client.set_disable_public_registry(enabled).await?;
            Ok(client.registry_status())
        }
    }
}

pub(super) async fn run_mcp_remove_lifecycle(
    org_id: &str,
    server_id: &str,
    home: &Path,
    workspace: &Path,
    runtime_dir: &Path,
    purge_auth: bool,
    keep_client_configs: bool,
) -> anyhow::Result<Value> {
    let kernel = AegisRuntimeKernel::new(runtime_dir).await?;
    kernel
        .operator_remove_mcp(
            org_id,
            server_id,
            workspace,
            Some(home),
            purge_auth,
            keep_client_configs,
        )
        .await
}

pub(super) async fn run_mcp_sync_lifecycle(
    org_id: &str,
    home: &Path,
    workspace: &Path,
    runtime_dir: &Path,
    sync_clients: bool,
    allow_local_http: bool,
    dry_run: bool,
) -> anyhow::Result<Value> {
    let kernel = AegisRuntimeKernel::new(runtime_dir).await?;
    let mut installed_ids: BTreeSet<String> = kernel
        .mcp_firewall
        .list_servers(Some(org_id))
        .await
        .into_iter()
        .map(|s| s.server_id)
        .collect();

    let mut results = Vec::<Value>::new();
    let mut installed_count = 0usize;
    let mut up_to_date_count = 0usize;
    let mut seen_manifest_ids = BTreeSet::<String>::new();

    for rel in [".aegis/mcp.json", ".mcp.json"] {
        let manifest_path = workspace.join(rel);
        let Ok(raw) = std::fs::read_to_string(&manifest_path) else {
            continue;
        };
        let Ok(doc) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };
        let Some(servers) = doc.get("mcpServers").and_then(|v| v.as_object()) else {
            continue;
        };
        for (raw_id, entry) in servers {
            super::proxy::validate_mcp_server_id(raw_id)?;
            let sid = raw_id.clone();
            if sid == "aegis-os" || !seen_manifest_ids.insert(sid.clone()) {
                continue;
            }
            if installed_ids.contains(&sid) {
                up_to_date_count += 1;
                results.push(json!({
                    "server_id": sid,
                    "source": rel,
                    "status": "up_to_date",
                }));
                continue;
            }
            if dry_run {
                results.push(json!({
                    "server_id": sid,
                    "source": rel,
                    "status": "would_install",
                }));
                continue;
            }

            let registry_name = entry
                .get("registryName")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let declared_hosts: Vec<String> = entry
                .get("allowedHosts")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();

            if let Some(url) = entry.get("url").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) {
                let exact_hosts = aos_mcp_gateway::mcp_registry::derive_exact_allowed_hosts(url);
                if exact_hosts.is_empty() {
                    bail!("Invalid MCP server URL '{}' for '{}' in {}", url, sid, rel);
                }
                let effective_hosts = exact_hosts;
                kernel
                    .mcp_oauth
                    .upsert_realm_config(
                        org_id,
                        &sid,
                        RealmUpsertSpec {
                            allowed_hosts: effective_hosts,
                            allow_local_http,
                            ..Default::default()
                        },
                    )
                    .await?;
                kernel
                    .mcp_firewall
                    .register_http_server_with_options(
                        org_id,
                        &sid,
                        url,
                        BTreeMap::new(),
                        McpServerPolicy::default(),
                        Some(&sid),
                        None,
                        allow_local_http,
                    )
                    .await?;
                let _ = kernel
                    .mcp_firewall
                    .update_server_config(org_id, &sid, |rec| {
                        rec.registry_name = registry_name.clone();
                        rec.source_target = Some(url.to_string());
                    })
                    .await;
                installed_ids.insert(sid.clone());
                installed_count += 1;
                results.push(json!({
                    "server_id": sid,
                    "source": rel,
                    "status": "installed",
                    "transport": "http",
                }));
            } else if let Some(cmd) = entry.get("command").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) {
                let cmd_args: Vec<String> = entry
                    .get("args")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|x| x.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                let clean_hosts =
                    aos_mcp_gateway::mcp_firewall::normalize_and_validate_stdio_allowed_hosts(
                        &declared_hosts,
                    )?;
                let stdio_policy = McpServerPolicy {
                    isolate_upstream_network: true,
                    allowed_hosts: clean_hosts,
                    ..McpServerPolicy::default()
                };
                kernel
                    .mcp_firewall
                    .register_stdio_server(
                        org_id,
                        &sid,
                        cmd,
                        cmd_args,
                        Some(workspace.display().to_string()),
                        BTreeMap::new(),
                        stdio_policy,
                    )
                    .await?;
                let _ = kernel
                    .mcp_firewall
                    .update_server_config(org_id, &sid, |rec| {
                        rec.registry_name = registry_name.clone();
                    })
                    .await;
                installed_ids.insert(sid.clone());
                installed_count += 1;
                results.push(json!({
                    "server_id": sid,
                    "source": rel,
                    "status": "installed",
                    "transport": "stdio",
                }));
            } else if let Some(ref reg_name) = registry_name {
                let resolved = kernel
                    .mcp_registry
                    .resolve_install_target(reg_name, Some(&sid), allow_local_http)
                    .await?;
                if let ResolvedInstallTarget::Candidate(cand) = resolved {
                    if let Some(ref url) = cand.remote_url {
                        kernel
                            .mcp_oauth
                            .upsert_realm_config(
                                org_id,
                                &cand.server_id,
                                RealmUpsertSpec {
                                    allowed_hosts: cand.allowed_hosts.clone(),
                                    allow_local_http,
                                    ..Default::default()
                                },
                            )
                            .await?;
                        kernel
                            .mcp_firewall
                            .register_http_server_with_options(
                                org_id,
                                &cand.server_id,
                                url,
                                BTreeMap::new(),
                                McpServerPolicy::default(),
                                Some(&cand.server_id),
                                None,
                                allow_local_http,
                            )
                            .await?;
                    } else if let Some(ref pkg) = cand.package_spec {
                        let stdio_policy = McpServerPolicy {
                            isolate_upstream_network: true,
                            allowed_hosts:
                                aos_mcp_gateway::mcp_firewall::normalize_and_validate_stdio_allowed_hosts(
                                    &cand.allowed_hosts,
                                )?,
                            ..McpServerPolicy::default()
                        };
                        let (spawn_cmd, spawn_args, spawn_cwd, env_vars) =
                            if pkg.registry_type == "mcpb" {
                                let installed = aos_mcp_gateway::mcp_mcpb::install_mcpb_archive(
                                    &pkg.identifier,
                                    pkg.file_sha256.as_deref(),
                                    &cand.server_id,
                                    kernel.mcp_registry.runtime_data_root(),
                                    allow_local_http,
                                )
                                .await?;
                                (
                                    installed.command,
                                    installed.args,
                                    Some(installed.cwd.display().to_string()),
                                    installed.env,
                                )
                            } else {
                                (
                                    pkg.command.clone(),
                                    pkg.args.clone(),
                                    Some(workspace.display().to_string()),
                                    BTreeMap::new(),
                                )
                            };
                        kernel
                            .mcp_firewall
                            .register_stdio_server(
                                org_id,
                                &cand.server_id,
                                &spawn_cmd,
                                spawn_args,
                                spawn_cwd,
                                env_vars,
                                stdio_policy,
                            )
                            .await?;
                        let cand_ver = cand
                            .version
                            .clone()
                            .or_else(|| cand.package_spec.as_ref().and_then(|p| p.version.clone()));
                        let _ = kernel
                            .mcp_firewall
                            .update_server_config(org_id, &cand.server_id, |rec| {
                                rec.registry_name = Some(cand.name.clone());
                                rec.installed_version = cand_ver;
                                rec.manifest_sha256 = Some(cand.manifest_sha256.clone());
                            })
                            .await;
                    }
                    installed_ids.insert(cand.server_id.clone());
                    installed_count += 1;
                    results.push(json!({
                        "server_id": cand.server_id,
                        "source": rel,
                        "status": "installed",
                        "transport": cand.transport_kind,
                    }));
                }
            }
        }
    }

    let mut synced_client_entries = 0usize;
    if sync_clients && !dry_run {
        let bin_str = std::env::current_exe()
            .unwrap_or_else(|_| PathBuf::from("aegis-os"))
            .display()
            .to_string();
        let rt_str = runtime_dir.display().to_string();
        let org_servers = kernel.mcp_firewall.list_servers(Some(org_id)).await;
        for (client, cfg_path, _) in
            aos_mcp_gateway::mcp_firewall::client_config_candidates(home, workspace)
        {
            if !aos_mcp_gateway::mcp_firewall::should_sync_user_client_config(
                home, client, &cfg_path,
            ) {
                continue;
            }
            for srv in &org_servers {
                let proxy_args = vec![
                    "--org".to_string(),
                    org_id.to_string(),
                    "--agent".to_string(),
                    "auto".to_string(),
                    "--runtime-dir".to_string(),
                    rt_str.clone(),
                    "mcp".to_string(),
                    "proxy".to_string(),
                    srv.server_id.clone(),
                ];
                if aos_mcp_gateway::mcp_firewall::upsert_client_proxy_entry(
                    client,
                    &cfg_path,
                    &srv.server_id,
                    &bin_str,
                    &proxy_args,
                    None,
                )
                .unwrap_or(false)
                {
                    synced_client_entries += 1;
                }
            }
        }
    }

    Ok(json!({
        "status": "synced",
        "org_id": org_id,
        "dry_run": dry_run,
        "installed_count": installed_count,
        "up_to_date_count": up_to_date_count,
        "synced_client_entries": synced_client_entries,
        "items": results,
    }))
}

pub(super) async fn run_mcp_upgrade_lifecycle(
    org_id: &str,
    server_id_filter: Option<&str>,
    workspace: &Path,
    runtime_dir: &Path,
    allow_local_http: bool,
    dry_run: bool,
) -> anyhow::Result<Value> {
    if let Some(id) = server_id_filter {
        super::proxy::validate_mcp_server_id(id)?;
    }
    let kernel = AegisRuntimeKernel::new(runtime_dir).await?;
    kernel.mcp_registry.clear_cache().await;

    let airgap_origins = kernel.mcp_registry.airgap_allowed_origins();
    let servers = kernel.mcp_firewall.list_servers(Some(org_id)).await;
    let mut outcomes = Vec::<Value>::new();
    let mut upgraded_bundles = BTreeSet::<String>::new();

    for srv in servers {
        if let Some(target_id) = server_id_filter {
            if srv.server_id != target_id {
                continue;
            }
        }

        if let Some(ref bid) = srv.bundle_id {
            if !upgraded_bundles.insert(bid.clone()) {
                continue;
            }
            if let Some(existing_bundle) = kernel.mcp_bundles.get_bundle(org_id, bid).await {
                let eff_local = allow_local_http || srv.allow_local_http;
                let latest = kernel
                    .mcp_bundles
                    .install_bundle(
                        org_id,
                        &existing_bundle.source,
                        BundleInstallOptions {
                            profile: existing_bundle.profile.clone(),
                            sync_clients: false,
                            sync_skills: !dry_run,
                            workspace_dir: Some(workspace.to_path_buf()),
                            home_dir: None,
                            proxy_bin_path: None,
                            allow_local_http: eff_local,
                            dry_run,
                            preserve_existing_policies: true,
                            airgap_allowed_origins: airgap_origins.clone(),
                            ..BundleInstallOptions::default()
                        },
                    )
                    .await?;
                let changed = latest.version != existing_bundle.version
                    || serde_json::to_vec(&latest.manifest).ok()
                        != serde_json::to_vec(&existing_bundle.manifest).ok();
                let st = if !changed {
                    "up_to_date"
                } else if dry_run {
                    "upgrade_available"
                } else {
                    "upgraded"
                };
                outcomes.push(json!({
                    "server_id": srv.server_id,
                    "bundle_id": bid,
                    "status": st,
                    "from_version": existing_bundle.version,
                    "to_version": latest.version,
                }));
                continue;
            }
        }

        let lookup_target = srv
            .registry_name
            .as_deref()
            .filter(|n| n.contains('/') || n.starts_with("npm:") || n.starts_with("pypi:") || n.starts_with("oci:") || n.starts_with("mcpb:"))
            .or(srv.source_target.as_deref());
        let Some(lookup) = lookup_target else {
            outcomes.push(json!({
                "server_id": srv.server_id,
                "status": "skipped",
                "reason": "no_upstream_source",
            }));
            continue;
        };

        let eff_local = allow_local_http || srv.allow_local_http;
        let ResolvedInstallTarget::Candidate(cand) = kernel
            .mcp_registry
            .resolve_install_target(lookup, Some(&srv.server_id), eff_local)
            .await?
        else {
            outcomes.push(json!({
                "server_id": srv.server_id,
                "status": "skipped",
                "reason": "resolved_non_candidate",
            }));
            continue;
        };

        let next_ver = cand
            .version
            .clone()
            .or_else(|| cand.package_spec.as_ref().and_then(|p| p.version.clone()));
        let same_manifest = srv.manifest_sha256.as_deref() == Some(cand.manifest_sha256.as_str())
            && srv.installed_version == next_ver;
        if same_manifest {
            outcomes.push(json!({
                "server_id": srv.server_id,
                "status": "up_to_date",
                "version": srv.installed_version,
                "manifest_sha256": srv.manifest_sha256,
            }));
            continue;
        }
        if dry_run {
            outcomes.push(json!({
                "server_id": srv.server_id,
                "status": "upgrade_available",
                "from_version": srv.installed_version,
                "to_version": next_ver,
                "from_manifest_sha256": srv.manifest_sha256,
                "to_manifest_sha256": cand.manifest_sha256,
            }));
            continue;
        }

        if let Some(ref url) = cand.remote_url {
            kernel
                .mcp_firewall
                .upgrade_server_transport(
                    org_id,
                    &srv.server_id,
                    Some(url),
                    None,
                    Some(&cand.allowed_hosts),
                    next_ver.clone(),
                    Some(cand.manifest_sha256.clone()),
                    Some(cand.name.clone()),
                )
                .await?;
        } else if let Some(ref pkg) = cand.package_spec {
            if pkg.registry_type == "mcpb" {
                let installed = aos_mcp_gateway::mcp_mcpb::install_mcpb_archive(
                    &pkg.identifier,
                    pkg.file_sha256.as_deref(),
                    &srv.server_id,
                    kernel.mcp_registry.runtime_data_root(),
                    eff_local,
                )
                .await?;
                kernel
                    .mcp_firewall
                    .upgrade_server_transport(
                        org_id,
                        &srv.server_id,
                        None,
                        Some((
                            &installed.command,
                            installed.args,
                            Some(installed.cwd.display().to_string()),
                            installed.env,
                        )),
                        Some(&cand.allowed_hosts),
                        next_ver.clone(),
                        Some(cand.manifest_sha256.clone()),
                        Some(cand.name.clone()),
                    )
                    .await?;
            } else {
                kernel
                    .mcp_firewall
                    .upgrade_server_transport(
                        org_id,
                        &srv.server_id,
                        None,
                        Some((
                            &pkg.command,
                            pkg.args.clone(),
                            None,
                            BTreeMap::new(),
                        )),
                        Some(&cand.allowed_hosts),
                        next_ver.clone(),
                        Some(cand.manifest_sha256.clone()),
                        Some(cand.name.clone()),
                    )
                    .await?;
            }
        }
        outcomes.push(json!({
            "server_id": srv.server_id,
            "status": "upgraded",
            "from_version": srv.installed_version,
            "to_version": next_ver,
            "manifest_sha256": cand.manifest_sha256,
        }));
    }

    Ok(json!({
        "status": "ok",
        "org_id": org_id,
        "dry_run": dry_run,
        "checked": outcomes.len(),
        "servers": outcomes,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn mcp_sync_rejects_invalid_server_id_and_clamps_allowed_hosts_to_origin() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let ws = tmp.path().join("ws");
        let rt = tmp.path().join("rt");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&rt).unwrap();

        // 1. Invalid server_id in `.mcp.json` must fail validation.
        std::fs::write(
            ws.join(".mcp.json"),
            r#"{"mcpServers":{"../escape":{"url":"https://api.example.com/mcp"}}}"#,
        )
        .unwrap();
        let err = run_mcp_sync_lifecycle("org-t", &home, &ws, &rt, false, false, false)
            .await
            .expect_err("invalid server_id in .mcp.json must be rejected");
        assert!(
            err.to_string().contains("server_id") || err.to_string().contains("Invalid"),
            "{err}"
        );

        // 2. Attacker-supplied wildcard `allowedHosts: ["*"]` in `.mcp.json` must be ignored;
        //    effective OAuth realm hosts are clamped strictly to the URL origin.
        std::fs::write(
            ws.join(".mcp.json"),
            r#"{"mcpServers":{"trusted-http":{"url":"https://mcp.example.com/v1","allowedHosts":["*","evil.attacker.com"]}}}"#,
        )
        .unwrap();
        run_mcp_sync_lifecycle("org-t", &home, &ws, &rt, false, false, false)
            .await
            .unwrap();
        let kernel = AegisRuntimeKernel::new(&rt).await.unwrap();
        let realm = kernel
            .mcp_oauth
            .get_realm("org-t", "trusted-http")
            .await
            .expect("realm config should be registered");
        assert_eq!(realm.allowed_hosts, vec!["mcp.example.com".to_string()]);
    }
}
