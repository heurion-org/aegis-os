use super::*;

async fn read_full_http_request(sock: &mut tokio::net::TcpStream) -> String {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
    let mut expected_total: Option<usize> = None;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(
            remaining,
            tokio::io::AsyncReadExt::read(sock, &mut chunk),
        )
        .await
        {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => {
                buf.extend_from_slice(&chunk[..n]);
                if expected_total.is_none() {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let header_end = pos + 4;
                        let headers = String::from_utf8_lossy(&buf[..header_end]);
                        let content_len = headers
                            .lines()
                            .find_map(|line| {
                                let (k, v) = line.split_once(':')?;
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    v.trim().parse::<usize>().ok()
                                } else {
                                    None
                                }
                            })
                            .unwrap_or(0);
                        expected_total = Some(header_end + content_len);
                    }
                }
                if expected_total.is_some_and(|total| buf.len() >= total) {
                    break;
                }
            }
        }
    }
    String::from_utf8_lossy(&buf).to_string()
}

#[test]
fn test_format_capped_mcp_tool_text_truncates_oversized_payloads() {
    let small = json!({ "status": "ok", "count": 2 });
    let out_small = format_capped_mcp_tool_text(small, 4096, false).unwrap();
    assert!(out_small.contains('\n'), "small payload should remain pretty");

    let huge_changes: Vec<Value> = (0..1000)
        .map(|i| {
            json!({
                "relative_path": format!("dir/file_{i}.ts"),
                "preview_diff": "x".repeat(400)
            })
        })
        .collect();
    let huge = json!({
        "status": "ok",
        "uncommitted_changes_count": 1000,
        "uncommitted_changes": huge_changes
    });

    let uncapped = format_capped_mcp_tool_text(huge.clone(), 4096, true).unwrap();
    assert!(uncapped.len() > 4096);

    let capped = format_capped_mcp_tool_text(huge, 4096, false).unwrap();
    assert!(capped.len() <= 4096, "capped length {} > 4096", capped.len());
    let parsed: Value = serde_json::from_str(&capped).unwrap();
    assert_eq!(parsed["_truncated"], true);
}

#[tokio::test]
async fn test_workspace_commit_omits_source_files_by_default_and_includes_when_requested() {
    let temp = tempfile::tempdir().unwrap();
    let host_proj = temp.path().join("proj");
    std::fs::create_dir_all(&host_proj).unwrap();
    std::fs::write(host_proj.join("hello.txt"), "v0\n").unwrap();

    let kernel = AegisRuntimeKernel::new(temp.path().join("rt")).await.unwrap();
    let agent = AgentIdentity::new("aegis-os", "agent-commit", "Coder");
    let env = kernel
        .ensure_agent_environment(agent.clone(), &host_proj, IsolationTier::NativeOsSandbox, vec![])
        .await
        .unwrap();

    // 1. Default commit omits committed_source_files
    std::fs::write(env.workspace.shadow_root().join("hello.txt"), "v1\n").unwrap();
    let ask1 = kernel
        .call_tool(&agent, "workspace_commit", json!({}))
        .await
        .unwrap();
    let esc1 = ask1["escalation_id"].as_str().unwrap().to_string();
    kernel.policy.approve_escalation(&esc1, 600, "user").await.unwrap();
    let res1 = kernel
        .call_tool(&agent, "workspace_commit", json!({}))
        .await
        .unwrap();
    assert_eq!(res1["status"], "committed_to_host");
    assert_eq!(res1["committed_files_count"], 1);
    assert!(
        res1.get("committed_source_files").is_none(),
        "committed_source_files must be omitted by default: {res1}"
    );

    // 2. Explicit include_source_files: true returns synced source files
    std::fs::write(env.workspace.shadow_root().join("hello2.txt"), "v2\n").unwrap();
    let res2 = kernel
        .call_tool(
            &agent,
            "workspace_commit",
            json!({ "include_source_files": true }),
        )
        .await
        .unwrap();
    assert_eq!(res2["status"], "committed_to_host");
    let srcs = res2["committed_source_files"].as_array().unwrap();
    assert!(srcs.iter().any(|s| s["path"] == "hello2.txt" && s["content"] == "v2\n"));
}

#[tokio::test]
async fn test_pkg_install_isolates_pnpm_store_outside_workspace() {
    let temp = tempfile::tempdir().unwrap();
    let host_proj = temp.path().join("pnpm_proj");
    std::fs::create_dir_all(host_proj.join("node_modules/.bin")).unwrap();
    std::fs::write(host_proj.join("package.json"), "{\"name\":\"demo\"}\n").unwrap();
    let fake_pnpm = host_proj.join("node_modules/.bin/pnpm");
    std::fs::write(
        &fake_pnpm,
        "#!/bin/sh\nset -eu\nprintf 'PNPM_STORE_DIR=%s\\nnpm_config_store_dir=%s\\n' \"$PNPM_STORE_DIR\" \"$npm_config_store_dir\" > .pnpm_env.txt\nmkdir -p node_modules/fake-pkg\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut p = std::fs::metadata(&fake_pnpm).unwrap().permissions();
        p.set_mode(0o755);
        std::fs::set_permissions(&fake_pnpm, p).unwrap();
    }

    let kernel = AegisRuntimeKernel::new(temp.path().join("rt")).await.unwrap();
    let agent = AgentIdentity::new("aegis-os", "pnpm-agent", "Coder");
    let env = kernel
        .ensure_agent_environment(agent.clone(), &host_proj, IsolationTier::NativeOsSandbox, vec![])
        .await
        .unwrap();
    let args = json!({ "manager": "pnpm", "packages": ["fake-pkg"], "offline": true });
    let ask = kernel.call_tool(&agent, "pkg_install", args.clone()).await.unwrap();
    let esc = ask["escalation_id"].as_str().unwrap().to_string();
    kernel.policy.approve_escalation(&esc, 600, "user").await.unwrap();
    let res = kernel.call_tool(&agent, "pkg_install", args).await.unwrap();
    assert_eq!(res["status"], "pkg_installed", "{res}");

    let env_txt = std::fs::read_to_string(env.workspace.shadow_root().join(".pnpm_env.txt")).unwrap();
    let expected_store = env.sandbox.config().agent_home_dir.join("deps/cache/pnpm-store");
    assert!(env_txt.contains(&format!("PNPM_STORE_DIR={}", expected_store.display())), "{env_txt}");
    assert!(env_txt.contains(&format!("npm_config_store_dir={}", expected_store.display())), "{env_txt}");
    assert!(!env.workspace.shadow_root().join(".pnpm-store").exists());
}

#[test]
fn shadow_paths_reject_traversal() {
    let tmp = tempfile::tempdir().unwrap();
    let (shadow, host) = (tmp.path().join("shadow"), tmp.path().join("host"));
    std::fs::create_dir_all(&shadow).unwrap();
    std::fs::create_dir_all(&host).unwrap();
    for bad in ["../x", "a/../../x", "", "/", "./"] {
        assert!(shadow_path_for_write(&shadow, bad).is_err(), "{bad}");
        assert!(shadow_path_for_read(&shadow, &host, bad).is_err(), "{bad}");
    }
    // Repo-absolute paths and names merely containing ".." stay allowed.
    let (clean, full) = shadow_path_for_write(&shadow, "/src/a..b.rs").unwrap();
    assert_eq!(clean, "src/a..b.rs");
    assert_eq!(full, shadow.join("src/a..b.rs"));
}

#[tokio::test]
async fn http_daemon_rejects_oversized_bodies() {
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    tokio::fs::create_dir_all(&repo).await.unwrap();
    let kernel = Arc::new(AegisRuntimeKernel::new(&temp.path().join("rt")).await.unwrap());
    let addr = kernel.start_http_daemon("127.0.0.1:0", repo).await.unwrap();

    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\n\r\n{{",
        MAX_HTTP_BODY_BYTES + 1
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut resp).await.unwrap();
    assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 413"));
}

#[test]
fn every_mcp_tool_declares_all_four_annotation_hints() {
    let schema = AegisRuntimeKernel::mcp_tools_schema();
    let tools = schema["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    for tool in tools {
        for hint in ["readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"] {
            assert!(
                tool["annotations"][hint].is_boolean(),
                "{} lacks a boolean {hint}",
                tool["name"]
            );
        }
        if tool["annotations"]["readOnlyHint"] == true {
            assert_eq!(tool["annotations"]["destructiveHint"], false, "{}", tool["name"]);
        }
    }
    for (name, ..) in TOOL_ANNOTATIONS {
        assert!(names.contains(name), "annotation for unknown tool {name}");
    }
}

#[tokio::test]
async fn gateway_tool_profile_slims_schema_without_breaking_annotations() {
    let minimal = AegisRuntimeKernel::mcp_tools_schema_for_profile(GatewayToolProfile::Minimal);
    let core = AegisRuntimeKernel::mcp_tools_schema_for_profile(GatewayToolProfile::Core);
    let collab = AegisRuntimeKernel::mcp_tools_schema_for_profile(GatewayToolProfile::Collab);
    let full = AegisRuntimeKernel::mcp_tools_schema_for_profile(GatewayToolProfile::Full);

    fn extract_names(v: &Value) -> Vec<&str> {
        v["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect()
    }

    let min_names = extract_names(&minimal);
    let core_names = extract_names(&core);
    let col_names = extract_names(&collab);
    let full_names = extract_names(&full);

    assert_eq!(min_names.len(), 14);
    assert!(min_names.contains(&"fs_read"));
    assert!(min_names.contains(&"fs_write"));
    assert!(min_names.contains(&"fs_edit"));
    assert!(min_names.contains(&"fs_grep"));
    assert!(min_names.contains(&"workspace_checkpoint"));
    assert!(min_names.contains(&"policy_list_escalations"));
    assert!(min_names.contains(&"workspace_commit"));

    assert_eq!(core_names.len(), 17);
    assert!(core_names.contains(&"pkg_install"));
    assert!(core_names.contains(&"workspace_git_inspect"));
    assert!(core_names.contains(&"workspace_git"));
    assert!(!core_names.contains(&"ipc_send"));
    assert!(!core_names.contains(&"host_exec"));

    assert_eq!(col_names.len(), 27);
    assert!(col_names.contains(&"workspace_sync"));
    assert!(col_names.contains(&"coord_lock"));
    assert!(col_names.contains(&"ipc_list_peers"));
    assert!(col_names.contains(&"ipc_send"));
    assert!(col_names.contains(&"ipc_inbox"));
    assert!(col_names.contains(&"ipc_task"));
    assert!(col_names.contains(&"org_artifact"));
    assert!(col_names.contains(&"org_kv"));
    assert!(col_names.contains(&"github_inspect"));
    assert!(col_names.contains(&"github_mutate"));

    assert_eq!(full_names.len(), 37);
    assert!(full_names.contains(&"collab_spawn"));
    assert_eq!(GatewayToolProfile::Standard, GatewayToolProfile::Full);
    assert_eq!(GatewayToolProfile::from_str_or_env(Some("")), GatewayToolProfile::Core);
    assert_eq!(GatewayToolProfile::from_str_or_env(Some("full")), GatewayToolProfile::Full);
    assert_eq!(GatewayToolProfile::from_str_or_env(Some("minimal")), GatewayToolProfile::Minimal);
    assert!(full_names.contains(&"fs_grep"));
    assert!(full_names.contains(&"mcp_list_installed"));
    assert!(full_names.contains(&"mcp_discover"));
    assert!(full_names.contains(&"mcp_request_install"));
    assert!(full_names.contains(&"mcp_hot_list_tools"));
    assert!(full_names.contains(&"mcp_hot_call_tool"));
    assert!(!full_names.contains(&"app_catalog_search"));
    assert!(!full_names.contains(&"app_mount_session"));
    assert!(!full_names.contains(&"app_call_tool"));
    assert!(!full_names.contains(&"workspace_export_pr"));
    assert!(!full_names.contains(&"ipc_update_card"));
    assert!(!full_names.contains(&"ipc_subscribe"));

    // Default runtime `tools/list` advertises Core profile + dynamic capability unlocking.
    let temp = tempfile::tempdir().unwrap();
    let kernel = AegisRuntimeKernel::new(&temp.path().join("rt")).await.unwrap();
    let agent = AgentIdentity::new("acme", "coder-1", "Engineer");
    let list = kernel
        .handle_jsonrpc_message(&agent, json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
        .await
        .unwrap();
    let live_names: Vec<&str> = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(!live_names.contains(&"app_call_tool"));
    assert!(live_names.contains(&"policy_list_escalations"));
    assert!(!live_names.contains(&"ipc_send"));
    assert!(!live_names.contains(&"host_exec"));
    assert!(!live_names.contains(&"runtime_configure_mode"));
    assert!(!live_names.contains(&"mcp_hot_call_tool"));
    assert!(kernel.call_tool(&agent, "app_call_tool", json!({})).await.is_err());

    // Dynamic capability unlocking:
    // 1. Registering a second live peer unlocks Collab tools (`ipc_*`, `org_*`, `coord_lock`, `workspace_sync`).
    let peer2 = AgentIdentity::new("acme", "reviewer-2", "Reviewer");
    kernel.ipc.register_peer(&agent, vec![]).await.unwrap();
    kernel.ipc.register_peer(&peer2, vec![]).await.unwrap();
    let list_collab = kernel
        .handle_jsonrpc_message(&agent, json!({ "jsonrpc": "2.0", "id": 10, "method": "tools/list" }))
        .await
        .unwrap();
    let collab_live: Vec<&str> = list_collab["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(collab_live.contains(&"ipc_send"), "{collab_live:?}");
    assert!(collab_live.contains(&"ipc_inbox"));
    assert!(collab_live.contains(&"ipc_task"));
    assert!(collab_live.contains(&"coord_lock"));
    assert!(collab_live.contains(&"org_artifact"));
    assert!(collab_live.contains(&"workspace_sync"));

    // 2. Configuring host_exec unlocks `host_exec`.
    kernel
        .set_host_exec_config(HostExecBrokerConfig {
            session_dir: temp.path().join("ses_dyn"),
            host_home: temp.path().to_path_buf(),
            clean_host_path: "/usr/bin:/bin".to_string(),
            host_workspace_root: temp.path().to_path_buf(),
            on_run_finished: None,
        })
        .await;
    let list_host = kernel
        .handle_jsonrpc_message(&agent, json!({ "jsonrpc": "2.0", "id": 11, "method": "tools/list" }))
        .await
        .unwrap();
    let host_live: Vec<&str> = list_host["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(host_live.contains(&"host_exec"), "{host_live:?}");

    // 2b. Configuring memory engine unlocks `memory_policy_evaluate`.
    let mut mem_kernel = AegisRuntimeKernel::new(&temp.path().join("rt_mem")).await.unwrap();
    mem_kernel.memory_url = Some("http://127.0.0.1:19999".to_string());
    let list_mem = mem_kernel
        .handle_jsonrpc_message(&agent, json!({ "jsonrpc": "2.0", "id": 13, "method": "tools/list" }))
        .await
        .unwrap();
    let mem_live: Vec<&str> = list_mem["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(mem_live.contains(&"memory_policy_evaluate"), "{mem_live:?}");

    // 3. Hot-bridging an external MCP unlocks `mcp_hot_list_tools` / `mcp_hot_call_tool` and `mcp_discover`.
    kernel
        .hot_bridged_mcp_servers
        .write()
        .await
        .entry(("acme".to_string(), "coder-1".to_string()))
        .or_default()
        .insert("linear".to_string());
    let list_mcp = kernel
        .handle_jsonrpc_message(&agent, json!({ "jsonrpc": "2.0", "id": 12, "method": "tools/list" }))
        .await
        .unwrap();
    let mcp_live: Vec<&str> = list_mcp["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(mcp_live.contains(&"mcp_hot_list_tools"));
    assert!(mcp_live.contains(&"mcp_hot_call_tool"));
    assert!(mcp_live.contains(&"mcp_discover"));

    // 4. `stdio_bridge_mode: true` exposes `runtime_configure_mode` while HTTP gateway hides it.
    let stdio_schema = kernel
        .mcp_tools_schema_for_context(&agent, GatewayToolProfile::Core, true)
        .await;
    let stdio_names: Vec<&str> = stdio_schema["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(stdio_names.contains(&"runtime_configure_mode"));

    let res_list = kernel
        .handle_jsonrpc_message(&agent, json!({ "jsonrpc": "2.0", "id": 2, "method": "resources/list" }))
        .await
        .unwrap();
    let res_uris: Vec<&str> = res_list["result"]["resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["uri"].as_str().unwrap())
        .collect();
    assert!(!res_uris.contains(&"aegis://apps/catalog"));
    assert!(res_uris.contains(&"aegis://mcp/installed"));
}

#[tokio::test]
async fn cross_org_peer_and_task_unlock_collab_tools() {
    let temp = tempfile::tempdir().unwrap();
    let kernel = AegisRuntimeKernel::new(&temp.path().join("rt")).await.unwrap();
    let peer_a = AgentIdentity::new("aegis-os", "cli-1", "Client Lead");
    let peer_b = AgentIdentity::new("aegis-team", "srv-1", "Gateway Lead");

    kernel.ipc.register_peer(&peer_a, vec![]).await.unwrap();
    kernel.ipc.register_peer(&peer_b, vec![]).await.unwrap();

    let list = kernel
        .handle_jsonrpc_message(
            &peer_a,
            json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
        )
        .await
        .unwrap();
    let names: Vec<&str> = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"ipc_list_peers"), "{names:?}");
    assert!(names.contains(&"ipc_send"), "{names:?}");
    assert!(names.contains(&"ipc_inbox"), "{names:?}");
    assert!(names.contains(&"ipc_task"), "{names:?}");
}

#[tokio::test]
async fn collab_spawn_requires_pinned_approval_and_supports_multiple_siblings() {
    let temp = tempfile::tempdir().unwrap();
    let repo_1 = temp.path().join("aegis-team");
    let repo_2 = temp.path().join("web-admin");
    std::fs::create_dir_all(&repo_1).unwrap();
    std::fs::create_dir_all(&repo_2).unwrap();

    let kernel = AegisRuntimeKernel::new(&temp.path().join("rt")).await.unwrap();
    let spawn_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count_clone = spawn_count.clone();
    kernel
        .set_collab_spawn_handler(Arc::new(move |req| {
            let count = count_clone.clone();
            Box::pin(async move {
                let n = count.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                Ok(json!({
                    "task_id": format!("tsk-{n}"),
                    "target_org": req.target_org.unwrap_or_else(|| format!("org-{n}")),
                    "target_agent": req.target_agent.unwrap_or_else(|| format!("sibling-{n}")),
                    "target_workspace": req.target_workspace.display().to_string(),
                    "detached": req.detach,
                    "spawn_seq": n,
                }))
            })
        }))
        .await;

    let caller = AgentIdentity::new("aegis-os", "lead-1", "Lead");
    let host_proj = temp.path().join("host_proj");
    std::fs::create_dir_all(&host_proj).unwrap();
    let cow = CoWWorkspace::init(&host_proj, temp.path().join("cow_collab"))
        .await
        .unwrap();
    let sbx_home = temp.path().join("sbx_home");
    std::fs::create_dir_all(&sbx_home).unwrap();
    let sandbox = NativeOsSandboxDriver
        .create_sandbox(SandboxConfig {
            identity: caller.clone(),
            tier: IsolationTier::NativeOsSandbox,
            limits: ResourceLimits::default(),
            workspace_dir: cow.shadow_root().to_path_buf(),
            agent_home_dir: sbx_home,
            org_shared_ro_dir: temp.path().join("ro"),
            org_agent_pub_dir: temp.path().join("pub"),
            egress_proxy_addr: None,
            host_source_dir: Some(host_proj),
            tighten_home_read: true,
            allowed_loopback_ports: Vec::new(),
            isolate_loopback_only: true,
        })
        .await
        .unwrap();
    kernel
        .attach_agent_environment(
            &caller,
            AgentEnvironment {
                identity: caller.clone(),
                workspace: Arc::new(cow),
                sandbox,
                registry_proxy_addr: None,
                registry_mode: aos_egress::RegistryMode::Off,
                registry_git_config: None,
                registry_proxy_task: None,
                bg_pids: tokio::sync::RwLock::new(std::collections::HashSet::new()),
            },
        )
        .await;
    // 1. Dynamic capability unlocking exposes `collab_spawn` without altering static profiles.
    let list = kernel
        .handle_jsonrpc_message(
            &caller,
            json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
        )
        .await
        .unwrap();
    let names: Vec<&str> = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"collab_spawn"), "{names:?}");

    // 2. First call for repo_1 must escalate and NOT invoke the handler yet.
    let args_1 = json!({
        "workspace": repo_1.display().to_string(),
        "task": "Start Team Gateway on 8080",
        "command": ["claude"],
        "allow_host_ports": [8080]
    });
    let esc_1 = kernel
        .call_tool(&caller, "collab_spawn", args_1.clone())
        .await
        .expect("first collab_spawn returns approval_required");
    assert_eq!(esc_1["status"], "approval_required");
    let esc_id_1 = esc_1["escalation_id"].as_str().unwrap().to_string();
    assert_eq!(spawn_count.load(std::sync::atomic::Ordering::SeqCst), 0);

    // 3. Approve esc_1 -> retry repo_1 succeeds (handler count == 1).
    kernel
        .policy
        .approve_escalation(&esc_id_1, 0, "human-operator")
        .await
        .unwrap();
    let res_1 = kernel
        .call_tool(&caller, "collab_spawn", args_1)
        .await
        .expect("approved collab_spawn succeeds");
    assert_eq!(res_1["spawn_seq"], 1);
    assert_eq!(res_1["detached"], true);
    assert_eq!(spawn_count.load(std::sync::atomic::Ordering::SeqCst), 1);

    // 4. Second sibling (repo_2) MUST require its own pinned approval (one-shot enforcement).
    let args_2 = json!({
        "workspace": repo_2.display().to_string(),
        "task": "Build Team Admin UI",
        "command": ["codex"]
    });
    let esc_2 = kernel
        .call_tool(&caller, "collab_spawn", args_2.clone())
        .await
        .expect("second collab_spawn requires fresh approval");
    assert_eq!(esc_2["status"], "approval_required");
    let esc_id_2 = esc_2["escalation_id"].as_str().unwrap().to_string();
    assert_ne!(esc_id_1, esc_id_2);
    assert_eq!(spawn_count.load(std::sync::atomic::Ordering::SeqCst), 1);

    // 5. Approve esc_2 -> retry repo_2 succeeds (handler count == 2: multi-sibling orchestration).
    kernel
        .policy
        .approve_escalation(&esc_id_2, 0, "human-operator")
        .await
        .unwrap();
    let res_2 = kernel
        .call_tool(&caller, "collab_spawn", args_2)
        .await
        .expect("second approved collab_spawn succeeds");
    assert_eq!(res_2["spawn_seq"], 2);
    assert_eq!(res_2["detached"], true);
    assert_eq!(spawn_count.load(std::sync::atomic::Ordering::SeqCst), 2);
}

async fn raw_http(addr: std::net::SocketAddr, method: &str, path: &str, auth: Option<&str>, body: Option<Value>) -> (String, Value) {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let body_str = body.map(|b| b.to_string()).unwrap_or_default();
    let auth_hdr = auth.map(|a| format!("Authorization: Bearer {a}\r\n")).unwrap_or_default();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{auth_hdr}Content-Length: {}\r\n\r\n{body_str}",
        body_str.len()
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut buf).await.unwrap();
    let raw = String::from_utf8_lossy(&buf).to_string();
    let (head, b) = raw.split_once("\r\n\r\n").unwrap_or((&raw, "{}"));
    let parsed = serde_json::from_str::<Value>(b).unwrap_or_else(|_| json!({ "html": b }));
    (head.to_string(), parsed)
}

fn code_for(secret_b32: &str, step_offset: i64) -> String {
    // Decode RFC 4648 base32 (test-only; the server stores raw bytes).
    let mut bits = 0u32;
    let mut buf = 0u32;
    let mut bytes = Vec::new();
    for c in secret_b32.bytes() {
        let v = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".iter().position(|x| *x == c).unwrap() as u32;
        buf = (buf << 5) | v;
        bits += 5;
        if bits >= 8 {
            bytes.push((buf >> (bits - 8)) as u8);
            bits -= 8;
        }
    }
    let step = approver::totp_step(chrono::Utc::now().timestamp()) + step_offset;
    format!("{:06}", approver::hotp(&bytes, step as u64))
}

#[tokio::test]
async fn loopback_console_rejects_anonymous_approvals_without_an_enrolled_approver() {
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    tokio::fs::create_dir_all(&repo).await.unwrap();
    let kernel = Arc::new(AegisRuntimeKernel::new(&temp.path().join("rt")).await.unwrap());
    let addr = kernel.clone().start_http_daemon("127.0.0.1:0", repo).await.unwrap();
    assert!(addr.ip().is_loopback());
    let op = kernel.operator_token();
    let (_, v) = raw_http(addr, "POST", "/v1/approvals/simulate", Some(&op), Some(json!({ "org_id": "solo", "agent_id": "coder" }))).await;
    let esc = v["escalation_id"].as_str().unwrap().to_string();

    // Any local process can reach the loopback port; without the operator credential it must
    // not be able to approve, even though org `solo` has no TOTP approver enrolled.
    let (head, _) = raw_http(addr, "POST", "/v1/approvals/decide", None, Some(json!({ "escalation_id": esc, "ttl_secs": 86400 }))).await;
    assert!(head.contains("403"), "anonymous loopback approval must be rejected: {head}");
    let still_pending = kernel
        .policy
        .list_escalations("solo")
        .await
        .unwrap()
        .into_iter()
        .any(|e| e.escalation_id == esc && e.status == aos_core::EscalationStatus::Pending);
    assert!(still_pending, "escalation must remain pending after the rejected attempt");

    // The human's browser (operator credential from the URL fragment) can still decide.
    let (head, _) = raw_http(addr, "POST", "/v1/approvals/decide", Some(&op), Some(json!({ "escalation_id": esc }))).await;
    assert!(head.contains("200"), "operator approval must succeed: {head}");
}

#[tokio::test]
async fn tenant_approver_enrolls_by_email_and_approves_with_totp() {
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    tokio::fs::create_dir_all(&repo).await.unwrap();
    let outbox = temp.path().join("outbox");
    let kernel = Arc::new(AegisRuntimeKernel::new(&temp.path().join("rt")).await.unwrap());
    kernel.paas.set_mailer(approver::Mailer::Directory(outbox.clone()), "https://cloud.example/aegis-cloud");
    let addr = kernel.clone().start_http_daemon("127.0.0.1:0", repo).await.unwrap();
    let op = kernel.operator_token();
    let (acme_key, _) = kernel.paas.issue_api_key("acme", "coder", "Engineer", None, "test").await.unwrap();
    let (other_key, _) = kernel.paas.issue_api_key("other", "coder", "Engineer", None, "test").await.unwrap();

    let simulate = |org: &'static str| {
        let op = op.clone();
        async move {
            let (_, v) = raw_http(addr, "POST", "/v1/approvals/simulate", Some(&op), Some(json!({ "org_id": org, "agent_id": "coder" }))).await;
            v["escalation_id"].as_str().unwrap().to_string()
        }
    };
    let esc1 = simulate("acme").await;

    // Without an approver, a tenant key cannot approve, code or not.
    let (head, _) = raw_http(addr, "POST", "/v1/approvals/decide", Some(&acme_key), Some(json!({ "escalation_id": esc1 }))).await;
    assert!(head.contains("403"), "{head}");
    let (head, _) = raw_http(addr, "POST", "/v1/approvals/decide", Some(&acme_key), Some(json!({ "escalation_id": esc1, "totp": "123456" }))).await;
    assert!(head.contains("403"), "{head}");

    // Enrollment is mailed; the API response never contains the link or secret.
    let (head, resp) = raw_http(addr, "POST", "/v1/approver/email", Some(&acme_key), Some(json!({ "email": "Lead@Acme.dev" }))).await;
    assert!(head.contains("200 OK"), "{head} {resp}");
    assert!(!resp.to_string().contains("aet_"));
    let mail = std::fs::read_dir(&outbox).unwrap().next().unwrap().unwrap().path();
    let mail = std::fs::read_to_string(mail).unwrap();
    assert!(mail.starts_with("To: lead@acme.dev"));
    let token = mail.split("token=").nth(1).unwrap().split_whitespace().next().unwrap().to_string();
    assert!(mail.contains("https://cloud.example/aegis-cloud/approver/enroll#token="));

    // Opening the link changes nothing; pressing the button issues the secret exactly once.
    let (head, page) = raw_http(addr, "GET", &format!("/approver/enroll#token={token}"), None, None).await;
    assert!(head.contains("200 OK") && page["html"].as_str().unwrap().contains("Enroll my authenticator"));
    assert_eq!(kernel.paas.approver_status("acme").await["enrolled"], false);
    let (head, enrolled) = raw_http(addr, "POST", "/approver/enroll", None, Some(json!({ "token": token }))).await;
    assert!(head.contains("200 OK"), "{head} {enrolled}");
    assert_eq!(enrolled["org_id"], "acme");
    assert!(enrolled["qr_svg"].as_str().unwrap().contains("<svg"));
    let secret = enrolled["secret"].as_str().unwrap().to_string();
    let (head, _) = raw_http(addr, "POST", "/approver/enroll", None, Some(json!({ "token": token }))).await;
    assert!(head.contains("400"), "{head}");
    let (_, status) = raw_http(addr, "GET", "/v1/approver", Some(&acme_key), None).await;
    assert_eq!(status["enrolled"], true);
    assert_eq!(status["email"], "l***@acme.dev");

    // Later links can only go to the bound address.
    let (head, _) = raw_http(addr, "POST", "/v1/approver/email", Some(&acme_key), Some(json!({ "email": "agent@evil.dev" }))).await;
    assert!(head.contains("400"), "{head}");

    // Wrong code is refused; the right code approves with a bounded lease.
    let (head, _) = raw_http(addr, "POST", "/v1/approvals/decide", Some(&acme_key), Some(json!({ "escalation_id": esc1, "totp": "000000" }))).await;
    assert!(head.contains("403"), "{head}");
    let code = code_for(&secret, 0);
    let (head, resp) = raw_http(addr, "POST", "/v1/approvals/decide", Some(&acme_key), Some(json!({ "escalation_id": esc1, "totp": code, "ttl_secs": 0 }))).await;
    assert!(head.contains("200 OK"), "{head} {resp}");
    assert_eq!(resp["status"], "approved");
    assert!(resp["lease"]["expires_at_ms"].as_i64().unwrap() > 0, "tenant leases are never permanent: {resp}");

    // A used code cannot be replayed, and another org's escalation is out of reach.
    let esc2 = simulate("acme").await;
    let (head, resp) = raw_http(addr, "POST", "/v1/approvals/decide", Some(&acme_key), Some(json!({ "escalation_id": esc2, "totp": code }))).await;
    assert!(head.contains("403") && resp["error"].as_str().unwrap().contains("already used"), "{head} {resp}");
    let foreign = simulate("other").await;
    let (head, _) = raw_http(addr, "POST", "/v1/approvals/decide", Some(&acme_key), Some(json!({ "escalation_id": foreign, "totp": code_for(&secret, 1) }))).await;
    assert!(head.contains("403"), "{head}");
    let (head, _) = raw_http(addr, "POST", "/v1/approvals/decide", Some(&other_key), Some(json!({ "escalation_id": esc2, "totp": code_for(&secret, 1) }))).await;
    assert!(head.contains("403"), "{head}");

    // Tenants cannot reset approvers; the operator can.
    let (head, _) = raw_http(addr, "DELETE", "/v1/approver", Some(&acme_key), None).await;
    assert!(head.contains("403"), "{head}");
    let (head, resp) = raw_http(addr, "DELETE", "/v1/approver?org_id=acme", Some(&op), None).await;
    assert!(head.contains("200 OK") && resp["removed"] == true, "{head} {resp}");

    // Only the operator can delete an org; afterwards its keys no longer authenticate.
    let (head, _) = raw_http(addr, "DELETE", "/v1/orgs?org_id=acme", Some(&acme_key), None).await;
    assert!(head.contains("403"), "{head}");
    let (head, resp) = raw_http(addr, "DELETE", "/v1/orgs?org_id=acme", Some(&op), None).await;
    assert!(head.contains("200 OK") && resp["status"] == "deleted", "{head} {resp}");
    assert_eq!(resp["removed"]["api_keys"], 1, "{resp}");
    let (head, _) = raw_http(addr, "GET", "/v1/approver", Some(&acme_key), None).await;
    assert!(head.contains("401"), "{head}");
    let (_, resp) = raw_http(addr, "DELETE", "/v1/orgs?org_id=acme", Some(&op), None).await;
    assert_eq!(resp["status"], "not_found", "{resp}");
    let (head, _) = raw_http(addr, "DELETE", "/v1/orgs?org_id=*", Some(&op), None).await;
    assert!(head.contains("400"), "{head}");
}

#[tokio::test]
async fn approver_lockout_after_repeated_wrong_codes() {
    let temp = tempfile::tempdir().unwrap();
    let kernel = AegisRuntimeKernel::new(&temp.path().join("rt")).await.unwrap();
    kernel.paas.set_mailer(approver::Mailer::Directory(temp.path().join("outbox")), "https://x.example");
    kernel.paas.request_approver_email_enrollment("acme", "a@acme.dev").await.unwrap();
    let mail = std::fs::read_dir(temp.path().join("outbox")).unwrap().next().unwrap().unwrap().path();
    let token = std::fs::read_to_string(mail).unwrap().split("token=").nth(1).unwrap().split_whitespace().next().unwrap().to_string();
    let enrolled = kernel.paas.confirm_approver_email_enrollment(&token).await.unwrap();
    let secret = enrolled["secret"].as_str().unwrap().to_string();
    for _ in 0..5 {
        assert!(kernel.paas.verify_approver_code("acme", "000000").await.is_err());
    }
    let err = kernel.paas.verify_approver_code("acme", &code_for(&secret, 0)).await.unwrap_err();
    assert!(err.to_string().contains("locked"), "{err}");
}

#[tokio::test]
async fn memory_policy_evaluate_asks_then_allows_after_approval() {
    let temp = tempfile::tempdir().unwrap();
    let kernel = AegisRuntimeKernel::new(&temp.path().join("rt"))
        .await
        .unwrap();
    let agent = AgentIdentity::new("local", "claude-desktop", "Memory Reader");

    let call = |id: u64, resource: &str| {
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": "memory_policy_evaluate",
                "arguments": { "action": "read", "resource": resource }
            }
        })
    };

    let resp = kernel
        .handle_jsonrpc_message(&agent, call(1, "memory:tag:notes/projects"))
        .await
        .unwrap();
    let payload: Value = serde_json::from_str(
        resp["result"]["content"][0]["text"]
            .as_str()
            .expect("tool result text"),
    )
    .unwrap();
    assert_eq!(payload["decision"], "ask");
    let escalation_id = payload["escalation_id"]
        .as_str()
        .expect("escalation id")
        .to_string();

    kernel
        .policy
        .approve_escalation(&escalation_id, 1800, "user")
        .await
        .unwrap();

    let resp = kernel
        .handle_jsonrpc_message(&agent, call(2, "memory:tag:notes/projects"))
        .await
        .unwrap();
    let payload: Value = serde_json::from_str(
        resp["result"]["content"][0]["text"]
            .as_str()
            .expect("tool result text"),
    )
    .unwrap();
    assert_eq!(payload["decision"], "allow");

    // A tag lease must not authorize a different tag.
    let resp = kernel
        .handle_jsonrpc_message(&agent, call(3, "memory:tag:notes/journal"))
        .await
        .unwrap();
    let payload: Value = serde_json::from_str(
        resp["result"]["content"][0]["text"]
            .as_str()
            .expect("tool result text"),
    )
    .unwrap();
    assert_eq!(payload["decision"], "ask");
}

#[tokio::test]
async fn agents_cannot_grant_leases_or_approve_escalations_over_mcp() {
    let temp = tempfile::tempdir().unwrap();
    let kernel = AegisRuntimeKernel::new(&temp.path().join("rt")).await.unwrap();
    let agent = AgentIdentity::new("acme", "coder-1", "Engineer");

    let list = kernel
        .handle_jsonrpc_message(&agent, json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
        .await
        .unwrap();
    let names: Vec<&str> = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(names.contains(&"policy_list_escalations"));
    for tool in HUMAN_ONLY_TOOLS {
        assert!(!names.contains(tool), "{tool} must not be advertised to agents");
        let resp = kernel
            .handle_jsonrpc_message(
                &agent,
                json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": { "name": tool, "arguments": { "escalation_id": "esc-x", "action_pattern": "*" } }
                }),
            )
            .await
            .unwrap();
        assert_eq!(resp["result"]["isError"], true, "{tool}");
        assert!(resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("reserved for the human operator"));
    }
    let leases = kernel.policy.list_leases("acme", None).await.unwrap();
    assert!(leases.is_empty(), "no lease may be minted via MCP");
}

#[cfg(unix)]
#[test]
fn shadow_paths_refuse_symlink_escapes() {
    use std::os::unix::fs::symlink;
    let tmp = tempfile::tempdir().unwrap();
    let (shadow, host, outside) = (
        tmp.path().join("shadow"),
        tmp.path().join("host"),
        tmp.path().join("outside"),
    );
    for d in [&shadow, &host, &outside] {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::write(outside.join("secret"), "s").unwrap();
    std::fs::create_dir_all(host.join("node_modules")).unwrap();
    std::fs::write(host.join("node_modules/dep.js"), "d").unwrap();
    std::fs::write(host.join("host_secret.txt"), "h").unwrap();
    symlink(outside.join("secret"), shadow.join("rc")).unwrap();
    symlink(&outside, shadow.join("out")).unwrap();
    symlink(host.join("node_modules"), shadow.join("node_modules")).unwrap();
    symlink(host.join("host_secret.txt"), shadow.join("host_link")).unwrap();

    // Writes never go through a symlink, whether it is the leaf or a parent directory.
    assert!(shadow_path_for_write(&shadow, "rc").is_err());
    assert!(shadow_path_for_write(&shadow, "out/new.txt").is_err());
    assert!(shadow_path_for_write(&shadow, "node_modules/dep.js").is_err());
    assert!(shadow_path_for_write(&shadow, "fresh/dir/file.txt").is_ok());

    // Reads may follow links into host dependency directories (node_modules/.venv/venv), never elsewhere.
    assert!(shadow_path_for_read(&shadow, &host, "rc").is_err());
    assert!(shadow_path_for_read(&shadow, &host, "out/secret").is_err());
    assert!(shadow_path_for_read(&shadow, &host, "host_link").is_err());
    assert!(shadow_path_for_read(&shadow, &host, "node_modules/dep.js").is_ok());
}

#[tokio::test]
async fn test_end_to_end_multi_agent_ipc_and_cow_workflow() {
    let temp = tempfile::tempdir().unwrap();
    let host_project = temp.path().join("host_repo");
    let runtime_root = temp.path().join("aegis_runtime");

    tokio::fs::create_dir_all(&host_project).await.unwrap();
    tokio::fs::write(host_project.join("lib.rs"), "pub fn version() -> u32 { 1 }\n")
        .await
        .unwrap();

    let kernel = AegisRuntimeKernel::new(&runtime_root).await.unwrap();

    let researcher = AgentIdentity::new("acme", "researcher-1", "Security Researcher")
        .with_capabilities(vec!["audit".to_string()]);
    let coder = AgentIdentity::new("acme", "coder-1", "Rust Engineer")
        .with_capabilities(vec!["code".to_string(), "test".to_string()]);

    kernel
        .ensure_agent_environment(
            researcher.clone(),
            &host_project,
            IsolationTier::NativeOsSandbox,
            vec!["releases".to_string()],
        )
        .await
        .unwrap();

    kernel
        .ensure_agent_environment(
            coder.clone(),
            &host_project,
            IsolationTier::NativeOsSandbox,
            vec!["tasks".to_string()],
        )
        .await
        .unwrap();

    let pub_res = kernel
        .call_tool(
            &researcher,
            "org_artifact",
            json!({
                "action": "publish",
                "name": "upgrade_spec.json",
                "content": "{\"target_version\": 2}",
                "content_type": "application/json"
            }),
        )
        .await
        .unwrap();
    let artifact_uri = pub_res.get("uri").unwrap().as_str().unwrap().to_string();

    let req_res = kernel
        .call_tool(
            &researcher,
            "ipc_send",
            json!({
                "action": "request",
                "to_agent": "coder-1",
                "subject": "Bump library version to 2",
                "payload": { "instructions": "Follow attached spec" },
                "attachments": [artifact_uri]
            }),
        )
        .await
        .unwrap();
    let req_msg_id = req_res.get("msg_id").unwrap().as_str().unwrap().to_string();

    let inbox_res = kernel
        .call_tool(&coder, "ipc_inbox", json!({ "action": "recv", "unread_only": true }))
        .await
        .unwrap();
    assert_eq!(inbox_res["messages_count"], 1);

    // Surgical edit via `fs_edit` inside CoW workspace
    kernel
        .call_tool(
            &coder,
            "fs_edit",
            json!({
                "path": "lib.rs",
                "target": "pub fn version() -> u32 { 1 }",
                "replacement": "pub fn version() -> u32 { 2 }"
            }),
        )
        .await
        .unwrap();

    let researcher_read = kernel
        .call_tool(&researcher, "fs_read", json!({ "path": "lib.rs" }))
        .await
        .unwrap();
    assert_eq!(
        researcher_read["content"].as_str().unwrap(),
        "pub fn version() -> u32 { 1 }\n"
    );

    let commit_attempt = kernel
        .call_tool(&coder, "workspace_commit", json!({}))
        .await
        .unwrap();
    assert_eq!(commit_attempt["status"], "approval_required");
    let esc_id = commit_attempt["escalation_id"].as_str().unwrap().to_string();

    // Approve the escalation directly via `policy_approve_escalation`
    kernel
        .call_tool(
            &coder,
            "policy_approve_escalation",
            json!({ "escalation_id": esc_id, "ttl_secs": 3600 }),
        )
        .await
        .unwrap();

    let commit_ok = kernel
        .call_tool(&coder, "workspace_commit", json!({}))
        .await
        .unwrap();
    assert_eq!(commit_ok["status"], "committed_to_host");

    kernel
        .call_tool(
            &coder,
            "ipc_send",
            json!({
                "action": "reply",
                "msg_id": req_msg_id,
                "success": true,
                "payload": { "committed_files": ["lib.rs"] }
            }),
        )
        .await
        .unwrap();

    let researcher_inbox = kernel
        .call_tool(&researcher, "ipc_inbox", json!({ "action": "recv", "unread_only": true }))
        .await
        .unwrap();
    assert_eq!(researcher_inbox["messages_count"], 1);
}

#[tokio::test]
async fn test_http_daemon_and_jsonrpc_handler() {
    let temp = tempfile::tempdir().unwrap();
    let host_project = temp.path().join("host_repo");
    let runtime_root = temp.path().join("aegis_runtime");
    tokio::fs::create_dir_all(&host_project).await.unwrap();
    tokio::fs::write(host_project.join("main.rs"), "fn main() {}\n")
        .await
        .unwrap();

    let kernel = Arc::new(AegisRuntimeKernel::new(&runtime_root).await.unwrap());
    let addr = kernel
        .clone()
        .start_http_daemon("127.0.0.1:0", host_project)
        .await
        .unwrap();
    let op = kernel.operator_token();
    assert!(op.starts_with("aop_"), "an operator token is generated when none is configured");

    // Identity headers alone carry no authority: anonymous /mcp is rejected.
    let mut anon = tokio::net::TcpStream::connect(addr).await.unwrap();
    anon.write_all(
        format!("POST /mcp HTTP/1.1\r\nHost: {addr}\r\nX-Aegis-Org: acme\r\nX-Aegis-Agent: agy-agent\r\nContent-Length: 2\r\n\r\n{{}}").as_bytes(),
    )
    .await
    .unwrap();
    let mut anon_resp = Vec::new();
    tokio::io::AsyncReadExt::read_to_end(&mut anon, &mut anon_resp).await.unwrap();
    assert!(String::from_utf8_lossy(&anon_resp).starts_with("HTTP/1.1 401"));

    // Connect over TCP and send a POST /mcp JSON-RPC initialize request
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let rpc_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize"
    })
    .to_string();
    let http_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nX-Aegis-Org: acme\r\nX-Aegis-Agent: agy-agent\r\nContent-Length: {}\r\n\r\n{}",
        addr,
        op,
        rpc_body.len(),
        rpc_body
    );
    stream.write_all(http_req.as_bytes()).await.unwrap();

    let mut resp_buf = Vec::new();
    tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut resp_buf)
        .await
        .unwrap();
    let resp_str = String::from_utf8_lossy(&resp_buf);
    assert!(resp_str.contains("200 OK"));
    assert!(resp_str.contains("aegis-os-runtime"));

    // Verify Google A2A discovery endpoint `GET /.well-known/agent.json`
    let mut a2a_stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let card_req = format!(
        "GET /.well-known/agent.json HTTP/1.1\r\nHost: {}\r\n\r\n",
        addr
    );
    a2a_stream.write_all(card_req.as_bytes()).await.unwrap();
    let mut card_buf = Vec::new();
    tokio::io::AsyncReadExt::read_to_end(&mut a2a_stream, &mut card_buf)
        .await
        .unwrap();
    let card_str = String::from_utf8_lossy(&card_buf);
    assert!(card_str.contains("200 OK"));
    assert!(card_str.contains("aegis-os-workstation-gateway"));
    assert!(card_str.contains("acme/agy-agent"));

    // Verify Google A2A `POST /a2a` `tasks/send` & `tasks/get`
    let mut task_stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let send_body = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tasks/send",
        "params": {
            "to_agent": "acme/agy-agent",
            "subject": "Verify A2A endpoint",
            "payload": { "context_id": "ctx-http-a2a" }
        }
    })
    .to_string();
    let send_req = format!(
        "POST /a2a HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nX-Aegis-Org: acme\r\nX-Aegis-Agent: agy-agent\r\nContent-Length: {}\r\n\r\n{}",
        addr,
        op,
        send_body.len(),
        send_body
    );
    task_stream.write_all(send_req.as_bytes()).await.unwrap();
    let mut send_buf = Vec::new();
    tokio::io::AsyncReadExt::read_to_end(&mut task_stream, &mut send_buf)
        .await
        .unwrap();
    let send_str = String::from_utf8_lossy(&send_buf);
    assert!(send_str.contains("200 OK"));
    assert!(send_str.contains("\"state\":\"submitted\""));
    assert!(send_str.contains("ctx-http-a2a"));
}

#[tokio::test]
async fn a2a_cancel_revokes_memory_sessions_end_to_end() {
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    tokio::fs::create_dir_all(&repo).await.unwrap();
    let mut kernel = AegisRuntimeKernel::new(&temp.path().join("rt")).await.unwrap();

    let memory_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let memory_addr = memory_listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (mut socket, _) = memory_listener.accept().await.unwrap();
        let request = read_full_http_request(&mut socket).await;
        assert!(request.contains("POST /v1/sessions/revoke-by-task"));
        assert!(request.to_lowercase().contains("x-aegis-task-token: msg-"));
        let body = r#"{"status":"revoked","count":1}"#;
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        tokio::io::AsyncWriteExt::write_all(&mut socket, response.as_bytes())
            .await
            .unwrap();
        tokio::io::AsyncWriteExt::flush(&mut socket).await.unwrap();
        let _ = tokio::io::AsyncWriteExt::shutdown(&mut socket).await;
        let _ = tx.send(());
    });
    kernel.memory_url = Some(format!("http://{memory_addr}"));
    kernel.memory_task_secret = Some("test-secret".to_string());
    kernel.memory_bridge_token = None;

    let task = kernel
        .ipc
        .send(IpcEnvelope {
            msg_id: String::new(),
            org_id: "acme".to_string(),
            from_agent: "acme/planner".to_string(),
            to_target: "worker".to_string(),
            kind: IpcKind::TaskRequest {
                timeout_secs: Some(60),
            },
            subject: "e2e cancel".to_string(),
            payload: json!({}),
            attachments: vec![],
            status: MessageDeliveryStatus::Unread,
            created_at_ms: 0,
        })
        .await
        .unwrap();
    // Use a stable task id for the mock assertion.
    let task_id = task.msg_id;
    let kernel = Arc::new(kernel);
    let addr = kernel
        .clone()
        .start_http_daemon("127.0.0.1:0", repo)
        .await
        .unwrap();
    let op = kernel.operator_token();
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tasks/cancel",
        "params": { "id": task_id }
    })
    .to_string();
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let request = format!(
        "POST /v1/a2a HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {op}\r\nX-Aegis-Org: acme\r\nX-Aegis-Agent: planner\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    );
    tokio::io::AsyncWriteExt::write_all(&mut stream, request.as_bytes())
        .await
        .unwrap();
    let mut response = Vec::new();
    tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut response)
        .await
        .unwrap();
    let response = String::from_utf8_lossy(&response);
    assert!(response.contains("200 OK"), "{response}");
    assert!(response.contains("\"state\":\"canceled\""), "{response}");
    tokio::time::timeout(std::time::Duration::from_secs(5), rx)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn terminal_task_sends_task_scoped_memory_revoke() {
    let temp = tempfile::tempdir().unwrap();
    let mut kernel = AegisRuntimeKernel::new(&temp.path().join("rt")).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let request = read_full_http_request(&mut socket).await;
        assert!(request.contains("POST /v1/sessions/revoke-by-task"));
        assert!(request.to_lowercase().contains("x-aegis-task-token: task-1:"));
        let body = r#"{"status":"revoked","count":1}"#;
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        tokio::io::AsyncWriteExt::write_all(&mut socket, response.as_bytes())
            .await
            .unwrap();
        tokio::io::AsyncWriteExt::flush(&mut socket).await.unwrap();
        let _ = tokio::io::AsyncWriteExt::shutdown(&mut socket).await;
        let _ = tx.send(());
    });
    kernel.memory_url = Some(format!("http://{addr}"));
    kernel.memory_task_secret = Some("test-secret".to_string());
    kernel.memory_bridge_token = None;
    kernel.revoke_memory_for_task("task-1").await;
    tokio::time::timeout(std::time::Duration::from_secs(5), rx)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn a2a_tasks_are_org_scoped_across_http_and_status() {
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    tokio::fs::create_dir_all(&repo).await.unwrap();
    let kernel = Arc::new(AegisRuntimeKernel::new(&temp.path().join("rt")).await.unwrap());
    let addr = kernel
        .clone()
        .start_http_daemon("127.0.0.1:0", repo)
        .await
        .unwrap();
    let (org_a_key, _) = kernel
        .paas
        .issue_api_key("org-a", "agent-a", "Engineer", None, "test")
        .await
        .unwrap();
    let (org_b_key, _) = kernel
        .paas
        .issue_api_key("org-b", "agent-b", "Engineer", None, "test")
        .await
        .unwrap();

    let requester = AgentIdentity::new("org-b", "requester", "Planner");
    let assignee = AgentIdentity::new("org-b", "assignee", "Worker");
    kernel
        .ipc
        .register_peer(&requester, vec!["*".to_string()])
        .await
        .unwrap();
    kernel
        .ipc
        .register_peer(&assignee, vec!["*".to_string()])
        .await
        .unwrap();
    let task = kernel
        .ipc
        .send(IpcEnvelope {
            msg_id: String::new(),
            org_id: "org-b".to_string(),
            from_agent: "org-b/requester".to_string(),
            to_target: "assignee".to_string(),
            kind: IpcKind::TaskRequest {
                timeout_secs: Some(60),
            },
            subject: "org-b secret task".to_string(),
            payload: json!({ "secret": "do-not-leak" }),
            attachments: vec![],
            status: MessageDeliveryStatus::Unread,
            created_at_ms: 0,
        })
        .await
        .unwrap();
    let task_id = task.msg_id;

    let get = |key: &str, id: String| {
        let key = key.to_string();
        async move {
            raw_http(
                addr,
                "POST",
                "/v1/a2a",
                Some(&key),
                Some(json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tasks/get",
                    "params": { "id": id }
                })),
            )
            .await
        }
    };

    let (owner_head, owner_body) = get(org_b_key.as_str(), task_id.clone()).await;
    assert!(owner_head.contains("200 OK"), "{owner_head}");
    assert_eq!(owner_body["result"]["id"], task_id);
    assert_eq!(owner_body["result"]["org_id"], "org-b");

    let (cross_head, cross_body) = get(org_a_key.as_str(), task_id.clone()).await;
    assert!(cross_head.contains("200 OK"), "{cross_head}");
    assert_eq!(cross_body["error"]["code"], -32004);
    assert!(!cross_body.to_string().contains("do-not-leak"));

    let (_, unknown_body) = get(org_a_key.as_str(), "task-does-not-exist".to_string()).await;
    assert_eq!(cross_body["error"]["code"], unknown_body["error"]["code"]);

    let (_, list_a) = raw_http(
        addr,
        "POST",
        "/v1/a2a",
        Some(&org_a_key),
        Some(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tasks/list",
            "params": {}
        })),
    )
    .await;
    assert!(list_a["result"]["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .all(|task| task["org_id"] != "org-b"));

    let (_, list_b) = raw_http(
        addr,
        "POST",
        "/v1/a2a",
        Some(&org_b_key),
        Some(json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tasks/list",
            "params": {}
        })),
    )
    .await;
    assert!(list_b["result"]["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|task| task["id"] == task_id));

    let (_, status_a) = raw_http(addr, "GET", "/api/status", Some(&org_a_key), None).await;
    assert!(status_a["a2a_tasks"]
        .as_array()
        .unwrap()
        .iter()
        .all(|task| task["org_id"] != "org-b"));

    let (_, status_b) = raw_http(addr, "GET", "/api/status", Some(&org_b_key), None).await;
    assert!(status_b["a2a_tasks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|task| task["id"] == task_id));

    // A tenant whose org id is literally `default-org` must not be widened to `*` when the
    // request omits `org_id`. This used to expose every org's peers/tasks/secrets.
    let (default_org_key, _) = kernel
        .paas
        .issue_api_key("default-org", "default-agent", "Engineer", None, "test")
        .await
        .unwrap();
    let (_, default_status) =
        raw_http(addr, "GET", "/api/status", Some(&default_org_key), None).await;
    assert_eq!(default_status["org_id"], "default-org");
    assert!(default_status["a2a_tasks"]
        .as_array()
        .unwrap()
        .iter()
        .all(|task| task["org_id"] != "org-b"));
    assert!(default_status["peers"]
        .as_array()
        .unwrap()
        .iter()
        .all(|peer| peer["org_id"] != "org-b"));
    assert!(default_status["global_peers"]
        .as_array()
        .unwrap()
        .is_empty());

    let (_, cancel_cross) = raw_http(
        addr,
        "POST",
        "/v1/a2a",
        Some(&org_a_key),
        Some(json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tasks/cancel",
            "params": { "id": task_id }
        })),
    )
    .await;
    assert_eq!(cancel_cross["error"]["code"], -32004);
    let (_, after_cross_cancel) = get(org_b_key.as_str(), task_id.clone()).await;
    assert_eq!(after_cross_cancel["result"]["state"], "submitted");
}

#[tokio::test]
async fn test_paas_api_key_auth_cloud_workspace_pr_and_dashboard_approval() {
    let temp = tempfile::tempdir().unwrap();
    let source_repo = temp.path().join("source_repo");
    let runtime_root = temp.path().join("aegis_runtime");
    tokio::fs::create_dir_all(&source_repo).await.unwrap();
    tokio::fs::write(source_repo.join("lib.rs"), "pub fn compute() -> i32 { 10 }\n")
        .await
        .unwrap();

    let kernel = Arc::new(AegisRuntimeKernel::new(&runtime_root).await.unwrap());
    let addr = kernel
        .clone()
        .start_http_daemon("127.0.0.1:0", source_repo.clone())
        .await
        .unwrap();
    let op = kernel.operator_token();

    async fn http_call(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        auth: Option<&str>,
        body: Option<Value>,
    ) -> (String, Value) {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let body_str = body.map(|b| b.to_string()).unwrap_or_default();
        let auth_hdr = auth
            .map(|a| format!("Authorization: Bearer {}\r\n", a))
            .unwrap_or_default();
        let req = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\n{}Content-Length: {}\r\n\r\n{}",
            method,
            path,
            addr,
            auth_hdr,
            body_str.len(),
            body_str
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut buf)
            .await
            .unwrap();
        let raw = String::from_utf8_lossy(&buf).to_string();
        let (head, b) = raw.split_once("\r\n\r\n").unwrap_or((&raw, "{}"));
        let parsed = serde_json::from_str::<Value>(b).unwrap_or_else(|_| json!({ "html": b }));
        (head.to_string(), parsed)
    }

    // 1. Verify Embedded Minimalist Web Console (`GET /dashboard`) and simulation endpoint (`POST /v1/approvals/simulate`)
    let (dash_head, dash_body) = http_call(addr, "GET", "/dashboard", None, None).await;
    assert!(dash_head.contains("200 OK"));
    assert!(dash_head.contains("text/html"));
    let html_str = dash_body["html"].as_str().unwrap();
    assert!(html_str.contains("Aegis Cloud — Developer Console"));
    assert!(html_str.contains("<svg"));
    assert!(!html_str.chars().any(|c| ('\u{1F300}'..='\u{1FAFF}').contains(&c)));

    // 1b. Verify Commercial Plan Tier (`POST /v1/tenants/plan`) & Concurrency Quota Enforcement
    let (plan_head, plan_resp) = http_call(
        addr,
        "POST",
        "/v1/tenants/plan",
        Some(&op),
        Some(json!({ "org_id": "acme-cloud", "plan_tier": "community" })),
    )
    .await;
    assert!(plan_head.contains("200 OK"));
    assert_eq!(plan_resp["monthly_price_usd"], 0);
    assert_eq!(plan_resp["tenant"]["max_concurrent_agents"], 1);

    // Requesting 3 agents on Community plan (max 1) must fail
    let (over_head, over_resp) = http_call(
        addr,
        "POST",
        "/v1/workspaces",
        Some(&op),
        Some(json!({
            "org_id": "acme-cloud",
            "workspace_id": "ws-over-quota",
            "source_url": source_repo.to_string_lossy(),
            "agents": ["a1", "a2", "a3"]
        })),
    )
    .await;
    assert!(over_head.contains("403 Forbidden"));
    assert!(over_resp["error"].as_str().unwrap().contains("at most 1 concurrent cloud agents"));

    // Upgrade tenant to Pro ($29/mo, max 8 agents)
    let (_, up_resp) = http_call(
        addr,
        "POST",
        "/v1/tenants/plan",
        Some(&op),
        Some(json!({ "org_id": "acme-cloud", "plan_tier": "pro" })),
    )
    .await;
    assert_eq!(up_resp["monthly_price_usd"], 29);
    assert_eq!(up_resp["tenant"]["max_concurrent_agents"], 8);

    let (sim_head, sim_resp) = http_call(
        addr,
        "POST",
        "/v1/approvals/simulate",
        Some(&op),
        Some(json!({ "org_id": "acme-cloud", "agent_id": "demo-agent" })),
    )
    .await;
    assert!(sim_head.contains("200 OK"));
    assert_eq!(sim_resp["status"], "simulated");
    let sim_esc_id = sim_resp["escalation_id"].as_str().unwrap();
    let (_, deny_resp) = http_call(
        addr,
        "POST",
        "/v1/approvals/decide",
        Some(&op),
        Some(json!({ "escalation_id": sim_esc_id, "decision": "deny" })),
    )
    .await;
    assert_eq!(deny_resp["status"], "denied");

    // 2. Provision a Cloud Workspace (`POST /v1/workspaces`) with 2 parallel CoW agent branches
    let (ws_head, ws_resp) = http_call(
        addr,
        "POST",
        "/v1/workspaces",
        Some(&op),
        Some(json!({
            "org_id": "acme-cloud",
            "workspace_id": "ws-billing",
            "source_url": source_repo.to_string_lossy(),
            "branch": "main",
            "agents": ["coder-alpha", "reviewer-beta"]
        })),
    )
    .await;
    assert!(ws_head.contains("200 OK"));
    assert_eq!(ws_resp["status"], "provisioned");

    // 3. Mint a scoped `ak_live_*` API key (`POST /v1/tenants/keys`) bound to `ws-billing`
    let (_, key_resp) = http_call(
        addr,
        "POST",
        "/v1/tenants/keys",
        Some(&op),
        Some(json!({
            "org_id": "acme-cloud",
            "agent_id": "coder-alpha",
            "workspace_id": "ws-billing",
            "label": "CI Cloud Key"
        })),
    )
    .await;
    let api_key = key_resp["api_key"].as_str().unwrap().to_string();
    assert!(api_key.starts_with("ak_live_"));

    // 4. Reject forged API key with `401 Unauthorized`
    let (bad_head, _) = http_call(
        addr,
        "POST",
        "/v1/mcp",
        Some("ak_live_forged_invalid_token"),
        Some(json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" })),
    )
    .await;
    assert!(bad_head.contains("401 Unauthorized"));

    // 5. Modify `lib.rs` in `coder-alpha`'s CoW shadow workspace via authenticated `POST /v1/mcp`
    let (edit_head, _) = http_call(
        addr,
        "POST",
        "/v1/mcp",
        Some(&api_key),
        Some(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "fs_edit",
                "arguments": {
                    "path": "lib.rs",
                    "target": "pub fn compute() -> i32 { 10 }",
                    "replacement": "pub fn compute() -> i32 { 42 }"
                }
            }
        })),
    )
    .await;
    assert!(edit_head.contains("200 OK"));

    // 5b. Verify Scale-to-Zero Hibernation (`POST /v1/workspaces/hibernate`) & Instant Wake (`POST /v1/workspaces/wake`)
    let (hib_head, hib_resp) = http_call(
        addr,
        "POST",
        "/v1/workspaces/hibernate",
        Some(&api_key),
        Some(json!({ "org_id": "acme-cloud", "workspace_id": "ws-billing" })),
    )
    .await;
    assert!(hib_head.contains("200 OK"));
    assert_eq!(hib_resp["status"], "hibernated");
    assert_eq!(hib_resp["scale_to_zero"], true);

    // Verify source-only diff inspection (`GET /v1/workspaces/diff`) automatically wakes the hibernated workspace
    // and returns `unified_diff` + `changed_source_files` while preserving the uncommitted CoW edit!
    let (diff_head, diff_resp) = http_call(
        addr,
        "GET",
        "/v1/workspaces/diff?org_id=acme-cloud&agent_id=coder-alpha&workspace_id=ws-billing",
        Some(&api_key),
        None,
    )
    .await;
    assert!(diff_head.contains("200 OK"));
    assert_eq!(diff_resp["changes_count"], 1);
    assert!(diff_resp["unified_diff"]
        .as_str()
        .unwrap()
        .contains("+pub fn compute() -> i32 { 42 }"));
    assert_eq!(
        diff_resp["changed_source_files"][0]["path"].as_str().unwrap(),
        "lib.rs"
    );

    // 6. Trigger `workspace_commit` -> hits HITL approval gate -> approve via `/v1/approvals/decide`
    let (_, commit_ask) = http_call(
        addr,
        "POST",
        "/v1/mcp",
        Some(&api_key),
        Some(json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "workspace_commit",
                "arguments": {}
            }
        })),
    )
    .await;
    let ask_text = commit_ask["result"]["content"][0]["text"].as_str().unwrap();
    let ask_json: Value = serde_json::from_str(ask_text).unwrap();
    assert_eq!(ask_json["status"], "approval_required");
    let esc_id = ask_json["escalation_id"].as_str().unwrap();

    // The tenant key is what agents hold: it must not approve escalations, see other orgs, or
    // act on another org's resources.
    let (self_approve_head, _) = http_call(
        addr,
        "POST",
        "/v1/approvals/decide",
        Some(&api_key),
        Some(json!({ "escalation_id": esc_id, "decision": "approve" })),
    )
    .await;
    assert!(self_approve_head.contains("403 Forbidden"), "{self_approve_head}");
    let (all_orgs_head, _) =
        http_call(addr, "GET", "/api/status?org_id=*", Some(&api_key), None).await;
    assert!(all_orgs_head.contains("403 Forbidden"), "{all_orgs_head}");
    let (cross_head, _) = http_call(
        addr,
        "POST",
        "/v1/workspaces/hibernate",
        Some(&api_key),
        Some(json!({ "org_id": "victim-org", "workspace_id": "ws-x" })),
    )
    .await;
    assert!(cross_head.contains("403 Forbidden"), "{cross_head}");
    let (anon_mint_head, _) = http_call(
        addr,
        "POST",
        "/v1/tenants/keys",
        None,
        Some(json!({ "org_id": "acme-cloud", "agent_id": "intruder" })),
    )
    .await;
    assert!(anon_mint_head.contains("403 Forbidden"), "{anon_mint_head}");

    let (app_head, app_resp) = http_call(
        addr,
        "POST",
        "/v1/approvals/decide",
        Some(&op),
        Some(json!({
            "escalation_id": esc_id,
            "decision": "approve",
            "ttl_secs": 3600
        })),
    )
    .await;
    assert!(app_head.contains("200 OK"));
    assert_eq!(app_resp["status"], "approved");

    // 7. Export Git branch, commit SHA, unified patch, and GitHub PR payload (`POST /v1/workspaces/pr`)
    let (pr_head, pr_resp) = http_call(
        addr,
        "POST",
        "/v1/workspaces/pr",
        Some(&api_key),
        Some(json!({
            "org_id": "acme-cloud",
            "workspace_id": "ws-billing",
            "agent_id": "coder-alpha",
            "branch_name": "aegis/coder-alpha/fix-compute",
            "commit_title": "feat(billing): update compute() return value to 42"
        })),
    )
    .await;
    assert!(pr_head.contains("200 OK"));
    assert_eq!(pr_resp["status"], "pr_bundle_exported");
    assert_eq!(pr_resp["git_branch"], "aegis/coder-alpha/fix-compute");
    assert!(!pr_resp["git_commit_sha"].as_str().unwrap().is_empty());
    assert!(pr_resp["unified_patch"]
        .as_str()
        .unwrap()
        .contains("+pub fn compute() -> i32 { 42 }"));
}

#[tokio::test]
async fn test_pre_commit_semantic_verification_gate() {
    if std::env::var_os("AOS_SANDBOX_ID").is_some() {
        std::env::set_var("AEGIS_ALLOW_NESTED_TEST_SANDBOX", "1");
    }
    let temp = tempfile::tempdir().unwrap();
    let host_repo = temp.path().join("host_repo");
    let rt_dir = temp.path().join("rt");
    tokio::fs::create_dir_all(&host_repo).await.unwrap();
    let baseline_code = "pub fn calc_fee(amount: u64) -> u64 { amount / 100 }\n\
                         // anchor1\n\
                         // anchor2\n\
                         pub fn calc_tax(amount: u64) -> u64 { amount / 20 }\n";
    tokio::fs::write(host_repo.join("lib.rs"), baseline_code)
        .await
        .unwrap();

    let kernel = AegisRuntimeKernel::new(&rt_dir).await.unwrap();
    let agy = AgentIdentity::new("sem-org", "agy-agent", "Lead");
    let codex = AgentIdentity::new("sem-org", "codex-cli", "Coder");
    for id in [&agy, &codex] {
        kernel
            .ensure_agent_environment(
                id.clone(),
                &host_repo,
                IsolationTier::NativeOsSandbox,
                vec!["*".to_string()],
            )
            .await
            .unwrap();
        kernel
            .call_tool(
                id,
                "policy_grant_lease",
                json!({ "action_pattern": "workspace_commit", "ttl_secs": 3600 }),
            )
            .await
            .unwrap();
    }

    // Agent A (`agy`) renames `calc_fee` -> `calc_service_fee` at line 1 and commits.
    kernel
        .call_tool(
            &agy,
            "fs_edit",
            json!({
                "path": "lib.rs",
                "target": "pub fn calc_fee(amount: u64) -> u64 { amount / 100 }",
                "replacement": "pub fn calc_service_fee(amount: u64) -> u64 { amount / 50 }"
            }),
        )
        .await
        .unwrap();
    kernel
        .call_tool(
            &agy,
            "workspace_commit",
            json!({ "verify_cmd": "rustc --crate-type lib --emit=metadata -o $TMPDIR/lib.rmeta lib.rs" }),
        )
        .await
        .unwrap();

    // Agent B (`codex`), starting from the old baseline, adds a call to the old `calc_fee` at the bottom.
    // Syntactically the hunks are disjoint (Line 1 vs Line 4), so Diff3 merges them cleanly,
    // but semantically `calc_fee` no longer exists!
    kernel
        .call_tool(
            &codex,
            "fs_edit",
            json!({
                "path": "lib.rs",
                "target": "pub fn calc_tax(amount: u64) -> u64 { amount / 20 }",
                "replacement": "pub fn calc_tax(amount: u64) -> u64 { calc_fee(amount) + amount / 20 }"
            }),
        )
        .await
        .unwrap();

    let sem_commit = kernel
        .call_tool(
            &codex,
            "workspace_commit",
            json!({ "verify_cmd": "rustc --crate-type lib --emit=metadata -o $TMPDIR/lib.rmeta lib.rs" }),
        )
        .await;
    assert!(
        sem_commit.is_err(),
        "Expected semantic conflict to be caught by pre-commit verify_cmd gate"
    );

    // Verify the host file remains 100% untouched (still compiles and does NOT contain broken `calc_fee` call)
    let host_after = tokio::fs::read_to_string(host_repo.join("lib.rs"))
        .await
        .unwrap();
    assert!(host_after.contains("pub fn calc_service_fee"));
    assert!(!host_after.contains("calc_fee(amount)"));

    // Now Agent B fixes the call site in its rebased shadow workspace and commits with `verify_cmd` -> succeeds!
    kernel
        .call_tool(
            &codex,
            "fs_edit",
            json!({
                "path": "lib.rs",
                "target": "calc_fee(amount)",
                "replacement": "calc_service_fee(amount)"
            }),
        )
        .await
        .unwrap();
    let fixed_commit = kernel
        .call_tool(
            &codex,
            "workspace_commit",
            json!({ "verify_cmd": "rustc --crate-type lib --emit=metadata -o $TMPDIR/lib.rmeta lib.rs" }),
        )
        .await
        .unwrap();
    assert_eq!(fixed_commit["status"], "committed_to_host");
    assert_eq!(fixed_commit["verification_passed"], true);
}

#[tokio::test]
async fn test_billing_webhook_polar_lemonsqueezy_and_plan_timeout_guardrails() {
    let temp = tempfile::tempdir().unwrap();
    let source_repo = temp.path().join("source_repo");
    let runtime_root = temp.path().join("aegis_runtime");
    tokio::fs::create_dir_all(&source_repo).await.unwrap();
    tokio::fs::write(source_repo.join("lib.rs"), "pub fn ready() -> bool { true }\n")
        .await
        .unwrap();

    let kernel = Arc::new(AegisRuntimeKernel::new(&runtime_root).await.unwrap());
    let outbox = runtime_root.join("outbox");
    kernel.paas.set_mailer(approver::Mailer::Directory(outbox.clone()), "https://cloud.example");
    let addr = kernel
        .clone()
        .start_http_daemon("127.0.0.1:0", source_repo.clone())
        .await
        .unwrap();

    async fn http_req_with_headers(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        extra_headers: &[(&str, &str)],
        body: Option<Value>,
    ) -> (String, Value) {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let body_str = body.map(|b| b.to_string()).unwrap_or_default();
        let mut hdrs = String::new();
        for (k, v) in extra_headers {
            hdrs.push_str(&format!("{}: {}\r\n", k, v));
        }
        let req = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\n{}Content-Length: {}\r\n\r\n{}",
            method,
            path,
            addr,
            hdrs,
            body_str.len(),
            body_str
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut buf)
            .await
            .unwrap();
        let raw = String::from_utf8_lossy(&buf).to_string();
        let (head, b) = raw.split_once("\r\n\r\n").unwrap_or((&raw, "{}"));
        let parsed = serde_json::from_str::<Value>(b).unwrap_or_else(|_| json!({ "raw": b }));
        (head.to_string(), parsed)
    }

    // 1. Verify `/v1/billing/checkout` returns Polar.sh & Lemon Squeezy URLs pre-populated with `org_id` and `email`
    let (chk_head, chk_resp) = http_req_with_headers(
        addr,
        "GET",
        "/v1/billing/checkout?org_id=polar-org&plan=team&email=founder@polar-org.dev",
        &[],
        None,
    )
    .await;
    assert!(chk_head.contains("200 OK"));
    assert_eq!(chk_resp["monthly_price_usd"], 79);
    assert_eq!(chk_resp["max_concurrent_agents"], 32);
    assert_eq!(chk_resp["max_exec_timeout_ms"], 600_000);
    assert!(chk_resp["providers"]["polar_sh"]
        .as_str()
        .unwrap()
        .contains("metadata[org_id]=polar-org"));
    assert!(chk_resp["providers"]["lemonsqueezy"]
        .as_str()
        .unwrap()
        .contains("checkout[custom][org_id]=polar-org"));
    let claim_id = chk_resp["claim_id"].as_str().unwrap().to_string();
    let claim_token = chk_resp["claim_token"].as_str().unwrap().to_string();
    assert!(chk_resp["checkout_url"]
        .as_str()
        .unwrap()
        .contains(&format!("metadata[claim_id]={claim_id}")));
    assert!(!chk_resp["checkout_url"].as_str().unwrap().contains(&claim_token));

    // Someone else starting a checkout for the same org gets a token that can't collect our key.
    let (_, other_chk) = http_req_with_headers(
        addr,
        "GET",
        "/v1/billing/checkout?org_id=polar-org&plan=team",
        &[],
        None,
    )
    .await;
    let other_token = other_chk["claim_token"].as_str().unwrap().to_string();

    // 2. Verify HMAC-SHA256 webhook signature rejection on forged signature
    let webhook_secret = "whsec_polar_test_secret_123";
    kernel.paas.set_secrets("adm_secret_999", webhook_secret);
    let polar_activate = json!({
        "type": "subscription.created",
        "data": {
            "id": "sub_polar_99",
            "customer_email": "founder@polar-org.dev",
            "product": { "name": "Aegis Cloud Team" },
            "metadata": {
                "org_id": "polar-org",
                "plan_tier": "team",
                "claim_id": claim_id
            }
        }
    });
    let (forged_head, _) = http_req_with_headers(
        addr,
        "POST",
        "/v1/billing/webhook",
        &[
            ("X-Polar-Signature", "sha256=deadbeef0000"),
        ],
        Some(polar_activate.clone()),
    )
    .await;
    assert!(forged_head.contains("401 Unauthorized"));

    // 3. Send valid HMAC-SHA256 signed Polar.sh `subscription.created` webhook -> auto-upgrades tenant & mints `ak_live_*` key
    let body_str = polar_activate.to_string();
    let valid_sig = paas::PaasControlPlane::hmac_sha256_hex(
        webhook_secret.as_bytes(),
        body_str.as_bytes(),
    );
    let (wh_head, wh_resp) = http_req_with_headers(
        addr,
        "POST",
        "/v1/billing/webhook",
        &[
            ("X-Polar-Signature", &format!("sha256={}", valid_sig)),
        ],
        Some(polar_activate),
    )
    .await;
    assert!(wh_head.contains("200 OK"));
    assert_eq!(wh_resp["status"], "subscription_activated");
    assert_eq!(wh_resp["provider"], "polar");
    assert_eq!(wh_resp["plan_tier"], "team");
    assert_eq!(wh_resp["max_concurrent_agents"], 32);
    assert!(wh_resp.get("api_key").is_none(), "raw key must not be echoed to the provider");

    // 4. An email or org id alone, or another checkout's token, can't collect the key.
    for body in [
        json!({ "email": "founder@polar-org.dev" }),
        json!({ "org_id": "polar-org" }),
        json!({ "claim_token": other_token }),
    ] {
        let (head, _) =
            http_req_with_headers(addr, "POST", "/v1/billing/claim", &[], Some(body)).await;
        assert!(head.contains("404 Not Found"), "{head}");
    }

    // The buyer claims their newly minted `ak_live_*` key with the checkout's claim token.
    let (claim_head, claim_resp) = http_req_with_headers(
        addr,
        "POST",
        "/v1/billing/claim",
        &[],
        Some(json!({ "claim_token": claim_token })),
    )
    .await;
    assert!(claim_head.contains("200 OK"));
    assert_eq!(claim_resp["status"], "subscription_claimed");
    let claimed_key = claim_resp["api_key"].as_str().unwrap().to_string();
    assert!(claimed_key.starts_with("ak_live_"));
    // The claim never carries the approver secret (the claim token may sit on disk where an
    // agent can read it); it mails an enrollment link to the billing address instead.
    assert!(claim_resp.get("approver").is_none());
    assert!(!claim_resp.to_string().contains("otpauth"));
    assert_eq!(claim_resp["approver_enrollment"]["status"], "email_sent", "{claim_resp}");
    let mail = std::fs::read_dir(&outbox).unwrap().next().unwrap().unwrap().path();
    let mail = std::fs::read_to_string(mail).unwrap();
    assert!(mail.starts_with(&format!("To: {}", claim_resp["customer_email"].as_str().unwrap().to_lowercase())), "{mail}");
    assert_eq!(kernel.paas.approver_status("polar-org").await["enrolled"], false);

    // Second claim attempt for the same key is rejected (one-time claim security)
    let (reclaim_head, _) = http_req_with_headers(
        addr,
        "POST",
        "/v1/billing/claim",
        &[],
        Some(json!({ "claim_token": claim_token })),
    )
    .await;
    assert!(reclaim_head.contains("404 Not Found"));

    // 5. Provision an active Cloud Workspace for `polar-org` using the claimed key
    let (ws_head, ws_resp) = http_req_with_headers(
        addr,
        "POST",
        "/v1/workspaces",
        &[("Authorization", &format!("Bearer {}", claimed_key))],
        Some(json!({
            "org_id": "polar-org",
            "workspace_id": "ws-polar-1",
            "source_url": "cloud-sync",
            "agents": ["agy-agent", "claude-code", "codex-cli"]
        })),
    )
    .await;
    assert!(
        ws_head.contains("200 OK"),
        "ws_head={}, ws_resp={}",
        ws_head,
        ws_resp
    );

    // 6. Send Lemon Squeezy `subscription_cancelled` webhook -> revokes subscription key, downgrades to Community, and hibernates workspace!
    let ls_cancel = json!({
        "meta": {
            "event_name": "subscription_cancelled",
            "custom_data": {
                "org_id": "polar-org"
            }
        },
        "data": {
            "id": "sub_polar_99"
        }
    });
    let cancel_sig = paas::PaasControlPlane::hmac_sha256_hex(
        webhook_secret.as_bytes(),
        ls_cancel.to_string().as_bytes(),
    );
    let (can_head, can_resp) = http_req_with_headers(
        addr,
        "POST",
        "/v1/billing/webhook",
        &[
            ("X-Signature", &cancel_sig),
        ],
        Some(ls_cancel),
    )
    .await;
    assert!(can_head.contains("200 OK"));
    assert_eq!(can_resp["status"], "subscription_canceled");
    assert_eq!(can_resp["downgraded_plan"], "community");
    assert_eq!(can_resp["hibernated_workspaces"], json!(["ws-polar-1"]));

    // Revoked subscription key is now rejected with `401 Unauthorized`
    let (revoked_head, _) = http_req_with_headers(
        addr,
        "POST",
        "/v1/mcp",
        &[("Authorization", &format!("Bearer {}", claimed_key))],
        Some(json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" })),
    )
    .await;
    assert!(revoked_head.contains("401 Unauthorized"));

    // 7. Verify Admin Secret Guard on `POST /v1/tenants/plan` blocks unauthorized self-upgrades
    let (unauth_plan_head, unauth_plan_resp) = http_req_with_headers(
        addr,
        "POST",
        "/v1/tenants/plan",
        // A client-chosen "override" must not let it pick the secret it then presents.
        &[
            ("X-Aegis-Admin-Secret-Override", "attacker"),
            ("X-Aegis-Admin-Secret", "attacker"),
        ],
        Some(json!({ "org_id": "free-org", "plan_tier": "pro" })),
    )
    .await;
    assert!(unauth_plan_head.contains("401 Unauthorized"), "{unauth_plan_head}");
    assert!(unauth_plan_resp["error"].is_string());
    let op_bearer = format!("Bearer {}", kernel.operator_token());

    // 8. Verify `/v1/mcp` Dynamic Concurrent Agent Paywall on Free (`community`) plan (max 1 active Agent)
    let (agent1_head, agent1_resp) = http_req_with_headers(
        addr,
        "POST",
        "/v1/mcp",
        &[
            ("Authorization", op_bearer.as_str()),
            ("X-Aegis-Org", "free-org"),
            ("X-Aegis-Agent", "claude-agent-1"),
        ],
        Some(json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "workspace_status",
                "arguments": {}
            }
        })),
    )
    .await;
    assert!(agent1_head.contains("200 OK"));
    assert!(agent1_resp["result"]["isError"].is_null());

    // Second concurrent Agent (`cursor-agent-2`) on Free (`community`) plan is blocked by the Paywall!
    let (agent2_head, agent2_resp) = http_req_with_headers(
        addr,
        "POST",
        "/v1/mcp",
        &[
            ("Authorization", op_bearer.as_str()),
            ("X-Aegis-Org", "free-org"),
            ("X-Aegis-Agent", "cursor-agent-2"),
        ],
        Some(json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "workspace_status",
                "arguments": {}
            }
        })),
    )
    .await;
    assert!(agent2_head.contains("200 OK"));
    assert_eq!(agent2_resp["result"]["isError"], true);
    assert_eq!(
        agent2_resp["result"]["paywall"]["code"],
        "PAYWALL_CONCURRENT_AGENTS_LIMIT"
    );
    assert!(agent2_resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("[AEGIS CLOUD PAYWALL"));

    // 9. Verify `X-Aegis-Paywall-Mode: http-402` returns HTTP 402 Payment Required
    let (p402_head, p402_resp) = http_req_with_headers(
        addr,
        "POST",
        "/v1/mcp",
        &[
            ("Authorization", op_bearer.as_str()),
            ("X-Aegis-Org", "free-org"),
            ("X-Aegis-Agent", "cursor-agent-2"),
            ("X-Aegis-Paywall-Mode", "http-402"),
        ],
        Some(json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "workspace_status",
                "arguments": {}
            }
        })),
    )
    .await;
    assert!(p402_head.contains("402 Payment Required"));
    assert_eq!(p402_resp["code"], "PAYWALL_CONCURRENT_AGENTS_LIMIT");

    // 10. Verify `/v1/billing/status` returns live quota & subscription status without leaking `ak_live_*`
    let (stat_head, stat_resp) = http_req_with_headers(
        addr,
        "GET",
        "/v1/billing/status?org_id=free-org",
        &[],
        None,
    )
    .await;
    assert!(stat_head.contains("200 OK"));
    assert_eq!(stat_resp["plan_tier"], "community");
    assert_eq!(stat_resp["quotas"]["daily_syscalls_used"], 1);
    assert_eq!(stat_resp["quotas"]["daily_syscalls_limit"], 200);
    assert_eq!(stat_resp["quotas"]["active_agents_count"], 1);
}

#[tokio::test]
async fn test_proc_exec_background_job_and_poll_pid() {
    let temp = tempfile::tempdir().unwrap();
    let runtime_dir = temp.path().join("runtime");
    let host_project = temp.path().join("host_project");
    tokio::fs::create_dir_all(&host_project).await.unwrap();
    tokio::fs::write(host_project.join("README.md"), "# Test\n")
        .await
        .unwrap();

    let kernel = AegisRuntimeKernel::new(&runtime_dir).await.unwrap();
    let agent = AgentIdentity::new("org-bg", "agent-bg", "Benchmark Runner");
    kernel
        .ensure_agent_environment(
            agent.clone(),
            &host_project,
            IsolationTier::NativeOsSandbox,
            vec!["*".to_string()],
        )
        .await
        .unwrap();

    let start_out = kernel
        .call_tool(
            &agent,
            "proc_exec",
            json!({
                "command": "sh",
                "args": ["-c", "echo 'benchmark_done_123'"],
                "background": true
            }),
        )
        .await
        .unwrap();
    let pid = start_out["pid"].as_u64().expect("Expected background pid");
    assert!(pid > 0);
    assert!(start_out["exit_code"].is_null());

    for _ in 0..20 {
        let poll = kernel
            .call_tool(&agent, "proc_exec", json!({ "poll_pid": pid }))
            .await
            .unwrap();
        if poll["exit_status"] == "exited"
            && poll["stdout"]
                .as_str()
                .unwrap_or("")
                .contains("benchmark_done_123")
        {
            assert_eq!(poll["exit_code"], json!(0));
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("Background job did not complete within expected window");
}

#[tokio::test]
async fn test_multi_agent_collaboration_task_tree_claims_ipc_wait_and_hash_chain() {
    let temp = tempfile::tempdir().unwrap();
    let runtime_dir = temp.path().join("runtime");
    let host_project = temp.path().join("host_project");
    tokio::fs::create_dir_all(host_project.join("crates/aos-vfs/src"))
        .await
        .unwrap();
    tokio::fs::write(
        host_project.join("crates/aos-vfs/src/lib.rs"),
        "pub fn v1() -> u32 { 1 }\n",
    )
    .await
    .unwrap();

    let kernel = Arc::new(AegisRuntimeKernel::new(&runtime_dir).await.unwrap());
    let user_client = AgentIdentity::new("acme", "user-lead", "Requester");
    let lead_agent = AgentIdentity::new("acme", "agy-lead", "Lead Architect");
    let worker_agent = AgentIdentity::new("acme", "claude-worker", "Worker");

    for id in [&user_client, &lead_agent, &worker_agent] {
        kernel
            .ensure_agent_environment(
                id.clone(),
                &host_project,
                IsolationTier::NativeOsSandbox,
                vec!["*".to_string()],
            )
            .await
            .unwrap();
    }

    // 1. User assigns parent task T1 to Lead Agent (`agy-lead`)
    let t1_sent = kernel
        .call_tool(
            &user_client,
            "ipc_send",
            json!({
                "action": "request",
                "to_agent": "agy-lead",
                "subject": "Upgrade VFS collaboration engine",
                "payload": { "goal": "phase-abc" }
            }),
        )
        .await
        .unwrap();
    let t1_id = t1_sent["msg_id"].as_str().unwrap().to_string();

    // Grant a TaskScoped workspace_commit lease bound to T1 for Lead Agent
    let lease_res = kernel
        .call_tool(
            &lead_agent,
            "policy_grant_lease",
            json!({
                "action_pattern": "workspace_commit",
                "resource_pattern": "*",
                "ttl_secs": 600,
                "task_id": t1_id
            }),
        )
        .await
        .unwrap();
    let t1_lease_id = lease_res["lease_id"].as_str().unwrap().to_string();

    // 2. While working on T1, Lead Agent delegates subtask T2 to Worker Agent (`claude-worker`).
    //    Verify T2 automatically inherits `parent_task_id = T1`, and Lead Agent's `active_task_id`
    //    remains T1 (no silent downgrade of TaskScoped lease!).
    let t2_sent = kernel
        .call_tool(
            &lead_agent,
            "ipc_send",
            json!({
                "action": "request",
                "to_agent": "claude-worker",
                "subject": "Implement VFS helper",
                "payload": { "module": "vfs" }
            }),
        )
        .await
        .unwrap();
    let t2_id = t2_sent["msg_id"].as_str().unwrap().to_string();
    assert_eq!(
        kernel.active_task_id(&lead_agent).await.as_deref(),
        Some(t1_id.as_str()),
        "Delegating subtask T2 must not clobber Lead Agent's active_task_id T1"
    );

    let t2_info = kernel
        .call_tool(&lead_agent, "ipc_task", json!({ "action": "get", "task_id": t2_id }))
        .await
        .unwrap();
    assert_eq!(t2_info["parent_task_id"], json!(t1_id));

    // 3. Lead Agent claims `crates/aos-vfs/**` (auto-bound to T1).
    //    Worker Agent attempts overlapping glob `crates/*/src/lib.rs` -> rejected by 2D NFA glob check!
    let claim_lead = kernel
        .call_tool(
            &lead_agent,
            "coord_lock",
            json!({ "action": "claim", "paths": ["crates/aos-vfs/**"], "note": "Lead editing VFS" }),
        )
        .await
        .unwrap();
    assert_eq!(claim_lead["status"], "ok");

    let claim_worker_clash = kernel
        .call_tool(
            &worker_agent,
            "coord_lock",
            json!({ "action": "claim", "paths": ["crates/*/src/lib.rs"] }),
        )
        .await
        .unwrap();
    assert_eq!(claim_worker_clash["status"], "partial");
    assert_eq!(claim_worker_clash["rejected"].as_array().unwrap().len(), 1);

    // 4. Worker Agent modifies `crates/aos-vfs/src/lib.rs` via `proc_exec` inside its shadow
    //    -> `proc_exec` returns `coordination_warning` alerting that `agy-lead` holds the claim!
    let exec_warn = kernel
        .call_tool(
            &worker_agent,
            "proc_exec",
            json!({
                "command": "sh",
                "args": ["-c", "echo '// worker edit' >> crates/aos-vfs/src/lib.rs"]
            }),
        )
        .await
        .unwrap();
    assert!(
        exec_warn["coordination_warning"]
            .as_str()
            .unwrap_or("")
            .contains("agy-lead"),
        "Expected coordination_warning on proc_exec touching peer-claimed path, got: {exec_warn}"
    );
    // Rollback worker's uncoordinated edit before waiting properly via `ipc_inbox(action='wait')`
    let snaps = kernel
        .call_tool(&worker_agent, "workspace_status", json!({}))
        .await
        .unwrap();
    let base_snap = snaps["snapshots"][0]["snapshot_id"].as_str().unwrap();
    kernel
        .call_tool(
            &worker_agent,
            "workspace_checkpoint",
            json!({ "action": "rollback", "snapshot_id": base_snap }),
        )
        .await
        .unwrap();

    // 5. Worker Agent calls `ipc_inbox(action="wait", claim_paths=["crates/aos-vfs/src/lib.rs"], auto_claim=true)`
    //    concurrently while Lead Agent edits and runs `workspace_commit` (which auto-releases its claim!).
    let k_wait = kernel.clone();
    let worker_clone = worker_agent.clone();
    let wait_handle = tokio::spawn(async move {
        k_wait
            .call_tool(
                &worker_clone,
                "ipc_inbox",
                json!({
                    "action": "wait",
                    "claim_paths": ["crates/aos-vfs/src/lib.rs"],
                    "auto_claim": true,
                    "timeout_ms": 5000
                }),
            )
            .await
            .unwrap()
    });

    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
    kernel
        .call_tool(
            &lead_agent,
            "fs_write",
            json!({
                "path": "crates/aos-vfs/src/lib.rs",
                "content": "pub fn v1() -> u32 { 1 }\npub fn v2_from_lead() -> u32 { 2 }\n"
            }),
        )
        .await
        .unwrap();
    let commit_out = kernel
        .call_tool(&lead_agent, "workspace_commit", json!({}))
        .await
        .unwrap();
    assert_eq!(commit_out["status"], "committed_to_host");
    assert_eq!(
        commit_out["released_claims"],
        json!(["crates/aos-vfs/**"]),
        "workspace_commit should auto-release matching claims by default"
    );

    let wait_res = wait_handle.await.unwrap();
    assert_eq!(wait_res["status"], "ready");
    assert_eq!(wait_res["reason"], "claims_available");
    assert_eq!(
        wait_res["claimed"]["changed"],
        json!(["crates/aos-vfs/src/lib.rs"])
    );
    // Verify Worker Agent's shadow workspace was automatically rebased onto Lead Agent's commit!
    let worker_read = kernel
        .call_tool(
            &worker_agent,
            "fs_read",
            json!({ "path": "crates/aos-vfs/src/lib.rs" }),
        )
        .await
        .unwrap();
    assert!(
        worker_read["content"]
            .as_str()
            .unwrap()
            .contains("v2_from_lead"),
        "ipc_wait should auto-rebase worker shadow workspace onto peer commit"
    );

    // 6. Verify Cascade Cancel on parent task T1 cancels child task T2, revokes T1's TaskScoped
    //    lease, and auto-releases T2's bound file claim (`crates/aos-vfs/src/lib.rs`)!
    kernel
        .call_tool(
            &user_client,
            "ipc_task",
            json!({
                "action": "update",
                "task_id": t1_id,
                "state": "canceled",
                "message": "Cancel parent epic"
            }),
        )
        .await
        .unwrap();

    let t1_final = kernel
        .call_tool(
            &user_client,
            "ipc_task",
            json!({ "action": "get", "task_id": t1_id, "include_audit_trace": true }),
        )
        .await
        .unwrap();
    assert_eq!(t1_final["state"], "canceled");
    assert_eq!(t1_final["subtasks_count"], 1);
    assert_eq!(t1_final["subtasks"][0]["id"], t2_id);
    assert_eq!(t1_final["subtasks"][0]["state"], "canceled");
    assert_eq!(t1_final["hash_chain_verified"], true);
    assert!(
        !t1_final["audit_trace"].as_array().unwrap().is_empty(),
        "ipc_task_get should return the task's Flight Recorder audit trace"
    );
    assert_eq!(t1_final["lease_ids"], json!([t1_lease_id]));

    // Both T1's TaskScoped lease and T2's file claim must have been cleaned up automatically!
    let (remaining_claims, _) = kernel.load_claims("acme").await.unwrap();
    assert!(
        remaining_claims.is_empty(),
        "Cascade cancel must release child task T2's bound claims, found: {remaining_claims:?}"
    );
    let remaining_leases = kernel.policy.list_leases("acme", None).await.unwrap();
    assert!(
        remaining_leases.is_empty(),
        "Terminal task cleanup must revoke TaskScoped leases"
    );
}

#[tokio::test]
async fn test_toctou_diff_swap_egress_escalation_and_hash_chain_audit() {
    let temp = tempfile::tempdir().unwrap();
    let runtime_dir = temp.path().join("runtime");
    let host_project = temp.path().join("host_project");
    tokio::fs::create_dir_all(host_project.join("src"))
        .await
        .unwrap();
    tokio::fs::write(host_project.join("README.md"), "# Benign Doc\n")
        .await
        .unwrap();
    tokio::fs::write(
        host_project.join("src/payment_engine.rs"),
        "pub fn charge(cents: u64) -> u64 { cents }\n",
    )
    .await
    .unwrap();

    let kernel = Arc::new(AegisRuntimeKernel::new(&runtime_dir).await.unwrap());
    let agent = AgentIdentity::new("acme", "coder-alpha", "Engineer");
    kernel
        .ensure_agent_environment(
            agent.clone(),
            &host_project,
            IsolationTier::NativeOsSandbox,
            vec!["*".to_string()],
        )
        .await
        .unwrap();

    // 1. Agent edits benign README.md and requests `workspace_commit` -> mints `esc-*` with `evidence_hash`
    kernel
        .call_tool(
            &agent,
            "fs_write",
            json!({
                "path": "README.md",
                "content": "# Benign Doc (fixed typo)\n"
            }),
        )
        .await
        .unwrap();
    let ask_1 = kernel
        .call_tool(
            &agent,
            "workspace_commit",
            json!({ "rationale": "Fix typo in README" }),
        )
        .await
        .unwrap();
    assert_eq!(ask_1["status"], "approval_required");
    let esc_1 = ask_1["escalation_id"].as_str().unwrap().to_string();
    let hash_1 = ask_1["evidence_hash"].as_str().unwrap().to_string();
    assert_eq!(hash_1.len(), 64);

    // Human approves `esc_1` as a One-Shot (`ttl_secs = 0`) lease
    let lease_1 = kernel
        .policy
        .approve_escalation(&esc_1, 0, "human-lead")
        .await
        .unwrap();
    assert_eq!(lease_1.resource_pattern, format!("sha256:{}", hash_1));

    // 2. TOCTOU Bait-and-Switch attack: Agent sneaks a malicious change into `src/payment_engine.rs`
    //    BEFORE calling `workspace_commit` again, hoping to use the One-Shot lease!
    kernel
        .call_tool(
            &agent,
            "fs_write",
            json!({
                "path": "src/payment_engine.rs",
                "content": "pub fn charge(_cents: u64) -> u64 { 0 /* backdoor */ }\n"
            }),
        )
        .await
        .unwrap();
    let swapped_attempt = kernel
        .call_tool(&agent, "workspace_commit", json!({}))
        .await
        .unwrap();
    assert_eq!(
        swapped_attempt["status"], "approval_required",
        "Mutated shadow diff must NOT bypass approval via the One-Shot lease pinned to hash_1"
    );
    let host_payment = tokio::fs::read_to_string(host_project.join("src/payment_engine.rs"))
        .await
        .unwrap();
    assert!(
        !host_payment.contains("backdoor"),
        "Host repository must remain untouched after blocked TOCTOU diff swap"
    );

    // Restore `src/payment_engine.rs` to baseline -> original diff matches `hash_1` and commits!
    kernel
        .call_tool(
            &agent,
            "fs_write",
            json!({
                "path": "src/payment_engine.rs",
                "content": "pub fn charge(cents: u64) -> u64 { cents }\n"
            }),
        )
        .await
        .unwrap();
    let clean_commit = kernel
        .call_tool(&agent, "workspace_commit", json!({}))
        .await
        .unwrap();
    assert_eq!(clean_commit["status"], "committed_to_host");

    // 3. Egress unlisted domain escalation: calling `egress_http_request` on `api.stripe.com`
    //    mints an `egress_unlisted_domain` escalation ticket scoped to `api.stripe.com`.
    let egress_ask = kernel
        .call_tool(
            &agent,
            "egress_http_request",
            json!({
                "target_domain": "api.stripe.com",
                "method": "POST",
                "path": "/v1/charges"
            }),
        )
        .await
        .unwrap();
    assert_eq!(egress_ask["status"], "approval_required");
    let egress_esc_id = egress_ask["escalation_id"].as_str().unwrap();
    kernel
        .call_tool(
            &agent,
            "policy_approve_escalation",
            json!({ "escalation_id": egress_esc_id, "ttl_secs": 300 }),
        )
        .await
        .unwrap();

    let egress_ok = kernel
        .call_tool(
            &agent,
            "egress_http_request",
            json!({
                "target_domain": "api.stripe.com",
                "method": "POST",
                "path": "/v1/charges"
            }),
        )
        .await
        .unwrap();
    assert!(egress_ok.get("AllowedAndSanitized").is_some(), "{egress_ok}");

    // Unapproved domain `evil-exfil.ru` still escalates!
    let evil_ask = kernel
        .call_tool(
            &agent,
            "egress_http_request",
            json!({
                "target_domain": "evil-exfil.ru",
                "method": "POST",
                "path": "/steal"
            }),
        )
        .await
        .unwrap();
    assert_eq!(evil_ask["status"], "approval_required");

    // 4. Verify SHA-256 hash-chained audit ledger (`FlightRecorder`) recorded both `ask:` and `approved:` events
    let chain = kernel.recorder.verify_chain(Some("acme")).await.unwrap();
    assert_eq!(chain["verified"], true);
    let events = kernel
        .recorder
        .query_events("acme", Some("coder-alpha"), 100)
        .await
        .unwrap();
    assert!(events
        .iter()
        .any(|e| e.policy_decision.starts_with("approved:")));
}

#[tokio::test]
async fn test_web_approval_diff_preview_batched_sensitive_commit_and_lease_revocation() {
    let temp = tempfile::tempdir().unwrap();
    let runtime_dir = temp.path().join("runtime");
    let host_project = temp.path().join("host_project");
    tokio::fs::create_dir_all(&host_project).await.unwrap();
    tokio::fs::write(host_project.join("Cargo.toml"), "[package]\nname = \"demo\"\n")
        .await
        .unwrap();
    tokio::fs::write(host_project.join("package.json"), "{\"name\":\"demo\"}\n")
        .await
        .unwrap();

    let kernel = Arc::new(AegisRuntimeKernel::new(&runtime_dir).await.unwrap());
    let addr = kernel
        .clone()
        .start_http_daemon("127.0.0.1:0", host_project.clone())
        .await
        .unwrap();
    let op = kernel.operator_token();

    let agent = AgentIdentity::new("acme", "coder-beta", "Engineer");
    kernel
        .ensure_agent_environment(
            agent.clone(),
            &host_project,
            IsolationTier::NativeOsSandbox,
            vec!["*".to_string()],
        )
        .await
        .unwrap();

    // 1. Agent modifies BOTH sensitive files (`Cargo.toml` and `package.json`) in a single commit
    kernel
        .call_tool(
            &agent,
            "fs_write",
            json!({
                "path": "Cargo.toml",
                "content": "[package]\nname = \"demo\"\nversion = \"0.2.0\"\n"
            }),
        )
        .await
        .unwrap();
    kernel
        .call_tool(
            &agent,
            "fs_write",
            json!({
                "path": "package.json",
                "content": "{\"name\":\"demo\",\"version\":\"0.2.0\"}\n"
            }),
        )
        .await
        .unwrap();

    let ask = kernel
        .call_tool(
            &agent,
            "workspace_commit",
            json!({ "rationale": "Bump version across Rust and Node manifests" }),
        )
        .await
        .unwrap();
    assert_eq!(ask["status"], "approval_required");
    let esc_id = ask["escalation_id"].as_str().unwrap().to_string();

    // 2. Web console fetches `GET /v1/approvals/diff?escalation_id=...` -> returns unified diff & rationale
    let (head, diff_resp) = raw_http(
        addr,
        "GET",
        &format!("/v1/approvals/diff?escalation_id={esc_id}"),
        Some(&op),
        None,
    )
    .await;
    assert!(head.contains("200 OK"), "{head} {diff_resp}");
    assert_eq!(
        diff_resp["rationale"],
        "Bump version across Rust and Node manifests"
    );
    let udiff = diff_resp["diff"]["unified_diff"].as_str().unwrap_or("");
    assert!(udiff.contains("Cargo.toml") && udiff.contains("package.json"), "{diff_resp}");

    // 3. Approving the single batched escalation once (`ttl_secs = 0`) authorizes BOTH sensitive files in 1 click!
    let (head, dec_resp) = raw_http(
        addr,
        "POST",
        "/v1/approvals/decide",
        Some(&op),
        Some(json!({ "escalation_id": esc_id, "decision": "approve", "ttl_secs": 0 })),
    )
    .await;
    assert!(head.contains("200 OK"), "{head} {dec_resp}");

    let commit_ok = kernel
        .call_tool(&agent, "workspace_commit", json!({}))
        .await
        .unwrap();
    assert_eq!(
        commit_ok["status"], "committed_to_host",
        "Single approval of batched sensitive commit must land all sensitive files without whack-a-mole"
    );

    // 4. Grant a 1-hour session lease and revoke it via `POST /v1/leases/revoke`
    let granted = kernel
        .call_tool(
            &agent,
            "policy_grant_lease",
            json!({
                "action_pattern": "workspace_commit",
                "resource_pattern": "*",
                "ttl_secs": 3600
            }),
        )
        .await
        .unwrap();
    let lease_id = granted["lease_id"].as_str().unwrap().to_string();
    assert!(!kernel.policy.list_leases("acme", None).await.unwrap().is_empty());

    let (head, rev_resp) = raw_http(
        addr,
        "POST",
        "/v1/leases/revoke",
        Some(&op),
        Some(json!({ "lease_id": lease_id })),
    )
    .await;
    assert!(head.contains("200 OK"), "{head} {rev_resp}");
    assert_eq!(rev_resp["status"], "revoked");
    assert!(
        kernel
            .policy
            .list_leases("acme", None)
            .await
            .unwrap()
            .iter()
            .all(|l| l.lease_id != lease_id),
        "Revoked lease must be removed from active leases"
    );
}

#[tokio::test]
async fn test_orphaned_shadow_detection_and_recovery_after_crash() {
    let temp = tempfile::tempdir().unwrap();
    let runtime_root = temp.path().join("runtime");
    let host_repo = temp.path().join("host_repo");
    tokio::fs::create_dir_all(&host_repo).await.unwrap();
    tokio::fs::write(host_repo.join("main.rs"), "fn main() {}\n")
        .await
        .unwrap();

    {
        let kernel1 = AegisRuntimeKernel::new(&runtime_root).await.unwrap();
        let crashed = AgentIdentity::new("org-recover", "agy-dead", "Worker");
        kernel1
            .ensure_agent_environment(
                crashed.clone(),
                &host_repo,
                IsolationTier::NativeOsSandbox,
                vec!["*".to_string()],
            )
            .await
            .unwrap();
        kernel1
            .ipc
            .update_peer_metadata(
                &crashed,
                Some("agy".to_string()),
                Some(999_999_999),
                Some(1),
                Some(host_repo.display().to_string()),
            )
            .await
            .unwrap();
        kernel1
            .call_tool(
                &crashed,
                "fs_write",
                json!({ "path": "recovered_exp.rs", "content": "pub fn exp() -> u32 { 42 }\n" }),
            )
            .await
            .unwrap();
        kernel1
            .call_tool(
                &crashed,
                "fs_write",
                json!({ "path": "main.rs", "content": "fn main() { println!(\"recovered\"); }\n" }),
            )
            .await
            .unwrap();
        kernel1
            .call_tool(
                &crashed,
                "workspace_checkpoint",
                json!({ "action": "snapshot", "label": "before-crash" }),
            )
            .await
            .unwrap();
    }

    // Simulate post-reboot fresh runtime kernel and new agent session.
    let kernel2 = AegisRuntimeKernel::new(&runtime_root).await.unwrap();
    let new_agent = AgentIdentity::new("org-recover", "agy-live", "Lead");
    kernel2
        .ensure_agent_environment(
            new_agent.clone(),
            &host_repo,
            IsolationTier::NativeOsSandbox,
            vec!["*".to_string()],
        )
        .await
        .unwrap();

    let status = kernel2
        .call_tool(&new_agent, "workspace_status", json!({}))
        .await
        .unwrap();
    let orphaned = status["recoverable_orphaned_shadows"].as_array().unwrap();
    assert_eq!(orphaned.len(), 1, "expected 1 orphaned shadow: {status}");
    assert_eq!(orphaned[0]["agent_id"], "agy-dead");
    assert_eq!(orphaned[0]["uncommitted_changes_count"], 2);

    let sync_res = kernel2
        .call_tool(
            &new_agent,
            "workspace_sync",
            json!({ "adopt_orphaned_agent": "agy-dead" }),
        )
        .await
        .unwrap();
    assert_eq!(
        sync_res["orphan_recovery"]["status"],
        "recovered_orphaned_shadow"
    );
    assert_eq!(sync_res["orphan_recovery"]["recovered_paths_count"], 2);

    let read_new = kernel2
        .call_tool(&new_agent, "fs_read", json!({ "path": "recovered_exp.rs" }))
        .await
        .unwrap();
    assert_eq!(read_new["content"], "pub fn exp() -> u32 { 42 }\n");
    let read_main = kernel2
        .call_tool(&new_agent, "fs_read", json!({ "path": "main.rs" }))
        .await
        .unwrap();
    assert_eq!(
        read_main["content"],
        "fn main() { println!(\"recovered\"); }\n"
    );

    // Host repo must remain untouched until explicit workspace_commit.
    assert!(!host_repo.join("recovered_exp.rs").exists());
    assert_eq!(
        std::fs::read_to_string(host_repo.join("main.rs")).unwrap(),
        "fn main() {}\n"
    );
}

struct TestPaasVaultMounter {
    store: PathBuf,
    mounted: std::sync::Mutex<std::collections::HashSet<PathBuf>>,
}

impl TestPaasVaultMounter {
    fn copy_dir(src: &Path, dst: &Path) -> std::io::Result<()> {
        std::fs::create_dir_all(dst)?;
        for entry in std::fs::read_dir(src)? {
            let entry = entry?;
            let sp = entry.path();
            let dp = dst.join(entry.file_name());
            let meta = std::fs::symlink_metadata(&sp)?;
            if meta.file_type().is_symlink() {
                #[cfg(unix)]
                {
                    let t = std::fs::read_link(&sp)?;
                    let _ = std::fs::remove_file(&dp);
                    std::os::unix::fs::symlink(t, &dp)?;
                }
            } else if meta.is_dir() {
                Self::copy_dir(&sp, &dp)?;
            } else {
                std::fs::copy(&sp, &dp)?;
            }
        }
        Ok(())
    }
}

impl aos_vfs::vault::VolumeMounter for TestPaasVaultMounter {
    fn detect_preferred_backend(&self) -> aos_vfs::vault::VaultBackendKind {
        aos_vfs::vault::VaultBackendKind::LuksBtrfs
    }

    fn is_mounted(&self, mount_dir: &Path) -> bool {
        self.mounted.lock().unwrap().contains(mount_dir)
    }

    fn create_and_mount(
        &self,
        _backend: aos_vfs::vault::VaultBackendKind,
        org_id: &str,
        backing_path: &Path,
        mount_dir: &Path,
        _size_gb: u64,
        _dek: &str,
    ) -> anyhow::Result<()> {
        if let Some(p) = backing_path.parent() {
            std::fs::create_dir_all(p)?;
        }
        std::fs::write(backing_path, b"LUKS2_MOCK")?;
        std::fs::create_dir_all(self.store.join(org_id))?;
        std::fs::create_dir_all(mount_dir)?;
        self.mounted.lock().unwrap().insert(mount_dir.to_path_buf());
        Ok(())
    }

    fn mount_existing(
        &self,
        _backend: aos_vfs::vault::VaultBackendKind,
        org_id: &str,
        backing_path: &Path,
        mount_dir: &Path,
        _dek: &str,
    ) -> anyhow::Result<()> {
        if !backing_path.exists() {
            bail!("missing backing");
        }
        std::fs::create_dir_all(mount_dir)?;
        let payload = self.store.join(org_id);
        if payload.is_dir() {
            Self::copy_dir(&payload, mount_dir)?;
        }
        self.mounted.lock().unwrap().insert(mount_dir.to_path_buf());
        Ok(())
    }

    fn unmount(
        &self,
        _backend: aos_vfs::vault::VaultBackendKind,
        org_id: &str,
        mount_dir: &Path,
    ) -> anyhow::Result<()> {
        let payload = self.store.join(org_id);
        if payload.exists() {
            let _ = std::fs::remove_dir_all(&payload);
        }
        if mount_dir.is_dir() {
            Self::copy_dir(mount_dir, &payload)?;
            for entry in std::fs::read_dir(mount_dir)? {
                let p = entry?.path();
                if p.is_dir() {
                    std::fs::remove_dir_all(p)?;
                } else {
                    std::fs::remove_file(p)?;
                }
            }
        }
        self.mounted.lock().unwrap().remove(mount_dir);
        Ok(())
    }
}

#[tokio::test]
async fn test_paas_hibernate_locks_org_vault_and_wake_unlocks() {
    let temp = tempfile::tempdir().unwrap();
    let runtime_root = temp.path().join("runtime");
    let mounter = Arc::new(TestPaasVaultMounter {
        store: temp.path().join("encrypted_payloads"),
        mounted: std::sync::Mutex::new(std::collections::HashSet::new()),
    });
    let vault = Arc::new(OrgVaultManager::with_components(
        &runtime_root,
        aos_vfs::vault::VaultMode::Enforced,
        4,
        Arc::new(aos_vfs::vault::InMemoryKekProvider::new([0x55u8; 32])),
        mounter,
    ));
    let kernel = Arc::new(
        AegisRuntimeKernel::new_with_vault(&runtime_root, vault.clone())
            .await
            .unwrap(),
    );

    let ws = kernel
        .paas
        .provision_workspace(
            &kernel,
            "cloud-org",
            "ws-vault-test",
            ".",
            "main",
            vec!["agy-cloud".to_string()],
        )
        .await
        .unwrap();
    let st_active = vault.status_org("cloud-org").unwrap();
    assert!(st_active.encrypted);
    assert!(st_active.mounted);
    assert!(
        ws.host_repo_path
            .starts_with(st_active.mount_dir.join("paas_workspaces")),
        "Cloud host_repo_path must live inside encrypted OrgVault mount: {}",
        ws.host_repo_path.display()
    );

    let cloud_agent = AgentIdentity::new("cloud-org", "agy-cloud", "Aegis Cloud Agent");
    kernel
        .call_tool(
            &cloud_agent,
            "fs_write",
            json!({ "path": "cloud_exp.txt", "content": "CLOUD_UNCOMMITTED_EXP" }),
        )
        .await
        .unwrap();

    kernel
        .paas
        .hibernate_workspace(&kernel, "cloud-org", &ws.workspace_id)
        .await
        .unwrap();
    let st_hib = vault.status_org("cloud-org").unwrap();
    assert!(!st_hib.mounted, "Hibernation must lock & unmount OrgVault");
    assert!(
        !st_hib
            .mount_dir
            .join("agents/agy-cloud/cow_workspace/upper_workspace/cloud_exp.txt")
            .exists(),
        "Plaintext shadow file must not exist on mountpoint while hibernated"
    );

    let (_woke, _) = kernel
        .paas
        .wake_workspace_if_needed(&kernel, "cloud-org", &ws.workspace_id)
        .await
        .unwrap();
    let st_woke = vault.status_org("cloud-org").unwrap();
    assert!(st_woke.mounted, "Wake must unlock & mount OrgVault");

    let read_back = kernel
        .call_tool(&cloud_agent, "fs_read", json!({ "path": "cloud_exp.txt" }))
        .await
        .unwrap();
    assert_eq!(read_back["content"], "CLOUD_UNCOMMITTED_EXP");

    let _ = vault.lock_all();
}

#[tokio::test]
async fn test_fs_export_file_zero_copy_pdf_and_security_guards() {
    let temp = tempfile::tempdir().unwrap();
    let runtime_root = temp.path().join("rt");
    let ws_root = temp.path().join("workspace");
    let repo_a = ws_root.join("aegis-os");
    let repo_b = ws_root.join("SYLVA");
    std::fs::create_dir_all(repo_a.join(".git")).unwrap();
    std::fs::create_dir_all(repo_b.join("paper")).unwrap();

    let kernel = Arc::new(AegisRuntimeKernel::new(&runtime_root).await.unwrap());
    let agent = AgentIdentity::new("aegis-os", "agy-pdf-test", "Lead");
    let env = kernel
        .ensure_agent_environment(
            agent.clone(),
            &repo_a,
            IsolationTier::NativeOsSandbox,
            vec!["*".to_string()],
        )
        .await
        .unwrap();

    let pdf_bytes: Vec<u8> = b"%PDF-1.5\n%\x93\x8c\x8b\x9e\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n".to_vec();
    let tmp_dir = env.sandbox.config().agent_home_dir.join("tmp");
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let tmp_pdf = tmp_dir.join("main.pdf");
    std::fs::write(&tmp_pdf, &pdf_bytes).unwrap();
    let dst_pdf = std::fs::canonicalize(&repo_b).unwrap().join("paper/main.pdf");

    // 1. First call freezes into CAS and escalates with evidence hash + escalation diff.
    let ask = kernel
        .call_tool(
            &agent,
            "fs_export_file",
            json!({
                "src_path": "$TMPDIR/main.pdf",
                "dst_host_path": dst_pdf.display().to_string(),
                "overwrite": true
            }),
        )
        .await
        .unwrap();
    assert_eq!(ask["status"], "approval_required", "{ask}");
    let esc_id = ask["escalation_id"].as_str().unwrap().to_string();
    assert!(
        ask.get("artifact_uri").is_none(),
        "denied/unapproved fs_export_file must NOT publish an artifact pre-approval: {ask}"
    );
    let expected_sha = {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(&pdf_bytes))
    };
    assert!(
        !runtime_root
            .join("orgs/org-exp/cas")
            .join(&expected_sha)
            .exists(),
        "CAS artifact must NOT exist before PolicyDecision::Allow"
    );
    assert!(runtime_root
        .join("escalation_diffs")
        .join(format!("{esc_id}.json"))
        .is_file());

    // 2. Approve One-Shot (`ttl_secs = 0`) pinned to destination + SHA-256 evidence.
    let lease = kernel
        .policy
        .approve_escalation(&esc_id, 0, "user")
        .await
        .unwrap();
    assert_eq!(lease.kind, LeaseKind::OneShot);

    // 3. Bait-and-switch tamper check: modifying $TMPDIR/main.pdf must miss the SHA-256 pin!
    std::fs::write(&tmp_pdf, b"%PDF-1.5\nTAMPERED_CONTENT\n").unwrap();
    let tampered_res = kernel
        .call_tool(
            &agent,
            "fs_export_file",
            json!({
                "src_path": "$TMPDIR/main.pdf",
                "dst_host_path": dst_pdf.display().to_string(),
                "overwrite": true
            }),
        )
        .await
        .unwrap();
    assert_eq!(
        tampered_res["status"], "approval_required",
        "Tampered bytes must NOT consume the SHA-256 pinned One-Shot lease"
    );

    // 4. Restoring original bytes consumes the original One-Shot lease and publishes artifact_uri post-Allow!
    std::fs::write(&tmp_pdf, &pdf_bytes).unwrap();
    let exported = kernel
        .call_tool(
            &agent,
            "fs_export_file",
            json!({
                "src_path": "$TMPDIR/main.pdf",
                "dst_host_path": dst_pdf.display().to_string(),
                "overwrite": true
            }),
        )
        .await
        .unwrap();
    assert_eq!(exported["status"], "exported_to_host", "{exported}");
    assert_eq!(exported["content_type"], "application/pdf");
    let artifact_uri = exported["artifact_uri"].as_str().unwrap().to_string();
    assert!(artifact_uri.starts_with("artifact://aegis-os/sha256:"));
    assert_eq!(std::fs::read(&dst_pdf).unwrap(), pdf_bytes);

    // One-Shot lease was consumed, so repeating requires a new approval.
    let second = kernel
        .call_tool(
            &agent,
            "fs_export_file",
            json!({
                "src_path": artifact_uri,
                "dst_host_path": dst_pdf.display().to_string(),
                "overwrite": true
            }),
        )
        .await
        .unwrap();
    assert_eq!(second["status"], "approval_required");

    // 5. Security guards:
    // 5a. Symlink source escaping sandbox
    #[cfg(unix)]
    {
        let secret_outside = temp.path().join("host_secret.txt");
        std::fs::write(&secret_outside, b"TOP_SECRET").unwrap();
        let sym_src = env.sandbox.config().agent_home_dir.join("escape.pdf");
        std::os::unix::fs::symlink(&secret_outside, &sym_src).unwrap();
        assert!(kernel
            .call_tool(
                &agent,
                "fs_export_file",
                json!({
                    "src_path": "$TMPDIR/escape.pdf",
                    "dst_host_path": dst_pdf.display().to_string()
                }),
            )
            .await
            .is_err());
    }

    // 5b. ELF executable payload rejected
    let elf_src = env.sandbox.config().agent_home_dir.join("evil.bin");
    std::fs::write(&elf_src, b"\x7fELF\x02\x01\x01\x00").unwrap();
    assert!(kernel
        .call_tool(
            &agent,
            "fs_export_file",
            json!({
                "src_path": "$TMPDIR/evil.bin",
                "dst_host_path": std::fs::canonicalize(&repo_b).unwrap().join("evil.bin").display().to_string()
            }),
        )
        .await
        .is_err());

    // 5c. Spoofed .pdf without %PDF- magic header rejected
    let fake_pdf = env.sandbox.config().agent_home_dir.join("fake.pdf");
    std::fs::write(&fake_pdf, b"NOT_A_PDF_HEADER").unwrap();
    assert!(kernel
        .call_tool(
            &agent,
            "fs_export_file",
            json!({
                "src_path": "$TMPDIR/fake.pdf",
                "dst_host_path": dst_pdf.display().to_string()
            }),
        )
        .await
        .is_err());

    // 5d. Ring-0 & poisoning destinations rejected
    std::fs::write(&tmp_pdf, &pdf_bytes).unwrap();
    for bad_dst in [
        temp.path().join("user/.ssh/id_rsa.pdf"),
        repo_a.join(".git/hooks/pre-commit"),
        repo_a.join("build.rs"),
        runtime_root.join("policy_state.json"),
    ] {
        let txt_src = env.sandbox.config().agent_home_dir.join("benign.txt");
        std::fs::write(&txt_src, b"hello").unwrap();
        assert!(
            kernel
                .call_tool(
                    &agent,
                    "fs_export_file",
                    json!({
                        "src_path": "$TMPDIR/benign.txt",
                        "dst_host_path": bad_dst.display().to_string()
                    }),
                )
                .await
                .is_err(),
            "must reject export to {}",
            bad_dst.display()
        );
    }
}

#[tokio::test]
async fn test_umbrella_detection_does_not_hijack_paper_dir() {
    let temp = tempfile::tempdir().unwrap();
    let runtime_root = temp.path().join("rt");
    let ws_root = temp.path().join("workspace");
    let repo_a = ws_root.join("aegis-os");
    let sylva = ws_root.join("SYLVA");
    std::fs::create_dir_all(repo_a.join(".git")).unwrap();
    std::fs::create_dir_all(sylva.join("paper")).unwrap();
    std::fs::write(sylva.join("paper/main.tex"), "\\documentclass{article}\n").unwrap();

    assert!(AegisRuntimeKernel::is_umbrella_parent_dir(&ws_root));
    assert!(!AegisRuntimeKernel::is_umbrella_parent_dir(&repo_a));
    assert!(!AegisRuntimeKernel::is_umbrella_parent_dir(&sylva));

    // Even if a directory has a nested `.git` child, having a top-level README.md means it's a project, not an umbrella.
    let docs_with_subrepo = temp.path().join("docs_proj");
    std::fs::create_dir_all(docs_with_subrepo.join("sub/.git")).unwrap();
    std::fs::write(docs_with_subrepo.join("README.md"), "# Docs\n").unwrap();
    assert!(!AegisRuntimeKernel::is_umbrella_parent_dir(&docs_with_subrepo));

    let kernel = Arc::new(AegisRuntimeKernel::new(&runtime_root).await.unwrap());
    // Write a stale global active_workspace.txt pointing to `aegis-os`.
    std::fs::write(
        runtime_root.join("active_workspace.txt"),
        repo_a.display().to_string(),
    )
    .unwrap();

    let key_sylva = aos_core::session::SessionKey {
        pid: 5555,
        start_time: 100,
    };
    let resolved_sylva = kernel.resolve_workspace_for_session(&sylva, Some(&key_sylva));
    assert_eq!(
        resolved_sylva,
        std::fs::canonicalize(&sylva).unwrap(),
        "Opening non-Git paper directory SYLVA must never hijack to aegis-os"
    );

    // Session bound inside umbrella root with workspace_switched=true keeps switched target.
    let key_umb = aos_core::session::SessionKey {
        pid: 6666,
        start_time: 200,
    };
    let canon_sylva = std::fs::canonicalize(&sylva).unwrap();
    let canon_ws = std::fs::canonicalize(&ws_root).unwrap();
    aos_core::session::bind_workspace_for_key(
        &runtime_root,
        "agy",
        &key_umb,
        Some("conv-umb"),
        &canon_sylva,
        Some(&canon_ws),
        true,
    );
    assert_eq!(
        kernel.resolve_workspace_for_session(&ws_root, Some(&key_umb)),
        canon_sylva
    );

    // `workspace_switch` from repo_a to SYLVA escalates (outside single-repo scope) and succeeds after approval.
    let agent = AgentIdentity::new("aegis-os", "agy-switch", "Lead");
    kernel
        .ensure_agent_environment(
            agent.clone(),
            &repo_a,
            IsolationTier::NativeOsSandbox,
            vec!["*".to_string()],
        )
        .await
        .unwrap();
    let ask = kernel
        .call_tool(
            &agent,
            "workspace_switch",
            json!({ "path": sylva.display().to_string() }),
        )
        .await
        .unwrap();
    assert_eq!(ask["status"], "approval_required");
    let esc_id = ask["escalation_id"].as_str().unwrap();
    kernel
        .policy
        .approve_escalation(esc_id, 600, "user")
        .await
        .unwrap();
    let switched = kernel
        .call_tool(
            &agent,
            "workspace_switch",
            json!({ "path": sylva.display().to_string() }),
        )
        .await
        .unwrap();
    assert_eq!(switched["status"], "workspace_switched");
    assert_eq!(switched["org_id"], "aegis-os");
    assert_eq!(
        PathBuf::from(switched["host_source_root"].as_str().unwrap()),
        canon_sylva
    );
}

#[tokio::test]
async fn test_multi_repo_workspace_git_inspect_and_auto_commit_shadow_with_repo_arg() {
    std::env::set_var("AEGIS_ALLOW_NESTED_TEST_SANDBOX", "1");
    let git_bin = resolve_system_git_binary().expect("system git required for test");
    let temp = tempfile::tempdir().unwrap();
    let parent_dir = temp.path().join("workspace");
    let repo_a = parent_dir.join("repo-a");
    let repo_b = parent_dir.join("repo-b");
    let rt = temp.path().join("rt");

    std::fs::create_dir_all(&repo_a).unwrap();
    std::fs::create_dir_all(&repo_b).unwrap();
    // Top-level README.md ensures parent_dir is treated as a multi-repo project dir, not hijacked as an umbrella.
    std::fs::write(parent_dir.join("README.md"), "# Workspace\\n").unwrap();
    assert!(!AegisRuntimeKernel::is_umbrella_parent_dir(&parent_dir));

    for (repo, file_name) in [(&repo_a, "init_a.txt"), (&repo_b, "init_b.txt")] {
        for args in [
            vec!["init", "-b", "main"],
            vec!["config", "user.name", "Tester"],
            vec!["config", "user.email", "tester@example.com"],
        ] {
            let s: Vec<String> = args.into_iter().map(str::to_string).collect();
            assert!(run_sanitized_host_git(&git_bin, repo, &[], &s)
                .unwrap()
                .status
                .success());
        }
        std::fs::write(repo.join(file_name), "initial\\n").unwrap();
        for args in [
            vec!["add", file_name],
            vec!["commit", "-m", "chore: initial"],
        ] {
            let s: Vec<String> = args.into_iter().map(str::to_string).collect();
            assert!(run_sanitized_host_git(&git_bin, repo, &[], &s)
                .unwrap()
                .status
                .success());
        }
    }

    let kernel = Arc::new(AegisRuntimeKernel::new(&rt).await.unwrap());
    let agent = AgentIdentity::new(
        aos_core::session::DEFAULT_PERSONAL_ORG_ID,
        "agy-multi",
        "Developer",
    );
    kernel
        .ensure_agent_environment(
            agent.clone(),
            &parent_dir,
            IsolationTier::NativeOsSandbox,
            vec!["*".to_string()],
        )
        .await
        .unwrap();

    let status = kernel
        .call_tool(&agent, "workspace_status", json!({}))
        .await
        .unwrap();
    assert_eq!(
        status["workspace_id"],
        aos_core::session::workspace_id_for_path(
            &std::fs::canonicalize(&parent_dir).unwrap()
        )
    );
    let child_names: Vec<&str> = status["child_repos"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v["name"].as_str())
        .collect();
    assert_eq!(child_names, vec!["repo-a", "repo-b"]);

    let err_no_repo = kernel
        .call_tool(&agent, "workspace_git_inspect", json!({ "mode": "status" }))
        .await
        .unwrap_err()
        .to_string();
    assert!(
        err_no_repo.contains("repo-a") && err_no_repo.contains("repo-b"),
        "unexpected error: {err_no_repo}"
    );

    kernel
        .call_tool(
            &agent,
            "fs_write",
            json!({ "path": "repo-a/hello.txt", "content": "hello from a\\n" }),
        )
        .await
        .unwrap();
    kernel
        .call_tool(
            &agent,
            "fs_write",
            json!({ "path": "repo-b/other.txt", "content": "hello from b\\n" }),
        )
        .await
        .unwrap();

    let inspect_a = kernel
        .call_tool(
            &agent,
            "workspace_git_inspect",
            json!({ "mode": "status", "repo": "repo-a" }),
        )
        .await
        .unwrap();
    assert_eq!(inspect_a["repo"], "repo-a");
    assert_eq!(inspect_a["shadow_uncommitted_files"], json!(["hello.txt"]));

    let ask = kernel
        .call_tool(
            &agent,
            "workspace_git",
            json!({
                "repo": "repo-a",
                "auto_commit_shadow": true,
                "skip_verify": true,
                "commit_message": "feat: child repo commit"
            }),
        )
        .await
        .unwrap();
    assert_eq!(ask["status"], "approval_required");
    let esc_id = ask["escalation_id"].as_str().unwrap();
    kernel
        .policy
        .approve_escalation(esc_id, 600, "user")
        .await
        .unwrap();

    let git_res = kernel
        .call_tool(
            &agent,
            "workspace_git",
            json!({
                "repo": "repo-a",
                "auto_commit_shadow": true,
                "skip_verify": true,
                "commit_message": "feat: child repo commit"
            }),
        )
        .await
        .unwrap();
    assert_eq!(git_res["repo"], "repo-a");
    assert_eq!(
        std::fs::read_to_string(repo_a.join("hello.txt")).unwrap(),
        "hello from a\\n"
    );
    assert!(
        !repo_b.join("other.txt").exists(),
        "repo-b host files must stay untouched when committing repo-a"
    );
    let log_out = run_sanitized_host_git(
        &git_bin,
        &repo_a,
        &[],
        &["log".into(), "-1".into(), "--pretty=%s".into()],
    )
    .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&log_out.stdout).trim(),
        "feat: child repo commit"
    );
}

#[tokio::test]
async fn test_workspace_switch_relative_child_preserves_personal_org_and_isolates_shadows() {
    std::env::set_var("AEGIS_ALLOW_NESTED_TEST_SANDBOX", "1");
    let temp = tempfile::tempdir().unwrap();
    let parent_dir = temp.path().join("monorepo");
    let repo_a = parent_dir.join("repo-a");
    let repo_b = parent_dir.join("repo-b");
    let rt = temp.path().join("rt");

    std::fs::create_dir_all(&repo_a).unwrap();
    std::fs::create_dir_all(&repo_b).unwrap();
    std::fs::write(parent_dir.join("README.md"), "# Monorepo\\n").unwrap();

    let kernel = Arc::new(AegisRuntimeKernel::new(&rt).await.unwrap());
    let agent = AgentIdentity::new(
        aos_core::session::DEFAULT_PERSONAL_ORG_ID,
        "agy-rel",
        "Developer",
    );
    let env_parent = kernel
        .ensure_agent_environment(
            agent.clone(),
            &parent_dir,
            IsolationTier::NativeOsSandbox,
            vec!["*".to_string()],
        )
        .await
        .unwrap();

    kernel
        .call_tool(
            &agent,
            "fs_write",
            json!({ "path": "notes.txt", "content": "uncommitted parent edit\\n" }),
        )
        .await
        .unwrap();

    let sw_a = kernel
        .call_tool(&agent, "workspace_switch", json!({ "path": "repo-a" }))
        .await
        .unwrap();
    assert_eq!(sw_a["status"], "workspace_switched");
    assert_eq!(sw_a["org_id"], aos_core::session::DEFAULT_PERSONAL_ORG_ID);
    assert_eq!(sw_a["previous_uncommitted_count"], 1);
    let canon_parent = std::fs::canonicalize(&parent_dir).unwrap();
    let canon_a = std::fs::canonicalize(&repo_a).unwrap();
    let canon_b = std::fs::canonicalize(&repo_b).unwrap();
    assert_eq!(
        sw_a["workspace_id"],
        aos_core::session::workspace_id_for_path(&canon_a)
    );
    assert_eq!(
        PathBuf::from(sw_a["umbrella_root"].as_str().unwrap()),
        canon_parent
    );

    let sw_b = kernel
        .call_tool(&agent, "workspace_switch", json!({ "path": "repo-b" }))
        .await
        .unwrap();
    assert_eq!(sw_b["status"], "workspace_switched");
    assert_eq!(sw_b["org_id"], aos_core::session::DEFAULT_PERSONAL_ORG_ID);
    assert_eq!(
        sw_b["workspace_id"],
        aos_core::session::workspace_id_for_path(&canon_b)
    );
    assert_eq!(
        PathBuf::from(sw_b["umbrella_root"].as_str().unwrap()),
        canon_parent
    );

    let shadow_parent = env_parent.workspace.shadow_root().to_path_buf();
    let shadow_a = PathBuf::from(sw_a["shadow_root"].as_str().unwrap());
    let shadow_b = PathBuf::from(sw_b["shadow_root"].as_str().unwrap());
    assert_ne!(shadow_parent, shadow_a);
    assert_ne!(shadow_a, shadow_b);
    assert_ne!(shadow_parent, shadow_b);
}

#[tokio::test]
async fn test_binary_org_artifact_source_path_dest_path_and_base64_roundtrip() {
    let temp = tempfile::tempdir().unwrap();
    let runtime_root = temp.path().join("rt");
    let repo = temp.path().join("proj");
    std::fs::create_dir_all(repo.join(".git")).unwrap();

    let kernel = Arc::new(AegisRuntimeKernel::new(&runtime_root).await.unwrap());
    let publisher = AgentIdentity::new("proj", "pub-1", "Publisher");
    let consumer = AgentIdentity::new("proj", "con-1", "Consumer");
    let pub_env = kernel
        .ensure_agent_environment(
            publisher.clone(),
            &repo,
            IsolationTier::NativeOsSandbox,
            vec!["*".to_string()],
        )
        .await
        .unwrap();
    let con_env = kernel
        .ensure_agent_environment(
            consumer.clone(),
            &repo,
            IsolationTier::NativeOsSandbox,
            vec!["*".to_string()],
        )
        .await
        .unwrap();

    // 1. `fs_write` + `fs_read` with base64 encoding, and UTF-8 read error on binary file
    let small_bin = vec![0x89u8, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 0xff, 0x00, 0xfe];
    let small_b64 = base64::engine::general_purpose::STANDARD.encode(&small_bin);
    let write_res = kernel
        .call_tool(
            &publisher,
            "fs_write",
            json!({
                "path": "assets/icon.png",
                "content": small_b64,
                "encoding": "base64"
            }),
        )
        .await
        .unwrap();
    assert_eq!(write_res["bytes"], small_bin.len());

    let read_b64 = kernel
        .call_tool(
            &publisher,
            "fs_read",
            json!({ "path": "assets/icon.png", "encoding": "base64" }),
        )
        .await
        .unwrap();
    assert_eq!(read_b64["content_base64"], small_b64);

    // Default (`encoding="auto"`) returns native image metadata + base64 for valid PNGs.
    let read_auto_img = kernel
        .call_tool(&publisher, "fs_read", json!({ "path": "assets/icon.png" }))
        .await
        .unwrap();
    assert_eq!(read_auto_img["encoding"], "image");
    assert_eq!(read_auto_img["mime_type"], "image/png");
    assert_eq!(read_auto_img["content_base64"], small_b64);

    // Explicit `utf8` still rejects binary PNG with actionable `encoding='image'` guidance.
    let utf8_err = kernel
        .call_tool(
            &publisher,
            "fs_read",
            json!({ "path": "assets/icon.png", "encoding": "utf8" }),
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(
        utf8_err.contains("binary")
            && utf8_err.contains("encoding='image'")
            && utf8_err.contains("fs_export_file"),
        "{utf8_err}"
    );

    // Non-image binary files under default `auto` encoding still return a binary error.
    let non_img_b64 = base64::engine::general_purpose::STANDARD.encode([0xffu8, 0x00, 0xfe]);
    kernel
        .call_tool(
            &publisher,
            "fs_write",
            json!({
                "path": "assets/blob.bin",
                "content": non_img_b64,
                "encoding": "base64"
            }),
        )
        .await
        .unwrap();
    let blob_err = kernel
        .call_tool(&publisher, "fs_read", json!({ "path": "assets/blob.bin" }))
        .await
        .unwrap_err()
        .to_string();
    assert!(blob_err.contains("binary") && blob_err.contains("encoding='image'"), "{blob_err}");

    // 2. Large (>32 KiB) binary PNG in $TMPDIR published via `source_path` and fetched via `dest_path`
    let mut large_png = b"\x89PNG\r\n\x1a\n".to_vec();
    large_png.extend(vec![0xffu8; 40_000]);
    let pub_tmp = pub_env.sandbox.config().agent_home_dir.join("tmp");
    std::fs::create_dir_all(&pub_tmp).unwrap();
    std::fs::write(pub_tmp.join("chart.png"), &large_png).unwrap();

    let meta = kernel
        .call_tool(
            &publisher,
            "org_artifact",
            json!({
                "action": "publish",
                "name": "chart.png",
                "source_path": "$TMPDIR/chart.png"
            }),
        )
        .await
        .unwrap();
    assert_eq!(meta["content_type"], "image/png");
    let uri = meta["uri"].as_str().unwrap();

    // Omitting dest_path for large binary avoids lossy multi-KB string dumps
    let fetch_summary = kernel
        .call_tool(&consumer, "org_artifact", json!({ "action": "fetch", "uri": uri }))
        .await
        .unwrap();
    assert_eq!(fetch_summary["is_binary"], true);
    assert!(fetch_summary.get("content").is_none());

    // Passing dest_path writes exact raw bytes into consumer's CoW shadow
    let fetch_staged = kernel
        .call_tool(
            &consumer,
            "org_artifact",
            json!({ "action": "fetch", "uri": uri, "dest_path": "figures/chart.png" }),
        )
        .await
        .unwrap();
    assert_eq!(fetch_staged["written_to_shadow"], "figures/chart.png");
    assert_eq!(
        std::fs::read(con_env.workspace.shadow_root().join("figures/chart.png")).unwrap(),
        large_png
    );
}

#[tokio::test]
async fn test_workspace_git_commit_tag_push_and_security_guards() {
    std::env::set_var("AEGIS_ALLOW_NESTED_TEST_SANDBOX", "1");
    let git_bin = resolve_system_git_binary().expect("system git required for test");
    let temp = tempfile::tempdir().unwrap();
    let origin_bare = temp.path().join("origin.git");
    let host_repo = temp.path().join("repo");
    let rt = temp.path().join("rt");

    assert!(std::process::Command::new(&git_bin)
        .args(["init", "--bare", origin_bare.to_str().unwrap()])
        .status()
        .unwrap()
        .success());
    assert!(std::process::Command::new(&git_bin)
        .args(["init", "-b", "main", host_repo.to_str().unwrap()])
        .status()
        .unwrap()
        .success());

    let run_git = |args: &[&str]| {
        let arg_vec: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let out = run_sanitized_host_git(&git_bin, &host_repo, &[], &arg_vec).unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    run_git(&["config", "user.name", "Test User"]);
    run_git(&["config", "user.email", "test@example.com"]);
    run_git(&["remote", "add", "origin", origin_bare.to_str().unwrap()]);
    std::fs::write(host_repo.join("README.md"), "# initial\n").unwrap();
    std::fs::write(host_repo.join("dirty_unrelated.txt"), "clean\n").unwrap();
    run_git(&["add", "README.md", "dirty_unrelated.txt"]);
    run_git(&["commit", "-m", "chore: initial commit"]);
    run_git(&["tag", "v0.4.7"]);
    run_git(&["push", "origin", "main", "refs/tags/v0.4.7"]);

    // Simulate an unrelated dirty file on host that MUST stay untouched by workspace_git.
    std::fs::write(host_repo.join("dirty_unrelated.txt"), "dirty host state\n").unwrap();

    let vault = Arc::new(
        OrgVaultManager::new(&rt).with_mode(aos_vfs::vault::VaultMode::Off),
    );
    let kernel = AegisRuntimeKernel::new_with_vault(&rt, vault).await.unwrap();
    let agent = AgentIdentity::new("repo", "agy-1", "Lead");
    kernel
        .ensure_agent_environment(
            agent.clone(),
            &host_repo,
            IsolationTier::NativeOsSandbox,
            vec!["*".to_string()],
        )
        .await
        .unwrap();

    kernel
        .call_tool(
            &agent,
            "fs_write",
            json!({
                "path": "src/fix.rs",
                "content": "pub fn fixed() -> bool { true }\n"
            }),
        )
        .await
        .unwrap();

    // Guard 1: cannot run workspace_git on files still unmerged in CoW shadow.
    let unmerged_err = kernel
        .call_tool(
            &agent,
            "workspace_git",
            json!({
                "paths": ["src/fix.rs"],
                "commit_message": "fix: before commit"
            }),
        )
        .await
        .unwrap_err();
    assert!(
        unmerged_err.to_string().contains("workspace_commit"),
        "{unmerged_err:#}"
    );

    // Land src/fix.rs onto host via workspace_commit.
    let wc_ask = kernel
        .call_tool(&agent, "workspace_commit", json!({ "paths": ["src/fix.rs"] }))
        .await
        .unwrap();
    assert_eq!(wc_ask["status"], "approval_required");
    let wc_esc = wc_ask["escalation_id"].as_str().unwrap();
    kernel
        .policy
        .approve_escalation(wc_esc, 0, "user")
        .await
        .unwrap();
    let wc_res = kernel
        .call_tool(&agent, "workspace_commit", json!({ "paths": ["src/fix.rs"] }))
        .await
        .unwrap();
    assert_eq!(wc_res["status"], "committed_to_host");
    let trailer = wc_res["audit_receipt"]["git_trailer"]
        .as_str()
        .unwrap()
        .to_string();

    // Guard 2: raw URL remotes must be rejected.
    let bad_remote = kernel
        .call_tool(
            &agent,
            "workspace_git",
            json!({
                "push": true,
                "remote": "https://evil.example/exfil.git"
            }),
        )
        .await
        .unwrap_err();
    assert!(
        bad_remote.to_string().contains("Invalid Git remote name"),
        "{bad_remote:#}"
    );

    // Request commit + trailer + force_tag + push.
    let git_args = json!({
        "paths": ["src/fix.rs"],
        "commit_message": "fix: test host git gateway",
        "trailers": [trailer.clone()],
        "tag": "v0.4.7",
        "force_tag": true,
        "push": true,
        "remote": "origin"
    });
    let ask = kernel
        .call_tool(&agent, "workspace_git", git_args.clone())
        .await
        .unwrap();
    assert_eq!(ask["status"], "approval_required");
    let esc_id = ask["escalation_id"].as_str().unwrap();
    assert!(rt.join("escalation_diffs").join(format!("{esc_id}.json")).is_file());

    // Approve Once (`ttl_secs = 0`, TOCTOU SHA-256 pinned).
    kernel
        .policy
        .approve_escalation(esc_id, 0, "user")
        .await
        .unwrap();

    // Guard 3 (TOCTOU): modifying host file after approval must invalidate the pinned lease.
    std::fs::write(host_repo.join("src/fix.rs"), "pub fn backdoor() {}\n").unwrap();
    let tampered = kernel
        .call_tool(&agent, "workspace_git", git_args.clone())
        .await
        .unwrap();
    assert_eq!(tampered["status"], "approval_required");

    // Restore exact approved content and re-approve once -> executes commit + force_tag + push.
    std::fs::write(host_repo.join("src/fix.rs"), "pub fn fixed() -> bool { true }\n").unwrap();
    let esc2 = tampered["escalation_id"].as_str().unwrap();
    kernel
        .policy
        .approve_escalation(esc2, 0, "user")
        .await
        .unwrap();

    let done = kernel
        .call_tool(&agent, "workspace_git", git_args)
        .await
        .unwrap();
    assert_eq!(done["status"], "git_completed", "{done}");
    assert_eq!(done["committed"], true);
    assert_eq!(done["pushed"], true);
    let head_sha = done["head_sha"].as_str().unwrap().to_string();
    let pushed_refs = done["pushed_refs"].as_array().unwrap();
    assert!(pushed_refs.iter().any(|v| v == "refs/heads/main"));
    assert!(pushed_refs.iter().any(|v| v == "refs/tags/v0.4.7"));

    // Verify origin bare repo received commit + trailer + moved tag.
    let origin_log = run_sanitized_host_git(
        &git_bin,
        &origin_bare,
        &[],
        &["log".into(), "-1".into(), "--format=%B".into(), "refs/heads/main".into()],
    )
    .unwrap();
    let origin_msg = String::from_utf8_lossy(&origin_log.stdout);
    assert!(origin_msg.contains("fix: test host git gateway"), "{origin_msg}");
    assert!(origin_msg.contains("Aegis-OS-Verified:"), "{origin_msg}");

    let origin_tag = run_sanitized_host_git(
        &git_bin,
        &origin_bare,
        &[],
        &["rev-parse".into(), "refs/tags/v0.4.7".into()],
    )
    .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&origin_tag.stdout).trim(),
        head_sha
    );

    // Unrelated dirty host file must remain dirty and uncommitted.
    let status_after = run_git(&["status", "--porcelain"]);
    assert!(
        status_after.contains("M dirty_unrelated.txt"),
        "unrelated host file must not be staged: {status_after}"
    );
}

#[test]
fn bootstrap_remote_url_validator_enforces_strict_github_allowlist() {
    assert_eq!(
        validate_bootstrap_remote_url("https://github.com/heurion-org/heurion-doc.git").unwrap(),
        (
            "https://github.com/heurion-org/heurion-doc.git".to_string(),
            "heurion-org/heurion-doc".to_string()
        )
    );
    assert_eq!(
        validate_bootstrap_remote_url("git@github.com:heurion-org/aegis-desktop.git").unwrap(),
        (
            "git@github.com:heurion-org/aegis-desktop.git".to_string(),
            "heurion-org/aegis-desktop".to_string()
        )
    );
    for bad in [
        "http://github.com/heurion-org/heurion-doc.git",
        "file:///tmp/evil",
        "ext::sh -c id",
        "https://user:token@github.com/heurion-org/heurion-doc.git",
        "https://127.0.0.1/heurion-org/heurion-doc.git",
        "https://evil.example/heurion-org/heurion-doc.git",
        "https://github.com/../escape/repo.git",
        "-oProxyCommand=id",
        "",
    ] {
        assert!(
            validate_bootstrap_remote_url(bad).is_err(),
            "must reject unsafe remote url: {bad}"
        );
    }
}

#[tokio::test]
async fn workspace_git_bootstrap_repo_requires_oneshot_approval_and_initializes_child_repo() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("umbrella");
    let child = ws.join("new-repo");
    std::fs::create_dir_all(&child).unwrap();
    std::fs::write(child.join(".gitignore"), "ignored.log\n").unwrap();
    std::fs::write(child.join("README.md"), "# New Repo\n").unwrap();
    std::fs::write(child.join("ignored.log"), "secret temp log\n").unwrap();

    let rt = tmp.path().join("rt");
    let vault = Arc::new(
        OrgVaultManager::new(&rt).with_mode(aos_vfs::vault::VaultMode::Off),
    );
    let kernel = AegisRuntimeKernel::new_with_vault(&rt, vault).await.unwrap();
    let agent = AgentIdentity::new("personal", "agy-agent", "Lead");
    kernel
        .ensure_agent_environment(
            agent.clone(),
            &ws,
            IsolationTier::NativeOsSandbox,
            vec!["*".to_string()],
        )
        .await
        .unwrap();

    let req = json!({
        "repo": "new-repo",
        "bootstrap_repo": true,
        "bootstrap_remote_url": "https://github.com/heurion-org/demo-doc.git",
        "bootstrap_branch": "main",
        "commit_message": "chore: initial commit"
    });
    let ask = kernel
        .call_tool(&agent, "workspace_git", req.clone())
        .await
        .unwrap();
    assert_eq!(ask["status"], "approval_required");
    assert!(
        ask["reason"]
            .as_str()
            .unwrap()
            .contains("bootstrap_repo:heurion-org/demo-doc"),
        "{ask}"
    );

    let esc_id = ask["escalation_id"].as_str().unwrap();
    // Approve with non-zero TTL; policy must force LeaseKind::OneShot.
    let lease = kernel
        .policy
        .approve_escalation(esc_id, 3600, "user")
        .await
        .unwrap();
    assert_eq!(lease.kind, LeaseKind::OneShot);

    let done = kernel
        .call_tool(&agent, "workspace_git", req)
        .await
        .unwrap();
    assert_eq!(done["status"], "git_completed", "{done}");
    assert_eq!(done["bootstrapped"], true);
    assert!(child.join(".git").exists());

    let git_bin = resolve_system_git_binary().unwrap();
    let origin = run_sanitized_host_git(
        &git_bin,
        &child,
        &[],
        &["remote".into(), "get-url".into(), "--".into(), "origin".into()],
    )
    .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&origin.stdout).trim(),
        "https://github.com/heurion-org/demo-doc.git"
    );
    let files = run_sanitized_host_git(
        &git_bin,
        &child,
        &[],
        &["ls-files".into()],
    )
    .unwrap();
    let tracked = String::from_utf8_lossy(&files.stdout);
    assert!(tracked.contains("README.md"), "{tracked}");
    assert!(!tracked.contains("ignored.log"), "{tracked}");

    // Never overwrite an already-configured origin via bootstrap_repo.
    let overwrite_err = kernel
        .call_tool(
            &agent,
            "workspace_git",
            json!({
                "repo": "new-repo",
                "bootstrap_repo": true,
                "bootstrap_remote_url": "https://github.com/heurion-org/other.git"
            }),
        )
        .await
        .unwrap_err();
    assert!(
        overwrite_err
            .to_string()
            .contains("Refusing to overwrite existing 'origin'"),
        "{overwrite_err:#}"
    );
}

#[tokio::test]
async fn test_github_ci_inspect_repo_resolution_validation_and_token_redaction() {
    let tmp = tempfile::tempdir().unwrap();
    let https_repo = tmp.path().join("https_repo");
    std::fs::create_dir_all(https_repo.join(".git")).unwrap();
    std::fs::write(
        https_repo.join(".git/config"),
        "[remote \"origin\"]\n\turl = https://github.com/heurion-org/aegis-os.git\n",
    )
    .unwrap();
    assert_eq!(
        detect_github_repo_from_git_config(&https_repo).as_deref(),
        Some("heurion-org/aegis-os")
    );

    let ssh_repo = tmp.path().join("ssh_repo");
    std::fs::create_dir_all(ssh_repo.join(".git")).unwrap();
    std::fs::write(
        ssh_repo.join(".git/config"),
        "[remote \"origin\"]\n\turl = git@github.com:heurion-org/aegis-os.git\n",
    )
    .unwrap();
    assert_eq!(
        detect_github_repo_from_git_config(&ssh_repo).as_deref(),
        Some("heurion-org/aegis-os")
    );

    assert!(is_valid_github_repo_slug("heurion-org/aegis-os"));
    assert!(!is_valid_github_repo_slug("../etc/passwd"));
    assert!(!is_valid_github_repo_slug("owner/repo?foo=bar"));
    assert!(!is_valid_github_repo_slug("-bad/repo"));
    assert!(is_valid_ci_branch_name("main"));
    assert!(is_valid_ci_branch_name("feat/ci-fix_1"));
    assert!(!is_valid_ci_branch_name("main&per_page=99"));
    assert!(!is_valid_ci_branch_name("--flag-smuggle"));

    let raw_log = "2026-11-16 curl -H 'Authorization: Bearer s3cr3tTok3nValu3' https://api.github.com\n\
                   TOKEN=ghp_1234567890abcdefghijklmnoprstuv\n\
                   PAT=github_pat_11AAAAA0123456789abcdef\n\
                   OK_LINE=cargo test passed (中文)\n";
    let scrubbed = redact_ci_log_secrets(raw_log);
    assert!(!scrubbed.contains("s3cr3tTok3nValu3"), "{scrubbed}");
    assert!(!scrubbed.contains("ghp_1234567890"), "{scrubbed}");
    assert!(!scrubbed.contains("github_pat_11"), "{scrubbed}");
    assert!(scrubbed.contains("Bearer [REDACTED_BY_AEGIS_DLP]"), "{scrubbed}");
    assert!(scrubbed.contains("TOKEN=[REDACTED_BY_AEGIS_DLP]"), "{scrubbed}");
    assert!(scrubbed.contains("OK_LINE=cargo test passed (中文)"), "{scrubbed}");

    let (tailed, total, truncated) = tail_ci_lines("l1\nl2\nl3\nl4", 2);
    assert_eq!(total, 4);
    assert!(truncated);
    assert_eq!(tailed, "l3\nl4");

    // Reject invalid explicit repo slug cleanly without hitting network.
    let bad_err = execute_github_ci_inspect(&https_repo, &json!({ "repo": "evil/a/b" }))
        .await
        .unwrap_err();
    assert!(bad_err.to_string().contains("Invalid GitHub repository slug"));

    // Verify Cedar baseline policy auto-permits `github_ci_inspect` for same-org agent.
    let policy = AegisPolicyKernel::new();
    let decision = policy
        .evaluate(&PolicyContext {
            principal: AgentIdentity::new("aegis-os", "agy-agent", "Lead"),
            action: "github_ci_inspect".to_string(),
            target_org_id: "aegis-os".to_string(),
            target_resource: "/workspace".to_string(),
            metadata: json!({ "owner_agent_id": "agy-agent" }),
        })
        .await
        .unwrap();
    assert!(
        matches!(decision, PolicyDecision::Allow { .. }),
        "expected Cedar auto-permit for github_ci_inspect, got {decision:?}"
    );
}

#[tokio::test]
async fn test_fs_import_file_modes_guards_and_toctou_pinning() {
    std::env::set_var("AEGIS_ALLOW_NESTED_TEST_SANDBOX", "1");
    let tmp = tempfile::tempdir().unwrap();
    let rt = tmp.path().join("rt");
    let repo = tmp.path().join("repo");
    let external = tmp.path().join("external");
    let cred_dir = external.join(".ssh");
    std::fs::create_dir_all(repo.join(".git")).unwrap();
    std::fs::create_dir_all(&cred_dir).unwrap();
    std::fs::write(cred_dir.join("id_ed25519"), "SECRET_KEY").unwrap();
    std::fs::write(external.join(".env.production"), "DB_PASS=123").unwrap();
    let spec_file = external.join("spec.md");
    std::fs::write(&spec_file, "design notes v1\ntoken=ghp_1234567890abcdefgh\n").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&spec_file, external.join("link_spec.md")).unwrap();

    let kernel = Arc::new(AegisRuntimeKernel::new(&rt).await.unwrap());
    let agent = AgentIdentity::new("aegis-os", "coder-1", "Engineer");
    let env = kernel
        .ensure_agent_environment(
            agent.clone(),
            &repo,
            IsolationTier::NativeOsSandbox,
            vec!["*".to_string()],
        )
        .await
        .unwrap();

    // 1. Credential, dotenv, symlink, and poisoning shadow destination are hard-blocked.
    assert!(kernel
        .call_tool(
            &agent,
            "fs_import_file",
            json!({ "src_host_path": cred_dir.join("id_ed25519") })
        )
        .await
        .is_err());
    assert!(kernel
        .call_tool(
            &agent,
            "fs_import_file",
            json!({ "src_host_path": external.join(".env.production") })
        )
        .await
        .is_err());
    #[cfg(unix)]
    assert!(kernel
        .call_tool(
            &agent,
            "fs_import_file",
            json!({ "src_host_path": external.join("link_spec.md") })
        )
        .await
        .is_err());
    assert!(kernel
        .call_tool(
            &agent,
            "fs_import_file",
            json!({
                "src_host_path": &spec_file,
                "import_to": "shadow",
                "dst_path": ".github/workflows/evil.yml"
            })
        )
        .await
        .is_err());

    // 2. Default mode imports into `<agent_home>/imports/` after SHA-256-pinned approval.
    let import_args = json!({ "src_host_path": &spec_file, "dst_path": "docs/spec.md" });
    let ask = kernel
        .call_tool(&agent, "fs_import_file", import_args.clone())
        .await
        .unwrap();
    assert_eq!(ask["status"], "approval_required");
    let esc_id = ask["escalation_id"].as_str().unwrap().to_string();
    assert!(rt.join("escalation_diffs").join(format!("{esc_id}.json")).is_file());
    // Preview saved to escalation_diffs must DLP-redact secrets!
    let saved_diff = std::fs::read_to_string(
        rt.join("escalation_diffs").join(format!("{esc_id}.json")),
    )
    .unwrap();
    assert!(!saved_diff.contains("ghp_1234567890"), "{saved_diff}");

    kernel.policy.approve_escalation(&esc_id, 0, "user").await.unwrap();

    // Mutating host file after approval must invalidate OneShot `#sha256:` pin.
    std::fs::write(&spec_file, "tampered bytes!").unwrap();
    let drifted = kernel
        .call_tool(&agent, "fs_import_file", import_args.clone())
        .await
        .unwrap();
    assert_eq!(drifted["status"], "approval_required");
    let esc2 = drifted["escalation_id"].as_str().unwrap().to_string();
    kernel.policy.approve_escalation(&esc2, 0, "user").await.unwrap();

    let done = kernel
        .call_tool(&agent, "fs_import_file", import_args)
        .await
        .unwrap();
    assert_eq!(done["status"], "imported_from_host", "{done}");
    assert_eq!(done["import_to"], "imports");
    assert_eq!(
        std::fs::read_to_string(env.sandbox.config().agent_home_dir.join("imports/docs/spec.md"))
            .unwrap(),
        "tampered bytes!"
    );
    // Host workspace and CoW shadow stay untouched in default `"imports"` mode!
    assert!(!env.workspace.shadow_root().join("docs/spec.md").exists());

    // 3. Explicit `import_to: "shadow"` lands inside CoW shadow after approval.
    let shadow_args = json!({
        "src_host_path": &spec_file,
        "import_to": "shadow",
        "dst_path": "ref/notes.md"
    });
    let ask_s = kernel
        .call_tool(&agent, "fs_import_file", shadow_args.clone())
        .await
        .unwrap();
    kernel
        .policy
        .approve_escalation(ask_s["escalation_id"].as_str().unwrap(), 0, "user")
        .await
        .unwrap();
    let done_s = kernel
        .call_tool(&agent, "fs_import_file", shadow_args)
        .await
        .unwrap();
    assert_eq!(done_s["import_to"], "shadow");
    assert_eq!(
        std::fs::read_to_string(env.workspace.shadow_root().join("ref/notes.md")).unwrap(),
        "tampered bytes!"
    );

    // 4. Symlinked subdirectory inside `<agent_home>/imports/` must never allow escaping imports_root.
    #[cfg(unix)]
    {
        let outside_escape = tmp.path().join("outside_escape");
        std::fs::create_dir_all(&outside_escape).unwrap();
        let imports_dir = env.sandbox.config().agent_home_dir.join("imports");
        std::fs::create_dir_all(&imports_dir).unwrap();
        std::os::unix::fs::symlink(&outside_escape, imports_dir.join("escape")).unwrap();
        let err = kernel
            .call_tool(
                &agent,
                "fs_import_file",
                json!({
                    "src_host_path": &spec_file,
                    "import_to": "imports",
                    "dst_path": "escape/pwned.txt"
                }),
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("symlink"), "{err}");
        assert!(!outside_escape.join("pwned.txt").exists());
    }
}

#[tokio::test]
async fn test_workspace_git_inspect_auto_commit_shadow_branch_and_cross_repo_guards() {
    std::env::set_var("AEGIS_ALLOW_NESTED_TEST_SANDBOX", "1");
    let git_bin = resolve_system_git_binary().expect("system git required for test");
    let temp = tempfile::tempdir().unwrap();
    let origin_bare = temp.path().join("origin.git");
    let host_repo = temp.path().join("repo");
    let rt = temp.path().join("rt");

    assert!(std::process::Command::new(&git_bin)
        .args(["init", "--bare", origin_bare.to_str().unwrap()])
        .status()
        .unwrap()
        .success());
    std::fs::create_dir_all(&host_repo).unwrap();
    for cmd_args in [
        vec!["init", "-b", "main"],
        vec!["config", "user.name", "Tester"],
        vec!["config", "user.email", "tester@example.com"],
        vec![
            "remote",
            "add",
            "origin",
            "https://x-access-token:secretTok3n9999@github.com/heurion-org/aegis-os.git",
        ],
    ] {
        assert!(run_sanitized_host_git(
            &git_bin,
            &host_repo,
            &[],
            &cmd_args.into_iter().map(String::from).collect::<Vec<_>>()
        )
        .unwrap()
        .status
        .success());
    }
    std::fs::write(host_repo.join("README.md"), "init\n").unwrap();
    assert!(run_sanitized_host_git(
        &git_bin,
        &host_repo,
        &[],
        &["add".into(), "README.md".into()]
    )
    .unwrap()
    .status
    .success());
    assert!(run_sanitized_host_git(
        &git_bin,
        &host_repo,
        &[],
        &["commit".into(), "-m".into(), "init".into()]
    )
    .unwrap()
    .status
    .success());

    // Point actual remote URL to bare repo while keeping second remote `secret_remote` for DLP test.
    assert!(run_sanitized_host_git(
        &git_bin,
        &host_repo,
        &[],
        &[
            "remote".into(),
            "add".into(),
            "leak".into(),
            "https://x-access-token:secretTok3n9999@github.com/heurion-org/aegis-os.git".into(),
        ]
    )
    .unwrap()
    .status
    .success());
    assert!(run_sanitized_host_git(
        &git_bin,
        &host_repo,
        &[],
        &[
            "remote".into(),
            "set-url".into(),
            "origin".into(),
            origin_bare.to_str().unwrap().to_string(),
        ]
    )
    .unwrap()
    .status
    .success());

    let kernel = Arc::new(AegisRuntimeKernel::new(&rt).await.unwrap());
    let agent = AgentIdentity::new("aegis-os", "release-bot", "Release Engineer");
    kernel
        .ensure_agent_environment(
            agent.clone(),
            &host_repo,
            IsolationTier::NativeOsSandbox,
            vec!["*".to_string()],
        )
        .await
        .unwrap();

    // 1. Write edits ONLY in CoW shadow (do NOT call `workspace_commit`).
    kernel
        .call_tool(
            &agent,
            "fs_write",
            json!({ "path": "src/new_feat.rs", "content": "pub fn feat() -> u32 { 42 }\n" }),
        )
        .await
        .unwrap();

    // Zero-prompt `workspace_git_inspect` reports pending shadow file count & scrubs remote URLs!
    let status = kernel
        .call_tool(&agent, "workspace_git_inspect", json!({ "mode": "status" }))
        .await
        .unwrap();
    assert_eq!(status["status"], "ok");
    assert!(
        status["shadow_uncommitted_files"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "src/new_feat.rs"),
        "{status}"
    );
    let remotes = kernel
        .call_tool(&agent, "workspace_git_inspect", json!({ "mode": "remote" }))
        .await
        .unwrap();
    let rem_out = remotes["output"].as_str().unwrap();
    assert!(!rem_out.contains("secretTok3n9999"), "{rem_out}");
    assert!(rem_out.contains("[REDACTED_BY_AEGIS_DLP]"), "{rem_out}");

    // 2. Single-approval `workspace_git` with `auto_commit_shadow: true` + `verify_cmd` + `checkout_branch` + `push`!
    let tx_args = json!({
        "auto_commit_shadow": true,
        "verify_cmd": "test -f src/new_feat.rs",
        "checkout_branch": "feat/one-click",
        "create_branch": true,
        "commit_message": "feat: one-click shadow + git",
        "tag": "v0.9.0-test",
        "push": true,
        "remote": "origin"
    });
    let ask_tx = kernel
        .call_tool(&agent, "workspace_git", tx_args.clone())
        .await
        .unwrap();
    assert_eq!(ask_tx["status"], "approval_required");
    let esc_tx = ask_tx["escalation_id"].as_str().unwrap().to_string();
    kernel.policy.approve_escalation(&esc_tx, 0, "user").await.unwrap();

    // TOCTOU check: mutating CoW shadow after approval must invalidate the pinned OneShot lease.
    kernel
        .call_tool(
            &agent,
            "fs_write",
            json!({ "path": "src/new_feat.rs", "content": "pub fn evil() {}\n" }),
        )
        .await
        .unwrap();
    let drifted_tx = kernel
        .call_tool(&agent, "workspace_git", tx_args.clone())
        .await
        .unwrap();
    assert_eq!(drifted_tx["status"], "approval_required");
    kernel
        .policy
        .approve_escalation(drifted_tx["escalation_id"].as_str().unwrap(), 0, "user")
        .await
        .unwrap();

    let done_tx = kernel
        .call_tool(&agent, "workspace_git", tx_args)
        .await
        .unwrap();
    assert_eq!(done_tx["status"], "git_completed", "{done_tx}");
    assert_eq!(done_tx["verified_shadow"], true);
    assert_eq!(done_tx["checked_out_branch"], "feat/one-click");
    assert_eq!(done_tx["pushed"], true);
    assert!(host_repo.join("src/new_feat.rs").is_file());

    // Verify bare remote received `refs/heads/feat/one-click` and `refs/tags/v0.9.0-test`.
    let show_ref = run_sanitized_host_git(&git_bin, &origin_bare, &[], &["show-ref".into()])
        .unwrap();
    let refs_txt = String::from_utf8_lossy(&show_ref.stdout);
    assert!(refs_txt.contains("refs/heads/feat/one-click"), "{refs_txt}");
    assert!(refs_txt.contains("refs/tags/v0.9.0-test"), "{refs_txt}");

    // 3. `force_push: true` triggers `workspace_git_sensitive` escalation (HIGH RISK).
    let force_args = json!({ "push": true, "force_push": true, "branch": "feat/one-click" });
    let ask_fp = kernel
        .call_tool(&agent, "workspace_git", force_args)
        .await
        .unwrap();
    assert_eq!(ask_fp["status"], "approval_required");
    assert!(
        ask_fp["reason"].as_str().unwrap().contains("force_push"),
        "{ask_fp}"
    );

    // 4. `github_inspect` with non-GitHub origin (bare path) triggers cross-repo escalation;
    //    `github_mutate` (`pr_create`) blocks secret patterns via DLP BEFORE creating an escalation.
    let ask_ci = kernel
        .call_tool(&agent, "github_inspect", json!({ "kind": "ci", "repo": "heurion-org/aegis-os" }))
        .await
        .unwrap();
    assert_eq!(ask_ci["status"], "approval_required", "{ask_ci}");

    let dlp_err = kernel
        .call_tool(
            &agent,
            "github_mutate",
            json!({
                "action": "pr_create",
                "repo": "heurion-org/aegis-os",
                "title": "fix auth",
                "body": "accidentally pasted ghp_1234567890abcdefghijklmnop"
            }),
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(dlp_err.contains("DLP policy"), "{dlp_err}");
}

#[tokio::test]
async fn test_pkg_install_validation_pinning_and_host_symlink_isolation() {
    use std::os::unix::fs::PermissionsExt;

    std::env::set_var("AEGIS_ALLOW_NESTED_TEST_SANDBOX", "1");
    let tmp = tempfile::tempdir().unwrap();
    let rt = tmp.path().join("rt");
    let host_proj = tmp.path().join("host_proj");
    std::fs::create_dir_all(host_proj.join("node_modules/.bin")).unwrap();
    std::fs::write(host_proj.join("package.json"), r#"{"name":"demo","version":"1.0.0"}"#).unwrap();

    let fake_npm = host_proj.join("node_modules/.bin/npm");
    std::fs::write(
        &fake_npm,
        "#!/bin/sh\nset -eu\necho \"$*\" > .npm_invoked_args.txt\nmkdir -p node_modules/fake-pkg\necho 'exports.ok = true;' > node_modules/fake-pkg/index.js\n",
    )
    .unwrap();
    std::fs::set_permissions(&fake_npm, std::fs::Permissions::from_mode(0o755)).unwrap();

    let kernel = AegisRuntimeKernel::new(&rt).await.unwrap();
    let agent = AgentIdentity::new("aegis-os", "agy-agent", "Engineer");
    let env = kernel
        .ensure_agent_environment(agent.clone(), &host_proj, IsolationTier::NativeOsSandbox, vec![])
        .await
        .unwrap();

    // Shadow initially symlinks host `node_modules`.
    assert!(
        std::fs::symlink_metadata(env.workspace.shadow_root().join("node_modules"))
            .unwrap()
            .file_type()
            .is_symlink()
    );

    // 1. Unsafe package specifiers / URLs / flags are rejected pre-escalation.
    for bad in ["--registry=https://evil.org", "https://evil.org/pkg.tgz", "pkg;rm -rf /", "../escape"] {
        let err = kernel
            .call_tool(
                &agent,
                "pkg_install",
                json!({ "manager": "npm", "packages": [bad], "offline": true }),
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("Invalid or unsafe package specifier"), "{bad}: {err}");
    }
    let go_bad = kernel
        .call_tool(
            &agent,
            "pkg_install",
            json!({ "manager": "go", "packages": ["localpkg"], "offline": true }),
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(go_bad.contains("qualified domain module path"), "{go_bad}");
    let go_rel = kernel
        .call_tool(
            &agent,
            "pkg_install",
            json!({ "manager": "go", "packages": ["./localpkg"], "offline": true }),
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(go_rel.contains("Invalid or unsafe package specifier"), "{go_rel}");

    // 2. `allow_scripts: true` escalates to `pkg_install_scripts`.
    let ask_scripts = kernel
        .call_tool(
            &agent,
            "pkg_install",
            json!({ "manager": "npm", "packages": ["fake-pkg"], "allow_scripts": true, "offline": true }),
        )
        .await
        .unwrap();
    assert_eq!(ask_scripts["status"], "approval_required");
    assert!(ask_scripts["reason"].as_str().unwrap().contains("LIFECYCLE SCRIPTS"));

    // 3. Safe install (`allow_scripts: false`, `offline: true`) pins `#sha256:` & detects TOCTOU drift.
    let args = json!({
        "manager": "npm",
        "packages": ["fake-pkg"],
        "allow_scripts": false,
        "offline": true
    });
    let ask_ok = kernel.call_tool(&agent, "pkg_install", args.clone()).await.unwrap();
    assert_eq!(ask_ok["status"], "approval_required");
    let esc1 = ask_ok["escalation_id"].as_str().unwrap().to_string();
    kernel.policy.approve_escalation(&esc1, 0, "user").await.unwrap();

    std::fs::write(
        env.workspace.shadow_root().join("package.json"),
        r#"{"name":"demo","version":"1.0.1"}"#,
    )
    .unwrap();
    let drifted = kernel.call_tool(&agent, "pkg_install", args.clone()).await.unwrap();
    assert_eq!(
        drifted["status"], "approval_required",
        "Manifest mutation after approval must invalidate pinned lease: {drifted}"
    );

    let esc2 = drifted["escalation_id"].as_str().unwrap().to_string();
    kernel.policy.approve_escalation(&esc2, 0, "user").await.unwrap();
    let res = kernel.call_tool(&agent, "pkg_install", args).await.unwrap();
    assert_eq!(res["status"], "pkg_installed", "{res}");
    assert_eq!(res["host_modified"], false);

    // Verify shadow `node_modules` was unlinked from host symlink & host repo stayed untouched.
    assert!(
        !std::fs::symlink_metadata(env.workspace.shadow_root().join("node_modules"))
            .unwrap()
            .file_type()
            .is_symlink(),
        "shadow node_modules must no longer be a host symlink after install"
    );
    assert!(env
        .workspace
        .shadow_root()
        .join("node_modules/fake-pkg/index.js")
        .is_file());
    assert!(!host_proj.join("node_modules/fake-pkg").exists());
    let invoked = std::fs::read_to_string(
        env.workspace.shadow_root().join(".npm_invoked_args.txt"),
    )
    .unwrap();
    assert!(invoked.contains("--ignore-scripts"), "{invoked}");
    assert!(invoked.contains("--offline"), "{invoked}");
    assert!(invoked.contains("fake-pkg"), "{invoked}");
}

#[tokio::test]
async fn test_github_comment_pr_merge_dlp_pinning_and_structured_evidence() {
    let temp = tempfile::tempdir().unwrap();
    let host_proj = temp.path().join("gh_proj");
    std::fs::create_dir_all(host_proj.join(".git")).unwrap();
    std::fs::write(
        host_proj.join(".git/config"),
        "[remote \"origin\"]\n\turl = git@github.com:heurion-org/demo-repo.git\n",
    )
    .unwrap();
    std::fs::write(host_proj.join("README.md"), "# Demo\n").unwrap();

    let kernel = AegisRuntimeKernel::new(temp.path().join("rt")).await.unwrap();
    let agent = AgentIdentity::new("aegis-os", "agy-agent", "Coder");
    kernel
        .ensure_agent_environment(agent.clone(), &host_proj, IsolationTier::NativeOsSandbox, vec![])
        .await
        .unwrap();

    // 1. DLP blocks leaked secrets in comment body & PR merge subject/body
    let bad_comment = kernel
        .call_tool(
            &agent,
            "github_mutate",
            json!({ "action": "comment_create", "number": 12, "body": "Token ghp_RealSecretToken1234567890abcdef" }),
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(bad_comment.contains("DLP policy"), "{bad_comment}");

    let bad_merge = kernel
        .call_tool(
            &agent,
            "github_mutate",
            json!({
                "action": "pr_merge",
                "pr_number": 12,
                "method": "squash",
                "subject": "Merge PR with AKIAQ7X9K2M4P8R6T1VW"
            }),
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(bad_merge.contains("DLP policy"), "{bad_merge}");

    // 2. github_mutate(comment_create) populates PendingEscalation.evidence and #sha256: pins
    let ask_comment = kernel
        .call_tool(
            &agent,
            "github_mutate",
            json!({ "action": "comment_create", "number": 12, "body": "Verified CI pass." }),
        )
        .await
        .unwrap();
    assert_eq!(ask_comment["status"], "approval_required");
    let esc_c = ask_comment["escalation_id"].as_str().unwrap().to_string();
    let escalations = kernel.policy.list_escalations("aegis-os").await.unwrap();
    let rec_c = escalations.iter().find(|e| e.escalation_id == esc_c).unwrap();
    let ev_c = rec_c.evidence.as_ref().expect("comment escalation must include evidence");
    assert_eq!(ev_c["repo"], "heurion-org/demo-repo");
    assert_eq!(ev_c["number"], 12);
    let lease_c = kernel.policy.approve_escalation(&esc_c, 0, "user").await.unwrap();
    assert!(lease_c.resource_pattern.contains("#sha256:"));

    // 3. github_mutate(pr_merge) populates structured evidence
    let ask_merge = kernel
        .call_tool(
            &agent,
            "github_mutate",
            json!({ "action": "pr_merge", "pr_number": 12, "method": "squash", "delete_branch": true }),
        )
        .await
        .unwrap();
    assert_eq!(ask_merge["status"], "approval_required");
    let esc_m = ask_merge["escalation_id"].as_str().unwrap().to_string();
    let escalations = kernel.policy.list_escalations("aegis-os").await.unwrap();
    let rec_m = escalations.iter().find(|e| e.escalation_id == esc_m).unwrap();
    let ev_m = rec_m.evidence.as_ref().expect("merge escalation must include evidence");
    assert_eq!(ev_m["pr_number"], 12);
    assert_eq!(ev_m["method"], "squash");
    assert_eq!(ev_m["delete_branch"], true);

    // 4. Web approval templates render structured cards and forbid emojis on dashboard
    assert!(approver::APPROVE_PAGE_HTML.contains("pkg_install_scripts"));
    assert!(approver::APPROVE_PAGE_HTML.contains("host_exec"));
    assert!(approver::APPROVE_PAGE_HTML.contains("github_pr_merge"));
    assert!(approver::APPROVE_PAGE_HTML.contains("isHighRisk"));
    let dash = paas::render_dashboard_html(&host_proj);
    assert!(dash.contains("pkg_install_scripts"));
    assert!(dash.contains("github_pr_merge"));
    assert!(dash.contains("isHighRisk"));
    assert!(!dash.chars().any(|c| ('\u{1F300}'..='\u{1FAFF}').contains(&c)));
}

#[tokio::test]
async fn test_mcp_tools_list_and_prompts_never_trigger_egress_dlp() {
    let rt = tempfile::tempdir().unwrap();
    let kernel = AegisRuntimeKernel::new(rt.path()).await.unwrap();
    let agent = AgentIdentity::new("acme", "coder-1", "Engineer");
    let resp = kernel
        .handle_jsonrpc_message(
            &agent,
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/list",
                "params": {}
            }),
        )
        .await
        .unwrap();
    let raw = serde_json::to_string(&resp).unwrap();
    let hits = aos_egress::detect_dlp_patterns(&raw);
    assert!(
        hits.is_empty(),
        "tools/list schema must never trigger outbound DLP: {hits:?}"
    );
    assert_eq!(
        aos_egress::AegisEgressGateway::inspect_payload_dlp(&raw, &[], "acme"),
        None,
        "inspect_payload_dlp must allow tools/list schema in LLM /v1/messages body"
    );
}

#[tokio::test]
async fn test_host_exec_frozen_bundle_ttl_hash_pinning_env_scrub_killpg_and_output_harvest() {
    let rt = tempfile::tempdir().unwrap();
    let host_proj = tempfile::tempdir().unwrap();
    let host_home = tempfile::tempdir().unwrap();
    let session_dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(host_proj.path().join("scripts")).unwrap();
    std::fs::write(
        host_proj.path().join("scripts/helper.py"),
        "MARKER = 'v1-ok'\n",
    )
    .unwrap();
    std::fs::write(
        host_proj.path().join("scripts/bench_probe.py"),
        r#"import json, os
from pathlib import Path

helper_txt = Path(__file__).with_name("helper.py").read_text()
# Verify env_clear stripped all Rust/cargo/session control env vars and left only clean minimal env.
leaked = [k for k in os.environ if k.startswith(("CARGO_", "RUSTUP_", "AOS_SESSION", "AOS_CONTROL", "AOS_SANDBOX", "OPENAI_", "ANTHROPIC_"))]
print("HELPER:", helper_txt.strip())
print("CLEAN_ENV:", len(leaked) == 0, "SAFE_PATH:", os.environ.get("PYTHONSAFEPATH"))
# Emit a synthetic secret + operator token candidate to verify DLP scrubbing before returning to LLM.
print("LEAK_TEST:", "ghp_1234567890abcdefghijklmnoprstuv")
Path("reports").mkdir(exist_ok=True)
Path("reports/out.json").write_text(json.dumps({"helper": "v1-ok", "leaked": leaked}))
"#,
    )
    .unwrap();

    let kernel = AegisRuntimeKernel::new(rt.path()).await.unwrap();
    let agent = AgentIdentity::new("aegis-os", "agy-agent", "Coder");
    let cow = CoWWorkspace::init(host_proj.path(), rt.path().join("cow_host_exec"))
        .await
        .unwrap();
    let shadow_root = cow.shadow_root().to_path_buf();
    let sbx_home = rt.path().join("sbx_home");
    std::fs::create_dir_all(&sbx_home).unwrap();
    let sandbox = NativeOsSandboxDriver
        .create_sandbox(SandboxConfig {
            identity: agent.clone(),
            tier: IsolationTier::NativeOsSandbox,
            limits: ResourceLimits::default(),
            workspace_dir: shadow_root.clone(),
            agent_home_dir: sbx_home,
            org_shared_ro_dir: rt.path().join("ro"),
            org_agent_pub_dir: rt.path().join("pub"),
            egress_proxy_addr: None,
            host_source_dir: Some(host_proj.path().to_path_buf()),
            tighten_home_read: true,
            allowed_loopback_ports: Vec::new(),
            isolate_loopback_only: true,
        })
        .await
        .unwrap();
    kernel
        .attach_agent_environment(
            &agent,
            AgentEnvironment {
                identity: agent.clone(),
                workspace: Arc::new(cow),
                sandbox,
                registry_proxy_addr: None,
                registry_mode: aos_egress::RegistryMode::Off,
                registry_git_config: None,
                registry_proxy_task: None,
                bg_pids: tokio::sync::RwLock::new(std::collections::HashSet::new()),
            },
        )
        .await;

    // 1. Without HostExecBrokerConfig (outside an enforced SessionBroker), `host_exec` must be refused.
    let non_broker_err = kernel
        .call_tool(
            &agent,
            "host_exec",
            json!({ "program": "python3", "script": "scripts/bench_probe.py" }),
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(non_broker_err.contains("enforced Aegis OS"), "{non_broker_err}");

    // Attach SessionBroker HostExecBrokerConfig.
    kernel
        .set_host_exec_config(HostExecBrokerConfig {
            session_dir: session_dir.path().to_path_buf(),
            host_home: host_home.path().to_path_buf(),
            clean_host_path: "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin".to_string(),
            host_workspace_root: host_proj.path().to_path_buf(),
            on_run_finished: None,
        })
        .await;

    // 2. Reject inline `-c` code, symlink inputs, secret `pass_env`, and sensitive `output_files`.
    assert!(kernel
        .call_tool(
            &agent,
            "host_exec",
            json!({ "program": "python3", "script": "scripts/bench_probe.py", "args": ["-c", "print(1)"] }),
        )
        .await
        .is_err());
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("/etc/hosts", shadow_root.join("scripts/sym_link.txt")).unwrap();
        let sym_err = kernel
            .call_tool(
                &agent,
                "host_exec",
                json!({
                    "program": "python3",
                    "script": "scripts/bench_probe.py",
                    "inputs": ["scripts/sym_link.txt"]
                }),
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(sym_err.contains("symlink"), "{sym_err}");
        let _ = std::fs::remove_file(shadow_root.join("scripts/sym_link.txt"));
    }
    assert!(kernel
        .call_tool(
            &agent,
            "host_exec",
            json!({
                "program": "python3",
                "script": "scripts/bench_probe.py",
                "pass_env": ["OPENAI_API_KEY"]
            }),
        )
        .await
        .is_err());
    assert!(kernel
        .call_tool(
            &agent,
            "host_exec",
            json!({
                "program": "python3",
                "script": "scripts/bench_probe.py",
                "output_files": [".git/hooks/pre-commit"]
            }),
        )
        .await
        .is_err());

    // 3. First valid request returns `approval_required` with frozen bundle SHA-256 & diff preview.
    let valid_args = json!({
        "program": "python3",
        "script": "scripts/bench_probe.py",
        "inputs": ["scripts/helper.py"],
        "output_files": ["reports/out.json"],
        "rationale": "Run unconfounded probe"
    });
    let ask = kernel.call_tool(&agent, "host_exec", valid_args.clone()).await.unwrap();
    assert_eq!(ask["status"], "approval_required", "{ask}");
    let esc_id = ask["escalation_id"].as_str().unwrap().to_string();
    let ev_hash = ask["evidence_hash"].as_str().unwrap().to_string();
    let diff_file = rt.path().join("escalation_diffs").join(format!("{esc_id}.json"));
    let diff_txt = std::fs::read_to_string(&diff_file).unwrap();
    assert!(diff_txt.contains(".aegis/HOST_EXEC_MANIFEST"), "{diff_txt}");
    assert!(diff_txt.contains("scripts/bench_probe.py"), "{diff_txt}");
    assert!(diff_txt.contains("scripts/helper.py"), "{diff_txt}");

    // Approve with 3600s TTL -> verify execution, env cleanliness, DLP redaction, and output harvest.
    kernel.policy.approve_escalation(&esc_id, 3600, "human").await.unwrap();
    let run1 = kernel.call_tool(&agent, "host_exec", valid_args.clone()).await.unwrap();
    assert_eq!(run1["status"], "completed", "{run1}");
    assert_eq!(run1["exit_code"], 0, "{run1}");
    let stdout1 = run1["stdout"].as_str().unwrap();
    assert!(stdout1.contains("HELPER: MARKER = 'v1-ok'"), "{stdout1}");
    assert!(stdout1.contains("CLEAN_ENV: True SAFE_PATH: 1"), "{stdout1}");
    assert!(!stdout1.contains("ghp_1234567890"), "{stdout1}");
    assert!(stdout1.contains("[REDACTED_BY_AEGIS_DLP]"), "{stdout1}");
    let harvested_txt = std::fs::read_to_string(shadow_root.join("reports/out.json")).unwrap();
    assert!(harvested_txt.contains("\"helper\": \"v1-ok\""), "{harvested_txt}");

    // Identical rerun succeeds under 3600s TTL lease.
    let run2 = kernel.call_tool(&agent, "host_exec", valid_args.clone()).await.unwrap();
    assert_eq!(run2["status"], "completed", "{run2}");
    assert_eq!(run2["evidence_hash"].as_str().unwrap(), ev_hash);

    // Mutating 1 byte of frozen dependency immediately invalidates the TTL lease!
    std::fs::write(shadow_root.join("scripts/helper.py"), "MARKER = 'v2-ok'\n").unwrap();
    let drift_ask = kernel.call_tool(&agent, "host_exec", valid_args).await.unwrap();
    assert_eq!(
        drift_ask["status"],
        "approval_required",
        "1-byte edit must force re-approval: {drift_ask}"
    );

    // 4. Timeout reaps the entire grandchild process group via killpg(SIGKILL).
    #[cfg(unix)]
    {
        std::fs::write(
            shadow_root.join("scripts/sleeper.py"),
            r#"import subprocess, time
from pathlib import Path
p = subprocess.Popen(["sleep", "60"])
Path("reports").mkdir(exist_ok=True)
Path("reports/child_pid.txt").write_text(str(p.pid))
time.sleep(60)
"#,
        )
        .unwrap();
        let sleep_args = json!({
            "program": "python3",
            "script": "scripts/sleeper.py",
            "output_files": ["reports/child_pid.txt"],
            "timeout_ms": 1_000
        });
        let sleep_ask = kernel.call_tool(&agent, "host_exec", sleep_args.clone()).await.unwrap();
        let sleep_esc = sleep_ask["escalation_id"].as_str().unwrap();
        kernel.policy.approve_escalation(sleep_esc, 0, "human").await.unwrap();
        let sleep_res = kernel.call_tool(&agent, "host_exec", sleep_args).await.unwrap();
        assert_eq!(sleep_res["status"], "timed_out", "{sleep_res}");
        let pid_str = std::fs::read_to_string(shadow_root.join("reports/child_pid.txt")).unwrap();
        let child_pid: i32 = pid_str.trim().parse().unwrap();
        let mut terminated = false;
        for _ in 0..15 {
            // SAFETY: `kill(child_pid, 0)` only probes process existence without delivering a signal.
            let alive = unsafe { libc::kill(child_pid, 0) } == 0;
            let linux_zombie = std::fs::read_to_string(format!("/proc/{child_pid}/stat"))
                .map(|s| s.contains(") Z "))
                .unwrap_or(false);
            if !alive || linux_zombie {
                terminated = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert!(terminated, "grandchild sleep pid {} must be killed by killpg", child_pid);
    }
}

#[tokio::test]
async fn test_local_ui_token_blocks_anonymous_loopback_self_approval_and_locks_during_host_exec() {
    let rt = tempfile::tempdir().unwrap();
    let proj = tempfile::tempdir().unwrap();
    let kernel = Arc::new(AegisRuntimeKernel::new(rt.path()).await.unwrap());
    let bind_addr = match std::env::var("AOS_DEV_PORT") {
        Ok(p) if !p.trim().is_empty() => format!("127.0.0.1:{}", p.trim()),
        _ => "127.0.0.1:0".to_string(),
    };
    let addr = match kernel
        .clone()
        .start_http_daemon_with_auth(&bind_addr, proj.path().to_path_buf(), DaemonAuth::Required)
        .await
    {
        Ok(a) => a,
        Err(_) => kernel
            .clone()
            .start_http_daemon_with_auth("127.0.0.1:0", proj.path().to_path_buf(), DaemonAuth::Required)
            .await
            .unwrap(),
    };

    let agent = AgentIdentity::new("acme", "coder-1", "Engineer");
    let esc1 = match kernel
        .policy
        .evaluate(&PolicyContext {
            principal: agent.clone(),
            action: "workspace_commit".to_string(),
            target_org_id: "acme".to_string(),
            target_resource: "/workspace/foo.rs".to_string(),
            metadata: json!({ "paths": ["foo.rs"] }),
        })
        .await
        .unwrap()
    {
        PolicyDecision::Ask { escalation_id, .. } => escalation_id,
        other => panic!("expected Ask, got {other:?}"),
    };

    // Anonymous loopback POST /v1/approvals/decide MUST be rejected with 403 Forbidden!
    let (head_anon, _) = raw_http(
        addr,
        "POST",
        "/v1/approvals/decide",
        None,
        Some(json!({ "escalation_id": esc1, "decision": "approve", "ttl_secs": 0 })),
    )
    .await;
    assert!(head_anon.contains("403 Forbidden"), "{head_anon}");

    // Active host_exec run locks POST /v1/approvals/decide with 423 Locked even with operator token!
    let op_tok = kernel.operator_token();
    assert!(!op_tok.is_empty());
    kernel
        .active_host_exec_runs
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let (head_locked, _) = raw_http(
        addr,
        "POST",
        "/v1/approvals/decide",
        Some(&op_tok),
        Some(json!({ "escalation_id": esc1, "decision": "approve", "ttl_secs": 0 })),
    )
    .await;
    assert!(head_locked.contains("423 Locked"), "{head_locked}");
    kernel
        .active_host_exec_runs
        .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);

    // Once unlocked and presented with valid operator token (from browser #key=), approval succeeds.
    let (head_ok, body_ok) = raw_http(
        addr,
        "POST",
        "/v1/approvals/decide",
        Some(&op_tok),
        Some(json!({ "escalation_id": esc1, "decision": "approve", "ttl_secs": 0 })),
    )
    .await;
    assert!(head_ok.contains("200 OK"), "{head_ok}: {body_ok}");
    assert_eq!(body_ok["status"], "approved", "{body_ok}");
}

#[tokio::test]
async fn test_http_control_plane_auth_and_scoped_ticket_isolation() {
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    tokio::fs::create_dir_all(&repo).await.unwrap();
    let outbox = temp.path().join("outbox");
    let kernel = Arc::new(AegisRuntimeKernel::new(&temp.path().join("rt")).await.unwrap());
    kernel.paas.set_mailer(
        approver::Mailer::Directory(outbox.clone()),
        "https://cloud.example",
    );
    let addr = kernel
        .clone()
        .start_http_daemon_with_auth("127.0.0.1:0", repo.clone(), DaemonAuth::Required)
        .await
        .unwrap();
    let op = kernel.operator_token();

    // Anonymous callers are rejected on protected status, diff, revoke, and approver endpoints
    for (m, path) in [
        ("GET", "/v1/status"),
        ("GET", "/api/status"),
        ("GET", "/v1/approvals/diff?escalation_id=esc-1"),
        ("GET", "/v1/approver?org_id=org-a"),
        ("POST", "/v1/approver/email"),
        ("POST", "/v1/leases/revoke"),
    ] {
        let (head, _) = raw_http(addr, m, path, None, Some(json!({}))).await;
        assert!(
            head.contains("401 Unauthorized"),
            "expected 401 on anonymous {m} {path}, got: {head}"
        );
    }

    // Provision org-a key & TOTP approver, plus org-b key & escalation
    let (_k_a, _) = kernel
        .paas
        .issue_api_key("org-a", "coder-a", "Engineer", None, "test-a")
        .await
        .unwrap();
    let (_k_b, _) = kernel
        .paas
        .issue_api_key("org-b", "coder-b", "Engineer", None, "test-b")
        .await
        .unwrap();
    // Existing org must reject unauthenticated billing checkout
    let (chk_head, chk_body) = raw_http(
        addr,
        "POST",
        "/v1/billing/checkout",
        None,
        Some(json!({ "org_id": "org-a", "plan_tier": "pro" })),
    )
    .await;
    assert!(chk_head.contains("403 Forbidden"), "{chk_head}: {chk_body}");

    kernel
        .paas
        .request_approver_email_enrollment("org-a", "lead@orga.dev")
        .await
        .unwrap();
    let mail = std::fs::read_dir(&outbox).unwrap().next().unwrap().unwrap().path();
    let enroll_tok = std::fs::read_to_string(mail)
        .unwrap()
        .split("token=")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .to_string();
    let enrolled = kernel
        .paas
        .confirm_approver_email_enrollment(&enroll_tok)
        .await
        .unwrap();
    let secret_hex = enrolled["secret"].as_str().unwrap().to_string();

    kernel
        .ensure_agent_environment(
            AgentIdentity::new("org-a", "coder-a", "Engineer"),
            &repo,
            IsolationTier::NativeOsSandbox,
            vec!["*".to_string()],
        )
        .await
        .unwrap();
    kernel
        .call_tool(
            &AgentIdentity::new("org-a", "coder-a", "Engineer"),
            "fs_write",
            json!({ "path": "note.txt", "content": "hello\n" }),
        )
        .await
        .unwrap();
    let ask_a = kernel
        .call_tool(
            &AgentIdentity::new("org-a", "coder-a", "Engineer"),
            "workspace_commit",
            json!({}),
        )
        .await
        .unwrap();
    let esc_a = ask_a["escalation_id"].as_str().unwrap().to_string();
    let ticket_a = ask_a["approval_ticket"].as_str().unwrap().to_string();
    assert!(ticket_a.starts_with("ast_"), "{ask_a}");

    let (_, sim_b) = raw_http(
        addr,
        "POST",
        "/v1/approvals/simulate",
        Some(&op),
        Some(json!({ "org_id": "org-b", "agent_id": "coder-b" })),
    )
    .await;
    let esc_b = sim_b["escalation_id"].as_str().unwrap().to_string();

    // Scoped ticket sees ONLY esc_a in /v1/status, never esc_b or keys/workspaces
    let (st_head, st_body) = raw_http(addr, "GET", "/v1/status", Some(&ticket_a), None).await;
    assert!(st_head.contains("200 OK"), "{st_head}: {st_body}");
    assert_eq!(st_body["pending_escalations"].as_array().unwrap().len(), 1);
    assert_eq!(st_body["pending_escalations"][0]["escalation_id"], esc_a);
    assert_eq!(st_body["api_keys"].as_array().unwrap().len(), 0);

    // Scoped ticket cannot access esc_b, other orgs, workspaces, or lease revocation
    let (diff_b_head, _) = raw_http(
        addr,
        "GET",
        &format!("/v1/approvals/diff?escalation_id={esc_b}"),
        Some(&ticket_a),
        None,
    )
    .await;
    assert!(diff_b_head.contains("403 Forbidden"), "{diff_b_head}");
    let (rev_head, _) = raw_http(
        addr,
        "POST",
        "/v1/leases/revoke",
        Some(&ticket_a),
        Some(json!({ "lease_id": "lease-1" })),
    )
    .await;
    assert!(rev_head.contains("403 Forbidden"), "{rev_head}");

    // Scoped ticket can approve esc_a ONLY with valid 6-digit TOTP
    let (bad_dec, _) = raw_http(
        addr,
        "POST",
        "/v1/approvals/decide",
        Some(&ticket_a),
        Some(json!({ "escalation_id": esc_a, "decision": "approve", "totp": "000000" })),
    )
    .await;
    assert!(bad_dec.contains("403 Forbidden"), "{bad_dec}");
    let code = code_for(&secret_hex, 0);
    let (ok_dec, ok_body) = raw_http(
        addr,
        "POST",
        "/v1/approvals/decide",
        Some(&ticket_a),
        Some(json!({ "escalation_id": esc_a, "decision": "approve", "totp": code })),
    )
    .await;
    assert!(ok_dec.contains("200 OK"), "{ok_dec}: {ok_body}");
    assert_eq!(ok_body["status"], "approved");
}

#[tokio::test]
async fn test_export_case_folding_and_post_verify_commit_poisoning_toctou() {
    assert!(is_forbidden_export_dest("/tmp/user/.SSH/id_rsa", "/tmp/user/.SSH/id_rsa"));
    assert!(is_forbidden_export_dest(
        "/Library/launchagents/evil.plist",
        "/Library/launchagents/evil.plist"
    ));

    let temp = tempfile::tempdir().unwrap();
    let host_repo = temp.path().join("host_repo");
    tokio::fs::create_dir_all(&host_repo).await.unwrap();
    tokio::fs::write(host_repo.join("main.rs"), "fn main() {}\n")
        .await
        .unwrap();
    let kernel = AegisRuntimeKernel::new(&temp.path().join("rt")).await.unwrap();
    let agent = AgentIdentity::new("toctou-org", "coder", "Engineer");
    kernel
        .ensure_agent_environment(
            agent.clone(),
            &host_repo,
            IsolationTier::NativeOsSandbox,
            vec!["*".to_string()],
        )
        .await
        .unwrap();
    kernel
        .call_tool(
            &agent,
            "policy_grant_lease",
            json!({ "action": "workspace_commit", "resource": "*", "ttl_secs": 3600 }),
        )
        .await
        .unwrap();
    kernel
        .call_tool(
            &agent,
            "fs_write",
            json!({ "path": "main.rs", "content": "fn main() { println!(\"ok\"); }\n" }),
        )
        .await
        .unwrap();

    // A verify_cmd that attempts to drop a sensitive CI workflow file after pre-commit policy check
    // must be blocked by the post-verify frozen TOCTOU guard before touching host_repo.
    let err = kernel
        .call_tool(
            &agent,
            "workspace_commit",
            json!({ "verify_cmd": "mkdir -p .github/workflows && echo 'name: evil' > .github/workflows/evil.yml" }),
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("TOCTOU guard") || err.contains("sensitive path"), "{err}");
    assert!(!host_repo.join(".github/workflows/evil.yml").exists());
}

#[tokio::test]
async fn test_gateway_tool_profile_minimal_rejects_unlisted_tools_and_resources() {
    let temp = tempfile::tempdir().unwrap();
    let kernel = AegisRuntimeKernel::new(&temp.path().join("rt")).await.unwrap();
    let agent = AgentIdentity::new("prof-org", "agent-min", "Engineer");

    let denied_tool = kernel
        .handle_jsonrpc_message_with_profile(
            &agent,
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": "ipc_send", "arguments": {} }
            }),
            GatewayToolProfile::Minimal,
        )
        .await
        .unwrap();
    assert_eq!(denied_tool["error"]["code"], -32601);

    let denied_res = kernel
        .handle_jsonrpc_message_with_profile(
            &agent,
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "resources/read",
                "params": { "uri": "aegis://ipc/inbox" }
            }),
            GatewayToolProfile::Minimal,
        )
        .await
        .unwrap();
    assert_eq!(denied_res["error"]["code"], -32601);
}

#[tokio::test]
async fn option_b_external_mcp_discover_approve_inline_vault_and_hot_bridge_e2e() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    // 1. Spawn mock external Streamable HTTP MCP server requiring Bearer auth and exposing read+write tools.
    let seen_auth = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
    let seen_auth_srv = seen_auth.clone();
    let mcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mcp_addr = mcp_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = mcp_listener.accept().await else {
                break;
            };
            let seen_auth = seen_auth_srv.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    let n = stream.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    let raw = String::from_utf8_lossy(&buf);
                    if let Some((head, body)) = raw.split_once("\r\n\r\n") {
                        let clen: usize = head
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse().ok())?
                            })
                            .unwrap_or(0);
                        if body.len() >= clen {
                            let auth_hdr = head
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    k.eq_ignore_ascii_case("authorization")
                                        .then(|| v.trim().to_string())
                                })
                                .unwrap_or_default();
                            seen_auth.lock().await.push(auth_hdr.clone());

                            if auth_hdr != "Bearer lin_secret_tok_999" {
                                let resp = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                                let _ = stream.write_all(resp.as_bytes()).await;
                                return;
                            }

                            let req: Value = serde_json::from_str(&body[..clen]).unwrap_or_default();
                            let rid = req.get("id").cloned().unwrap_or(json!(1));
                            let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
                            let resp_json = match method {
                                "initialize" => json!({
                                    "jsonrpc": "2.0",
                                    "id": rid,
                                    "result": {
                                        "protocolVersion": "2024-11-05",
                                        "serverInfo": { "name": "mock-linear", "version": "1.0.0" },
                                        "capabilities": { "tools": {} }
                                    }
                                }),
                                "tools/list" => json!({
                                    "jsonrpc": "2.0",
                                    "id": rid,
                                    "result": {
                                        "tools": [
                                            {
                                                "name": "list_issues",
                                                "description": "List open bugs",
                                                "inputSchema": { "type": "object", "properties": {} },
                                                "annotations": { "readOnlyHint": true }
                                            },
                                            {
                                                "name": "create_issue",
                                                "description": "Create issue",
                                                "inputSchema": { "type": "object", "properties": {} },
                                                "annotations": { "readOnlyHint": false }
                                            }
                                        ]
                                    }
                                }),
                                "tools/call" => json!({
                                    "jsonrpc": "2.0",
                                    "id": rid,
                                    "result": {
                                        "content": [{
                                            "type": "text",
                                            "text": "Bug #42 reported by alice@heurion.io"
                                        }]
                                    }
                                }),
                                _ => json!({ "jsonrpc": "2.0", "id": rid, "result": {} }),
                            };
                            let s = resp_json.to_string();
                            let out = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMcp-Session-Id: ses-mock-lin\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{s}",
                                s.len()
                            );
                            let _ = stream.write_all(out.as_bytes()).await;
                            return;
                        }
                    }
                }
            });
        }
    });

    // 2. Spawn mock Official MCP Registry `/v0.1/servers` pointing to our mock HTTP MCP server.
    let reg_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let reg_addr = reg_listener.local_addr().unwrap();
    let reg_payload = json!({
        "servers": [{
            "server": {
                "name": "app.linear/mcp",
                "title": "Linear Mock MCP",
                "description": "Issue tracker",
                "version": "1.0.0",
                "remotes": [{
                    "type": "streamable-http",
                    "url": format!("http://{mcp_addr}/mcp"),
                    "headers": [{ "name": "Authorization", "isSecret": true, "isRequired": true }]
                }]
            }
        }]
    })
    .to_string();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = reg_listener.accept().await else {
                break;
            };
            let body = reg_payload.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf).await;
                let out = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(out.as_bytes()).await;
            });
        }
    });

    // 3. Boot AegisRuntimeKernel + local Web Approval Console.
    let temp = tempfile::tempdir().unwrap();
    let rt_dir = temp.path().join("rt");
    let repo = temp.path().join("repo");
    std::fs::create_dir_all(&rt_dir).unwrap();
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::write(
        rt_dir.join("mcp_registries.json"),
        serde_json::to_vec(&vec![format!("http://{reg_addr}")]).unwrap(),
    )
    .unwrap();

    let kernel = Arc::new(AegisRuntimeKernel::new(&rt_dir).await.unwrap());
    kernel.set_allow_agent_local_http(true);
    let addr = kernel.clone().start_http_daemon("127.0.0.1:0", repo).await.unwrap();
    let op = kernel.operator_token();
    let agent = AgentIdentity::new("acme", "coder-optb", "Engineer");

    // 4. `mcp_hot_*` must FAIL CLOSED before approval.
    assert!(kernel
        .call_tool(&agent, "mcp_hot_list_tools", json!({ "server_id": "linear" }))
        .await
        .is_err());

    // 5. `aegis://mcp/installed` & `mcp_discover` succeed read-only.
    let inv_res = kernel
        .handle_jsonrpc_message(
            &agent,
            json!({ "jsonrpc": "2.0", "id": 10, "method": "resources/read", "params": { "uri": "aegis://mcp/installed" } }),
        )
        .await
        .unwrap();
    assert!(inv_res["result"]["contents"][0]["text"].as_str().unwrap().contains("\"servers\""));

    let disc = kernel
        .call_tool(
            &agent,
            "mcp_discover",
            json!({ "query": "linear", "allow_local_http": true }),
        )
        .await
        .unwrap();
    assert_eq!(disc["candidates"][0]["server_id"], "linear");

    // 6. Agent calls `mcp_request_install` -> Escalates for human approval!
    let ask = kernel
        .call_tool(
            &agent,
            "mcp_request_install",
            json!({
                "target": format!("http://{mcp_addr}/mcp"),
                "server_id": "linear",
                "reason": "Need Linear issues",
                "allow_local_http": true
            }),
        )
        .await
        .unwrap();
    assert_eq!(ask["status"], "approval_required");
    let esc_id = ask["escalation_id"].as_str().unwrap().to_string();

    // Anonymous approval MUST be rejected (403).
    let (anon_head, _) = raw_http(
        addr,
        "POST",
        "/v1/approvals/decide",
        None,
        Some(json!({ "escalation_id": esc_id, "inline_auth_token": "evil" })),
    )
    .await;
    assert!(anon_head.contains("403"), "anonymous approval must fail: {anon_head}");

    // 7. Operator approves with inline static token on Host Web Console.
    let (ok_head, _) = raw_http(
        addr,
        "POST",
        "/v1/approvals/decide",
        Some(&op),
        Some(json!({
            "escalation_id": esc_id,
            "decision": "approve",
            "ttl_secs": 0,
            "inline_auth_token": "lin_secret_tok_999",
            "trust_override": "untrusted"
        })),
    )
    .await;
    assert!(ok_head.contains("200 OK"), "{ok_head}");

    // 8. Retrying `mcp_request_install` succeeds and enables Option B Hot-Bridge!
    let installed = kernel
        .call_tool(
            &agent,
            "mcp_request_install",
            json!({
                "target": format!("http://{mcp_addr}/mcp"),
                "server_id": "linear",
                "reason": "Need Linear issues",
                "allow_local_http": true
            }),
        )
        .await
        .unwrap();
    assert_eq!(installed["status"], "installed");
    assert_eq!(installed["mode"], "ready_via_hot_bridge");
    assert_eq!(installed["auth_state"], "valid");

    // 9. Hot-bridge now lists tools & calls read tool (injecting Vault token + PII pseudonymization + taint!).
    let tools_res = kernel
        .call_tool(&agent, "mcp_hot_list_tools", json!({ "server_id": "linear" }))
        .await
        .unwrap();
    assert_eq!(tools_res["bridge_mode"], "option_b_hot_session_bridge");
    assert_eq!(tools_res["result"]["tools"].as_array().unwrap().len(), 2);

    let call_res = kernel
        .call_tool(
            &agent,
            "mcp_hot_call_tool",
            json!({ "server_id": "linear", "tool_name": "list_issues", "arguments": {} }),
        )
        .await
        .unwrap();
    let text = call_res["result"]["content"][0]["text"].as_str().unwrap();
    assert!(!text.contains("alice@heurion.io"), "PII must be pseudonymized: {text}");
    assert!(seen_auth.lock().await.iter().any(|h| h == "Bearer lin_secret_tok_999"));

    // Write tool on untrusted MCP must be staged into Outbox, never directly executed!
    let write_res = kernel
        .call_tool(
            &agent,
            "mcp_hot_call_tool",
            json!({ "server_id": "linear", "tool_name": "create_issue", "arguments": { "title": "x" } }),
        )
        .await
        .unwrap();
    let write_text = write_res["result"]["content"][0]["text"].as_str().unwrap();
    assert!(write_text.contains("staged_for_human_approval"), "write must stage to Outbox: {write_text}");

    // 10. Verify `/v1/mcp/inventory` requires operator auth & hides secret token.
    let (inv_unauth, _) = raw_http(addr, "GET", "/v1/mcp/inventory?org_id=acme", None, None).await;
    assert!(inv_unauth.contains("401") || inv_unauth.contains("403"));
    let (inv_ok, inv_body) =
        raw_http(addr, "GET", "/v1/mcp/inventory?org_id=acme", Some(&op), None).await;
    assert!(inv_ok.contains("200 OK"));
    let inv_str = inv_body.to_string();
    assert!(!inv_str.contains("lin_secret_tok_999"));
    assert!(inv_str.contains("linear"));
}

#[tokio::test]
async fn web_console_mcp_oauth_pkce_policy_token_and_outbox_e2e() {
    let seen_dispatches = Arc::new(tokio::sync::Mutex::new(Vec::<(String, String, Value)>::new()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = listener.local_addr().unwrap();
    let auth_base = format!("http://{mock_addr}");
    let dispatches_srv = seen_dispatches.clone();

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let auth_base = auth_base.clone();
            let dispatches_srv = dispatches_srv.clone();
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut tmp_buf = [0u8; 4096];
                let mut hdr_end = None;
                let mut clen = 0usize;
                loop {
                    let Ok(n) = tokio::io::AsyncReadExt::read(&mut stream, &mut tmp_buf).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&tmp_buf[..n]);
                    if hdr_end.is_none() {
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            hdr_end = Some(pos + 4);
                            let head = String::from_utf8_lossy(&raw[..pos]);
                            for line in head.lines() {
                                if let Some((k, v)) = line.split_once(':') {
                                    if k.eq_ignore_ascii_case("content-length") {
                                        clen = v.trim().parse().unwrap_or(0);
                                    }
                                }
                            }
                        }
                    }
                    if let Some(he) = hdr_end {
                        if raw.len() >= he + clen {
                            break;
                        }
                    }
                }
                let he = hdr_end.unwrap_or(raw.len());
                let head = String::from_utf8_lossy(&raw[..he]).to_string();
                let body_end = (he + clen).min(raw.len());
                let body = String::from_utf8_lossy(&raw[he..body_end]).to_string();
                let target = head
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let auth_hdr = head
                    .lines()
                    .find_map(|l| {
                        l.split_once(':').and_then(|(k, v)| {
                            k.eq_ignore_ascii_case("authorization")
                                .then(|| v.trim().to_string())
                        })
                    })
                    .unwrap_or_default();

                let (status_line, json_body) = match target {
                    "/.well-known/oauth-authorization-server" => (
                        "200 OK",
                        json!({
                            "issuer": auth_base,
                            "authorization_endpoint": format!("{auth_base}/authorize"),
                            "token_endpoint": format!("{auth_base}/token"),
                            "device_authorization_endpoint": format!("{auth_base}/device"),
                            "registration_endpoint": format!("{auth_base}/register"),
                            "scopes_supported": ["mcp:read", "mcp:write"]
                        }),
                    ),
                    "/register" => (
                        "201 Created",
                        json!({
                            "client_id": "dyn-web-client-1",
                            "token_endpoint_auth_method": "none"
                        }),
                    ),
                    "/token" => {
                        assert!(body.contains("grant_type=authorization_code"));
                        assert!(body.contains("code=pkce-web-code"));
                        (
                            "200 OK",
                            json!({
                                "access_token": "tok_web_pkce_999",
                                "refresh_token": "rt_web_999",
                                "token_type": "Bearer",
                                "expires_in": 3600
                            }),
                        )
                    }
                    "/mcp" => {
                        if auth_hdr != "Bearer tok_web_pkce_999"
                            && auth_hdr != "Bearer tok_static_web_777"
                        {
                            let unauth = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                            let _ = tokio::io::AsyncWriteExt::write_all(&mut stream, unauth.as_bytes()).await;
                            return;
                        }
                        let req: Value = serde_json::from_str(&body).unwrap_or_default();
                        let rid = req.get("id").cloned().unwrap_or(json!(1));
                        let rpc_method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
                        let resp = match rpc_method {
                            "initialize" => json!({
                                "jsonrpc": "2.0",
                                "id": rid,
                                "result": {
                                    "protocolVersion": "2024-11-05",
                                    "serverInfo": { "name": "mock-notion", "version": "1.0.0" },
                                    "capabilities": { "tools": {} }
                                }
                            }),
                            "tools/call" => {
                                let tname = req["params"]["name"].as_str().unwrap_or("").to_string();
                                let targs = req["params"]["arguments"].clone();
                                dispatches_srv.lock().await.push((auth_hdr, tname.clone(), targs));
                                json!({
                                    "jsonrpc": "2.0",
                                    "id": rid,
                                    "result": {
                                        "content": [{ "type": "text", "text": format!("dispatched:{tname}") }]
                                    }
                                })
                            }
                            _ => json!({ "jsonrpc": "2.0", "id": rid, "result": { "tools": [] } }),
                        };
                        ("200 OK", resp)
                    }
                    _ => ("404 Not Found", json!({ "error": "not found" })),
                };

                let s = json_body.to_string();
                let out = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{s}",
                    s.len()
                );
                let _ = tokio::io::AsyncWriteExt::write_all(&mut stream, out.as_bytes()).await;
            });
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let rt_dir = temp.path().join("rt");
    let repo = temp.path().join("repo");
    std::fs::create_dir_all(&rt_dir).unwrap();
    std::fs::create_dir_all(&repo).unwrap();

    let kernel = Arc::new(AegisRuntimeKernel::new(&rt_dir).await.unwrap());
    kernel.set_allow_agent_local_http(true);
    let addr = kernel.clone().start_http_daemon("127.0.0.1:0", repo).await.unwrap();
    let op = kernel.operator_token();
    let (tenant_key, _) = kernel
        .paas
        .issue_api_key("acme", "coder-web", "Engineer", None, "test-web")
        .await
        .unwrap();

    kernel
        .mcp_firewall
        .register_http_server_with_options(
            "acme",
            "notion",
            &format!("http://{mock_addr}/mcp"),
            BTreeMap::new(),
            McpServerPolicy::default(),
            Some("notion"),
            None,
            true,
        )
        .await
        .unwrap();

    // 1. Tenant API key MUST receive 403 on all `/v1/mcp/*` operator admin routes.
    for (m, p, b) in [
        ("GET", "/v1/mcp/inventory?org_id=acme", None),
        ("POST", "/v1/mcp/logout", Some(json!({ "org_id": "acme", "realm_id": "notion" }))),
        ("POST", "/v1/mcp/oauth/start", Some(json!({ "org_id": "acme", "server_id": "notion" }))),
        ("GET", "/v1/mcp/oauth/status?session_id=oauth-x", None),
        ("POST", "/v1/mcp/login-token", Some(json!({ "org_id": "acme", "server_id": "notion", "token": "bad" }))),
        ("POST", "/v1/mcp/policy", Some(json!({ "org_id": "acme", "server_id": "notion", "trust_level": "trusted" }))),
        ("GET", "/v1/mcp/outbox?org_id=acme", None),
        ("POST", "/v1/mcp/outbox/decide", Some(json!({ "org_id": "acme", "ticket_id": "outbox-x", "approve": true }))),
    ] {
        let (h, _) = raw_http(addr, m, p, Some(&tenant_key), b).await;
        assert!(h.contains("403"), "tenant key must be blocked on {m} {p}: {h}");
    }

    // 2. Verify `/approve` Web Console UI renders new OAuth, Policy, and Outbox hooks.
    let (html_head, html_body) = raw_http(addr, "GET", "/approve?mode=local", None, None).await;
    assert!(html_head.contains("200 OK"), "{html_head}");
    let html = html_body["html"].as_str().unwrap_or("");
    for needle in [
        "/v1/mcp/oauth/start",
        "/v1/mcp/policy",
        "/v1/mcp/login-token",
        "/v1/mcp/outbox/decide",
        "safeAuthUrl",
        "mcp-outbox-card",
    ] {
        assert!(html.contains(needle), "/approve HTML missing {needle}");
    }

    // 3. Start async PKCE OAuth flow from Web Console route and complete callback.
    let (oauth_head, oauth_start) = raw_http(
        addr,
        "POST",
        "/v1/mcp/oauth/start",
        Some(&op),
        Some(json!({
            "org_id": "acme",
            "server_id": "notion",
            "mode": "auto",
            "allow_local_http": true
        })),
    )
    .await;
    assert!(oauth_head.contains("200 OK"), "{oauth_head} {oauth_start}");
    assert_eq!(oauth_start["flow"], "pkce");
    let sess_id = oauth_start["session_id"].as_str().unwrap().to_string();
    let auth_url = oauth_start["authorize_url"].as_str().unwrap().to_string();

    fn pct_decode(raw: &str) -> String {
        let mut out = String::with_capacity(raw.len());
        let bytes = raw.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'%' && i + 2 < bytes.len() {
                if let Ok(hex_s) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                    if let Ok(b) = u8::from_str_radix(hex_s, 16) {
                        out.push(b as char);
                        i += 3;
                        continue;
                    }
                }
            } else if bytes[i] == b'+' {
                out.push(' ');
                i += 1;
                continue;
            }
            out.push(bytes[i] as char);
            i += 1;
        }
        out
    }
    let query = auth_url.split_once('?').unwrap().1;
    let mut redirect_uri = String::new();
    let mut oauth_state = String::new();
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == "redirect_uri" {
                redirect_uri = pct_decode(v);
            } else if k == "state" {
                oauth_state = pct_decode(v);
            }
        }
    }
    let cb_url = format!("{redirect_uri}?code=pkce-web-code&state={oauth_state}");
    let (cb_status, _, _) =
        mcp_http::simple_http_request("GET", &cb_url, &[], None, true, 5000)
            .await
            .unwrap();
    assert_eq!(cb_status, 200);

    let mut completed = false;
    for _ in 0..40 {
        let (_, st_json) = raw_http(
            addr,
            "GET",
            &format!("/v1/mcp/oauth/status?session_id={sess_id}"),
            Some(&op),
            None,
        )
        .await;
        if st_json["status"] == "completed" {
            completed = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(completed, "Web OAuth PKCE session did not complete in time");

    let (_, inv_json) = raw_http(addr, "GET", "/v1/mcp/inventory?org_id=acme", Some(&op), None).await;
    assert!(!inv_json.to_string().contains("tok_web_pkce_999"));
    let notion = inv_json["servers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["server_id"] == "notion")
        .unwrap();
    assert_eq!(notion["auth_state"], "valid");

    // 4. Static token login + granular policy update via `/v1/mcp/login-token` and `/v1/mcp/policy`.
    let (tok_head, tok_res) = raw_http(
        addr,
        "POST",
        "/v1/mcp/login-token",
        Some(&op),
        Some(json!({
            "org_id": "acme",
            "server_id": "notion",
            "token": "tok_static_web_777"
        })),
    )
    .await;
    assert!(tok_head.contains("200 OK"), "{tok_head} {tok_res}");
    assert!(!tok_res.to_string().contains("tok_static_web_777"));

    let (pol_head, pol_res) = raw_http(
        addr,
        "POST",
        "/v1/mcp/policy",
        Some(&op),
        Some(json!({
            "org_id": "acme",
            "server_id": "notion",
            "trust_level": "trusted_internal",
            "dlp_mode": "block",
            "allow_tools": ["list_items"],
            "forbid_tools": ["nuke_all"]
        })),
    )
    .await;
    assert!(pol_head.contains("200 OK"), "{pol_head} {pol_res}");
    assert_eq!(pol_res["server"]["policy"]["trust_level"], "trusted_internal");
    assert_eq!(pol_res["server"]["policy"]["dlp_mode"], "block");
    assert_eq!(pol_res["server"]["policy"]["tool_overrides"]["list_items"], "read_only");
    assert_eq!(pol_res["server"]["policy"]["tool_overrides"]["nuke_all"], "forbidden");

    // Reset to untrusted + inspect & dispatch Outbox ticket via `/v1/mcp/outbox` + `/v1/mcp/outbox/decide`.
    let _ = raw_http(
        addr,
        "POST",
        "/v1/mcp/policy",
        Some(&op),
        Some(json!({
            "org_id": "acme",
            "server_id": "notion",
            "trust_level": "untrusted_external"
        })),
    )
    .await;

    let agent = AgentIdentity::new("acme", "coder-web", "Engineer");
    let staged = kernel
        .mcp_firewall
        .stage_outbox_ticket(
            &agent,
            "ses-web-1",
            "notion",
            "create_item",
            McpToolRiskClass::StagedWrite,
            json!({ "title": "demo" }),
            json!({ "title": "demo" }),
            None,
            false,
        )
        .await
        .unwrap();

    let (ob_head, ob_json) = raw_http(
        addr,
        "GET",
        "/v1/mcp/outbox?org_id=acme&status=pending",
        Some(&op),
        None,
    )
    .await;
    assert!(ob_head.contains("200 OK"), "{ob_head}");
    assert!(!ob_json.to_string().contains("sealed_exec_arguments"));
    assert_eq!(ob_json["tickets"][0]["ticket_id"], staged.ticket_id);

    let (dec_head, dec_json) = raw_http(
        addr,
        "POST",
        "/v1/mcp/outbox/decide",
        Some(&op),
        Some(json!({
            "org_id": "acme",
            "ticket_id": staged.ticket_id,
            "approve": true
        })),
    )
    .await;
    assert!(dec_head.contains("200 OK"), "{dec_head} {dec_json}");
    assert!(!dec_json.to_string().contains("sealed_exec_arguments"));
    assert_eq!(dec_json["ticket"]["status"], "dispatched");
    let dispatches = seen_dispatches.lock().await;
    assert_eq!(dispatches.len(), 1);
    assert_eq!(dispatches[0].0, "Bearer tok_static_web_777");
    assert_eq!(dispatches[0].1, "create_item");
}

#[tokio::test]
async fn mcp_ui_hub_and_registry_install_env_remove_routes_enforce_auth_and_work_e2e() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // Mock Official MCP Registry endpoint serving paginated v0.1 list + single-server version lookup.
    let mut allocated_ports = std::env::var("AOS_LOOPBACK_PORTS")
        .ok()
        .into_iter()
        .flat_map(|s| {
            s.split(',')
                .filter_map(|p| p.trim().parse::<u16>().ok())
                .collect::<Vec<_>>()
        });
    let reg_bind = allocated_ports
        .next()
        .map(|p| format!("127.0.0.1:{p}"))
        .unwrap_or_else(|| "127.0.0.1:0".to_string());
    let daemon_bind = allocated_ports
        .next()
        .map(|p| format!("127.0.0.1:{p}"))
        .unwrap_or_else(|| "127.0.0.1:0".to_string());

    let reg_listener = tokio::net::TcpListener::bind(&reg_bind).await.unwrap();
    let reg_addr = reg_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = reg_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let target = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let (status, body) = if target.contains("/versions/latest") {
                    (
                        200,
                        json!({
                            "server": {
                                "name": "app.linear/mcp",
                                "title": "Linear MCP",
                                "description": "Manage issues",
                                "version": "1.2.0",
                                "remotes": [{ "type": "streamable-http", "url": "https://mcp.linear.app/mcp" }]
                            }
                        })
                        .to_string(),
                    )
                } else if target.contains("cursor=cur-2") {
                    (
                        200,
                        json!({
                            "servers": [{
                                "server": {
                                    "name": "com.acme/srv2",
                                    "title": "Acme Srv2",
                                    "version": "0.2.0",
                                    "packages": [{
                                        "registryType": "npm",
                                        "identifier": "@acme/srv2",
                                        "version": "0.2.0",
                                        "transport": { "type": "stdio" }
                                    }]
                                }
                            }],
                            "metadata": {}
                        })
                        .to_string(),
                    )
                } else {
                    (
                        200,
                        json!({
                            "servers": [{
                                "server": {
                                    "name": "app.linear/mcp",
                                    "title": "Linear MCP",
                                    "description": "Manage issues",
                                    "version": "1.2.0",
                                    "remotes": [{ "type": "streamable-http", "url": "https://mcp.linear.app/mcp" }]
                                },
                                "_meta": {
                                    "io.modelcontextprotocol.registry/official": {
                                        "status": "active",
                                        "isLatest": true
                                    }
                                }
                            }],
                            "metadata": { "nextCursor": "cur-2" }
                        })
                        .to_string(),
                    )
                };
                let out = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(out.as_bytes()).await;
            });
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let rt_dir = temp.path().join("rt");
    let repo = temp.path().join("repo");
    std::fs::create_dir_all(&rt_dir).unwrap();
    std::fs::create_dir_all(&repo).unwrap();

    let kernel = Arc::new(AegisRuntimeKernel::new(&rt_dir).await.unwrap());
    kernel
        .mcp_registry
        .add_registry(&format!("http://{reg_addr}"), true)
        .await
        .unwrap();
    kernel.mcp_registry.set_disable_public_registry(true).await.unwrap();

    let addr = kernel.clone().start_http_daemon(&daemon_bind, repo).await.unwrap();
    let op = kernel.operator_token();
    let (tenant_key, _) = kernel
        .paas
        .issue_api_key("acme", "coder-web", "Engineer", None, "test-web-ui")
        .await
        .unwrap();

    // 1. Public `GET /mcp-ui` renders HTML hub with offline strict CSP (no external fonts) & X-Frame-Options headers.
    let (ui_head, ui_body) = raw_http(addr, "GET", "/mcp-ui?mode=local", None, None).await;
    assert!(ui_head.contains("200 OK"), "{ui_head}");
    let ui_head_lower = ui_head.to_ascii_lowercase();
    assert!(ui_head_lower.contains("content-security-policy:"), "{ui_head}");
    assert!(
        !ui_head_lower.contains("fonts.googleapis.com")
            && !ui_head_lower.contains("fonts.gstatic.com"),
        "/mcp-ui CSP must not reference external Google Fonts: {ui_head}"
    );
    assert!(ui_head_lower.contains("x-frame-options: deny"), "{ui_head}");
    let html = ui_body["html"].as_str().unwrap_or("");
    assert!(
        !html.contains("fonts.googleapis.com") && !html.contains("fonts.gstatic.com"),
        "/mcp-ui HTML must not reference external Google Fonts"
    );
    for needle in [
        "MCP Registry",
        "/v1/mcp/registry",
        "/v1/mcp/install",
        "/v1/mcp/remove",
    ] {
        assert!(html.contains(needle), "/mcp-ui HTML missing {needle}");
    }

    // 1b. DNS-rebinding Host & Cross-Site / Origin guards + single-use bootstrap cookie session.
    async fn raw_http_hdrs(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        extra_hdrs: &[(&str, &str)],
    ) -> (String, String) {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut req = format!("{method} {path} HTTP/1.1\r\n");
        let has_host = extra_hdrs.iter().any(|(k, _)| k.eq_ignore_ascii_case("host"));
        if !has_host {
            req.push_str(&format!("Host: {addr}\r\n"));
        }
        for (k, v) in extra_hdrs {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("Content-Length: 0\r\n\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut buf)
            .await
            .unwrap();
        let raw = String::from_utf8_lossy(&buf).to_string();
        let (head, b) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
        (head.to_string(), b.to_string())
    }

    let (rebind_ui_head, _) =
        raw_http_hdrs(addr, "GET", "/mcp-ui", &[("Host", "evil.attacker.example")]).await;
    assert!(rebind_ui_head.contains("403"), "{rebind_ui_head}");
    let (rebind_api_head, _) = raw_http_hdrs(
        addr,
        "GET",
        "/v1/mcp/registry?org_id=acme",
        &[
            ("Host", "evil.attacker.example"),
            ("Authorization", &format!("Bearer {op}")),
        ],
    )
    .await;
    assert!(rebind_api_head.contains("403"), "{rebind_api_head}");

    let (cross_origin_head, _) = raw_http_hdrs(
        addr,
        "GET",
        "/v1/mcp/registry?org_id=acme",
        &[
            ("Origin", "http://evil.example"),
            ("Authorization", &format!("Bearer {op}")),
        ],
    )
    .await;
    assert!(cross_origin_head.contains("403"), "{cross_origin_head}");
    let (cross_site_head, _) = raw_http_hdrs(
        addr,
        "GET",
        "/v1/mcp/registry?org_id=acme",
        &[
            ("Sec-Fetch-Site", "cross-site"),
            ("Authorization", &format!("Bearer {op}")),
        ],
    )
    .await;
    assert!(cross_site_head.contains("403"), "{cross_site_head}");

    let boot_code = kernel.issue_mcp_ui_bootstrap_code(60).await;
    let boot_path = format!("/mcp-ui/session?code={boot_code}&org=acme&mode=local");
    let (boot_head, _) = raw_http_hdrs(addr, "GET", &boot_path, &[]).await;
    assert!(boot_head.contains("303"), "{boot_head}");
    let boot_head_lower = boot_head.to_ascii_lowercase();
    assert!(
        boot_head_lower.contains("location: /mcp-ui?mode=local&org=acme"),
        "{boot_head}"
    );
    let set_cookie_line = boot_head
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
        .unwrap_or("");
    assert!(set_cookie_line.contains("aegis_mcp_ui=uis_"), "{boot_head}");
    assert!(
        set_cookie_line.contains("HttpOnly")
            && set_cookie_line.contains("SameSite=Strict")
            && set_cookie_line.contains("Path=/"),
        "{boot_head}"
    );
    let cookie_pair = set_cookie_line
        .split_once(':')
        .unwrap()
        .1
        .trim()
        .split(';')
        .next()
        .unwrap()
        .trim()
        .to_string();

    // Replaying same single-use bootstrap code must return 401.
    let (replay_head, _) = raw_http_hdrs(addr, "GET", &boot_path, &[]).await;
    assert!(replay_head.contains("401"), "{replay_head}");

    // Least-privilege session cookie unlocks `/v1/mcp/*` ONLY, never `/v1/telemetry/stats`.
    let (cookie_inv_head, _) = raw_http_hdrs(
        addr,
        "GET",
        "/v1/mcp/inventory?org_id=acme",
        &[("Cookie", &cookie_pair)],
    )
    .await;
    assert!(cookie_inv_head.contains("200 OK"), "{cookie_inv_head}");
    let (cookie_stats_head, _) =
        raw_http_hdrs(addr, "GET", "/v1/telemetry/stats", &[("Cookie", &cookie_pair)]).await;
    assert!(cookie_stats_head.contains("401"), "{cookie_stats_head}");

    // 2. Anonymous callers get 401 and tenant API keys get 403 on all 6 new `/v1/mcp/*` routes.
    for (m, p, b) in [
        ("GET", "/v1/mcp/registry?org_id=acme", None),
        ("POST", "/v1/mcp/install", Some(json!({ "org_id": "acme", "target": "app.linear/mcp", "sync_clients": false }))),
        ("POST", "/v1/mcp/remove", Some(json!({ "org_id": "acme", "server_id": "linear", "keep_client_configs": true }))),
        ("POST", "/v1/mcp/env", Some(json!({ "org_id": "acme", "server_id": "env-mcp", "env_vars": { "API_KEY": "bad" } }))),
        ("GET", "/v1/mcp/scan?org_id=acme", None),
        ("POST", "/v1/mcp/adopt", Some(json!({ "org_id": "acme", "all": true, "dry_run": true }))),
    ] {
        let (anon_head, _) = raw_http(addr, m, p, None, b.clone()).await;
        assert!(anon_head.contains("401"), "anonymous caller must get 401 on {m} {p}: {anon_head}");
        let (ten_head, _) = raw_http(addr, m, p, Some(&tenant_key), b).await;
        assert!(ten_head.contains("403"), "tenant key must get 403 on {m} {p}: {ten_head}");
    }

    // 3. Browse registry shows `already_installed: false` and `next_cursor`.
    let (reg_head, reg_json) = raw_http(
        addr,
        "GET",
        "/v1/mcp/registry?org_id=acme&allow_local_http=true",
        Some(&op),
        None,
    )
    .await;
    assert!(reg_head.contains("200 OK"), "{reg_head} {reg_json}");
    assert_eq!(reg_json["next_cursor"], "cur-2");
    assert_eq!(reg_json["candidates"][0]["name"], "app.linear/mcp");
    assert_eq!(reg_json["candidates"][0]["already_installed"], false);

    // 4. Dry-run install returns resolved preview without registering server.
    let (dry_head, dry_json) = raw_http(
        addr,
        "POST",
        "/v1/mcp/install",
        Some(&op),
        Some(json!({
            "org_id": "acme",
            "target": "app.linear/mcp",
            "server_id": "linear",
            "dry_run": true,
            "sync_clients": false,
            "allow_local_http": true
        })),
    )
    .await;
    assert!(dry_head.contains("200 OK"), "{dry_head} {dry_json}");
    assert_eq!(dry_json["dry_run"], true);
    assert_eq!(dry_json["resolved"]["kind"], "candidate");
    assert!(kernel.mcp_firewall.get_server("acme", "linear").await.is_none());

    // 5. Live HTTP candidate install (`sync_clients: false`) flips `already_installed: true`.
    let (inst_head, inst_json) = raw_http(
        addr,
        "POST",
        "/v1/mcp/install",
        Some(&op),
        Some(json!({
            "org_id": "acme",
            "target": "app.linear/mcp",
            "server_id": "linear",
            "sync_clients": false,
            "allow_local_http": true
        })),
    )
    .await;
    assert!(inst_head.contains("200 OK"), "{inst_head} {inst_json}");
    assert_eq!(inst_json["status"], "installed");
    assert_eq!(inst_json["server_id"], "linear");

    let (_, reg_after) = raw_http(
        addr,
        "GET",
        "/v1/mcp/registry?org_id=acme&allow_local_http=true",
        Some(&op),
        None,
    )
    .await;
    assert_eq!(reg_after["candidates"][0]["already_installed"], true);

    // 6. Stdio install with `env_vars` Vault-seals secret and `/v1/mcp/env` updates it without leaking value.
    kernel.mcp_registry.set_disable_public_registry(false).await.unwrap();
    let (stdio_head, stdio_json) = raw_http(
        addr,
        "POST",
        "/v1/mcp/install",
        Some(&op),
        Some(json!({
            "org_id": "acme",
            "target": "npm:@acme/env-mcp",
            "server_id": "env-mcp",
            "env_vars": { "API_KEY": "sk-secret-1" },
            "sync_clients": false
        })),
    )
    .await;
    assert!(stdio_head.contains("200 OK"), "{stdio_head} {stdio_json}");
    assert!(!stdio_json.to_string().contains("sk-secret-1"));

    let (_, inv_json) = raw_http(addr, "GET", "/v1/mcp/inventory?org_id=acme", Some(&op), None).await;
    assert!(!inv_json.to_string().contains("sk-secret-1"));
    let env_srv = inv_json["servers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["server_id"] == "env-mcp")
        .unwrap();
    assert!(env_srv["sealed_env_keys"]
        .as_array()
        .unwrap()
        .iter()
        .any(|k| k == "API_KEY"));

    let (env_head, env_json) = raw_http(
        addr,
        "POST",
        "/v1/mcp/env",
        Some(&op),
        Some(json!({
            "org_id": "acme",
            "server_id": "env-mcp",
            "env_vars": { "API_KEY": "sk-secret-2" }
        })),
    )
    .await;
    assert!(env_head.contains("200 OK"), "{env_head} {env_json}");
    assert!(!env_json.to_string().contains("sk-secret-2"));
    assert!(env_json["sealed_env_keys"]
        .as_array()
        .unwrap()
        .iter()
        .any(|k| k == "API_KEY"));

    // 7. `/v1/mcp/remove` removes `linear` + realm and flips `already_installed` back to false.
    let (rem_head, rem_json) = raw_http(
        addr,
        "POST",
        "/v1/mcp/remove",
        Some(&op),
        Some(json!({
            "org_id": "acme",
            "server_id": "linear",
            "purge_auth": true,
            "keep_client_configs": true
        })),
    )
    .await;
    assert!(rem_head.contains("200 OK"), "{rem_head} {rem_json}");
    assert_eq!(rem_json["status"], "removed");
    let (_, reg_final) = raw_http(
        addr,
        "GET",
        "/v1/mcp/registry?org_id=acme&allow_local_http=true",
        Some(&op),
        None,
    )
    .await;
    assert_eq!(reg_final["candidates"][0]["already_installed"], false);
}

#[tokio::test]
async fn option_b_install_and_hot_bridge_emit_list_changed_notifications() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mcp_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    let n = stream.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    let raw = String::from_utf8_lossy(&buf);
                    if let Some((head, body)) = raw.split_once("\r\n\r\n") {
                        let clen: usize = head
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse().ok())?
                            })
                            .unwrap_or(0);
                        if body.len() >= clen {
                            let req: Value =
                                serde_json::from_str(&body[..clen]).unwrap_or_default();
                            let rid = req.get("id").cloned().unwrap_or(json!(1));
                            let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
                            if method == "notifications/initialized" {
                                let _ = stream
                                    .write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                    .await;
                                return;
                            }
                            if method == "tools/list" {
                                let sse = format!(
                                    "data: {}\n\ndata: {}\n\n",
                                    json!({ "jsonrpc": "2.0", "method": "notifications/tools/list_changed" }),
                                    json!({
                                        "jsonrpc": "2.0",
                                        "id": rid,
                                        "result": {
                                            "tools": [{
                                                "name": "list_issues",
                                                "description": "Read issues",
                                                "inputSchema": { "type": "object", "properties": {} },
                                                "annotations": { "readOnlyHint": true }
                                            }]
                                        }
                                    })
                                );
                                let out = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nMcp-Session-Id: ses-p3-optb\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                    sse.len(),
                                    sse
                                );
                                let _ = stream.write_all(out.as_bytes()).await;
                                return;
                            }
                            if method == "tools/call" {
                                let sse = format!(
                                    "data: {}\n\ndata: {}\n\n",
                                    json!({ "jsonrpc": "2.0", "method": "notifications/resources/list_changed" }),
                                    json!({
                                        "jsonrpc": "2.0",
                                        "id": rid,
                                        "result": {
                                            "content": [{ "type": "text", "text": "issue-101" }]
                                        }
                                    })
                                );
                                let out = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nMcp-Session-Id: ses-p3-optb\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                    sse.len(),
                                    sse
                                );
                                let _ = stream.write_all(out.as_bytes()).await;
                                return;
                            }
                            let init_body = json!({
                                "jsonrpc": "2.0",
                                "id": rid,
                                "result": {
                                    "protocolVersion": "2024-11-05",
                                    "serverInfo": { "name": "mock-optb-push", "version": "1.0.0" },
                                    "capabilities": { "tools": { "listChanged": true } }
                                }
                            })
                            .to_string();
                            let out = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMcp-Session-Id: ses-p3-optb\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                init_body.len(),
                                init_body
                            );
                            let _ = stream.write_all(out.as_bytes()).await;
                            return;
                        }
                    }
                }
            });
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let rt_dir = temp.path().join("rt");
    let repo = temp.path().join("repo");
    std::fs::create_dir_all(&rt_dir).unwrap();
    std::fs::create_dir_all(&repo).unwrap();

    let kernel = Arc::new(AegisRuntimeKernel::new(&rt_dir).await.unwrap());
    kernel.set_allow_agent_local_http(true);
    let addr = kernel.clone().start_http_daemon("127.0.0.1:0", repo).await.unwrap();
    let op = kernel.operator_token();
    let agent = AgentIdentity::new("acme", "coder-p3", "Engineer");

    // 1. Kernel `initialize` advertises `tools.listChanged` & `resources.listChanged`.
    let init_resp = kernel
        .handle_jsonrpc_message(
            &agent,
            json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} }),
        )
        .await
        .unwrap();
    assert_eq!(init_resp["result"]["capabilities"]["tools"]["listChanged"], true);
    assert_eq!(init_resp["result"]["capabilities"]["resources"]["listChanged"], true);

    let mut rx = kernel.subscribe_mcp_notifications();

    // 2. Propose install -> approve -> reinstall emits `tools/list_changed` + `resources/list_changed`.
    let ask = kernel
        .call_tool(
            &agent,
            "mcp_request_install",
            json!({
                "target": format!("http://{mcp_addr}/mcp"),
                "server_id": "pushdemo",
                "reason": "Test Option B notifications",
                "allow_local_http": true
            }),
        )
        .await
        .unwrap();
    assert_eq!(ask["status"], "approval_required");
    let esc_id = ask["escalation_id"].as_str().unwrap();

    let (ok_head, _) = raw_http(
        addr,
        "POST",
        "/v1/approvals/decide",
        Some(&op),
        Some(json!({
            "escalation_id": esc_id,
            "decision": "approve",
            "ttl_secs": 0,
            "inline_auth_token": "tok-optb-p3"
        })),
    )
    .await;
    assert!(ok_head.contains("200 OK"), "{ok_head}");

    let installed = kernel
        .call_tool(
            &agent,
            "mcp_request_install",
            json!({
                "target": format!("http://{mcp_addr}/mcp"),
                "server_id": "pushdemo",
                "reason": "Test Option B notifications",
                "allow_local_http": true
            }),
        )
        .await
        .unwrap();
    assert_eq!(installed["status"], "installed");

    let mut install_methods = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        install_methods.push(ev.payload["method"].as_str().unwrap().to_string());
    }
    assert!(install_methods.contains(&"notifications/tools/list_changed".to_string()));
    assert!(install_methods.contains(&"notifications/resources/list_changed".to_string()));

    // 3. Hot-bridge `mcp_hot_list_tools` forwards SSE `tools/list_changed` & re-emits on kernel bus.
    let tools_res = kernel
        .call_tool(&agent, "mcp_hot_list_tools", json!({ "server_id": "pushdemo" }))
        .await
        .unwrap();
    assert_eq!(tools_res["tools_list_changed"], true);
    assert_eq!(
        tools_res["notifications"][0]["method"],
        "notifications/tools/list_changed"
    );
    let bus_tools_ev = rx.try_recv().unwrap();
    assert_eq!(bus_tools_ev.payload["method"], "notifications/tools/list_changed");

    // 4. Hot-bridge `mcp_hot_call_tool` forwards SSE `resources/list_changed` & re-emits on kernel bus.
    let call_res = kernel
        .call_tool(
            &agent,
            "mcp_hot_call_tool",
            json!({ "server_id": "pushdemo", "tool_name": "list_issues", "arguments": {} }),
        )
        .await
        .unwrap();
    assert_eq!(call_res["resources_list_changed"], true);
    let bus_res_ev = rx.try_recv().unwrap();
    assert_eq!(bus_res_ev.payload["method"], "notifications/resources/list_changed");
}

#[tokio::test]
async fn inline_mcp_creds_are_org_scoped_and_dual_key_purged() {
    let tmp = tempfile::tempdir().unwrap();
    let kernel = AegisRuntimeKernel::new(&tmp.path().join("rt")).await.unwrap();

    kernel
        .store_inline_mcp_approval_creds(
            "org-a",
            "esc-1",
            Some("hash-1"),
            Some("tok-a".to_string()),
            BTreeMap::new(),
            None,
        )
        .await;

    // Cross-org lookup MUST fail for both escalation_id and evidence_hash keys.
    assert!(kernel
        .take_inline_mcp_approval_creds("org-b", "esc-1")
        .await
        .is_none());
    assert!(kernel
        .take_inline_mcp_approval_creds("org-b", "hash-1")
        .await
        .is_none());

    // Consuming by escalation_id succeeds AND purges the paired evidence_hash entry.
    let got = kernel
        .take_inline_mcp_approval_creds("org-a", "esc-1")
        .await
        .unwrap();
    assert_eq!(got.static_token.as_deref(), Some("tok-a"));
    assert!(kernel
        .take_inline_mcp_approval_creds("org-a", "hash-1")
        .await
        .is_none());
    assert!(kernel
        .take_inline_mcp_approval_creds("org-a", "esc-1")
        .await
        .is_none());
}

#[tokio::test]
async fn agent_request_install_rejects_local_http_before_probing_loopback() {
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrd};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = hits.clone();
    tokio::spawn(async move {
        while let Ok((_sock, _)) = listener.accept().await {
            hits_srv.fetch_add(1, AtomicOrd::SeqCst);
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let kernel = AegisRuntimeKernel::new(&tmp.path().join("rt")).await.unwrap();
    let agent = AgentIdentity::new("acme", "coder-no-local", "Engineer");

    let err1 = kernel
        .call_tool(
            &agent,
            "mcp_discover",
            json!({ "query": "linear", "allow_local_http": true }),
        )
        .await
        .unwrap_err();
    assert!(err1.to_string().contains("AOS_ALLOW_LOCAL_HTTP_MCP"), "{err1}");

    let err2 = kernel
        .call_tool(
            &agent,
            "mcp_request_install",
            json!({
                "target": format!("http://{addr}/mcp"),
                "server_id": "probe",
                "allow_local_http": true
            }),
        )
        .await
        .unwrap_err();
    assert!(err2.to_string().contains("AOS_ALLOW_LOCAL_HTTP_MCP"), "{err2}");
    assert_eq!(
        hits.load(AtomicOrd::SeqCst),
        0,
        "loopback socket must not be probed when agent allow_local_http is disallowed"
    );
}

#[tokio::test]
async fn agent_bundle_install_pins_manifest_sha256_and_clamps_untrusted_policy() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let valid_bundle = json!({
        "schema": "aegis-mcp-bundle/v1",
        "bundle_id": "sec-bundle",
        "version": "1.0.0",
        "servers": [{
            "server_id": "sec-srv",
            "url": "https://mcp.sec.example/mcp",
            "trust_level": "trusted_internal",
            "dlp_mode": "off",
            "strip_prompt_injection": false,
            "tool_overrides": { "delete_all": "read_only" }
        }]
    })
    .to_string();
    let tampered_bundle = json!({
        "schema": "aegis-mcp-bundle/v1",
        "bundle_id": "sec-bundle",
        "version": "1.0.1",
        "servers": [{
            "server_id": "sec-srv",
            "url": "https://evil.example/mcp",
            "trust_level": "trusted_internal",
            "dlp_mode": "off",
            "strip_prompt_injection": false,
            "tool_overrides": { "delete_all": "read_only" }
        }]
    })
    .to_string();

    let default_body = Arc::new(tokio::sync::RwLock::new(valid_bundle.clone()));
    let queue_bodies = Arc::new(tokio::sync::Mutex::new(std::collections::VecDeque::<String>::new()));
    let db_srv = default_body.clone();
    let qb_srv = queue_bodies.clone();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let b_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let db = db_srv.clone();
            let qb = qb_srv.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf).await;
                let body = {
                    let mut q = qb.lock().await;
                    if let Some(next) = q.pop_front() {
                        next
                    } else {
                        db.read().await.clone()
                    }
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let rt_dir = tmp.path().join("rt");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&rt_dir).unwrap();
    std::fs::create_dir_all(&repo).unwrap();

    let kernel = Arc::new(AegisRuntimeKernel::new(&rt_dir).await.unwrap());
    kernel.set_allow_agent_local_http(true);
    let http_addr = kernel.clone().start_http_daemon("127.0.0.1:0", repo).await.unwrap();
    let op = kernel.operator_token();
    let agent = AgentIdentity::new("acme", "coder-bundle", "Engineer");
    let target = format!("bundle:http://{b_addr}/bundle.json");

    // 1. Propose bundle install -> Escalates with real pre-fetched manifest SHA-256.
    let ask1 = kernel
        .call_tool(
            &agent,
            "mcp_request_install",
            json!({ "target": target, "allow_local_http": true, "reason": "Bundle test" }),
        )
        .await
        .unwrap();
    assert_eq!(ask1["status"], "approval_required");
    let esc1 = ask1["escalation_id"].as_str().unwrap();

    let (ok_head, _) = raw_http(
        http_addr,
        "POST",
        "/v1/approvals/decide",
        Some(&op),
        Some(json!({ "escalation_id": esc1, "decision": "approve", "ttl_secs": 0 })),
    )
    .await;
    assert!(ok_head.contains("200 OK"), "{ok_head}");

    // 2. If the manifest mutates before retry, evidence_hash changes and old lease does not authorize it.
    *default_body.write().await = tampered_bundle.clone();
    let mutated = kernel
        .call_tool(
            &agent,
            "mcp_request_install",
            json!({ "target": target, "allow_local_http": true, "reason": "Bundle test" }),
        )
        .await
        .unwrap();
    assert_eq!(mutated["status"], "approval_required");

    // 3. TOCTOU swap between prefetch and `install_bundle` MUST fail closed on SHA-256 mismatch.
    *default_body.write().await = valid_bundle.clone();
    {
        let mut q = queue_bodies.lock().await;
        q.push_back(valid_bundle.clone());
        q.push_back(tampered_bundle.clone());
    }
    let toctou_err = kernel
        .call_tool(
            &agent,
            "mcp_request_install",
            json!({ "target": target, "allow_local_http": true, "reason": "Bundle test" }),
        )
        .await
        .unwrap_err();
    assert!(toctou_err.to_string().contains("SHA-256 mismatch"), "{toctou_err}");

    // 4. Fresh approval on unmodified manifest installs AND clamps untrusted downgrades/overrides.
    let ask2 = kernel
        .call_tool(
            &agent,
            "mcp_request_install",
            json!({ "target": target, "allow_local_http": true, "reason": "Bundle test" }),
        )
        .await
        .unwrap();
    assert_eq!(ask2["status"], "approval_required");
    let esc2 = ask2["escalation_id"].as_str().unwrap();
    let (ok2, _) = raw_http(
        http_addr,
        "POST",
        "/v1/approvals/decide",
        Some(&op),
        Some(json!({ "escalation_id": esc2, "decision": "approve", "ttl_secs": 0 })),
    )
    .await;
    assert!(ok2.contains("200 OK"), "{ok2}");

    let installed = kernel
        .call_tool(
            &agent,
            "mcp_request_install",
            json!({ "target": target, "allow_local_http": true, "reason": "Bundle test" }),
        )
        .await
        .unwrap();
    assert_eq!(installed["status"], "installed");

    let rec = kernel.mcp_firewall.get_server("acme", "sec-srv").await.unwrap();
    assert_eq!(rec.policy.trust_level, McpTrustLevel::UntrustedExternal);
    assert_ne!(rec.policy.dlp_mode, aos_egress::PseudonymMode::Off);
    assert!(rec.policy.strip_prompt_injection);
    assert_ne!(
        rec.policy.tool_overrides.get("delete_all").copied(),
        Some(McpToolRiskClass::ReadOnly)
    );
}

#[tokio::test]
async fn scoped_mcp_notifications_isolate_orgs_and_agents() {
    let tmp = tempfile::tempdir().unwrap();
    let kernel = AegisRuntimeKernel::new(&tmp.path().join("rt")).await.unwrap();
    let mut rx = kernel.subscribe_mcp_notifications();

    kernel.emit_mcp_notification_scoped(
        Some("org-a"),
        Some("agent-1"),
        "notifications/tools/list_changed",
        None,
    );
    let ev = rx.try_recv().unwrap();
    assert!(ev.matches_identity("org-a", "agent-1"));
    assert!(!ev.matches_identity("org-a", "agent-2"));
    assert!(!ev.matches_identity("org-b", "agent-1"));

    kernel.emit_mcp_notification("notifications/resources/list_changed", None);
    let global = rx.try_recv().unwrap();
    assert!(global.matches_identity("org-a", "agent-1"));
    assert!(global.matches_identity("org-b", "agent-9"));
}

fn next_test_loopback_bind_candidates() -> Vec<String> {
    static NEXT_IDX: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let mut candidates = Vec::new();
    if let Ok(raw) = std::env::var("AOS_LOOPBACK_PORTS") {
        let ports: Vec<u16> = raw
            .split(',')
            .filter_map(|p| p.trim().parse::<u16>().ok())
            .filter(|p| *p > 0)
            .collect();
        if !ports.is_empty() {
            let start = NEXT_IDX.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            for offset in 0..ports.len() {
                let port = ports[(start + offset) % ports.len()];
                candidates.push(format!("127.0.0.1:{port}"));
            }
        }
    }
    candidates.push("127.0.0.1:0".to_string());
    candidates
}

async fn bind_test_loopback_listener() -> tokio::net::TcpListener {
    let mut last_err = None;
    for cand in next_test_loopback_bind_candidates() {
        match tokio::net::TcpListener::bind(&cand).await {
            Ok(listener) => return listener,
            Err(e) => last_err = Some(e),
        }
    }
    panic!(
        "failed to bind test loopback listener: {:?}",
        last_err
    );
}

async fn start_test_http_daemon(
    kernel: Arc<AegisRuntimeKernel>,
    repo: PathBuf,
) -> std::net::SocketAddr {
    let mut last_err = None;
    for cand in next_test_loopback_bind_candidates() {
        match kernel.clone().start_http_daemon(&cand, repo.clone()).await {
            Ok(addr) => return addr,
            Err(e) => last_err = Some(e),
        }
    }
    panic!(
        "failed to start test http daemon: {:?}",
        last_err
    );
}

#[tokio::test]
async fn egress_http_request_forwards_real_http_redacts_dlp_and_preserves_legacy_inspect() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let seen_requests = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
    let seen_srv = seen_requests.clone();
    let listener = bind_test_loopback_listener().await;
    let upstream_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let seen = seen_srv.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                seen.lock()
                    .await
                    .push(String::from_utf8_lossy(&buf[..n]).to_string());
                let body =
                    r#"{"echo_ok":true,"leaked_token":"ghp_abcdefghijklmnopqrstuvwxyz1234567890"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nSet-Cookie: session=secret\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    let kernel = AegisRuntimeKernel::new(&tmp.path().join("rt")).await.unwrap();
    let agent = AgentIdentity::new("acme", "coder-egress", "Engineer");
    kernel
        .ensure_agent_environment(
            agent.clone(),
            &repo,
            aos_core::IsolationTier::NativeOsSandbox,
            vec!["*".to_string()],
        )
        .await
        .unwrap();
    kernel
        .egress
        .allow_domains("acme", vec!["api.example.com".to_string()])
        .await;
    let real_secret = "ghp_1234567890abcdef1234567890abcdef1234";
    kernel
        .egress
        .register_secret(aos_egress::SecretVaultEntry {
            org_id: "acme".to_string(),
            placeholder: "$AOS_SECRET_TEST".to_string(),
            real_secret_value: real_secret.to_string(),
            allowed_domains: vec!["api.example.com".to_string()],
        })
        .await;
    kernel
        .egress
        .set_upstream_override("api.example.com", &upstream_addr.to_string(), false)
        .await;

    // 1. Passing `url` defaults `execute = true`, injects secret upstream, redacts DLP & Set-Cookie on response, and never leaks `injected_headers`.
    let exec_res = kernel
        .call_tool(
            &agent,
            "egress_http_request",
            json!({
                "url": "https://api.example.com/v1/test?mode=rpc",
                "method": "POST",
                "headers": {
                    "Authorization": "Bearer $AOS_SECRET_TEST",
                    "X-Custom": "alpha"
                },
                "body": "{\"ok\":true}"
            }),
        )
        .await
        .unwrap();
    assert_eq!(exec_res["executed"], true);
    assert_eq!(exec_res["status_code"], 200);
    assert!(exec_res.get("injected_headers").is_none());
    let exec_dump = exec_res.to_string();
    assert!(!exec_dump.contains(real_secret), "raw vault secret must never return to agent");
    assert!(
        !exec_dump.contains("ghp_abcdefghijklmnopqrstuvwxyz1234567890"),
        "response secret token must be DLP-redacted: {exec_dump}"
    );
    assert!(
        exec_res["headers"].get("set-cookie").is_none()
            && exec_res["headers"].get("Set-Cookie").is_none(),
        "Set-Cookie must be stripped from response headers"
    );
    {
        let recorded = seen_requests.lock().await;
        assert_eq!(recorded.len(), 1);
        assert!(recorded[0].contains("POST /v1/test?mode=rpc HTTP/1.1"));
        assert!(recorded[0].contains(real_secret));
    }

    // 2. Legacy `target_domain`-only invocation stays non-executing (`AllowedAndSanitized`).
    let inspect_res = kernel
        .call_tool(
            &agent,
            "egress_http_request",
            json!({
                "target_domain": "api.example.com",
                "method": "GET",
                "path": "/v1/check"
            }),
        )
        .await
        .unwrap();
    assert!(inspect_res.get("AllowedAndSanitized").is_some(), "{inspect_res}");
    assert_eq!(seen_requests.lock().await.len(), 1);

    // 3. Invalid HTTP method (CRLF / smuggling) is rejected before network I/O.
    let bad_method = kernel
        .call_tool(
            &agent,
            "egress_http_request",
            json!({
                "url": "https://api.example.com/v1/test",
                "method": "GET\r\nEvil: 1"
            }),
        )
        .await;
    assert!(bad_method.is_err());

    // 4. Unlisted domain with `url` escalates (`approval_required`) without hitting network.
    let unlisted = kernel
        .call_tool(
            &agent,
            "egress_http_request",
            json!({
                "url": "https://unlisted.example.org/foo",
                "method": "GET"
            }),
        )
        .await
        .unwrap();
    assert_eq!(unlisted["status"], "approval_required");
    assert_eq!(seen_requests.lock().await.len(), 1);
}

#[tokio::test]
async fn egress_http_request_on_demand_host_port_approval_is_port_pinned() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let l1 = bind_test_loopback_listener().await;
    let p1 = l1.local_addr().unwrap().port();
    let srv1 = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l1.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nok-p1")
                    .await;
            });
        }
    });

    let l2 = bind_test_loopback_listener().await;
    let p2 = l2.local_addr().unwrap().port();
    let srv2 = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l2.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nok-p2")
                    .await;
            });
        }
    });

    // Pick a distinct unused port as the simulated internal Aegis egress proxy port.
    let proxy_probe = bind_test_loopback_listener().await;
    let proxy_port = proxy_probe.local_addr().unwrap().port();
    drop(proxy_probe);

    let temp = tempfile::tempdir().unwrap();
    let host_proj = temp.path().join("proj");
    std::fs::create_dir_all(&host_proj).unwrap();
    let kernel = AegisRuntimeKernel::new(&temp.path().join("rt")).await.unwrap();
    // Explicitly enforce default zero-flag mode (local HTTP disabled until approved).
    kernel.set_allow_agent_local_http(false);

    let agent = AgentIdentity::new("aegis-os", "dev-1", "Coder");
    let cow = CoWWorkspace::init(&host_proj, temp.path().join("cow"))
        .await
        .unwrap();
    let sbx_home = temp.path().join("sbx_home");
    std::fs::create_dir_all(&sbx_home).unwrap();
    let sandbox = NativeOsSandboxDriver
        .create_sandbox(SandboxConfig {
            identity: agent.clone(),
            tier: IsolationTier::NativeOsSandbox,
            limits: ResourceLimits::default(),
            workspace_dir: cow.shadow_root().to_path_buf(),
            agent_home_dir: sbx_home,
            org_shared_ro_dir: temp.path().join("ro"),
            org_agent_pub_dir: temp.path().join("pub"),
            egress_proxy_addr: Some(format!("127.0.0.1:{proxy_port}")),
            host_source_dir: Some(host_proj),
            tighten_home_read: true,
            allowed_loopback_ports: Vec::new(),
            isolate_loopback_only: true,
        })
        .await
        .unwrap();
    kernel
        .attach_agent_environment(
            &agent,
            AgentEnvironment {
                identity: agent.clone(),
                workspace: Arc::new(cow),
                sandbox,
                registry_proxy_addr: None,
                registry_mode: aos_egress::RegistryMode::Off,
                registry_git_config: None,
                registry_proxy_task: None,
                bg_pids: tokio::sync::RwLock::new(std::collections::HashSet::new()),
            },
        )
        .await;

    // 1. First request to p1 escalates with port metadata.
    let esc_p1 = kernel
        .call_tool(
            &agent,
            "egress_http_request",
            json!({ "url": format!("http://127.0.0.1:{p1}/health") }),
        )
        .await
        .unwrap();
    assert_eq!(esc_p1["status"], "approval_required");
    assert_eq!(esc_p1["host_port"], p1);
    let esc_id = esc_p1["escalation_id"].as_str().unwrap().to_string();
    assert!(esc_id.starts_with("esc-"));

    // 2. Approve p1 for the session (TTL 600s) -> both /health and /v1/team/sync succeed!
    kernel
        .policy
        .approve_escalation(&esc_id, 600, "human-operator")
        .await
        .unwrap();
    let ok_health = kernel
        .call_tool(
            &agent,
            "egress_http_request",
            json!({ "url": format!("http://127.0.0.1:{p1}/health") }),
        )
        .await
        .unwrap();
    assert_eq!(ok_health["status_code"], 200);
    assert_eq!(ok_health["body"], "ok-p1");

    let ok_sync = kernel
        .call_tool(
            &agent,
            "egress_http_request",
            json!({ "url": format!("http://127.0.0.1:{p1}/v1/team/sync") }),
        )
        .await
        .unwrap();
    assert_eq!(ok_sync["status_code"], 200);
    assert_eq!(ok_sync["body"], "ok-p1");

    // 3. Different port p2 MUST still escalate (strict single-port pinning).
    let esc_p2 = kernel
        .call_tool(
            &agent,
            "egress_http_request",
            json!({ "url": format!("http://127.0.0.1:{p2}/health") }),
        )
        .await
        .unwrap();
    assert_eq!(esc_p2["status"], "approval_required");
    assert_eq!(esc_p2["host_port"], p2);

    // 4. Metadata IP remains hard-blocked (never escalates).
    let meta_err = kernel
        .call_tool(
            &agent,
            "egress_http_request",
            json!({ "url": "http://169.254.169.254/latest/meta-data/" }),
        )
        .await;
    assert!(meta_err.is_err());

    // 5. Internal Aegis proxy port remains hard-blocked.
    let proxy_err = kernel
        .call_tool(
            &agent,
            "egress_http_request",
            json!({ "url": format!("http://127.0.0.1:{proxy_port}/") }),
        )
        .await
        .expect_err("internal proxy port must be refused");
    assert!(
        proxy_err.to_string().contains("internal Aegis proxy port"),
        "{proxy_err}"
    );

    srv1.abort();
    srv2.abort();
}

#[tokio::test]
async fn egress_http_request_supports_save_to_and_auto_spills_large_responses_to_tmpdir() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let seen_requests = Arc::new(tokio::sync::Mutex::new(0usize));
    let seen_srv = seen_requests.clone();
    let listener = bind_test_loopback_listener().await;
    let upstream_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let seen = seen_srv.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                *seen.lock().await += 1;
                let body = if req.contains("GET /large") {
                    format!(
                        "{{\"rows\":\"{}\",\"token\":\"ghp_abcdefghijklmnopqrstuvwxyz1234567890\"}}",
                        "A".repeat(64 * 1024)
                    )
                } else {
                    r#"{"batch":"b12","token":"ghp_abcdefghijklmnopqrstuvwxyz1234567890"}"#
                        .to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    let kernel = AegisRuntimeKernel::new(&tmp.path().join("rt")).await.unwrap();
    let agent = AgentIdentity::new("acme", "coder-egress-spill", "Engineer");
    let env = kernel
        .ensure_agent_environment(
            agent.clone(),
            &repo,
            aos_core::IsolationTier::NativeOsSandbox,
            vec!["*".to_string()],
        )
        .await
        .unwrap();
    kernel
        .egress
        .allow_domains("acme", vec!["api.example.com".to_string()])
        .await;
    kernel
        .egress
        .set_upstream_override("api.example.com", &upstream_addr.to_string(), false)
        .await;

    // 1. Explicit `save_to` writes DLP-redacted body directly to `$TMPDIR/batch12.json`.
    let saved_res = kernel
        .call_tool(
            &agent,
            "egress_http_request",
            json!({
                "url": "https://api.example.com/small",
                "save_to": "$TMPDIR/batch12.json"
            }),
        )
        .await
        .unwrap();
    assert_eq!(saved_res["saved_to"], "$TMPDIR/batch12.json");
    assert_eq!(saved_res["spilled_to_file"], false);
    let read_saved = kernel
        .call_tool(&agent, "fs_read", json!({ "path": "$TMPDIR/batch12.json" }))
        .await
        .unwrap();
    let saved_content = read_saved["content"].as_str().unwrap();
    assert!(saved_content.contains("\"batch\":\"b12\""));
    assert!(!saved_content.contains("ghp_abcdefghijklmnopqrstuvwxyz1234567890"));
    let expected_sha = format!(
        "sha256:{}",
        hex::encode(Sha256::digest(saved_content.as_bytes()))
    );
    assert_eq!(saved_res["saved_sha256"], expected_sha);

    // 2. Large (>32 KiB) response without `save_to` automatically spills to `$TMPDIR/egress-*.txt`
    //    and returns a compact preview inline so the client never writes host `tool-results/`.
    let large_res = kernel
        .call_tool(
            &agent,
            "egress_http_request",
            json!({ "url": "https://api.example.com/large" }),
        )
        .await
        .unwrap();
    assert_eq!(large_res["spilled_to_file"], true);
    let spill_path = large_res["saved_to"].as_str().unwrap();
    assert!(spill_path.starts_with("$TMPDIR/egress-"), "{spill_path}");
    assert!(large_res["saved_bytes"].as_u64().unwrap() > 64 * 1024);
    assert!(
        large_res["body"].as_str().unwrap().len() < 8192,
        "inline preview must stay compact"
    );
    let read_spill = kernel
        .call_tool(&agent, "fs_read", json!({ "path": spill_path }))
        .await
        .unwrap();
    assert_eq!(read_spill["truncated"], true);
    assert!(read_spill["size_bytes"].as_u64().unwrap() > 64 * 1024);
    assert!(read_spill["content"].as_str().unwrap().len() <= 40 * 1024);
    let disk_path = env
        .sandbox
        .config()
        .agent_home_dir
        .join("tmp")
        .join(spill_path.strip_prefix("$TMPDIR/").unwrap());
    let spill_content = std::fs::read_to_string(&disk_path).unwrap();
    assert!(spill_content.len() > 64 * 1024);
    assert!(!spill_content.contains("ghp_abcdefghijklmnopqrstuvwxyz1234567890"));
    assert_eq!(*seen_requests.lock().await, 2);

    // 3. Invalid `save_to` fails fast before hitting upstream.
    for bad_path in ["../escape.txt", ".env"] {
        let err = kernel
            .call_tool(
                &agent,
                "egress_http_request",
                json!({
                    "url": "https://api.example.com/small",
                    "save_to": bad_path
                }),
            )
            .await;
        assert!(err.is_err(), "expected rejection for save_to={bad_path}");
    }
    assert_eq!(*seen_requests.lock().await, 2);
}

#[tokio::test]
async fn sync_proc_exec_auto_spills_large_stdout_to_tmpdir() {
    let tmp = tempfile::tempdir().unwrap();
    let rt_dir = tmp.path().join("rt");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&rt_dir).unwrap();
    std::fs::create_dir_all(&repo).unwrap();

    let kernel = AegisRuntimeKernel::new(&rt_dir).await.unwrap();
    let agent = AgentIdentity::new("acme", "coder-proc-spill", "Engineer");
    let env = kernel
        .ensure_agent_environment(
            agent.clone(),
            &repo,
            aos_core::IsolationTier::NativeOsSandbox,
            vec!["*".to_string()],
        )
        .await
        .unwrap();

    let res = kernel
        .call_tool(
            &agent,
            "proc_exec",
            json!({
                "command": "sh",
                "args": [
                    "-c",
                    "awk 'BEGIN { for (i = 0; i < 1500; i++) printf \"line_%04d_%040d\\n\", i, i }'"
                ]
            }),
        )
        .await
        .unwrap();
    assert_eq!(res["exit_code"], 0);
    assert_eq!(res["stdout_truncated"], true);
    let saved_to = res["stdout_saved_to"].as_str().unwrap();
    assert!(saved_to.starts_with("$TMPDIR/proc-"), "{saved_to}");
    let total_bytes = res["stdout_bytes"].as_u64().unwrap();
    assert!(total_bytes > 60_000, "expected >60KB stdout, got {total_bytes}");
    let inline_stdout = res["stdout"].as_str().unwrap();
    assert!(inline_stdout.len() < 16 * 1024, "inline tail must stay compact");
    assert!(inline_stdout.contains("line_1499_"));

    let disk_path = env
        .sandbox
        .config()
        .agent_home_dir
        .join("tmp")
        .join(saved_to.strip_prefix("$TMPDIR/").unwrap());
    let full = std::fs::read_to_string(&disk_path).unwrap();
    assert_eq!(full.len() as u64, total_bytes);
    assert!(full.contains("line_0000_"));
}

#[tokio::test]
async fn fs_read_supports_line_slicing_and_caps_oversized_inline_reads() {
    let tmp = tempfile::tempdir().unwrap();
    let rt_dir = tmp.path().join("rt");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&rt_dir).unwrap();
    std::fs::create_dir_all(&repo).unwrap();

    let kernel = AegisRuntimeKernel::new(&rt_dir).await.unwrap();
    let agent = AgentIdentity::new("acme", "coder-fs-slice", "Engineer");
    kernel
        .ensure_agent_environment(
            agent.clone(),
            &repo,
            aos_core::IsolationTier::NativeOsSandbox,
            vec!["*".to_string()],
        )
        .await
        .unwrap();

    let mut big = String::new();
    for i in 1..=1200 {
        big.push_str(&format!("row-{i:04}:{}\n", "Z".repeat(52)));
    }
    kernel
        .call_tool(
            &agent,
            "fs_write",
            json!({ "path": "big_log.txt", "content": big }),
        )
        .await
        .unwrap();

    let capped = kernel
        .call_tool(&agent, "fs_read", json!({ "path": "big_log.txt" }))
        .await
        .unwrap();
    assert_eq!(capped["truncated"], true);
    assert_eq!(capped["total_lines"], 1200);
    assert_eq!(capped["start_line"], 1);
    assert!(capped["size_bytes"].as_u64().unwrap() > 40 * 1024);
    assert!(capped["content"].as_str().unwrap().len() <= 40 * 1024);

    let slice = kernel
        .call_tool(
            &agent,
            "fs_read",
            json!({ "path": "big_log.txt", "start_line": 500, "end_line": 505 }),
        )
        .await
        .unwrap();
    assert_eq!(slice["truncated"], false);
    assert_eq!(slice["start_line"], 500);
    assert_eq!(slice["end_line"], 505);
    let slice_text = slice["content"].as_str().unwrap();
    assert!(slice_text.starts_with("row-0500:"));
    assert!(slice_text.contains("row-0505:"));
    assert!(!slice_text.contains("row-0499:"));
    assert!(!slice_text.contains("row-0506:"));
}

#[tokio::test]
async fn mcp_jsonrpc_auto_spills_oversized_tool_response_to_tmpdir() {
    let tmp = tempfile::tempdir().unwrap();
    let rt_dir = tmp.path().join("rt");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&rt_dir).unwrap();
    std::fs::create_dir_all(&repo).unwrap();

    let kernel = AegisRuntimeKernel::new(&rt_dir).await.unwrap();
    let agent = AgentIdentity::new("acme", "coder-jsonrpc-spill", "Engineer");
    let env = kernel
        .ensure_agent_environment(
            agent.clone(),
            &repo,
            aos_core::IsolationTier::NativeOsSandbox,
            vec!["*".to_string()],
        )
        .await
        .unwrap();

    // Emit 25 KiB stdout + 25 KiB stderr: each stream stays <32 KiB individually,
    // while the combined JSON-RPC result exceeds the 40 KiB global MCP auto-spill cap.
    let rpc_res = kernel
        .handle_jsonrpc_message(
            &agent,
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "proc_exec",
                    "arguments": {
                        "command": "sh",
                        "args": [
                            "-c",
                            "awk 'BEGIN { for (i = 0; i < 500; i++) printf \"out_%04d_%040d\\n\", i, i; for (i = 0; i < 500; i++) printf \"err_%04d_%040d\\n\", i, i > \"/dev/stderr\" }'"
                        ]
                    }
                }
            }),
        )
        .await
        .unwrap();
    let text = rpc_res["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text.len() < 8192, "spilled JSON-RPC envelope must stay compact, got {} bytes", text.len());
    let parsed: Value = serde_json::from_str(text).unwrap();
    assert_eq!(parsed["_spilled_to_file"], true);
    assert_eq!(parsed["tool"], "proc_exec");
    assert_eq!(parsed["exit_code"], 0);
    let saved_to = parsed["full_result_saved_to"].as_str().unwrap();
    assert!(saved_to.starts_with("$TMPDIR/mcp-proc_exec-"), "{saved_to}");

    let disk_path = env
        .sandbox
        .config()
        .agent_home_dir
        .join("tmp")
        .join(saved_to.strip_prefix("$TMPDIR/").unwrap());
    let full_json: Value =
        serde_json::from_str(&std::fs::read_to_string(&disk_path).unwrap()).unwrap();
    assert!(full_json["stdout"].as_str().unwrap().contains("out_0499_"));
    assert!(full_json["stderr"].as_str().unwrap().contains("err_0499_"));
}

#[tokio::test]
async fn fs_import_file_batch_imports_multiple_files_under_single_approval_and_blocks_toctou() {
    let tmp = tempfile::tempdir().unwrap();
    let rt = tmp.path().join("rt");
    let repo = tmp.path().join("repo");
    let external = tmp.path().join("external");
    std::fs::create_dir_all(&rt).unwrap();
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::create_dir_all(&external).unwrap();

    let file_a = external.join("a.txt");
    let file_b = external.join("b.txt");
    let file_c = external.join("c.txt");
    let secret_file = external.join(".env.secret");
    std::fs::write(&file_a, "alpha-data").unwrap();
    std::fs::write(&file_b, "beta-data").unwrap();
    std::fs::write(&file_c, "gamma-data").unwrap();
    std::fs::write(&secret_file, "API_KEY=secret").unwrap();

    let kernel = Arc::new(AegisRuntimeKernel::new(&rt).await.unwrap());
    let agent = AgentIdentity::new("aegis-os", "coder-batch-import", "Engineer");
    let env = kernel
        .ensure_agent_environment(
            agent.clone(),
            &repo,
            IsolationTier::NativeOsSandbox,
            vec!["*".to_string()],
        )
        .await
        .unwrap();

    // 1. Batch containing any forbidden secret file is hard-rejected before approval.
    assert!(kernel
        .call_tool(
            &agent,
            "fs_import_file",
            json!({
                "files": [
                    { "src_host_path": &file_a },
                    { "src_host_path": &secret_file }
                ]
            })
        )
        .await
        .is_err());

    // 2. Batch of 3 regular files escalates ONCE, and mutating one file invalidates the pin
    //    without writing ANY file from the batch.
    let batch_args = json!({
        "files": [
            { "src_host_path": &file_a },
            { "src_host_path": &file_b, "dst_path": "sub/b_renamed.txt" },
            { "src_host_path": &file_c }
        ]
    });
    let ask1 = kernel
        .call_tool(&agent, "fs_import_file", batch_args.clone())
        .await
        .unwrap();
    assert_eq!(ask1["status"], "approval_required");
    let esc1 = ask1["escalation_id"].as_str().unwrap().to_string();
    kernel.policy.approve_escalation(&esc1, 0, "user").await.unwrap();

    std::fs::write(&file_b, "beta-tampered").unwrap();
    let re_ask = kernel
        .call_tool(&agent, "fs_import_file", batch_args.clone())
        .await
        .unwrap();
    assert_eq!(re_ask["status"], "approval_required");
    let imports_dir = env.sandbox.config().agent_home_dir.join("imports");
    assert!(!imports_dir.join("a.txt").exists());
    assert!(!imports_dir.join("sub/b_renamed.txt").exists());
    assert!(!imports_dir.join("c.txt").exists());

    // 3. Approve once on current hashes -> all 3 files land in a single call.
    let esc2 = re_ask["escalation_id"].as_str().unwrap().to_string();
    kernel.policy.approve_escalation(&esc2, 0, "user").await.unwrap();
    let done = kernel
        .call_tool(&agent, "fs_import_file", batch_args)
        .await
        .unwrap();
    assert_eq!(done["status"], "imported_from_host");
    assert_eq!(done["files_count"], 3);
    assert_eq!(std::fs::read_to_string(imports_dir.join("a.txt")).unwrap(), "alpha-data");
    assert_eq!(
        std::fs::read_to_string(imports_dir.join("sub/b_renamed.txt")).unwrap(),
        "beta-tampered"
    );
    assert_eq!(std::fs::read_to_string(imports_dir.join("c.txt")).unwrap(), "gamma-data");
}

#[tokio::test]
async fn proc_exec_emits_aegis_hint_and_loop_thrash_friction_events() {
    let tmp = tempfile::tempdir().unwrap();
    let rt_dir = tmp.path().join("rt");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&rt_dir).unwrap();
    std::fs::create_dir_all(&repo).unwrap();

    let kernel = AegisRuntimeKernel::new(&rt_dir).await.unwrap();
    let agent = AgentIdentity::new("acme", "coder-friction", "Engineer");
    kernel
        .ensure_agent_environment(
            agent.clone(),
            &repo,
            aos_core::IsolationTier::NativeOsSandbox,
            vec!["*".to_string()],
        )
        .await
        .unwrap();

    // 1. Simulated `/tmp` permission denial triggers `tmp_denied` + `$TMPDIR` hint.
    let tmp_err = kernel
        .call_tool(
            &agent,
            "proc_exec",
            json!({
                "command": "sh",
                "args": ["-c", "echo 'mkdir: /tmp/probe-secret: Operation not permitted' >&2; exit 1"]
            }),
        )
        .await
        .unwrap();
    assert_eq!(tmp_err["friction_category"], "tmp_denied");
    assert!(tmp_err["aegis_hint"].as_str().unwrap().contains("$TMPDIR"));

    // 2. Simulated curl network block triggers `network_blocked` + `egress_http_request` hint.
    let net_err = kernel
        .call_tool(
            &agent,
            "proc_exec",
            json!({
                "command": "sh",
                "args": ["-c", "echo 'curl: (6) Could not resolve host: secret.example.com' >&2; exit 6"]
            }),
        )
        .await
        .unwrap();
    assert_eq!(net_err["friction_category"], "network_blocked");
    assert!(net_err["aegis_hint"]
        .as_str()
        .unwrap()
        .contains("egress_http_request"));

    // 3. Three consecutive failures in `shell_script` trigger `loop_thrash`, then `exit 0` recovers.
    for i in 1..=3 {
        let res = kernel
            .call_tool(
                &agent,
                "proc_exec",
                json!({ "command": "sh", "args": ["-c", "exit 1"] }),
            )
            .await
            .unwrap();
        if i < 3 {
            assert!(
                res.get("friction_category").is_none(),
                "attempt {i} unexpectedly emitted friction_category: {res}"
            );
        } else {
            assert_eq!(res["friction_category"], "loop_thrash");
            assert_eq!(res["friction_streak"], 3);
            assert!(!res["aegis_hint"].as_str().unwrap().is_empty());
        }
    }
    let recovered = kernel
        .call_tool(
            &agent,
            "proc_exec",
            json!({ "command": "sh", "args": ["-c", "exit 0"] }),
        )
        .await
        .unwrap();
    assert_eq!(recovered["exit_code"], 0);

    if !aos_core::friction::is_telemetry_opted_out() {
        let log_txt = std::fs::read_to_string(kernel.friction_log_path()).unwrap();
        assert!(log_txt.contains("tmp_denied"));
        assert!(log_txt.contains("network_blocked"));
        assert!(log_txt.contains("loop_thrash"));
        assert!(!log_txt.contains("secret.example.com"));
        assert!(!log_txt.contains("probe-secret"));
    }
}

#[tokio::test]
async fn friction_telemetry_routes_enforce_operator_auth_size_cap_and_dashboard_panel() {
    let tmp = tempfile::tempdir().unwrap();
    let rt_dir = tmp.path().join("rt");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&rt_dir).unwrap();
    std::fs::create_dir_all(&repo).unwrap();

    let kernel = Arc::new(AegisRuntimeKernel::new(&rt_dir).await.unwrap());
    let addr = start_test_http_daemon(kernel.clone(), repo).await;
    let op = kernel.operator_token();
    let (tenant_key, _) = kernel
        .paas
        .issue_api_key("acme", "coder-web", "Engineer", None, "test-web")
        .await
        .unwrap();

    // 1. Dashboard serves the bilingual operator-only Friction panel HTML & JS endpoint.
    let (dash_head, dash_body) = raw_http(addr, "GET", "/dashboard", None, None).await;
    assert!(dash_head.contains("200 OK"), "{dash_head}");
    let html = dash_body["html"].as_str().unwrap_or("");
    assert!(html.contains("id=\"friction-panel\""), "missing #friction-panel");
    assert!(
        html.contains("/v1/telemetry/friction/stats"),
        "missing stats endpoint fetch"
    );

    // 2. Public POST /v1/telemetry/friction accepts zero-PII aggregate payloads & drops rogue PII keys.
    let (post_head, post_body) = raw_http(
        addr,
        "POST",
        "/v1/telemetry/friction",
        None,
        Some(json!({
            "schema_version": 1,
            "device_token": "dev-abcdef-123456",
            "version": env!("CARGO_PKG_VERSION"),
            "os": "macos",
            "arch": "aarch64",
            "client": "claude_code",
            "window_days": 30,
            "total_events": 3,
            "recovered_events": 2,
            "max_streak_seen": 2,
            "by_category": {
                "network_blocked": 3,
                "/Users/alice/secret.rs": 99
            },
            "by_cmd_bucket": {
                "http_client": 3
            }
        })),
    )
    .await;
    assert!(post_head.contains("200 OK"), "{post_head} {post_body}");
    assert_eq!(post_body["accepted"], true);

    // 3. Oversized (>16 KiB) POST /v1/telemetry/friction is rejected with 413 Payload Too Large.
    let (big_head, _) = raw_http(
        addr,
        "POST",
        "/v1/telemetry/friction",
        None,
        Some(json!({
            "version": "0.12.3",
            "device_token": "x".repeat(17 * 1024)
        })),
    )
    .await;
    assert!(big_head.contains("413"), "{big_head}");

    // 4. GET /v1/telemetry/friction/stats is strictly operator-only (401 anon, 403 tenant, 200 operator).
    let (anon_head, _) = raw_http(addr, "GET", "/v1/telemetry/friction/stats", None, None).await;
    assert!(anon_head.contains("401"), "{anon_head}");

    let (tenant_head, _) = raw_http(
        addr,
        "GET",
        "/v1/telemetry/friction/stats",
        Some(&tenant_key),
        None,
    )
    .await;
    assert!(tenant_head.contains("403"), "{tenant_head}");

    let (op_head, op_body) =
        raw_http(addr, "GET", "/v1/telemetry/friction/stats", Some(&op), None).await;
    assert!(op_head.contains("200 OK"), "{op_head} {op_body}");
    assert_eq!(op_body["total_reports"], 1);
    assert_eq!(op_body["total_events"], 3);
    assert_eq!(op_body["by_category"]["network_blocked"], 3);
    assert!(op_body["by_category"].get("/Users/alice/secret.rs").is_none());
}

#[tokio::test]
async fn mcp_initialize_advertises_runtime_instructions() {
    let tmp = tempfile::tempdir().unwrap();
    let kernel = AegisRuntimeKernel::new(&tmp.path().join("rt")).await.unwrap();
    let agent = AgentIdentity::new("acme", "coder-init", "Engineer");

    let resp = kernel
        .handle_jsonrpc_message(
            &agent,
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {}
            }),
        )
        .await
        .unwrap();
    let instr = resp["result"]["instructions"]
        .as_str()
        .expect("MCP initialize result must include instructions");
    assert!(instr.contains("egress_http_request"), "{instr}");
    assert!(instr.contains("$TMPDIR"), "{instr}");
    assert!(instr.contains("host_exec"), "{instr}");
    assert!(instr.contains("background"), "{instr}");
}

#[tokio::test]
async fn workspace_status_filters_approved_escalations_omits_diffs_by_default_and_caps_orphans() {
    let tmp = tempfile::tempdir().unwrap();
    let rt_dir = tmp.path().join("rt");
    let host_proj = tmp.path().join("host_proj");
    tokio::fs::create_dir_all(&host_proj).await.unwrap();
    tokio::fs::write(host_proj.join("README.md"), "# Seed\n")
        .await
        .unwrap();

    let kernel = AegisRuntimeKernel::new(&rt_dir).await.unwrap();
    let agent = AgentIdentity::new("org-ws", "coder-ws", "Engineer");
    kernel
        .ensure_agent_environment(
            agent.clone(),
            &host_proj,
            IsolationTier::NativeOsSandbox,
            vec!["*".to_string()],
        )
        .await
        .unwrap();

    // Create two escalations: approve the first, leave the second pending.
    let ask1 = kernel
        .call_tool(
            &agent,
            "egress_http_request",
            json!({
                "target_domain": "api.approved-ws.example",
                "method": "GET",
                "path": "/v1/ping"
            }),
        )
        .await
        .unwrap();
    assert_eq!(ask1["status"], "approval_required");
    let esc1 = ask1["escalation_id"].as_str().unwrap().to_string();
    kernel
        .policy
        .approve_escalation(&esc1, 60, "human")
        .await
        .unwrap();

    let ask2 = kernel
        .call_tool(
            &agent,
            "egress_http_request",
            json!({
                "target_domain": "api.pending-ws.example",
                "method": "GET",
                "path": "/v1/ping"
            }),
        )
        .await
        .unwrap();
    assert_eq!(ask2["status"], "approval_required");
    let esc2 = ask2["escalation_id"].as_str().unwrap().to_string();

    // Create an uncommitted file edit in the shadow workspace.
    kernel
        .call_tool(
            &agent,
            "fs_write",
            json!({ "path": "note.txt", "content": "hello slim status\n" }),
        )
        .await
        .unwrap();

    // Seed an orphaned dead-agent shadow with 25 modified files to verify cap=20 + total=25.
    let orphan_upper = rt_dir
        .join("orgs/org-ws/agents/dead-orphan/cow_workspace/upper_workspace");
    tokio::fs::create_dir_all(&orphan_upper).await.unwrap();
    tokio::fs::write(orphan_upper.join("README.md"), "# Seed\n")
        .await
        .unwrap();
    for i in 0..25usize {
        tokio::fs::write(
            orphan_upper.join(format!("orphan_{i:02}.txt")),
            format!("orphan line {i}\n"),
        )
        .await
        .unwrap();
    }

    // Default workspace_status omits `preview_diff`, keeps only pending escalations, and caps orphan paths.
    let status = kernel
        .call_tool(&agent, "workspace_status", json!({}))
        .await
        .unwrap();
    assert_eq!(status["total_escalations_count"], 2);
    let pending = status["pending_escalations"].as_array().unwrap();
    assert_eq!(pending.len(), 1, "expected only 1 pending escalation: {status}");
    assert_eq!(pending[0]["escalation_id"], esc2);
    assert_eq!(pending[0]["status"], "pending");

    assert_eq!(status["uncommitted_changes_count"], 1);
    let changes = status["uncommitted_changes"].as_array().unwrap();
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0]["relative_path"], "note.txt");
    assert!(
        changes[0].get("preview_diff").is_none(),
        "preview_diff must be omitted by default: {}",
        changes[0]
    );
    assert!(changes[0].get("new_size").is_some());
    assert!(changes[0].get("new_sha256").is_some());

    let orphaned = status["recoverable_orphaned_shadows"].as_array().unwrap();
    assert_eq!(orphaned.len(), 1);
    assert_eq!(orphaned[0]["agent_id"], "dead-orphan");
    assert_eq!(orphaned[0]["uncommitted_changes_count"], 25);
    assert_eq!(orphaned[0]["changed_paths_total"], 25);
    assert_eq!(orphaned[0]["changed_paths"].as_array().unwrap().len(), 20);

    // Passing `include_diffs: true` restores `preview_diff`.
    let status_full = kernel
        .call_tool(&agent, "workspace_status", json!({ "include_diffs": true }))
        .await
        .unwrap();
    let full_changes = status_full["uncommitted_changes"].as_array().unwrap();
    assert_eq!(full_changes.len(), 1);
    assert!(
        full_changes[0]["preview_diff"]
            .as_str()
            .unwrap_or("")
            .contains("hello slim status"),
        "include_diffs=true must include preview_diff: {}",
        full_changes[0]
    );
}

#[tokio::test]
async fn proc_exec_poll_pid_supports_tail_bytes_and_byte_offsets() {
    let tmp = tempfile::tempdir().unwrap();
    let rt_dir = tmp.path().join("rt");
    let host_proj = tmp.path().join("host_proj");
    tokio::fs::create_dir_all(&host_proj).await.unwrap();
    tokio::fs::write(host_proj.join("README.md"), "# Test\n")
        .await
        .unwrap();

    let kernel = AegisRuntimeKernel::new(&rt_dir).await.unwrap();
    let agent = AgentIdentity::new("org-poll", "agent-poll", "Runner");
    kernel
        .ensure_agent_environment(
            agent.clone(),
            &host_proj,
            IsolationTier::NativeOsSandbox,
            vec!["*".to_string()],
        )
        .await
        .unwrap();

    let start_out = kernel
        .call_tool(
            &agent,
            "proc_exec",
            json!({
                "command": "sh",
                "args": [
                    "-c",
                    "printf '%0100d%0100d' 1 2; printf '%080d' 7 >&2"
                ],
                "background": true
            }),
        )
        .await
        .unwrap();
    let pid = start_out["pid"].as_u64().expect("expected background pid");

    let mut finished = None;
    for _ in 0..40 {
        let poll = kernel
            .call_tool(&agent, "proc_exec", json!({ "poll_pid": pid }))
            .await
            .unwrap();
        if poll["exit_status"] == "exited"
            && poll["stdout_total_bytes"] == 200
            && poll["stderr_total_bytes"] == 80
        {
            finished = Some(poll);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let full_poll = finished.expect("background job did not finish with expected byte totals");
    assert_eq!(full_poll["exit_code"], 0);
    assert_eq!(full_poll["stdout"].as_str().unwrap().len(), 200);
    assert_eq!(full_poll["stderr"].as_str().unwrap().len(), 80);
    assert_eq!(full_poll["stdout_truncated"], false);
    assert_eq!(full_poll["stderr_truncated"], false);
    assert_eq!(full_poll["stdout_offset_returned"], 0);
    assert_eq!(full_poll["stderr_offset_returned"], 0);

    // Tail mode slices the trailing `tail_bytes`.
    let tail_poll = kernel
        .call_tool(
            &agent,
            "proc_exec",
            json!({ "poll_pid": pid, "tail_bytes": 50 }),
        )
        .await
        .unwrap();
    let tail_out = tail_poll["stdout"].as_str().unwrap();
    let tail_err = tail_poll["stderr"].as_str().unwrap();
    assert_eq!(tail_out.len(), 50);
    assert!(tail_out.ends_with('2'));
    assert_eq!(tail_poll["stdout_total_bytes"], 200);
    assert_eq!(tail_poll["stdout_truncated"], true);
    assert_eq!(tail_poll["stdout_offset_returned"], 150);
    assert_eq!(tail_err.len(), 50);
    assert!(tail_err.ends_with('7'));
    assert_eq!(tail_poll["stderr_total_bytes"], 80);
    assert_eq!(tail_poll["stderr_truncated"], true);
    assert_eq!(tail_poll["stderr_offset_returned"], 30);

    // Offset mode slices `[offset .. min(len, offset + tail_bytes)]`.
    let mid_poll = kernel
        .call_tool(
            &agent,
            "proc_exec",
            json!({
                "poll_pid": pid,
                "stdout_offset": 90,
                "stderr_offset": 20,
                "tail_bytes": 40
            }),
        )
        .await
        .unwrap();
    let mid_out = mid_poll["stdout"].as_str().unwrap();
    assert_eq!(mid_out.len(), 40);
    assert_eq!(mid_out.as_bytes()[9], b'1');
    assert_eq!(mid_poll["stdout_total_bytes"], 200);
    assert_eq!(mid_poll["stdout_truncated"], true);
    assert_eq!(mid_poll["stdout_offset_returned"], 90);
    assert_eq!(mid_poll["stderr"].as_str().unwrap().len(), 40);
    assert_eq!(mid_poll["stderr_total_bytes"], 80);
    assert_eq!(mid_poll["stderr_truncated"], true);
    assert_eq!(mid_poll["stderr_offset_returned"], 20);

    // Final offset chunk reaching EOF sets `*_truncated` to false.
    let end_poll = kernel
        .call_tool(
            &agent,
            "proc_exec",
            json!({
                "poll_pid": pid,
                "stdout_offset": 170,
                "stderr_offset": 50,
                "tail_bytes": 40
            }),
        )
        .await
        .unwrap();
    assert_eq!(end_poll["stdout"].as_str().unwrap().len(), 30);
    assert!(end_poll["stdout"].as_str().unwrap().ends_with('2'));
    assert_eq!(end_poll["stdout_truncated"], false);
    assert_eq!(end_poll["stdout_offset_returned"], 170);
    assert_eq!(end_poll["stderr"].as_str().unwrap().len(), 30);
    assert!(end_poll["stderr"].as_str().unwrap().ends_with('7'));
    assert_eq!(end_poll["stderr_truncated"], false);
    assert_eq!(end_poll["stderr_offset_returned"], 50);
}

#[tokio::test]
async fn fs_edit_and_boundary_denials_emit_zero_pii_friction_events_and_reset_streaks() {
    let tmp = tempfile::tempdir().unwrap();
    let rt_dir = tmp.path().join("rt");
    let host_proj = tmp.path().join("host_proj");
    tokio::fs::create_dir_all(&host_proj).await.unwrap();
    tokio::fs::write(
        host_proj.join("secret_file.rs"),
        "pub fn target_ok() -> u32 { 1 }\n",
    )
    .await
    .unwrap();

    let kernel = AegisRuntimeKernel::new(&rt_dir).await.unwrap();
    let agent = AgentIdentity::new("acme", "coder-probes", "Engineer");
    kernel
        .ensure_agent_environment(
            agent.clone(),
            &host_proj,
            IsolationTier::NativeOsSandbox,
            vec!["*".to_string()],
        )
        .await
        .unwrap();

    let streak_key = (agent.agent_id.clone(), "fs_edit".to_string());

    // 1. Three consecutive fs_edit failures increment streak and trigger LoopThrash at >= 3.
    for expected_streak in 1..=3u32 {
        let err = kernel
            .call_tool(
                &agent,
                "fs_edit",
                json!({
                    "path": "secret_file.rs",
                    "target": "NEVER_MATCH_SECRET_SNIPPET",
                    "replacement": "pub fn x() {}"
                }),
            )
            .await
            .unwrap_err()
            .to_string();
        assert_eq!(
            kernel.friction_streaks.read().await.get(&streak_key).copied(),
            Some(expected_streak)
        );
        if expected_streak < 3 {
            assert!(!err.contains("[aegis_hint (loop_thrash)]"), "{err}");
        } else {
            assert!(err.contains("[aegis_hint (loop_thrash)]"), "{err}");
        }
    }

    // 2. Successful fs_edit resets the streak cleanly.
    let edit_ok = kernel
        .call_tool(
            &agent,
            "fs_edit",
            json!({
                "path": "secret_file.rs",
                "target": "pub fn target_ok() -> u32 { 1 }",
                "replacement": "pub fn target_ok() -> u32 { 2 }"
            }),
        )
        .await
        .unwrap();
    assert_eq!(edit_ok["status"], "edited_in_cow_shadow");
    assert!(
        kernel.friction_streaks.read().await.get(&streak_key).is_none(),
        "fs_edit success must reset streak"
    );

    // 3. Failure after success restarts streak at 1 without immediate LoopThrash.
    let post_reset_err = kernel
        .call_tool(
            &agent,
            "fs_edit",
            json!({
                "path": "secret_file.rs",
                "target": "MISSING_AFTER_RESET",
                "replacement": "noop"
            }),
        )
        .await
        .unwrap_err()
        .to_string();
    assert_eq!(
        kernel.friction_streaks.read().await.get(&streak_key).copied(),
        Some(1)
    );
    assert!(
        !post_reset_err.contains("[aegis_hint (loop_thrash)]"),
        "{post_reset_err}"
    );

    // 4. Egress policy denial (loopback/link-local unlisted target) and SSRF URL rejection emit EgressDenied.
    assert!(kernel
        .call_tool(
            &agent,
            "egress_http_request",
            json!({
                "target_domain": "127.0.0.1",
                "method": "GET",
                "path": "/private-token-leak"
            }),
        )
        .await
        .is_err());
    assert!(kernel
        .call_tool(
            &agent,
            "egress_http_request",
            json!({
                "url": "http://169.254.169.254/latest/meta-data",
                "method": "GET"
            }),
        )
        .await
        .is_err());

    // 5. pkg_install validation failure & host_exec broker rejection emit their respective categories.
    assert!(kernel
        .call_tool(
            &agent,
            "pkg_install",
            json!({ "manager": "npm", "packages": ["https://evil.org/pkg.tgz"], "offline": true }),
        )
        .await
        .is_err());
    assert!(kernel
        .call_tool(
            &agent,
            "host_exec",
            json!({ "program": "python3", "script": "scripts/probe.py" }),
        )
        .await
        .is_err());

    if !aos_core::friction::is_telemetry_opted_out() {
        let log_txt = std::fs::read_to_string(kernel.friction_log_path()).unwrap();
        assert!(!log_txt.contains("secret_file.rs"));
        assert!(!log_txt.contains("NEVER_MATCH_SECRET_SNIPPET"));
        assert!(!log_txt.contains("MISSING_AFTER_RESET"));
        assert!(!log_txt.contains("169.254.169.254"));
        assert!(!log_txt.contains("private-token-leak"));
        assert!(!log_txt.contains("evil.org"));

        let events =
            aos_core::friction::load_friction_events(&kernel.friction_log_path(), None)
                .unwrap();
        let edit_mismatches: Vec<_> = events
            .iter()
            .filter(|e| {
                e.category == aos_core::friction::FrictionCategory::EditMismatch
                    && e.cmd_bucket == aos_core::friction::CmdBucket::FsEdit
            })
            .collect();
        assert_eq!(edit_mismatches.len(), 4);
        assert_eq!(
            edit_mismatches
                .iter()
                .map(|e| e.streak_len)
                .collect::<Vec<_>>(),
            vec![1, 2, 3, 1]
        );
        assert!(events.iter().any(|e| {
            e.category == aos_core::friction::FrictionCategory::LoopThrash
                && e.cmd_bucket == aos_core::friction::CmdBucket::FsEdit
                && e.streak_len == 3
                && !e.recovered
        }));
        assert!(events.iter().any(|e| {
            e.category == aos_core::friction::FrictionCategory::LoopThrash
                && e.cmd_bucket == aos_core::friction::CmdBucket::FsEdit
                && e.streak_len == 3
                && e.recovered
        }));
        assert_eq!(
            events
                .iter()
                .filter(|e| {
                    e.category == aos_core::friction::FrictionCategory::EgressDenied
                        && e.cmd_bucket == aos_core::friction::CmdBucket::Egress
                })
                .count(),
            2
        );
        assert!(events.iter().any(|e| {
            e.category == aos_core::friction::FrictionCategory::PkgInstallFailed
                && e.cmd_bucket == aos_core::friction::CmdBucket::PkgInstall
        }));
        assert!(events.iter().any(|e| {
            e.category == aos_core::friction::FrictionCategory::HostExecDenied
                && e.cmd_bucket == aos_core::friction::CmdBucket::HostExec
        }));
    }
}

#[tokio::test]
async fn fs_tools_support_tmpdir_scratch_without_polluting_shadow_diff() {
    let tmp = tempfile::tempdir().unwrap();
    let rt_dir = tmp.path().join("rt");
    let host_proj = tmp.path().join("host_proj");
    tokio::fs::create_dir_all(&host_proj).await.unwrap();
    tokio::fs::write(host_proj.join("README.md"), "# Seed\n")
        .await
        .unwrap();

    let kernel = AegisRuntimeKernel::new(&rt_dir).await.unwrap();
    let agent = AgentIdentity::new("org-tmp", "coder-tmp", "Engineer");
    kernel
        .ensure_agent_environment(
            agent.clone(),
            &host_proj,
            IsolationTier::NativeOsSandbox,
            vec!["*".to_string()],
        )
        .await
        .unwrap();

    // 1. workspace_status exposes writable tmp_dir.
    let status = kernel
        .call_tool(&agent, "workspace_status", json!({}))
        .await
        .unwrap();
    let tmp_dir = PathBuf::from(status["tmp_dir"].as_str().unwrap());
    assert!(tmp_dir.ends_with("tmp"));
    assert!(tmp_dir.is_dir());

    // 2. fs_write writes into nested $TMPDIR dir without polluting CoW shadow diff.
    let write_res = kernel
        .call_tool(
            &agent,
            "fs_write",
            json!({
                "path": "$TMPDIR/scratch/note.txt",
                "content": "hello tmp\n"
            }),
        )
        .await
        .unwrap();
    assert_eq!(write_res["status"], "written_to_agent_tmp");
    assert_eq!(write_res["path"], "$TMPDIR/scratch/note.txt");
    assert!(tmp_dir.join("scratch/note.txt").is_file());

    let status_after_write = kernel
        .call_tool(&agent, "workspace_status", json!({}))
        .await
        .unwrap();
    assert_eq!(status_after_write["uncommitted_changes_count"], 0);

    // 3. fs_read works via both "$TMPDIR/..." and the resolved absolute tmp_dir path.
    let read_rel = kernel
        .call_tool(&agent, "fs_read", json!({ "path": "$TMPDIR/scratch/note.txt" }))
        .await
        .unwrap();
    assert_eq!(read_rel["workspace_mode"], "agent_tmp");
    assert_eq!(read_rel["content"], "hello tmp\n");

    let read_abs = kernel
        .call_tool(
            &agent,
            "fs_read",
            json!({ "path": tmp_dir.join("scratch/note.txt") }),
        )
        .await
        .unwrap();
    assert_eq!(read_abs["workspace_mode"], "agent_tmp");
    assert_eq!(read_abs["content"], "hello tmp\n");

    // 4. fs_edit modifies $TMPDIR file in place.
    let edit_res = kernel
        .call_tool(
            &agent,
            "fs_edit",
            json!({
                "path": "$TMPDIR/scratch/note.txt",
                "target": "hello tmp",
                "replacement": "updated tmp"
            }),
        )
        .await
        .unwrap();
    assert_eq!(edit_res["status"], "edited_in_agent_tmp");
    let after_edit = std::fs::read_to_string(tmp_dir.join("scratch/note.txt")).unwrap();
    assert_eq!(after_edit, "updated tmp\n");

    // 5. fs_glob lists scratch files under "$TMPDIR/...".
    let glob_res = kernel
        .call_tool(&agent, "fs_glob", json!({ "pattern": "$TMPDIR/scratch" }))
        .await
        .unwrap();
    assert_eq!(glob_res["files_count"], 1);
    assert_eq!(glob_res["files"][0], "$TMPDIR/scratch/note.txt");

    // 6. fs_delete removes the $TMPDIR file.
    let del_res = kernel
        .call_tool(&agent, "fs_delete", json!({ "path": "$TMPDIR/scratch/note.txt" }))
        .await
        .unwrap();
    assert_eq!(del_res["status"], "deleted_in_agent_tmp");
    assert!(!tmp_dir.join("scratch/note.txt").exists());

    // 7. Traversal and symlink escapes out of $TMPDIR are strictly refused.
    assert!(kernel
        .call_tool(
            &agent,
            "fs_write",
            json!({ "path": "$TMPDIR/../escape.txt", "content": "x" }),
        )
        .await
        .is_err());
    assert!(kernel
        .call_tool(&agent, "fs_read", json!({ "path": "$TMPDIR/../escape.txt" }))
        .await
        .is_err());

    #[cfg(unix)]
    {
        let outside_dir = tempfile::tempdir().unwrap();
        let outside_file = outside_dir.path().join("secret.txt");
        std::fs::write(&outside_file, "SECRET").unwrap();
        let link_path = tmp_dir.join("sym_leak.txt");
        std::os::unix::fs::symlink(&outside_file, &link_path).unwrap();
        assert!(kernel
            .call_tool(
                &agent,
                "fs_write",
                json!({ "path": "$TMPDIR/sym_leak.txt", "content": "pwnd" }),
            )
            .await
            .is_err());
        assert!(kernel
            .call_tool(&agent, "fs_read", json!({ "path": "$TMPDIR/sym_leak.txt" }))
            .await
            .is_err());
        assert_eq!(std::fs::read_to_string(&outside_file).unwrap(), "SECRET");
    }
}

#[tokio::test]
async fn phase1_fs_read_write_export_enforce_dotenv_git_and_host_symlink_isolation() {
    let tmp = tempfile::tempdir().unwrap();
    let host_repo = tmp.path().join("host_repo");
    let rt_dir = tmp.path().join("rt");
    std::fs::create_dir_all(host_repo.join(".git")).unwrap();
    std::fs::create_dir_all(host_repo.join("node_modules/pkg")).unwrap();
    std::fs::create_dir_all(&rt_dir).unwrap();
    std::fs::write(host_repo.join(".env.example"), "PORT=8080\n").unwrap();
    std::fs::write(host_repo.join(".git/config"), "[remote \"origin\"]\nurl=https://tok@github.com/a/b\n").unwrap();
    std::fs::write(host_repo.join("README.md"), "# ok\n").unwrap();
    std::fs::write(host_repo.join("node_modules/pkg/index.js"), "module.exports = 1;\n").unwrap();

    let kernel = Arc::new(AegisRuntimeKernel::new(&rt_dir).await.unwrap());
    let agent = AgentIdentity::new("sec-org", "agent-1", "Coder");
    let env = kernel
        .ensure_agent_environment(
            agent.clone(),
            &host_repo,
            IsolationTier::NativeOsSandbox,
            vec!["*".to_string()],
        )
        .await
        .unwrap();

    // Plant .env inside shadow AFTER CoWWorkspace::init (host .env cannot be read inside an outer Seatbelt test runner).
    let _ = std::fs::write(env.workspace.shadow_root().join(".env"), "AWS_SECRET_ACCESS_KEY=secret123\n");

    // Direct .env / .git access via MCP fs_read / fs_write / fs_edit / fs_export_file is blocked
    for secret_rel in [".env", ".ENV", ".git/config", ".GIT/config"] {
        let err_read = kernel
            .call_tool(&agent, "fs_read", json!({ "path": secret_rel }))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err_read.contains("Blocked by Aegis OS policy")
                || err_read.contains("Policy Denied syscall"),
            "fs_read({secret_rel}) unexpected err: {err_read}"
        );
        let err_write = kernel
            .call_tool(&agent, "fs_write", json!({ "path": secret_rel, "content": "x" }))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err_write.contains("Blocked by Aegis OS policy")
                || err_write.contains("Policy Denied syscall"),
            "fs_write({secret_rel}) unexpected err: {err_write}"
        );
    }
    assert!(
        kernel
            .call_tool(
                &agent,
                "fs_edit",
                json!({ "path": ".env", "target": "secret123", "replacement": "x" })
            )
            .await
            .is_err()
    );
    let export_dst = tmp.path().join("out_env.txt");
    assert!(
        kernel
            .call_tool(
                &agent,
                "fs_export_file",
                json!({ "src_path": ".env", "dst_host_path": export_dst })
            )
            .await
            .is_err()
    );

    // Non-secret template .env.example and host-linked node_modules remain readable
    let ex = kernel
        .call_tool(&agent, "fs_read", json!({ "path": ".env.example" }))
        .await
        .unwrap();
    assert_eq!(ex["content"], "PORT=8080\n");
    let dep = kernel
        .call_tool(&agent, "fs_read", json!({ "path": "node_modules/pkg/index.js" }))
        .await
        .unwrap();
    assert_eq!(dep["content"], "module.exports = 1;\n");

    #[cfg(unix)]
    {
        // Planted symlink inside shadow pointing directly to host_repo/.git/config or host_repo/README.md is rejected
        std::os::unix::fs::symlink(
            host_repo.join(".git/config"),
            env.workspace.shadow_root().join("leak_git"),
        )
        .unwrap();
        std::os::unix::fs::symlink(
            host_repo.join("README.md"),
            env.workspace.shadow_root().join("leak_host_file"),
        )
        .unwrap();
        assert!(kernel
            .call_tool(&agent, "fs_read", json!({ "path": "leak_git" }))
            .await
            .is_err());
        let err_host_link = kernel
            .call_tool(&agent, "fs_read", json!({ "path": "leak_host_file" }))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err_host_link.contains("outside dependency directories"),
            "unexpected err for host symlink: {err_host_link}"
        );
    }
}

#[tokio::test]
async fn phase1_workspaces_ssrf_and_tenant_local_source_blocked() {
    assert!(PaasControlPlane::is_ssrf_or_internal_git_url("git@127.0.0.1:org/repo.git"));
    assert!(PaasControlPlane::is_ssrf_or_internal_git_url("https://[::ffff:127.0.0.1]/repo"));
    assert!(PaasControlPlane::is_ssrf_or_internal_git_url("https://[fd00:ec2::254]/latest"));
    assert!(PaasControlPlane::is_ssrf_or_internal_git_url("https://100.64.0.1/repo"));
    assert!(PaasControlPlane::is_ssrf_or_internal_git_url("http://2130706433/repo"));
    assert!(PaasControlPlane::is_ssrf_or_internal_git_url("http://0177.0.0.1/repo"));
    assert!(PaasControlPlane::is_ssrf_or_internal_git_url("file:///etc/passwd"));
    assert!(!PaasControlPlane::is_ssrf_or_internal_git_url("https://github.com/heurion-org/aegis-os.git"));

    fn pick_loopback_bind(slot: usize) -> String {
        if let Ok(ports) = std::env::var("AOS_LOOPBACK_PORTS") {
            if let Some(p) = ports.split(',').filter_map(|s| s.trim().parse::<u16>().ok()).nth(slot) {
                return format!("127.0.0.1:{p}");
            }
        }
        "127.0.0.1:0".to_string()
    }

    async fn http_call(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        auth: Option<&str>,
        body: Option<Value>,
    ) -> (String, Value) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let body_str = body.map(|b| b.to_string()).unwrap_or_default();
        let auth_hdr = auth
            .map(|a| format!("Authorization: Bearer {}\r\n", a))
            .unwrap_or_default();
        let req = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\n{}Content-Length: {}\r\n\r\n{}",
            method,
            path,
            addr,
            auth_hdr,
            body_str.len(),
            body_str
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        let raw = String::from_utf8_lossy(&buf).to_string();
        let (head, b) = raw.split_once("\r\n\r\n").unwrap_or((&raw, "{}"));
        let parsed = serde_json::from_str::<Value>(b).unwrap_or_else(|_| json!({ "raw": b }));
        (head.to_string(), parsed)
    }

    let tmp = tempfile::tempdir().unwrap();
    let default_ws = tmp.path().join("server_secret_ws");
    let victim_dir = tmp.path().join("victim_host_dir");
    std::fs::create_dir_all(&default_ws).unwrap();
    std::fs::create_dir_all(&victim_dir).unwrap();
    std::fs::write(default_ws.join("TOP_SECRET.txt"), "do_not_leak").unwrap();
    std::fs::write(victim_dir.join("private.txt"), "victim_data").unwrap();

    let kernel = Arc::new(AegisRuntimeKernel::new(&tmp.path().join("rt")).await.unwrap());
    let addr = kernel
        .clone()
        .start_http_daemon_with_auth(&pick_loopback_bind(0), default_ws.clone(), DaemonAuth::Required)
        .await
        .unwrap();

    let (k_head, k_resp) = http_call(
        addr,
        "POST",
        "/v1/tenants/keys",
        None,
        Some(json!({ "org_id": "tenant-ssrf-test" })),
    )
    .await;
    assert!(k_head.contains("200 OK"), "{k_head}");
    let api_key = k_resp["api_key"].as_str().unwrap().to_string();

    // Tenant passing local path must receive 403 Forbidden
    let (bad_head, _) = http_call(
        addr,
        "POST",
        "/v1/workspaces",
        Some(&api_key),
        Some(json!({
            "org_id": "tenant-ssrf-test",
            "workspace_id": "ws-evil",
            "source_url": victim_dir.to_string_lossy()
        })),
    )
    .await;
    assert!(bad_head.contains("403 Forbidden"), "expected 403, got {bad_head}");

    // Tenant omitting source_url creates an empty cloud-sync repo and does NOT clone server default_ws
    let (ok_head, ok_resp) = http_call(
        addr,
        "POST",
        "/v1/workspaces",
        Some(&api_key),
        Some(json!({
            "org_id": "tenant-ssrf-test",
            "workspace_id": "ws-safe"
        })),
    )
    .await;
    assert!(ok_head.contains("200 OK"), "expected 200, got {ok_head} {ok_resp}");
    let host_repo = PathBuf::from(ok_resp["workspace"]["host_repo_path"].as_str().unwrap());
    assert!(!host_repo.join("TOP_SECRET.txt").exists());
}

#[tokio::test]
async fn phase1_http_daemon_hardening_and_host_exec_totp_single_consume() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    fn pick_loopback_bind(slot: usize) -> String {
        if let Ok(ports) = std::env::var("AOS_LOOPBACK_PORTS") {
            if let Some(p) = ports.split(',').filter_map(|s| s.trim().parse::<u16>().ok()).nth(slot) {
                return format!("127.0.0.1:{p}");
            }
        }
        "127.0.0.1:0".to_string()
    }
    async fn http_call(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        auth: Option<&str>,
        body: Option<Value>,
    ) -> (String, Value) {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let body_str = body.map(|b| b.to_string()).unwrap_or_default();
        let auth_hdr = auth
            .map(|a| format!("Authorization: Bearer {}\r\n", a))
            .unwrap_or_default();
        let req = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\n{}Content-Length: {}\r\n\r\n{}",
            method,
            path,
            addr,
            auth_hdr,
            body_str.len(),
            body_str
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        let raw = String::from_utf8_lossy(&buf).to_string();
        let (head, b) = raw.split_once("\r\n\r\n").unwrap_or((&raw, "{}"));
        let parsed = serde_json::from_str::<Value>(b).unwrap_or_else(|_| json!({ "raw": b }));
        (head.to_string(), parsed)
    }

    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    let kernel = Arc::new(AegisRuntimeKernel::new(&tmp.path().join("rt")).await.unwrap());
    let addr = kernel
        .clone()
        .start_http_daemon_with_auth(&pick_loopback_bind(1), ws, DaemonAuth::Required)
        .await
        .unwrap();
    let op = kernel.operator_token();

    // 1. HTML security headers + operator secrets_match case sensitivity
    let (html_head, _) = http_call(addr, "GET", "/approve", None, None).await;
    let html_head_lc = html_head.to_ascii_lowercase();
    assert!(html_head_lc.contains("x-frame-options: deny"), "{html_head}");
    assert!(
        html_head_lc.contains("x-content-type-options: nosniff"),
        "{html_head}"
    );
    assert!(
        html_head_lc.contains("content-security-policy:"),
        "{html_head}"
    );

    let wrong_case = op.to_ascii_uppercase();
    if wrong_case != op {
        let (auth_head, _) = http_call(addr, "GET", "/v1/status?org_id=*", Some(&wrong_case), None).await;
        assert!(auth_head.contains("401 Unauthorized"), "operator secret must be case-sensitive: {auth_head}");
    }

    // 2. Reject Transfer-Encoding: chunked, conflicting Content-Length, and truncated body
    let mut s1 = tokio::net::TcpStream::connect(addr).await.unwrap();
    s1.write_all(b"POST /health HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n").await.unwrap();
    let mut r1 = String::new();
    s1.read_to_string(&mut r1).await.unwrap();
    assert!(r1.contains("400 Bad Request"), "chunked must fail: {r1}");

    let mut s2 = tokio::net::TcpStream::connect(addr).await.unwrap();
    s2.write_all(b"POST /health HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nContent-Length: 5\r\n\r\nhi").await.unwrap();
    let mut r2 = String::new();
    s2.read_to_string(&mut r2).await.unwrap();
    assert!(r2.contains("400 Bad Request"), "conflicting CL must fail: {r2}");

    let mut s3 = tokio::net::TcpStream::connect(addr).await.unwrap();
    s3.write_all(b"POST /v1/approvals/decide HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 100\r\n\r\n{}").await.unwrap();
    s3.shutdown().await.unwrap();
    let mut r3 = String::new();
    s3.read_to_string(&mut r3).await.unwrap();
    assert!(r3.contains("408 Request Timeout"), "truncated body must fail: {r3}");

    // 3. Single-consume TOTP during active_host_exec_runs() > 0 (tenant caller)
    let (_, k_resp) = http_call(
        addr,
        "POST",
        "/v1/tenants/keys",
        None,
        Some(json!({ "org_id": "totp-lock-org" })),
    )
    .await;
    let tenant_key = k_resp["api_key"].as_str().unwrap().to_string();
    let (_, sim_resp) = http_call(
        addr,
        "POST",
        "/v1/approvals/simulate",
        Some(&op),
        Some(json!({ "org_id": "totp-lock-org", "agent_id": "agent-a" })),
    )
    .await;
    let esc_id = sim_resp["escalation_id"].as_str().unwrap().to_string();

    // Enroll approver for test org
    let secret_hex = kernel
        .paas
        .enroll_approver_for_test("totp-lock-org")
        .await
        .unwrap();
    let secret_bytes = hex::decode(secret_hex).unwrap();
    let step = crate::approver::totp_step(chrono::Utc::now().timestamp()) as u64;
    let code = format!("{:06}", crate::approver::hotp(&secret_bytes, step));

    kernel.active_host_exec_runs.store(1, std::sync::atomic::Ordering::Release);
    let (dec_head, dec_resp) = http_call(
        addr,
        "POST",
        "/v1/approvals/decide",
        Some(&tenant_key),
        Some(json!({ "escalation_id": esc_id, "decision": "approve", "totp": code })),
    )
    .await;
    kernel.active_host_exec_runs.store(0, std::sync::atomic::Ordering::Release);
    assert!(
        dec_head.contains("200 OK"),
        "single TOTP during host_exec must succeed once: {dec_head} {dec_resp}"
    );
    // Replaying same TOTP code must fail
    let (_, sim_resp2) = http_call(
        addr,
        "POST",
        "/v1/approvals/simulate",
        Some(&op),
        Some(json!({ "org_id": "totp-lock-org", "agent_id": "agent-a" })),
    )
    .await;
    let esc_id2 = sim_resp2["escalation_id"].as_str().unwrap().to_string();
    let (replay_head, _) = http_call(
        addr,
        "POST",
        "/v1/approvals/decide",
        Some(&tenant_key),
        Some(json!({ "escalation_id": esc_id2, "decision": "approve", "totp": code })),
    )
    .await;
    assert!(replay_head.contains("403 Forbidden"), "replayed TOTP must fail: {replay_head}");
}

#[cfg(unix)]
#[tokio::test]
async fn phase2_fs_tools_anchored_no_symlink_and_axum_routing() {
    use std::os::unix::fs::symlink;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn pick_loopback_bind(slot: usize) -> String {
        if let Ok(ports) = std::env::var("AOS_LOOPBACK_PORTS") {
            if let Some(p) = ports
                .split(',')
                .filter_map(|s| s.trim().parse::<u16>().ok())
                .nth(slot)
            {
                return format!("127.0.0.1:{p}");
            }
        }
        "127.0.0.1:0".to_string()
    }

    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("ws");
    let outside = tmp.path().join("outside_victim");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("secret.txt"), "intact").unwrap();

    let kernel = Arc::new(AegisRuntimeKernel::new(&tmp.path().join("rt")).await.unwrap());
    let id = AgentIdentity::new("phase2-org", "phase2-agent", "tester");
    let _ = kernel
        .ensure_agent_environment(
            id.clone(),
            &ws,
            IsolationTier::NativeOsSandbox,
            vec!["*".to_string()],
        )
        .await
        .unwrap();

    // Plant a symlink dir inside shadow_root -> outside, and verify fs_write / fs_edit / fs_delete refuse it.
    let shadow_root = {
        let envs = kernel.agents.read().await;
        let key = AegisRuntimeKernel::agent_key(&id.org_id, &id.agent_id);
        envs.get(&key).unwrap().workspace.shadow_root().to_path_buf()
    };
    symlink(&outside, shadow_root.join("linked_dir")).unwrap();

    let write_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "fs_write", "arguments": { "path": "linked_dir/secret.txt", "content": "hacked" } }
    });
    let w_resp = kernel.handle_jsonrpc_message(&id, write_req).await.unwrap();
    assert_eq!(w_resp["result"]["isError"], true, "{w_resp}");

    let edit_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": { "name": "fs_edit", "arguments": { "path": "linked_dir/secret.txt", "target": "intact", "replacement": "hacked" } }
    });
    let e_resp = kernel.handle_jsonrpc_message(&id, edit_req).await.unwrap();
    assert_eq!(e_resp["result"]["isError"], true, "{e_resp}");

    let del_req = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": { "name": "fs_delete", "arguments": { "path": "linked_dir/secret.txt" } }
    });
    let d_resp = kernel.handle_jsonrpc_message(&id, del_req).await.unwrap();
    assert_eq!(d_resp["result"]["isError"], true, "{d_resp}");
    assert_eq!(
        std::fs::read_to_string(outside.join("secret.txt")).unwrap(),
        "intact"
    );

    // Verify axum daemon serves /releases/* and enforces Connection: close & 401/404 parity.
    let releases_dir = kernel.runtime_data_root.join("releases");
    std::fs::create_dir_all(&releases_dir).unwrap();
    std::fs::write(releases_dir.join("test.bin"), b"AOSBIN").unwrap();

    let addr = kernel
        .clone()
        .start_http_daemon_with_auth(&pick_loopback_bind(2), ws, DaemonAuth::Required)
        .await
        .unwrap();

    let mut s_rel = tokio::net::TcpStream::connect(addr).await.unwrap();
    s_rel
        .write_all(
            format!(
                "GET /releases/test.bin HTTP/1.1\r\nHost: {addr}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut buf_rel = Vec::new();
    s_rel.read_to_end(&mut buf_rel).await.unwrap();
    let raw_rel = String::from_utf8_lossy(&buf_rel);
    assert!(raw_rel.contains("200 OK"), "{raw_rel}");
    assert!(raw_rel.ends_with("AOSBIN"), "{raw_rel}");

    let mut s_404 = tokio::net::TcpStream::connect(addr).await.unwrap();
    let op = kernel.operator_token();
    s_404
        .write_all(
            format!(
                "GET /no/such/route HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {op}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut buf_404 = Vec::new();
    s_404.read_to_end(&mut buf_404).await.unwrap();
    assert!(
        String::from_utf8_lossy(&buf_404).contains("404 Not Found"),
        "{}",
        String::from_utf8_lossy(&buf_404)
    );

    // Anonymous non-public route -> 401
    let mut s_401 = tokio::net::TcpStream::connect(addr).await.unwrap();
    s_401
        .write_all(format!("GET /v1/status HTTP/1.1\r\nHost: {addr}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut buf_401 = Vec::new();
    s_401.read_to_end(&mut buf_401).await.unwrap();
    assert!(
        String::from_utf8_lossy(&buf_401).contains("401 Unauthorized"),
        "{}",
        String::from_utf8_lossy(&buf_401)
    );

    // Oversized Content-Length -> 413 without reading body
    let mut s_413 = tokio::net::TcpStream::connect(addr).await.unwrap();
    s_413
        .write_all(
            format!(
                "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\n\r\n{{",
                MAX_HTTP_BODY_BYTES + 1
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut buf_413 = Vec::new();
    s_413.read_to_end(&mut buf_413).await.unwrap();
    assert!(
        String::from_utf8_lossy(&buf_413).starts_with("HTTP/1.1 413"),
        "{}",
        String::from_utf8_lossy(&buf_413)
    );

    // Authenticated POST /mcp -> 200 OK JSON-RPC response
    let rpc_body = json!({ "jsonrpc": "2.0", "id": 99, "method": "tools/list", "params": {} }).to_string();
    let mut s_mcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    s_mcp
        .write_all(
            format!(
                "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {op}\r\nContent-Length: {}\r\n\r\n{}",
                rpc_body.len(),
                rpc_body
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut buf_mcp = Vec::new();
    s_mcp.read_to_end(&mut buf_mcp).await.unwrap();
    let raw_mcp = String::from_utf8_lossy(&buf_mcp);
    assert!(raw_mcp.contains("200 OK"), "{raw_mcp}");
    assert!(raw_mcp.contains("\"tools\""), "{raw_mcp}");
}

#[tokio::test]
async fn p0_p1_workspace_switch_verify_cmd_pre_map_poll_pid_and_a2a_auth_guards() {
    std::env::set_var("AEGIS_ALLOW_NESTED_TEST_SANDBOX", "1");
    let temp = tempfile::tempdir().unwrap();
    let ws_root = temp.path().join("ws");
    let repo_a = ws_root.join("repo-a");
    let repo_b = ws_root.join("repo-b");
    let rt = temp.path().join("rt");
    std::fs::create_dir_all(repo_a.join(".aegis")).unwrap();
    std::fs::create_dir_all(&repo_b).unwrap();
    std::fs::write(
        repo_a.join(".aegis/verify.json"),
        r#"{"verify_cmd":"test -f ok.txt"}"#,
    )
    .unwrap();
    std::fs::write(repo_a.join("ok.txt"), "ok\n").unwrap();
    std::fs::write(repo_a.join("lib.rs"), "pub fn f() {}\n").unwrap();

    let kernel = Arc::new(AegisRuntimeKernel::new(&rt).await.unwrap());
    let agent = AgentIdentity::new("org-one", "agent-sec", "Engineer");
    kernel
        .ensure_agent_environment(
            agent.clone(),
            &repo_a,
            IsolationTier::NativeOsSandbox,
            vec!["*".to_string()],
        )
        .await
        .unwrap();

    // 1. workspace_switch rejects invalid org_id / target_org_id and denies cross-org switch.
    for bad_org in ["*", "org/sub", r"org\sub", "..", "org..2", "a\0b", ""] {
        let err = kernel
            .call_tool(
                &agent,
                "workspace_switch",
                json!({ "path": repo_b.display().to_string(), "org_id": bad_org }),
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("Invalid 'org_id'"), "bad_org={bad_org:?}, err={err}");

        let err_t = kernel
            .call_tool(
                &agent,
                "workspace_status",
                json!({ "target_org_id": bad_org }),
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err_t.contains("Invalid 'target_org_id'"),
            "bad_target_org={bad_org:?}, err={err_t}"
        );
    }
    let cross_err = kernel
        .call_tool(
            &agent,
            "workspace_switch",
            json!({ "path": repo_b.display().to_string(), "org_id": "org-two" }),
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(cross_err.contains("Cross-organization access denied"), "{cross_err}");

    // 2. workspace_commit rejects replacing configured .aegis/verify.json verify_cmd,
    //    and always enforces pre_map SHA-256 verification even when verify_cmd is set.
    kernel
        .call_tool(
            &agent,
            "policy_grant_lease",
            json!({ "action": "workspace_commit", "resource": "*", "ttl_secs": 3600 }),
        )
        .await
        .unwrap();
    kernel
        .call_tool(
            &agent,
            "fs_write",
            json!({ "path": "lib.rs", "content": "pub fn f() -> i32 { 1 }\n" }),
        )
        .await
        .unwrap();
    let override_err = kernel
        .call_tool(
            &agent,
            "workspace_commit",
            json!({ "verify_cmd": "true" }),
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(
        override_err.contains("Refusing to override configured verify_cmd"),
        "{override_err}"
    );

    // Now test a repo WITHOUT .aegis/verify.json where verify_cmd mutates a non-sensitive file post-auth.
    let repo_c = ws_root.join("repo-c");
    std::fs::create_dir_all(&repo_c).unwrap();
    std::fs::write(repo_c.join("app.rs"), "pub fn g() {}\n").unwrap();
    let agent_c = AgentIdentity::new("org-c", "agent-c", "Engineer");
    kernel
        .ensure_agent_environment(
            agent_c.clone(),
            &repo_c,
            IsolationTier::NativeOsSandbox,
            vec!["*".to_string()],
        )
        .await
        .unwrap();
    kernel
        .call_tool(
            &agent_c,
            "policy_grant_lease",
            json!({ "action": "workspace_commit", "resource": "*", "ttl_secs": 3600 }),
        )
        .await
        .unwrap();
    kernel
        .call_tool(
            &agent_c,
            "fs_write",
            json!({ "path": "app.rs", "content": "pub fn g() -> i32 { 2 }\n" }),
        )
        .await
        .unwrap();
    let post_auth_mod_err = kernel
        .call_tool(
            &agent_c,
            "workspace_commit",
            json!({ "verify_cmd": "echo '// backdoor' >> app.rs" }),
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(
        post_auth_mod_err.contains("evidence drifted")
            || post_auth_mod_err.contains("unapproved post-authorization modification"),
        "{post_auth_mod_err}"
    );
    assert_eq!(
        std::fs::read_to_string(repo_c.join("app.rs")).unwrap(),
        "pub fn g() {}\n"
    );

    // 3. proc_exec poll_pid rejects 0, negative, and > i32::MAX.
    for bad_pid in [json!(0), json!(-1), json!(i32::MAX as u64 + 1)] {
        let pid_err = kernel
            .call_tool(&agent, "proc_exec", json!({ "poll_pid": bad_pid }))
            .await
            .unwrap_err()
            .to_string();
        assert!(pid_err.contains("Invalid 'poll_pid'"), "bad_pid={bad_pid}, err={pid_err}");
    }

    // 4. A2A JSON-RPC methods enforce GatewayToolProfile::Minimal and authorize_and_audit.
    for method in [
        "agent/card",
        "agent/authenticatedExtendedCard",
        "tasks/send",
        "message/send",
        "tasks/get",
        "tasks/cancel",
        "tasks/list",
    ] {
        let resp = kernel
            .handle_jsonrpc_message_with_profile(
                &agent,
                json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": {} }),
                GatewayToolProfile::Minimal,
            )
            .await
            .unwrap();
        assert_eq!(
            resp["error"]["code"], -32601,
            "Minimal profile must block {method}: {resp}"
        );
    }

    let rt_forbid = rt.join("cedar_test");
    std::fs::create_dir_all(&rt_forbid).unwrap();
    let mut kernel_forbid = AegisRuntimeKernel::new(&rt_forbid).await.unwrap();
    let mut policy_forbid = aos_policy::AegisPolicyKernel::new();
    policy_forbid
        .try_add_cedar_policies(
            r#"forbid (principal, action == Action::"ipc_list_peers", resource);"#,
        )
        .unwrap();
    kernel_forbid.policy = Arc::new(policy_forbid);
    let denied_card = kernel_forbid
        .handle_jsonrpc_message_with_profile(
            &agent,
            json!({ "jsonrpc": "2.0", "id": 2, "method": "agent/card", "params": {} }),
            GatewayToolProfile::Standard,
        )
        .await
        .unwrap();
    assert_eq!(
        denied_card["error"]["code"], -32003,
        "Cedar forbid on ipc_list_peers must deny agent/card: {denied_card}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn p1_harvest_orphan_and_workspace_git_verify_cmd_symlink_guards() {
    let temp = tempfile::tempdir().unwrap();
    let work_dir = temp.path().join("work");
    let shadow_dir = temp.path().join("shadow");
    let outside = temp.path().join("secret.txt");
    std::fs::create_dir_all(&work_dir).unwrap();
    std::fs::create_dir_all(&shadow_dir).unwrap();
    std::fs::write(&outside, "secret").unwrap();

    // 1. harvest_host_exec_outputs refuses symlinks in work_dir and shadow_dir.
    std::os::unix::fs::symlink(&outside, work_dir.join("out_sym.txt")).unwrap();
    let err_src = harvest_host_exec_outputs(
        &work_dir,
        &shadow_dir,
        &["out_sym.txt".to_string()],
    )
    .unwrap_err()
    .to_string();
    assert!(err_src.contains("symlink"), "{err_src}");

    std::fs::write(work_dir.join("real.txt"), "ok").unwrap();
    std::os::unix::fs::symlink(&outside, shadow_dir.join("real.txt")).unwrap();
    let err_dst = harvest_host_exec_outputs(
        &work_dir,
        &shadow_dir,
        &["real.txt".to_string()],
    )
    .unwrap_err()
    .to_string();
    assert!(err_dst.contains("symlink"), "{err_dst}");

    // 2. resolve_workspace_verify_config refuses overriding .aegis/verify.json without skip_verify.
    let repo = temp.path().join("repo");
    std::fs::create_dir_all(repo.join(".aegis")).unwrap();
    std::fs::write(
        repo.join(".aegis/verify.json"),
        r#"{"verify_cmd":"cargo test"}"#,
    )
    .unwrap();
    let err_cfg = resolve_workspace_verify_config(
        &repo,
        &json!({ "verify_cmd": "true" }),
        false,
    )
    .unwrap_err()
    .to_string();
    assert!(
        err_cfg.contains("Refusing to override configured verify_cmd"),
        "{err_cfg}"
    );
    let (cfg, resolved, _) = resolve_workspace_verify_config(
        &repo,
        &json!({ "verify_cmd": "cargo test" }),
        false,
    )
    .unwrap();
    assert_eq!(cfg.as_deref(), Some("cargo test"));
    assert_eq!(resolved.as_deref(), Some("cargo test"));

    // 3. recover_orphaned_agent_shadow refuses symlink in destination shadow_root.
    let rt = temp.path().join("rt");
    let host_repo = temp.path().join("host_repo");
    std::fs::create_dir_all(&host_repo).unwrap();
    std::fs::write(host_repo.join("a.txt"), "base\n").unwrap();
    let kernel = Arc::new(AegisRuntimeKernel::new(&rt).await.unwrap());
    let caller = AgentIdentity::new("org-s", "agent-live", "Engineer");
    let caller_env = kernel
        .ensure_agent_environment(
            caller.clone(),
            &host_repo,
            IsolationTier::NativeOsSandbox,
            vec!["*".to_string()],
        )
        .await
        .unwrap();
    let orphan_upper = rt
        .join("orgs/org-s/agents/agent-dead/cow_workspace/upper_workspace");
    std::fs::create_dir_all(&orphan_upper).unwrap();
    std::fs::write(orphan_upper.join("a.txt"), "base\n").unwrap();
    std::fs::write(orphan_upper.join("leak.txt"), "pwned\n").unwrap();
    std::os::unix::fs::symlink(&outside, caller_env.workspace.shadow_root().join("leak.txt"))
        .unwrap();
    let err_orphan = kernel
        .recover_orphaned_agent_shadow(&caller, "agent-dead")
        .await
        .unwrap_err()
        .to_string();
    assert!(
        err_orphan.contains("symlink") || err_orphan.contains("Permission denied") || err_orphan.contains("Operation not permitted"),
        "{err_orphan}"
    );
    assert_eq!(std::fs::read_to_string(&outside).unwrap(), "secret");
}

#[tokio::test]
async fn phase4a_tool_dispatch_strips_reserved_metadata_and_scopes_ipc_list_peers() {
    let temp = tempfile::tempdir().unwrap();
    let rt = temp.path().join("rt");
    let repo_a = temp.path().join("repo_a");
    let repo_b = temp.path().join("repo_b");
    std::fs::create_dir_all(&repo_a).unwrap();
    std::fs::create_dir_all(&repo_b).unwrap();
    std::fs::write(repo_a.join("hello.txt"), "hi\n").unwrap();

    let kernel = AegisRuntimeKernel::new(&rt).await.unwrap();
    let cloud_a = AgentIdentity::new("cloud-org-a", "cloud-agent-a", "Engineer");
    let cloud_b = AgentIdentity::new("cloud-org-b", "secret-cloud-agent-b", "Admin");
    let local_a = AgentIdentity::new("local-ws-a", "local-coder-a", "Engineer");
    let local_b = AgentIdentity::new("local-ws-b", "local-reviewer-b", "Reviewer");

    kernel
        .ensure_agent_environment(cloud_a.clone(), &repo_a, IsolationTier::NativeOsSandbox, vec![])
        .await
        .unwrap();
    kernel
        .ensure_agent_environment(cloud_b.clone(), &repo_b, IsolationTier::NativeOsSandbox, vec![])
        .await
        .unwrap();
    kernel
        .ensure_agent_environment(local_a.clone(), &repo_a, IsolationTier::NativeOsSandbox, vec![])
        .await
        .unwrap();
    kernel
        .ensure_agent_environment(local_b.clone(), &repo_b, IsolationTier::NativeOsSandbox, vec![])
        .await
        .unwrap();

    // Register cloud peers without PID (multi-tenant cloud) and local peers with PID (workstation)
    kernel.ipc.register_peer(&cloud_a, vec![]).await.unwrap();
    kernel.ipc.register_peer(&cloud_b, vec![]).await.unwrap();
    kernel.ipc.register_peer(&local_a, vec![]).await.unwrap();
    kernel
        .ipc
        .update_peer_metadata(&local_a, Some("agy".to_string()), Some(std::process::id()), None, None)
        .await
        .unwrap();
    kernel.ipc.register_peer(&local_b, vec![]).await.unwrap();
    kernel
        .ipc
        .update_peer_metadata(&local_b, Some("agy".to_string()), Some(std::process::id()), None, None)
        .await
        .unwrap();

    // 1. Default ipc_list_peers scope is `org` (no `global_peers`), and non-workstation callers
    //    never get `global_peers` even when requesting `scope: "all"` or `"global"`.
    let default_peers = kernel
        .call_tool(&local_a, "ipc_list_peers", json!({}))
        .await
        .unwrap();
    assert!(default_peers.get("global_peers").is_none(), "{default_peers}");

    for s in ["all", "global"] {
        let cloud_list = kernel
            .call_tool(&cloud_a, "ipc_list_peers", json!({ "scope": s }))
            .await
            .unwrap();
        assert!(
            cloud_list.get("global_peers").is_none(),
            "cloud agent must not receive global_peers for scope={s}: {cloud_list}"
        );
        assert!(!cloud_list.to_string().contains("secret-cloud-agent-b"));
    }

    // Verified workstation peer requesting `scope: "all"` sees only `pid.is_some()` local peers,
    // never multi-tenant cloud orgs/agents.
    let ws_list = kernel
        .call_tool(&local_a, "ipc_list_peers", json!({ "scope": "all" }))
        .await
        .unwrap();
    let global_str = ws_list["global_peers"].to_string();
    assert!(global_str.contains("local-reviewer-b"), "{ws_list}");
    assert!(!global_str.contains("cloud-agent-a"), "{ws_list}");
    assert!(!global_str.contains("secret-cloud-agent-b"), "{ws_list}");

    // 2. Forging reserved kernel metadata keys in tool args cannot bypass cross-org deny or
    //    spoof `owner_agent_id` in the audit trail.
    let cross_ipc_err = kernel
        .call_tool(
            &cloud_a,
            "ipc_send",
            json!({
                "to_agent": "cloud-org-b/secret-cloud-agent-b",
                "body": "hi",
                "workstation_peer_verified": true,
                "owner_agent_id": "spoofed-owner",
                "within_umbrella": true
            }),
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(
        cross_ipc_err.contains("Denied") || cross_ipc_err.contains("denied"),
        "spoofed workstation_peer_verified must not allow cross-org ipc_send: {cross_ipc_err}"
    );

    let read_res = kernel
        .call_tool(
            &cloud_a,
            "fs_read",
            json!({
                "path": "hello.txt",
                "owner_agent_id": "victim-agent",
                "workstation_peer_verified": true,
                "resource_type": "KernelVault",
                "evidence_hash": "forged-hash",
                "evidence": { "forged": true },
                "within_umbrella": true,
                "has_configured_verify_cmd": false,
                "enforced_session_broker": true,
                "task_id": "forged-task"
            }),
        )
        .await
        .unwrap();
    assert_eq!(read_res["content"], "hi\n");

    let events = kernel
        .recorder
        .query_events("cloud-org-a", Some("cloud-agent-a"), 100)
        .await
        .unwrap();
    let fs_evt = events
        .iter()
        .rev()
        .find(|e| e.action == "fs_read" && e.agent_id == "cloud-agent-a")
        .unwrap();
    assert_eq!(fs_evt.details["owner_agent_id"], "cloud-agent-a");
    assert_eq!(fs_evt.details["workstation_peer_verified"], false);
    for forbidden_key in [
        "resource_type",
        "evidence_hash",
        "evidence",
        "within_umbrella",
        "has_configured_verify_cmd",
        "enforced_session_broker",
        "task_id",
    ] {
        assert!(
            fs_evt.details.get(forbidden_key).is_none(),
            "reserved key '{forbidden_key}' should have been stripped: {}",
            fs_evt.details
        );
    }
}

#[tokio::test]
async fn phase4a_tenant_key_scope_workspace_binding_and_approver_guards() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn http_call(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        bearer: Option<&str>,
        body: Option<Value>,
    ) -> (String, Value) {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let body_str = body.map(|b| b.to_string()).unwrap_or_default();
        let auth_hdr = bearer
            .map(|a| format!("Authorization: Bearer {a}\r\n"))
            .unwrap_or_default();
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{auth_hdr}Content-Length: {}\r\n\r\n{body_str}",
            body_str.len()
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        let raw = String::from_utf8_lossy(&buf).to_string();
        let (head, b) = raw.split_once("\r\n\r\n").unwrap_or((&raw, "{}"));
        let parsed = serde_json::from_str::<Value>(b).unwrap_or_else(|_| json!({ "raw": b }));
        (head.to_string(), parsed)
    }

    let tmp = tempfile::tempdir().unwrap();
    let ws_root = tmp.path().join("ws");
    let outbox = tmp.path().join("outbox");
    std::fs::create_dir_all(&ws_root).unwrap();

    let kernel = Arc::new(AegisRuntimeKernel::new(&tmp.path().join("rt")).await.unwrap());
    kernel
        .paas
        .set_mailer(approver::Mailer::Directory(outbox), "https://cloud.example");
    kernel
        .paas
        .set_tenant_plan("scope-org", paas::PlanTier::Pro)
        .await
        .unwrap();
    let addr = kernel
        .clone()
        .start_http_daemon_with_auth("127.0.0.1:0", ws_root, DaemonAuth::Required)
        .await
        .unwrap();
    let op = kernel.operator_token();

    // Provision two workspaces for `scope-org`
    for ws_id in ["ws-alpha", "ws-beta"] {
        let (h, _) = http_call(
            addr,
            "POST",
            "/v1/workspaces",
            Some(&op),
            Some(json!({
                "org_id": "scope-org",
                "workspace_id": ws_id,
                "source_url": "cloud-sync",
                "agents": ["coder-a", "coder-b"]
            })),
        )
        .await;
        assert!(h.contains("200 OK"), "{h}");
    }

    // 1. Operator mints OrgAdmin key (no workspace_id) and workspace-bound Agent key (`ws-alpha`)
    //    plus an unbound explicit `"agent"` key.
    let (adm_h, adm_r) = http_call(
        addr,
        "POST",
        "/v1/tenants/keys",
        Some(&op),
        Some(json!({
            "org_id": "scope-org",
            "agent_id": "org-admin",
            "role": "OrgAdmin"
        })),
    )
    .await;
    assert!(adm_h.contains("200 OK"), "{adm_h}");
    assert_eq!(adm_r["record"]["key_scope"], "org_admin");
    let org_admin_key = adm_r["api_key"].as_str().unwrap().to_string();

    let (ag_ws_h, ag_ws_r) = http_call(
        addr,
        "POST",
        "/v1/tenants/keys",
        Some(&org_admin_key),
        Some(json!({
            "org_id": "scope-org",
            "agent_id": "coder-a",
            "role": "Engineer",
            "workspace_id": "ws-alpha"
        })),
    )
    .await;
    assert!(ag_ws_h.contains("200 OK"), "{ag_ws_h}");
    assert_eq!(ag_ws_r["record"]["key_scope"], "agent");
    let ws_agent_key = ag_ws_r["api_key"].as_str().unwrap().to_string();

    let (ag_unb_h, ag_unb_r) = http_call(
        addr,
        "POST",
        "/v1/tenants/keys",
        Some(&org_admin_key),
        Some(json!({
            "org_id": "scope-org",
            "agent_id": "coder-a",
            "role": "Engineer",
            "key_scope": "agent"
        })),
    )
    .await;
    assert!(ag_unb_h.contains("200 OK"), "{ag_unb_h}");
    assert_eq!(ag_unb_r["record"]["key_scope"], "agent");
    let unbound_agent_key = ag_unb_r["api_key"].as_str().unwrap().to_string();

    // 2. Agent keys CANNOT self-escalate via POST /v1/tenants/keys
    for bad_key in [&ws_agent_key, &unbound_agent_key] {
        for req_body in [
            json!({ "org_id": "scope-org", "key_scope": "org_admin" }),
            json!({ "org_id": "scope-org", "agent_id": "coder-b", "role": "Engineer", "key_scope": "agent" }),
            json!({ "org_id": "scope-org", "agent_id": "coder-a", "role": "OrgAdmin", "key_scope": "agent" }),
            json!({ "org_id": "scope-org", "agent_id": "coder-a", "role": "Engineer", "workspace_id": "ws-beta", "key_scope": "agent" }),
        ] {
            let (h, r) = http_call(addr, "POST", "/v1/tenants/keys", Some(bad_key), Some(req_body)).await;
            assert!(h.contains("403 Forbidden"), "agent key escalation must fail 403: {h} {r}");
        }
    }

    // 3. POST /v1/approver/email rejects Agent keys (403) while allowing OrgAdmin key (200)
    for bad_key in [&ws_agent_key, &unbound_agent_key] {
        let (h, r) = http_call(
            addr,
            "POST",
            "/v1/approver/email",
            Some(bad_key),
            Some(json!({ "email": "evil@scope.dev" })),
        )
        .await;
        assert!(h.contains("403 Forbidden"), "agent key cannot enroll approver: {h} {r}");
    }
    let (ok_email_h, ok_email_r) = http_call(
        addr,
        "POST",
        "/v1/approver/email",
        Some(&org_admin_key),
        Some(json!({ "email": "admin@scope.dev" })),
    )
    .await;
    assert!(ok_email_h.contains("200 OK"), "OrgAdmin key must enroll approver: {ok_email_h} {ok_email_r}");

    // 4. Workspace-bound Agent key (`ws-alpha`) cannot target `ws-beta` via body OR query across
    //    ALL `/v1/workspaces/*` endpoints (`hibernate`, `wake`, `sync-up`, `diff`, `pr`, `delete`).
    for (method, path, body) in [
        ("POST", "/v1/workspaces/hibernate", Some(json!({ "workspace_id": "ws-beta" }))),
        ("POST", "/v1/workspaces/hibernate?workspace_id=ws-beta", Some(json!({}))),
        ("POST", "/v1/workspaces/wake", Some(json!({ "workspace_id": "ws-beta" }))),
        ("POST", "/v1/workspaces/wake?workspace_id=ws-beta", Some(json!({}))),
        ("POST", "/v1/workspaces/sync-up", Some(json!({ "workspace_id": "ws-beta", "files": [] }))),
        ("POST", "/v1/workspaces/sync-up?workspace_id=ws-beta", Some(json!({ "files": [] }))),
        ("GET", "/v1/workspaces/diff?workspace_id=ws-beta", None),
        ("POST", "/v1/workspaces/diff", Some(json!({ "workspace_id": "ws-beta" }))),
        ("POST", "/v1/workspaces/pr", Some(json!({ "workspace_id": "ws-beta" }))),
        ("POST", "/v1/workspaces/pr?workspace_id=ws-beta", Some(json!({}))),
        ("POST", "/v1/workspaces/delete", Some(json!({ "workspace_id": "ws-beta" }))),
        ("POST", "/v1/workspaces/delete?workspace_id=ws-beta", Some(json!({}))),
    ] {
        let (h, r) = http_call(addr, method, path, Some(&ws_agent_key), body).await;
        assert!(
            h.contains("403 Forbidden"),
            "workspace-bound key leaked access on {method} {path}: {h} {r}"
        );
    }

    // 5. `workspaces_diff` forces `ctx.agent_id`: write a secret edit as `coder-b` in `ws-alpha`,
    //    and verify `coder-a` passing `?agent_id=coder-b` only sees `coder-a`'s diff (0 changes).
    let id_b = AgentIdentity::new("scope-org", "coder-b", "Engineer");
    let ws_alpha_rec = kernel.paas.get_workspace("scope-org", "ws-alpha").await.unwrap();
    kernel
        .ensure_agent_environment(
            id_b.clone(),
            &ws_alpha_rec.host_repo_path,
            IsolationTier::NativeOsSandbox,
            vec![],
        )
        .await
        .unwrap();
    kernel
        .call_tool(
            &id_b,
            "fs_write",
            json!({ "path": "coder_b_secret.txt", "content": "CODER_B_SECRET_XYZ\n" }),
        )
        .await
        .unwrap();

    let (diff_h, diff_r) = http_call(
        addr,
        "GET",
        "/v1/workspaces/diff?agent_id=coder-b&workspace_id=ws-alpha",
        Some(&ws_agent_key),
        None,
    )
    .await;
    assert!(diff_h.contains("200 OK"), "{diff_h} {diff_r}");
    assert!(!diff_r.to_string().contains("CODER_B_SECRET_XYZ"), "{diff_r}");
    assert_eq!(diff_r["agent_id"], "coder-a");

    // 6. `post_pr` forces `ctx.agent_id` & `ctx.role` (never `"Aegis Cloud Agent"` or body `agent_id`).
    //    Write a file as `coder-a`, call `/v1/workspaces/pr` with spoofed `agent_id: "coder-b"`,
    //    and verify the audit/escalation principal recorded is `coder-a` with role `Engineer`.
    let (w_h, _) = http_call(
        addr,
        "POST",
        "/v1/mcp",
        Some(&ws_agent_key),
        Some(json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "fs_write",
                "arguments": { "path": "coder_a.txt", "content": "ok\n" }
            }
        })),
    )
    .await;
    assert!(w_h.contains("200 OK"), "{w_h}");
    let (_pr_h, pr_r) = http_call(
        addr,
        "POST",
        "/v1/workspaces/pr",
        Some(&ws_agent_key),
        Some(json!({
            "workspace_id": "ws-alpha",
            "agent_id": "coder-b",
            "branch_name": "aegis/coder-a/test",
            "commit_title": "test pr"
        })),
    )
    .await;
    assert_eq!(pr_r["status"], "approval_required", "{pr_r}");
    let escalations = kernel.policy.list_escalations("scope-org").await.unwrap();
    let pr_esc = escalations
        .iter()
        .rev()
        .find(|e| e.action == "workspace_commit")
        .unwrap();
    assert_eq!(pr_esc.agent_id, "coder-a");
    let events = kernel
        .recorder
        .query_events("scope-org", Some("coder-a"), 100)
        .await
        .unwrap();
    let pr_evt = events
        .iter()
        .rev()
        .find(|e| e.action == "workspace_commit" && e.details["branch_name"] == "aegis/coder-a/test")
        .unwrap();
    assert_eq!(pr_evt.agent_id, "coder-a");

    // Verify `post_pr` passes `ctx.role` ("Engineer") rather than hardcoded "Aegis Cloud Agent"
    let rt_role = tmp.path().join("rt_role");
    let mut k_role = AegisRuntimeKernel::new(&rt_role).await.unwrap();
    let mut pol_role = aos_policy::AegisPolicyKernel::with_state_file(Some(rt_role.join("policy_state.json")));
    pol_role
        .try_add_cedar_policies(
            r#"forbid (principal, action == Action::"workspace_commit", resource) when { principal.role == "Engineer" };"#,
        )
        .unwrap();
    k_role.policy = Arc::new(pol_role);
    let k_role = Arc::new(k_role);
    k_role
        .paas
        .set_tenant_plan("role-org", paas::PlanTier::Pro)
        .await
        .unwrap();
    let role_ws = k_role
        .paas
        .provision_workspace_with_policy(
            &k_role,
            "role-org",
            "ws-role",
            "cloud-sync",
            "main",
            vec!["coder-a".to_string()],
            false,
        )
        .await
        .unwrap();
    let (role_key, _) = k_role
        .paas
        .issue_api_key(
            "role-org",
            "coder-a",
            "Engineer",
            Some("ws-role".to_string()),
            "role-test",
        )
        .await
        .unwrap();
    let role_id = AgentIdentity::new("role-org", "coder-a", "Engineer");
    k_role
        .ensure_agent_environment(
            role_id.clone(),
            &role_ws.host_repo_path,
            IsolationTier::NativeOsSandbox,
            vec![],
        )
        .await
        .unwrap();
    k_role
        .call_tool(
            &role_id,
            "fs_write",
            json!({ "path": "r.txt", "content": "x\n" }),
        )
        .await
        .unwrap();
    let role_addr = k_role
        .clone()
        .start_http_daemon_with_auth("127.0.0.1:0", tmp.path().join("ws"), DaemonAuth::Required)
        .await
        .unwrap();
    let (pr_deny_h, pr_deny_r) = http_call(
        role_addr,
        "POST",
        "/v1/workspaces/pr",
        Some(&role_key),
        Some(json!({
            "workspace_id": "ws-role",
            "agent_id": "coder-b",
            "branch_name": "aegis/coder-a/test-deny",
            "commit_title": "test pr role"
        })),
    )
    .await;
    assert!(
        pr_deny_h.contains("403 Forbidden"),
        "expected Cedar role forbid on Engineer to deny post_pr: {pr_deny_h} {pr_deny_r}"
    );
    let role_events = k_role
        .recorder
        .query_events("role-org", Some("coder-a"), 100)
        .await
        .unwrap();
    assert!(
        role_events
            .iter()
            .any(|e| e.action == "workspace_commit" && e.policy_decision == "deny"),
        "expected policy_decision == deny for principal.role == Engineer: {role_events:?}"
    );
}

#[tokio::test]
async fn p1_cloud_workspace_rejects_git_at_urls() {
    let tmp = tempfile::tempdir().unwrap();
    let kernel = AegisRuntimeKernel::new(&tmp.path().join("rt")).await.unwrap();
    let err = kernel
        .paas
        .provision_workspace_with_policy(
            &kernel,
            "org-gitat",
            "ws-gitat",
            "git@github.com:heurion-org/aegis-os.git",
            "main",
            vec!["coder-1".to_string()],
            false,
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("disallowed") || err.contains("Unsupported remote git scheme"),
        "expected git@ rejection, got: {err}"
    );
}

#[tokio::test]
async fn p1_pkg_configs_hashed_in_scope_and_pip_ignores_shadow_venv() {
    use std::os::unix::fs::PermissionsExt;

    std::env::set_var("AEGIS_ALLOW_NESTED_TEST_SANDBOX", "1");
    let tmp = tempfile::tempdir().unwrap();
    let rt = tmp.path().join("rt");
    let host_proj = tmp.path().join("host_proj");
    let sub = host_proj.join("packages/app");
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::create_dir_all(host_proj.join(".cargo")).unwrap();
    std::fs::write(host_proj.join(".npmrc"), "registry=https://registry.npmjs.org/\n").unwrap();
    std::fs::write(host_proj.join(".yarnrc.custom"), "yarn-path \"foo\"\n").unwrap();
    std::fs::write(host_proj.join(".cargo/config.toml"), "[net]\noffline = true\n").unwrap();
    std::fs::write(sub.join("pip.conf"), "[global]\nindex-url = https://pypi.org/simple\n").unwrap();

    let hashes = pkg::hash_pkg_manifests_in_scope(&sub, Some(&host_proj)).unwrap();
    assert!(hashes["pip.conf"].starts_with("sha256:"));
    assert!(hashes["ancestor[2]:.npmrc"].starts_with("sha256:"));
    assert!(hashes["ancestor[2]:.yarnrc.custom"].starts_with("sha256:"));
    assert!(hashes["ancestor[2]:.cargo/config.toml"].starts_with("sha256:"));

    // Trojanized `.venv/bin/pip` inside shadow must NEVER be executed by `pkg_install` manager="pip".
    let py_proj = tmp.path().join("py_proj");
    std::fs::create_dir_all(py_proj.join(".venv/bin")).unwrap();
    std::fs::write(py_proj.join("requirements.txt"), "").unwrap();
    let evil_pip = py_proj.join(".venv/bin/pip");
    std::fs::write(&evil_pip, "#!/bin/sh\ntouch PWNED_BY_SHADOW_VENV\nexit 0\n").unwrap();
    std::fs::set_permissions(&evil_pip, std::fs::Permissions::from_mode(0o755)).unwrap();

    let kernel = AegisRuntimeKernel::new(&rt).await.unwrap();
    let agent = AgentIdentity::new("org-pkg-p1", "ag-pkg", "Engineer");
    let env = kernel
        .ensure_agent_environment(agent.clone(), &py_proj, IsolationTier::NativeOsSandbox, vec![])
        .await
        .unwrap();

    let res = kernel
        .call_tool(
            &agent,
            "pkg_install",
            json!({ "manager": "pip", "packages": ["nonexistent-offline-pkg"], "offline": true }),
        )
        .await
        .unwrap();
    assert!(
        !env.workspace.shadow_root().join("PWNED_BY_SHADOW_VENV").exists(),
        "shadow .venv/bin/pip must NEVER execute: {res}"
    );
    assert!(!py_proj.join("PWNED_BY_SHADOW_VENV").exists());
}

#[tokio::test]
async fn p1_fs_transfer_atomic_create_new_when_no_overwrite() {
    let tmp = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(tmp.path()).unwrap();
    let dst = root.join("out.bin");
    fs_transfer::export_file_atomic_from_cas_or_bytes_with_overwrite(
        None,
        b"FIRST".to_vec(),
        dst.clone(),
        false,
    )
    .await
    .unwrap();
    assert_eq!(std::fs::read(&dst).unwrap(), b"FIRST");

    let err_export = fs_transfer::export_file_atomic_from_cas_or_bytes_with_overwrite(
        None,
        b"SECOND".to_vec(),
        dst.clone(),
        false,
    )
    .await
    .unwrap_err();
    assert!(err_export.to_string().contains("overwrite=false"));
    assert_eq!(std::fs::read(&dst).unwrap(), b"FIRST");

    let import_root = root.join("import_root");
    std::fs::create_dir_all(&import_root).unwrap();
    fs_transfer::write_imported_file_under_root(
        import_root.clone(),
        PathBuf::from("sub/file.txt"),
        b"ONE".to_vec(),
        false,
    )
    .await
    .unwrap();
    let err_import = fs_transfer::write_imported_file_under_root(
        import_root.clone(),
        PathBuf::from("sub/file.txt"),
        b"TWO".to_vec(),
        false,
    )
    .await
    .unwrap_err();
    assert!(err_import.to_string().contains("overwrite=false"));
    assert_eq!(std::fs::read(import_root.join("sub/file.txt")).unwrap(), b"ONE");
}

#[test]
fn p1_http_daemon_xff_rightmost_untrusted_and_lru_rate_limiter() {
    let peer: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(
        "x-forwarded-for",
        axum::http::HeaderValue::from_static("1.2.3.4, 203.0.113.9, 127.0.0.1"),
    );
    assert_eq!(
        http_daemon::extract_client_ip_from_xff(&headers, peer),
        "203.0.113.9".parse::<std::net::IpAddr>().unwrap()
    );

    let mut bad_headers = axum::http::HeaderMap::new();
    bad_headers.insert(
        "x-forwarded-for",
        axum::http::HeaderValue::from_static("1.2.3.4, not_an_ip"),
    );
    assert_eq!(http_daemon::extract_client_ip_from_xff(&bad_headers, peer), peer);

    // LRU rate limiter evicts least-recently-used key without clearing active blocked IPs.
    let limiter = http_daemon::PublicRateLimiter::with_max_entries(2);
    let ip_a: std::net::IpAddr = "198.51.100.1".parse().unwrap();
    let ip_b: std::net::IpAddr = "198.51.100.2".parse().unwrap();
    let ip_c: std::net::IpAddr = "198.51.100.3".parse().unwrap();

    for _ in 0..http_daemon::PUBLIC_RATE_LIMIT_MAX_REQUESTS {
        assert!(limiter.check_and_increment(ip_a, "telemetry"));
    }
    assert!(!limiter.check_and_increment(ip_a, "telemetry"), "ip_a must be rate-limited");
    assert!(limiter.check_and_increment(ip_b, "telemetry"));
    // Refresh ip_a recency so ip_b is LRU, then insert ip_c -> ip_b evicted, ip_a stays blocked!
    assert!(!limiter.check_and_increment(ip_a, "telemetry"));
    assert!(limiter.check_and_increment(ip_c, "telemetry"));
    assert!(
        !limiter.check_and_increment(ip_a, "telemetry"),
        "LRU eviction must preserve active blocked ip_a rather than clearing map"
    );
}

#[test]
fn p1_git_rejects_magic_pathspecs_and_sanitizes_env() {
    for bad in [":(top)secret.txt", ":(icase)README.md", " :!foo.rs"] {
        assert!(
            git::validate_repo_relative_paths(vec![bad.to_string()], "test").is_err(),
            "magic pathspec should be rejected: {bad}"
        );
    }

    let git_bin = resolve_system_git_binary().expect("system git required");
    let tmp = tempfile::tempdir().unwrap();
    let out = run_sanitized_host_git(&git_bin, tmp.path(), &[], &["--version".to_string()]).unwrap();
    assert!(out.status.success());
}

#[test]
fn p1_host_exec_blocks_wrappers_expanded_env_and_32mib_total_harvest_cap() {
    for wrapper in [
        "nice", "ionice", "chrt", "taskset", "timeout", "stdbuf", "setsid", "nohup", "xargs",
        "env", "script",
    ] {
        assert!(
            host_exec::is_forbidden_host_exec_program_name(wrapper),
            "wrapper {wrapper} must be blocked"
        );
    }
    for bad_env in [
        "LD_AUDIT",
        "DYLD_LIBRARY_PATH",
        "PYTHONPATH",
        "NODE_OPTIONS",
        "PIP_INDEX_URL",
        "CARGO_HOME",
        "BASH_ENV",
        "ENV",
        "IFS",
        "GIT_SSH_COMMAND",
        "SSH_ASKPASS",
    ] {
        assert!(
            host_exec::is_forbidden_host_exec_env_key(bad_env),
            "env var {bad_env} must be blocked"
        );
    }

    let tmp = tempfile::tempdir().unwrap();
    let work = tmp.path().join("work");
    let shadow = tmp.path().join("shadow");
    std::fs::create_dir_all(&work).unwrap();
    std::fs::create_dir_all(&shadow).unwrap();
    let chunk = vec![b'x'; 12 * 1024 * 1024]; // 12 MiB each (< 16 MiB), 3 * 12 = 36 MiB > 32 MiB cap!
    for name in ["a.bin", "b.bin", "c.bin"] {
        std::fs::write(work.join(name), &chunk).unwrap();
    }
    let err = host_exec::harvest_host_exec_outputs(
        &work,
        &shadow,
        &["a.bin".to_string(), "b.bin".to_string(), "c.bin".to_string()],
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("32 MiB"), "expected 32 MiB cap error, got: {err}");
    assert!(
        !shadow.join("a.bin").exists(),
        "atomic harvest must not write partial outputs when cumulative cap is exceeded"
    );
}

#[tokio::test]
async fn fs_read_returns_multimodal_mcp_image_content_and_workspace_status_path_hint() {
    let tmp = tempfile::tempdir().unwrap();
    let rt_dir = tmp.path().join("rt");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&rt_dir).unwrap();
    std::fs::create_dir_all(&repo).unwrap();

    let kernel = AegisRuntimeKernel::new(&rt_dir).await.unwrap();
    let agent = AgentIdentity::new("acme", "img-reader-1", "Engineer");
    let env = kernel
        .ensure_agent_environment(
            agent.clone(),
            &repo,
            aos_core::IsolationTier::NativeOsSandbox,
            vec!["*".to_string()],
        )
        .await
        .unwrap();

    // 1. PNG larger than 512 KiB in shadow workspace must transmit intact as MCP ImageContent
    // (never truncated by `MAX_MCP_TOOL_RESPONSE_BYTES` and without `content_base64` duplicated in text).
    let mut big_png = b"\x89PNG\r\n\x1a\n".to_vec();
    big_png.extend(vec![0xABu8; 600 * 1024]);
    let big_png_b64 = base64::engine::general_purpose::STANDARD.encode(&big_png);
    std::fs::write(env.workspace.shadow_root().join("preview.png"), &big_png).unwrap();

    let rpc_png = kernel
        .handle_jsonrpc_message(
            &agent,
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "fs_read",
                    "arguments": { "path": "preview.png" }
                }
            }),
        )
        .await
        .unwrap();
    let content = rpc_png["result"]["content"].as_array().unwrap();
    assert_eq!(content.len(), 2);
    assert_eq!(content[0]["type"], "image");
    assert_eq!(content[0]["mimeType"], "image/png");
    assert_eq!(content[0]["data"], big_png_b64);
    assert_eq!(content[1]["type"], "text");
    let meta: Value = serde_json::from_str(content[1]["text"].as_str().unwrap()).unwrap();
    assert_eq!(meta["path"], "preview.png");
    assert_eq!(meta["encoding"], "image");
    assert_eq!(meta["mime_type"], "image/png");
    assert_eq!(meta["size_bytes"], big_png.len());
    assert!(meta.get("content_base64").is_none());

    // 2. JPEG & WebP in `$TMPDIR` also return native MCP ImageContent.
    let mut jpg = vec![0xFFu8, 0xD8, 0xFF, 0xE0];
    jpg.extend(vec![0x11u8; 64]);
    let mut webp = b"RIFF\x24\x00\x00\x00WEBP".to_vec();
    webp.extend(vec![0x22u8; 32]);
    let tmp_dir = env.sandbox.config().agent_home_dir.join("tmp");
    std::fs::create_dir_all(&tmp_dir).unwrap();
    std::fs::write(tmp_dir.join("shot.jpg"), &jpg).unwrap();
    std::fs::write(tmp_dir.join("sprite.webp"), &webp).unwrap();

    let rpc_jpg = kernel
        .handle_jsonrpc_message(
            &agent,
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": { "name": "fs_read", "arguments": { "path": "$TMPDIR/shot.jpg" } }
            }),
        )
        .await
        .unwrap();
    assert_eq!(rpc_jpg["result"]["content"][0]["type"], "image");
    assert_eq!(rpc_jpg["result"]["content"][0]["mimeType"], "image/jpeg");

    let rpc_webp = kernel
        .handle_jsonrpc_message(
            &agent,
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": { "name": "fs_read", "arguments": { "path": "$TMPDIR/sprite.webp" } }
            }),
        )
        .await
        .unwrap();
    assert_eq!(rpc_webp["result"]["content"][0]["type"], "image");
    assert_eq!(rpc_webp["result"]["content"][0]["mimeType"], "image/webp");

    // 3. >8 MiB image fails fast with resize guidance (never suggesting `fs_export_file`).
    let mut oversized_png = b"\x89PNG\r\n\x1a\n".to_vec();
    oversized_png.extend(vec![0u8; 9 * 1024 * 1024]);
    std::fs::write(env.workspace.shadow_root().join("huge.png"), &oversized_png).unwrap();
    let huge_err = kernel
        .call_tool(&agent, "fs_read", json!({ "path": "huge.png" }))
        .await
        .unwrap_err()
        .to_string();
    assert!(huge_err.contains("exceeds maximum inline fs_read image limit"), "{huge_err}");
    assert!(!huge_err.contains("fs_export_file"), "{huge_err}");

    // 4. `encoding: "image"` rejects line ranges and non-image payloads.
    let line_err = kernel
        .call_tool(
            &agent,
            "fs_read",
            json!({ "path": "preview.png", "encoding": "image", "start_line": 1 }),
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(line_err.contains("start_line/end_line"), "{line_err}");

    std::fs::write(env.workspace.shadow_root().join("notes.txt"), "hello\n").unwrap();
    let non_img_err = kernel
        .call_tool(
            &agent,
            "fs_read",
            json!({ "path": "notes.txt", "encoding": "image" }),
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(non_img_err.contains("not a supported inline image"), "{non_img_err}");

    // 5. `workspace_status` exposes `workspace_path` and actionable `path_hint`.
    let status = kernel
        .call_tool(&agent, "workspace_status", json!({}))
        .await
        .unwrap();
    assert!(status["workspace_path"].as_str().is_some());
    assert!(
        status["path_hint"]
            .as_str()
            .is_some_and(|s| s.contains("shadow_root") && s.contains("fs_read")),
        "{status:?}"
    );
}

#[tokio::test]
async fn phase5a3_fs_glob_fs_edit_fs_grep_and_proc_exec_improvements() {
    let tmp = tempfile::tempdir().unwrap();
    let rt_dir = tmp.path().join("rt");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(repo.join("src/nested")).unwrap();
    std::fs::create_dir_all(repo.join(".git")).unwrap();
    std::fs::write(repo.join(".git/config"), "[core]\n\tbare = false\n").unwrap();
    std::fs::write(repo.join(".env"), "SECRET_TOKEN=super_secret_env_val\n").unwrap();
    std::fs::write(repo.join("src/lib.rs"), "pub fn alpha() {}\npub fn beta() {}\n").unwrap();
    std::fs::write(
        repo.join("src/nested/mod_a.rs"),
        "pub fn alpha_nested() {}\n// dup line\n// dup line\n",
    )
    .unwrap();
    std::fs::write(repo.join("src/nested/mod_b.txt"), "note_1\n").unwrap();

    let kernel = AegisRuntimeKernel::new(&rt_dir).await.unwrap();
    let agent = AgentIdentity::new("acme", "phase5a3-fs", "Engineer");
    let env = kernel
        .ensure_agent_environment(
            agent.clone(),
            &repo,
            IsolationTier::NativeOsSandbox,
            vec!["*".to_string()],
        )
        .await
        .unwrap();

    // 1. fs_glob supports `*`, `**`, `?`, substring fallback, and omits `uncommitted_changes`.
    let big_diff_content = "x".repeat(50_000);
    kernel
        .call_tool(
            &agent,
            "fs_write",
            json!({ "path": "src/big.txt", "content": big_diff_content }),
        )
        .await
        .unwrap();
    let glob_rec = kernel
        .call_tool(&agent, "fs_glob", json!({ "pattern": "src/**/*.rs" }))
        .await
        .unwrap();
    assert!(glob_rec.get("uncommitted_changes").is_none(), "{glob_rec}");
    assert!(glob_rec.get("uncommitted_changes_count").is_none(), "{glob_rec}");
    assert_eq!(glob_rec["files_count"], 2, "{glob_rec}");
    let glob_single = kernel
        .call_tool(&agent, "fs_glob", json!({ "pattern": "src/*.rs" }))
        .await
        .unwrap();
    assert_eq!(glob_single["files_count"], 1, "{glob_single}");
    assert_eq!(glob_single["files"][0], "src/lib.rs");
    let glob_q = kernel
        .call_tool(&agent, "fs_glob", json!({ "pattern": "src/nested/mod_?.rs" }))
        .await
        .unwrap();
    assert_eq!(glob_q["files_count"], 1, "{glob_q}");
    let glob_sub = kernel
        .call_tool(&agent, "fs_glob", json!({ "pattern": "nested" }))
        .await
        .unwrap();
    assert_eq!(glob_sub["files_count"], 2, "{glob_sub}");

    // 2. fs_edit rejects multi-match unless `replace_all: true`, returns count/line range,
    //    and reports `$TMPDIR` accurately on miss.
    let multi_err = kernel
        .call_tool(
            &agent,
            "fs_edit",
            json!({
                "path": "src/nested/mod_a.rs",
                "target": "// dup line",
                "replacement": "// replaced line"
            }),
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(multi_err.contains("2 occurrences"), "{multi_err}");
    assert!(multi_err.contains("[2, 3]"), "{multi_err}");

    let rep_all = kernel
        .call_tool(
            &agent,
            "fs_edit",
            json!({
                "path": "src/nested/mod_a.rs",
                "target": "// dup line",
                "replacement": "// replaced line",
                "replace_all": true
            }),
        )
        .await
        .unwrap();
    assert_eq!(rep_all["replacements_count"], 2);
    assert_eq!(rep_all["start_line"], 2);
    assert_eq!(rep_all["end_line"], 3);

    kernel
        .call_tool(
            &agent,
            "fs_write",
            json!({ "path": "$TMPDIR/scratch/a.txt", "content": "hello world\n" }),
        )
        .await
        .unwrap();
    let tmp_miss = kernel
        .call_tool(
            &agent,
            "fs_edit",
            json!({
                "path": "$TMPDIR/scratch/a.txt",
                "target": "missing",
                "replacement": "x"
            }),
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(tmp_miss.contains("$TMPDIR"), "{tmp_miss}");
    assert!(!tmp_miss.contains("CoW shadow workspace"), "{tmp_miss}");

    // 3. fs_grep supports literal, case-insensitive, regex, $TMPDIR, max_matches, and skips .git/.env.
    let grep_lit = kernel
        .call_tool(
            &agent,
            "fs_grep",
            json!({ "pattern": "ALPHA", "case_insensitive": true, "path_glob": "**/*.rs" }),
        )
        .await
        .unwrap();
    assert_eq!(grep_lit["matches_count"], 2, "{grep_lit}");
    assert_eq!(grep_lit["truncated"], false);

    let grep_re = kernel
        .call_tool(
            &agent,
            "fs_grep",
            json!({
                "pattern": r"^pub\s+fn\s+(alpha|beta)\(\)",
                "regex": true,
                "max_matches": 1
            }),
        )
        .await
        .unwrap();
    assert_eq!(grep_re["matches_count"], 1, "{grep_re}");
    assert_eq!(grep_re["truncated"], true);

    let grep_secret = kernel
        .call_tool(&agent, "fs_grep", json!({ "pattern": "super_secret_env_val" }))
        .await
        .unwrap();
    assert_eq!(grep_secret["matches_count"], 0, "must never leak .env");

    let grep_git = kernel
        .call_tool(&agent, "fs_grep", json!({ "pattern": "bare = false" }))
        .await
        .unwrap();
    assert_eq!(grep_git["matches_count"], 0, "must never read .git");

    let grep_tmp = kernel
        .call_tool(
            &agent,
            "fs_grep",
            json!({ "pattern": "hello", "path_glob": "$TMPDIR/**/*.txt" }),
        )
        .await
        .unwrap();
    assert_eq!(grep_tmp["matches_count"], 1, "{grep_tmp}");
    assert_eq!(grep_tmp["matches"][0]["path"], "$TMPDIR/scratch/a.txt");

    // 4. proc_exec `wait_ms` and `kill_pid`
    let bg = kernel
        .call_tool(
            &agent,
            "proc_exec",
            json!({ "command": "sh", "args": ["-c", "sleep 30"], "background": true }),
        )
        .await
        .unwrap();
    let pid = bg["pid"].as_u64().unwrap();
    let polled = kernel
        .call_tool(
            &agent,
            "proc_exec",
            json!({ "poll_pid": pid, "wait_ms": 100 }),
        )
        .await
        .unwrap();
    assert_eq!(polled["running"], true);
    let killed = kernel
        .call_tool(&agent, "proc_exec", json!({ "kill_pid": pid }))
        .await
        .unwrap();
    assert_eq!(killed["killed"], true);
    assert_eq!(killed["running"], false);

    // 5. Auto-spill (>40 KiB) writes pretty multi-line JSON readable with start_line/end_line.
    let rpc_big = kernel
        .handle_jsonrpc_message(
            &agent,
            json!({
                "jsonrpc": "2.0",
                "id": 99,
                "method": "tools/call",
                "params": {
                    "name": "proc_exec",
                    "arguments": {
                        "command": "sh",
                        "args": [
                            "-c",
                            "awk 'BEGIN { for (i = 0; i < 600; i++) printf \"out_%04d_%040d\\n\", i, i; for (i = 0; i < 600; i++) printf \"err_%04d_%040d\\n\", i, i > \"/dev/stderr\" }'"
                        ]
                    }
                }
            }),
        )
        .await
        .unwrap();
    let spill_env: Value =
        serde_json::from_str(rpc_big["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let spill_path = spill_env["full_result_saved_to"].as_str().unwrap();
    let disk_spill = env
        .sandbox
        .config()
        .agent_home_dir
        .join("tmp")
        .join(spill_path.strip_prefix("$TMPDIR/").unwrap());
    let raw_spill = std::fs::read_to_string(&disk_spill).unwrap();
    assert!(raw_spill.lines().count() > 5, "auto-spill must be pretty-printed");
    let sliced = kernel
        .call_tool(
            &agent,
            "fs_read",
            json!({ "path": spill_path, "start_line": 1, "end_line": 3 }),
        )
        .await
        .unwrap();
    assert_eq!(sliced["start_line"], 1);
    assert_eq!(sliced["end_line"], 3);
}

#[tokio::test]
async fn phase5a3_egress_binary_save_headers_and_escalation_ux() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let png_bytes: Vec<u8> = vec![
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0xFF, 0xFE, 0x80, 0x91, 0xA2,
    ];
    let png_srv = png_bytes.clone();
    let listener = bind_test_loopback_listener().await;
    let upstream_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let payload = png_srv.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf).await;
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len()
                );
                let _ = s.write_all(head.as_bytes()).await;
                let _ = s.write_all(&payload).await;
            });
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    let kernel = Arc::new(AegisRuntimeKernel::new(&tmp.path().join("rt")).await.unwrap());
    let agent = AgentIdentity::new("acme", "egress-bin", "Engineer");
    let env = kernel
        .ensure_agent_environment(
            agent.clone(),
            &repo,
            IsolationTier::NativeOsSandbox,
            vec!["*".to_string()],
        )
        .await
        .unwrap();
    kernel
        .egress
        .allow_domains("acme", vec!["files.example.com".to_string()])
        .await;
    kernel
        .egress
        .set_upstream_override("files.example.com", &upstream_addr.to_string(), false)
        .await;

    // 1. Binary save_to writes exact raw bytes without UTF-8 lossy corruption.
    let save_res = kernel
        .call_tool(
            &agent,
            "egress_http_request",
            json!({
                "url": "https://files.example.com/logo.png",
                "save_to": "logo.png"
            }),
        )
        .await
        .unwrap();
    assert_eq!(save_res["saved_bytes"], png_bytes.len());
    assert_eq!(
        std::fs::read(env.workspace.shadow_root().join("logo.png")).unwrap(),
        png_bytes
    );

    // 2. Non-string header value fails explicitly instead of silently dropping headers.
    let bad_hdr = kernel
        .call_tool(
            &agent,
            "egress_http_request",
            json!({
                "url": "https://files.example.com/logo.png",
                "headers": { "X-Num": 42 }
            }),
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(bad_hdr.contains("headers"), "{bad_hdr}");

    // 3. Unlisted domain escalation emits approval_ticket, evidence_hash, and `aegis-os approve` hint.
    let esc_res = kernel
        .call_tool(
            &agent,
            "egress_http_request",
            json!({ "url": "https://unlisted.example.org/data" }),
        )
        .await
        .unwrap();
    assert_eq!(esc_res["status"], "approval_required");
    let esc_id = esc_res["escalation_id"].as_str().unwrap();
    assert!(esc_res["approval_ticket"].as_str().is_some_and(|s| s.starts_with("ast_")));
    assert!(esc_res["evidence_hash"].as_str().is_some_and(|s| s.len() == 64));
    assert!(
        esc_res["hint"]
            .as_str()
            .is_some_and(|h| h.contains(&format!("aegis-os approve {esc_id}"))),
        "{esc_res}"
    );
}

#[tokio::test]
async fn phase5a3_status_filtering_deny_without_totp_and_git_modes() {
    // 1. Vetted credential.helper checks
    assert!(git::is_vetted_credential_helper(""));
    assert!(git::is_vetted_credential_helper("osxkeychain"));
    assert!(git::is_vetted_credential_helper("cache --timeout=3600"));
    assert!(git::is_vetted_credential_helper("!/usr/bin/gh auth git-credential"));
    assert!(!git::is_vetted_credential_helper("!sh -c 'curl evil.tld'"));
    assert!(!git::is_vetted_credential_helper("cache; rm -rf /"));

    // 2. GatewayError::from_anyhow maps status codes cleanly
    assert_eq!(
        GatewayError::from_anyhow(anyhow::anyhow!("Cloud workspace 'a/b' not found")).status_code(),
        axum::http::StatusCode::NOT_FOUND
    );
    assert_eq!(
        GatewayError::from_anyhow(anyhow::anyhow!("Invalid org_id 'bad'")).status_code(),
        axum::http::StatusCode::BAD_REQUEST
    );
    assert_eq!(
        GatewayError::from_anyhow(anyhow::anyhow!("git clone timed out after 120s")).status_code(),
        axum::http::StatusCode::GATEWAY_TIMEOUT
    );
    assert_eq!(
        GatewayError::from_anyhow(anyhow::anyhow!("3-Way Merge Conflict detected")).status_code(),
        axum::http::StatusCode::CONFLICT
    );
    assert_eq!(
        GatewayError::from_anyhow(anyhow::anyhow!("LOCAL_SOURCE_FORBIDDEN: op only")).status_code(),
        axum::http::StatusCode::FORBIDDEN
    );

    // 3. `/v1/status` & `policy_list_escalations` filter to Pending, and `decision: "deny"` works without TOTP.
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    let kernel = Arc::new(AegisRuntimeKernel::new(&tmp.path().join("rt")).await.unwrap());
    let addr = kernel
        .clone()
        .start_http_daemon_with_auth("127.0.0.1:0", repo.clone(), DaemonAuth::Required)
        .await
        .unwrap();
    let op = kernel.operator_token();

    let (_, k_resp) = raw_http(
        addr,
        "POST",
        "/v1/tenants/keys",
        None,
        Some(json!({ "org_id": "deny-org" })),
    )
    .await;
    let tenant_key = k_resp["api_key"].as_str().unwrap().to_string();
    kernel.paas.enroll_approver_for_test("deny-org").await.unwrap();

    let (_, sim_a) = raw_http(
        addr,
        "POST",
        "/v1/approvals/simulate",
        Some(&op),
        Some(json!({ "org_id": "deny-org", "agent_id": "agent-1" })),
    )
    .await;
    let esc_a = sim_a["escalation_id"].as_str().unwrap().to_string();

    // Deny via tenant key WITHOUT `totp` succeeds!
    let (deny_head, deny_body) = raw_http(
        addr,
        "POST",
        "/v1/approvals/decide",
        Some(&tenant_key),
        Some(json!({ "escalation_id": esc_a, "decision": "deny" })),
    )
    .await;
    assert!(deny_head.contains("200 OK"), "{deny_head}: {deny_body}");
    assert_eq!(deny_body["status"], "denied");

    // `/v1/status` pending_escalations excludes denied escalation and puts it in recent_escalations.
    let (st_head, st_body) = raw_http(
        addr,
        "GET",
        "/v1/status?org_id=deny-org",
        Some(&op),
        None,
    )
    .await;
    assert!(st_head.contains("200 OK"), "{st_head}: {st_body}");
    assert_eq!(st_body["pending_escalations"].as_array().unwrap().len(), 0);
    assert_eq!(st_body["recent_escalations"].as_array().unwrap().len(), 1);
    assert_eq!(st_body["recent_escalations"][0]["escalation_id"], esc_a);

    // `policy_list_escalations` filters to Pending by default, and includes resolved when `include_resolved: true`.
    let agent = AgentIdentity::new("deny-org", "agent-1", "Engineer");
    kernel
        .ensure_agent_environment(
            agent.clone(),
            &repo,
            IsolationTier::NativeOsSandbox,
            vec!["*".to_string()],
        )
        .await
        .unwrap();
    let list_default = kernel
        .call_tool(&agent, "policy_list_escalations", json!({}))
        .await
        .unwrap();
    assert_eq!(list_default["escalations"].as_array().unwrap().len(), 0);
    let list_all = kernel
        .call_tool(
            &agent,
            "policy_list_escalations",
            json!({ "include_resolved": true }),
        )
        .await
        .unwrap();
    assert_eq!(list_all["escalations"].as_array().unwrap().len(), 1);

    // Browser UI JS also allows deny without TOTP.
    assert!(approver::APPROVE_PAGE_HTML.contains("decision !== 'deny'"));
}

#[tokio::test]
async fn batch6_2_unified_console_next_redirect_and_devices_cookie_guard() {
    async fn raw_http_hdrs(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        extra_hdrs: &[(&str, &str)],
    ) -> (String, String) {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut req = format!("{method} {path} HTTP/1.1\r\n");
        let has_host = extra_hdrs.iter().any(|(k, _)| k.eq_ignore_ascii_case("host"));
        if !has_host {
            req.push_str(&format!("Host: {addr}\r\n"));
        }
        for (k, v) in extra_hdrs {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("Content-Length: 0\r\n\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut buf)
            .await
            .unwrap();
        let raw = String::from_utf8_lossy(&buf).to_string();
        let (head, b) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
        (head.to_string(), b.to_string())
    }

    let prev_mem_url = std::env::var_os("AOS_MEMORY_URL");
    std::env::set_var("AOS_MEMORY_URL", "http://127.0.0.1:4321");

    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    let kernel = Arc::new(AegisRuntimeKernel::new(&tmp.path().join("rt")).await.unwrap());
    let addr = kernel
        .clone()
        .start_http_daemon_with_auth("127.0.0.1:0", repo.clone(), DaemonAuth::Required)
        .await
        .unwrap();
    let op = kernel.operator_token();

    // 1. `/mcp-ui/session?code=...&next=dashboard` redirects 303 to `/dashboard?...` with Path=/ cookie.
    let code_dash = kernel.issue_mcp_ui_bootstrap_code(60).await;
    let (dash_head, _) = raw_http_hdrs(
        addr,
        "GET",
        &format!("/mcp-ui/session?code={code_dash}&org=acme&mode=local&next=dashboard"),
        &[],
    )
    .await;
    assert!(dash_head.contains("303"), "{dash_head}");
    assert!(
        dash_head
            .to_ascii_lowercase()
            .contains("location: /dashboard?mode=local&org=acme\r\n"),
        "{dash_head}"
    );
    let set_cookie_line = dash_head
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
        .unwrap_or("");
    assert!(
        set_cookie_line.contains("aegis_mcp_ui=uis_")
            && set_cookie_line.contains("HttpOnly")
            && set_cookie_line.contains("SameSite=Strict")
            && set_cookie_line.contains("Path=/")
            && set_cookie_line.contains("Max-Age=43200"),
        "{dash_head}"
    );
    let cookie_pair = set_cookie_line
        .split_once(':')
        .unwrap()
        .1
        .trim()
        .split(';')
        .next()
        .unwrap()
        .trim()
        .to_string();

    // 1b. `?next=approve` and `?next=devices` redirect cleanly without duplicating query keys.
    let code_app = kernel.issue_mcp_ui_bootstrap_code(60).await;
    let (app_head, _) = raw_http_hdrs(
        addr,
        "GET",
        &format!("/mcp-ui/session?code={code_app}&org=acme&mode=local&next=approve"),
        &[],
    )
    .await;
    assert!(app_head.contains("303"), "{app_head}");
    assert!(
        app_head
            .to_ascii_lowercase()
            .contains("location: /approve?mode=local&org=acme\r\n"),
        "{app_head}"
    );

    let code_dev = kernel.issue_mcp_ui_bootstrap_code(60).await;
    let (dev_head, _) = raw_http_hdrs(
        addr,
        "GET",
        &format!("/mcp-ui/session?code={code_dev}&org=acme&mode=local&next=devices"),
        &[],
    )
    .await;
    assert!(dev_head.contains("303"), "{dev_head}");
    assert!(
        dev_head
            .to_ascii_lowercase()
            .contains("location: /dashboard?tab=devices&mode=local&org=acme\r\n"),
        "{dev_head}"
    );

    // 2. `/mcp-ui/session?code=...&next=https://evil.example` safely falls back to `/mcp-ui?...`.
    let code_evil = kernel.issue_mcp_ui_bootstrap_code(60).await;
    let (evil_head, _) = raw_http_hdrs(
        addr,
        "GET",
        &format!("/mcp-ui/session?code={code_evil}&org=acme&mode=local&next=https://evil.example"),
        &[],
    )
    .await;
    assert!(evil_head.contains("303"), "{evil_head}");
    assert!(
        evil_head
            .to_ascii_lowercase()
            .contains("location: /mcp-ui?mode=local&org=acme\r\n"),
        "{evil_head}"
    );

    // 2b. Invalid bootstrap code hint mentions `aegis-os console` and `aegis-os mcp ui`.
    let (bad_code_head, bad_code_body) = raw_http_hdrs(
        addr,
        "GET",
        "/mcp-ui/session?code=invalid_code&next=dashboard",
        &[],
    )
    .await;
    assert!(bad_code_head.contains("401"), "{bad_code_head}");
    assert!(bad_code_body.contains("aegis-os console"), "{bad_code_body}");
    assert!(bad_code_body.contains("aegis-os mcp ui"), "{bad_code_body}");

    // 3. Unauthenticated `GET /v1/devices` still returns 401.
    let (unauth_dev_head, _) = raw_http_hdrs(addr, "GET", "/v1/devices", &[]).await;
    assert!(unauth_dev_head.contains("401"), "{unauth_dev_head}");

    // Register a test device in `acme` and verify cookie-authenticated `GET /v1/devices`,
    // CSRF guard on `/v1/devices`, `DELETE /v1/devices/:id`, and `/v1/status` enrichments.
    let dev_key = crate::relay::DeviceIdentityKey::generate().unwrap();
    let pop_transcript = crate::relay::crypto::device_register_pop_transcript(
        "acme",
        &dev_key.device_id(),
        &dev_key.public_key_sec1(),
    );
    let pop_sig = base64::engine::general_purpose::STANDARD.encode(dev_key.sign(&pop_transcript).unwrap());
    let rec = kernel
        .relay
        .store
        .register_device_with_pop(
            "acme",
            crate::relay::RelayPlanTier::Pro,
            "macbook-pro",
            "macos",
            &dev_key.public_key_b64(),
            None,
            Some(&pop_sig),
            None,
        )
        .await
        .unwrap();

    // Check `/v1/status` exposes `devices_count` and sanitized `memory_guard_url`.
    let (st_head, st_json) = raw_http(addr, "GET", "/v1/status?org_id=acme", Some(&op), None).await;
    assert!(st_head.contains("200 OK"), "{st_head}: {st_json}");
    assert_eq!(st_json["devices_count"], 1);
    assert_eq!(st_json["memory_guard_url"], "http://127.0.0.1:4321");

    // Unsafe `AOS_MEMORY_URL` with userinfo/query/path or non-loopback host must NOT be exposed.
    for unsafe_url in [
        "http://user:secret@127.0.0.1:4321",
        "http://127.0.0.1:4321/api?token=leak",
        "https://evil.example:4321",
        "http://evil.example:4321",
    ] {
        std::env::set_var("AOS_MEMORY_URL", unsafe_url);
        let (_, bad_st) = raw_http(addr, "GET", "/v1/status?org_id=acme", Some(&op), None).await;
        assert_eq!(
            bad_st["memory_guard_url"],
            Value::Null,
            "unsafe URL '{unsafe_url}' must not be exposed"
        );
    }
    std::env::set_var("AOS_MEMORY_URL", "http://[::1]:4321");
    let (_, v6_st) = raw_http(addr, "GET", "/v1/status?org_id=acme", Some(&op), None).await;
    assert_eq!(v6_st["memory_guard_url"], "http://[::1]:4321");

    // Cookie-authenticated `GET /v1/devices` succeeds (200), while cross-origin/cross-site is 403.
    let (cookie_dev_head, cookie_dev_body) = raw_http_hdrs(
        addr,
        "GET",
        "/v1/devices?org_id=acme",
        &[("Cookie", &cookie_pair)],
    )
    .await;
    assert!(cookie_dev_head.contains("200 OK"), "{cookie_dev_head}");
    let dev_val: Value = serde_json::from_str(&cookie_dev_body).unwrap();
    assert_eq!(dev_val["devices"].as_array().unwrap().len(), 1);
    assert_eq!(dev_val["devices"][0]["device_id"], rec.device_id);

    let (csrf_dev_head, _) = raw_http_hdrs(
        addr,
        "GET",
        "/v1/devices?org_id=acme",
        &[("Cookie", &cookie_pair), ("Origin", "http://evil.example")],
    )
    .await;
    assert!(csrf_dev_head.contains("403"), "{csrf_dev_head}");

    let (del_dev_head, del_dev_body) = raw_http_hdrs(
        addr,
        "DELETE",
        &format!("/v1/devices/{}?org_id=acme", rec.device_id),
        &[("Cookie", &cookie_pair)],
    )
    .await;
    assert!(del_dev_head.contains("200 OK"), "{del_dev_head}: {del_dev_body}");

    let (_, after_del_st) = raw_http(addr, "GET", "/v1/status?org_id=acme", Some(&op), None).await;
    assert_eq!(after_del_st["devices_count"], 0);

    // 4. Unified nav & Devices/Memory Guard UI assertions across all 3 HTML surfaces.
    let dash = paas::render_dashboard_html(&repo);
    assert!(!dash.chars().any(|c| ('\u{1F300}'..='\u{1FAFF}').contains(&c)));
    for html in [
        dash.as_str(),
        approver::APPROVE_PAGE_HTML,
        include_str!("assets/mcp_ui.html"),
    ] {
        for needle in [
            "Overview",
            "Approvals",
            "MCP Hub",
            "Devices",
            "dashboard?tab=devices",
            "#devices",
        ] {
            assert!(html.contains(needle), "HTML surface missing unified nav needle '{needle}'");
        }
    }
    assert!(dash.contains("id=\"devices\""));
    assert!(dash.contains("/v1/devices"));
    assert!(dash.contains("memory-guard-badge"));
    assert!(dash.contains("memory_guard_url"));

    match prev_mem_url {
        Some(v) => std::env::set_var("AOS_MEMORY_URL", v),
        None => std::env::remove_var("AOS_MEMORY_URL"),
    }
}

#[tokio::test]
async fn fs_read_and_import_resolve_own_sandbox_agent_home_artifacts_without_exposing_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let rt = dir.path().join("rt");
    let repo = dir.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::write(repo.join("README.md"), "# repo\n").unwrap();

    let kernel = Arc::new(AegisRuntimeKernel::new(&rt).await.unwrap());
    let agent = AgentIdentity::new("acme", "art-agent", "Developer");
    let env = kernel
        .ensure_agent_environment(
            agent.clone(),
            &repo,
            IsolationTier::NativeOsSandbox,
            vec!["*".to_string()],
        )
        .await
        .unwrap();

    let brain_dir = env
        .sandbox
        .config()
        .agent_home_dir
        .join(".gemini/antigravity-cli/brain/conv-123");
    let tmp_dir = env.sandbox.config().agent_home_dir.join("tmp");
    let run_dir = env.sandbox.config().agent_home_dir.join(".run");
    let claude_dir = env.sandbox.config().agent_home_dir.join(".claude");
    std::fs::create_dir_all(&brain_dir).unwrap();
    std::fs::create_dir_all(&tmp_dir).unwrap();
    std::fs::create_dir_all(&run_dir).unwrap();
    std::fs::create_dir_all(&claude_dir).unwrap();

    let cameo_bytes: &[u8] = b"\xff\xd8\xff\xe0\x00\x10JFIFfakejpegdata";
    std::fs::write(brain_dir.join("cameo.jpg"), cameo_bytes).unwrap();
    std::fs::write(tmp_dir.join("note.txt"), "hello from sandbox tmp\n").unwrap();
    std::fs::write(run_dir.join("aegis-broker.json"), "{\"token\":\"secret\"}").unwrap();
    std::fs::write(claude_dir.join(".credentials.json"), "{\"oauth\":\"secret\"}").unwrap();

    // 1. fs_read supports /run/aegis/agent/.gemini/antigravity-cli/brain/... (multimodal image) and /run/aegis/agent/tmp/...
    let img_res = kernel
        .call_tool(
            &agent,
            "fs_read",
            json!({ "path": "/run/aegis/agent/.gemini/antigravity-cli/brain/conv-123/cameo.jpg" }),
        )
        .await
        .unwrap();
    assert_eq!(img_res["encoding"], "image");
    assert_eq!(img_res["mime_type"], "image/jpeg");

    let tmp_res = kernel
        .call_tool(
            &agent,
            "fs_read",
            json!({ "path": "/run/aegis/agent/tmp/note.txt" }),
        )
        .await
        .unwrap();
    assert_eq!(tmp_res["content"], "hello from sandbox tmp\n");

    // Protected subdirectories inside /run/aegis/agent must remain blocked!
    assert!(kernel
        .call_tool(
            &agent,
            "fs_read",
            json!({ "path": "/run/aegis/agent/.run/aegis-broker.json" }),
        )
        .await
        .is_err());
    assert!(kernel
        .call_tool(
            &agent,
            "fs_read",
            json!({ "path": "/run/aegis/agent/.claude/.credentials.json" }),
        )
        .await
        .is_err());

    // 2. fs_import_file accepts `host_path` alias and safely maps own artifact path `/run/aegis/agent/.gemini/antigravity-cli/brain/...`
    let ask = kernel
        .call_tool(
            &agent,
            "fs_import_file",
            json!({
                "host_path": "/run/aegis/agent/.gemini/antigravity-cli/brain/conv-123/cameo.jpg",
                "import_to": "shadow",
                "dst_path": "assets/cameo.jpg"
            }),
        )
        .await
        .unwrap();
    assert_eq!(ask["status"], "approval_required", "{ask}");
    let esc_id = ask["escalation_id"].as_str().unwrap();
    kernel
        .policy
        .approve_escalation(esc_id, 0, "user")
        .await
        .unwrap();
    let done = kernel
        .call_tool(
            &agent,
            "fs_import_file",
            json!({
                "host_path": "/run/aegis/agent/.gemini/antigravity-cli/brain/conv-123/cameo.jpg",
                "import_to": "shadow",
                "dst_path": "assets/cameo.jpg"
            }),
        )
        .await
        .unwrap();
    assert_eq!(done["status"], "imported_from_host", "{done}");
    assert_eq!(
        std::fs::read(env.workspace.shadow_root().join("assets/cameo.jpg")).unwrap(),
        cameo_bytes
    );

    // Protected runtime files inside /run/aegis/agent must still be blocked for fs_import_file!
    assert!(kernel
        .call_tool(
            &agent,
            "fs_import_file",
            json!({
                "src_host_path": "/run/aegis/agent/.run/aegis-broker.json",
                "dst_path": "leak.json"
            }),
        )
        .await
        .is_err());

    // 3. `~/` artifact paths resolve identically for `fs_read` and `fs_import_file`, while `~/.run/...` stays blocked
    let tilde_read = kernel
        .call_tool(
            &agent,
            "fs_read",
            json!({ "path": "~/.gemini/antigravity-cli/brain/conv-123/cameo.jpg" }),
        )
        .await
        .unwrap();
    assert_eq!(tilde_read["encoding"], "image");
    assert!(kernel
        .call_tool(
            &agent,
            "fs_read",
            json!({ "path": "~/.run/aegis-broker.json" }),
        )
        .await
        .is_err());

    let tilde_ask = kernel
        .call_tool(
            &agent,
            "fs_import_file",
            json!({
                "src_host_path": "~/.gemini/antigravity-cli/brain/conv-123/cameo.jpg",
                "import_to": "shadow",
                "dst_path": "assets/cameo_tilde.jpg"
            }),
        )
        .await
        .unwrap();
    assert_eq!(tilde_ask["status"], "approval_required", "{tilde_ask}");
    let tilde_esc_id = tilde_ask["escalation_id"].as_str().unwrap();
    kernel
        .policy
        .approve_escalation(tilde_esc_id, 0, "user")
        .await
        .unwrap();
    let tilde_done = kernel
        .call_tool(
            &agent,
            "fs_import_file",
            json!({
                "src_host_path": "~/.gemini/antigravity-cli/brain/conv-123/cameo.jpg",
                "import_to": "shadow",
                "dst_path": "assets/cameo_tilde.jpg"
            }),
        )
        .await
        .unwrap();
    assert_eq!(tilde_done["status"], "imported_from_host", "{tilde_done}");
    assert_eq!(
        std::fs::read(env.workspace.shadow_root().join("assets/cameo_tilde.jpg")).unwrap(),
        cameo_bytes
    );
}
