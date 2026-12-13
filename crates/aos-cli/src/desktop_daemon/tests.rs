use super::handlers::classify_tier_for_ext;
use super::tasks::*;
use super::*;
use aos_core::{AgentIdentity, PolicyContext, PolicyDecision, TransactionalWorkspace};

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
    panic!("failed to bind test loopback listener: {:?}", last_err);
}

fn run_git(dir: &Path, args: &[&str]) {
    let out = std::process::Command::new("git")
        .args(args)
        .current_dir(dir)
        .output()
        .expect("git command should execute");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn init_temp_git_repo(dir: &Path, file_name: &str, content: &str) {
    std::fs::create_dir_all(dir).unwrap();
    run_git(dir, &["init", "-b", "main"]);
    run_git(dir, &["config", "user.email", "desktop-test@aegis.local"]);
    run_git(dir, &["config", "user.name", "Aegis Desktop Test"]);
    std::fs::write(dir.join(file_name), content).unwrap();
    run_git(dir, &["add", "."]);
    run_git(dir, &["commit", "-m", "initial commit"]);
}

#[test]
fn sync_policy_respects_longest_prefix_and_excludes_local_only() {
    let policy = SyncPolicy {
        default_mode: SyncMode::CloudCrdt,
        rules: vec![
            SyncRule {
                path_prefix: "raw_data".to_string(),
                mode: SyncMode::LocalOnly,
            },
            SyncRule {
                path_prefix: "raw_data/summary".to_string(),
                mode: SyncMode::CloudBlob,
            },
        ],
    };
    assert_eq!(policy.mode_for_path("drafts/intro.docx"), SyncMode::CloudCrdt);
    assert!(policy.should_sync_path("drafts/intro.docx"));

    assert_eq!(
        policy.mode_for_path("raw_data/patients.csv"),
        SyncMode::LocalOnly
    );
    assert!(!policy.should_sync_path("raw_data/patients.csv"));

    assert_eq!(
        policy.mode_for_path("raw_data/summary/findings.md"),
        SyncMode::CloudBlob
    );
    assert!(policy.should_sync_path("raw_data/summary/findings.md"));
}

#[test]
fn tree_classifies_free_vs_cloud_pro_formats() {
    assert_eq!(classify_tier_for_ext("md"), "free");
    assert_eq!(classify_tier_for_ext("rs"), "free");
    assert_eq!(classify_tier_for_ext("ts"), "free");
    assert_eq!(classify_tier_for_ext("docx"), "cloud_pro");
    assert_eq!(classify_tier_for_ext("pptx"), "cloud_pro");
    assert_eq!(classify_tier_for_ext("pdf"), "cloud_pro");
    assert_eq!(classify_tier_for_ext("tex"), "cloud_pro");
}

#[test]
fn evict_oldest_completed_tasks_preserves_running_and_bounds_map() {
    let mut tasks = HashMap::new();
    let make = |id: &str, status: &str, created_at: &str| DesktopTaskRecord {
        task_id: id.to_string(),
        workspace_id: "ws".to_string(),
        role: "writer".to_string(),
        resolved_agent: "claude".to_string(),
        prompt: "p".to_string(),
        status: status.to_string(),
        enforcement: "enforced".to_string(),
        session_id: None,
        steps: vec![],
        created_at: created_at.to_string(),
    };
    tasks.insert("t1".into(), make("t1", "completed", "2026-01-01T00:00:01Z"));
    tasks.insert("t2".into(), make("t2", "running", "2026-01-01T00:00:00Z"));
    tasks.insert("t3".into(), make("t3", "failed", "2026-01-01T00:00:02Z"));
    evict_oldest_completed_tasks(&mut tasks, 3);
    assert_eq!(tasks.len(), 2);
    assert!(!tasks.contains_key("t1"));
    assert!(tasks.contains_key("t2"));
    assert!(tasks.contains_key("t3"));
}

#[test]
fn desktop_daemon_rejects_non_loopback_listen_by_default() {
    assert!(is_loopback_listen_addr("127.0.0.1:0"));
    assert!(is_loopback_listen_addr("127.0.0.1:9000"));
    assert!(is_loopback_listen_addr("[::1]:9000"));
    assert!(is_loopback_listen_addr("localhost:9000"));
    assert!(!is_loopback_listen_addr("0.0.0.0:9000"));
    assert!(!is_loopback_listen_addr("192.168.1.10:9000"));
    assert!(!is_loopback_listen_addr("[::]:9000"));
}

#[tokio::test]
async fn desktop_daemon_serves_three_layer_workspaces_repo_git_ops_approvals_and_tasks() {
    let tmp = tempfile::tempdir().unwrap();
    let rt = tmp.path().join("rt");
    let home = tmp.path().join("home");
    let ws_dir = tmp.path().join("multi-project");
    std::fs::create_dir_all(ws_dir.join("raw_data")).unwrap();
    std::fs::write(ws_dir.join("notes.md"), "# Hello\n").unwrap();
    std::fs::write(ws_dir.join("deck.pptx"), "dummy").unwrap();
    std::fs::write(ws_dir.join("raw_data/secret.csv"), "a,b\n1,2\n").unwrap();

    let sub_repo = ws_dir.join("subrepo");
    init_temp_git_repo(&sub_repo, "README.md", "# Initial Subrepo\n");

    let kernel = Arc::new(AegisRuntimeKernel::new(&rt).await.unwrap());
    let eval = kernel
        .policy
        .evaluate(&PolicyContext {
            principal: AgentIdentity::new("personal", "claude", "writer"),
            action: "org_artifact_fetch".to_string(),
            target_org_id: "partner-org".to_string(),
            target_resource: "art-123".to_string(),
            metadata: json!({ "workstation_peer_verified": true }),
        })
        .await
        .unwrap();
    let esc_id = match eval {
        PolicyDecision::Ask { escalation_id, .. } => escalation_id,
        other => panic!("expected Ask escalation, got {other:?}"),
    };

    let state = DesktopDaemonState {
        runtime_dir: rt.clone(),
        home_dir: home.clone(),
        human_token: "aht_test_token_123".to_string(),
        simulate_tasks: true,
        aegis_bin: None,
        workspaces: Arc::new(RwLock::new(BTreeMap::new())),
        workspace_sessions: Arc::new(RwLock::new(HashMap::new())),
        tasks: Arc::new(RwLock::new(HashMap::new())),
        task_cancels: Arc::new(RwLock::new(HashMap::new())),
        task_notify: Arc::new(Notify::new()),
        task_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_DESKTOP_TASKS)),
        kernel: Arc::clone(&kernel),
    };
    let listener = bind_test_loopback_listener().await;
    let port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, build_desktop_router(state)).await;
    });

    let expected_ws_id = workspace_id_for_path(&ws_dir);
    let expected_ws_id_clone = expected_ws_id.clone();
    let esc_id_clone = esc_id.clone();
    let ws_dir_clone = ws_dir.clone();
    let outcome = tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
        let expected_ws_id = expected_ws_id_clone;
        let esc_id = esc_id_clone;
        let base = format!("http://127.0.0.1:{port}");
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(5))
            .max_idle_connections_per_host(0)
            .build();

        // 1. Missing token must return 401
        let unauth = agent.get(&format!("{base}/v1/health")).call();
        assert!(matches!(unauth, Err(ureq::Error::Status(401, _))));

        let auth_hdr = "Bearer aht_test_token_123";
        let health: Value = agent
            .get(&format!("{base}/v1/health"))
            .set("Authorization", auth_hdr)
            .call()?
            .into_json()?;
        assert_eq!(health["protocol"], "aos-desktop/v1");

        // 2. Create 3-layer workspace -> deterministic ID + org_id="personal" + child_repos
        let created: Value = agent
            .post(&format!("{base}/v1/workspaces"))
            .set("Authorization", auth_hdr)
            .send_json(json!({ "name": "Demo", "path": ws_dir_clone, "mode": "cloud" }))?
            .into_json()?;
        let ws_obj = &created["workspace"];
        let ws_id = ws_obj["id"].as_str().unwrap().to_string();
        assert_eq!(ws_id, expected_ws_id);
        assert_eq!(ws_obj["org_id"], "personal");
        let child_repos = ws_obj["child_repos"].as_array().unwrap();
        assert_eq!(child_repos.len(), 1);
        assert_eq!(child_repos[0]["rel_path"], "subrepo");
        assert_eq!(child_repos[0]["branch"], "main");

        // 3. Configure sync_policy and verify tree & repo-scoped tree
        let _: Value = agent
            .patch(&format!("{base}/v1/workspaces/{ws_id}/sync-policy"))
            .set("Authorization", auth_hdr)
            .send_json(json!({
                "default_mode": "cloud_crdt",
                "rules": [{ "path_prefix": "raw_data", "mode": "local_only" }]
            }))?
            .into_json()?;

        let tree: Value = agent
            .get(&format!("{base}/v1/workspaces/{ws_id}/tree"))
            .set("Authorization", auth_hdr)
            .call()?
            .into_json()?;
        let entries = tree["entries"].as_array().unwrap();
        let raw_csv = entries
            .iter()
            .find(|e| e["path"] == "raw_data/secret.csv")
            .unwrap();
        assert_eq!(raw_csv["sync_mode"], "local_only");
        let pptx = entries.iter().find(|e| e["path"] == "deck.pptx").unwrap();
        assert_eq!(pptx["tier_required"], "cloud_pro");

        let scoped_tree: Value = agent
            .get(&format!("{base}/v1/workspaces/{ws_id}/tree?repo=subrepo"))
            .set("Authorization", auth_hdr)
            .call()?
            .into_json()?;
        let scoped_entries = scoped_tree["entries"].as_array().unwrap();
        assert!(scoped_entries.iter().any(|e| e["path"] == "subrepo/README.md"));
        assert!(!scoped_entries.iter().any(|e| e["path"] == "notes.md"));

        // 4. Create task & poll streamed execution events until completed
        let t_resp: Value = agent
            .post(&format!("{base}/v1/workspaces/{ws_id}/tasks"))
            .set("Authorization", auth_hdr)
            .send_json(json!({
                "role": "writer",
                "repo": "subrepo",
                "prompt": "Draft executive summary",
                "doc_refs": ["subrepo/README.md"]
            }))?
            .into_json()?;
        let task_id = t_resp["task"]["task_id"].as_str().unwrap().to_string();
        let mut total_events = Vec::new();
        let mut after = 0usize;
        let mut final_status = String::new();
        for _ in 0..10 {
            let ev_resp: Value = agent
                .get(&format!("{base}/v1/tasks/{task_id}/events?after={after}&wait_ms=500"))
                .set("Authorization", auth_hdr)
                .call()?
                .into_json()?;
            final_status = ev_resp["status"].as_str().unwrap().to_string();
            if let Some(arr) = ev_resp["events"].as_array() {
                total_events.extend(arr.iter().cloned());
            }
            after = ev_resp["next_after"].as_u64().unwrap_or(0) as usize;
            if final_status == "completed" || final_status == "failed" {
                break;
            }
        }
        assert_eq!(final_status, "completed");
        assert!(total_events.len() >= 3);

        // 5. Read/Write + traversal guard + ?repo=subrepo diff, rollback, and commit
        let file_read: Value = agent
            .get(&format!("{base}/v1/workspaces/{ws_id}/file?path=subrepo/README.md"))
            .set("Authorization", auth_hdr)
            .call()?
            .into_json()?;
        assert_eq!(file_read["content"], "# Initial Subrepo\n");

        let traversal = agent
            .get(&format!("{base}/v1/workspaces/{ws_id}/file?path=../secret.txt"))
            .set("Authorization", auth_hdr)
            .call();
        assert!(matches!(traversal, Err(ureq::Error::Status(403, _))));

        // Write edit in child repo, inspect diff, rollback
        let _: Value = agent
            .put(&format!("{base}/v1/workspaces/{ws_id}/file"))
            .set("Authorization", auth_hdr)
            .send_json(json!({ "path": "subrepo/README.md", "content": "# Temp Edit\n" }))?
            .into_json()?;
        let diff_dirty: Value = agent
            .get(&format!("{base}/v1/workspaces/{ws_id}/diff?repo=subrepo"))
            .set("Authorization", auth_hdr)
            .call()?
            .into_json()?;
        assert_eq!(diff_dirty["is_git_repo"], true);
        assert!(diff_dirty["diff_text"].as_str().unwrap().contains("# Temp Edit"));

        let rb_resp: Value = agent
            .post(&format!("{base}/v1/workspaces/{ws_id}/rollback"))
            .set("Authorization", auth_hdr)
            .send_json(json!({ "repo": "subrepo", "paths": ["subrepo/README.md"] }))?
            .into_json()?;
        assert_eq!(rb_resp["ok"], true);
        assert_eq!(
            std::fs::read_to_string(ws_dir_clone.join("subrepo/README.md")).unwrap(),
            "# Initial Subrepo\n"
        );

        // Write again and commit inside child repo
        let _: Value = agent
            .put(&format!("{base}/v1/workspaces/{ws_id}/file"))
            .set("Authorization", auth_hdr)
            .send_json(json!({ "path": "subrepo/README.md", "content": "# Accepted\n" }))?
            .into_json()?;
        let commit_resp: Value = agent
            .post(&format!("{base}/v1/workspaces/{ws_id}/commit"))
            .set("Authorization", auth_hdr)
            .send_json(json!({
                "repo": "subrepo",
                "message": "Accept desktop edit",
                "paths": ["subrepo/README.md"]
            }))?
            .into_json()?;
        assert_eq!(commit_resp["ok"], true);
        assert_eq!(commit_resp["committed"], true);

        // 6. Approvals list & approve decision + validation guards
        let app_list: Value = agent
            .get(&format!("{base}/v1/approvals"))
            .set("Authorization", auth_hdr)
            .call()?
            .into_json()?;
        let escalations = app_list["escalations"].as_array().unwrap();
        assert!(escalations.iter().any(|e| e["escalation_id"] == esc_id));

        let bad_decision = agent
            .post(&format!("{base}/v1/approvals/{esc_id}/decide"))
            .set("Authorization", auth_hdr)
            .send_json(json!({ "decision": "maybe" }));
        assert!(matches!(bad_decision, Err(ureq::Error::Status(400, _))));

        let missing_decision = agent
            .post(&format!("{base}/v1/approvals/esc-does-not-exist/decide"))
            .set("Authorization", auth_hdr)
            .send_json(json!({ "decision": "deny" }));
        assert!(matches!(missing_decision, Err(ureq::Error::Status(404, _))));

        let approve_resp: Value = agent
            .post(&format!("{base}/v1/approvals/{esc_id}/decide"))
            .set("Authorization", auth_hdr)
            .send_json(json!({ "decision": "approve", "ttl_secs": 300 }))?
            .into_json()?;
        assert_eq!(approve_resp["ok"], true);
        assert_eq!(approve_resp["decision"], "approved");

        let app_after: Value = agent
            .get(&format!("{base}/v1/approvals"))
            .set("Authorization", auth_hdr)
            .call()?
            .into_json()?;
        let pending_after = app_after["escalations"].as_array().unwrap();
        assert!(pending_after.iter().all(|e| e["escalation_id"] != esc_id));
        assert!(app_after["history_count"].as_u64().unwrap_or(0) >= 1);

        Ok(())
    })
    .await
    .unwrap();

    srv.abort();
    outcome.unwrap();

    let after_esc = kernel.policy.list_escalations("personal").await.unwrap();
    assert!(after_esc
        .iter()
        .all(|e| e.escalation_id != esc_id || e.status != EscalationStatus::Pending));

    // 7. Workspace registry persistence reload into fresh state
    let state_reloaded = DesktopDaemonState {
        runtime_dir: rt,
        home_dir: home,
        human_token: "aht_test_token_123".to_string(),
        simulate_tasks: true,
        aegis_bin: None,
        workspaces: Arc::new(RwLock::new(BTreeMap::new())),
        workspace_sessions: Arc::new(RwLock::new(HashMap::new())),
        tasks: Arc::new(RwLock::new(HashMap::new())),
        task_cancels: Arc::new(RwLock::new(HashMap::new())),
        task_notify: Arc::new(Notify::new()),
        task_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_DESKTOP_TASKS)),
        kernel,
    };
    state_reloaded.load_workspace_registry().await.unwrap();
    let reloaded = state_reloaded.workspaces.read().await;
    assert!(reloaded.contains_key(&expected_ws_id));
    assert_eq!(reloaded[&expected_ws_id].org_id, "personal");
}

#[test]
fn desktop_task_command_wraps_aegis_run_and_parses_banner_and_session() {
    let tmp = tempfile::tempdir().unwrap();
    let fake_bin = tmp.path().join("aegis-os");
    std::fs::write(&fake_bin, "#!/bin/sh\n").unwrap();
    let ws_dir = tmp.path().join("ws");
    let rt_dir = tmp.path().join("rt");

    let mk_params = |enforcement: &str, role: &str, agent: &str, prompt: &str| DesktopTaskParams {
        task_id: "tsk_test".to_string(),
        workspace_id: "ws_test".to_string(),
        target_dir: ws_dir.clone(),
        org_id: "my-org".to_string(),
        role: role.to_string(),
        enforcement: enforcement.to_string(),
        repo_label: None,
        resolved_agent: agent.to_string(),
        prompt: prompt.to_string(),
        doc_refs: vec![],
    };

    let p1 = mk_params("enforced", "coder", "codex", "Fix bug");
    let (prog, args) = build_desktop_task_command(
        Some(&fake_bin),
        &rt_dir,
        &p1,
        "/usr/local/bin/codex",
        &p1.prompt,
    )
    .unwrap();
    assert_eq!(prog, fake_bin.display().to_string());
    assert_eq!(
        args,
        vec![
            "--org",
            "my-org",
            "--agent",
            "codex",
            "--client",
            "codex",
            "--role",
            "coder",
            "--workspace",
            &ws_dir.display().to_string(),
            "--runtime-dir",
            &rt_dir.display().to_string(),
            "run",
            "--mode",
            "implement",
            "--enforcement",
            "enforced",
            "--",
            "/usr/local/bin/codex",
            "exec",
            "Fix bug",
        ]
    );

    let p2 = mk_params("isolated", "writer", "claude", "Write draft");
    let (iso_prog, iso_args) = build_desktop_task_command(
        Some(&fake_bin),
        &rt_dir,
        &p2,
        "claude",
        &p2.prompt,
    )
    .unwrap();
    assert_eq!(iso_prog, fake_bin.display().to_string());
    assert!(iso_args.contains(&"--isolated".to_string()));
    assert!(iso_args.ends_with(&["--".into(), "claude".into(), "-p".into(), "Write draft".into()]));

    let p3 = mk_params("direct", "analyst", "opencode", "Summarize CSV");
    let (direct_prog, direct_args) = build_desktop_task_command(
        Some(&fake_bin),
        &rt_dir,
        &p3,
        "/usr/bin/opencode",
        &p3.prompt,
    )
    .unwrap();
    assert_eq!(direct_prog, "/usr/bin/opencode");
    assert_eq!(direct_args, vec!["run", "Summarize CSV"]);

    assert_eq!(
        extract_session_id_from_stderr_line("  session: ses_abc123def456"),
        Some("ses_abc123def456".to_string())
    );
    assert_eq!(extract_session_id_from_stderr_line("other stderr line"), None);
    assert!(is_aegis_launcher_banner_line("Aegis · enforced (filesystem) · org/claude"));
    assert!(is_aegis_launcher_banner_line("  shadow: /tmp/shadow"));
    assert!(!is_aegis_launcher_banner_line("Error: rate limited"));
}

#[tokio::test]
async fn desktop_daemon_streams_aegis_run_output_and_handles_cow_diff_commit_and_rollback() {
    let tmp = tempfile::tempdir().unwrap();
    let rt = tmp.path().join("rt");
    let home = tmp.path().join("home");
    let ws_dir = tmp.path().join("non-git-ws");
    std::fs::create_dir_all(&ws_dir).unwrap();
    std::fs::write(ws_dir.join("note.md"), "Initial host line\n").unwrap();

    // Create mock executable aegis-os script that streams stdout chunks and prints a CoW session id.
    let mock_aegis = tmp.path().join("mock-aegis-os");
    let script = r#"#!/usr/bin/env bash
echo "Aegis · enforced (filesystem) · personal/claude" >&2
echo "  session: ses_streamtest01" >&2
echo "First streamed chunk"
sleep 0.45
echo "Second streamed chunk"
"#;
    std::fs::write(&mock_aegis, script).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&mock_aegis, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    // Seed a realistic CoW session under runtime_dir/sessions/ses_streamtest01 with shadow edits.
    let ses_id = "ses_streamtest01";
    let ses_dir = rt.join("sessions").join(ses_id);
    let cow_base = ses_dir.join("cow_workspace");
    let canon_ws = std::fs::canonicalize(&ws_dir).unwrap();
    let cow = CoWWorkspace::init(&canon_ws, &cow_base).await.unwrap();
    let shadow_dir = cow.shadow_root().to_path_buf();
    std::fs::write(shadow_dir.join("note.md"), "Initial host line\nUpdated by CoW shadow\n").unwrap();
    std::fs::write(
        ses_dir.join("session.json"),
        serde_json::to_vec_pretty(&json!({
            "session_id": ses_id,
            "workspace": canon_ws.display().to_string(),
            "shadow": shadow_dir.display().to_string(),
            "agent_home": ses_dir.join("agent_home").display().to_string(),
            "org_id": "personal",
            "agent_id": "claude",
            "mode": "implement",
            "enforcement": "enforced",
            "profile": "docs",
            "status": "exited",
            "created_at_ms": chrono::Utc::now().timestamp_millis(),
        }))
        .unwrap(),
    )
    .unwrap();

    let kernel = Arc::new(AegisRuntimeKernel::new(&rt).await.unwrap());
    let state = DesktopDaemonState {
        runtime_dir: rt.clone(),
        home_dir: home,
        human_token: "aht_stream_token".to_string(),
        simulate_tasks: false,
        aegis_bin: Some(mock_aegis),
        workspaces: Arc::new(RwLock::new(BTreeMap::new())),
        workspace_sessions: Arc::new(RwLock::new(HashMap::new())),
        tasks: Arc::new(RwLock::new(HashMap::new())),
        task_cancels: Arc::new(RwLock::new(HashMap::new())),
        task_notify: Arc::new(Notify::new()),
        task_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_DESKTOP_TASKS)),
        kernel,
    };
    let listener = bind_test_loopback_listener().await;
    let port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, build_desktop_router(state)).await;
    });

    let ws_dir_clone = ws_dir.clone();
    let rt_clone = rt.clone();
    let outcome = tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
        let base = format!("http://127.0.0.1:{port}");
        let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(10)).build();
        let auth = "Bearer aht_stream_token";

        let created: Value = agent
            .post(&format!("{base}/v1/workspaces"))
            .set("Authorization", auth)
            .send_json(json!({ "name": "NonGit", "path": ws_dir_clone }))?
            .into_json()?;
        let ws_id = created["workspace"]["id"].as_str().unwrap().to_string();

        // 1. Task runs via mock aegis-os wrapper, streams chunks incrementally, and extracts ses_streamtest01.
        let t_resp: Value = agent
            .post(&format!("{base}/v1/workspaces/{ws_id}/tasks"))
            .set("Authorization", auth)
            .send_json(json!({
                "role": "writer",
                "prompt": "Update note.md",
                "doc_refs": ["note.md"]
            }))?
            .into_json()?;
        assert_eq!(t_resp["task"]["enforcement"], "enforced");
        let task_id = t_resp["task"]["task_id"].as_str().unwrap().to_string();

        let mut steps = Vec::new();
        let mut after = 0usize;
        let mut final_status = String::new();
        for _ in 0..20 {
            let ev: Value = agent
                .get(&format!("{base}/v1/tasks/{task_id}/events?after={after}&wait_ms=800"))
                .set("Authorization", auth)
                .call()?
                .into_json()?;
            final_status = ev["status"].as_str().unwrap().to_string();
            if let Some(arr) = ev["events"].as_array() {
                steps.extend(arr.iter().cloned());
            }
            after = ev["next_after"].as_u64().unwrap_or(0) as usize;
            if final_status == "completed" || final_status == "failed" {
                break;
            }
        }
        assert_eq!(final_status, "completed");
        assert!(steps.iter().any(|s| s["kind"] == "session_started"));
        let output_steps: Vec<_> = steps.iter().filter(|s| s["kind"] == "output").collect();
        assert!(output_steps.len() >= 2, "expected incremental streaming steps, got {steps:?}");

        // 2. Sessions list route surfaces ses_streamtest01.
        let sessions_resp: Value = agent
            .get(&format!("{base}/v1/workspaces/{ws_id}/sessions"))
            .set("Authorization", auth)
            .call()?
            .into_json()?;
        assert_eq!(sessions_resp["sessions"][0]["session_id"], ses_id);

        // 3. Diff reads CoW shadow directly even though workspace has no .git directory.
        let diff: Value = agent
            .get(&format!("{base}/v1/workspaces/{ws_id}/diff"))
            .set("Authorization", auth)
            .call()?
            .into_json()?;
        assert_eq!(diff["source"], "cow_shadow");
        assert_eq!(diff["session_id"], ses_id);
        let ev_hash = diff["evidence_hash"].as_str().unwrap().to_string();
        assert!(diff["diff_text"].as_str().unwrap().contains("Updated by CoW shadow"));

        // 4. Stale expected_diff_hash fails TOCTOU check; valid hash lands CoW shadow to host.
        let bad_commit = agent
            .post(&format!("{base}/v1/workspaces/{ws_id}/commit"))
            .set("Authorization", auth)
            .send_json(json!({
                "session_id": ses_id,
                "expected_diff_hash": "sha256:0000000000000000"
            }));
        assert!(matches!(bad_commit, Err(ureq::Error::Status(400, _))));

        let ok_commit: Value = match agent
            .post(&format!("{base}/v1/workspaces/{ws_id}/commit"))
            .set("Authorization", auth)
            .send_json(json!({
                "session_id": ses_id,
                "expected_diff_hash": ev_hash
            }))
        {
            Ok(resp) => resp.into_json()?,
            Err(ureq::Error::Status(code, resp)) => {
                anyhow::bail!("commit failed with status {code}: {}", resp.into_string().unwrap_or_default());
            }
            Err(e) => return Err(e.into()),
        };
        assert_eq!(ok_commit["committed"], true);
        assert_eq!(ok_commit["source"], "cow_shadow");
        assert_eq!(
            std::fs::read_to_string(ws_dir_clone.join("note.md")).unwrap(),
            "Initial host line\nUpdated by CoW shadow\n"
        );

        // 5. Rollback on another CoW session discards its shadow without touching host.
        let ses2_id = "ses_discardtest02";
        let ses2_dir = rt_clone.join("sessions").join(ses2_id);
        let cow2 = ses2_dir.join("cow_workspace");
        let shadow2 = cow2.join("upper_workspace");
        std::fs::create_dir_all(&shadow2).unwrap();
        std::fs::write(shadow2.join("note.md"), "SHOULD BE DISCARDED\n").unwrap();
        std::fs::write(
            ses2_dir.join("session.json"),
            serde_json::to_vec_pretty(&json!({
                "session_id": ses2_id,
                "workspace": std::fs::canonicalize(&ws_dir_clone).unwrap().display().to_string(),
                "shadow": shadow2.display().to_string(),
                "agent_home": ses2_dir.join("agent_home").display().to_string(),
                "org_id": "personal",
                "agent_id": "claude",
                "mode": "implement",
                "status": "exited",
                "created_at_ms": chrono::Utc::now().timestamp_millis() + 1000,
            }))
            .unwrap(),
        )
        .unwrap();

        let rb: Value = agent
            .post(&format!("{base}/v1/workspaces/{ws_id}/rollback"))
            .set("Authorization", auth)
            .send_json(json!({ "session_id": ses2_id }))?
            .into_json()?;
        assert_eq!(rb["ok"], true);
        assert_eq!(rb["source"], "cow_shadow");
        assert_eq!(rb["session_id"], ses2_id);
        assert!(!ses2_dir.exists());
        assert_eq!(
            std::fs::read_to_string(ws_dir_clone.join("note.md")).unwrap(),
            "Initial host line\nUpdated by CoW shadow\n"
        );

        // 6. Unsafe home/root rejection & workspace delete
        let bad_home = agent
            .post(&format!("{base}/v1/workspaces"))
            .set("Authorization", auth)
            .send_json(json!({ "path": tmp.path().join("home") }));
        assert!(matches!(bad_home, Err(ureq::Error::Status(400, _))));

        let del_resp: Value = agent
            .delete(&format!("{base}/v1/workspaces/{ws_id}"))
            .set("Authorization", auth)
            .call()?
            .into_json()?;
        assert_eq!(del_resp["ok"], true);
        assert_eq!(del_resp["removed_id"], ws_id);

        let del_again = agent
            .delete(&format!("{base}/v1/workspaces/{ws_id}"))
            .set("Authorization", auth)
            .call();
        assert!(matches!(del_again, Err(ureq::Error::Status(404, _))));

        Ok(())
    })
    .await
    .unwrap();

    srv.abort();
    outcome.unwrap();
}

#[tokio::test]
async fn workspace_registry_prunes_home_and_root_entries() {
    let tmp = tempfile::tempdir().unwrap();
    let rt = tmp.path().join("rt");
    let home = tmp.path().join("home");
    let proj = home.join("my-project");
    std::fs::create_dir_all(&proj).unwrap();

    assert!(is_unsafe_workspace_root(&home, &home));
    assert!(is_unsafe_workspace_root(Path::new("/"), &home));
    assert!(!is_unsafe_workspace_root(&proj, &home));

    let kernel = Arc::new(AegisRuntimeKernel::new(&rt).await.unwrap());
    let state = DesktopDaemonState {
        runtime_dir: rt.clone(),
        home_dir: home.clone(),
        human_token: "aht_prune".to_string(),
        simulate_tasks: true,
        aegis_bin: None,
        workspaces: Arc::new(RwLock::new(BTreeMap::new())),
        workspace_sessions: Arc::new(RwLock::new(HashMap::new())),
        tasks: Arc::new(RwLock::new(HashMap::new())),
        task_cancels: Arc::new(RwLock::new(HashMap::new())),
        task_notify: Arc::new(Notify::new()),
        task_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_DESKTOP_TASKS)),
        kernel,
    };

    let reg_path = state.registry_path();
    std::fs::create_dir_all(reg_path.parent().unwrap()).unwrap();
    std::fs::write(
        &reg_path,
        serde_json::to_vec_pretty(&json!([
            {
                "id": workspace_id_for_path(&home),
                "name": "home",
                "org_id": "personal",
                "path": home,
                "mode": "local",
                "created_at": "2026-11-25T00:00:00Z"
            },
            {
                "id": workspace_id_for_path(&proj),
                "name": "my-project",
                "org_id": "personal",
                "path": proj,
                "mode": "local",
                "created_at": "2026-11-25T00:00:00Z"
            }
        ]))
        .unwrap(),
    )
    .unwrap();

    state.load_workspace_registry().await.unwrap();
    let ws_map = state.workspaces.read().await;
    assert_eq!(ws_map.len(), 1);
    assert!(ws_map.values().all(|w| w.name == "my-project"));

    let rewritten: Vec<Value> =
        serde_json::from_slice(&std::fs::read(&reg_path).unwrap()).unwrap();
    assert_eq!(rewritten.len(), 1);
    assert_eq!(rewritten[0]["name"], "my-project");
}

#[test]
fn infer_single_child_repo_scopes_umbrella_refs_cleanly() {
    let make_ws = |is_git_repo: bool, repos: &[&str]| DesktopWorkspace {
        id: "ws_test".to_string(),
        name: "aegisdesktop".to_string(),
        org_id: "personal".to_string(),
        path: PathBuf::from("/tmp/aegisdesktop"),
        mode: "local".to_string(),
        is_git_repo,
        child_repos: repos
            .iter()
            .map(|r| ChildRepoSummary {
                name: (*r).to_string(),
                rel_path: (*r).to_string(),
                path: PathBuf::from(format!("/tmp/aegisdesktop/{r}")),
                branch: Some("main".to_string()),
            })
            .collect(),
        sync_policy: SyncPolicy::default(),
        created_at: "2026-11-25T00:00:00Z".to_string(),
    };

    let multi = make_ws(false, &["aegis-desktop", "aegis-os"]);
    assert_eq!(
        infer_single_child_repo_for_refs(&multi, &["@aegis-desktop/README.md".to_string()]),
        Some(("aegis-desktop".to_string(), vec!["README.md".to_string()]))
    );
    assert_eq!(
        infer_single_child_repo_for_refs(
            &multi,
            &[
                "aegis-desktop/README.md".to_string(),
                "aegis-os/Cargo.toml".to_string(),
            ],
        ),
        None
    );
    assert_eq!(infer_single_child_repo_for_refs(&multi, &[]), None);

    let single = make_ws(false, &["sole-repo"]);
    assert_eq!(
        infer_single_child_repo_for_refs(&single, &[]),
        Some(("sole-repo".to_string(), vec![]))
    );

    let git_root = make_ws(true, &["submodule-a"]);
    assert_eq!(
        infer_single_child_repo_for_refs(&git_root, &["submodule-a/README.md".to_string()]),
        None
    );
}

fn write_test_bytes(path: &Path, len: usize, fill: u8) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, vec![fill; len]).unwrap();
}

#[tokio::test]
async fn desktop_daemon_disk_endpoints_require_auth_and_enforce_safe_gc_defaults() {
    let tmp = tempfile::tempdir().unwrap();
    let raw_rt = tmp.path().join("rt");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&raw_rt).unwrap();
    let rt = std::fs::canonicalize(&raw_rt).unwrap();

    let kernel = Arc::new(AegisRuntimeKernel::new(&rt).await.unwrap());

    // Seed protected runtime state that `gc` must preserve.
    let master_key = rt.join("keys/master.key");
    let policy_state = rt.join("policy_state.json");
    write_test_bytes(&master_key, 64, b'K');
    write_test_bytes(&policy_state, 32, b'P');

    // Register a live agent peer pointing at our active test PID.
    let live_id = AgentIdentity::new("personal", "agy-live", "worker");
    kernel.ipc.register_peer(&live_id, vec![]).await.unwrap();
    kernel
        .ipc
        .update_peer_metadata(
            &live_id,
            Some("agy".to_string()),
            Some(std::process::id()),
            None,
            None,
        )
        .await
        .unwrap();

    let live_cache = rt.join("orgs/personal/agents/agy-live/home/cargo_target/live.rlib");
    let live_tmp = rt.join("orgs/personal/agents/agy-live/home/tmp/scratch.txt");
    write_test_bytes(&live_cache, 1024, b'L');
    write_test_bytes(&live_tmp, 256, b'S');

    // Seed an offline agent's cache, tmp, and bg_jobs directories.
    let offline_agent_dir = rt.join("orgs/personal/agents/agy-offline");
    let offline_cargo = offline_agent_dir.join("home/cargo_target/old.rlib");
    let offline_deps = offline_agent_dir.join("home/deps/cache/pkg.tgz");
    let offline_tmp = offline_agent_dir.join("home/tmp/tmp.bin");
    let offline_bg = offline_agent_dir.join("home/bg_jobs/job1.log");
    write_test_bytes(&offline_cargo, 2048, b'C');
    write_test_bytes(&offline_deps, 512, b'D');
    write_test_bytes(&offline_tmp, 300, b'T');
    write_test_bytes(&offline_bg, 200, b'B');

    let state = DesktopDaemonState {
        runtime_dir: rt.clone(),
        home_dir: home,
        human_token: "aht_disk_token_123".to_string(),
        simulate_tasks: true,
        aegis_bin: None,
        workspaces: Arc::new(RwLock::new(BTreeMap::new())),
        workspace_sessions: Arc::new(RwLock::new(HashMap::new())),
        tasks: Arc::new(RwLock::new(HashMap::new())),
        task_cancels: Arc::new(RwLock::new(HashMap::new())),
        task_notify: Arc::new(Notify::new()),
        task_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_DESKTOP_TASKS)),
        kernel,
    };
    let listener = bind_test_loopback_listener().await;
    let port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, build_desktop_router(state)).await;
    });

    let rt_clone = rt.clone();
    let outcome = tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
        let base = format!("http://127.0.0.1:{port}");
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(5))
            .max_idle_connections_per_host(0)
            .build();
        let auth_hdr = "Bearer aht_disk_token_123";

        // 1. Missing or invalid bearer token returns 401 Unauthorized.
        let unauth_disk = agent.get(&format!("{base}/v1/disk")).call();
        assert!(matches!(unauth_disk, Err(ureq::Error::Status(401, _))));

        let bad_auth_disk = agent
            .get(&format!("{base}/v1/disk"))
            .set("Authorization", "Bearer wrong_token")
            .call();
        assert!(matches!(bad_auth_disk, Err(ureq::Error::Status(401, _))));

        let unauth_gc = agent.post(&format!("{base}/v1/disk/gc")).call();
        assert!(matches!(unauth_gc, Err(ureq::Error::Status(401, _))));

        let unauth_gc_json = agent
            .post(&format!("{base}/v1/disk/gc"))
            .send_json(json!({ "older_than_days": 0, "apply": true }));
        assert!(matches!(unauth_gc_json, Err(ureq::Error::Status(401, _))));

        // 2. Authenticated GET /v1/disk returns 200 OK with expected byte counts.
        let disk_resp = agent
            .get(&format!("{base}/v1/disk"))
            .set("Authorization", auth_hdr)
            .call()?;
        assert_eq!(disk_resp.status(), 200);
        let disk: crate::disk::DiskReport = disk_resp.into_json()?;
        assert!(disk.live_agents.contains(&"personal/agy-live".to_string()));
        assert_eq!(disk.agent_cache_bytes, 1024 + 2048 + 512);
        assert_eq!(disk.agent_tmp_bytes, 256 + 300);
        assert_eq!(disk.agent_bg_jobs_bytes, 200);
        assert!(disk.protected_bytes >= 64 + 32);
        assert!(disk.host_ssd_bytes >= 1024 + 2048 + 512 + 256 + 300 + 200 + 64 + 32);

        // 3. POST /v1/disk/gc with empty body defaults to safe non-destructive dry-run.
        let gc_empty_resp = agent
            .post(&format!("{base}/v1/disk/gc"))
            .set("Authorization", auth_hdr)
            .call()?;
        assert_eq!(gc_empty_resp.status(), 200);
        let gc_empty: crate::disk::GcReport = gc_empty_resp.into_json()?;
        assert!(gc_empty.dry_run);
        assert_eq!(
            gc_empty.older_than_days,
            crate::disk::DEFAULT_GC_OLDER_THAN_DAYS
        );
        assert!(!gc_empty.include_shadows);
        assert!(!gc_empty.force_dirty);
        assert!(!gc_empty.compact_vaults);
        assert_eq!(gc_empty.reclaimed_bytes, 0);
        assert!(offline_cargo.exists());

        // 4. POST /v1/disk/gc with `{}` also defaults to safe dry-run.
        let gc_obj_resp = agent
            .post(&format!("{base}/v1/disk/gc"))
            .set("Authorization", auth_hdr)
            .send_json(json!({}))?;
        assert_eq!(gc_obj_resp.status(), 200);
        let gc_obj: crate::disk::GcReport = gc_obj_resp.into_json()?;
        assert!(gc_obj.dry_run);
        assert_eq!(
            gc_obj.older_than_days,
            crate::disk::DEFAULT_GC_OLDER_THAN_DAYS
        );
        assert_eq!(gc_obj.reclaimed_bytes, 0);
        assert!(offline_cargo.exists());

        // 5. POST /v1/disk/gc with `{ "older_than_days": 0 }` (omitted `apply`) stays dry-run.
        let expected_offline_bytes = 2048 + 512 + 300 + 200;
        let gc_preview_resp = agent
            .post(&format!("{base}/v1/disk/gc"))
            .set("Authorization", auth_hdr)
            .send_json(json!({ "older_than_days": 0 }))?;
        assert_eq!(gc_preview_resp.status(), 200);
        let gc_preview: crate::disk::GcReport = gc_preview_resp.into_json()?;
        assert!(gc_preview.dry_run);
        assert_eq!(gc_preview.older_than_days, 0);
        assert_eq!(gc_preview.reclaimable_bytes, expected_offline_bytes);
        assert_eq!(gc_preview.reclaimed_bytes, 0);
        assert!(offline_cargo.exists());

        // 6. Malformed JSON or invalid field types return 400 Bad Request without mutating disk.
        let bad_json = agent
            .post(&format!("{base}/v1/disk/gc"))
            .set("Authorization", auth_hdr)
            .set("Content-Type", "application/json")
            .send_string("{not-valid-json");
        assert!(matches!(bad_json, Err(ureq::Error::Status(400, _))));

        let bad_type = agent
            .post(&format!("{base}/v1/disk/gc"))
            .set("Authorization", auth_hdr)
            .send_json(json!({ "apply": "yes" }));
        assert!(matches!(bad_type, Err(ureq::Error::Status(400, _))));
        assert!(offline_cargo.exists());

        // 7. POST /v1/disk/gc with `{ "older_than_days": 0, "apply": true }` reclaims offline
        //    caches while preserving live agent caches and protected files.
        let gc_apply_resp = agent
            .post(&format!("{base}/v1/disk/gc"))
            .set("Authorization", auth_hdr)
            .send_json(json!({ "older_than_days": 0, "apply": true }))?;
        assert_eq!(gc_apply_resp.status(), 200);
        let gc_apply: crate::disk::GcReport = gc_apply_resp.into_json()?;
        assert!(!gc_apply.dry_run);
        assert_eq!(gc_apply.older_than_days, 0);
        assert_eq!(gc_apply.reclaimable_bytes, expected_offline_bytes);
        assert_eq!(gc_apply.reclaimed_bytes, expected_offline_bytes);

        assert!(!offline_cargo.exists());
        assert!(!offline_deps.exists());
        assert!(!offline_tmp.exists());
        assert!(!offline_bg.exists());

        assert!(live_cache.exists());
        assert!(live_tmp.exists());
        assert!(master_key.exists());
        assert!(policy_state.exists());
        assert!(rt_clone.join("ipc_state.json").exists());

        // 8. Subsequent GET /v1/disk reflects the reclaimed offline cache bytes.
        let disk_after: crate::disk::DiskReport = agent
            .get(&format!("{base}/v1/disk"))
            .set("Authorization", auth_hdr)
            .call()?
            .into_json()?;
        assert_eq!(disk_after.agent_cache_bytes, 1024);
        assert_eq!(disk_after.agent_tmp_bytes, 256);
        assert_eq!(disk_after.agent_bg_jobs_bytes, 0);

        Ok(())
    })
    .await
    .unwrap();

    srv.abort();
    outcome.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn phase3_desktop_daemon_blocks_nested_symlink_escape_dotenv_git_and_non_loopback_host() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let tmp = tempfile::tempdir().unwrap();
    let rt = tmp.path().join("rt");
    let home = tmp.path().join("home");
    let ws_dir = tmp.path().join("ws");
    let outside_dir = tmp.path().join("outside");
    std::fs::create_dir_all(&ws_dir).unwrap();
    std::fs::create_dir_all(&outside_dir).unwrap();
    std::fs::write(outside_dir.join("secret.txt"), "outside-secret").unwrap();
    std::fs::write(ws_dir.join(".env"), "API_KEY=secret\n").unwrap();
    std::fs::create_dir_all(ws_dir.join(".git")).unwrap();
    std::fs::write(ws_dir.join(".git/config"), "[core]\n").unwrap();
    std::os::unix::fs::symlink(&outside_dir, ws_dir.join("link")).unwrap();

    let kernel = Arc::new(AegisRuntimeKernel::new(&rt).await.unwrap());
    let state = DesktopDaemonState {
        runtime_dir: rt,
        home_dir: home,
        human_token: "aht_phase3_token".to_string(),
        simulate_tasks: true,
        aegis_bin: None,
        workspaces: Arc::new(RwLock::new(BTreeMap::new())),
        workspace_sessions: Arc::new(RwLock::new(HashMap::new())),
        tasks: Arc::new(RwLock::new(HashMap::new())),
        task_cancels: Arc::new(RwLock::new(HashMap::new())),
        task_notify: Arc::new(Notify::new()),
        task_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_DESKTOP_TASKS)),
        kernel,
    };
    let listener = bind_test_loopback_listener().await;
    let port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, build_desktop_router(state)).await;
    });

    let ws_dir_clone = ws_dir.clone();
    let outside_clone = outside_dir.clone();
    let ws_id = tokio::task::spawn_blocking(move || -> anyhow::Result<String> {
        let base = format!("http://127.0.0.1:{port}");
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(5))
            .max_idle_connections_per_host(0)
            .build();
        let auth = "Bearer aht_phase3_token";

        let created: Value = agent
            .post(&format!("{base}/v1/workspaces"))
            .set("Authorization", auth)
            .send_json(json!({ "name": "Phase3", "path": ws_dir_clone }))?
            .into_json()?;
        let ws_id = created["workspace"]["id"].as_str().unwrap().to_string();

        // 1. Multi-level non-existent parent symlink escape on PUT must return 403 and not create outside file.
        let escape_put = agent
            .put(&format!("{base}/v1/workspaces/{ws_id}/file"))
            .set("Authorization", auth)
            .send_json(json!({ "path": "link/new_sub/pwn.txt", "content": "pwned" }));
        assert!(
            matches!(escape_put, Err(ureq::Error::Status(403, _))),
            "expected 403 for symlink escape PUT, got {escape_put:?}"
        );
        assert!(!outside_clone.join("new_sub/pwn.txt").exists());
        assert!(!outside_clone.join("new_sub").exists());

        // Also verify GET through symlink is forbidden.
        let escape_get = agent
            .get(&format!("{base}/v1/workspaces/{ws_id}/file?path=link/secret.txt"))
            .set("Authorization", auth)
            .call();
        assert!(
            matches!(escape_get, Err(ureq::Error::Status(403, _))),
            "expected 403 for symlink escape GET, got {escape_get:?}"
        );

        // 2. .env and .git/config PUT and GET must return 403 Forbidden.
        for sensitive in [".env", ".git/config"] {
            let get_res = agent
                .get(&format!("{base}/v1/workspaces/{ws_id}/file?path={sensitive}"))
                .set("Authorization", auth)
                .call();
            assert!(
                matches!(get_res, Err(ureq::Error::Status(403, _))),
                "expected 403 for GET {sensitive}, got {get_res:?}"
            );
            let put_res = agent
                .put(&format!("{base}/v1/workspaces/{ws_id}/file"))
                .set("Authorization", auth)
                .send_json(json!({ "path": sensitive, "content": "overwritten" }));
            assert!(
                matches!(put_res, Err(ureq::Error::Status(403, _))),
                "expected 403 for PUT {sensitive}, got {put_res:?}"
            );
        }

        Ok(ws_id)
    })
    .await
    .unwrap()
    .unwrap();
    assert!(!ws_id.is_empty());

    // 3. Raw TCP request with non-loopback Host header and valid Bearer human_token -> 403 Forbidden.
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let req = "GET /v1/health HTTP/1.1\r\nHost: evil.example.com\r\nAuthorization: Bearer aht_phase3_token\r\nConnection: close\r\n\r\n";
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.unwrap();
    let resp_str = String::from_utf8_lossy(&resp);
    assert!(
        resp_str.starts_with("HTTP/1.1 403"),
        "expected 403 Forbidden for non-loopback Host, got:\n{resp_str}"
    );
    assert!(
        resp_str.contains("loopback Host header required"),
        "expected loopback Host error message, got:\n{resp_str}"
    );

    // 4. Missing Host header with valid Bearer human_token -> 403 Forbidden.
    let mut s_no_host = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let req_no_host = "GET /v1/health HTTP/1.1\r\nAuthorization: Bearer aht_phase3_token\r\nConnection: close\r\n\r\n";
    s_no_host.write_all(req_no_host.as_bytes()).await.unwrap();
    s_no_host.flush().await.unwrap();
    let mut resp_no_host = Vec::new();
    s_no_host.read_to_end(&mut resp_no_host).await.unwrap();
    let resp_no_host_str = String::from_utf8_lossy(&resp_no_host);
    assert!(
        resp_no_host_str.starts_with("HTTP/1.1 403"),
        "expected 403 Forbidden for missing Host, got:\n{resp_no_host_str}"
    );

    // 5. Duplicate Host header with valid Bearer human_token -> 403 Forbidden.
    let mut s_dup_host = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let req_dup_host = format!(
        "GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nHost: evil.example.com\r\nAuthorization: Bearer aht_phase3_token\r\nConnection: close\r\n\r\n"
    );
    s_dup_host.write_all(req_dup_host.as_bytes()).await.unwrap();
    s_dup_host.flush().await.unwrap();
    let mut resp_dup_host = Vec::new();
    s_dup_host.read_to_end(&mut resp_dup_host).await.unwrap();
    let resp_dup_host_str = String::from_utf8_lossy(&resp_dup_host);
    assert!(
        resp_dup_host_str.starts_with("HTTP/1.1 403"),
        "expected 403 Forbidden for duplicate Host, got:\n{resp_dup_host_str}"
    );

    srv.abort();
}

#[test]
fn filter_bundle_by_sync_policy_separates_modes_and_excludes_local_only() {
    let policy = SyncPolicy {
        default_mode: SyncMode::CloudCrdt,
        rules: vec![
            SyncRule {
                path_prefix: "raw_data".to_string(),
                mode: SyncMode::LocalOnly,
            },
            SyncRule {
                path_prefix: "raw_data/summary".to_string(),
                mode: SyncMode::CloudBlob,
            },
            SyncRule {
                path_prefix: "assets".to_string(),
                mode: SyncMode::CloudBlob,
            },
        ],
    };
    let files = vec![
        aos_mcp_gateway::paas::SourceFileEntry {
            path: "src/lib.rs".to_string(),
            content: "pub fn ok() {}\n".to_string(),
            deleted: false,
        },
        aos_mcp_gateway::paas::SourceFileEntry {
            path: "drafts/intro.md".to_string(),
            content: "# Intro\n".to_string(),
            deleted: false,
        },
        aos_mcp_gateway::paas::SourceFileEntry {
            path: "raw_data/patients.csv".to_string(),
            content: "id,name\n1,alice\n".to_string(),
            deleted: false,
        },
        aos_mcp_gateway::paas::SourceFileEntry {
            path: "raw_data/summary/report.md".to_string(),
            content: "# Summary\n".to_string(),
            deleted: false,
        },
        aos_mcp_gateway::paas::SourceFileEntry {
            path: "assets/diagram.svg".to_string(),
            content: "<svg/>".to_string(),
            deleted: false,
        },
    ];

    let (filtered, stats) = filter_bundle_by_sync_policy(files, &policy);
    let kept_paths: Vec<&str> = filtered.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(
        kept_paths,
        vec![
            "src/lib.rs",
            "drafts/intro.md",
            "raw_data/summary/report.md",
            "assets/diagram.svg"
        ]
    );
    assert_eq!(
        stats,
        SyncFilterStats {
            cloud_crdt: 2,
            cloud_blob: 2,
            skipped_local_only: 1,
        }
    );
}

#[tokio::test]
async fn desktop_daemon_cloud_status_and_sync_respect_auth_binding_and_sync_policy() {
    let tmp = tempfile::tempdir().unwrap();
    let rt = tmp.path().join("rt");
    let home = tmp.path().join("home");
    let ws_dir = tmp.path().join("cloud-ws");
    std::fs::create_dir_all(ws_dir.join("raw_data/summary")).unwrap();
    std::fs::create_dir_all(&rt).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    std::fs::write(ws_dir.join("notes.md"), "# Notes\n").unwrap();
    std::fs::write(ws_dir.join("raw_data/secret.csv"), "id,ssn\n1,000\n").unwrap();
    std::fs::write(
        ws_dir.join("raw_data/summary/findings.md"),
        "# Findings\n",
    )
    .unwrap();

    let kernel = Arc::new(AegisRuntimeKernel::new(&rt).await.unwrap());
    let state = DesktopDaemonState {
        runtime_dir: rt.clone(),
        home_dir: home,
        human_token: "aht_cloud_test_token".to_string(),
        simulate_tasks: true,
        aegis_bin: None,
        workspaces: Arc::new(RwLock::new(BTreeMap::new())),
        workspace_sessions: Arc::new(RwLock::new(HashMap::new())),
        tasks: Arc::new(RwLock::new(HashMap::new())),
        task_cancels: Arc::new(RwLock::new(HashMap::new())),
        task_notify: Arc::new(Notify::new()),
        task_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_DESKTOP_TASKS)),
        kernel,
    };
    let listener = bind_test_loopback_listener().await;
    let port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, build_desktop_router(state)).await;
    });

    // Allocate an unused loopback port for offline status check.
    let dead_port = {
        let dead_listener = bind_test_loopback_listener().await;
        dead_listener.local_addr().unwrap().port()
    };

    // Start a mock Aegis Cloud HTTP server on an isolated loopback port.
    let uploaded_paths: Arc<std::sync::Mutex<Vec<String>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let uploaded_paths_srv = uploaded_paths.clone();
    let cloud_router = Router::new()
        .route(
            "/v1/status",
            get(|| async { Json(json!({ "status": "healthy", "tier": "pro" })) }),
        )
        .route(
            "/v1/workspaces/sync-up",
            post(move |Json(body): Json<Value>| {
                let uploaded_paths_srv = uploaded_paths_srv.clone();
                async move {
                    let files = body["files"].as_array().cloned().unwrap_or_default();
                    let mut guard = uploaded_paths_srv.lock().unwrap();
                    for f in &files {
                        if let Some(p) = f["path"].as_str() {
                            guard.push(p.to_string());
                        }
                    }
                    Json(json!({
                        "status": "synced_up",
                        "received_files": files.len(),
                    }))
                }
            }),
        );
    let cloud_listener = bind_test_loopback_listener().await;
    let cloud_port = cloud_listener.local_addr().unwrap().port();
    let cloud_srv = tokio::spawn(async move {
        let _ = axum::serve(cloud_listener, cloud_router).await;
    });

    let ws_dir_clone = ws_dir.clone();
    let rt_clone = rt.clone();
    tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
        let base = format!("http://127.0.0.1:{port}");
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(5))
            .max_idle_connections_per_host(0)
            .build();
        let auth = "Bearer aht_cloud_test_token";

        let created: Value = agent
            .post(&format!("{base}/v1/workspaces"))
            .set("Authorization", auth)
            .send_json(json!({
                "name": "CloudProject",
                "path": ws_dir_clone,
                "mode": "cloud"
            }))?
            .into_json()?;
        let ws_id = created["workspace"]["id"].as_str().unwrap().to_string();
        assert_eq!(created["workspace"]["mode"], "cloud");

        // 1. Both new routes must enforce require_human_token (401 without token).
        let unauth_status = agent
            .get(&format!("{base}/v1/workspaces/{ws_id}/cloud-status"))
            .call();
        assert!(
            matches!(unauth_status, Err(ureq::Error::Status(401, _))),
            "expected 401 on cloud-status without token, got {unauth_status:?}"
        );
        let unauth_sync = agent
            .post(&format!("{base}/v1/workspaces/{ws_id}/cloud-sync"))
            .send_json(json!({}));
        assert!(
            matches!(unauth_sync, Err(ureq::Error::Status(401, _))),
            "expected 401 on cloud-sync without token, got {unauth_sync:?}"
        );

        // 2. Configure sync policy: default CloudCrdt, raw_data LocalOnly, raw_data/summary CloudBlob.
        let _policy_resp: Value = agent
            .request("PATCH", &format!("{base}/v1/workspaces/{ws_id}/sync-policy"))
            .set("Authorization", auth)
            .send_json(json!({
                "default_mode": "cloud_crdt",
                "rules": [
                    { "path_prefix": "raw_data", "mode": "local_only" },
                    { "path_prefix": "raw_data/summary", "mode": "cloud_blob" }
                ]
            }))?
            .into_json()?;

        // 3. Unbound workspace -> cloud-status reports cloud_bound: false; cloud-sync returns 400.
        let unbound_status: Value = agent
            .get(&format!("{base}/v1/workspaces/{ws_id}/cloud-status"))
            .set("Authorization", auth)
            .call()?
            .into_json()?;
        assert_eq!(unbound_status["workspace_id"], ws_id);
        assert_eq!(unbound_status["mode"], "cloud");
        assert_eq!(unbound_status["cloud_bound"], false);
        assert!(unbound_status["cloud_endpoint"].is_null());

        let unbound_sync = agent
            .post(&format!("{base}/v1/workspaces/{ws_id}/cloud-sync"))
            .set("Authorization", auth)
            .send_json(json!({}));
        match unbound_sync {
            Err(ureq::Error::Status(400, resp)) => {
                let body: Value = resp.into_json()?;
                assert_eq!(body["error"], "workspace is not bound to Aegis Cloud");
            }
            other => panic!("expected 400 Bad Request when unbound, got {other:?}"),
        }

        // 4. Bound to an offline endpoint -> cloud-status returns 200 with remote_error (not 500).
        let offline_store = crate::cloud::client::CloudBindingsStore {
            auth: None,
            bindings: vec![crate::cloud::client::CloudWorkspaceBinding {
                local_workspace: ws_dir_clone.to_string_lossy().to_string(),
                endpoint: format!("http://127.0.0.1:{dead_port}"),
                api_key: "ak_live_test_offline".to_string(),
                org_id: "org-test".to_string(),
                workspace_id: "ws-cloud-offline".to_string(),
                default_agent_id: "agy-agent".to_string(),
                enabled: true,
                updated_at_ms: 1,
            }],
            pending_claim_token: None,
        };
        crate::cloud::client::save_store(&rt_clone, &offline_store)?;

        let offline_status: Value = agent
            .get(&format!("{base}/v1/workspaces/{ws_id}/cloud-status"))
            .set("Authorization", auth)
            .call()?
            .into_json()?;
        assert_eq!(offline_status["cloud_bound"], true);
        assert!(offline_status["remote_status"].is_null());
        assert!(
            offline_status["remote_error"]
                .as_str()
                .is_some_and(|s| !s.is_empty()),
            "expected non-empty remote_error when offline, got {offline_status:?}"
        );

        // 5. Bound to live mock cloud server -> cloud-status succeeds & cloud-sync filters LocalOnly.
        let live_store = crate::cloud::client::CloudBindingsStore {
            auth: None,
            bindings: vec![crate::cloud::client::CloudWorkspaceBinding {
                local_workspace: ws_dir_clone.to_string_lossy().to_string(),
                endpoint: format!("http://127.0.0.1:{cloud_port}"),
                api_key: "ak_live_test_live".to_string(),
                org_id: "org-test".to_string(),
                workspace_id: "ws-cloud-test".to_string(),
                default_agent_id: "agy-agent".to_string(),
                enabled: true,
                updated_at_ms: 2,
            }],
            pending_claim_token: None,
        };
        crate::cloud::client::save_store(&rt_clone, &live_store)?;

        let live_status: Value = agent
            .get(&format!("{base}/v1/workspaces/{ws_id}/cloud-status"))
            .set("Authorization", auth)
            .call()?
            .into_json()?;
        assert_eq!(live_status["cloud_bound"], true);
        assert_eq!(
            live_status["cloud_endpoint"],
            format!("http://127.0.0.1:{cloud_port}")
        );
        assert_eq!(live_status["cloud_org_id"], "org-test");
        assert_eq!(live_status["cloud_workspace_id"], "ws-cloud-test");
        assert_eq!(live_status["remote_status"]["status"], "healthy");
        assert!(live_status["remote_error"].is_null());

        let sync_resp: Value = agent
            .post(&format!("{base}/v1/workspaces/{ws_id}/cloud-sync"))
            .set("Authorization", auth)
            .send_json(json!({}))?
            .into_json()?;
        assert_eq!(sync_resp["status"], "synced");
        assert_eq!(sync_resp["uploaded_files_count"], 2);
        assert_eq!(sync_resp["cloud_crdt_count"], 1);
        assert_eq!(sync_resp["cloud_blob_count"], 1);
        assert_eq!(sync_resp["skipped_local_only_count"], 1);
        assert_eq!(sync_resp["remote"]["status"], "synced_up");
        assert_eq!(sync_resp["remote"]["received_files"], 2);

        Ok(())
    })
    .await
    .unwrap()
    .unwrap();

    let uploaded = uploaded_paths.lock().unwrap().clone();
    assert_eq!(
        uploaded,
        vec![
            "notes.md".to_string(),
            "raw_data/summary/findings.md".to_string()
        ]
    );

    cloud_srv.abort();
    srv.abort();
}

#[tokio::test]
async fn execute_desktop_task_cloud_preflight_respects_simulate_tasks_and_records_cloud_sync_step()
{
    let tmp = tempfile::tempdir().unwrap();
    let rt = tmp.path().join("rt");
    let home = tmp.path().join("home");
    let ws_dir = tmp.path().join("cloud-task-ws");
    std::fs::create_dir_all(ws_dir.join("raw_data")).unwrap();
    std::fs::create_dir_all(&rt).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    std::fs::write(ws_dir.join("notes.md"), "# Notes\n").unwrap();
    std::fs::write(ws_dir.join("raw_data/secret.csv"), "secret\n").unwrap();

    let sync_calls: Arc<std::sync::Mutex<Vec<Vec<String>>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let sync_calls_srv = sync_calls.clone();
    let cloud_router = Router::new().route(
        "/v1/workspaces/sync-up",
        post(move |Json(body): Json<Value>| {
            let sync_calls_srv = sync_calls_srv.clone();
            async move {
                let paths: Vec<String> = body["files"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|f| f["path"].as_str().map(str::to_string))
                    .collect();
                let count = paths.len();
                sync_calls_srv.lock().unwrap().push(paths);
                Json(json!({ "status": "synced_up", "received_files": count }))
            }
        }),
    );
    let cloud_listener = bind_test_loopback_listener().await;
    let cloud_port = cloud_listener.local_addr().unwrap().port();
    let cloud_srv = tokio::spawn(async move {
        let _ = axum::serve(cloud_listener, cloud_router).await;
    });

    let canon_ws = std::fs::canonicalize(&ws_dir).unwrap();
    let ws_id = workspace_id_for_path(&canon_ws);
    let ws = DesktopWorkspace {
        id: ws_id.clone(),
        name: "CloudTaskWs".to_string(),
        org_id: "org-test".to_string(),
        path: canon_ws.clone(),
        mode: "cloud".to_string(),
        is_git_repo: false,
        child_repos: Vec::new(),
        sync_policy: SyncPolicy {
            default_mode: SyncMode::CloudCrdt,
            rules: vec![SyncRule {
                path_prefix: "raw_data".to_string(),
                mode: SyncMode::LocalOnly,
            }],
        },
        created_at: Utc::now().to_rfc3339(),
    };

    let store = crate::cloud::client::CloudBindingsStore {
        auth: None,
        bindings: vec![crate::cloud::client::CloudWorkspaceBinding {
            local_workspace: canon_ws.to_string_lossy().to_string(),
            endpoint: format!("http://127.0.0.1:{cloud_port}"),
            api_key: "ak_live_task_test".to_string(),
            org_id: "org-test".to_string(),
            workspace_id: "ws-cloud-task".to_string(),
            default_agent_id: "agy-agent".to_string(),
            enabled: true,
            updated_at_ms: 1,
        }],
        pending_claim_token: None,
    };
    crate::cloud::client::save_store(&rt, &store).unwrap();

    let kernel = Arc::new(AegisRuntimeKernel::new(&rt).await.unwrap());
    let mut state = DesktopDaemonState {
        runtime_dir: rt.clone(),
        home_dir: home,
        human_token: "aht_cloud_task_token".to_string(),
        simulate_tasks: true,
        aegis_bin: None,
        workspaces: Arc::new(RwLock::new(BTreeMap::new())),
        workspace_sessions: Arc::new(RwLock::new(HashMap::new())),
        tasks: Arc::new(RwLock::new(HashMap::new())),
        task_cancels: Arc::new(RwLock::new(HashMap::new())),
        task_notify: Arc::new(Notify::new()),
        task_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_DESKTOP_TASKS)),
        kernel,
    };
    state.workspaces.write().await.insert(ws_id.clone(), ws);

    // 1. simulate_tasks: true MUST never touch the network.
    let sim_task_id = "tsk_sim_cloud".to_string();
    state.tasks.write().await.insert(
        sim_task_id.clone(),
        DesktopTaskRecord {
            task_id: sim_task_id.clone(),
            workspace_id: ws_id.clone(),
            role: "writer".to_string(),
            resolved_agent: "nonexistent-cloud-test-agent".to_string(),
            prompt: "dry run".to_string(),
            status: "queued".to_string(),
            enforcement: "dry_run".to_string(),
            session_id: None,
            steps: Vec::new(),
            created_at: Utc::now().to_rfc3339(),
        },
    );
    execute_desktop_task(
        state.clone(),
        state.task_semaphore.clone().acquire_owned().await.unwrap(),
        DesktopTaskParams {
            task_id: sim_task_id.clone(),
            workspace_id: ws_id.clone(),
            target_dir: canon_ws.clone(),
            org_id: "org-test".to_string(),
            role: "writer".to_string(),
            enforcement: "dry_run".to_string(),
            repo_label: None,
            resolved_agent: "nonexistent-cloud-test-agent".to_string(),
            prompt: "dry run".to_string(),
            doc_refs: Vec::new(),
        },
        tokio::sync::watch::channel(false).1,
    )
    .await;
    assert!(
        sync_calls.lock().unwrap().is_empty(),
        "simulate_tasks=true must never call cloud sync"
    );

    // 2. simulate_tasks: false runs cloud preflight sync and records a `cloud_sync` step.
    state.simulate_tasks = false;
    let real_task_id = "tsk_real_cloud".to_string();
    state.tasks.write().await.insert(
        real_task_id.clone(),
        DesktopTaskRecord {
            task_id: real_task_id.clone(),
            workspace_id: ws_id.clone(),
            role: "writer".to_string(),
            resolved_agent: "nonexistent-cloud-test-agent".to_string(),
            prompt: "sync first".to_string(),
            status: "queued".to_string(),
            enforcement: "enforced".to_string(),
            session_id: None,
            steps: Vec::new(),
            created_at: Utc::now().to_rfc3339(),
        },
    );
    execute_desktop_task(
        state.clone(),
        state.task_semaphore.clone().acquire_owned().await.unwrap(),
        DesktopTaskParams {
            task_id: real_task_id.clone(),
            workspace_id: ws_id.clone(),
            target_dir: canon_ws.clone(),
            org_id: "org-test".to_string(),
            role: "writer".to_string(),
            enforcement: "enforced".to_string(),
            repo_label: None,
            resolved_agent: "nonexistent-cloud-test-agent".to_string(),
            prompt: "sync first".to_string(),
            doc_refs: Vec::new(),
        },
        tokio::sync::watch::channel(false).1,
    )
    .await;

    let calls = sync_calls.lock().unwrap().clone();
    assert_eq!(calls, vec![vec!["notes.md".to_string()]]);
    let task_steps = state
        .tasks
        .read()
        .await
        .get(&real_task_id)
        .unwrap()
        .steps
        .clone();
    let sync_step = task_steps
        .iter()
        .find(|s| s.kind == "cloud_sync")
        .expect("expected cloud_sync task step");
    assert!(sync_step.summary.contains("ws-cloud-task"));
    assert!(sync_step.summary.contains("1"));

    // 3. Offline/unreachable cloud endpoint degrades gracefully with a warning `cloud_sync` step.
    cloud_srv.abort();
    let dead_port = {
        let dead_listener = bind_test_loopback_listener().await;
        dead_listener.local_addr().unwrap().port()
    };
    let offline_store = crate::cloud::client::CloudBindingsStore {
        auth: None,
        bindings: vec![crate::cloud::client::CloudWorkspaceBinding {
            local_workspace: canon_ws.to_string_lossy().to_string(),
            endpoint: format!("http://127.0.0.1:{dead_port}"),
            api_key: "ak_live_task_test".to_string(),
            org_id: "org-test".to_string(),
            workspace_id: "ws-cloud-task".to_string(),
            default_agent_id: "agy-agent".to_string(),
            enabled: true,
            updated_at_ms: 2,
        }],
        pending_claim_token: None,
    };
    crate::cloud::client::save_store(&rt, &offline_store).unwrap();

    let warn_task_id = "tsk_warn_cloud".to_string();
    state.tasks.write().await.insert(
        warn_task_id.clone(),
        DesktopTaskRecord {
            task_id: warn_task_id.clone(),
            workspace_id: ws_id.clone(),
            role: "writer".to_string(),
            resolved_agent: "nonexistent-cloud-test-agent".to_string(),
            prompt: "graceful degrade".to_string(),
            status: "queued".to_string(),
            enforcement: "enforced".to_string(),
            session_id: None,
            steps: Vec::new(),
            created_at: Utc::now().to_rfc3339(),
        },
    );
    execute_desktop_task(
        state.clone(),
        state.task_semaphore.clone().acquire_owned().await.unwrap(),
        DesktopTaskParams {
            task_id: warn_task_id.clone(),
            workspace_id: ws_id,
            target_dir: canon_ws,
            org_id: "org-test".to_string(),
            role: "writer".to_string(),
            enforcement: "enforced".to_string(),
            repo_label: None,
            resolved_agent: "nonexistent-cloud-test-agent".to_string(),
            prompt: "graceful degrade".to_string(),
            doc_refs: Vec::new(),
        },
        tokio::sync::watch::channel(false).1,
    )
    .await;
    let warn_steps = state
        .tasks
        .read()
        .await
        .get(&warn_task_id)
        .unwrap()
        .steps
        .clone();
    let warn_sync_step = warn_steps
        .iter()
        .find(|s| s.kind == "cloud_sync")
        .expect("expected warning cloud_sync step on offline sync failure");
    assert!(
        warn_sync_step.summary.contains("degraded"),
        "unexpected warning step summary: {}",
        warn_sync_step.summary
    );
}

#[test]
fn normalize_task_enforcement_retires_advisory_and_maps_unsandboxed_to_direct() {
    assert_eq!(normalize_task_enforcement(None), "enforced");
    assert_eq!(normalize_task_enforcement(Some("advisory")), "enforced");
    assert_eq!(normalize_task_enforcement(Some("isolated")), "isolated");
    assert_eq!(normalize_task_enforcement(Some("unsandboxed")), "direct");
    assert_eq!(normalize_task_enforcement(Some("direct")), "direct");
}

#[cfg(unix)]
#[tokio::test]
async fn resolve_repo_root_async_rejects_symlinked_repo_and_bounds_pipe_lines() {
    let tmp = tempfile::tempdir().unwrap();
    let ws_root = tmp.path().join("ws");
    let outside = tmp.path().join("outside");
    std::fs::create_dir_all(&ws_root).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::os::unix::fs::symlink(&outside, ws_root.join("linked_repo")).unwrap();

    let ws = DesktopWorkspace {
        id: "ws-sym".to_string(),
        name: "ws".to_string(),
        org_id: "org-test".to_string(),
        path: ws_root.clone(),
        is_git_repo: false,
        child_repos: Vec::new(),
        mode: "local".to_string(),
        sync_policy: SyncPolicy::default(),
        created_at: Utc::now().to_rfc3339(),
    };
    let err = resolve_repo_root_async(&ws, Some("linked_repo"))
        .await
        .expect_err("symlinked repo must be rejected");
    assert_eq!(err.0, StatusCode::FORBIDDEN);

    let oversized = format!("{}\nsecond\n", "a".repeat(70 * 1024));
    let (tx, mut rx) = tokio::sync::mpsc::channel(8);
    tasks::read_bounded_pipe_lines(oversized.as_bytes(), false, tx).await;
    let first = rx.recv().await.unwrap().1;
    let second = rx.recv().await.unwrap().1;
    assert!(first.ends_with("...[truncated]"));
    assert!(first.len() <= 64 * 1024 + 32);
    assert_eq!(second, "second");
}

#[tokio::test]
async fn desktop_daemon_supports_one_shot_ttl_zero_tasks_list_cancel_inventory_and_error_codes() {
    let tmp = tempfile::tempdir().unwrap();
    let rt = tmp.path().join("rt");
    let home = tmp.path().join("home");
    let ws_dir = tmp.path().join("proj");
    std::fs::create_dir_all(&rt).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&ws_dir).unwrap();

    let kernel = Arc::new(AegisRuntimeKernel::new(&rt).await.unwrap());
    let eval = kernel
        .policy
        .evaluate(&PolicyContext {
            principal: AgentIdentity::new("personal", "claude", "writer"),
            action: "org_artifact_fetch".to_string(),
            target_org_id: "partner-org".to_string(),
            target_resource: "art-oneshot".to_string(),
            metadata: json!({ "workstation_peer_verified": true }),
        })
        .await
        .unwrap();
    let esc_id = match eval {
        PolicyDecision::Ask { escalation_id, .. } => escalation_id,
        other => panic!("expected Ask escalation, got {other:?}"),
    };

    let state = DesktopDaemonState {
        runtime_dir: rt.clone(),
        home_dir: home.clone(),
        human_token: "aht_batch5b3_token".to_string(),
        simulate_tasks: true,
        aegis_bin: None,
        workspaces: Arc::new(RwLock::new(BTreeMap::new())),
        workspace_sessions: Arc::new(RwLock::new(HashMap::new())),
        tasks: Arc::new(RwLock::new(HashMap::new())),
        task_cancels: Arc::new(RwLock::new(HashMap::new())),
        task_notify: Arc::new(Notify::new()),
        task_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_DESKTOP_TASKS)),
        kernel: Arc::clone(&kernel),
    };

    let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    let running_task_id = "tsk_live_cancel".to_string();
    let ws = state
        .build_workspace_async(ws_dir.clone(), Some("proj".into()), None, "local".into(), None)
        .await
        .unwrap();
    let ws_id = ws.id.clone();
    state.workspaces.write().await.insert(ws_id.clone(), ws);
    state.tasks.write().await.insert(
        running_task_id.clone(),
        DesktopTaskRecord {
            task_id: running_task_id.clone(),
            workspace_id: ws_id.clone(),
            role: "writer".to_string(),
            resolved_agent: "claude".to_string(),
            prompt: "long running".to_string(),
            status: "running".to_string(),
            enforcement: "enforced".to_string(),
            session_id: None,
            steps: vec![DesktopTaskStep {
                seq: 1,
                kind: "started".to_string(),
                summary: "Started".to_string(),
                detail: None,
                raw_log: None,
                timestamp: Utc::now().to_rfc3339(),
            }],
            created_at: "2026-01-01T00:00:01Z".to_string(),
        },
    );
    state
        .task_cancels
        .write()
        .await
        .insert(running_task_id.clone(), cancel_tx);

    let state_for_check = state.clone();
    let listener = bind_test_loopback_listener().await;
    let port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, build_desktop_router(state)).await;
    });

    let ws_id_clone = ws_id.clone();
    let esc_id_clone = esc_id.clone();
    let running_id_clone = running_task_id.clone();
    let outcome = tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
        let base = format!("http://127.0.0.1:{port}");
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(5))
            .max_idle_connections_per_host(0)
            .build();
        let auth_hdr = "Bearer aht_batch5b3_token";

        // 1. Negative TTL -> 400 INVALID_TTL
        let neg_err = agent
            .post(&format!("{base}/v1/approvals/{esc_id_clone}/decide"))
            .set("Authorization", auth_hdr)
            .send_json(json!({ "decision": "approve", "ttl_secs": -1 }));
        match neg_err {
            Err(ureq::Error::Status(400, resp)) => {
                let body: Value = resp.into_json()?;
                assert_eq!(body["code"], "INVALID_TTL");
            }
            other => panic!("expected 400 INVALID_TTL, got {other:?}"),
        }

        // 2. ttl_secs: 0 -> one-shot lease approved cleanly
        let ok_one_shot: Value = agent
            .post(&format!("{base}/v1/approvals/{esc_id_clone}/decide"))
            .set("Authorization", auth_hdr)
            .send_json(json!({ "decision": "approve", "ttl_secs": 0 }))?
            .into_json()?;
        assert_eq!(ok_one_shot["ok"], true);
        assert_eq!(ok_one_shot["decision"], "approved");
        assert_eq!(ok_one_shot["ttl_secs"], 0);
        assert_eq!(ok_one_shot["one_shot"], true);
        assert_eq!(ok_one_shot["lease"]["kind"], "one_shot");

        // 3. Missing approval -> 404 APPROVAL_NOT_FOUND
        let miss_esc = agent
            .post(&format!("{base}/v1/approvals/esc_does_not_exist/decide"))
            .set("Authorization", auth_hdr)
            .send_json(json!({ "decision": "deny" }));
        match miss_esc {
            Err(ureq::Error::Status(404, resp)) => {
                let body: Value = resp.into_json()?;
                assert_eq!(body["code"], "APPROVAL_NOT_FOUND");
            }
            other => panic!("expected 404 APPROVAL_NOT_FOUND, got {other:?}"),
        }

        // 4. Create a simulated task & list workspace tasks
        let created_task: Value = agent
            .post(&format!("{base}/v1/workspaces/{ws_id_clone}/tasks"))
            .set("Authorization", auth_hdr)
            .send_json(json!({ "prompt": "verify list", "role": "writer" }))?
            .into_json()?;
        let sim_task_id = created_task["task"]["task_id"].as_str().unwrap().to_string();

        // Give dry-run task a moment to complete
        std::thread::sleep(Duration::from_millis(120));

        let listed: Value = agent
            .get(&format!("{base}/v1/workspaces/{ws_id_clone}/tasks"))
            .set("Authorization", auth_hdr)
            .call()?
            .into_json()?;
        assert_eq!(listed["workspace_id"], ws_id_clone);
        let listed_ids: Vec<&str> = listed["tasks"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["task_id"].as_str())
            .collect();
        assert!(listed_ids.contains(&sim_task_id.as_str()));
        assert!(listed_ids.contains(&running_id_clone.as_str()));

        // Missing workspace tasks -> 404 WORKSPACE_NOT_FOUND
        let miss_ws = agent
            .get(&format!("{base}/v1/workspaces/ws_missing/tasks"))
            .set("Authorization", auth_hdr)
            .call();
        match miss_ws {
            Err(ureq::Error::Status(404, resp)) => {
                let body: Value = resp.into_json()?;
                assert_eq!(body["code"], "WORKSPACE_NOT_FOUND");
            }
            other => panic!("expected 404 WORKSPACE_NOT_FOUND, got {other:?}"),
        }

        // 5. Cancel running task -> 200 cancelled + signals watch receiver
        let cancelled: Value = agent
            .post(&format!("{base}/v1/tasks/{running_id_clone}/cancel"))
            .set("Authorization", auth_hdr)
            .send_json(json!({}))?
            .into_json()?;
        assert_eq!(cancelled["ok"], true);
        assert_eq!(cancelled["status"], "cancelled");

        // Cancelling again -> 409 TASK_NOT_CANCELLABLE
        let conflict = agent
            .post(&format!("{base}/v1/tasks/{running_id_clone}/cancel"))
            .set("Authorization", auth_hdr)
            .send_json(json!({}));
        match conflict {
            Err(ureq::Error::Status(409, resp)) => {
                let body: Value = resp.into_json()?;
                assert_eq!(body["code"], "TASK_NOT_CANCELLABLE");
            }
            other => panic!("expected 409 TASK_NOT_CANCELLABLE, got {other:?}"),
        }

        // Cancelling missing task -> 404 TASK_NOT_FOUND
        let miss_task = agent
            .post(&format!("{base}/v1/tasks/tsk_missing/cancel"))
            .set("Authorization", auth_hdr)
            .send_json(json!({}));
        match miss_task {
            Err(ureq::Error::Status(404, resp)) => {
                let body: Value = resp.into_json()?;
                assert_eq!(body["code"], "TASK_NOT_FOUND");
            }
            other => panic!("expected 404 TASK_NOT_FOUND, got {other:?}"),
        }

        // 6. MCP Inventory aligned schema & INVALID_ORG_ID validation
        let inv: Value = agent
            .get(&format!("{base}/v1/mcp/inventory"))
            .set("Authorization", auth_hdr)
            .call()?
            .into_json()?;
        assert_eq!(inv["org_id"], DEFAULT_PERSONAL_ORG_ID);
        assert!(inv["summary"].is_object());
        assert!(inv["servers"].is_array());
        assert!(inv["entries"].is_array());
        assert!(inv["realms"].is_array());
        assert!(inv["bundles"].is_array());
        assert!(inv["hot_bridged_server_ids"].is_array());

        let bad_org = agent
            .get(&format!("{base}/v1/mcp/inventory?org_id=bad%20org"))
            .set("Authorization", auth_hdr)
            .call();
        match bad_org {
            Err(ureq::Error::Status(400, resp)) => {
                let body: Value = resp.into_json()?;
                assert_eq!(body["code"], "INVALID_ORG_ID");
            }
            other => panic!("expected 400 INVALID_ORG_ID, got {other:?}"),
        }

        Ok(())
    })
    .await
    .unwrap();

    srv.abort();
    outcome.unwrap();
    assert!(*cancel_rx.borrow(), "cancel_task_handler must trigger cancel_rx");
    let guard = state_for_check.tasks.read().await;
    assert_eq!(guard.get(&running_task_id).unwrap().status, "cancelled");
}
