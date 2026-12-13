use super::*;

pub(crate) fn memory_db_path(db: Option<&Path>) -> PathBuf {
    db.map(Path::to_path_buf).unwrap_or_else(|| {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        home.join(".uomp").join("memory.db")
    })
}

pub(crate) fn write_private_file_atomic(path: &Path, contents: &[u8]) -> anyhow::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !parent.exists()
        || parent
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| matches!(n, ".uomp" | ".secrets" | "sessions"))
    {
        aos_core::security::create_private_dir_0700(parent)?;
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_name = format!(
        ".{}.tmp-{}-{}",
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("secret"),
        std::process::id(),
        nanos
    );
    let tmp_path = parent.join(tmp_name);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts.open(&tmp_path)?;
    use std::io::Write;
    if let Err(err) = file.write_all(contents).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    drop(file);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600))?;
    }
    if let Err(err) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    Ok(())
}

pub(crate) fn open_memory_store(db: Option<&Path>) -> anyhow::Result<SqliteMemoryStore> {
    let path = memory_db_path(db);
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        if db.is_none() || !parent.exists() {
            aos_core::security::create_private_dir_0700(parent)?;
        }
    }
    SqliteMemoryStore::open(&path)
}

pub(crate) fn native_memory_import(path: &Path, tag: &str, db: Option<&Path>) -> anyhow::Result<()> {
    let store = open_memory_store(db)?;
    let result = store.import_markdown_dir(path, tag)?;
    println!("Imported {} note(s), skipped {}, errors {}", result.imported, result.skipped, result.errors.len());
    for error in &result.errors {
        eprintln!("  {error}");
    }
    println!("Store: {}", memory_db_path(db).display());
    Ok(())
}

pub(crate) fn native_memory_read(key: &str, json: bool, db: Option<&Path>) -> anyhow::Result<()> {
    let store = open_memory_store(db)?;
    let Some(item) = store.get(key)? else {
        anyhow::bail!("memory item '{key}' not found");
    };
    if json {
        println!("{}", serde_json::to_string_pretty(&item.value)?);
    } else if let Some(title) = item.value.get("title").and_then(|value| value.as_str()) {
        println!("{title}");
        if let Some(body) = item.value.get("body").and_then(|value| value.as_str()) {
            println!();
            println!("{body}");
        }
    } else {
        println!("{}", serde_json::to_string_pretty(&item.value)?);
    }
    Ok(())
}

pub(crate) fn native_memory_list(tag: Option<&str>, db: Option<&Path>) -> anyhow::Result<()> {
    let store = open_memory_store(db)?;
    let items = match tag {
        Some(tag) => store.get_by_tag(tag)?,
        None => store.all()?,
    };
    if items.is_empty() {
        println!("No memory items.");
        return Ok(());
    }
    for item in items {
        println!(
            "{}  [{}]  {}  {}",
            item.key,
            item.tags.join(", "),
            sensitivity_label(item.sensitivity),
            item.description.as_deref().unwrap_or("")
        );
    }
    Ok(())
}

pub(crate) fn native_memory_search(query: &str, tag: Option<&str>, db: Option<&Path>) -> anyhow::Result<()> {
    let store = open_memory_store(db)?;
    let items = match tag {
        Some(tag) => store.get_by_tag(tag)?,
        None => store.all()?,
    };
    let needle = query.to_lowercase();
    let mut found = 0;
    for item in items {
        let haystack = format!(
            "{} {} {} {}",
            item.key,
            item.tags.join(" "),
            item.description.as_deref().unwrap_or(""),
            item.value
        )
        .to_lowercase();
        if haystack.contains(&needle) {
            println!("{}  [{}]", item.key, item.tags.join(", "));
            found += 1;
        }
    }
    if found == 0 {
        println!("No matches.");
    }
    Ok(())
}

pub(crate) fn native_memory_status(db: Option<&Path>) -> anyhow::Result<()> {
    let path = memory_db_path(db);
    println!("Aegis memory");
    println!("  Store  {}", path.display());
    println!("  Exists {}", path.exists());
    if path.exists() {
        let store = open_memory_store(db)?;
        println!("  Items  {}", store.count()?);
        let tags = store.list_tags()?;
        println!("  Tags   {}", if tags.is_empty() { "-".to_string() } else { tags.join(", ") });
    }
    Ok(())
}

pub(crate) fn parse_memory_sensitivity(raw: &str) -> anyhow::Result<aos_memory::Sensitivity> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "low" => Ok(aos_memory::Sensitivity::Low),
        "medium" | "med" => Ok(aos_memory::Sensitivity::Medium),
        "high" => Ok(aos_memory::Sensitivity::High),
        other => anyhow::bail!("invalid sensitivity '{other}' (expected 'low', 'medium', or 'high')"),
    }
}

pub(crate) fn native_memory_add(
    key: &str,
    value: &str,
    tags: &[String],
    sensitivity: &str,
    description: Option<&str>,
    db: Option<&Path>,
) -> anyhow::Result<()> {
    let sens = parse_memory_sensitivity(sensitivity)?;
    let parsed_value = serde_json::from_str::<Value>(value)
        .unwrap_or_else(|_| Value::String(value.to_string()));
    let mut clean_tags: Vec<String> = tags
        .iter()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .collect();
    if clean_tags.is_empty() {
        clean_tags.push("notes".to_string());
    }
    let now = chrono::Utc::now().to_rfc3339();
    let store = open_memory_store(db)?;
    store.set(&aos_memory_store::MemoryItem {
        key: key.to_string(),
        value: parsed_value,
        tags: clean_tags.clone(),
        sensitivity: sens,
        source: "cli".to_string(),
        created_at: now.clone(),
        updated_at: now,
        description: description.map(str::to_string),
    })?;
    println!(
        "Stored memory item '{}' [{}] (sensitivity={}).",
        key,
        clean_tags.join(", "),
        sensitivity_label(sens)
    );
    Ok(())
}

pub(crate) fn native_memory_delete(key: &str, db: Option<&Path>) -> anyhow::Result<()> {
    let store = open_memory_store(db)?;
    if store.delete(key)? {
        println!("Deleted memory item '{key}'.");
        Ok(())
    } else {
        anyhow::bail!("memory item '{key}' not found")
    }
}

pub(crate) fn default_data_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".uomp")
}

pub(crate) fn default_secrets_dir() -> PathBuf {
    default_data_dir().join(".secrets")
}

pub(crate) fn default_auth_db_path() -> PathBuf {
    default_data_dir().join("auth.db")
}

pub(crate) fn default_pid_file() -> PathBuf {
    default_data_dir().join("server.pid")
}

pub(crate) fn default_ui_pid_file() -> PathBuf {
    default_data_dir().join("ui.pid")
}

pub(crate) fn default_ui_url_file() -> PathBuf {
    default_secrets_dir().join("ui.url")
}

pub(crate) fn ensure_memory_ui(memory_url: &str) -> anyhow::Result<()> {
    if memory_ui_healthy() {
        return Ok(());
    }
    let exe = std::env::current_exe()?;
    let _ = std::process::Command::new(exe)
        .args(["memory", "ui", "--no-open", "--url", memory_url])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()?;
    for _ in 0..20 {
        if memory_ui_healthy() {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    Ok(())
}

pub(crate) fn memory_ui_healthy() -> bool {
    let Ok(response) = ureq::get("http://127.0.0.1:9375/health").call() else {
        return false;
    };
    response
        .into_json::<serde_json::Value>()
        .map(|value| value["service"] == "aegis-memory-ui")
        .unwrap_or(false)
}

pub(crate) fn load_or_create_secret(path: &Path) -> anyhow::Result<String> {
    if path.exists() {
        #[cfg(unix)]
        {
            let meta = std::fs::symlink_metadata(path)?;
            if meta.file_type().is_symlink() {
                anyhow::bail!("refusing symlink secret file '{}'", path.display());
            }
        }
        return Ok(std::fs::read_to_string(path)?.trim().to_string());
    }
    let data_dir = default_data_dir();
    if path.starts_with(&data_dir) {
        aos_core::security::create_private_dir_0700(&data_dir)?;
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        aos_core::security::create_private_dir_0700(parent)?;
    }
    let secret = aos_sandbox::bridge::new_secret_token()?;
    write_private_file_atomic(path, secret.as_bytes())?;
    Ok(secret)
}

pub(crate) fn read_admin_token(explicit: Option<&str>) -> anyhow::Result<String> {
    if let Some(token) = explicit {
        return Ok(token.to_string());
    }
    let path = default_secrets_dir().join("admin-token");
    Ok(std::fs::read_to_string(&path)
        .map_err(|error| anyhow::anyhow!("failed to read {}: {error}", path.display()))?
        .trim()
        .to_string())
}

pub(crate) fn http_json_with_headers(
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> anyhow::Result<Value> {
    let mut request = ureq::request(method, url);
    for (name, value) in headers {
        request = request.set(name, value);
    }
    let response = match body {
        Some(body) => request.send_json(body),
        None => request.call(),
    };
    match response {
        Ok(response) => Ok(response.into_json::<Value>()?),
        Err(ureq::Error::Status(status, response)) => {
            let body = response.into_string().unwrap_or_default();
            anyhow::bail!("HTTP {status}: {body}")
        }
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn http_json(
    method: &str,
    url: &str,
    admin_token: Option<&str>,
    body: Option<Value>,
) -> anyhow::Result<Value> {
    let headers: Vec<(&str, &str)> = admin_token
        .map(|token| vec![("x-uomp-admin-token", token)])
        .unwrap_or_default();
    http_json_with_headers(method, url, &headers, body)
}

pub(crate) fn wait_health(url: &str) -> anyhow::Result<()> {
    for _ in 0..50 {
        if ureq::get(&format!("{url}/health")).call().is_ok() {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    anyhow::bail!("memory server did not become healthy at {url}")
}

pub(crate) fn ensure_memory_server(listen: &str, no_server: bool) -> anyhow::Result<String> {
    let base_url = format!("http://{listen}");
    if no_server || ureq::get(&format!("{base_url}/health")).call().is_ok() {
        return Ok(base_url);
    }
    let exe = std::env::current_exe()?;
    let child = std::process::Command::new(exe)
        .args(["memory", "serve", "--listen", listen])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|error| anyhow::anyhow!("failed to start memory server: {error}"))?;
    aos_core::security::create_private_dir_0700(&default_data_dir())?;
    write_private_file_atomic(&default_pid_file(), child.id().to_string().as_bytes())?;
    wait_health(&base_url)?;
    Ok(base_url)
}

pub(crate) fn validate_memory_client(client: &str) -> anyhow::Result<&str> {
    match client {
        "claude" | "cursor" | "opencode" | "agy" | "codex" => Ok(client),
        _ => anyhow::bail!(
            "unsupported memory MCP client '{client}' (expected 'claude', 'cursor', 'opencode', 'agy', or 'codex')"
        ),
    }
}

const UOMP_CODEX_START: &str = "# --- UOMP-MEMORY-START ---";
const UOMP_CODEX_END: &str = "# --- UOMP-MEMORY-END ---";

fn toml_quote(s: &str) -> String {
    format!(
        "\"{}\"",
        s.replace('\\', "\\\\").replace('"', "\\\"")
    )
}

fn replace_or_append_marked_toml_block(existing: &str, block: &str) -> String {
    if let (Some(start), Some(end_rel)) = (existing.find(UOMP_CODEX_START), existing.find(UOMP_CODEX_END)) {
        if end_rel >= start {
            let end = end_rel + UOMP_CODEX_END.len();
            let prefix = existing[..start].trim_end();
            let suffix = existing[end..].trim_start();
            let mut out = String::new();
            if !prefix.is_empty() {
                out.push_str(prefix);
                out.push_str("\n\n");
            }
            out.push_str(block.trim());
            out.push('\n');
            if !suffix.is_empty() {
                out.push('\n');
                out.push_str(suffix);
                if !out.ends_with('\n') {
                    out.push('\n');
                }
            }
            return out;
        }
    }
    let trimmed = existing.trim_end();
    if trimmed.is_empty() {
        format!("{}\n", block.trim())
    } else {
        format!("{trimmed}\n\n{}\n", block.trim())
    }
}

fn remove_marked_toml_block(existing: &str) -> String {
    if let (Some(start), Some(end_rel)) = (existing.find(UOMP_CODEX_START), existing.find(UOMP_CODEX_END)) {
        if end_rel >= start {
            let end = end_rel + UOMP_CODEX_END.len();
            let prefix = existing[..start].trim_end();
            let suffix = existing[end..].trim_start();
            return match (prefix.is_empty(), suffix.is_empty()) {
                (true, true) => String::new(),
                (false, true) => format!("{prefix}\n"),
                (true, false) => format!("{suffix}\n"),
                (false, false) => format!("{prefix}\n\n{suffix}\n"),
            };
        }
    }
    existing.to_string()
}

fn parse_valid_pid(raw: &str) -> anyhow::Result<u32> {
    let pid: u32 = raw
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid pid '{}'", raw.trim()))?;
    if pid <= 1 {
        anyhow::bail!("refusing unsafe pid {pid}");
    }
    Ok(pid)
}

pub(crate) fn write_mcp_config(
    client: &str,
    config_path: Option<&Path>,
    store_path: &Path,
    env_path: &Path,
    env_key: &str,
) -> anyhow::Result<PathBuf> {
    let client = validate_memory_client(client)?;
    let exe_str = std::env::current_exe()
        .unwrap_or_else(|_| PathBuf::from("aegis-os"))
        .to_string_lossy()
        .to_string();
    let public_key = default_secrets_dir().join("ed25519-public.jwk");
    let args = vec![
        "memory".to_string(),
        "mcp".to_string(),
        "--store".to_string(),
        store_path.to_string_lossy().to_string(),
        "--public-key".to_string(),
        public_key.to_string_lossy().to_string(),
    ];
    let env = json!({ env_key: env_path.to_string_lossy() });
    let config_path = config_path
        .map(Path::to_path_buf)
        .unwrap_or_else(|| default_client_config(client));
    if let Ok(meta) = std::fs::symlink_metadata(&config_path) {
        if meta.file_type().is_symlink() {
            anyhow::bail!(
                "refusing to overwrite symlinked MCP config '{}'",
                config_path.display()
            );
        }
    }
    if client == "codex" {
        let existing = if config_path.exists() {
            std::fs::read_to_string(&config_path)?
        } else {
            String::new()
        };
        let args_toml = args
            .iter()
            .map(|a| toml_quote(a))
            .collect::<Vec<_>>()
            .join(", ");
        let block = format!(
            "{UOMP_CODEX_START}\n[mcp_servers.uomp]\ncommand = {}\nargs = [{args_toml}]\nenabled = true\n\n[mcp_servers.uomp.env]\n{env_key} = {}\n{UOMP_CODEX_END}",
            toml_quote(&exe_str),
            toml_quote(&env_path.to_string_lossy())
        );
        let updated = replace_or_append_marked_toml_block(&existing, &block);
        if let Some(parent) = config_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        aos_core::session::write_bytes_atomic_synced(&config_path, updated.as_bytes())?;
        return Ok(config_path);
    }
    let mut config = if config_path.exists() {
        serde_json::from_str::<Value>(&std::fs::read_to_string(&config_path)?)?
    } else {
        json!({})
    };
    let root_obj = config
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("MCP config '{}' must be a JSON object", config_path.display()))?;
    if client == "opencode" {
        let mut command = vec![exe_str];
        command.extend(args.iter().cloned());
        let mcp_val = root_obj.entry("mcp").or_insert_with(|| json!({}));
        if !mcp_val.is_object() {
            *mcp_val = json!({});
        }
        let mcp_obj = mcp_val.as_object_mut().unwrap();
        let servers_val = mcp_obj.entry("servers").or_insert_with(|| json!({}));
        if !servers_val.is_object() {
            *servers_val = json!({});
        }
        servers_val["uomp"] = json!({
            "type": "local",
            "command": command,
            "environment": env
        });
    } else {
        let servers_val = root_obj.entry("mcpServers").or_insert_with(|| json!({}));
        if !servers_val.is_object() {
            *servers_val = json!({});
        }
        servers_val["uomp"] = json!({
            "command": exe_str,
            "args": args,
            "env": env
        });
    }
    if let Some(parent) = config_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    aos_core::session::write_bytes_atomic_synced(&config_path, &serde_json::to_vec_pretty(&config)?)?;
    Ok(config_path)
}

pub(crate) fn memory_connect(
    client: &str,
    scope: &[String],
    config_path: Option<&Path>,
    listen: Option<&str>,
    no_server: bool,
) -> anyhow::Result<()> {
    let client = validate_memory_client(client)?;
    let store_path = memory_db_path(None);
    let listen = listen.unwrap_or("127.0.0.1:9374");
    let base_url = ensure_memory_server(listen, no_server)?;
    let admin_token = load_or_create_secret(&default_secrets_dir().join("admin-token"))?;
    let read_tags: Vec<String> = scope
        .iter()
        .filter(|tag| !tag.trim().is_empty())
        .cloned()
        .collect();
    let scopes = json!({
        "read": { "tags": read_tags, "keys": [], "denyTags": [], "denyKeys": [] },
        "write": { "tags": [], "keys": [], "denyTags": [], "denyKeys": [] }
    });
    let session = http_json(
        "POST",
        &format!("{base_url}/v1/sessions"),
        Some(&admin_token),
        Some(json!({
            "agent_id": client,
            "agent_name": client,
            "requested_scopes": scopes,
            "duration_minutes": 30
        })),
    )?;
    let session_id = session["session_id"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("session response missing session_id"))?
        .to_string();
    let grant = http_json(
        "POST",
        &format!("{base_url}/v1/sessions/{session_id}/grant"),
        Some(&admin_token),
        Some(json!({ "granted_scopes": scopes })),
    )?;
    let token = grant["token"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("grant response missing token"))?;

    let data_dir = default_data_dir();
    aos_core::security::create_private_dir_0700(&data_dir)?;
    let sessions_dir = data_dir.join("sessions");
    aos_core::security::create_private_dir_0700(&sessions_dir)?;
    let env_path = sessions_dir.join(format!("{client}.env"));
    let env_contents = format!(
        "UOMP_TOKEN={token}\nUOMP_BASE_URL={base_url}\nUOMP_SESSION_ID={session_id}\nUOMP_STORE={}\nUOMP_PUBLIC_KEY={}\n",
        store_path.display(),
        default_secrets_dir().join("ed25519-public.jwk").display()
    );
    write_private_file_atomic(&env_path, env_contents.as_bytes())?;
    let config_path = write_mcp_config(client, config_path, &store_path, &env_path, "UOMP_TOKEN_FILE")?;

    println!("UOMP is connected for {client} (pre-authorized).");
    println!("  Server  {base_url}");
    println!("  Env     {}", env_path.display());
    println!("  Config  {}", config_path.display());
    println!("  Store   {}", store_path.display());
    println!("  TTL     Token expires in 30 minutes (inspect with `aegis-os memory sessions`)");
    Ok(())
}

pub(crate) fn memory_setup(
    client: &str,
    vault: Option<&Path>,
    tag: &str,
    config_path: Option<&Path>,
    listen: Option<&str>,
    no_server: bool,
) -> anyhow::Result<()> {
    let client = validate_memory_client(client)?;
    let store_path = memory_db_path(None);
    if let Some(vault) = vault {
        let store = open_memory_store(None)?;
        let result = store.import_markdown_dir(vault, tag)?;
        println!("Imported {} note(s), skipped {}, errors {}", result.imported, result.skipped, result.errors.len());
    }

    let listen = listen.unwrap_or("127.0.0.1:9374");
    let base_url = ensure_memory_server(listen, no_server)?;

    let bridge_token = load_or_create_secret(&default_secrets_dir().join("bridge-token"))?;
    let data_dir = default_data_dir();
    aos_core::security::create_private_dir_0700(&data_dir)?;
    let sessions_dir = data_dir.join("sessions");
    aos_core::security::create_private_dir_0700(&sessions_dir)?;
    let env_path = sessions_dir.join(format!("{client}.env"));
    let env_contents = format!(
        "UOMP_BRIDGE_URL={base_url}\nUOMP_BRIDGE_TOKEN={bridge_token}\nUOMP_AGENT_ID={client}\nUOMP_STORE={}\nUOMP_PUBLIC_KEY={}\n",
        store_path.display(),
        default_secrets_dir().join("ed25519-public.jwk").display()
    );
    write_private_file_atomic(&env_path, env_contents.as_bytes())?;

    let config_path = write_mcp_config(
        client,
        config_path,
        &store_path,
        &env_path,
        "UOMP_BRIDGE_FILE",
    )?;

    println!("UOMP is set up for {client}.");
    println!("  Server  {base_url}");
    println!("  Env     {}", env_path.display());
    println!("  Config  {}", config_path.display());
    println!("  Store   {}", store_path.display());
    Ok(())
}

pub(crate) fn default_client_config(client: &str) -> PathBuf {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    match client {
        "agy" => home.join(".gemini").join("config").join("mcp_config.json"),
        "codex" => home.join(".codex").join("config.toml"),
        "cursor" => home.join(".cursor").join("mcp.json"),
        "opencode" => home.join(".config").join("opencode").join("opencode.json"),
        _ => {
            #[cfg(target_os = "macos")]
            {
                home.join("Library").join("Application Support").join("Claude").join("claude_desktop_config.json")
            }
            #[cfg(not(target_os = "macos"))]
            {
                home.join(".config").join("Claude").join("claude_desktop_config.json")
            }
        }
    }
}

pub(crate) fn memory_sessions(
    url: &str,
    admin_token: Option<&str>,
    task_id: Option<&str>,
) -> anyhow::Result<()> {
    let token = read_admin_token(admin_token)?;
    let response = http_json("GET", &format!("{url}/v1/sessions"), Some(&token), None)?;
    let response = if let Some(task_id) = task_id {
        let sessions: Vec<Value> = response["sessions"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|session| session["task_id"].as_str() == Some(task_id))
            .collect();
        json!({ "sessions": sessions })
    } else {
        response
    };
    println!("{}", serde_json::to_string_pretty(&response)?);
    Ok(())
}

pub(crate) async fn memory_revoke(
    id: &str,
    url: &str,
    admin_token: Option<&str>,
    runtime_dir: &Path,
) -> anyhow::Result<()> {
    let token = read_admin_token(admin_token)?;
    let response = http_json(
        "POST",
        &format!("{url}/v1/sessions/{id}/revoke"),
        Some(&token),
        Some(json!({})),
    )?;
    if let Some(task_id) = response["task_id"].as_str() {
        let bus = AegisIpcBus::with_state_file(Some(runtime_dir.join("ipc_state.json")));
        let _ = bus
            .request_task_input(task_id, "memory session revoked")
            .await;
    }
    println!("{}", serde_json::to_string_pretty(&response)?);
    Ok(())
}

pub(crate) fn memory_audit(url: &str, admin_token: Option<&str>, limit: usize) -> anyhow::Result<()> {
    let token = read_admin_token(admin_token)?;
    let response = http_json(
        "GET",
        &format!("{url}/v1/audit?limit={limit}"),
        Some(&token),
        None,
    )?;
    println!("{}", serde_json::to_string_pretty(&response)?);
    Ok(())
}

pub(crate) fn memory_disconnect(client: &str, config_path: Option<&Path>) -> anyhow::Result<()> {
    let client = validate_memory_client(client)?;
    let env_path = default_data_dir().join("sessions").join(format!("{client}.env"));
    if env_path.exists() {
        let contents = std::fs::read_to_string(&env_path)?;
        let session_id = contents.lines().find_map(|line| line.strip_prefix("UOMP_SESSION_ID="));
        let base_url = contents
            .lines()
            .find_map(|line| line.strip_prefix("UOMP_BASE_URL="))
            .unwrap_or("http://127.0.0.1:9374");
        if let Some(session_id) = session_id {
            let token = read_admin_token(None)?;
            let _ = http_json(
                "POST",
                &format!("{base_url}/v1/sessions/{session_id}/revoke"),
                Some(&token),
                Some(serde_json::json!({})),
            );
        }
        std::fs::remove_file(&env_path)?;
    }

    let config_path = config_path
        .map(Path::to_path_buf)
        .unwrap_or_else(|| default_client_config(client));
    if config_path.exists() {
        if let Ok(meta) = std::fs::symlink_metadata(&config_path) {
            if meta.file_type().is_symlink() {
                anyhow::bail!(
                    "refusing to modify symlinked MCP config '{}'",
                    config_path.display()
                );
            }
        }
        if client == "codex" {
            let existing = std::fs::read_to_string(&config_path)?;
            let updated = remove_marked_toml_block(&existing);
            aos_core::session::write_bytes_atomic_synced(&config_path, updated.as_bytes())?;
        } else {
            let mut config: Value = serde_json::from_str(&std::fs::read_to_string(&config_path)?)?;
            if client == "opencode" {
                if let Some(mcp) = config.get_mut("mcp").and_then(|value| value.as_object_mut()) {
                    mcp.remove("uomp");
                    if let Some(servers) = mcp.get_mut("servers").and_then(|value| value.as_object_mut()) {
                        servers.remove("uomp");
                    }
                }
            } else if let Some(servers) = config.get_mut("mcpServers").and_then(|value| value.as_object_mut()) {
                servers.remove("uomp");
            }
            aos_core::session::write_bytes_atomic_synced(&config_path, &serde_json::to_vec_pretty(&config)?)?;
        }
    }
    println!("Disconnected {client}.");
    Ok(())
}

pub(crate) fn memory_pending(url: &str, admin_token: Option<&str>) -> anyhow::Result<()> {
    let token = read_admin_token(admin_token)?;
    let response = http_json("GET", &format!("{url}/v1/consent/requests?status=pending"), Some(&token), None)?;
    let requests = response["requests"].as_array().cloned().unwrap_or_default();
    if requests.is_empty() {
        println!("No pending consent requests.");
        return Ok(());
    }
    for request in requests {
        println!(
            "{}  {}  {}  {}  {}",
            request["request_id"].as_str().unwrap_or("-"),
            request["agent_id"].as_str().unwrap_or("-"),
            request["task_id"].as_str().unwrap_or("-"),
            request["session_id"].as_str().unwrap_or("-"),
            request["expires_at"].as_str().unwrap_or("-")
        );
    }
    Ok(())
}

pub(crate) fn memory_approve(id: &str, url: &str, admin_token: Option<&str>) -> anyhow::Result<()> {
    let token = read_admin_token(admin_token)?;
    let response = http_json(
        "POST",
        &format!("{url}/v1/consent/requests/{id}/approve"),
        Some(&token),
        Some(serde_json::json!({})),
    )?;
    println!("{}", serde_json::to_string_pretty(&response)?);
    Ok(())
}

pub(crate) fn memory_deny(id: &str, url: &str, admin_token: Option<&str>) -> anyhow::Result<()> {
    let token = read_admin_token(admin_token)?;
    let response = http_json(
        "POST",
        &format!("{url}/v1/consent/requests/{id}/deny"),
        Some(&token),
        Some(serde_json::json!({})),
    )?;
    println!("{}", serde_json::to_string_pretty(&response)?);
    Ok(())
}

pub(crate) fn memory_stop(pid_file: Option<&Path>) -> anyhow::Result<()> {
    let pid_file = pid_file.map(Path::to_path_buf).unwrap_or_else(default_pid_file);
    if let Ok(meta) = std::fs::symlink_metadata(&pid_file) {
        if meta.file_type().is_symlink() {
            anyhow::bail!("refusing symlinked pid file '{}'", pid_file.display());
        }
    }
    let pid_raw = std::fs::read_to_string(&pid_file)
        .map_err(|error| anyhow::anyhow!("failed to read {}: {error}", pid_file.display()))?;
    let pid = parse_valid_pid(&pid_raw)?;
    let pid_str = pid.to_string();
    let status = std::process::Command::new("kill")
        .arg(&pid_str)
        .status()
        .map_err(|error| anyhow::anyhow!("failed to stop memory server: {error}"))?;
    if !status.success() {
        anyhow::bail!("failed to stop memory server pid {pid}");
    }
    let _ = std::fs::remove_file(&pid_file);
    let ui_pid_file = default_ui_pid_file();
    if let Ok(meta) = std::fs::symlink_metadata(&ui_pid_file) {
        if !meta.file_type().is_symlink() {
            if let Ok(ui_pid_raw) = std::fs::read_to_string(&ui_pid_file) {
                if let Ok(ui_pid) = parse_valid_pid(&ui_pid_raw) {
                    let _ = std::process::Command::new("kill")
                        .arg(ui_pid.to_string())
                        .status();
                }
                let _ = std::fs::remove_file(&ui_pid_file);
            }
        }
    }
    let _ = std::fs::remove_file(default_ui_url_file());
    println!("Stopped memory server.");
    Ok(())
}

pub(crate) struct BridgeSettings {
    url: String,
    token: String,
    agent_id: String,
    task_id: Option<String>,
    store: Option<PathBuf>,
    public_key: Option<PathBuf>,
}

pub(crate) struct McpAuth {
    bridge: Option<BridgeSettings>,
    base_url: Option<String>,
    jwk: String,
    token: Option<String>,
    claims: Option<RemoteTokenClaims>,
}

pub(crate) fn parse_env_file(path: &Path) -> anyhow::Result<std::collections::HashMap<String, String>> {
    let contents = std::fs::read_to_string(path)
        .map_err(|error| anyhow::anyhow!("failed to read {}: {error}", path.display()))?;
    Ok(contents
        .lines()
        .filter_map(|line| line.split_once('='))
        .map(|(key, value)| (key.trim().to_string(), value.trim().to_string()))
        .collect())
}

pub(crate) fn bridge_settings() -> anyhow::Result<Option<BridgeSettings>> {
    let from_file = std::env::var_os("UOMP_BRIDGE_FILE").map(PathBuf::from);
    if let Some(path) = from_file {
        let env = parse_env_file(&path)?;
        let url = env
            .get("UOMP_BRIDGE_URL")
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("{} is missing UOMP_BRIDGE_URL", path.display()))?;
        let token = env
            .get("UOMP_BRIDGE_TOKEN")
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("{} is missing UOMP_BRIDGE_TOKEN", path.display()))?;
        return Ok(Some(BridgeSettings {
            url,
            token,
            agent_id: env
                .get("UOMP_AGENT_ID")
                .cloned()
                .unwrap_or_else(|| "agent".to_string()),
            task_id: std::env::var("UOMP_TASK_ID")
                .ok()
                .filter(|value| !value.is_empty())
                .or_else(|| env.get("UOMP_TASK_ID").cloned()),
            store: env.get("UOMP_STORE").map(PathBuf::from),
            public_key: env.get("UOMP_PUBLIC_KEY").map(PathBuf::from),
        }));
    }

    if let (Ok(url), Ok(token)) = (
        std::env::var("UOMP_BRIDGE_URL"),
        std::env::var("UOMP_BRIDGE_TOKEN"),
    ) {
        return Ok(Some(BridgeSettings {
            url,
            token,
            agent_id: std::env::var("UOMP_AGENT_ID").unwrap_or_else(|_| "agent".to_string()),
            task_id: std::env::var("UOMP_TASK_ID")
                .ok()
                .filter(|value| !value.is_empty()),
            store: std::env::var_os("UOMP_STORE").map(PathBuf::from),
            public_key: std::env::var_os("UOMP_PUBLIC_KEY").map(PathBuf::from),
        }));
    }
    Ok(None)
}

pub(crate) fn verify_mcp_token(
    token: &str,
    jwk: &str,
    expected_audience: Option<&str>,
) -> anyhow::Result<RemoteTokenClaims> {
    let expected = expected_audience
        .map(|s| s.trim_end_matches('/'))
        .filter(|s| !s.is_empty())
        .unwrap_or("local");
    let config = GatewayConfig::from_jwk(
        RemoteProfile {
            gateway_id: "local-mcp".to_string(),
            audience: expected.to_string(),
            allowed_endpoints: vec![],
            max_token_ttl_secs: 86_400,
        },
        jwk,
    )?;
    let claims = verify_token(token, &config)?;
    if claims.profile != "local" {
        anyhow::bail!("unexpected memory token profile '{}'", claims.profile);
    }
    if claims.audience.trim_end_matches('/') != expected {
        anyhow::bail!("unexpected memory token audience '{}'", claims.audience);
    }
    Ok(claims)
}

pub(crate) fn scopes_for_tool(name: &str, args: &Value) -> Option<MemoryScopes> {
    let mut read = MemoryScope::default();
    match name {
        "list_memory" | "search_memory" => {
            let tag = args.get("tag").and_then(|value| value.as_str())?;
            if tag.is_empty() {
                return None;
            }
            read.tags.push(tag.to_string());
        }
        "read_memory" => {
            let key = args.get("key").and_then(|value| value.as_str())?;
            if key.is_empty() {
                return None;
            }
            read.keys.push(key.to_string());
        }
        _ => return None,
    }
    Some(MemoryScopes {
        read,
        write: MemoryScope::default(),
    })
}

pub(crate) fn token_covers(granted: &MemoryScopes, requested: &MemoryScopes) -> bool {
    let tags_cover = requested.read.tags.iter().all(|tag| {
        !granted
            .read
            .deny_tags
            .iter()
            .any(|denied| aos_memory::tag_hierarchy_matches(denied, tag))
            && granted
                .read
                .tags
                .iter()
                .any(|allowed| aos_memory::tag_hierarchy_matches(allowed, tag))
    });
    let keys_cover = requested.read.keys.iter().all(|key| {
        !granted.read.deny_keys.iter().any(|denied| denied == key)
            && (granted.read.keys.iter().any(|allowed| allowed == key)
                || !granted.read.tags.is_empty())
    });
    tags_cover && keys_cover
}

pub(crate) fn request_bridge_consent(
    bridge: &BridgeSettings,
    scopes: &MemoryScopes,
) -> anyhow::Result<String> {
    let body = json!({
        "agent_id": bridge.agent_id,
        "agent_name": bridge.agent_id,
        "task_id": bridge.task_id,
        "requested_scopes": scopes,
        "duration_minutes": 30
    });
    let response = http_json_with_headers(
        "POST",
        &format!("{}/v1/consent/requests", bridge.url),
        &[("x-uomp-bridge-token", bridge.token.as_str())],
        Some(body),
    )?;
    let request_id = response["request_id"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("consent response missing request_id"))?
        .to_string();
    eprintln!("Aegis memory: consent required for {}", bridge.agent_id);
    eprintln!("  Token TTL:   30 minutes once approved");
    eprintln!("  Approve in the local consent UI (opened automatically)");
    eprintln!("  Or run: aegis-os memory approve {request_id}");
    eprintln!("  Review with:  aegis-os memory pending");

    for _ in 0..120 {
        std::thread::sleep(std::time::Duration::from_secs(1));
        let status = http_json_with_headers(
            "GET",
            &format!("{}/v1/consent/requests/{request_id}/status", bridge.url),
            &[("x-uomp-bridge-token", bridge.token.as_str())],
            None,
        )?;
        match status["status"].as_str() {
            Some("approved") => {
                let exchanged = http_json_with_headers(
                    "POST",
                    &format!("{}/v1/consent/requests/{request_id}/token", bridge.url),
                    &[("x-uomp-bridge-token", bridge.token.as_str())],
                    Some(json!({})),
                )?;
                if let Some(token) = exchanged["token"].as_str() {
                    return Ok(token.to_string());
                }
                anyhow::bail!("consent {request_id} was approved but no token was issued");
            }
            Some("denied") => anyhow::bail!("consent {request_id} was denied"),
            Some("expired") => anyhow::bail!("consent {request_id} expired"),
            _ => {}
        }
    }
    anyhow::bail!("timed out waiting for consent {request_id}")
}

fn validate_cached_session_token(
    base_url: &str,
    bridge_token: &str,
    token: &str,
) -> anyhow::Result<bool> {
    let resp = http_json_with_headers(
        "POST",
        &format!("{}/v1/tokens/validate", base_url.trim_end_matches('/')),
        &[("x-uomp-bridge-token", bridge_token)],
        Some(json!({ "token": token })),
    )?;
    Ok(resp["valid"].as_bool().unwrap_or(false))
}

fn verify_static_session_in_auth_db(
    auth_db_path: &Path,
    session_id: &str,
    token: &str,
) -> anyhow::Result<bool> {
    match std::fs::symlink_metadata(auth_db_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                anyhow::bail!("refusing symlink at '{}'", auth_db_path.display());
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err.into()),
    }
    let store = aos_memory_server::AuthStore::open(auth_db_path)?;
    use sha2::Digest;
    let token_hash = format!("{:x}", sha2::Sha256::digest(token.as_bytes()));
    Ok(store
        .verify_active_session(session_id, &token_hash)?
        .is_some())
}

pub(crate) fn ensure_mcp_claims(
    auth: &mut McpAuth,
    requested: Option<&MemoryScopes>,
) -> anyhow::Result<RemoteTokenClaims> {
    ensure_mcp_claims_with_auth_db(auth, requested, &default_auth_db_path())
}

fn ensure_mcp_claims_with_auth_db(
    auth: &mut McpAuth,
    requested: Option<&MemoryScopes>,
    auth_db_path: &Path,
) -> anyhow::Result<RemoteTokenClaims> {
    if let (Some(token), Some(claims)) = (&auth.token, &auth.claims) {
        let fresh = claims.expires_at_ms > chrono::Utc::now().timestamp_millis() + 5_000;
        let covers = requested
            .map(|requested| token_covers(&claims.scopes, requested))
            .unwrap_or(true);
        if fresh && covers {
            let validation_target = if let Some(ref bridge) = auth.bridge {
                Some((bridge.url.clone(), bridge.token.clone()))
            } else if let Some(ref base_url) = auth.base_url {
                std::env::var("AOS_MEMORY_BRIDGE_TOKEN")
                    .or_else(|_| std::env::var("UOMP_BRIDGE_TOKEN"))
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .map(|tok| (base_url.clone(), tok))
            } else {
                None
            };
            if let Some((validate_url, bridge_tok)) = validation_target {
                match validate_cached_session_token(&validate_url, &bridge_tok, token) {
                    Ok(true) => {}
                    Ok(false) => {
                        auth.token = None;
                        auth.claims = None;
                        anyhow::bail!("cached memory session is revoked or inactive");
                    }
                    Err(err) => {
                        auth.token = None;
                        auth.claims = None;
                        return Err(err);
                    }
                }
            } else {
                match verify_static_session_in_auth_db(auth_db_path, &claims.session_id, token) {
                    Ok(true) => {}
                    Ok(false) => {
                        auth.token = None;
                        auth.claims = None;
                        anyhow::bail!("memory session is missing, revoked, or expired");
                    }
                    Err(err) => {
                        auth.token = None;
                        auth.claims = None;
                        return Err(err);
                    }
                }
            }
            return Ok(claims.clone());
        }
    }

    let bridge = auth
        .bridge
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("no memory token and no bridge configured"))?;
    let scopes = requested
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("cannot request consent without a memory scope"))?;
    let token = request_bridge_consent(bridge, &scopes)?;
    let claims = verify_mcp_token(&token, &auth.jwk, Some(&bridge.url))?;
    auth.token = Some(token);
    auth.claims = Some(claims.clone());
    Ok(claims)
}

pub(crate) fn audit_target(name: &str, args: &Value) -> (&'static str, String) {
    match name {
        "read_memory" => (
            "read",
            format!(
                "memory:key:{}",
                args.get("key").and_then(|value| value.as_str()).unwrap_or("")
            ),
        ),
        "list_memory" | "search_memory" => (
            "read",
            format!(
                "memory:tag:{}",
                args.get("tag").and_then(|value| value.as_str()).unwrap_or("")
            ),
        ),
        other => ("access", format!("tool:{other}")),
    }
}

pub(crate) fn log_mcp_audit(auth: &McpAuth, action: &str, resource: &str, decision: &str, reason: &str) {
    let (Some(base_url), Some(token)) = (auth.base_url.as_deref(), auth.token.as_deref()) else {
        return;
    };
    let body = json!({
        "action": action,
        "resource": resource,
        "decision": decision,
        "reason": reason
    });
    let authorization = format!("Bearer {token}");
    let mut headers = vec![("authorization", authorization.as_str())];
    if let Some(bridge) = auth.bridge.as_ref() {
        headers.push(("x-uomp-bridge-token", bridge.token.as_str()));
    }
    let _ = http_json_with_headers(
        "POST",
        &format!("{base_url}/v1/audit"),
        &headers,
        Some(body),
    );
}

pub(crate) fn run_memory_mcp(
    store_path: Option<&Path>,
    public_key_path: Option<&Path>,
    token: Option<String>,
) -> anyhow::Result<()> {
    use std::io::{BufRead, Write};

    let bridge = bridge_settings()?;
    if let Some(bridge) = &bridge {
        let _ = ensure_memory_ui(&bridge.url);
    }
    let token_file = std::env::var_os("UOMP_TOKEN_FILE").map(PathBuf::from);
    let token_file_env = token_file
        .as_ref()
        .and_then(|path| parse_env_file(path).ok());
    let base_url = bridge
        .as_ref()
        .map(|bridge| bridge.url.clone())
        .or_else(|| std::env::var("UOMP_BASE_URL").ok())
        .or_else(|| {
            token_file_env
                .as_ref()
                .and_then(|env| env.get("UOMP_BASE_URL").cloned())
        });
    let store_path = store_path
        .map(Path::to_path_buf)
        .or_else(|| bridge.as_ref().and_then(|bridge| bridge.store.clone()));
    let key_path = public_key_path
        .map(Path::to_path_buf)
        .or_else(|| bridge.as_ref().and_then(|bridge| bridge.public_key.clone()))
        .unwrap_or_else(|| {
            let home = std::env::var_os("HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("."));
            home.join(".uomp").join(".secrets").join("ed25519-public.jwk")
        });
    let jwk = std::fs::read_to_string(&key_path)
        .map_err(|error| anyhow::anyhow!("failed to read {}: {error}", key_path.display()))?;

    let static_token = token
        .or_else(|| std::env::var("UOMP_TOKEN").ok())
        .or_else(|| {
            token_file_env
                .as_ref()
                .and_then(|env| env.get("UOMP_TOKEN").cloned())
        });
    let claims = match &static_token {
        Some(token) => Some(verify_mcp_token(token, &jwk, base_url.as_deref())?),
        None => None,
    };
    if static_token.is_none() && bridge.is_none() {
        anyhow::bail!(
            "set UOMP_BRIDGE_FILE (recommended), UOMP_TOKEN, UOMP_TOKEN_FILE, or pass --token"
        );
    }

    let mut auth = McpAuth {
        bridge,
        base_url,
        jwk,
        token: static_token,
        claims,
    };
    let store = open_memory_store(store_path.as_deref())?;

    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    for line in stdin.lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let request: Value = match serde_json::from_str(&line) {
            Ok(value) => value,
            Err(error) => {
                let response = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": error.to_string() }
                });
                writeln!(stdout, "{response}")?;
                stdout.flush()?;
                continue;
            }
        };
        let id = request.get("id").cloned().unwrap_or(Value::Null);
        let method = request.get("method").and_then(|value| value.as_str()).unwrap_or("");
        let response = match method {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "serverInfo": { "name": "aegis-memory", "version": env!("CARGO_PKG_VERSION") },
                    "capabilities": { "tools": {} }
                }
            }),
            "ping" => json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
            "tools/list" => json!({ "jsonrpc": "2.0", "id": id, "result": { "tools": memory_mcp_tools() } }),
            "tools/call" => {
                let params = request.get("params").cloned().unwrap_or_else(|| json!({}));
                let name = params.get("name").and_then(|value| value.as_str()).unwrap_or("");
                let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
                let requested = scopes_for_tool(name, &args);
                let result = ensure_mcp_claims(&mut auth, requested.as_ref()).and_then(|claims| {
                    match memory_mcp_call(&store, &claims, &params) {
                        Ok(value) => Ok(value),
                        Err(error) if error.to_string().contains("ACCESS_DENIED") => {
                            let Some(scopes) = scopes_for_tool(name, &args) else {
                                return Err(error);
                            };
                            // A tag session may not cover a high-sensitivity key. Ask for a
                            // fresh key-scoped consent instead of retrying the same token.
                            if auth.bridge.is_none() {
                                return Err(error);
                            }
                            auth.token = None;
                            auth.claims = None;
                            let claims = ensure_mcp_claims(&mut auth, Some(&scopes))?;
                            memory_mcp_call(&store, &claims, &params)
                        }
                        Err(error) => Err(error),
                    }
                });
                let (action, resource) = audit_target(name, &args);
                match &result {
                    Ok(_) => log_mcp_audit(&auth, action, &resource, "allow", "tool call allowed"),
                    Err(error) => {
                        log_mcp_audit(&auth, action, &resource, "deny", &error.to_string())
                    }
                }
                match result {
                    Ok(value) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": { "content": [{ "type": "text", "text": value.to_string() }] }
                    }),
                    Err(error) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "isError": true,
                            "content": [{ "type": "text", "text": error.to_string() }]
                        }
                    }),
                }
            }
            other => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("Method not found: {other}") }
            }),
        };
        writeln!(stdout, "{response}")?;
        stdout.flush()?;
    }
    Ok(())
}

pub(crate) fn memory_mcp_tools() -> Value {
    json!([
        {
            "name": "list_memory",
            "description": "List memory items under a tag.",
            "inputSchema": {
                "type": "object",
                "properties": { "tag": { "type": "string" } },
                "required": ["tag"]
            }
        },
        {
            "name": "search_memory",
            "description": "Search memory items under a tag.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "tag": { "type": "string" },
                    "query": { "type": "string" }
                },
                "required": ["tag", "query"]
            }
        },
        {
            "name": "read_memory",
            "description": "Read one memory item by key.",
            "inputSchema": {
                "type": "object",
                "properties": { "key": { "type": "string" } },
                "required": ["key"]
            }
        }
    ])
}

pub(crate) fn memory_mcp_call(
    store: &SqliteMemoryStore,
    claims: &aos_memory::RemoteTokenClaims,
    params: &Value,
) -> anyhow::Result<Value> {
    let name = params.get("name").and_then(|value| value.as_str()).unwrap_or("");
    let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
    match name {
        "list_memory" => {
            let tag = args.get("tag").and_then(|value| value.as_str()).unwrap_or("");
            if tag.is_empty() {
                anyhow::bail!("tag is required");
            }
            let items = store.get_by_tag(tag)?;
            let visible: Vec<Value> = items
                .into_iter()
                .filter(|item| mcp_item_allowed(&claims.scopes.read, item))
                .map(|item| json!({
                    "key": item.key,
                    "tags": item.tags,
                    "sensitivity": sensitivity_label(item.sensitivity),
                    "description": item.description
                }))
                .collect();
            Ok(json!({ "items": visible }))
        }
        "search_memory" => {
            let tag = args.get("tag").and_then(|value| value.as_str()).unwrap_or("");
            let query = args.get("query").and_then(|value| value.as_str()).unwrap_or("");
            if tag.is_empty() || query.is_empty() {
                anyhow::bail!("tag and query are required");
            }
            let needle = query.to_lowercase();
            let items = store.get_by_tag(tag)?;
            let visible: Vec<Value> = items
                .into_iter()
                .filter(|item| mcp_item_allowed(&claims.scopes.read, item))
                .filter(|item| {
                    let projected = aos_memory::project_json_fields(
                        &item.key,
                        &item.value,
                        &claims.scopes.read,
                    );
                    format!(
                        "{} {} {}",
                        item.key,
                        item.description.as_deref().unwrap_or(""),
                        projected
                    )
                    .to_lowercase()
                    .contains(&needle)
                })
                .map(|item| json!({
                    "key": item.key,
                    "tags": item.tags,
                    "sensitivity": sensitivity_label(item.sensitivity),
                    "description": item.description
                }))
                .collect();
            Ok(json!({ "items": visible }))
        }
        "read_memory" => {
            let key = args.get("key").and_then(|value| value.as_str()).unwrap_or("");
            if key.is_empty() {
                anyhow::bail!("key is required");
            }
            let Some(item) = store.get(key)? else {
                anyhow::bail!("memory item '{key}' not found");
            };
            if !mcp_item_allowed(&claims.scopes.read, &item) {
                anyhow::bail!("ACCESS_DENIED: key is outside the token scope");
            }
            let projected_value =
                aos_memory::project_json_fields(&item.key, &item.value, &claims.scopes.read);
            Ok(json!({
                "key": item.key,
                "value": projected_value,
                "tags": item.tags,
                "sensitivity": sensitivity_label(item.sensitivity),
                "description": item.description
            }))
        }
        other => anyhow::bail!("unknown memory tool '{other}'"),
    }
}

pub(crate) fn mcp_item_allowed(scope: &aos_memory::MemoryScope, item: &aos_memory_store::MemoryItem) -> bool {
    if scope.deny_keys.iter().any(|key| key == &item.key) {
        return false;
    }
    if item.tags.iter().any(|tag| {
        scope
            .deny_tags
            .iter()
            .any(|denied| aos_memory::tag_hierarchy_matches(denied, tag))
    }) {
        return false;
    }
    if scope.keys.iter().any(|key| key == &item.key) {
        return true;
    }
    if item.sensitivity == aos_memory::Sensitivity::High {
        return false;
    }
    item.tags.iter().any(|tag| {
        scope
            .tags
            .iter()
            .any(|granted| aos_memory::tag_hierarchy_matches(granted, tag))
    })
}

pub(crate) fn native_memory_payload_list(db: Option<&Path>) -> anyhow::Result<()> {
    let store = open_memory_store(db)?;
    let payloads = store.list_payloads()?;
    if payloads.is_empty() {
        println!("No payloads.");
        return Ok(());
    }
    for payload in payloads {
        println!(
            "{}  {}  {} bytes  agent={}  session={}",
            payload.payload_id,
            payload.format.as_deref().unwrap_or("-"),
            payload.size.unwrap_or(0),
            payload.agent_id,
            payload.session_id
        );
    }
    Ok(())
}

pub(crate) fn native_memory_payload_get(id: &str, output: Option<&Path>, db: Option<&Path>) -> anyhow::Result<()> {
    let store = open_memory_store(db)?;
    let Some(envelope) = store.get_payload(id)? else {
        anyhow::bail!("payload '{id}' not found");
    };
    let json = serde_json::to_string_pretty(&envelope)?;
    if let Some(output) = output {
        std::fs::write(output, format!("{json}\n"))?;
        println!("Wrote {id} to {}", output.display());
    } else {
        println!("{json}");
    }
    Ok(())
}

pub(crate) fn native_memory_payload_delete(id: &str, db: Option<&Path>) -> anyhow::Result<()> {
    let store = open_memory_store(db)?;
    if store.delete_payload(id)? {
        println!("Deleted payload {id}.");
        Ok(())
    } else {
        anyhow::bail!("payload '{id}' not found")
    }
}

pub(crate) fn native_memory_staged_list(status: Option<&str>, db: Option<&Path>) -> anyhow::Result<()> {
    let store = open_memory_store(db)?;
    let writes = store.list_staged_writes(status)?;
    if writes.is_empty() {
        println!("No staged writes.");
        return Ok(());
    }
    for write in writes {
        println!(
            "{}  {}  [{}]  {}  {}  {}",
            write.id,
            write.key,
            write.tags.join(", "),
            sensitivity_label(write.sensitivity),
            write.status,
            write.agent_id
        );
    }
    Ok(())
}

pub(crate) fn native_memory_staged_approve(id: &str, reviewed_by: &str, db: Option<&Path>) -> anyhow::Result<()> {
    let store = open_memory_store(db)?;
    match store.approve_staged_write(id, reviewed_by)? {
        Some(item) => {
            println!("Approved {} -> {}", id, item.key);
            Ok(())
        }
        None => anyhow::bail!("staged write '{id}' not found or not pending"),
    }
}

pub(crate) fn native_memory_staged_deny(id: &str, reviewed_by: &str, db: Option<&Path>) -> anyhow::Result<()> {
    let store = open_memory_store(db)?;
    match store.deny_staged_write(id, reviewed_by)? {
        Some(write) => {
            println!("Denied {} -> {}", id, write.key);
            Ok(())
        }
        None => anyhow::bail!("staged write '{id}' not found or not pending"),
    }
}

pub(crate) fn sensitivity_label(value: aos_memory::Sensitivity) -> &'static str {
    match value {
        aos_memory::Sensitivity::Low => "low",
        aos_memory::Sensitivity::Medium => "medium",
        aos_memory::Sensitivity::High => "high",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_item_allowed_and_read_memory_enforce_hierarchy_and_field_projection() {
        let store = SqliteMemoryStore::in_memory().unwrap();
        let now = chrono::Utc::now().to_rfc3339();
        store
            .set(&aos_memory_store::MemoryItem {
                key: "note.work.a".to_string(),
                value: json!({ "title": "Public", "secret": "hidden" }),
                tags: vec!["work/a".to_string()],
                sensitivity: aos_memory::Sensitivity::Low,
                source: "user".to_string(),
                created_at: now.clone(),
                updated_at: now.clone(),
                description: None,
            })
            .unwrap();
        store
            .set(&aos_memory_store::MemoryItem {
                key: "note.work.secret".to_string(),
                value: json!({ "title": "Denied" }),
                tags: vec!["work/private/x".to_string()],
                sensitivity: aos_memory::Sensitivity::Low,
                source: "user".to_string(),
                created_at: now.clone(),
                updated_at: now,
                description: None,
            })
            .unwrap();

        let scope = aos_memory::MemoryScope {
            tags: vec!["work".to_string()],
            deny_tags: vec!["work/private".to_string()],
            allowed_fields: vec!["title".to_string()],
            ..Default::default()
        };
        let claims = RemoteTokenClaims {
            profile: "local".to_string(),
            audience: "local".to_string(),
            session_id: "s1".to_string(),
            agent_id: "a1".to_string(),
            expires_at_ms: i64::MAX,
            scopes: MemoryScopes {
                read: scope,
                write: Default::default(),
            },
        };

        let listed = memory_mcp_call(
            &store,
            &claims,
            &json!({ "name": "list_memory", "arguments": { "tag": "work" } }),
        )
        .unwrap();
        let keys: Vec<&str> = listed["items"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|i| i["key"].as_str())
            .collect();
        assert_eq!(keys, vec!["note.work.a"]);

        let read = memory_mcp_call(
            &store,
            &claims,
            &json!({ "name": "read_memory", "arguments": { "key": "note.work.a" } }),
        )
        .unwrap();
        assert_eq!(read["value"]["title"], "Public");
        assert!(read["value"].get("secret").is_none());

        let denied = memory_mcp_call(
            &store,
            &claims,
            &json!({ "name": "read_memory", "arguments": { "key": "note.work.secret" } }),
        );
        assert!(denied.is_err());

        assert!(token_covers(
            &claims.scopes,
            &MemoryScopes {
                read: aos_memory::MemoryScope {
                    tags: vec!["work/a".to_string()],
                    ..Default::default()
                },
                write: Default::default(),
            }
        ));
        assert!(!token_covers(
            &claims.scopes,
            &MemoryScopes {
                read: aos_memory::MemoryScope {
                    tags: vec!["workshop".to_string()],
                    ..Default::default()
                },
                write: Default::default(),
            }
        ));
    }

    #[test]
    fn verify_mcp_token_enforces_local_profile_and_audience() {
        let tmp = tempfile::tempdir().unwrap();
        let issuer =
            aos_memory_server::TokenIssuer::load_or_generate(tmp.path().join("secrets")).unwrap();
        let jwk = serde_json::to_string(issuer.public_jwk()).unwrap();
        let expires_at_ms = chrono::Utc::now().timestamp_millis() + 60_000;

        let valid_tok = issuer
            .issue(&aos_memory_server::IssueClaims {
                session_id: "sess-local".to_string(),
                agent_id: "claude".to_string(),
                expires_at_ms,
                scopes: MemoryScopes::default(),
                profile: "local".to_string(),
                audience: "local".to_string(),
            })
            .unwrap();
        assert!(verify_mcp_token(&valid_tok, &jwk, None).is_ok());

        let server_url_tok = issuer
            .issue(&aos_memory_server::IssueClaims {
                session_id: "sess-bridge".to_string(),
                agent_id: "claude".to_string(),
                expires_at_ms,
                scopes: MemoryScopes::default(),
                profile: "local".to_string(),
                audience: "http://127.0.0.1:9374".to_string(),
            })
            .unwrap();
        assert!(verify_mcp_token(&server_url_tok, &jwk, Some("http://127.0.0.1:9374")).is_ok());
        assert!(verify_mcp_token(&server_url_tok, &jwk, Some("http://127.0.0.1:9374/")).is_ok());
        assert!(verify_mcp_token(&server_url_tok, &jwk, None)
            .unwrap_err()
            .to_string()
            .contains("audience"));

        let wrong_profile = issuer
            .issue(&aos_memory_server::IssueClaims {
                session_id: "sess-remote".to_string(),
                agent_id: "claude".to_string(),
                expires_at_ms,
                scopes: MemoryScopes::default(),
                profile: "remote".to_string(),
                audience: "local".to_string(),
            })
            .unwrap();
        assert!(verify_mcp_token(&wrong_profile, &jwk, None)
            .unwrap_err()
            .to_string()
            .contains("profile"));

        let wrong_audience = issuer
            .issue(&aos_memory_server::IssueClaims {
                session_id: "sess-aud".to_string(),
                agent_id: "claude".to_string(),
                expires_at_ms,
                scopes: MemoryScopes::default(),
                profile: "local".to_string(),
                audience: "https://gateway.example.com".to_string(),
            })
            .unwrap();
        assert!(verify_mcp_token(&wrong_audience, &jwk, None)
            .unwrap_err()
            .to_string()
            .contains("audience"));
    }

    #[test]
    fn ensure_mcp_claims_static_mode_checks_auth_db_and_fails_closed_when_revoked_or_missing() {
        let tmp = tempfile::tempdir().unwrap();
        let issuer =
            aos_memory_server::TokenIssuer::load_or_generate(tmp.path().join("secrets")).unwrap();
        let jwk = serde_json::to_string(issuer.public_jwk()).unwrap();
        let auth_db_path = tmp.path().join(".uomp/auth.db");

        let scopes = MemoryScopes {
            read: aos_memory::MemoryScope {
                tags: vec!["notes".to_string()],
                ..Default::default()
            },
            write: Default::default(),
        };
        let store = aos_memory_server::AuthStore::open(&auth_db_path).unwrap();
        let session = store
            .create_session("claude", Some("claude"), &scopes, 30, None)
            .unwrap();
        let expires_at_ms = chrono::DateTime::parse_from_rfc3339(&session.expires_at)
            .unwrap()
            .timestamp_millis();
        let token = issuer
            .issue(&aos_memory_server::IssueClaims {
                session_id: session.session_id.clone(),
                agent_id: "claude".to_string(),
                expires_at_ms,
                scopes: scopes.clone(),
                profile: "local".to_string(),
                audience: "local".to_string(),
            })
            .unwrap();
        use sha2::Digest;
        let token_hash = format!("{:x}", sha2::Sha256::digest(token.as_bytes()));
        assert!(store
            .grant_session(&session.session_id, &scopes, &token_hash)
            .unwrap());

        let claims = verify_mcp_token(&token, &jwk, None).unwrap();
        let mut auth = McpAuth {
            bridge: None,
            base_url: None,
            jwk: jwk.clone(),
            token: Some(token.clone()),
            claims: Some(claims.clone()),
        };

        // 1. Missing auth.db -> fails closed.
        let missing_db = tmp.path().join("nonexistent/auth.db");
        assert!(
            ensure_mcp_claims_with_auth_db(&mut auth, Some(&scopes), &missing_db).is_err(),
            "missing auth.db must fail closed"
        );
        assert!(auth.token.is_none());
        assert!(auth.claims.is_none());

        // 2. Active session in auth.db -> succeeds.
        auth.token = Some(token.clone());
        auth.claims = Some(claims.clone());
        assert!(ensure_mcp_claims_with_auth_db(&mut auth, Some(&scopes), &auth_db_path).is_ok());

        // 3. Revoked session in auth.db -> fails closed.
        assert!(store.revoke_session(&session.session_id).unwrap());
        let err = ensure_mcp_claims_with_auth_db(&mut auth, Some(&scopes), &auth_db_path)
            .expect_err("revoked session must fail closed");
        assert!(err.to_string().contains("revoked"));
        assert!(auth.token.is_none());
        assert!(auth.claims.is_none());
    }

    #[test]
    fn validate_memory_client_opencode_merge_and_pid_checks() {
        assert!(validate_memory_client("claude").is_ok());
        assert!(validate_memory_client("cursor").is_ok());
        assert!(validate_memory_client("opencode").is_ok());
        assert!(validate_memory_client("../evil").is_err());
        assert!(validate_memory_client("unknown").is_err());

        assert!(parse_valid_pid("0").is_err());
        assert!(parse_valid_pid("1").is_err());
        assert!(parse_valid_pid("-9").is_err());
        assert!(parse_valid_pid("123 abc").is_err());
        assert_eq!(parse_valid_pid("4242\n").unwrap(), 4242);

        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("opencode.json");
        std::fs::write(
            &cfg_path,
            serde_json::to_vec_pretty(&json!({
                "theme": "dark",
                "mcp": {
                    "enabled": true,
                    "servers": {
                        "other": { "type": "local", "command": ["other"] }
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let store_p = tmp.path().join("mem.db");
        let env_p = tmp.path().join("opencode.env");
        write_mcp_config("opencode", Some(&cfg_path), &store_p, &env_p, "UOMP_BRIDGE_FILE").unwrap();
        let written: Value = serde_json::from_str(&std::fs::read_to_string(&cfg_path).unwrap()).unwrap();
        assert_eq!(written["theme"], "dark");
        assert_eq!(written["mcp"]["enabled"], true);
        assert!(written["mcp"]["servers"]["other"].is_object());
        assert!(written["mcp"]["servers"]["uomp"].is_object());

        memory_disconnect("opencode", Some(&cfg_path)).unwrap();
        let after: Value = serde_json::from_str(&std::fs::read_to_string(&cfg_path).unwrap()).unwrap();
        assert!(after["mcp"]["servers"]["other"].is_object());
        assert!(after["mcp"]["servers"].get("uomp").is_none());
    }

    #[test]
    fn memory_supports_agy_and_codex_and_native_add_delete() {
        assert!(validate_memory_client("agy").is_ok());
        assert!(validate_memory_client("codex").is_ok());

        let tmp = tempfile::tempdir().unwrap();
        let store_p = tmp.path().join("mem.db");
        let env_p = tmp.path().join("client.env");
        let exe_str = std::env::current_exe().unwrap().to_string_lossy().to_string();

        // AGY JSON config
        let agy_cfg = tmp.path().join("mcp_config.json");
        write_mcp_config("agy", Some(&agy_cfg), &store_p, &env_p, "UOMP_BRIDGE_FILE").unwrap();
        let agy_val: Value = serde_json::from_str(&std::fs::read_to_string(&agy_cfg).unwrap()).unwrap();
        assert_eq!(agy_val["mcpServers"]["uomp"]["command"], exe_str);
        memory_disconnect("agy", Some(&agy_cfg)).unwrap();
        let agy_after: Value = serde_json::from_str(&std::fs::read_to_string(&agy_cfg).unwrap()).unwrap();
        assert!(agy_after["mcpServers"].get("uomp").is_none());

        // Codex TOML config
        let codex_cfg = tmp.path().join("config.toml");
        std::fs::write(&codex_cfg, "model = \"gpt-5\"\n").unwrap();
        write_mcp_config("codex", Some(&codex_cfg), &store_p, &env_p, "UOMP_BRIDGE_FILE").unwrap();
        let codex_text = std::fs::read_to_string(&codex_cfg).unwrap();
        assert!(codex_text.contains("model = \"gpt-5\""));
        assert!(codex_text.contains("[mcp_servers.uomp]"));
        assert!(codex_text.contains(&exe_str));
        memory_disconnect("codex", Some(&codex_cfg)).unwrap();
        let codex_after = std::fs::read_to_string(&codex_cfg).unwrap();
        assert!(codex_after.contains("model = \"gpt-5\""));
        assert!(!codex_after.contains("[mcp_servers.uomp]"));

        // native_memory_add & native_memory_delete
        native_memory_add(
            "pref.editor",
            "neovim",
            &["tools".to_string()],
            "low",
            Some("Preferred editor"),
            Some(&store_p),
        )
        .unwrap();
        let store = open_memory_store(Some(&store_p)).unwrap();
        let item = store.get("pref.editor").unwrap().unwrap();
        assert_eq!(item.value, json!("neovim"));
        assert_eq!(item.tags, vec!["tools".to_string()]);
        native_memory_delete("pref.editor", Some(&store_p)).unwrap();
        assert!(store.get("pref.editor").unwrap().is_none());
        assert!(native_memory_delete("pref.editor", Some(&store_p)).is_err());
    }
}
