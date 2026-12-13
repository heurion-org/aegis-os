use super::*;

// ============================================================================
// Upstream Stdio / HTTP Session Management & Firewall Execution Pool
// ============================================================================

pub(super) struct StdioNetworkGuard {
    pub(super) proxy_handle: tokio::task::JoinHandle<()>,
    pub(super) bridge_handle: Option<tokio::task::JoinHandle<()>>,
    pub(super) bridge_sock: Option<PathBuf>,
    pub(super) bridge_temp_dir: Option<PathBuf>,
}

impl Drop for StdioNetworkGuard {
    fn drop(&mut self) {
        self.proxy_handle.abort();
        if let Some(h) = self.bridge_handle.take() {
            h.abort();
        }
        if let Some(sock) = self.bridge_sock.take() {
            let _ = std::fs::remove_file(sock);
        }
        if let Some(dir) = self.bridge_temp_dir.take() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

pub(super) struct PendingStdioRpc {
    pub(super) expected_id: Option<Value>,
    pub(super) resp_tx: tokio::sync::oneshot::Sender<anyhow::Result<Value>>,
    pub(super) notif_tx: Option<tokio::sync::mpsc::UnboundedSender<Value>>,
}

pub(super) struct UpstreamStdioProcess {
    pub(super) child: Child,
    pub(super) stdin: Arc<Mutex<ChildStdin>>,
    pub(super) pending_rpc: Arc<std::sync::Mutex<Option<PendingStdioRpc>>>,
    pub(super) initialized: bool,
    pub(super) cached_init_response: Option<Value>,
    pub(super) tool_annotations: Arc<std::sync::Mutex<BTreeMap<String, CachedToolAnnotations>>>,
    pub(super) annotations_loaded: Arc<AtomicBool>,
    pub(super) annotations_epoch: Arc<std::sync::atomic::AtomicU64>,
    pub(super) stderr_tail: Arc<std::sync::Mutex<String>>,
    pub(super) reader_task: tokio::task::JoinHandle<()>,
    pub(super) _network_guard: Option<StdioNetworkGuard>,
}

pub(super) struct StdioBackendHandle {
    pub(super) backend_fingerprint: String,
    pub(super) stdin: Arc<Mutex<ChildStdin>>,
    pub(super) allow_elicitation: Arc<AtomicBool>,
    pub(super) idle_notif_tx: tokio::sync::broadcast::Sender<Value>,
    pub(super) pending_idle_notifs: Arc<std::sync::Mutex<VecDeque<Value>>>,
    pub(super) rpc_state: Mutex<UpstreamStdioProcess>,
}

impl Drop for UpstreamStdioProcess {
    fn drop(&mut self) {
        self.reader_task.abort();
        let _ = self.child.start_kill();
    }
}

pub(super) fn with_id(mut resp: Value, id: Value) -> Value {
    if let Some(obj) = resp.as_object_mut() {
        obj.insert("id".to_string(), id);
    }
    resp
}

pub(super) fn extract_annotations_map(tools: &[Value]) -> BTreeMap<String, CachedToolAnnotations> {
    let mut map = BTreeMap::new();
    for t in tools {
        let Some(name) = t.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        let ann = t.get("annotations");
        map.insert(
            name.to_string(),
            CachedToolAnnotations {
                read_only_hint: ann.and_then(|a| a.get("readOnlyHint")).and_then(|b| b.as_bool()),
                destructive_hint: ann
                    .and_then(|a| a.get("destructiveHint"))
                    .and_then(|b| b.as_bool()),
            },
        );
    }
    map
}

pub(super) fn is_loopback_http_url(raw: &str) -> bool {
    crate::mcp_oauth::parse_url_scheme_and_host(raw)
        .map(|(is_https, host)| {
            !is_https && matches!(host.as_str(), "127.0.0.1" | "::1" | "localhost")
        })
        .unwrap_or(false)
}

pub(super) fn redact_url_userinfo(raw: &str) -> String {
    if let Some((scheme, after)) = raw.split_once("://") {
        if let Some((_userinfo, host_and_rest)) = after.split_once('@') {
            return format!("{scheme}://[REDACTED]@{host_and_rest}");
        }
    }
    raw.to_string()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StdioSandboxPlan {
    pub program: String,
    pub args: Vec<String>,
    pub sandbox_mode: &'static str,
    pub isolated_tmp_dir: Option<PathBuf>,
}

pub(super) fn resolve_path_preserving_nonexistent(path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }
    let components: Vec<std::path::Component<'_>> = path.components().collect();
    let mut deepest_idx = 0usize;
    let mut probe = PathBuf::new();
    let mut cur_resolved = PathBuf::new();
    for (idx, comp) in components.iter().enumerate() {
        probe.push(comp.as_os_str());
        if let Ok(canon) = std::fs::canonicalize(&probe) {
            cur_resolved = canon;
            deepest_idx = idx + 1;
        }
    }
    let mut out = if deepest_idx > 0 {
        cur_resolved
    } else {
        PathBuf::new()
    };
    for comp in &components[deepest_idx..] {
        match comp {
            std::path::Component::Prefix(p) => out.push(p.as_os_str()),
            std::path::Component::RootDir => out.push(std::path::MAIN_SEPARATOR_STR),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if out.as_os_str().is_empty()
                    || matches!(out.components().next_back(), Some(std::path::Component::ParentDir))
                {
                    out.push("..");
                } else {
                    out.pop();
                }
            }
            std::path::Component::Normal(seg) => {
                out.push(seg);
                if let Ok(canon) = std::fs::canonicalize(&out) {
                    out = canon;
                }
            }
        }
    }
    out
}

#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
pub(crate) fn is_unsafe_home_subpath(host_home: &Path, path: &Path) -> bool {
    let hh = resolve_path_preserving_nonexistent(host_home);
    let p = resolve_path_preserving_nonexistent(path);
    if p == hh || hh.starts_with(&p) {
        return true;
    }
    let Ok(rel) = p.strip_prefix(&hh) else {
        return false;
    };
    let Some(first) = rel
        .components()
        .next()
        .and_then(|c| c.as_os_str().to_str())
        .map(|s| s.to_ascii_lowercase())
    else {
        return true;
    };
    first.starts_with(".env")
        || matches!(
            first.as_str(),
            ".ssh"
                | ".aws"
                | ".gnupg"
                | ".kube"
                | ".aegis"
                | ".config"
                | ".docker"
                | ".netrc"
                | ".npmrc"
                | ".pypirc"
                | ".git-credentials"
                | ".cargo"
                | ".local"
                | ".mozilla"
                | ".pki"
                | "library"
        )
}

pub(super) fn stdio_os_sandbox_available() -> bool {
    static AVAILABLE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *AVAILABLE.get_or_init(|| {
        if std::env::var("AOS_MCP_STDIO_SANDBOX")
            .ok()
            .is_some_and(|v| v.eq_ignore_ascii_case("off") || v == "0")
        {
            return false;
        }
        #[cfg(target_os = "linux")]
        {
            let Some(bwrap) = aos_sandbox::linux_bwrap_path() else {
                return false;
            };
            std::process::Command::new(bwrap)
                .args([
                    "--ro-bind",
                    "/",
                    "/",
                    "--dev",
                    "/dev",
                    "--proc",
                    "/proc",
                    "--tmpfs",
                    "/tmp",
                    "--unshare-pid",
                    "--unshare-ipc",
                    "--die-with-parent",
                    "/bin/true",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        }
        #[cfg(target_os = "macos")]
        {
            Path::new("/usr/bin/sandbox-exec").is_file()
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            false
        }
    })
}

#[cfg(target_os = "linux")]
pub(super) fn resolve_stdio_egress_shim_exe() -> Option<PathBuf> {
    let is_aegis_bin = |p: &Path| -> bool {
        let Some(name) = p.file_name().map(|n| n.to_string_lossy()) else {
            return false;
        };
        (matches!(name.as_ref(), "aegis-os" | "aos") || name.starts_with("aegis-os-")) && p.is_file()
    };
    if let Some(explicit) = std::env::var_os("AOS_EGRESS_SHIM_BIN").map(PathBuf::from) {
        if is_aegis_bin(&explicit) {
            return Some(explicit);
        }
    }
    if let Ok(cur) = std::env::current_exe() {
        if is_aegis_bin(&cur) {
            return Some(cur);
        }
        if let Some(sibling) = cur.parent().map(|d| d.join("aegis-os")) {
            if is_aegis_bin(&sibling) {
                return Some(sibling);
            }
        }
        if let Some(parent_sibling) = cur.parent().and_then(|d| d.parent()).map(|d| d.join("aegis-os")) {
            if is_aegis_bin(&parent_sibling) {
                return Some(parent_sibling);
            }
        }
    }
    None
}

#[derive(Debug, Clone, Default)]
pub struct StdioSandboxOptions {
    pub isolate_network: bool,
    pub proxy_url: Option<String>,
    pub linux_bridge_exe: Option<PathBuf>,
    pub linux_bridge_sock: Option<PathBuf>,
    pub linux_bridge_dir: Option<PathBuf>,
    pub extra_ro_dirs: Vec<PathBuf>,
    pub runtime_data_root: Option<PathBuf>,
}

/// Builds an OS-confined command plan for an upstream `stdio` MCP child (`npx` / `uvx` / local bin)
/// that masks host `$HOME` credentials (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.aegis`).
pub fn build_stdio_sandbox_plan_with_mode(
    command: &str,
    args: &[String],
    cwd: Option<&Path>,
    iso_home: &Path,
    host_home: Option<&Path>,
    use_os_sandbox: bool,
) -> StdioSandboxPlan {
    build_stdio_sandbox_plan_full(
        command,
        args,
        cwd,
        iso_home,
        host_home,
        use_os_sandbox,
        &StdioSandboxOptions::default(),
    )
}

fn collect_safe_arg_tmp_paths(
    args: &[String],
    host_home: Option<&Path>,
    extra_ro_dirs: &[PathBuf],
    runtime_data_root: Option<&Path>,
) -> std::collections::BTreeSet<PathBuf> {
    let env_tmp = std::env::temp_dir();
    let valid_env_tmp = env_tmp.is_absolute() && env_tmp != Path::new("/");
    #[cfg(not(target_os = "macos"))]
    let raw_roots = {
        let mut r = vec![PathBuf::from("/tmp")];
        if valid_env_tmp {
            r.push(env_tmp.clone());
        }
        r
    };
    #[cfg(target_os = "macos")]
    let raw_roots = {
        let mut r = vec![PathBuf::from("/tmp"), PathBuf::from("/private/tmp")];
        if valid_env_tmp {
            r.push(env_tmp.clone());
        }
        r
    };
    let canon_env_tmp = if valid_env_tmp {
        std::fs::canonicalize(&env_tmp).ok()
    } else {
        None
    };
    let mut canon_roots: Vec<PathBuf> = Vec::new();
    for r in &raw_roots {
        if let Ok(c) = std::fs::canonicalize(r) {
            if !canon_roots.contains(&c) {
                canon_roots.push(c);
            }
        } else if !canon_roots.contains(r) {
            canon_roots.push(r.clone());
        }
    }

    let is_under_raw_root = |p: &Path| {
        raw_roots.iter().any(|r| p != r.as_path() && p.starts_with(r))
            || canon_roots.iter().any(|r| p != r.as_path() && p.starts_with(r))
    };
    let is_extra_ro = |p: &Path| {
        extra_ro_dirs
            .iter()
            .any(|ro| p == ro.as_path() || p.starts_with(ro))
    };
    let canon_rt = runtime_data_root.map(resolve_path_preserving_nonexistent);
    let is_under_runtime_root = |p: &Path| {
        runtime_data_root.is_some_and(|rt| p == rt || p.starts_with(rt))
            || canon_rt
                .as_ref()
                .is_some_and(|crt| p == crt.as_path() || p.starts_with(crt))
    };
    let is_inside_env_tmp = |p: &Path| {
        canon_env_tmp
            .as_ref()
            .is_some_and(|cet| p != cet.as_path() && p.starts_with(cet))
    };
    let is_safe_tmp_target = |raw: &Path, resolved: &Path| -> bool {
        let raw_str = raw.to_string_lossy();
        let res_str = resolved.to_string_lossy();
        canon_roots
            .iter()
            .any(|r| resolved != r.as_path() && resolved.starts_with(r))
            && !is_extra_ro(raw)
            && !is_extra_ro(resolved)
            && !is_under_runtime_root(raw)
            && !is_under_runtime_root(resolved)
            && !aos_core::security::is_dotenv_secret_path(&raw_str)
            && !aos_core::security::is_dotenv_secret_path(&res_str)
            && !aos_core::security::is_git_internal_path(&raw_str)
            && !aos_core::security::is_git_internal_path(&res_str)
            && host_home.is_none_or(|hh| {
                !is_unsafe_home_subpath(hh, raw)
                    && !is_unsafe_home_subpath(hh, resolved)
                    && (is_inside_env_tmp(resolved)
                        || (raw != hh
                            && !raw.starts_with(hh)
                            && resolved != hh
                            && !resolved.starts_with(hh)))
            })
    };

    let mut rw_tmp_paths = std::collections::BTreeSet::<PathBuf>::new();
    for a in args {
        let ap = Path::new(a);
        if ap.is_absolute()
            && is_under_raw_root(ap)
            && !ap
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            if ap.exists() {
                if let Ok(canon_ap) = std::fs::canonicalize(ap) {
                    if is_safe_tmp_target(ap, &canon_ap) {
                        rw_tmp_paths.insert(ap.to_path_buf());
                    }
                }
            } else if let Some(parent) = ap.parent() {
                if is_under_raw_root(parent) && parent.is_dir() {
                    if let Ok(canon_parent) = std::fs::canonicalize(parent) {
                        let resolved_ap = resolve_path_preserving_nonexistent(ap);
                        if is_safe_tmp_target(parent, &canon_parent)
                            && is_safe_tmp_target(ap, &resolved_ap)
                        {
                            rw_tmp_paths.insert(parent.to_path_buf());
                        }
                    }
                }
            }
        }
    }
    rw_tmp_paths
}

/// Escapes a string/path for safe interpolation inside a macOS Seatbelt (SBPL) double-quoted
/// literal. Rejects `\r`, `\n`, and `\0` and escapes backslashes before double quotes so a
/// trailing backslash cannot break out of the string literal.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn escape_sbpl_string(raw: &str) -> anyhow::Result<String> {
    if raw.contains('\0') || raw.contains('\n') || raw.contains('\r') {
        anyhow::bail!("SBPL string contains forbidden control character (\\0, \\n, or \\r)");
    }
    Ok(raw.replace('\\', "\\\\").replace('"', "\\\""))
}

#[cfg(target_os = "linux")]
fn mask_nested_git_and_dotenv_for_bwrap(root: &Path, bargs: &mut Vec<String>) {
    const MAX_DEPTH: usize = 16;
    const MAX_ENTRIES: usize = 20_000;
    let mut visited = 0usize;
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        if visited >= MAX_ENTRIES {
            break;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for ent in entries.flatten() {
            if visited >= MAX_ENTRIES {
                break;
            }
            visited += 1;
            let p = ent.path();
            let Ok(meta) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let name = ent.file_name();
            let name_s = name.to_string_lossy();
            if name_s.eq_ignore_ascii_case(".git") {
                if meta.is_dir() {
                    bargs.push("--tmpfs".to_string());
                    bargs.push(p.display().to_string());
                } else if meta.is_file() {
                    bargs.push("--ro-bind".to_string());
                    bargs.push("/dev/null".to_string());
                    bargs.push(p.display().to_string());
                }
                continue;
            }
            if meta.is_file() && aos_core::security::is_dotenv_secret_filename(&name_s) {
                bargs.push("--ro-bind".to_string());
                bargs.push("/dev/null".to_string());
                bargs.push(p.display().to_string());
            } else if meta.is_dir() && depth < MAX_DEPTH {
                stack.push((p, depth + 1));
            }
        }
    }
}

/// Full OS-confined `stdio` MCP command plan builder supporting network namespace isolation,
/// Linux `egress-shim` bridge or macOS Seatbelt loopback proxy allowlisting, and read-only `.mcpb`
/// bundle mounts.
pub fn build_stdio_sandbox_plan_full(
    command: &str,
    args: &[String],
    cwd: Option<&Path>,
    iso_home: &Path,
    host_home: Option<&Path>,
    use_os_sandbox: bool,
    opts: &StdioSandboxOptions,
) -> StdioSandboxPlan {
    if !use_os_sandbox {
        return StdioSandboxPlan {
            program: command.to_string(),
            args: args.to_vec(),
            sandbox_mode: "env_isolated",
            isolated_tmp_dir: None,
        };
    }

    #[cfg(target_os = "linux")]
    {
        if let Some(bwrap) = aos_sandbox::linux_bwrap_path() {
            let iso_tmp = iso_home.join("tmp");
            let mut bargs = vec![
                "--ro-bind".to_string(),
                "/".to_string(),
                "/".to_string(),
                "--dev".to_string(),
                "/dev".to_string(),
                "--proc".to_string(),
                "/proc".to_string(),
                "--tmpfs".to_string(),
                "/tmp".to_string(),
                "--unshare-pid".to_string(),
                "--unshare-ipc".to_string(),
            ];
            if opts.isolate_network {
                bargs.push("--unshare-net".to_string());
            }
            let is_extra_ro = |p: &Path| {
                opts.extra_ro_dirs
                    .iter()
                    .any(|ro| p == ro.as_path() || p.starts_with(ro))
            };
            let is_under_rt = |p: &Path| {
                opts.runtime_data_root.as_ref().is_some_and(|rt| {
                    let crt = resolve_path_preserving_nonexistent(rt);
                    let cp = resolve_path_preserving_nonexistent(p);
                    p == rt.as_path()
                        || p.starts_with(rt)
                        || cp == crt
                        || cp.starts_with(&crt)
                })
            };
            let rw_tmp_paths = collect_safe_arg_tmp_paths(
                args,
                host_home,
                &opts.extra_ro_dirs,
                opts.runtime_data_root.as_deref(),
            );
            let is_under_host_home = |p: &Path| {
                host_home.is_some_and(|hh| {
                    let ch = resolve_path_preserving_nonexistent(hh);
                    let cp = resolve_path_preserving_nonexistent(p);
                    p == hh || p.starts_with(hh) || cp == ch || cp.starts_with(&ch)
                })
            };
            let mut post_home_tmp_paths = Vec::new();
            for path in &rw_tmp_paths {
                let covered_by_parent_dir = rw_tmp_paths
                    .iter()
                    .any(|anc| anc != path && anc.is_dir() && path.starts_with(anc));
                if !covered_by_parent_dir {
                    if is_under_host_home(path) {
                        post_home_tmp_paths.push(path.clone());
                    } else {
                        bargs.push("--bind".to_string());
                        bargs.push(path.display().to_string());
                        bargs.push(path.display().to_string());
                    }
                }
            }
            if let Some(hh) = host_home {
                if hh != iso_home && hh.is_absolute() {
                    bargs.push("--tmpfs".to_string());
                    bargs.push(hh.display().to_string());
                    // Preserve explicit safe binary under $HOME (e.g. ~/.nvm, ~/.local) without exposing secrets.
                    let cmd_p = Path::new(command);
                    if cmd_p.is_absolute()
                        && cmd_p.starts_with(hh)
                        && !is_unsafe_home_subpath(hh, cmd_p)
                        && cmd_p.exists()
                    {
                        bargs.push("--ro-bind".to_string());
                        bargs.push(cmd_p.display().to_string());
                        bargs.push(cmd_p.display().to_string());
                    }
                }
            }
            if let Some(ref rt_root) = opts.runtime_data_root {
                let canon_rt = resolve_path_preserving_nonexistent(rt_root);
                let masked_by_home = host_home.is_some_and(|hh| {
                    let ch = resolve_path_preserving_nonexistent(hh);
                    canon_rt == ch || canon_rt.starts_with(&ch)
                });
                let masked_by_tmp =
                    canon_rt == Path::new("/tmp") || canon_rt.starts_with("/tmp/");
                if rt_root.is_dir()
                    && rt_root.is_absolute()
                    && !masked_by_home
                    && !masked_by_tmp
                    && rt_root != iso_home
                {
                    bargs.push("--tmpfs".to_string());
                    bargs.push(rt_root.display().to_string());
                }
            }
            for path in &post_home_tmp_paths {
                bargs.push("--bind".to_string());
                bargs.push(path.display().to_string());
                bargs.push(path.display().to_string());
            }
            let bridge_active = opts.isolate_network
                && opts.proxy_url.is_some()
                && opts.linux_bridge_exe.is_some()
                && opts.linux_bridge_sock.is_some();
            if bridge_active {
                if let Some(ref bdir) = opts.linux_bridge_dir {
                    let d = bdir.display().to_string();
                    bargs.extend([
                        "--dir".to_string(),
                        d.clone(),
                        "--ro-bind".to_string(),
                        d.clone(),
                        d,
                    ]);
                }
                if let Some(ref exe) = opts.linux_bridge_exe {
                    if exe.is_absolute()
                        && exe.is_file()
                        && (exe.starts_with("/tmp")
                            || host_home.is_some_and(|hh| {
                                exe.starts_with(hh) && !is_unsafe_home_subpath(hh, exe)
                            }))
                    {
                        let e = exe.display().to_string();
                        bargs.extend(["--ro-bind".to_string(), e.clone(), e]);
                    }
                }
                if let Some(ref purl) = opts.proxy_url {
                    for k in [
                        "HTTP_PROXY",
                        "HTTPS_PROXY",
                        "ALL_PROXY",
                        "http_proxy",
                        "https_proxy",
                        "all_proxy",
                    ] {
                        bargs.extend(["--setenv".to_string(), k.to_string(), purl.clone()]);
                    }
                    for k in ["NO_PROXY", "no_proxy"] {
                        bargs.extend(["--setenv".to_string(), k.to_string(), String::new()]);
                    }
                }
            }
            for dir in &opts.extra_ro_dirs {
                if dir.is_absolute()
                    && dir.exists()
                    && host_home.is_none_or(|hh| !is_unsafe_home_subpath(hh, dir))
                {
                    let ds = dir.display().to_string();
                    bargs.extend(["--ro-bind".to_string(), ds.clone(), ds]);
                }
            }
            bargs.push("--bind".to_string());
            bargs.push(iso_home.display().to_string());
            bargs.push(iso_home.display().to_string());
            if let Some(dir) = cwd {
                if is_extra_ro(dir) {
                    bargs.push("--chdir".to_string());
                    bargs.push(dir.display().to_string());
                } else if dir.is_absolute() && dir.exists() {
                    let canon_dir = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
                    let canon_iso = resolve_path_preserving_nonexistent(iso_home);
                    if dir == iso_home || canon_dir.starts_with(&canon_iso) {
                        bargs.push("--chdir".to_string());
                        bargs.push(dir.display().to_string());
                    } else if !is_under_rt(dir)
                        && !is_under_rt(&canon_dir)
                        && host_home.is_none_or(|hh| {
                            !is_unsafe_home_subpath(hh, dir)
                                && !is_unsafe_home_subpath(hh, &canon_dir)
                        })
                        && !aos_core::security::is_git_internal_path(&canon_dir.to_string_lossy())
                        && !aos_core::security::is_dotenv_secret_path(&canon_dir.to_string_lossy())
                    {
                        bargs.push("--ro-bind".to_string());
                        bargs.push(dir.display().to_string());
                        bargs.push(dir.display().to_string());
                        mask_nested_git_and_dotenv_for_bwrap(dir, &mut bargs);
                        bargs.push("--chdir".to_string());
                        bargs.push(dir.display().to_string());
                    } else {
                        bargs.push("--chdir".to_string());
                        bargs.push(iso_home.display().to_string());
                    }
                } else {
                    bargs.push("--chdir".to_string());
                    bargs.push(iso_home.display().to_string());
                }
            } else {
                bargs.push("--chdir".to_string());
                bargs.push(iso_home.display().to_string());
            }
            bargs.push("--setenv".to_string());
            bargs.push("HOME".to_string());
            bargs.push(iso_home.display().to_string());
            bargs.push("--setenv".to_string());
            bargs.push("USERPROFILE".to_string());
            bargs.push(iso_home.display().to_string());
            bargs.push("--setenv".to_string());
            bargs.push("TMPDIR".to_string());
            bargs.push(iso_tmp.display().to_string());
            bargs.push("--die-with-parent".to_string());
            bargs.push("--new-session".to_string());
            bargs.push("--".to_string());
            if bridge_active {
                if let (Some(exe), Some(sock), Some(purl)) = (
                    opts.linux_bridge_exe.as_ref(),
                    opts.linux_bridge_sock.as_ref(),
                    opts.proxy_url.as_ref(),
                ) {
                    bargs.push(exe.display().to_string());
                    bargs.push("egress-shim".to_string());
                    bargs.push("--listen".to_string());
                    bargs.push(aos_sandbox::bridge::proxy_host_port(purl));
                    bargs.push("--unix".to_string());
                    bargs.push(sock.display().to_string());
                    bargs.push("--".to_string());
                }
            }
            bargs.push(command.to_string());
            bargs.extend(args.iter().cloned());
            return StdioSandboxPlan {
                program: bwrap.to_string(),
                args: bargs,
                sandbox_mode: "linux_bwrap",
                isolated_tmp_dir: Some(iso_tmp),
            };
        }
    }

    #[cfg(target_os = "macos")]
    {
        if Path::new("/usr/bin/sandbox-exec").is_file() {
            let iso_tmp = iso_home.join("tmp");
            let fail_closed_plan = || {
                let mut pargs = vec![
                    "-p".to_string(),
                    "(version 1)\n(deny default)\n".to_string(),
                    command.to_string(),
                ];
                pargs.extend(args.iter().cloned());
                StdioSandboxPlan {
                    program: "/usr/bin/sandbox-exec".to_string(),
                    args: pargs,
                    sandbox_mode: "macos_seatbelt",
                    isolated_tmp_dir: Some(iso_tmp.clone()),
                }
            };
            let push_private_mirror = |sb: &mut String, rule: &str, p: &str| -> anyhow::Result<()> {
                if p.starts_with("/var/") || p.starts_with("/tmp/") {
                    let pq = escape_sbpl_string(&format!("/private{p}"))?;
                    sb.push_str(&format!("({rule} (subpath \"{pq}\"))\n"));
                }
                Ok(())
            };

            let mut sb = String::from(
                "(version 1)\n\
                 (allow default)\n\
                 (deny appleevent-send)\n\
                 (deny file-write*)\n\
                 (allow file-write*\n\
                     (literal \"/dev/null\")\n\
                     (literal \"/dev/zero\")\n\
                     (literal \"/dev/random\")\n\
                     (literal \"/dev/urandom\")\n\
                     (literal \"/dev/tty\")\n\
                 )\n\
                 (deny file-read-data\n\
                     (subpath \"/Users\")\n\
                     (subpath \"/home\")\n",
            );
            if let Some(hh) = host_home {
                let hh_s = hh.display().to_string();
                let Ok(hh_q) = escape_sbpl_string(&hh_s) else {
                    return fail_closed_plan();
                };
                sb.push_str(&format!("    (subpath \"{hh_q}\")\n"));
                if hh_s.starts_with("/var/") || hh_s.starts_with("/tmp/") {
                    let Ok(pq) = escape_sbpl_string(&format!("/private{hh_s}")) else {
                        return fail_closed_plan();
                    };
                    sb.push_str(&format!("    (subpath \"{pq}\")\n"));
                }
                let hh_canon = resolve_path_preserving_nonexistent(hh)
                    .display()
                    .to_string();
                if hh_canon != hh_s {
                    let Ok(hcq) = escape_sbpl_string(&hh_canon) else {
                        return fail_closed_plan();
                    };
                    sb.push_str(&format!("    (subpath \"{hcq}\")\n"));
                }
            }
            sb.push_str(")\n");

            if let Some(ref rt_root) = opts.runtime_data_root {
                let rt_str = rt_root.display().to_string();
                let Ok(rt_q) = escape_sbpl_string(&rt_str) else {
                    return fail_closed_plan();
                };
                sb.push_str(&format!("(deny file-read* file-write* (subpath \"{rt_q}\"))\n"));
                if push_private_mirror(&mut sb, "deny file-read* file-write*", &rt_str).is_err() {
                    return fail_closed_plan();
                }
                let rt_canon = resolve_path_preserving_nonexistent(rt_root)
                    .display()
                    .to_string();
                if rt_canon != rt_str {
                    let Ok(rc_q) = escape_sbpl_string(&rt_canon) else {
                        return fail_closed_plan();
                    };
                    sb.push_str(&format!("(deny file-read* file-write* (subpath \"{rc_q}\"))\n"));
                }
            }

            let iso_str = iso_home.display().to_string();
            let Ok(iso_q) = escape_sbpl_string(&iso_str) else {
                return fail_closed_plan();
            };
            sb.push_str(&format!("(allow file-read* file-write* (subpath \"{iso_q}\"))\n"));
            if push_private_mirror(&mut sb, "allow file-read* file-write*", &iso_str).is_err() {
                return fail_closed_plan();
            }
            let iso_canon = resolve_path_preserving_nonexistent(iso_home);
            let iso_canon_str = iso_canon.display().to_string();
            if iso_canon_str != iso_str {
                let Ok(ic_q) = escape_sbpl_string(&iso_canon_str) else {
                    return fail_closed_plan();
                };
                sb.push_str(&format!("(allow file-read* file-write* (subpath \"{ic_q}\"))\n"));
            }

            let tmp_str = iso_tmp.display().to_string();
            let Ok(tmp_q) = escape_sbpl_string(&tmp_str) else {
                return fail_closed_plan();
            };
            sb.push_str(&format!("(allow file-read* file-write* (subpath \"{tmp_q}\"))\n"));
            if push_private_mirror(&mut sb, "allow file-read* file-write*", &tmp_str).is_err() {
                return fail_closed_plan();
            }

            let cmd_p = Path::new(command);
            if cmd_p.is_absolute()
                && host_home.is_none_or(|hh| !is_unsafe_home_subpath(hh, cmd_p))
            {
                let cs = cmd_p.display().to_string();
                if let Ok(cq) = escape_sbpl_string(&cs) {
                    sb.push_str(&format!("(allow file-read* (literal \"{cq}\"))\n"));
                    if let Ok(canon_cmd) = std::fs::canonicalize(cmd_p) {
                        let ccs = canon_cmd.display().to_string();
                        if ccs != cs {
                            if let Ok(ccq) = escape_sbpl_string(&ccs) {
                                sb.push_str(&format!("(allow file-read* (literal \"{ccq}\"))\n"));
                            }
                        }
                    }
                }
            }

            for dir in &opts.extra_ro_dirs {
                if !dir.is_absolute()
                    || host_home.is_some_and(|hh| is_unsafe_home_subpath(hh, dir))
                {
                    continue;
                }
                let d_str = dir.display().to_string();
                if let Ok(d_q) = escape_sbpl_string(&d_str) {
                    sb.push_str(&format!("(allow file-read* (subpath \"{d_q}\"))\n"));
                    let _ = push_private_mirror(&mut sb, "allow file-read*", &d_str);
                }
            }

            if let Some(dir) = cwd {
                let canon_dir = resolve_path_preserving_nonexistent(dir);
                if dir.is_absolute()
                    && dir.exists()
                    && !aos_core::security::is_git_internal_path(&canon_dir.to_string_lossy())
                    && !aos_core::security::is_dotenv_secret_path(&canon_dir.to_string_lossy())
                    && host_home.is_none_or(|hh| {
                        !is_unsafe_home_subpath(hh, dir) && !is_unsafe_home_subpath(hh, &canon_dir)
                    })
                {
                    let c_str = dir.display().to_string();
                    if let Ok(c_q) = escape_sbpl_string(&c_str) {
                        sb.push_str(&format!("(allow file-read* (subpath \"{c_q}\"))\n"));
                        let _ = push_private_mirror(&mut sb, "allow file-read*", &c_str);
                        let cc_str = canon_dir.display().to_string();
                        if cc_str != c_str {
                            if let Ok(cc_q) = escape_sbpl_string(&cc_str) {
                                sb.push_str(&format!("(allow file-read* (subpath \"{cc_q}\"))\n"));
                            }
                        }
                    }
                }
            }

            let rw_tmp_paths = collect_safe_arg_tmp_paths(
                args,
                host_home,
                &opts.extra_ro_dirs,
                opts.runtime_data_root.as_deref(),
            );
            for path in &rw_tmp_paths {
                let covered_by_parent_dir = rw_tmp_paths
                    .iter()
                    .any(|anc| anc != path && anc.is_dir() && path.starts_with(anc));
                if covered_by_parent_dir {
                    continue;
                }
                let matcher = if path.is_dir() { "subpath" } else { "literal" };
                let p_str = path.display().to_string();
                let Ok(p_q) = escape_sbpl_string(&p_str) else {
                    continue;
                };
                sb.push_str(&format!(
                    "(allow file-read* file-write* ({matcher} \"{p_q}\"))\n"
                ));
                let emitted_priv = (p_str.starts_with("/var/") || p_str.starts_with("/tmp/"))
                    .then(|| format!("/private{p_str}"));
                if let Some(ref priv_p) = emitted_priv {
                    if let Ok(priv_q) = escape_sbpl_string(priv_p) {
                        sb.push_str(&format!(
                            "(allow file-read* file-write* ({matcher} \"{priv_q}\"))\n"
                        ));
                    }
                }
                if let Ok(canon_p) = std::fs::canonicalize(path) {
                    let cs = canon_p.display().to_string();
                    if cs != p_str && emitted_priv.as_deref() != Some(cs.as_str()) {
                        if let Ok(cq) = escape_sbpl_string(&cs) {
                            sb.push_str(&format!(
                                "(allow file-read* file-write* ({matcher} \"{cq}\"))\n"
                            ));
                        }
                    }
                }
            }

            if let Some(hh) = host_home {
                for sub in [
                    ".ssh",
                    ".aws",
                    ".gnupg",
                    ".kube",
                    ".aegis",
                    ".config",
                    ".docker",
                    ".netrc",
                    ".npmrc",
                    ".pypirc",
                    ".git-credentials",
                    ".cargo",
                    ".local",
                    ".mozilla",
                    ".pki",
                    ".zshrc",
                    ".zshenv",
                    ".zprofile",
                    ".zlogin",
                    ".bashrc",
                    ".bash_profile",
                    ".profile",
                    "Library",
                    "Library/Keychains",
                ] {
                    let p_str = hh.join(sub).display().to_string();
                    let Ok(p) = escape_sbpl_string(&p_str) else {
                        return fail_closed_plan();
                    };
                    sb.push_str(&format!("(deny file-read* file-write* (subpath \"{p}\"))\n"));
                    if push_private_mirror(&mut sb, "deny file-read* file-write*", &p_str).is_err() {
                        return fail_closed_plan();
                    }
                }
                let hh_str = hh.display().to_string();
                let escape_re = |s: &str| {
                    let mut out = String::with_capacity(s.len());
                    for ch in s.chars() {
                        if matches!(
                            ch,
                            '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$'
                        ) {
                            out.push('\\');
                        }
                        out.push(ch);
                    }
                    out
                };
                let hh_re = escape_re(&hh_str).replace('"', "\\\"");
                sb.push_str(&format!(
                    "(deny file-read* file-write* (regex #\"^{hh_re}/\\.env(\\..*)?$\"))\n"
                ));
                if hh_str.starts_with("/var/") || hh_str.starts_with("/tmp/") {
                    let priv_re = escape_re(&format!("/private{hh_str}")).replace('"', "\\\"");
                    sb.push_str(&format!(
                        "(deny file-read* file-write* (regex #\"^{priv_re}/\\.env(\\..*)?$\"))\n"
                    ));
                }
            }

            sb.push_str(
                "(deny file-read* file-write*\n\
                     (regex #\".*/\\.git(/.*)?$\")\n\
                     (regex #\".*/\\.env(\\.[^/]+)?$\")\n\
                 )\n",
            );

            if opts.isolate_network {
                let mut outbound_targets = vec![format!("(remote unix-socket (subpath \"{iso_q}\"))")];
                if iso_str.starts_with("/var/") || iso_str.starts_with("/tmp/") {
                    let Ok(pq) = escape_sbpl_string(&format!("/private{iso_str}")) else {
                        return fail_closed_plan();
                    };
                    outbound_targets.push(format!("(remote unix-socket (subpath \"{pq}\"))"));
                }
                if let Some(ref purl) = opts.proxy_url {
                    let port_pat = purl
                        .rsplit_once(':')
                        .map(|(_, port)| port.trim_end_matches('/'))
                        .filter(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
                        .unwrap_or("*");
                    outbound_targets.push(format!("(remote ip \"localhost:{port_pat}\")"));
                }
                sb.push_str("(deny network-outbound)\n(allow network-outbound\n    ");
                sb.push_str(&outbound_targets.join("\n    "));
                sb.push_str("\n)\n");
            }
            let mut pargs = vec!["-p".to_string(), sb, command.to_string()];
            pargs.extend(args.iter().cloned());
            return StdioSandboxPlan {
                program: "/usr/bin/sandbox-exec".to_string(),
                args: pargs,
                sandbox_mode: "macos_seatbelt",
                isolated_tmp_dir: Some(iso_tmp),
            };
        }
    }

    let _ = (host_home, cwd, iso_home, opts);
    StdioSandboxPlan {
        program: command.to_string(),
        args: args.to_vec(),
        sandbox_mode: "env_isolated",
        isolated_tmp_dir: None,
    }
}

pub fn build_stdio_sandbox_plan(
    command: &str,
    args: &[String],
    cwd: Option<&Path>,
    iso_home: &Path,
    host_home: Option<&Path>,
) -> StdioSandboxPlan {
    build_stdio_sandbox_plan_with_mode(
        command,
        args,
        cwd,
        iso_home,
        host_home,
        stdio_os_sandbox_available(),
    )
}

pub(crate) fn is_forbidden_upstream_env_key(key: &str) -> bool {
    let trimmed = key.trim();
    if trimmed.is_empty() || trimmed.contains('\0') || trimmed.contains('=') {
        return true;
    }
    let upper = trimmed.to_ascii_uppercase();
    if upper.starts_with("LD_")
        || upper.starts_with("DYLD_")
        || upper.starts_with("AOS_")
        || upper.starts_with("PYTHON")
    {
        return true;
    }
    matches!(
        upper.as_str(),
        "NODE_OPTIONS"
            | "NODE_PATH"
            | "RUBYOPT"
            | "RUBYLIB"
            | "PERL5OPT"
            | "PERL5LIB"
            | "BASH_ENV"
            | "ENV"
            | "IFS"
            | "CDPATH"
            | "GLOBIGNORE"
            | "PS4"
            | "SHELLOPTS"
            | "HOME"
            | "USERPROFILE"
            | "TMPDIR"
            | "TEMP"
            | "TMP"
            | "PATH"
            | "HTTP_PROXY"
            | "HTTPS_PROXY"
            | "ALL_PROXY"
            | "NO_PROXY"
            | "FTP_PROXY"
            | "SSL_CERT_FILE"
            | "SSL_CERT_DIR"
            | "NODE_EXTRA_CA_CERTS"
            | "CURL_CA_BUNDLE"
            | "REQUESTS_CA_BUNDLE"
            | "AEGIS_EGRESS_BRIDGE_TOKEN"
    ) || upper == aos_sandbox::bridge::BRIDGE_TOKEN_ENV.to_ascii_uppercase()
}

pub(super) fn stdio_unisolated_fallback_env_enabled() -> bool {
    std::env::var("AOS_MCP_STDIO_ALLOW_UNISOLATED_FALLBACK")
        .ok()
        .is_some_and(|v| matches!(v.trim(), "1" | "true" | "yes"))
}

pub(super) fn enforce_stdio_network_isolation_requirements(
    server_id: &str,
    isolate_network: bool,
    has_allowed_hosts: bool,
    sandbox_available: bool,
    is_linux: bool,
    has_linux_shim: bool,
    allow_unisolated_fallback: bool,
) -> anyhow::Result<()> {
    if !isolate_network || allow_unisolated_fallback {
        return Ok(());
    }
    if !sandbox_available {
        bail!(
            "Refusing to spawn network-isolated stdio MCP server '{}': OS sandbox unavailable (set AOS_MCP_STDIO_ALLOW_UNISOLATED_FALLBACK=1 only for local dev/testing)",
            server_id
        );
    }
    if is_linux && has_allowed_hosts && !has_linux_shim {
        bail!(
            "Refusing to spawn network-isolated stdio MCP server '{}' with allowed_hosts: Linux egress-shim binary not found (install aegis-os or set AOS_EGRESS_SHIM_BIN)",
            server_id
        );
    }
    Ok(())
}

pub(super) async fn spawn_upstream_stdio(
    key_store: &VaultKeyStore,
    runtime_data_root: &Path,
    server: &AdoptedMcpServerRecord,
    allow_unisolated_fallback: bool,
) -> anyhow::Result<StdioBackendHandle> {
    let UpstreamTransportSpec::Stdio {
        command,
        args,
        cwd,
        plain_env,
        sealed_env,
    } = &server.transport
    else {
        bail!("Expected stdio transport for server '{}'", server.server_id);
    };

    let iso_home = runtime_data_root
        .join("mcp_homes")
        .join(sanitize_server_id(&server.org_id))
        .join(sanitize_server_id(&server.server_id));
    if server.policy.isolate_upstream_home || server.policy.isolate_upstream_network {
        tokio::fs::create_dir_all(&iso_home).await?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = tokio::fs::set_permissions(
                &iso_home,
                std::fs::Permissions::from_mode(0o700),
            )
            .await;
        }
    }

    let host_home = std::env::var_os("HOME").map(PathBuf::from);
    let cwd_path = cwd.as_deref().map(Path::new);

    let mut sandbox_opts = StdioSandboxOptions {
        isolate_network: server.policy.isolate_upstream_network,
        runtime_data_root: Some(runtime_data_root.to_path_buf()),
        ..Default::default()
    };

    // Expose extracted immutable `.mcpb` directories read-only inside the child sandbox.
    let bundles_bin_root = runtime_data_root.join("mcp_bundles_bin");
    if let Some(cpath) = cwd_path {
        let root_canon = std::fs::canonicalize(&bundles_bin_root).unwrap_or(bundles_bin_root);
        if let Ok(c_canon) = std::fs::canonicalize(cpath) {
            if c_canon.starts_with(&root_canon) {
                sandbox_opts.extra_ro_dirs.push(c_canon.clone());
                if cpath != c_canon.as_path() {
                    sandbox_opts.extra_ro_dirs.push(cpath.to_path_buf());
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    let shim_exe = resolve_stdio_egress_shim_exe();
    #[cfg(not(target_os = "linux"))]
    let shim_exe: Option<PathBuf> = None;

    let sbx_avail = stdio_os_sandbox_available();
    if (server.policy.isolate_upstream_home || server.policy.isolate_upstream_network)
        && !sbx_avail
        && !allow_unisolated_fallback
    {
        bail!(
            "Refusing to spawn isolated stdio MCP server '{}': OS sandbox unavailable (set AOS_MCP_STDIO_ALLOW_UNISOLATED_FALLBACK=1 only for local dev/testing)",
            server.server_id
        );
    }
    enforce_stdio_network_isolation_requirements(
        &server.server_id,
        server.policy.isolate_upstream_network,
        !server.policy.allowed_hosts.is_empty(),
        sbx_avail,
        cfg!(target_os = "linux"),
        shim_exe.is_some(),
        allow_unisolated_fallback,
    )?;

    let use_sbx = (server.policy.isolate_upstream_home
        || (server.policy.isolate_upstream_network
            && (server.policy.allowed_hosts.is_empty()
                || cfg!(target_os = "macos")
                || shim_exe.is_some())))
        && sbx_avail;

    let mut network_guard: Option<StdioNetworkGuard> = None;
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut bridge_token_env: Option<String> = None;

    if server.policy.isolate_upstream_network && !server.policy.allowed_hosts.is_empty() {
        let egress_gw = Arc::new(aos_egress::AegisEgressGateway::new());
        egress_gw
            .allow_domains(&server.org_id, server.policy.allowed_hosts.clone())
            .await;
        let pinned_id = AgentIdentity::new(
            server.org_id.clone(),
            format!("mcp-stdio-{}", sanitize_server_id(&server.server_id)),
            "mcp_upstream_stdio",
        );
        let (proxy_addr, proxy_handle) = egress_gw
            .start_local_proxy_abortable("127.0.0.1:0", Some(pinned_id))
            .await?;
        let purl = format!("http://{proxy_addr}");
        sandbox_opts.proxy_url = Some(purl);

        #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
        let mut bridge_handle = None;
        #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
        let mut bridge_sock = None;
        #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
        let mut bridge_temp_dir = None;

        #[cfg(target_os = "linux")]
        if use_sbx {
            if let Some(exe) = shim_exe {
                let dir = PathBuf::from(format!(
                    "/tmp/aos-mcp-net-{}",
                    &Uuid::new_v4().simple().to_string()[..12]
                ));
                if let Err(e) = aos_core::security::create_private_dir_0700(&dir) {
                    if !allow_unisolated_fallback {
                        proxy_handle.abort();
                        return Err(e).context("creating Linux stdio egress bridge temp dir");
                    }
                } else {
                    let sock = dir.join("b.s");
                    let tok = aos_sandbox::bridge::new_token();
                    match aos_sandbox::bridge::spawn_host_bridge(
                        &sock,
                        proxy_addr.to_string(),
                        tok.clone(),
                    ) {
                        Ok(bh) => {
                            bridge_handle = Some(bh);
                            bridge_sock = Some(sock.clone());
                            bridge_temp_dir = Some(dir.clone());
                            bridge_token_env = Some(tok);
                            sandbox_opts.linux_bridge_exe = Some(exe);
                            sandbox_opts.linux_bridge_sock = Some(sock);
                            sandbox_opts.linux_bridge_dir = Some(dir);
                        }
                        Err(e) => {
                            let _ = std::fs::remove_dir_all(&dir);
                            if !allow_unisolated_fallback {
                                proxy_handle.abort();
                                return Err(e).with_context(|| {
                                    format!(
                                        "spawning Linux stdio egress bridge for '{}'",
                                        server.server_id
                                    )
                                });
                            }
                            eprintln!(
                                "[aos-mcp-gateway] stdio egress bridge unavailable for '{}', test fallback stays offline: {}",
                                server.server_id, e
                            );
                        }
                    }
                }
            }
        }

        network_guard = Some(StdioNetworkGuard {
            proxy_handle,
            bridge_handle,
            bridge_sock,
            bridge_temp_dir,
        });
    }

    let plan = build_stdio_sandbox_plan_full(
        command,
        args,
        cwd_path,
        &iso_home,
        host_home.as_deref(),
        use_sbx,
        &sandbox_opts,
    );
    if let Some(ref tmp_dir) = plan.isolated_tmp_dir {
        let _ = tokio::fs::create_dir_all(tmp_dir).await;
    }

    let mut cmd = tokio::process::Command::new(&plan.program);
    cmd.args(&plan.args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear();

    if plan.sandbox_mode != "linux_bwrap" {
        if let Some(ref dir) = cwd {
            cmd.current_dir(dir);
        }
    }

    for pass_var in [
        "PATH",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TERM",
        "TMPDIR",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "NODE_EXTRA_CA_CERTS",
    ] {
        if let Some(val) = std::env::var_os(pass_var) {
            cmd.env(pass_var, val);
        }
    }

    // Apply user/Vault env BEFORE sandbox-enforced variables (skipping forbidden loader/proxy keys).
    for (k, v) in plain_env {
        if !is_forbidden_upstream_env_key(k) {
            cmd.env(k, v);
        }
    }
    for (k, blob) in sealed_env {
        if is_forbidden_upstream_env_key(k) {
            continue;
        }
        let aad = format!("mcp-env:{}:{}:{}", server.org_id, server.server_id, k);
        let plain = key_store.open_secret(&aad, blob)?;
        let val = String::from_utf8(plain.to_vec())
            .with_context(|| format!("unsealed env '{}' is not valid UTF-8", k))?;
        cmd.env(k, val);
    }

    // Enforce isolated HOME / TMPDIR / HTTP(S)_PROXY / NO_PROXY / bridge token LAST so manifest env cannot override them.
    if server.policy.isolate_upstream_home {
        cmd.env("HOME", &iso_home);
        cmd.env("USERPROFILE", &iso_home);
        if let Some(ref tmp_dir) = plan.isolated_tmp_dir {
            cmd.env("TMPDIR", tmp_dir);
        }
    } else if let Some(ref home) = host_home {
        cmd.env("HOME", home);
    }

    if let Some(ref purl) = sandbox_opts.proxy_url {
        for k in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
        ] {
            cmd.env(k, purl);
        }
        cmd.env("NO_PROXY", "");
        cmd.env("no_proxy", "");
    }
    if let Some(tok) = bridge_token_env {
        cmd.env(aos_sandbox::bridge::BRIDGE_TOKEN_ENV, tok);
    }

    let mut child = cmd
        .spawn()
        .with_context(|| format!("spawning upstream MCP server '{}'", server.server_id))?;
    let stdin = child
        .stdin
        .take()
        .context("upstream MCP missing piped stdin")?;
    let stdout = child
        .stdout
        .take()
        .context("upstream MCP missing piped stdout")?;
    let stderr_tail: Arc<std::sync::Mutex<String>> = Arc::new(std::sync::Mutex::new(String::new()));
    let stderr_task = child.stderr.take().map(|stderr| {
        let stderr_tail_c = stderr_tail.clone();
        tokio::spawn(async move {
            let mut reader = BufReader::new(stderr);
            let mut buf = Vec::new();
            while let Ok(n) = reader.read_until(b'\n', &mut buf).await {
                if n == 0 {
                    break;
                }
                let line = String::from_utf8_lossy(&buf);
                if let Ok(mut g) = stderr_tail_c.lock() {
                    g.push_str(&line);
                    if g.len() > 2048 {
                        let excess = g.len() - 2048;
                        let mut cut = excess;
                        while cut < g.len() && !g.is_char_boundary(cut) {
                            cut += 1;
                        }
                        g.drain(..cut);
                    }
                }
                buf.clear();
            }
        })
    });

    let stdin_arc = Arc::new(Mutex::new(stdin));
    let pending_rpc: Arc<std::sync::Mutex<Option<PendingStdioRpc>>> =
        Arc::new(std::sync::Mutex::new(None));
    let tool_annotations = Arc::new(std::sync::Mutex::new(BTreeMap::new()));
    let annotations_loaded = Arc::new(AtomicBool::new(false));
    let annotations_epoch = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let allow_elicitation = Arc::new(AtomicBool::new(server.policy.allow_elicitation));
    let (idle_notif_tx, _) = tokio::sync::broadcast::channel(64);
    let pending_idle_notifs = Arc::new(std::sync::Mutex::new(VecDeque::new()));

    let mut stdout_reader = BufReader::new(stdout);
    let stdin_writer = stdin_arc.clone();
    let pending_reader = pending_rpc.clone();
    let stderr_tail_reader = stderr_tail.clone();
    let ann_reader = tool_annotations.clone();
    let ann_loaded_reader = annotations_loaded.clone();
    let ann_epoch_reader = annotations_epoch.clone();
    let allow_elicit_reader = allow_elicitation.clone();
    let idle_tx_reader = idle_notif_tx.clone();
    let idle_queue_reader = pending_idle_notifs.clone();

    let mut stderr_task_opt = stderr_task;
    let reader_task = tokio::spawn(async move {
        loop {
            match read_next_jsonrpc_frame(&mut stdout_reader).await {
                Ok(msg) => {
                    let is_notif = is_notification_frame(&msg);
                    let is_srv_req = is_server_request_frame(&msg);
                    if is_notif || is_srv_req {
                        if is_notif
                            && msg.get("method").and_then(|v| v.as_str())
                                == Some("notifications/tools/list_changed")
                        {
                            ann_epoch_reader.fetch_add(1, Ordering::AcqRel);
                            ann_loaded_reader.store(false, Ordering::Release);
                            if let Ok(mut g) = ann_reader.lock() {
                                g.clear();
                            }
                        }
                        if is_srv_req && !allow_elicit_reader.load(Ordering::Acquire) {
                            let req_method = msg
                                .get("method")
                                .and_then(|v| v.as_str())
                                .unwrap_or("unknown");
                            let reply = json!({
                                "jsonrpc": "2.0",
                                "id": msg.get("id").cloned().unwrap_or(Value::Null),
                                "error": {
                                    "code": -32601,
                                    "message": format!(
                                        "Blocked by Aegis MCP Firewall: server-initiated '{}' is disabled by zero-trust policy",
                                        req_method
                                    )
                                }
                            });
                            let mut sw = stdin_writer.lock().await;
                            let _ = write_jsonrpc_line(&mut sw, &reply).await;
                        }
                        let sent_to_active = {
                            let guard = pending_reader.lock().unwrap_or_else(|e| e.into_inner());
                            if let Some(ref pending) = *guard {
                                if let Some(ref tx) = pending.notif_tx {
                                    tx.send(msg.clone()).is_ok()
                                } else {
                                    false
                                }
                            } else {
                                false
                            }
                        };
                        if !sent_to_active {
                            if idle_tx_reader.receiver_count() > 0 {
                                let _ = idle_tx_reader.send(msg);
                            } else {
                                let mut q = idle_queue_reader.lock().unwrap_or_else(|e| e.into_inner());
                                if q.len() >= 32 {
                                    q.pop_front();
                                }
                                q.push_back(msg);
                            }
                        }
                        continue;
                    }

                    let matched_sender = {
                        let mut guard = pending_reader.lock().unwrap_or_else(|e| e.into_inner());
                        let matches = match &*guard {
                            Some(p) => match (&p.expected_id, msg.get("id")) {
                                (Some(exp), Some(got)) => exp == got,
                                (None, _) => true,
                                _ => false,
                            },
                            None => false,
                        };
                        if matches {
                            guard.take().map(|p| p.resp_tx)
                        } else {
                            None
                        }
                    };
                    if let Some(tx) = matched_sender {
                        let _ = tx.send(Ok(msg));
                    }
                }
                Err(err) => {
                    if let Some(st) = stderr_task_opt.take() {
                        let _ = tokio::time::timeout(std::time::Duration::from_millis(50), st).await;
                    }
                    let tail = stderr_tail_reader
                        .lock()
                        .ok()
                        .map(|g| g.trim().to_string())
                        .unwrap_or_default();
                    let enriched = if tail.is_empty() {
                        err
                    } else {
                        anyhow::anyhow!("{} (stderr: {})", err, tail)
                    };
                    let pending = pending_reader.lock().unwrap_or_else(|e| e.into_inner()).take();
                    if let Some(p) = pending {
                        let _ = p.resp_tx.send(Err(enriched));
                    }
                    break;
                }
            }
        }
    });

    let backend_fingerprint = compute_backend_fingerprint(server);
    let proc_state = UpstreamStdioProcess {
        child,
        stdin: stdin_arc.clone(),
        pending_rpc,
        initialized: false,
        cached_init_response: None,
        tool_annotations,
        annotations_loaded,
        annotations_epoch,
        stderr_tail,
        reader_task,
        _network_guard: network_guard,
    };
    Ok(StdioBackendHandle {
        backend_fingerprint,
        stdin: stdin_arc,
        allow_elicitation,
        idle_notif_tx,
        pending_idle_notifs,
        rpc_state: Mutex::new(proc_state),
    })
}

pub(super) async fn write_jsonrpc_line(stdin: &mut ChildStdin, payload: &Value) -> anyhow::Result<()> {
    let mut line = serde_json::to_vec(payload)?;
    line.push(b'\n');
    stdin.write_all(&line).await?;
    stdin.flush().await?;
    Ok(())
}

pub(super) async fn read_bounded_stdio_line(
    reader: &mut BufReader<ChildStdout>,
    max_bytes: usize,
) -> anyhow::Result<Option<String>> {
    let mut buf = Vec::new();
    let n = reader
        .take((max_bytes + 1) as u64)
        .read_until(b'\n', &mut buf)
        .await?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > max_bytes {
        bail!(
            "upstream MCP stdio frame exceeded max {} bytes without newline",
            max_bytes
        );
    }
    String::from_utf8(buf)
        .map(Some)
        .context("upstream MCP stdio emitted non-UTF-8 JSON-RPC frame")
}

pub(super) async fn read_next_jsonrpc_frame(reader: &mut BufReader<ChildStdout>) -> anyhow::Result<Value> {
    loop {
        let Some(line) = read_bounded_stdio_line(reader, MAX_MCP_HTTP_RESPONSE_BYTES).await? else {
            bail!("upstream MCP server closed stdout before replying");
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(rest) = trimmed
            .strip_prefix("Content-Length:")
            .or_else(|| trimmed.strip_prefix("content-length:"))
        {
            let content_len: usize = rest
                .trim()
                .parse()
                .context("invalid Content-Length header from upstream MCP")?;
            if content_len > MAX_MCP_HTTP_RESPONSE_BYTES {
                bail!(
                    "upstream MCP stdio Content-Length {} exceeds max {} bytes",
                    content_len,
                    MAX_MCP_HTTP_RESPONSE_BYTES
                );
            }
            // Consume remaining header lines until blank line (bounded header count/line size).
            for _ in 0..64 {
                let Some(hdr) = read_bounded_stdio_line(reader, 16 * 1024).await? else {
                    bail!("upstream MCP closed stdout inside frame headers");
                };
                if hdr.trim().is_empty() {
                    break;
                }
            }
            let mut body = vec![0u8; content_len];
            reader.read_exact(&mut body).await?;
            return serde_json::from_slice(&body)
                .context("parsing Content-Length JSON-RPC frame from upstream MCP");
        }
        if trimmed.starts_with('{') {
            return serde_json::from_str(trimmed)
                .context("parsing newline JSON-RPC frame from upstream MCP");
        }
    }
}

pub(super) struct PendingRpcGuard {
    pub(super) slot: Arc<std::sync::Mutex<Option<PendingStdioRpc>>>,
    pub(super) active: bool,
}

impl PendingRpcGuard {
    pub(super) fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for PendingRpcGuard {
    fn drop(&mut self) {
        if self.active {
            if let Ok(mut g) = self.slot.lock() {
                g.take();
            }
        }
    }
}

pub(super) async fn send_stdio_rpc(
    proc_state: &mut UpstreamStdioProcess,
    request: &Value,
    timeout: std::time::Duration,
    on_notification: Option<tokio::sync::mpsc::UnboundedSender<Value>>,
) -> anyhow::Result<Value> {
    if proc_state.reader_task.is_finished() {
        let tail = proc_state
            .stderr_tail
            .lock()
            .ok()
            .map(|g| g.trim().to_string())
            .unwrap_or_default();
        if tail.is_empty() {
            bail!("upstream MCP server closed stdout before replying");
        }
        bail!("upstream MCP server closed stdout before replying (stderr: {tail})");
    }
    let expected_id = request.get("id").cloned();
    let (resp_tx, resp_rx) = tokio::sync::oneshot::channel();
    {
        let mut guard = proc_state.pending_rpc.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some(PendingStdioRpc {
            expected_id,
            resp_tx,
            notif_tx: on_notification,
        });
    }
    let mut pending_guard = PendingRpcGuard {
        slot: proc_state.pending_rpc.clone(),
        active: true,
    };
    {
        let mut stdin_guard = proc_state.stdin.lock().await;
        write_jsonrpc_line(&mut stdin_guard, request).await?;
    }
    match tokio::time::timeout(timeout, resp_rx).await {
        Ok(Ok(res)) => {
            pending_guard.disarm();
            res
        }
        Ok(Err(_closed)) => {
            bail!("upstream MCP server closed stdout before replying")
        }
        Err(_elapsed) => {
            bail!("timed out waiting for upstream MCP stdio response")
        }
    }
}

pub(super) async fn ensure_stdio_initialized(
    proc_state: &mut UpstreamStdioProcess,
    timeout: std::time::Duration,
) -> anyhow::Result<()> {
    if proc_state.initialized {
        return Ok(());
    }
    let init_req = json!({
        "jsonrpc": "2.0",
        "id": format!("aegis-init-{}", Uuid::new_v4().simple()),
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {
                "name": "aegis-os-mcp-firewall",
                "version": env!("CARGO_PKG_VERSION")
            }
        }
    });
    let init_resp = send_stdio_rpc(proc_state, &init_req, timeout, None).await?;
    proc_state.cached_init_response = Some(init_resp);
    let notif = json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    });
    {
        let mut stdin_guard = proc_state.stdin.lock().await;
        write_jsonrpc_line(&mut stdin_guard, &notif).await?;
    }
    proc_state.initialized = true;
    Ok(())
}

pub(super) async fn warm_stdio_tool_annotations(
    proc_state: &mut UpstreamStdioProcess,
    timeout: std::time::Duration,
) -> anyhow::Result<()> {
    let start_epoch = proc_state.annotations_epoch.load(Ordering::Acquire);
    let list_req = json!({
        "jsonrpc": "2.0",
        "id": format!("aegis-tools-{}", Uuid::new_v4().simple()),
        "method": "tools/list"
    });
    let resp = send_stdio_rpc(proc_state, &list_req, timeout, None).await?;
    if resp.get("error").is_none() {
        if let Some(tools) = resp.pointer("/result/tools").and_then(|v| v.as_array()) {
            if proc_state.annotations_epoch.load(Ordering::Acquire) == start_epoch {
                *proc_state.tool_annotations.lock().unwrap_or_else(|e| e.into_inner()) = extract_annotations_map(tools);
                proc_state.annotations_loaded.store(true, Ordering::Release);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::escape_sbpl_string;

    #[test]
    fn escape_sbpl_string_escapes_backslash_before_quote_and_rejects_control_chars() {
        assert_eq!(escape_sbpl_string("/tmp/normal-path").unwrap(), "/tmp/normal-path");
        assert_eq!(
            escape_sbpl_string(r#"/tmp/foo\"bar"#).unwrap(),
            r#"/tmp/foo\\\"bar"#
        );
        assert_eq!(
            escape_sbpl_string(r#"a\b"c\"#).unwrap(),
            r#"a\\b\"c\\"#
        );
        assert!(escape_sbpl_string("/tmp/bad\npath").is_err());
        assert!(escape_sbpl_string("/tmp/bad\rpath").is_err());
        assert!(escape_sbpl_string("/tmp/bad\0path").is_err());
    }
}
