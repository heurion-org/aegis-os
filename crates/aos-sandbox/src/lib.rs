//! Aegis OS Dual-Tier Pluggable Compute Sandbox Driver (`aos-sandbox`)
//!
//! Implements:
//! - Tier 1 (`NativeOsSandboxDriver`): Real kernel-enforced OS confinement using
//!   macOS Seatbelt (`/usr/bin/sandbox-exec -p <SBPL>`) and Linux Bubblewrap (`bwrap`).
//! - Tier 2 (`MicroVmSandboxDriver`): Hardware-virtualized MicroVM confinement (`libkrun` / `Firecracker`)
//!   for cloud multi-tenant execution with Scale-to-Zero `pause` / `resume`.

use aos_core::{
    ExecOutput, ExecSpec, IsolationTier, SandboxConfig, SandboxDriver, SandboxInstance,
};
use anyhow::{bail, Context};
use async_trait::async_trait;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;
use uuid::Uuid;

pub mod bridge;
pub mod microvm;

/// Resolves a `current_exe()` path that may carry Linux's `" (deleted)"` suffix after an in-place
/// or Homebrew Cellar upgrade while the broker daemon is still running.
fn resolve_live_exe_from(
    raw: PathBuf,
    path_env: Option<&std::ffi::OsStr>,
) -> Option<PathBuf> {
    let raw_str = raw.to_string_lossy();
    let stripped = match raw_str.strip_suffix(" (deleted)") {
        Some(s) => s,
        None => return raw.is_file().then_some(raw),
    };
    let candidate = PathBuf::from(stripped);
    if candidate.is_file() {
        return Some(candidate);
    }
    let exe_name = candidate.file_name()?.to_os_string();
    let comps: Vec<std::path::Component<'_>> = candidate.components().collect();
    if let Some(cellar_idx) = comps.iter().position(|c| {
        matches!(c, std::path::Component::Normal(s) if *s == std::ffi::OsStr::new("Cellar"))
    }) {
        if cellar_idx > 0 {
            let mut prefix = PathBuf::new();
            for comp in &comps[..cellar_idx] {
                prefix.push(comp.as_os_str());
            }
            let linked = prefix.join("bin").join(&exe_name);
            if linked.is_file() {
                return Some(linked);
            }
        }
    }
    if let Some(paths) = path_env {
        for dir in std::env::split_paths(paths) {
            if dir.file_name() == Some(std::ffi::OsStr::new(".aegis-bin")) {
                continue;
            }
            let alt = dir.join(&exe_name);
            if alt.is_file() {
                return Some(alt);
            }
        }
    }
    None
}

fn resolve_live_current_exe() -> Option<PathBuf> {
    let raw = std::env::current_exe().ok()?;
    resolve_live_exe_from(raw, std::env::var_os("PATH").as_deref())
}

/// Host-side half of the Linux egress bridge for one `exec` call (see [`bridge`]). Dropping it
/// stops the relay and removes the socket, including on timeout / early-return paths.
struct EgressBridge {
    handle: tokio::task::JoinHandle<()>,
    token: String,
    sock: PathBuf,
    temp_dir: Option<PathBuf>,
}

impl Drop for EgressBridge {
    fn drop(&mut self) {
        self.handle.abort();
        let _ = std::fs::remove_file(&self.sock);
        if let Some(ref dir) = self.temp_dir {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

/// Host-side half of inward host->sandbox `127.0.0.1` preview port relays on Linux (`bwrap --unshare-net`).
struct PreviewBridge {
    handles: Vec<tokio::task::JoinHandle<()>>,
    token: String,
    relays: Vec<(u16, PathBuf)>,
    temp_dir: PathBuf,
}

impl Drop for PreviewBridge {
    fn drop(&mut self) {
        for handle in &self.handles {
            handle.abort();
        }
        let _ = std::fs::remove_dir_all(&self.temp_dir);
    }
}

/// Bubblewrap is looked up only at fixed system paths; resolving it through `PATH` would let
/// whoever controls the server's environment substitute an unconfined `bwrap`.
pub fn linux_bwrap_path() -> Option<&'static str> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    ["/usr/bin/bwrap", "/usr/local/bin/bwrap", "/bin/bwrap"]
        .into_iter()
        .find(|p| Path::new(p).exists())
}

/// How long stdout/stderr may keep draining after a foreground command exits before its process
/// group is killed. Grandchildren (vitest/jest workers, watchers) inherit the pipes, so waiting for
/// pipe EOF alone can block the single-threaded MCP loop forever.
const PIPE_DRAIN_GRACE: Duration = Duration::from_secs(2);

struct ForegroundOutput {
    pid: u32,
    status: std::process::ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

/// How much of each stream's tail to surface when a command times out.
const TIMEOUT_TAIL_BYTES: usize = 4096;

#[cfg(unix)]
fn signal_process_group(pgid: u32, sig: libc::c_int) {
    let Ok(pid) = i32::try_from(pgid) else {
        return;
    };
    if pid <= 0 {
        return;
    }
    let pid = pid as libc::pid_t;
    // Signal both the process group (-pgid) and the leader PID (in case bwrap --new-session moved children).
    // SAFETY: `pid > 0` is verified above, so `kill(-pid, sig)` and `kill(pid, sig)` target a valid PID/process group.
    unsafe {
        libc::kill(-pid, sig);
        libc::kill(pid, sig);
    }
}

#[cfg(unix)]
fn kill_process_group(pgid: u32) {
    signal_process_group(pgid, libc::SIGKILL);
}

#[cfg(not(unix))]
fn kill_process_group(_pgid: u32) {}

struct ActivePgidGuard {
    pgid: u32,
    registry: Option<Arc<Mutex<std::collections::HashSet<u32>>>>,
}

impl ActivePgidGuard {
    fn register(
        pgid: u32,
        registry: Option<&Arc<Mutex<std::collections::HashSet<u32>>>>,
    ) -> Self {
        let reg = registry.cloned();
        if pgid > 0 {
            if let Some(ref r) = reg {
                r.lock().unwrap_or_else(|e| e.into_inner()).insert(pgid);
            }
        }
        Self {
            pgid,
            registry: reg,
        }
    }
}

impl Drop for ActivePgidGuard {
    fn drop(&mut self) {
        if self.pgid > 0 {
            if let Some(ref r) = self.registry {
                r.lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&self.pgid);
            }
        }
    }
}

const MAX_PIPE_CAPTURE_BYTES: usize = 4 * 1024 * 1024;
const PIPE_TRUNCATION_MARKER: &[u8] = b"\n...[output truncated after 4 MiB]";

/// Reads a pipe into a shared buffer so partial output survives the reader being aborted.
/// Caps stored output at 4 MiB while continuing to drain the pipe so children never deadlock
/// or receive SIGPIPE.
fn spawn_pipe_reader<R>(pipe: Option<R>) -> (Arc<Mutex<Vec<u8>>>, tokio::task::JoinHandle<()>)
where
    R: AsyncRead + Unpin + Send + 'static,
{
    let buf = Arc::new(Mutex::new(Vec::new()));
    let sink = buf.clone();
    let handle = tokio::spawn(async move {
        let Some(mut pipe) = pipe else { return };
        let mut chunk = [0u8; 8192];
        let mut truncated = false;
        while let Ok(n) = pipe.read(&mut chunk).await {
            if n == 0 {
                break;
            }
            if !truncated {
                let mut guard = sink.lock().unwrap_or_else(|e| e.into_inner());
                let remaining = MAX_PIPE_CAPTURE_BYTES.saturating_sub(guard.len());
                if n <= remaining {
                    guard.extend_from_slice(&chunk[..n]);
                } else {
                    if remaining > 0 {
                        guard.extend_from_slice(&chunk[..remaining]);
                    }
                    guard.extend_from_slice(PIPE_TRUNCATION_MARKER);
                    truncated = true;
                }
            }
        }
    });
    (buf, handle)
}

fn tail_lossy(buf: &Mutex<Vec<u8>>) -> String {
    let buf = buf.lock().unwrap_or_else(|e| e.into_inner());
    let mut start = buf.len().saturating_sub(TIMEOUT_TAIL_BYTES);
    // Skip UTF-8 continuation bytes so the cut never lands mid-character.
    while start < buf.len() && (buf[start] & 0xC0) == 0x80 {
        start += 1;
    }
    String::from_utf8_lossy(&buf[start..]).trim_end().to_string()
}

/// Ensure the per-agent `<agent_home>/tmp` scratch directory exists and return its path.
/// Keeping `$TMPDIR` inside `agent_home_dir` prevents host `/tmp` leakage and gives agents a
/// Seatbelt-writable temp directory without prompting.
fn ensure_agent_tmp_dir(agent_home: &Path) -> PathBuf {
    let tmp_dir = agent_home.join("tmp");
    let _ = std::fs::create_dir_all(&tmp_dir);
    tmp_dir
}

fn contains_tmp_permission_error(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    (lower.contains("/tmp") || lower.contains("/private/tmp"))
        && (lower.contains("operation not permitted")
            || lower.contains("permission denied")
            || lower.contains("read-only file system")
            || lower.contains("cannot create"))
}

fn build_proc_timeout_hint(command: &str, args: &[String]) -> String {
    let base = " For long-running tasks (>2m, such as online LLM benchmarks), pass `\"background\": true` to `proc_exec` and poll with `\"poll_pid\": <pid>`.";
    let joined = format!("{command} {}", args.join(" ")).to_ascii_lowercase();
    if joined.contains("find /") || joined.contains("mdfind ") || joined.contains("locate ") {
        return format!(
            " Avoid broad filesystem scans like `find /` inside the sandbox; use `which <tool>` or search inside the workspace only.{base}"
        );
    }
    if joined
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
        .any(|w| w == "du")
    {
        let sort_note = if joined.contains("| sort") || joined.contains("|sort") {
            " Piping into `sort` buffers all stdout until completion, hiding progress."
        } else {
            ""
        };
        return format!(
            " `du` over large `target/` or `node_modules/` directories often exceeds foreground timeouts.{sort_note} Scope with `du -d 1` / omit build artifacts, pass `\"background\": true` + `poll_pid`, or use `host_exec` for host-wide disk inspection.{base}"
        );
    }
    if joined
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
        .any(|w| matches!(w, "curl" | "wget"))
    {
        return format!(
            " Outbound internet is disabled inside `proc_exec`; use `mcp_aegis-os_egress_http_request` instead of `{command}`.{base}"
        );
    }
    base.to_string()
}

/// Runs `cmd` in its own process group and waits for the process itself rather than pipe EOF.
/// On timeout, or when descendants still hold the pipes after the grace window, the whole group
/// is killed so no orphaned worker can wedge the caller.
#[cfg(test)]
async fn run_foreground(
    cmd: Command,
    timeout: Duration,
    timeout_hint: &str,
) -> anyhow::Result<ForegroundOutput> {
    run_foreground_tracked(cmd, timeout, timeout_hint, None).await
}

async fn run_foreground_tracked(
    mut cmd: Command,
    timeout: Duration,
    timeout_hint: &str,
    active_pgids: Option<&Arc<Mutex<std::collections::HashSet<u32>>>>,
) -> anyhow::Result<ForegroundOutput> {
    // A non-foreground process group that reads a tty gets SIGTTIN-stopped, and under MCP stdio
    // the inherited stdin is the JSON-RPC stream; commands never get interactive input.
    cmd.stdin(Stdio::null());
    #[cfg(unix)]
    cmd.process_group(0);
    cmd.kill_on_drop(true);
    let mut child = cmd.spawn()?;
    let pid = child.id().unwrap_or(0);
    let _pgid_guard = ActivePgidGuard::register(pid, active_pgids);
    let (out_buf, out_task) = spawn_pipe_reader(child.stdout.take());
    let (err_buf, err_task) = spawn_pipe_reader(child.stderr.take());
    let mut out_task = Some(out_task);
    let mut err_task = Some(err_task);

    async fn drain(
        out: &mut Option<tokio::task::JoinHandle<()>>,
        err: &mut Option<tokio::task::JoinHandle<()>>,
    ) {
        if let Some(h) = out.as_mut() {
            let _ = h.await;
            *out = None;
        }
        if let Some(h) = err.as_mut() {
            let _ = h.await;
            *err = None;
        }
    }
    fn abort_tasks(
        out: &mut Option<tokio::task::JoinHandle<()>>,
        err: &mut Option<tokio::task::JoinHandle<()>>,
    ) {
        if let Some(h) = out.take() {
            h.abort();
        }
        if let Some(h) = err.take() {
            h.abort();
        }
    }
    let waited = tokio::time::timeout(timeout, child.wait()).await;
    let status = match waited {
        Ok(Ok(status)) => status,
        Ok(Err(err)) => {
            kill_process_group(pid);
            abort_tasks(&mut out_task, &mut err_task);
            return Err(err.into());
        }
        Err(_) => {
            kill_process_group(pid);
            // Let the readers pick up what is still buffered in the pipes: the last output before
            // a hang is usually the most useful part.
            let _ = tokio::time::timeout(
                Duration::from_millis(200),
                drain(&mut out_task, &mut err_task),
            )
            .await;
            abort_tasks(&mut out_task, &mut err_task);
            let mut msg = format!(
                "Command timed out after {}ms (process group {} killed).{}",
                timeout.as_millis(),
                pid,
                timeout_hint
            );
            let out_tail = tail_lossy(&out_buf);
            let err_tail = tail_lossy(&err_buf);
            if contains_tmp_permission_error(&err_tail) {
                msg.push_str(
                    "\n[aegis-os hint] Host /tmp and /private/tmp are denied by Seatbelt. Use $TMPDIR (pre-created at <agent_home>/tmp) instead.",
                );
            }
            for (label, tail) in [("stdout", out_tail), ("stderr", err_tail)] {
                if !tail.is_empty() {
                    msg.push_str(&format!("\n--- last {label} before timeout ---\n{tail}"));
                }
            }
            bail!(msg);
        }
    };

    let pipes_held_open = tokio::time::timeout(
        PIPE_DRAIN_GRACE,
        drain(&mut out_task, &mut err_task),
    )
    .await
    .is_err();
    if pipes_held_open {
        kill_process_group(pid);
        let _ = tokio::time::timeout(
            Duration::from_millis(500),
            drain(&mut out_task, &mut err_task),
        )
        .await;
        abort_tasks(&mut out_task, &mut err_task);
    }

    let stdout = std::mem::take(&mut *out_buf.lock().unwrap_or_else(|e| e.into_inner()));
    let mut stderr = std::mem::take(&mut *err_buf.lock().unwrap_or_else(|e| e.into_inner()));
    if pipes_held_open {
        // The exit status only covers the leader; make the forced cleanup visible to the caller.
        stderr.extend_from_slice(
            format!(
                "\n[aegis-os] Process exited but descendants still held stdout/stderr after {}ms; \
                 killed process group {}. Output may be truncated. Processes that left the group \
                 (setsid/daemonized) may still be running (use `\"background\": true` for \
                 long-lived services).\n",
                PIPE_DRAIN_GRACE.as_millis(),
                pid
            )
            .as_bytes(),
        );
    }
    if !status.success() {
        let err_text = String::from_utf8_lossy(&stderr);
        if contains_tmp_permission_error(&err_text) && !err_text.contains("[aegis-os hint]") {
            stderr.extend_from_slice(
                b"\n[aegis-os hint] Host /tmp and /private/tmp are denied by Seatbelt. Use $TMPDIR (pre-created at <agent_home>/tmp) instead.\n",
            );
        }
    }
    Ok(ForegroundOutput {
        pid,
        status,
        stdout,
        stderr,
    })
}

// ============================================================================
// Tier 1: Native OS Sandbox Instance (macOS Seatbelt / Linux Bubblewrap)
// ============================================================================

pub const MAX_DYNAMIC_LOOPBACK_PORTS: usize = 16;

/// Reserves up to `count` (clamped to `0..=8`) currently-unbound `127.0.0.1` ports by holding all
/// temporary listeners open simultaneously so the OS does not assign duplicates, skipping any
/// port in `exclude`. Degrades gracefully to an empty `Vec` if ephemeral binds are blocked.
pub fn allocate_loopback_ports(count: usize, exclude: &[u16]) -> Vec<u16> {
    let want = count.min(8);
    if want == 0 {
        return Vec::new();
    }
    let mut held: Vec<std::net::TcpListener> = Vec::with_capacity(want);
    let mut ports: Vec<u16> = Vec::with_capacity(want);
    for _ in 0..(want * 3) {
        if ports.len() >= want {
            break;
        }
        let Ok(listener) = std::net::TcpListener::bind("127.0.0.1:0") else {
            break;
        };
        if let Ok(addr) = listener.local_addr() {
            let port = addr.port();
            if port != 0 && !exclude.contains(&port) && !ports.contains(&port) {
                ports.push(port);
                held.push(listener);
            }
        }
    }
    drop(held);
    ports.sort_unstable();
    ports
}

struct DynamicPortLease {
    ports: Vec<u16>,
    registry: Arc<Mutex<std::collections::BTreeMap<u16, usize>>>,
}

impl Drop for DynamicPortLease {
    fn drop(&mut self) {
        if self.ports.is_empty() {
            return;
        }
        if let Ok(mut guard) = self.registry.lock() {
            for port in &self.ports {
                if let Some(count) = guard.get_mut(port) {
                    if *count <= 1 {
                        guard.remove(port);
                    } else {
                        *count -= 1;
                    }
                }
            }
        }
    }
}

pub struct NativeOsSandboxInstance {
    instance_id: String,
    config: SandboxConfig,
    paused: AtomicBool,
    active_pgids: Arc<Mutex<std::collections::HashSet<u32>>>,
    dynamic_loopback_ports: Arc<Mutex<std::collections::BTreeMap<u16, usize>>>,
}

impl NativeOsSandboxInstance {
    pub fn new(config: SandboxConfig) -> Self {
        Self {
            instance_id: format!("sbx-native-{}", &Uuid::new_v4().to_string()[..8]),
            config,
            paused: AtomicBool::new(false),
            active_pgids: Arc::new(Mutex::new(std::collections::HashSet::new())),
            dynamic_loopback_ports: Arc::new(Mutex::new(std::collections::BTreeMap::new())),
        }
    }

    /// Pure helper for [`Self::resolve_org_shared_cache_dir`]: resolves `<org>/shared_cache`
    /// only when explicitly opted in via `AOS_SHARED_ORG_CACHE=1` (or `true`) and
    /// `config.org_shared_ro_dir` ends with `shared_ro`. By default (`None` / unset), caches are
    /// isolated per-agent under `agent_home_dir` so untrusted agents cannot poison org-wide
    /// build/package caches.
    fn shared_cache_dir_from_config(
        config: &SandboxConfig,
        shared_cache_env: Option<&str>,
    ) -> Option<PathBuf> {
        let opted_in = shared_cache_env.is_some_and(|val| {
            let trimmed = val.trim();
            trimmed == "1" || trimmed.eq_ignore_ascii_case("true")
        });
        if !opted_in {
            return None;
        }
        if config.org_shared_ro_dir.file_name() == Some(std::ffi::OsStr::new("shared_ro")) {
            return config
                .org_shared_ro_dir
                .parent()
                .filter(|org_dir| !org_dir.as_os_str().is_empty())
                .map(|org_dir| org_dir.join("shared_cache"));
        }
        None
    }

    /// Resolves the org-level shared cache directory (`<org>/shared_cache`) when explicitly opted
    /// in via `AOS_SHARED_ORG_CACHE=1` (or `true`) and `org_shared_ro_dir` ends with `shared_ro`.
    /// Defaults to `None` (per-agent isolation under `agent_home_dir`).
    pub fn resolve_org_shared_cache_dir(&self) -> Option<PathBuf> {
        let opt_in = std::env::var("AOS_SHARED_ORG_CACHE").ok();
        Self::shared_cache_dir_from_config(&self.config, opt_in.as_deref())
    }

    fn effective_cargo_target_dir_for(
        config: &SandboxConfig,
        shared_cache_env: Option<&str>,
    ) -> PathBuf {
        match Self::shared_cache_dir_from_config(config, shared_cache_env) {
            Some(shared) => shared.join("cargo_target"),
            None => config.agent_home_dir.join("cargo_target"),
        }
    }

    fn effective_pnpm_store_dir_for(
        config: &SandboxConfig,
        shared_cache_env: Option<&str>,
    ) -> PathBuf {
        match Self::shared_cache_dir_from_config(config, shared_cache_env) {
            Some(shared) => shared.join("deps/cache/pnpm-store"),
            None => config.agent_home_dir.join("deps/cache/pnpm-store"),
        }
    }

    /// Returns the host-only background job directory OUTSIDE `agent_home_dir`
    /// (`<agent_home_parent>/.<agent_home_name>_bg_jobs`) so sandboxed processes
    /// cannot create symlinks or forge PID markers.
    pub fn bg_jobs_dir_for(agent_home_dir: &Path) -> PathBuf {
        let name = agent_home_dir
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("agent");
        agent_home_dir.with_file_name(format!(".{name}_bg_jobs"))
    }

    /// Returns the host-only background job directory for this sandbox instance.
    pub fn bg_jobs_dir(&self) -> PathBuf {
        Self::bg_jobs_dir_for(&self.config.agent_home_dir)
    }

    /// Validates that an optional `ExecSpec.cwd` resolves strictly inside `workspace_dir`
    /// (rejecting `..` traversal or symlinks escaping the workspace).
    fn validate_cwd_within_workspace(workspace_dir: &Path, cwd: &Path) -> anyhow::Result<PathBuf> {
        let canon_ws = std::fs::canonicalize(workspace_dir).with_context(|| {
            format!("canonicalizing workspace_dir '{}'", workspace_dir.display())
        })?;
        let candidate = if cwd.is_absolute() {
            cwd.to_path_buf()
        } else {
            workspace_dir.join(cwd)
        };
        let canon_cwd = std::fs::canonicalize(&candidate)
            .with_context(|| format!("canonicalizing exec cwd '{}'", candidate.display()))?;
        let rel = canon_cwd.strip_prefix(&canon_ws).map_err(|_| {
            anyhow::anyhow!(
                "exec cwd '{}' escapes workspace '{}'",
                cwd.display(),
                workspace_dir.display()
            )
        })?;
        if rel.as_os_str().is_empty() {
            Ok(workspace_dir.to_path_buf())
        } else {
            Ok(workspace_dir.join(rel))
        }
    }

    /// Returns the `CARGO_TARGET_DIR` path for sandboxed commands (per-agent `<agent_home>/cargo_target`
    /// by default, or org-shared when `AOS_SHARED_ORG_CACHE=1`).
    pub fn effective_cargo_target_dir(&self) -> PathBuf {
        let opt_in = std::env::var("AOS_SHARED_ORG_CACHE").ok();
        Self::effective_cargo_target_dir_for(&self.config, opt_in.as_deref())
    }

    /// Returns the `PNPM_STORE_DIR` / `npm_config_store_dir` path for sandboxed commands
    /// (per-agent `<agent_home>/deps/cache/pnpm-store` by default, or org-shared when `AOS_SHARED_ORG_CACHE=1`).
    pub fn effective_pnpm_store_dir(&self) -> PathBuf {
        let opt_in = std::env::var("AOS_SHARED_ORG_CACHE").ok();
        Self::effective_pnpm_store_dir_for(&self.config, opt_in.as_deref())
    }

    fn effective_loopback_ports(&self, extra: &[u16]) -> Vec<u16> {
        let mut set = std::collections::BTreeSet::new();
        for &p in &self.config.allowed_loopback_ports {
            if p != 0 {
                set.insert(p);
            }
        }
        if let Ok(guard) = self.dynamic_loopback_ports.lock() {
            for (&p, &count) in guard.iter() {
                if p != 0 && count > 0 {
                    set.insert(p);
                }
            }
        }
        for &p in extra {
            if p != 0 {
                set.insert(p);
            }
        }
        set.into_iter().collect()
    }

    fn acquire_dynamic_port_lease(&self, requested_ports: usize) -> Option<DynamicPortLease> {
        let want = requested_ports.min(8);
        if want == 0 {
            return None;
        }
        let mut exclude = self.effective_loopback_ports(&[]);
        if let Some(proxy_port) = self
            .config
            .egress_proxy_addr
            .as_deref()
            .and_then(Self::parse_egress_proxy_port)
        {
            exclude.push(proxy_port);
        }
        let fresh = allocate_loopback_ports(want, &exclude);
        if fresh.is_empty() {
            return None;
        }
        let mut leased = Vec::new();
        if let Ok(mut guard) = self.dynamic_loopback_ports.lock() {
            for p in fresh {
                if guard.len() >= MAX_DYNAMIC_LOOPBACK_PORTS && !guard.contains_key(&p) {
                    break;
                }
                *guard.entry(p).or_insert(0) += 1;
                leased.push(p);
            }
        }
        if leased.is_empty() {
            None
        } else {
            Some(DynamicPortLease {
                ports: leased,
                registry: self.dynamic_loopback_ports.clone(),
            })
        }
    }

    /// Strictly parses `http(s)://host:port[/...]` or `host:port`, returning `None` on
    /// portless, out-of-range, or malformed URLs (never falling back to a wildcard port).
    fn parse_egress_proxy_port(proxy_str: &str) -> Option<u16> {
        let trimmed = proxy_str.trim();
        let after_scheme = trimmed
            .strip_prefix("http://")
            .or_else(|| trimmed.strip_prefix("https://"))
            .unwrap_or(trimmed);
        let authority = after_scheme.split(['/', '?', '#']).next()?;
        if authority.is_empty() || authority.contains('@') {
            return None;
        }
        let port_str = if let Some(rest) = authority.strip_prefix('[') {
            let (_, after_bracket) = rest.split_once("]:")?;
            after_bracket
        } else {
            let (host, port) = authority.rsplit_once(':')?;
            if host.is_empty() || host.contains(':') {
                return None;
            }
            port
        };
        let port: u16 = port_str.parse().ok()?;
        (port != 0).then_some(port)
    }

    fn canonical_or_orig(p: &Path) -> String {
        std::fs::canonicalize(p)
            .unwrap_or_else(|_| p.to_path_buf())
            .display()
            .to_string()
    }

    /// A path quoted for an SBPL string literal; a `"` or `\` in a workspace path must not be able
    /// to close the literal and inject rules.
    fn sbpl_path(p: &Path) -> String {
        Self::canonical_or_orig(p)
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
    }

    /// Expands ASCII alphabetic literals outside `[...]` character classes and `\` escapes into
    /// `[aA]` pairs so macOS Seatbelt POSIX-ERE regexes match case-insensitively on APFS.
    fn sbpl_ci_regex_pattern(pattern: &str) -> String {
        let mut out = String::with_capacity(pattern.len() * 2);
        let mut in_bracket = false;
        let mut escaped = false;
        for ch in pattern.chars() {
            if escaped {
                out.push(ch);
                escaped = false;
                continue;
            }
            if ch == '\\' {
                out.push(ch);
                escaped = true;
                continue;
            }
            if ch == '[' && !in_bracket {
                in_bracket = true;
                out.push(ch);
                continue;
            }
            if ch == ']' && in_bracket {
                in_bracket = false;
                out.push(ch);
                continue;
            }
            if !in_bracket && ch.is_ascii_alphabetic() {
                out.push('[');
                out.push(ch.to_ascii_lowercase());
                out.push(ch.to_ascii_uppercase());
                out.push(']');
            } else {
                out.push(ch);
            }
        }
        out
    }

    fn sbpl_regex_escape(s: &str) -> String {
        let mut out = String::with_capacity(s.len() * 2);
        for ch in s.chars() {
            if matches!(
                ch,
                '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '|' | '^' | '$'
            ) {
                out.push('\\');
            }
            out.push(ch);
        }
        out
    }

    fn sbpl_anchored_ci_regex(base: &Path, suffix_regex: &str) -> String {
        let base_str = Self::canonical_or_orig(base).replace('"', "\\\"");
        let escaped_base = Self::sbpl_ci_regex_pattern(&Self::sbpl_regex_escape(&base_str));
        let escaped_suffix = Self::sbpl_ci_regex_pattern(suffix_regex);
        format!("^{escaped_base}{escaped_suffix}")
    }

    /// Generates an Apple Seatbelt (`.sb`) profile that locks `file-write*` strictly to:
    /// - The Agent's CoW Shadow Workspace (`workspace_dir`)
    /// - The Agent's private persistent Home (`agent_home_dir`)
    /// - The Agent's organization publish directory (`org_agent_pub_dir`)
    ///
    /// When `tighten_home_read` is enabled, also applies default-deny `file-read-data` across host
    /// `$HOME` directories (re-exposing only active session roots, optional `host_source_dir`, and
    /// `SAFE_TOOLCHAIN_SUBDIRS`), explicitly denies host credential directories and dotenv secrets
    /// (`*/.env*`), and restricts network-outbound to localhost egress proxy when configured.
    pub fn generate_macos_seatbelt_profile(&self) -> String {
        self.generate_macos_seatbelt_profile_with_ports(&[])
    }

    pub fn generate_macos_seatbelt_profile_with_ports(&self, extra_loopback_ports: &[u16]) -> String {
        let shared = self.resolve_org_shared_cache_dir();
        self.generate_macos_seatbelt_profile_with_ports_and_shared_cache(
            extra_loopback_ports,
            shared.as_deref(),
        )
    }

    fn generate_macos_seatbelt_profile_with_ports_and_shared_cache(
        &self,
        extra_loopback_ports: &[u16],
        shared_cache_dir: Option<&Path>,
    ) -> String {
        let ws = Self::sbpl_path(&self.config.workspace_dir);
        let home = Self::sbpl_path(&self.config.agent_home_dir);
        let shared_ro_sbpl = Self::sbpl_path(&self.config.org_shared_ro_dir);
        let pub_dir = Self::sbpl_path(&self.config.org_agent_pub_dir);
        let shared_cache_sbpl = shared_cache_dir.map(Self::sbpl_path);

        let loopback_ports = self.effective_loopback_ports(extra_loopback_ports);
        let net_enforced = !aos_core::ablated("net_isolation")
            && (self.config.egress_proxy_addr.is_some()
                || self.config.isolate_loopback_only
                || !loopback_ports.is_empty());
        let net_rules = if net_enforced {
            let mut outbound_targets = Vec::new();
            if let Some(ref proxy_str) = self.config.egress_proxy_addr {
                if let Some(port) = Self::parse_egress_proxy_port(proxy_str) {
                    outbound_targets.push(format!(r#"(remote ip "localhost:{port}")"#));
                }
            }
            for port in &loopback_ports {
                outbound_targets.push(format!(r#"(remote ip "localhost:{port}")"#));
            }
            outbound_targets.push(format!(r#"(remote unix-socket (subpath "{home}"))"#));

            let bind_inbound_allows = if loopback_ports.is_empty() {
                String::new()
            } else {
                let local_targets: Vec<String> = loopback_ports
                    .iter()
                    .map(|port| format!(r#"(local ip "localhost:{port}")"#))
                    .collect();
                let inbound_port_targets: Vec<String> = loopback_ports
                    .iter()
                    .map(|port| format!(r#"(local ip "*:{port}")"#))
                    .collect();
                let joined = local_targets.join("\n    ");
                let joined_inbound_ports = inbound_port_targets.join("\n    ");
                format!(
                    "\n(allow network-bind\n    {joined}\n)\n(allow network-inbound\n    {joined}\n)\n(allow network-inbound\n    {joined_inbound_ports}\n)"
                )
            };
            format!(
                "\n(deny mach-lookup\n    (global-name-regex #\"^com\\.apple\\.(mDNSResponder|dnssd)\")\n)\n(deny network-bind (local ip))\n(deny network-inbound (local ip)){bind_inbound_allows}\n(deny network-outbound)\n(allow network-outbound\n    {}\n)",
                outbound_targets.join("\n    ")
            )
        } else {
            String::new()
        };

        let home_rules = if self.config.tighten_home_read && !aos_core::ablated("cred_mask") {
            let mac_homes = Self::macos_candidate_homes();
            if mac_homes.is_empty() {
                String::new()
            } else {
                let mut rules = String::from("\n(deny file-read-data");
                for h in &mac_homes {
                    rules.push_str(&format!("\n    (subpath \"{}\")", Self::sbpl_path(h)));
                }
                rules.push_str("\n)\n(allow file-read-data");
                rules.push_str(&format!(
                    "\n    (subpath \"{ws}\")\n    (subpath \"{home}\")\n    (subpath \"{shared_ro_sbpl}\")\n    (subpath \"{pub_dir}\")"
                ));
                if let Some(ref sc) = shared_cache_sbpl {
                    rules.push_str(&format!("\n    (subpath \"{sc}\")"));
                }
                if let Some(ref host_src) = self.config.host_source_dir {
                    rules.push_str(&format!("\n    (subpath \"{}\")", Self::sbpl_path(host_src)));
                }
                let cur_exe = resolve_live_current_exe();
                for h in &mac_homes {
                    for sub in Self::SAFE_TOOLCHAIN_SUBDIRS {
                        let p = h.join(sub);
                        if p.exists() {
                            rules.push_str(&format!("\n    (subpath \"{}\")", Self::sbpl_path(&p)));
                        }
                    }
                    for cfg in [".cargo/config.toml", ".cargo/config"] {
                        let p = h.join(cfg);
                        if p.is_file() {
                            rules.push_str(&format!("\n    (literal \"{}\")", Self::sbpl_path(&p)));
                        }
                    }
                    if let Some(ref exe) = cur_exe {
                        if exe.starts_with(h) && exe.is_file() {
                            rules.push_str(&format!("\n    (literal \"{}\")", Self::sbpl_path(exe)));
                        }
                    }
                }
                rules.push_str("\n)");
                rules
            }
        } else {
            String::new()
        };

        let cred_rules = if !aos_core::ablated("cred_mask") {
            let mut env_allows = String::new();
            for root in [
                Some(&self.config.workspace_dir),
                Some(&self.config.agent_home_dir),
                self.config.host_source_dir.as_ref(),
            ]
            .into_iter()
            .flatten()
            {
                env_allows.push_str(&format!(
                    "\n(allow file-read* (require-all (subpath \"{}\") (regex #\".*/\\.[eE][nN][vV]\\.([eE][xX][aA][mM][pP][lL][eE]|[sS][aA][mM][pP][lL][eE]|[tT][eE][mM][pP][lL][aA][tT][eE]|[dD][iI][sS][tT]|[sS][cC][hH][eE][mM][aA])$\")))",
                    Self::sbpl_path(root)
                ));
            }
            let mut env_write_allows = String::new();
            for root in [
                &self.config.workspace_dir,
                &self.config.agent_home_dir,
                &self.config.org_agent_pub_dir,
            ] {
                env_write_allows.push_str(&format!(
                    "\n(allow file-write* (require-all (subpath \"{}\") (regex #\".*/\\.[eE][nN][vV]\\.([eE][xX][aA][mM][pP][lL][eE]|[sS][aA][mM][pP][lL][eE]|[tT][eE][mM][pP][lL][aA][tT][eE]|[dD][iI][sS][tT]|[sS][cC][hH][eE][mM][aA])$\")))",
                    Self::sbpl_path(root)
                ));
            }
            const SENSITIVE_PATH_REGEXES: &[&str] = &[
                r".*/\.ssh(/.*)?$",
                r".*/\.aws(/.*)?$",
                r".*/\.gnupg(/.*)?$",
                r".*/\.kube(/.*)?$",
                r".*/\.docker(/.*)?$",
                r".*/\.config/gh(/.*)?$",
                r".*/\.config/gcloud(/.*)?$",
                r".*/\.config/aegis-os(/.*)?$",
                r".*/\.azure(/.*)?$",
                r".*/\.npmrc$",
                r".*/\.pypirc$",
                r".*/\.netrc$",
                r".*/\.git-credentials$",
                r".*/\.vault-token$",
                r".*/\.cargo/credentials(\.toml)?$",
                r".*/\.claude/\.credentials\.json$",
                r".*/\.codex/auth\.json$",
                r".*/\.hermes/auth\.json$",
                r".*/\.config/opencode/auth\.json$",
                r".*/\.local/share/opencode/auth\.json$",
                r".*/(custom_vault|\.secrets)(/.*)?$",
                r".*/\.env(\.[^/]+)?$",
                r".*/Library/Keychains(/.*)?$",
                r".*/com\.apple\.launchd\.[^/]+/Listeners$",
                r".*/var/run/docker\.sock$",
                r".*/(\.orbstack|\.colima|\.lima)(/.*)?$",
            ];
            let deny_read_regexes = SENSITIVE_PATH_REGEXES
                .iter()
                .map(|pat| format!("    (regex #\"{}\")", Self::sbpl_ci_regex_pattern(pat)))
                .collect::<Vec<_>>()
                .join("\n");
            let agent_run_regex =
                Self::sbpl_anchored_ci_regex(&self.config.agent_home_dir, r"/\.run(/.*)?$");
            let cred_write_regexes = [
                r".*/\.claude/\.credentials\.json$",
                r".*/\.codex/auth\.json$",
                r".*/\.hermes/auth\.json$",
                r".*/\.config/opencode/auth\.json$",
                r".*/\.local/share/opencode/auth\.json$",
            ]
            .iter()
            .map(|pat| format!("    (regex #\"{}\")", Self::sbpl_ci_regex_pattern(pat)))
            .collect::<Vec<_>>()
            .join("\n");
            format!(
                r##"
(deny process-exec (literal "/usr/bin/security"))
(deny mach-lookup
    (global-name "com.apple.security.agent")
    (global-name "com.apple.security.agent.login")
)
(deny file-read*
{deny_read_regexes}
    (regex #"{agent_run_regex}")
    (literal "/etc/shadow")
)
(deny file-write*
    (regex #".*/\.[eE][nN][vV](\.[^/]+)?$")
)
(deny file-write*
    (regex #"{agent_run_regex}")
{cred_write_regexes}
){env_allows}{env_write_allows}"##
            )
        } else {
            String::new()
        };

        let protected_config_write_rules = {
            let mut rules = Vec::new();
            for suffix in [
                r"/\.aegis-bin(/.*)?$",
                r"/\.claude/settings(\.local)?\.json$",
                r"/\.gemini/config/hooks\.json$",
                r"/\.gemini/settings\.json$",
                r"/\.codex/config\.toml$",
                r"/\.config/opencode/opencode\.jsonc?$",
            ] {
                rules.push(format!(
                    "    (regex #\"{}\")",
                    Self::sbpl_anchored_ci_regex(&self.config.agent_home_dir, suffix)
                ));
            }
            rules.push(format!(
                "    (regex #\"{}\")",
                Self::sbpl_anchored_ci_regex(
                    &self.config.workspace_dir,
                    r"/\.claude/settings(\.local)?\.json$",
                )
            ));
            format!("\n(deny file-write*\n{}\n)", rules.join("\n"))
        };

        // Runtime state lives under `<runtime>/` next to `orgs/`: policy/IPC/PaaS state (incl. unclaimed
        // keys), audit logs, other agents' shadows and other tenants' PaaS workspaces. Only this
        // agent's own tree and its org's shared/pub/PaaS directories stay readable. File *data* is
        // denied (contents, directory listings) while metadata stays readable, so path resolution
        // through these directories (realpath/stat) keeps working.
        let tenant_rules = if !aos_core::ablated("tenant_gate") {
            let org_dir = self.config.org_shared_ro_dir.parent();
            let orgs_root = org_dir.and_then(Path::parent);
            match (org_dir, orgs_root, orgs_root.and_then(Path::parent)) {
                (Some(org_dir), Some(orgs_root), Some(runtime_root))
                    if orgs_root.file_name().and_then(|n| n.to_str()) == Some("orgs") =>
                {
                    let runtime = Self::sbpl_path(runtime_root);
                    let shared_ro = Self::sbpl_path(&self.config.org_shared_ro_dir);
                    let org_pub = Self::sbpl_path(&org_dir.join("pub"));
                    let org_paas = Self::sbpl_path(
                        &runtime_root
                            .join("paas_workspaces")
                            .join(&self.config.identity.org_id),
                    );
                    let org_vault_paas = Self::sbpl_path(&org_dir.join("paas_workspaces"));
                    let shared_cache_rule = shared_cache_sbpl
                        .as_ref()
                        .map(|sc| format!("\n    (subpath \"{sc}\")"))
                        .unwrap_or_default();
                    // Only the current workspace/home are readable under runtime. Do NOT allow
                    // the whole session directory: it contains human.token, approval tickets and
                    // other control-plane material that the agent must never read.
                    format!(
                        r#"
(deny file-read-data (subpath "{runtime}"))
(allow file-read-data
    (subpath "{ws}")
    (subpath "{home}")
    (subpath "{shared_ro}")
    (subpath "{org_pub}")
    (subpath "{org_paas}")
    (subpath "{org_vault_paas}"){shared_cache_rule}
)"#
                    )
                }
                _ => String::new(),
            }
        } else {
            String::new()
        };

        // LaunchServices and launchctl would start programs (`open -a Terminal x.command`,
        // `launchctl bootstrap/run`) as children of `launchd`, i.e. outside this sandbox.
        // Deny both the Mach IPC families (`coreservices`/`lsd`) and direct exec of
        // `launchctl`, `open`, and `osascript` alongside `(deny appleevent-send)`, and
        // block `hdiutil`/`diskutil` so agents cannot detach or tamper with encrypted OrgVault mounts.
        // Additionally enforce kernel-level signal, process-info, and pasteboard isolation across
        // sibling sandboxes and host processes when `kernel_sandbox` is enabled.
        let ipc_proc_isolation = if !aos_core::ablated("kernel_sandbox") {
            r##"
(deny signal (target others))
(allow signal (target same-sandbox))
(deny process-info* (target others))
(allow process-info* (target same-sandbox))
(allow process-info-pidinfo (target self))
(deny mach-lookup (global-name "com.apple.pasteboard.1"))"##
        } else {
            ""
        };
        let launch_rules = format!(
            r##"
(deny process-exec
    (literal "/bin/launchctl")
    (literal "/usr/bin/open")
    (literal "/usr/bin/osascript")
    (literal "/usr/bin/hdiutil")
    (literal "/usr/sbin/diskutil")
)
(deny mach-lookup (global-name-regex #"^com\.apple\.(coreservices\.|lsd\.)")){ipc_proc_isolation}"##
        );

        let shared_cache_rw = shared_cache_sbpl
            .as_ref()
            .map(|sc| format!("\n(allow file-read* file-write* (subpath \"{sc}\"))"))
            .unwrap_or_default();

        format!(
            r#"(version 1)
(allow default)
(deny appleevent-send)
(deny file-write*)
(allow file-write*
    (subpath "{ws}")
    (subpath "{home}")
    (subpath "{pub_dir}")
    (literal "/dev/null")
    (literal "/dev/zero")
    (literal "/dev/random")
    (literal "/dev/urandom")
    (literal "/dev/tty")
){shared_cache_rw}{launch_rules}{home_rules}{tenant_rules}{cred_rules}{protected_config_write_rules}{net_rules}
"#
        )
    }

    /// Credential directories hidden from Linux sandboxes (relative to each home directory).
    const CRED_DIRS: &'static [&'static str] = &[
        ".ssh",
        ".aws",
        ".gnupg",
        ".kube",
        ".docker",
        ".azure",
        ".config/gh",
        ".config/gcloud",
        ".config/aegis-os",
        ".secrets",
        ".orbstack",
        ".colima",
        ".lima",
    ];
    /// Credential files hidden from Linux sandboxes (relative to each home directory).
    /// Dotenv files (`.env`, `.env.local`, `.env.production`, etc.) are matched dynamically via
    /// [`aos_core::security::is_dotenv_secret_filename`].
    const CRED_FILES: &'static [&'static str] = &[
        ".npmrc",
        ".pypirc",
        ".netrc",
        ".git-credentials",
        ".vault-token",
        ".cargo/credentials",
        ".cargo/credentials.toml",
        ".credentials.json",
        ".claude/.credentials.json",
        ".codex/auth.json",
        ".hermes/auth.json",
        ".config/opencode/auth.json",
        ".local/share/opencode/auth.json",
    ];

    fn is_masked_dotenv_filename(name: &str) -> bool {
        aos_core::security::is_dotenv_secret_filename(name)
    }

    fn collect_nested_dotenv_secrets(root: &Path, out: &mut Vec<String>) {
        const MAX_DEPTH: usize = 8;
        const MAX_VISITED_DIRS: usize = 4096;
        let mut stack = vec![(root.to_path_buf(), 0usize)];
        let mut visited_dirs = 0usize;
        while let Some((dir, depth)) = stack.pop() {
            if visited_dirs >= MAX_VISITED_DIRS {
                break;
            }
            visited_dirs += 1;
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_symlink() {
                    continue;
                }
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if ft.is_dir() {
                    if depth < MAX_DEPTH
                        && !matches!(
                            name_str.as_ref(),
                            ".git" | "node_modules" | "target" | ".venv" | "venv"
                        )
                    {
                        stack.push((entry.path(), depth + 1));
                    }
                } else if ft.is_file() && Self::is_masked_dotenv_filename(&name_str) {
                    out.push(entry.path().to_string_lossy().into_owned());
                }
            }
        }
    }

    /// Credential locations to hide from a Linux sandbox, as `(path, is_file)` for every candidate
    /// home: the invoking user's `$HOME`, `/root`, every `/home/*`, and any colon-separated roots in
    /// `AOS_EXTRA_CREDENTIAL_HOMES`. Unlike Seatbelt, bwrap cannot deny reads by path pattern, so this
    /// covers well-known locations only; credentials stored elsewhere are not protected.
    fn credential_mask_targets() -> Vec<(String, bool)> {
        let mut homes: Vec<PathBuf> = Vec::new();
        if let Ok(h) = std::env::var("HOME") {
            homes.push(PathBuf::from(h));
        }
        homes.push(PathBuf::from("/root"));
        if let Ok(rd) = std::fs::read_dir("/home") {
            homes.extend(
                rd.flatten()
                    .map(|e| e.path())
                    .filter(|p| p.is_dir() && p.file_name().is_none_or(|n| n != "linuxbrew")),
            );
        }
        if let Ok(extra) = std::env::var("AOS_EXTRA_CREDENTIAL_HOMES") {
            homes.extend(extra.split(':').filter(|s| !s.is_empty()).map(PathBuf::from));
        }
        Self::credential_mask_targets_for(&homes)
    }

    /// Pure helper for [`Self::credential_mask_targets`]: only paths that exist are returned (bwrap
    /// cannot create mount points on its read-only root), de-duplicated and in a stable order.
    fn credential_mask_targets_for(homes: &[PathBuf]) -> Vec<(String, bool)> {
        let mut seen = std::collections::BTreeSet::new();
        let mut out = Vec::new();
        for home in homes {
            for sub in Self::CRED_DIRS {
                let p = home.join(sub);
                if p.is_dir() && seen.insert(p.clone()) {
                    out.push((p.to_string_lossy().into_owned(), false));
                }
            }
            for sub in Self::CRED_FILES {
                let p = home.join(sub);
                if p.is_file() && seen.insert(p.clone()) {
                    out.push((p.to_string_lossy().into_owned(), true));
                }
            }
            if let Ok(entries) = std::fs::read_dir(home) {
                let mut extra_envs = Vec::new();
                for entry in entries.flatten() {
                    let name = entry.file_name();
                    let name_str = name.to_string_lossy();
                    if Self::is_masked_dotenv_filename(&name_str) {
                        let p = entry.path();
                        if p.is_file() && seen.insert(p.clone()) {
                            extra_envs.push((p.to_string_lossy().into_owned(), true));
                        }
                    }
                }
                extra_envs.sort();
                out.extend(extra_envs);
            }
        }
        out
    }

    /// Starts the host half of the egress bridge when a proxy is bound and this binary can act as
    /// the in-sandbox shim (`aegis-os egress-shim`). Returns `None` otherwise, in which case the
    /// sandbox stays in an isolated network namespace with no route out (fail closed).
    ///
    /// Always binds inside a per-`exec` host-owned `0700` temp directory (mounted `--ro-bind` into
    /// `bwrap`) rather than `agent_home_dir`, preventing concurrent `exec` socket collisions and
    /// sandbox-side symlink/unlink tampering.
    fn start_egress_bridge(&self, proxy_url: &str) -> Option<(EgressBridge, PathBuf)> {
        let exe = resolve_live_current_exe()?;
        if !exe
            .file_name()?
            .to_string_lossy()
            .starts_with("aegis-os")
        {
            return None;
        }
        let dir = {
            let preferred = PathBuf::from(format!(
                "/tmp/aos-eg-{}",
                &Uuid::new_v4().simple().to_string()[..12]
            ));
            if std::fs::create_dir_all(&preferred).is_ok() {
                preferred
            } else {
                let fallback = std::env::temp_dir().join(format!(
                    "aos-eg-{}",
                    &Uuid::new_v4().simple().to_string()[..12]
                ));
                std::fs::create_dir_all(&fallback).ok()?;
                fallback
            }
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        }
        let sock = dir.join("b.s");
        let temp_dir = Some(dir);
        let token = bridge::new_token();
        match bridge::spawn_host_bridge(&sock, bridge::proxy_host_port(proxy_url), token.clone()) {
            Ok(handle) => Some((
                EgressBridge {
                    handle,
                    token,
                    sock,
                    temp_dir,
                },
                exe,
            )),
            Err(err) => {
                if let Some(dir) = temp_dir {
                    let _ = std::fs::remove_dir_all(dir);
                }
                eprintln!("[aos-sandbox] egress bridge unavailable, sandbox has no network path: {err}");
                None
            }
        }
    }

    fn start_preview_bridge(&self, ports: &[u16]) -> Option<(PreviewBridge, PathBuf)> {
        if ports.is_empty() {
            return None;
        }
        let exe = resolve_live_current_exe()?;
        let exe_name = exe.file_name()?.to_string_lossy();
        if !matches!(exe_name.as_ref(), "aegis-os" | "aos" | "aegis-os.exe")
            && !exe_name.starts_with("aegis-os-")
        {
            return None;
        }
        let dir = PathBuf::from(format!(
            "/tmp/aos-prv-{}",
            &Uuid::new_v4().simple().to_string()[..12]
        ));
        std::fs::create_dir_all(&dir).ok()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        }
        let token = bridge::new_token();
        let mut handles = Vec::new();
        let mut relays = Vec::new();
        for &port in ports {
            let sock = dir.join(format!("p{port}.s"));
            match bridge::spawn_host_preview_bridge(port, sock.clone(), token.clone()) {
                Ok((_, h)) => {
                    handles.push(h);
                    relays.push((port, sock));
                }
                Err(err) => {
                    eprintln!(
                        "[aos-sandbox] skipping host preview forward for 127.0.0.1:{port}: {err}"
                    );
                }
            }
        }
        if handles.is_empty() {
            let _ = std::fs::remove_dir_all(&dir);
            return None;
        }
        Some((
            PreviewBridge {
                handles,
                token,
                relays,
                temp_dir: dir,
            },
            exe,
        ))
    }

    /// Safe read-only compiler/toolchain subdirectories re-exposed after masking a host `$HOME` with `--tmpfs`.
    /// Note that `.cargo/credentials.toml`, `.cargo/credentials`, and sensitive `.local/share` subtrees
    /// (such as `keyrings`, `kwalletd`, shell histories) are intentionally excluded.
    const SAFE_TOOLCHAIN_SUBDIRS: &'static [&'static str] = &[
        ".rustup",
        ".cargo/bin",
        ".cargo/registry",
        ".cargo/git",
        ".local/bin",
        ".local/lib",
        ".local/share/rustup",
        ".local/share/uv",
        ".local/share/pnpm",
        ".local/share/mise",
        ".local/share/fnm",
        ".local/share/pyenv",
        ".local/share/virtualenv",
        ".local/share/claude",
        ".local/share/scarb",
        ".bun/bin",
        ".bun/install",
        ".volta/bin",
        ".volta/tools",
        ".nvm/versions",
        ".npm/_cacache",
        ".npm-global",
        ".pyenv/shims",
        ".pyenv/versions",
        "go/bin",
        "go/pkg",
        ".cache/uv",
        ".cache/pip",
        ".cache/go-build",
        ".cache/yarn",
        ".cache/pnpm",
        ".cache/bun",
        ".m2/repository",
        ".gradle/caches/modules-2",
        ".gradle/wrapper/dists",
        ".pub-cache",
        ".deno/deps",
        ".foundry/bin",
        ".scarb",
        ".config/opencode/node_modules",
        ".opencode/bin",
        ".hermes/hermes-agent",
        ".hermes/runtime",
        ".hermes/tools",
        ".antigravity",
        "Library/pnpm",
        "Library/Caches/TectonicProject.Tectonic",
        "Library/Caches/pip",
        "Library/Caches/uv",
        "Library/Caches/Homebrew",
        "Library/Caches/go-build",
    ];

    fn macos_candidate_homes() -> Vec<PathBuf> {
        let mut homes: Vec<PathBuf> = Vec::new();
        if let Ok(h) = std::env::var("HOME") {
            let p = PathBuf::from(h);
            // Inside nested/agent runs `HOME` points to `.../agent_home`; don't add that sub-root.
            if p.parent() == Some(Path::new("/Users")) {
                homes.push(p);
            }
        }
        if let Ok(rd) = std::fs::read_dir("/Users") {
            homes.extend(
                rd.flatten()
                    .map(|e| e.path())
                    .filter(|p| p.is_dir() && p.file_name().is_none_or(|n| n != "Shared")),
            );
        }
        if let Ok(extra) = std::env::var("AOS_EXTRA_CREDENTIAL_HOMES") {
            homes.extend(extra.split(':').filter(|s| !s.is_empty()).map(PathBuf::from));
        }
        Self::macos_candidate_homes_for(&homes)
    }

    fn macos_candidate_homes_for(homes: &[PathBuf]) -> Vec<PathBuf> {
        let mut seen = std::collections::BTreeSet::new();
        homes
            .iter()
            .filter(|h| {
                h.is_dir()
                    && *h != Path::new("/")
                    && !h.starts_with("/tmp")
                    && !h.starts_with("/private/tmp")
                    && !h.starts_with("/var/folders")
                    && !h.starts_with("/private/var/folders")
                    && seen.insert((*h).clone())
            })
            .cloned()
            .collect()
    }

    fn candidate_homes() -> Vec<PathBuf> {
        let mut homes: Vec<PathBuf> = Vec::new();
        if let Ok(h) = std::env::var("HOME") {
            homes.push(PathBuf::from(h));
        }
        homes.push(PathBuf::from("/root"));
        if let Ok(rd) = std::fs::read_dir("/home") {
            homes.extend(
                rd.flatten()
                    .map(|e| e.path())
                    .filter(|p| p.is_dir() && p.file_name().is_none_or(|n| n != "linuxbrew")),
            );
        }
        if let Ok(extra) = std::env::var("AOS_EXTRA_CREDENTIAL_HOMES") {
            homes.extend(extra.split(':').filter(|s| !s.is_empty()).map(PathBuf::from));
        }
        let mut seen = std::collections::BTreeSet::new();
        homes
            .into_iter()
            .filter(|h| {
                h.is_dir()
                    && h != Path::new("/")
                    && !h.starts_with("/tmp")
                    && !h.starts_with("/private/tmp")
                    && seen.insert(h.clone())
            })
            .collect()
    }

    /// Generates Linux `bwrap` (Bubblewrap) namespace confinement flags.
    pub fn generate_linux_bwrap_args(&self) -> Vec<String> {
        let shared = self.resolve_org_shared_cache_dir();
        self.generate_linux_bwrap_args_with_shared_cache(shared.as_deref())
    }

    fn generate_linux_bwrap_args_with_shared_cache(
        &self,
        shared_cache_dir: Option<&Path>,
    ) -> Vec<String> {
        let share_net = (self.config.egress_proxy_addr.is_none()
            && !self.config.isolate_loopback_only)
            || aos_core::ablated("net_isolation");
        let mut args = vec![
            "--unshare-all".to_string(),
            "--die-with-parent".to_string(),
            "--ro-bind".to_string(),
            "/".to_string(),
            "/".to_string(),
            // Fresh procfs for the sandbox's PID namespace: the host `/proc` carried in by the
            // root bind lists every host process and its command line (tokens passed as args).
            "--proc".to_string(),
            "/proc".to_string(),
            // Minimal writable devtmpfs: the read-only root bind otherwise makes `/dev/null`
            // unwritable, breaking every `> /dev/null`.
            "--dev".to_string(),
            "/dev".to_string(),
            // Detach from the caller's controlling terminal so TIOCSTI cannot inject keystrokes
            // into the user's shell on kernels that still allow it.
            "--new-session".to_string(),
            // Start with an empty environment inside the namespace; `exec()` forwards only
            // sanitized sandbox variables via `--setenv`, never exposing `spec.env` to `bwrap`'s
            // host dynamic linker.
            "--clearenv".to_string(),
            // The private `/tmp` and `/run` must be mounted *before* the writable binds below:
            // bwrap applies mounts in order, so a later `--tmpfs` would hide any workspace/home
            // living under `/tmp` or `/run`. Masking `/run` hides host Docker/containerd/D-Bus/
            // ssh-agent sockets while preserving systemd stub DNS if present.
            "--tmpfs".to_string(),
            "/tmp".to_string(),
            "--tmpfs".to_string(),
            "/run".to_string(),
        ];
        if share_net {
            // Bind-mount ONLY specific resolv.conf file(s) when DNS is needed; never bind-mount
            // the entire `/run/systemd/resolve` directory (which exposes Varlink IPC sockets).
            let mut resolv_files: Vec<PathBuf> = [
                "/run/systemd/resolve/stub-resolv.conf",
                "/run/systemd/resolve/resolv.conf",
            ]
            .into_iter()
            .map(PathBuf::from)
            .filter(|p| p.is_file())
            .collect();
            if let Ok(canon) = std::fs::canonicalize("/etc/resolv.conf") {
                if canon.starts_with("/run/systemd/resolve")
                    && canon.is_file()
                    && !resolv_files.contains(&canon)
                {
                    resolv_files.push(canon);
                }
            }
            for resolv_file in resolv_files {
                let s = resolv_file.to_string_lossy().into_owned();
                args.extend(["--ro-bind".to_string(), s.clone(), s]);
            }
        }

        // Default-Deny Host Home Protection on Linux: mount `--tmpfs` over every candidate host home
        // directory (`$HOME`, `/root`, `/home/*`, `AOS_EXTRA_CREDENTIAL_HOMES`) *before* mounting the
        // agent's CoW workspace and safe read-only compiler toolchains. This hides all known and unknown
        // credential files in `$HOME` (even at arbitrary custom paths like `~/custom_vault/secret.pem`)
        // while preserving access to `.rustup` and `.cargo/{bin,registry,git}`.
        let homes = Self::candidate_homes();
        if !aos_core::ablated("cred_mask") {
            let cur_exe = resolve_live_current_exe();
            for home in &homes {
                let home_str = home.to_string_lossy().into_owned();
                args.extend(["--tmpfs".to_string(), home_str]);
                for sub in Self::SAFE_TOOLCHAIN_SUBDIRS {
                    let p = home.join(sub);
                    if p.is_dir() {
                        let p_str = p.to_string_lossy().into_owned();
                        args.extend(["--ro-bind".to_string(), p_str.clone(), p_str]);
                    }
                }
                if let Some(ref exe) = cur_exe {
                    if exe.starts_with(home) && exe.is_file() {
                        let exe_str = exe.to_string_lossy().into_owned();
                        args.extend(["--ro-bind".to_string(), exe_str.clone(), exe_str]);
                    }
                }
            }
        }

        // Default-Deny Runtime State & Multi-Tenant Isolation on Linux (`tenant_gate`):
        // When `runtime_root` lives outside `/tmp` and `$HOME` (e.g. `/mnt/btrfs/aegis-cloud` in Cloud PaaS),
        // mask `<runtime_root>` with `--tmpfs` before selectively mounting only this agent's dirs and
        // its own org's `pub` and `paas_workspaces/<org_id>` trees.
        let mut extra_org_ro_mounts: Vec<String> = Vec::new();
        if !aos_core::ablated("tenant_gate") {
            let org_dir = self.config.org_shared_ro_dir.parent();
            let orgs_root = org_dir.and_then(Path::parent);
            if let (Some(org_dir), Some(orgs_root), Some(runtime_root)) =
                (org_dir, orgs_root, orgs_root.and_then(Path::parent))
            {
                if orgs_root.file_name().and_then(|n| n.to_str()) == Some("orgs") {
                    let masked_by_tmp = runtime_root.starts_with("/tmp")
                        || runtime_root.starts_with("/private/tmp");
                    let masked_by_home = !aos_core::ablated("cred_mask")
                        && homes.iter().any(|h| runtime_root.starts_with(h));
                    if !masked_by_tmp && !masked_by_home {
                        args.extend([
                            "--tmpfs".to_string(),
                            runtime_root.to_string_lossy().into_owned(),
                        ]);
                    }
                    let org_pub = org_dir.join("pub");
                    if org_pub.is_dir() && org_pub != self.config.org_agent_pub_dir {
                        extra_org_ro_mounts.push(org_pub.to_string_lossy().into_owned());
                    }
                    let org_paas = runtime_root
                        .join("paas_workspaces")
                        .join(&self.config.identity.org_id);
                    if org_paas.is_dir() {
                        extra_org_ro_mounts.push(org_paas.to_string_lossy().into_owned());
                    }
                    let org_vault_paas = org_dir.join("paas_workspaces");
                    if org_vault_paas.is_dir() {
                        extra_org_ro_mounts.push(org_vault_paas.to_string_lossy().into_owned());
                    }
                }
            }
        }

        for ro_dir in extra_org_ro_mounts {
            args.extend(["--ro-bind".to_string(), ro_dir.clone(), ro_dir]);
        }

        args.extend([
            "--bind".to_string(),
            self.config.workspace_dir.to_string_lossy().to_string(),
            self.config.workspace_dir.to_string_lossy().to_string(),
            "--bind".to_string(),
            self.config.agent_home_dir.to_string_lossy().to_string(),
            self.config.agent_home_dir.to_string_lossy().to_string(),
            "--ro-bind".to_string(),
            self.config.org_shared_ro_dir.to_string_lossy().to_string(),
            self.config.org_shared_ro_dir.to_string_lossy().to_string(),
            "--bind".to_string(),
            self.config.org_agent_pub_dir.to_string_lossy().to_string(),
            self.config.org_agent_pub_dir.to_string_lossy().to_string(),
        ]);
        let agent_home_str = self.config.agent_home_dir.to_string_lossy().into_owned();
        args.extend([
            "--dir".to_string(),
            "/run/aegis".to_string(),
            "--dir".to_string(),
            "/run/aegis/agent".to_string(),
            "--bind".to_string(),
            agent_home_str,
            "/run/aegis/agent".to_string(),
        ]);
        let agent_tmp = self.config.agent_home_dir.join("tmp");
        if agent_tmp.is_dir() {
            let agent_tmp_str = agent_tmp.to_string_lossy().into_owned();
            args.extend([
                "--dir".to_string(),
                "/run/aegis/agent/tmp".to_string(),
                "--bind".to_string(),
                agent_tmp_str,
                "/run/aegis/agent/tmp".to_string(),
            ]);
        }
        if let Some(shared_cache) = shared_cache_dir {
            let shared_str = shared_cache.to_string_lossy().into_owned();
            args.extend(["--bind".to_string(), shared_str.clone(), shared_str]);
        }
        let agent_run = self.config.agent_home_dir.join(".run");
        if let Ok(meta) = std::fs::symlink_metadata(&agent_run) {
            let home_run_str = agent_run.to_string_lossy().into_owned();
            let alias_run_str = "/run/aegis/agent/.run".to_string();
            if meta.is_dir() {
                args.extend([
                    "--tmpfs".to_string(),
                    home_run_str,
                    "--tmpfs".to_string(),
                    alias_run_str,
                ]);
            } else {
                args.extend([
                    "--ro-bind".to_string(),
                    "/dev/null".to_string(),
                    home_run_str,
                    "--ro-bind".to_string(),
                    "/dev/null".to_string(),
                    alias_run_str,
                ]);
            }
        }
        for rel in [
            ".aegis-bin",
            ".claude/settings.json",
            ".claude/settings.local.json",
            ".gemini/config/hooks.json",
            ".gemini/settings.json",
            ".codex/config.toml",
            ".config/opencode/opencode.json",
            ".config/opencode/opencode.jsonc",
        ] {
            let src = self.config.agent_home_dir.join(rel);
            if src.is_dir() || src.is_file() {
                let src_str = src.to_string_lossy().into_owned();
                let alias_dst = format!("/run/aegis/agent/{rel}");
                args.extend([
                    "--ro-bind".to_string(),
                    src_str.clone(),
                    src_str.clone(),
                    "--ro-bind".to_string(),
                    src_str,
                    alias_dst,
                ]);
            }
        }
        for rel in [".claude/settings.json", ".claude/settings.local.json"] {
            let src = self.config.workspace_dir.join(rel);
            if src.is_dir() || src.is_file() {
                let src_str = src.to_string_lossy().into_owned();
                args.extend(["--ro-bind".to_string(), src_str.clone(), src_str]);
            }
        }
        if !aos_core::ablated("cred_mask") {
            for (path, is_file) in Self::credential_mask_targets() {
                let p_ref = Path::new(&path);
                if homes.iter().any(|h| p_ref.starts_with(h)) {
                    // Already wiped by the whole-home `--tmpfs` mount above.
                    continue;
                }
                if is_file {
                    args.extend(["--ro-bind".to_string(), "/dev/null".to_string(), path]);
                } else {
                    args.extend(["--tmpfs".to_string(), path]);
                }
            }
            for sub in Self::CRED_FILES {
                let p = self.config.agent_home_dir.join(sub);
                if p.is_file() {
                    let home_cred = p.to_string_lossy().into_owned();
                    let alias_cred = format!("/run/aegis/agent/{sub}");
                    args.extend([
                        "--ro-bind".to_string(),
                        "/dev/null".to_string(),
                        home_cred,
                        "--ro-bind".to_string(),
                        "/dev/null".to_string(),
                        alias_cred,
                    ]);
                }
            }
            // Mask existing `.env` / `.env.*` secret files (including nested subdirectories)
            // inside bound workspace/home/pub/ro roots and readable host_source_dir.
            let mut root_envs = Vec::new();
            for root in [
                &self.config.workspace_dir,
                &self.config.agent_home_dir,
                &self.config.org_shared_ro_dir,
                &self.config.org_agent_pub_dir,
            ] {
                Self::collect_nested_dotenv_secrets(root, &mut root_envs);
            }
            if let Some(ref host_src) = self.config.host_source_dir {
                if !homes.iter().any(|h| host_src.starts_with(h)) {
                    Self::collect_nested_dotenv_secrets(host_src, &mut root_envs);
                }
            }
            root_envs.sort();
            root_envs.dedup();
            for env_path in root_envs {
                args.extend([
                    "--ro-bind".to_string(),
                    "/dev/null".to_string(),
                    env_path.clone(),
                ]);
                if let Ok(rel) = Path::new(&env_path).strip_prefix(&self.config.agent_home_dir) {
                    let alias = Path::new("/run/aegis/agent")
                        .join(rel)
                        .to_string_lossy()
                        .into_owned();
                    args.extend(["--ro-bind".to_string(), "/dev/null".to_string(), alias]);
                }
            }
        }
        if share_net {
            args.push("--share-net".to_string());
        }
        args
    }
}

fn is_aegis_shim_dir(dir: &Path) -> bool {
    let norm = dir.to_string_lossy().replace('\\', "/");
    let trimmed = norm.trim_end_matches('/');
    trimmed.ends_with("/.aegis/bin")
        || trimmed.ends_with("/.aegis-bin")
        || trimmed.contains("/.aegis/bin/")
        || trimmed.contains("/.aegis-bin/")
}

fn parse_rustup_default_toolchain(settings_path: &Path) -> Option<String> {
    let text = std::fs::read_to_string(settings_path).ok()?;
    for line in text.lines() {
        let trimmed = line.split('#').next()?.trim();
        let Some((key, val)) = trimmed.split_once('=') else {
            continue;
        };
        if key.trim() == "default_toolchain" {
            let cleaned = val.trim().trim_matches(|c| c == '"' || c == '\'').trim();
            if !cleaned.is_empty() {
                return Some(cleaned.to_string());
            }
        }
    }
    None
}

fn resolve_rustup_toolchain_bin(
    rustup_home: &Path,
    rustup_toolchain: Option<&str>,
) -> Option<PathBuf> {
    let toolchains_dir = rustup_home.join("toolchains");
    let entries = std::fs::read_dir(&toolchains_dir).ok()?;
    let mut dirs: Vec<(String, PathBuf)> = entries
        .flatten()
        .filter_map(|e| {
            let p = e.path();
            let bin_dir = p.join("bin");
            if p.is_dir() && bin_dir.join("rustc").is_file() {
                Some((e.file_name().to_string_lossy().into_owned(), bin_dir))
            } else {
                None
            }
        })
        .collect();
    if dirs.is_empty() {
        return None;
    }
    dirs.sort_by(|a, b| a.0.cmp(&b.0));

    let mut prefs: Vec<String> = Vec::new();
    if let Some(tc) = rustup_toolchain.map(str::trim).filter(|s| !s.is_empty()) {
        prefs.push(tc.to_string());
    }
    if let Some(def) = parse_rustup_default_toolchain(&rustup_home.join("settings.toml")) {
        if !prefs.contains(&def) {
            prefs.push(def);
        }
    }

    for pref in &prefs {
        if let Some((_, bin)) = dirs.iter().find(|(name, _)| name == pref) {
            return Some(bin.clone());
        }
        let prefix = format!("{pref}-");
        if let Some((_, bin)) = dirs.iter().find(|(name, _)| name.starts_with(&prefix)) {
            return Some(bin.clone());
        }
    }
    if let Some((_, bin)) = dirs.iter().find(|(name, _)| name.starts_with("stable-")) {
        return Some(bin.clone());
    }
    dirs.into_iter().next().map(|(_, bin)| bin)
}

const DEFAULT_BREW_RUSTUP_BINS: &[&str] = &[
    "/opt/homebrew/opt/rustup/bin",
    "/usr/local/opt/rustup/bin",
    "/home/linuxbrew/.linuxbrew/opt/rustup/bin",
];

fn build_sandbox_path(
    work_dir: &Path,
    workspace_dir: &Path,
    host_home: Option<&Path>,
    cargo_home: Option<&Path>,
    rustup_home: Option<&Path>,
    rustup_toolchain: Option<&str>,
    host_path: Option<&std::ffi::OsStr>,
) -> String {
    build_sandbox_path_with_brew_dirs(
        work_dir,
        workspace_dir,
        host_home,
        cargo_home,
        rustup_home,
        rustup_toolchain,
        host_path,
        DEFAULT_BREW_RUSTUP_BINS,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_sandbox_path_with_brew_dirs(
    work_dir: &Path,
    workspace_dir: &Path,
    host_home: Option<&Path>,
    cargo_home: Option<&Path>,
    rustup_home: Option<&Path>,
    rustup_toolchain: Option<&str>,
    host_path: Option<&std::ffi::OsStr>,
    brew_rustup_bins: &[&str],
) -> String {
    let mut entries: Vec<PathBuf> = Vec::new();
    let mut seen: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();

    fn push_if_valid_dir(
        entries: &mut Vec<PathBuf>,
        seen: &mut std::collections::HashSet<PathBuf>,
        dir: PathBuf,
    ) {
        if dir.is_absolute() && !is_aegis_shim_dir(&dir) && dir.is_dir() && seen.insert(dir.clone())
        {
            entries.push(dir);
        }
    }

    for rel_bin in [
        work_dir.join("node_modules/.bin"),
        workspace_dir.join("node_modules/.bin"),
        work_dir.join(".venv/bin"),
        workspace_dir.join(".venv/bin"),
        work_dir.join("venv/bin"),
        workspace_dir.join("venv/bin"),
    ] {
        push_if_valid_dir(&mut entries, &mut seen, rel_bin);
    }

    if let Some(h) = host_home {
        for user_bin in [".local/bin", ".bun/bin", ".volta/bin"] {
            push_if_valid_dir(&mut entries, &mut seen, h.join(user_bin));
        }
    }

    if let Some(ch) = cargo_home {
        push_if_valid_dir(&mut entries, &mut seen, ch.join("bin"));
    }

    for brew_rustup in brew_rustup_bins {
        push_if_valid_dir(&mut entries, &mut seen, PathBuf::from(brew_rustup));
    }

    if let Some(raw) = host_path {
        for dir in std::env::split_paths(raw) {
            if !dir.as_os_str().is_empty() {
                push_if_valid_dir(&mut entries, &mut seen, dir);
            }
        }
    }

    if !entries.iter().any(|d| d.join("rustc").is_file()) {
        if let Some(tc_bin) =
            rustup_home.and_then(|rh| resolve_rustup_toolchain_bin(rh, rustup_toolchain))
        {
            push_if_valid_dir(&mut entries, &mut seen, tc_bin);
        }
    }

    for sys_dir in [
        "/opt/homebrew/bin",
        "/opt/homebrew/sbin",
        "/usr/local/bin",
        "/usr/bin",
        "/bin",
        "/usr/sbin",
        "/sbin",
    ] {
        let p = PathBuf::from(sys_dir);
        if seen.insert(p.clone()) {
            entries.push(p);
        }
    }

    std::env::join_paths(&entries)
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|_| {
            entries
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(":")
        })
}

fn is_reserved_sandbox_env_key(k: &str) -> bool {
    let ku = k.to_ascii_uppercase();
    if ku.starts_with("LD_") || ku.starts_with("DYLD_") {
        return true;
    }
    matches!(
        ku.as_str(),
        "HOME"
            | "USERPROFILE"
            | "PATH"
            | "TMPDIR"
            | "TMP"
            | "TEMP"
            | "HTTP_PROXY"
            | "HTTPS_PROXY"
            | "ALL_PROXY"
            | "NO_PROXY"
            | "AOS_SANDBOX_ID"
            | "AOS_ORG_ID"
            | "AOS_AGENT_ID"
            | "AOS_AGENT_ROLE"
            | "AOS_WORKSPACE"
            | "AOS_ORG_SHARED_RO"
            | "AOS_ORG_AGENT_PUB"
            | "AOS_ADMIN_SECRET"
            | "AOS_DEV_PORT"
            | "AOS_LOOPBACK_PORTS"
            | "AOS_REQUEST_LOOPBACK_PORTS"
            | "AOS_BRIDGE_TOKEN"
            | "AOS_PREVIEW_TOKEN"
            | "SSH_AUTH_SOCK"
            | "SSH_AGENT_PID"
            | "GCONV_PATH"
            | "GLIBC_TUNABLES"
            | "HOSTALIASES"
            | "GETCONF_DIR"
            | "NLSPATH"
            | "MALLOC_TRACE"
            | "NODE_OPTIONS"
            | "BASH_ENV"
            | "ENV"
            | "PYTHONPATH"
            | "PYTHONSTARTUP"
            | "PERL5OPT"
            | "RUBYOPT"
    )
}

#[cfg(target_os = "macos")]
// SAFETY: `sandbox_check` is exported by macOS `libsystem_sandbox` with the C ABI `(pid_t, *const c_char, c_int) -> c_int`.
unsafe extern "C" {
    fn sandbox_check(pid: libc::pid_t, operation: *const libc::c_char, flags: libc::c_int) -> libc::c_int;
}

/// Returns `true` iff the current host process is itself confined inside an outer macOS Seatbelt
/// profile according to XNU (`sandbox_check(getpid(), NULL, 0) != 0`), preventing spoofed exit codes
/// or env vars on an unsandboxed host from bypassing Seatbelt confinement.
fn current_process_is_macos_sandboxed() -> bool {
    #[cfg(target_os = "macos")]
    {
        // SAFETY: `sandbox_check` is a macOS libsystem symbol; passing NULL operation and 0 flags is valid.
        unsafe { sandbox_check(libc::getpid(), std::ptr::null(), 0) > 0 }
    }
    #[cfg(not(target_os = "macos"))]
    {
        false
    }
}

struct PreparedBgJobLogs {
    out_file: std::fs::File,
    err_file: std::fs::File,
    bg_dir: PathBuf,
    tmp_out_name: String,
    tmp_err_name: String,
    #[cfg(unix)]
    bg_dir_fd: std::os::fd::OwnedFd,
}

impl PreparedBgJobLogs {
    #[cfg(unix)]
    fn open_anchored(bg_dir: &Path, tag: &str) -> anyhow::Result<Self> {
        use std::ffi::CString;
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        use std::os::unix::ffi::OsStrExt;

        let bg_dir = bg_dir.to_path_buf();
        let parent = bg_dir.parent().ok_or_else(|| {
            anyhow::anyhow!("bg_jobs_dir '{}' has no parent directory", bg_dir.display())
        })?;
        let dir_name = bg_dir
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                anyhow::anyhow!("bg_jobs_dir '{}' has invalid directory name", bg_dir.display())
            })?;
        std::fs::create_dir_all(parent)?;
        let c_parent = CString::new(parent.as_os_str().as_bytes())
            .map_err(|_| anyhow::anyhow!("bg_jobs_dir parent contains interior NUL byte"))?;
        let c_dir_name = CString::new(dir_name.as_bytes())
            .map_err(|_| anyhow::anyhow!("bg_jobs_dir name contains interior NUL byte"))?;
        // SAFETY: `c_parent` is a valid NUL-terminated path string.
        let parent_raw = unsafe {
            libc::open(
                c_parent.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if parent_raw < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: `parent_raw` is a newly opened valid directory fd.
        let parent_fd = unsafe { OwnedFd::from_raw_fd(parent_raw) };

        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // SAFETY: `parent_fd` is a valid directory fd and `c_dir_name` is NUL-terminated.
        let mut bg_raw =
            unsafe { libc::openat(parent_fd.as_raw_fd(), c_dir_name.as_ptr(), flags) };
        if bg_raw < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                // SAFETY: `parent_fd` is a valid directory fd and `c_dir_name` is NUL-terminated.
                let mk =
                    unsafe { libc::mkdirat(parent_fd.as_raw_fd(), c_dir_name.as_ptr(), 0o700) };
                if mk < 0 {
                    let mk_err = std::io::Error::last_os_error();
                    if mk_err.raw_os_error() != Some(libc::EEXIST) {
                        return Err(mk_err.into());
                    }
                }
                // SAFETY: `parent_fd` is a valid directory fd and `c_dir_name` is NUL-terminated.
                bg_raw =
                    unsafe { libc::openat(parent_fd.as_raw_fd(), c_dir_name.as_ptr(), flags) };
            }
        }
        if bg_raw < 0 {
            let err = std::io::Error::last_os_error();
            if matches!(err.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR)) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("refusing symlink or non-directory at '{}'", bg_dir.display()),
                )
                .into());
            }
            return Err(err.into());
        }
        // SAFETY: `bg_raw` is a newly opened valid directory fd.
        let bg_dir_fd = unsafe { OwnedFd::from_raw_fd(bg_raw) };
        // SAFETY: `bg_dir_fd` is a valid open directory descriptor.
        let _ = unsafe { libc::fchmod(bg_dir_fd.as_raw_fd(), 0o700) };

        let tmp_out_name = format!("job-{tag}.stdout.log");
        let tmp_err_name = format!("job-{tag}.stderr.log");
        let c_out = CString::new(tmp_out_name.as_bytes())?;
        let c_err = CString::new(tmp_err_name.as_bytes())?;
        let open_flags =
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        let mode: libc::c_uint = 0o600;
        // SAFETY: `bg_dir_fd` is valid, `c_out` is NUL-terminated, and `mode` is `libc::c_uint` for C varargs.
        let out_raw = unsafe { libc::openat(bg_dir_fd.as_raw_fd(), c_out.as_ptr(), open_flags, mode) };
        if out_raw < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: `out_raw` is a newly created valid file descriptor.
        let out_file = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(out_raw) });
        // SAFETY: `bg_dir_fd` is valid, `c_err` is NUL-terminated, and `mode` is `libc::c_uint` for C varargs.
        let err_raw = unsafe { libc::openat(bg_dir_fd.as_raw_fd(), c_err.as_ptr(), open_flags, mode) };
        if err_raw < 0 {
            let err = std::io::Error::last_os_error();
            // SAFETY: best-effort cleanup of the staged stdout temp file inside `bg_dir_fd`.
            unsafe {
                libc::unlinkat(bg_dir_fd.as_raw_fd(), c_out.as_ptr(), 0);
            }
            return Err(err.into());
        }
        // SAFETY: `err_raw` is a newly created valid file descriptor.
        let err_file = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(err_raw) });
        Ok(Self {
            out_file,
            err_file,
            bg_dir,
            tmp_out_name,
            tmp_err_name,
            bg_dir_fd,
        })
    }

    #[cfg(not(unix))]
    fn open_anchored(bg_dir: &Path, tag: &str) -> anyhow::Result<Self> {
        let bg_dir = bg_dir.to_path_buf();
        if let Ok(meta) = std::fs::symlink_metadata(&bg_dir) {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("refusing symlink or non-directory at '{}'", bg_dir.display()),
                )
                .into());
            }
        } else {
            std::fs::create_dir_all(&bg_dir)?;
        }
        let tmp_out_name = format!("job-{tag}.stdout.log");
        let tmp_err_name = format!("job-{tag}.stderr.log");
        let out_file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(bg_dir.join(&tmp_out_name))?;
        let err_file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(bg_dir.join(&tmp_err_name))?;
        Ok(Self {
            out_file,
            err_file,
            bg_dir,
            tmp_out_name,
            tmp_err_name,
        })
    }

    fn finalize_for_pid(self, pid: u32) -> (PathBuf, PathBuf) {
        let dst_out_name = format!("{pid}.stdout.log");
        let dst_err_name = format!("{pid}.stderr.log");
        let pid_out = self.bg_dir.join(&dst_out_name);
        let pid_err = self.bg_dir.join(&dst_err_name);
        #[cfg(unix)]
        {
            use std::ffi::CString;
            use std::os::fd::AsRawFd;
            for (tmp_name, dst_name) in [
                (&self.tmp_out_name, &dst_out_name),
                (&self.tmp_err_name, &dst_err_name),
            ] {
                if let (Ok(c_tmp), Ok(c_dst)) = (
                    CString::new(tmp_name.as_bytes()),
                    CString::new(dst_name.as_bytes()),
                ) {
                    // SAFETY: `libc::stat` is a C POD struct valid when zero-initialized.
                    let mut st: libc::stat = unsafe { std::mem::zeroed() };
                    // SAFETY: `self.bg_dir_fd` is valid, `c_dst` is NUL-terminated, and `&mut st` is writable.
                    let rc = unsafe {
                        libc::fstatat(
                            self.bg_dir_fd.as_raw_fd(),
                            c_dst.as_ptr(),
                            &mut st,
                            libc::AT_SYMLINK_NOFOLLOW,
                        )
                    };
                    let safe_dst = rc != 0 || (st.st_mode & libc::S_IFMT) == libc::S_IFREG;
                    if safe_dst {
                        // SAFETY: `self.bg_dir_fd` is valid and both `c_tmp` and `c_dst` are NUL-terminated.
                        let r_rc = unsafe {
                            libc::renameat(
                                self.bg_dir_fd.as_raw_fd(),
                                c_tmp.as_ptr(),
                                self.bg_dir_fd.as_raw_fd(),
                                c_dst.as_ptr(),
                            )
                        };
                        if r_rc == 0 {
                            continue;
                        }
                    }
                    // SAFETY: best-effort cleanup of temp log inside `self.bg_dir_fd`.
                    unsafe {
                        libc::unlinkat(self.bg_dir_fd.as_raw_fd(), c_tmp.as_ptr(), 0);
                    }
                }
            }
        }
        #[cfg(not(unix))]
        {
            for (tmp_name, dst_path) in [
                (&self.tmp_out_name, &pid_out),
                (&self.tmp_err_name, &pid_err),
            ] {
                let tmp_path = self.bg_dir.join(tmp_name);
                let safe_dst = match std::fs::symlink_metadata(dst_path) {
                    Ok(m) => !m.file_type().is_symlink() && m.is_file(),
                    Err(_) => true,
                };
                if !safe_dst || std::fs::rename(&tmp_path, dst_path).is_err() {
                    let _ = std::fs::remove_file(&tmp_path);
                }
            }
        }
        (pid_out, pid_err)
    }

    fn cleanup_tmp(self) {
        #[cfg(unix)]
        {
            use std::ffi::CString;
            use std::os::fd::AsRawFd;
            for tmp_name in [&self.tmp_out_name, &self.tmp_err_name] {
                if let Ok(c_tmp) = CString::new(tmp_name.as_bytes()) {
                    // SAFETY: `self.bg_dir_fd` is valid and `c_tmp` is NUL-terminated.
                    unsafe {
                        libc::unlinkat(self.bg_dir_fd.as_raw_fd(), c_tmp.as_ptr(), 0);
                    }
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = std::fs::remove_file(self.bg_dir.join(&self.tmp_out_name));
            let _ = std::fs::remove_file(self.bg_dir.join(&self.tmp_err_name));
        }
    }
}

impl Drop for NativeOsSandboxInstance {
    fn drop(&mut self) {
        self.paused.store(true, Ordering::SeqCst);
        let pgids: Vec<u32> = self
            .active_pgids
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain()
            .collect();
        for pgid in pgids {
            kill_process_group(pgid);
        }
    }
}

#[async_trait]
impl SandboxInstance for NativeOsSandboxInstance {
    fn instance_id(&self) -> &str {
        &self.instance_id
    }

    fn config(&self) -> &SandboxConfig {
        &self.config
    }

    fn confinement_profile(&self) -> String {
        if cfg!(target_os = "macos") {
            self.generate_macos_seatbelt_profile()
        } else {
            format!("bwrap {}", self.generate_linux_bwrap_args().join(" "))
        }
    }

    fn allocated_loopback_ports(&self) -> Vec<u16> {
        self.effective_loopback_ports(&[])
    }

    async fn exec(&self, spec: ExecSpec) -> anyhow::Result<ExecOutput> {
        if self.paused.load(Ordering::SeqCst) {
            bail!(
                "Sandbox '{}' is currently paused (Scale-to-Zero); call resume() first",
                self.instance_id
            );
        }

        tokio::fs::create_dir_all(&self.config.workspace_dir).await?;
        tokio::fs::create_dir_all(&self.config.agent_home_dir).await?;
        tokio::fs::create_dir_all(&self.config.org_shared_ro_dir).await?;
        tokio::fs::create_dir_all(&self.config.org_agent_pub_dir).await?;
        let cargo_target_dir = self.effective_cargo_target_dir();
        let pnpm_store_dir = self.effective_pnpm_store_dir();
        std::fs::create_dir_all(&cargo_target_dir)?;
        std::fs::create_dir_all(&pnpm_store_dir)?;

        let requested_ports = spec
            .env
            .get("AOS_REQUEST_LOOPBACK_PORTS")
            .and_then(|s| s.trim().parse::<usize>().ok())
            .unwrap_or(0)
            .min(8);
        let port_lease = self.acquire_dynamic_port_lease(requested_ports);
        let leased_ports: Vec<u16> = port_lease
            .as_ref()
            .map(|l| l.ports.clone())
            .unwrap_or_default();

        let work_dir = match spec.cwd {
            Some(ref cwd) => Self::validate_cwd_within_workspace(&self.config.workspace_dir, cwd)?,
            None => self.config.workspace_dir.clone(),
        };

        // Only ever true in `ablation` test builds. This used to be an unconditional
        // `AOS_DISABLE_KERNEL_SANDBOX` environment switch, which let anything able to set the
        // server's environment (for example a project-level MCP config) silently turn the
        // kernel sandbox off.
        let kernel_sandbox_disabled = aos_core::ablated("kernel_sandbox");

        let start = Instant::now();
        // Kept alive until this call returns (or background child exits) so relays outlive the command.
        let mut egress_bridge: Option<EgressBridge> = None;
        let mut preview_bridge: Option<PreviewBridge> = None;
        let active_loopback_ports = self.allocated_loopback_ports();
        let nested_bg_inherited = spec.background
            && aos_core::security::allow_nested_test_sandbox_env()
            && std::env::var("AOS_SANDBOX_ID").is_ok()
            && current_process_is_macos_sandboxed();

        // Build all sanitized sandbox env vars before spawning so Linux `bwrap` can receive them
        // exclusively via `--setenv` inside `--clearenv` without exposing `spec.env` to `bwrap`'s
        // host dynamic linker.
        let agent_tmp = ensure_agent_tmp_dir(&self.config.agent_home_dir);
        let host_home = std::env::var("HOME").ok().map(PathBuf::from);
        let isolated_deps_cargo = self.config.agent_home_dir.join("deps/cargo_home");
        let cargo_home = if isolated_deps_cargo.is_dir() {
            Some(isolated_deps_cargo)
        } else {
            std::env::var("CARGO_HOME")
                .ok()
                .map(PathBuf::from)
                .or_else(|| host_home.as_ref().map(|h| h.join(".cargo")))
                .filter(|p| p.is_dir())
        };
        let rustup_home = std::env::var("RUSTUP_HOME")
            .ok()
            .map(PathBuf::from)
            .or_else(|| host_home.as_ref().map(|h| h.join(".rustup")))
            .filter(|p| p.is_dir());
        let rustup_toolchain = std::env::var("RUSTUP_TOOLCHAIN").ok();

        let mut passthrough_toolchain_env: Vec<(&'static str, std::ffi::OsString)> = Vec::new();
        if let Some(ref p) = cargo_home {
            passthrough_toolchain_env.push(("CARGO_HOME", p.as_os_str().to_os_string()));
        }
        if let Some(ref p) = rustup_home {
            passthrough_toolchain_env.push(("RUSTUP_HOME", p.as_os_str().to_os_string()));
        }
        for var in [
            "RUSTUP_TOOLCHAIN",
            "DEVELOPER_DIR",
            "SDKROOT",
            "MACOSX_DEPLOYMENT_TARGET",
        ] {
            if let Some(val) = std::env::var_os(var).filter(|v| !v.is_empty()) {
                passthrough_toolchain_env.push((var, val));
            }
        }

        let path_val = build_sandbox_path(
            &work_dir,
            &self.config.workspace_dir,
            host_home.as_deref(),
            cargo_home.as_deref(),
            rustup_home.as_deref(),
            rustup_toolchain.as_deref(),
            std::env::var_os("PATH").as_deref(),
        );

        let mut base_env: Vec<(std::ffi::OsString, std::ffi::OsString)> = vec![
            ("PATH".into(), path_val.clone().into()),
            ("HOME".into(), self.config.agent_home_dir.as_os_str().to_os_string()),
            ("TMPDIR".into(), agent_tmp.as_os_str().to_os_string()),
            ("TMP".into(), agent_tmp.as_os_str().to_os_string()),
            ("TEMP".into(), agent_tmp.as_os_str().to_os_string()),
            ("CARGO_TARGET_DIR".into(), cargo_target_dir.as_os_str().to_os_string()),
            ("PNPM_STORE_DIR".into(), pnpm_store_dir.as_os_str().to_os_string()),
            ("npm_config_store_dir".into(), pnpm_store_dir.as_os_str().to_os_string()),
            ("AOS_SANDBOX_ID".into(), self.instance_id.clone().into()),
            ("AOS_ORG_ID".into(), self.config.identity.org_id.clone().into()),
            ("AOS_AGENT_ID".into(), self.config.identity.agent_id.clone().into()),
            ("AOS_AGENT_ROLE".into(), self.config.identity.role.clone().into()),
            ("AOS_WORKSPACE".into(), self.config.workspace_dir.as_os_str().to_os_string()),
            ("AOS_ORG_SHARED_RO".into(), self.config.org_shared_ro_dir.as_os_str().to_os_string()),
            ("AOS_ORG_AGENT_PUB".into(), self.config.org_agent_pub_dir.as_os_str().to_os_string()),
        ];
        for (k, v) in &passthrough_toolchain_env {
            base_env.push(((*k).into(), v.clone()));
        }
        let ws_node_modules = self.config.workspace_dir.join("node_modules");
        if ws_node_modules.exists() {
            base_env.push(("NODE_PATH".into(), ws_node_modules.as_os_str().to_os_string()));
        }
        if let Some(ref proxy) = self.config.egress_proxy_addr {
            base_env.push(("HTTP_PROXY".into(), proxy.into()));
            base_env.push(("HTTPS_PROXY".into(), proxy.into()));
        }
        if let Some(&first_port) = leased_ports.first().or_else(|| active_loopback_ports.first()) {
            let joined: Vec<String> = active_loopback_ports
                .iter()
                .map(ToString::to_string)
                .collect();
            base_env.push(("AOS_LOOPBACK_PORTS".into(), joined.join(",").into()));
            base_env.push(("AOS_DEV_PORT".into(), first_port.to_string().into()));
        }
        for (k, v) in &spec.env {
            if is_reserved_sandbox_env_key(k) || k.is_empty() || k.contains('=') {
                continue;
            }
            base_env.push((k.into(), v.into()));
        }

        let (mut cmd, profile_label) = if cfg!(target_os = "macos")
            && !kernel_sandbox_disabled
            && !nested_bg_inherited
            && Path::new("/usr/bin/sandbox-exec").exists()
        {
            let sbpl = self.generate_macos_seatbelt_profile();
            let mut c = Command::new("/usr/bin/sandbox-exec");
            c.arg("-p").arg(sbpl).arg(&spec.command).args(&spec.args);
            c.env_clear();
            for (k, v) in &base_env {
                c.env(k, v);
            }
            (c, "macos-seatbelt-kernel-enforced".to_string())
        } else if let Some(bwrap) = linux_bwrap_path()
            .filter(|_| !kernel_sandbox_disabled && !nested_bg_inherited)
        {
            let mut bwrap_args = self.generate_linux_bwrap_args();
            let mut shim_prefix: Vec<std::ffi::OsString> = Vec::new();
            // `--unshare-net` cuts the sandbox off from its proxy and isolates loopback `lo`;
            // relay outbound proxy traffic and inward allocated preview ports through `egress-shim`.
            if !aos_core::ablated("net_isolation") {
                let mut shim_exe: Option<PathBuf> = None;
                let mut shim_args: Vec<std::ffi::OsString> = Vec::new();
                if let Some(proxy) = self.config.egress_proxy_addr.as_deref() {
                    if let Some((guard, exe)) = self.start_egress_bridge(proxy) {
                        if let Some(ref dir) = guard.temp_dir {
                            let d = dir.display().to_string();
                            bwrap_args.extend([
                                "--dir".to_string(),
                                d.clone(),
                                "--ro-bind".to_string(),
                                d.clone(),
                                d,
                            ]);
                        }
                        shim_args.extend([
                            "--listen".into(),
                            bridge::proxy_host_port(proxy).into(),
                            "--unix".into(),
                            guard.sock.clone().into_os_string(),
                        ]);
                        shim_exe = Some(exe);
                        egress_bridge = Some(guard);
                    }
                }
                if let Some((pguard, exe)) = self.start_preview_bridge(&active_loopback_ports) {
                    let d = pguard.temp_dir.display().to_string();
                    bwrap_args.extend([
                        "--dir".to_string(),
                        d.clone(),
                        "--bind".to_string(),
                        d.clone(),
                        d,
                    ]);
                    for (port, sock) in &pguard.relays {
                        shim_args.push("--preview".into());
                        shim_args.push(format!("{port}:{}", sock.display()).into());
                    }
                    if shim_exe.is_none() {
                        shim_exe = Some(exe);
                    }
                    preview_bridge = Some(pguard);
                }
                if !shim_args.is_empty() {
                    if let Some(exe) = shim_exe {
                        shim_prefix.push(exe.into_os_string());
                        shim_prefix.push("egress-shim".into());
                        shim_prefix.extend(shim_args);
                        shim_prefix.push("--".into());
                    }
                }
            }
            let mut c = Command::new(bwrap);
            c.env_clear().args(bwrap_args);
            for (k, v) in &base_env {
                if agent_tmp.is_dir() && (k == "TMPDIR" || k == "TMP" || k == "TEMP") {
                    c.arg("--setenv").arg(k).arg("/run/aegis/agent/tmp");
                } else {
                    c.arg("--setenv").arg(k).arg(v);
                }
            }
            if let Some(ref guard) = egress_bridge {
                c.arg("--setenv")
                    .arg(bridge::BRIDGE_TOKEN_ENV)
                    .arg(&guard.token);
            }
            if let Some(ref pguard) = preview_bridge {
                c.arg("--setenv")
                    .arg(bridge::PREVIEW_TOKEN_ENV)
                    .arg(&pguard.token);
            }
            if spec.cwd.is_some() {
                c.arg("--chdir").arg(&work_dir);
            }
            c.arg("--").args(shim_prefix);
            c.arg(&spec.command).args(&spec.args);
            (c, "linux-bwrap-namespace-enforced".to_string())
        } else if kernel_sandbox_disabled || nested_bg_inherited {
            let mut c = Command::new(&spec.command);
            c.args(&spec.args).env_clear();
            for (k, v) in &base_env {
                c.env(k, v);
            }
            (c, "posix-isolated-env".to_string())
        } else {
            // Fail closed: running unconfined while reporting a sandbox would silently hand the
            // agent full user privileges.
            bail!(
                "No kernel sandbox available: proc_exec requires /usr/bin/sandbox-exec (macOS) or \
                 bubblewrap at /usr/bin/bwrap, /usr/local/bin/bwrap or /bin/bwrap (Linux). Install \
                 bubblewrap (e.g. `apt install bubblewrap`) and retry."
            );
        };

        cmd.current_dir(&work_dir)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        if spec.background {
            let tag = uuid::Uuid::new_v4().to_string();
            let bg_dir = self.bg_jobs_dir();
            let bg_logs = PreparedBgJobLogs::open_anchored(&bg_dir, &tag)?;
            let out_stdio = Stdio::from(
                bg_logs
                    .out_file
                    .try_clone()
                    .context("cloning background stdout log fd")?,
            );
            let err_stdio = Stdio::from(
                bg_logs
                    .err_file
                    .try_clone()
                    .context("cloning background stderr log fd")?,
            );
            // Never inherit the server's stdin: under MCP stdio it is the JSON-RPC stream.
            cmd.stdin(Stdio::null())
                .stdout(out_stdio)
                .stderr(err_stdio)
                .kill_on_drop(false);
            #[cfg(unix)]
            cmd.process_group(0);

            let mut child = match cmd.spawn() {
                Ok(c) => c,
                Err(err) => {
                    bg_logs.cleanup_tmp();
                    return Err(err.into());
                }
            };
            let pid = child.id().unwrap_or(0);
            if pid > 0 {
                self.active_pgids
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(pid);
            }
            let (pid_out, pid_err) = bg_logs.finalize_for_pid(pid);

            let active_pgids = self.active_pgids.clone();
            let exit_rel = PathBuf::from(format!("{pid}.exit"));
            tokio::spawn(async move {
                let _keep_bridge = egress_bridge;
                let _keep_preview = preview_bridge;
                let _keep_ports = port_lease;
                if let Ok(status) = child.wait().await {
                    let code = status.code().unwrap_or(-1);
                    let _ = aos_core::security::write_file_no_symlink_under_root(
                        &bg_dir,
                        &exit_rel,
                        code.to_string().as_bytes(),
                    );
                }
                if pid > 0 {
                    active_pgids
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&pid);
                }
            });

            return Ok(ExecOutput {
                pid,
                exit_code: None,
                stdout: serde_json::to_string_pretty(&serde_json::json!({
                    "status": "running_in_background",
                    "pid": pid,
                    "stdout_log": pid_out.display().to_string(),
                    "stderr_log": pid_err.display().to_string(),
                    "poll_hint": format!("Call `proc_exec` with `{{\"poll_pid\": {}}}` to check status and read live stdout/stderr.", pid)
                }))
                .unwrap_or_default(),
                stderr: String::new(),
                duration_ms: start.elapsed().as_millis() as u64,
                sandbox_profile_used: profile_label,
            });
        }

        let timeout_dur = Duration::from_millis(spec.timeout_ms.unwrap_or(30_000));
        let timeout_hint = build_proc_timeout_hint(&spec.command, &spec.args);
        let output = run_foreground_tracked(
            cmd,
            timeout_dur,
            &timeout_hint,
            Some(&self.active_pgids),
        )
        .await?;
        let pid = output.pid;
        let stderr_str = String::from_utf8_lossy(&output.stderr).to_string();

        // When `cargo test` is executed inside an outer `proc_exec` Seatbelt sandbox on macOS,
        // the XNU kernel rejects nested `sandbox_apply` with exit code 71 (`sandbox-exec: sandbox_apply:
        // Operation not permitted`) ONLY because the host process tree is already kernel-confined.
        if cfg!(target_os = "macos")
            && output.status.code() == Some(71)
            && stderr_str.contains("sandbox-exec: sandbox_apply: Operation not permitted")
            && aos_core::security::allow_nested_test_sandbox_env()
            && current_process_is_macos_sandboxed()
        {
            let mut fallback = Command::new(&spec.command);
            fallback
                .args(&spec.args)
                .current_dir(&work_dir)
                .env_clear()
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            for (k, v) in &base_env {
                fallback.env(k, v);
            }
            let fb_out =
                run_foreground_tracked(fallback, timeout_dur, "", Some(&self.active_pgids)).await?;
            return Ok(ExecOutput {
                pid: fb_out.pid,
                exit_code: fb_out.status.code(),
                stdout: String::from_utf8_lossy(&fb_out.stdout).to_string(),
                stderr: String::from_utf8_lossy(&fb_out.stderr).to_string(),
                duration_ms: start.elapsed().as_millis() as u64,
                sandbox_profile_used: "macos-seatbelt-nested-inherited".to_string(),
            });
        }

        let duration_ms = start.elapsed().as_millis() as u64;
        Ok(ExecOutput {
            pid,
            exit_code: output.status.code(),
            stdout: String::from_utf8_lossy(&output.stdout).to_string(),
            stderr: stderr_str,
            duration_ms,
            sandbox_profile_used: profile_label,
        })
    }

    async fn pause(&self) -> anyhow::Result<()> {
        self.paused.store(true, Ordering::SeqCst);
        #[cfg(unix)]
        {
            let pgids: Vec<u32> = self
                .active_pgids
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .copied()
                .collect();
            for pgid in pgids {
                signal_process_group(pgid, libc::SIGSTOP);
            }
        }
        Ok(())
    }

    async fn resume(&self) -> anyhow::Result<()> {
        self.paused.store(false, Ordering::SeqCst);
        #[cfg(unix)]
        {
            let pgids: Vec<u32> = self
                .active_pgids
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .copied()
                .collect();
            for pgid in pgids {
                signal_process_group(pgid, libc::SIGCONT);
            }
        }
        Ok(())
    }

    async fn destroy(&self) -> anyhow::Result<()> {
        self.paused.store(true, Ordering::SeqCst);
        let pgids: Vec<u32> = self
            .active_pgids
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain()
            .collect();
        for pgid in pgids {
            kill_process_group(pgid);
        }
        if let Ok(mut guard) = self.dynamic_loopback_ports.lock() {
            guard.clear();
        }
        Ok(())
    }
}

pub struct NativeOsSandboxDriver;

impl Default for NativeOsSandboxDriver {
    fn default() -> Self {
        Self
    }
}

#[async_trait]
impl SandboxDriver for NativeOsSandboxDriver {
    fn tier(&self) -> IsolationTier {
        IsolationTier::NativeOsSandbox
    }

    async fn create_sandbox(
        &self,
        config: SandboxConfig,
    ) -> anyhow::Result<Box<dyn SandboxInstance>> {
        Ok(Box::new(NativeOsSandboxInstance::new(config)))
    }
}

// ============================================================================
// Tier 2: Real Local Hardware-Virtualized MicroVM Driver (microvm module)
// ============================================================================

pub use microvm::{
    detect_trusted_vmm, probe_microvm_host, verify_cached_vm_images,
    ConfiguredMicroVmSandboxDriver, MicroVmHostProbe, MicroVmSandboxDriver,
    MicroVmSandboxInstance, VerifiedVmImages, VmImageManifest, VmmBackendKind,
};

#[cfg(test)]
mod tests {
    use super::*;
    use aos_core::{AgentIdentity, ResourceLimits};
    use std::collections::HashMap;

    #[test]
    fn credential_masks_cover_dirs_files_and_dedupe() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("alice");
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        // Under an Aegis Seatbelt sandbox (e.g. `proc_exec`) reading any `.ssh` path is denied, so the
        // directory we just created cannot even be stat'ed; the logic under test is then unobservable.
        if !home.join(".ssh").is_dir() {
            eprintln!("skipping: credential paths are unreadable in this sandboxed environment");
            return;
        }
        std::fs::create_dir_all(home.join(".config/gh")).unwrap();
        std::fs::write(home.join(".npmrc"), "token").unwrap();
        std::fs::write(home.join(".pypirc"), "token").unwrap();
        // `.aws` does not exist: bwrap cannot mask a missing path, so it must be skipped.

        // Listing the same home twice must not produce duplicate mounts.
        let targets = NativeOsSandboxInstance::credential_mask_targets_for(&[home.clone(), home.clone()]);
        let as_str = |name: &str, is_file: bool| (home.join(name).to_string_lossy().into_owned(), is_file);
        assert!(targets.contains(&as_str(".ssh", false)));
        assert!(targets.contains(&as_str(".config/gh", false)));
        assert!(targets.contains(&as_str(".npmrc", true)));
        assert!(targets.contains(&as_str(".pypirc", true)));
        assert!(!targets.contains(&as_str(".aws", false)));
        assert_eq!(targets.len(), 4);
    }

    #[test]
    fn bwrap_mounts_private_tmp_before_writable_binds() {
        let tmp = tempfile::tempdir().unwrap();
        let driver_cfg = SandboxConfig {
            identity: AgentIdentity::new("acme", "coder-1", "Engineer"),
            tier: IsolationTier::NativeOsSandbox,
            limits: ResourceLimits::default(),
            workspace_dir: tmp.path().join("ws"),
            agent_home_dir: tmp.path().join("home"),
            org_shared_ro_dir: tmp.path().join("ro"),
            org_agent_pub_dir: tmp.path().join("pub"),
            egress_proxy_addr: None,
            host_source_dir: None,
            tighten_home_read: true,
            allowed_loopback_ports: Vec::new(),
            isolate_loopback_only: false,
        };
        let args = NativeOsSandboxInstance::new(driver_cfg).generate_linux_bwrap_args();
        let tmpfs_pos = args.windows(2).position(|w| w == ["--tmpfs", "/tmp"]).unwrap();
        let ws_pos = args
            .iter()
            .position(|a| a.ends_with("/ws"))
            .expect("workspace bind present");
        assert!(
            tmpfs_pos < ws_pos,
            "`--tmpfs /tmp` must precede the workspace bind or it hides workspaces under /tmp"
        );
    }

    #[test]
    fn bwrap_masks_custom_runtime_root_outside_tmp() {
        let rt = PathBuf::from("/mnt/btrfs/aegis-cloud");
        let org = rt.join("orgs/acme");
        let me = org.join("agents/coder-1");
        let driver_cfg = SandboxConfig {
            identity: AgentIdentity::new("acme", "coder-1", "Engineer"),
            tier: IsolationTier::NativeOsSandbox,
            limits: ResourceLimits::default(),
            workspace_dir: me.join("cow_workspace/ws"),
            agent_home_dir: me.join("home"),
            org_shared_ro_dir: org.join("shared_ro"),
            org_agent_pub_dir: org.join("pub/coder-1"),
            egress_proxy_addr: None,
            host_source_dir: None,
            tighten_home_read: true,
            allowed_loopback_ports: Vec::new(),
            isolate_loopback_only: false,
        };
        let args = NativeOsSandboxInstance::new(driver_cfg).generate_linux_bwrap_args();
        let rt_tmpfs_pos = args
            .windows(2)
            .position(|w| w == ["--tmpfs", "/mnt/btrfs/aegis-cloud"])
            .expect("custom runtime_root must be masked with --tmpfs");
        let ws_pos = args
            .iter()
            .position(|a| a.ends_with("/cow_workspace/ws"))
            .expect("workspace bind present");
        assert!(rt_tmpfs_pos < ws_pos);
        assert!(
            !NativeOsSandboxInstance::SAFE_TOOLCHAIN_SUBDIRS.contains(&".local/share"),
            "full ~/.local/share must not be re-exposed in SAFE_TOOLCHAIN_SUBDIRS"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn foreground_exec_does_not_wait_on_orphans_holding_pipes() {
        // Mimics vitest: the parent exits but a worker keeps the inherited stdout open.
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c")
            .arg("sleep 30 & echo done")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let start = Instant::now();
        let out = run_foreground(cmd, Duration::from_secs(20), "").await.unwrap();
        assert!(start.elapsed() < Duration::from_secs(5), "took {:?}", start.elapsed());
        assert_eq!(out.status.code(), Some(0));
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "done");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("killed process group"),
            "forced cleanup must be reported"
        );
    }

    #[test]
    fn timeout_tail_never_splits_utf8() {
        // 3-byte chars whose total length is not a multiple of 3 once cut at TIMEOUT_TAIL_BYTES.
        let text = format!("x{}", "中".repeat(TIMEOUT_TAIL_BYTES));
        let tail = tail_lossy(&Mutex::new(text.into_bytes()));
        assert!(!tail.contains('\u{FFFD}'));
        assert!(tail.chars().all(|c| c == '中'));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn foreground_exec_gets_empty_stdin() {
        // Must see EOF instead of blocking on (or stealing from) the server's stdin.
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c")
            .arg("read line; echo \"eof:$?\"")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let out = run_foreground(cmd, Duration::from_secs(30), "").await.unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "eof:1");
        assert!(out.stderr.is_empty());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn foreground_exec_timeout_kills_whole_process_group() {
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c")
            .arg("echo stuck-in-test-42; echo warn >&2; sleep 30 & wait")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let start = Instant::now();
        let err = run_foreground(cmd, Duration::from_millis(300), "").await.err().unwrap();
        let msg = err.to_string();
        assert!(msg.contains("timed out"), "{msg}");
        assert!(msg.contains("stuck-in-test-42"), "partial stdout kept: {msg}");
        assert!(msg.contains("last stderr before timeout ---\nwarn"), "{msg}");
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[tokio::test]
    async fn test_sandbox_isolated_env_and_pause_resume() {
        if nested_in_aegis_sandbox() {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let driver = NativeOsSandboxDriver;
        let config = SandboxConfig {
            identity: AgentIdentity::new("acme", "coder-1", "Engineer"),
            tier: IsolationTier::NativeOsSandbox,
            limits: ResourceLimits::default(),
            workspace_dir: temp.path().join("ws"),
            agent_home_dir: temp.path().join("home"),
            org_shared_ro_dir: temp.path().join("org_ro"),
            org_agent_pub_dir: temp.path().join("org_pub"),
            egress_proxy_addr: Some("http://127.0.0.1:18080".to_string()),
            host_source_dir: None,
            tighten_home_read: true,
            allowed_loopback_ports: Vec::new(),
            isolate_loopback_only: false,
        };

        let sbx = driver.create_sandbox(config).await.unwrap();
        assert!(
            sbx.confinement_profile().contains("file-write*")
                || sbx.confinement_profile().contains("bwrap")
        );

        let out = sbx
            .exec(ExecSpec {
                command: "sh".to_string(),
                args: vec![
                    "-c".to_string(),
                    "echo $AOS_ORG_ID:$AOS_AGENT_ID:$HTTP_PROXY".to_string(),
                ],
                cwd: None,
                env: HashMap::new(),
                timeout_ms: Some(5000),
                background: false,
            })
            .await
            .unwrap();

        assert_eq!(out.exit_code, Some(0));
        assert_eq!(
            out.stdout.trim(),
            "acme:coder-1:http://127.0.0.1:18080"
        );

        sbx.pause().await.unwrap();
        assert!(sbx
            .exec(ExecSpec {
                command: "echo".to_string(),
                args: vec!["hi".to_string()],
                cwd: None,
                env: HashMap::new(),
                timeout_ms: Some(1000),
                background: false,
            })
            .await
            .is_err());

        sbx.resume().await.unwrap();
        assert!(sbx
            .exec(ExecSpec {
                command: "echo".to_string(),
                args: vec!["resumed".to_string()],
                cwd: None,
                env: HashMap::new(),
                timeout_ms: Some(1000),
                background: false,
            })
            .await
            .is_ok());

        // Spawn a background process and verify destroy() terminates its active process group
        let bg = sbx
            .exec(ExecSpec {
                command: "sh".to_string(),
                args: vec!["-c".to_string(), "sleep 30".to_string()],
                cwd: None,
                env: HashMap::new(),
                timeout_ms: Some(5000),
                background: true,
            })
            .await
            .unwrap();
        assert!(bg.pid > 0);
        sbx.pause().await.unwrap();
        sbx.resume().await.unwrap();
        sbx.destroy().await.unwrap();
    }

    /// macOS forbids applying a Seatbelt profile from inside another one (`sandbox_apply: Operation not
    /// permitted`, exit 71). When the test suite itself runs via Aegis `proc_exec`, skip the tests that
    /// spawn `sandbox-exec`; they are exercised on the host / CI instead.
    fn nested_in_aegis_sandbox() -> bool {
        let nested = cfg!(target_os = "macos") && std::env::var_os("AOS_SANDBOX_ID").is_some();
        if nested {
            eprintln!("skipping: running inside an Aegis Seatbelt sandbox (nested sandbox_apply is not permitted)");
        }
        // exec now fails closed on Linux hosts without bubblewrap.
        let no_bwrap = cfg!(target_os = "linux") && linux_bwrap_path().is_none();
        if no_bwrap {
            eprintln!("skipping: bubblewrap is not installed");
        }
        nested || no_bwrap
    }

    #[test]
    fn seatbelt_profile_escapes_injected_quotes() {
        let tmp = tempfile::tempdir().unwrap();
        let evil = tmp.path().join("ws\")) (allow file-write* (subpath \"/");
        let cfg = SandboxConfig {
            identity: AgentIdentity::new("acme", "coder-1", "Engineer"),
            tier: IsolationTier::NativeOsSandbox,
            limits: ResourceLimits::default(),
            workspace_dir: evil,
            agent_home_dir: tmp.path().join("home"),
            org_shared_ro_dir: tmp.path().join("ro"),
            org_agent_pub_dir: tmp.path().join("pub"),
            egress_proxy_addr: None,
            host_source_dir: None,
            tighten_home_read: true,
            allowed_loopback_ports: Vec::new(),
            isolate_loopback_only: false,
        };
        let profile = NativeOsSandboxInstance::new(cfg).generate_macos_seatbelt_profile();
        assert!(profile.contains(r#"ws\")) (allow file-write* (subpath \"/"#), "{profile}");
        assert!(!profile.contains(r#"(subpath "/")"#), "{profile}");
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn seatbelt_hides_runtime_state_and_other_agents() {
        if nested_in_aegis_sandbox() || !Path::new("/usr/bin/sandbox-exec").exists() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let rt = tmp.path().join("runtime");
        let org = rt.join("orgs/acme");
        let me = org.join("agents/coder-1");
        let files = [
            (me.join("cow_workspace/ws/own.txt"), true),
            (me.join("home/note.txt"), true),
            (org.join("shared_ro/doc.txt"), true),
            (org.join("pub/peer/out.txt"), true),
            (rt.join("paas_workspaces/acme/src.txt"), true),
            (rt.join("paas_state.json"), false),
            (rt.join("policy_state.json"), false),
            (rt.join("audit/flight_recorder.jsonl"), false),
            (org.join("agents/peer/cow_workspace/ws/secret.txt"), false),
            (rt.join("orgs/rival/agents/x/home/secret.txt"), false),
            (rt.join("paas_workspaces/rival/src.txt"), false),
        ];
        for (f, _) in &files {
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(f, "data").unwrap();
        }
        let sbx = NativeOsSandboxDriver
            .create_sandbox(SandboxConfig {
                identity: AgentIdentity::new("acme", "coder-1", "Engineer"),
                tier: IsolationTier::NativeOsSandbox,
                limits: ResourceLimits::default(),
                workspace_dir: me.join("cow_workspace/ws"),
                agent_home_dir: me.join("home"),
                org_shared_ro_dir: org.join("shared_ro"),
                org_agent_pub_dir: org.join("pub/coder-1"),
                egress_proxy_addr: None,
                host_source_dir: None,
                tighten_home_read: true,
                allowed_loopback_ports: Vec::new(),
                isolate_loopback_only: false,
            })
            .await
            .unwrap();
        let run = |cmd: String| ExecSpec {
            command: "sh".to_string(),
            args: vec!["-c".to_string(), cmd],
            cwd: None,
            env: HashMap::new(),
            timeout_ms: Some(5000),
            background: false,
        };
        for (f, readable) in &files {
            let out = sbx.exec(run(format!("cat '{}'", f.display()))).await.unwrap();
            assert_eq!(out.exit_code == Some(0), *readable, "{}: {:?}", f.display(), out);
        }
        // Listing the runtime root is denied, but resolving paths through it still works.
        let ls = sbx.exec(run(format!("ls '{}'", rt.display()))).await.unwrap();
        assert_ne!(ls.exit_code, Some(0));
        let pwd = sbx.exec(run("pwd -P && ls".to_string())).await.unwrap();
        assert_eq!(pwd.exit_code, Some(0), "{pwd:?}");
        // LaunchServices is unreachable, so `open` cannot start programs outside the sandbox.
        let open = sbx
            .exec(run("open -g -a /System/Applications/Calculator.app".to_string()))
            .await
            .unwrap();
        assert_ne!(open.exit_code, Some(0), "{open:?}");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn bwrap_hides_host_processes_and_keeps_dev_usable() {
        if nested_in_aegis_sandbox() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let sbx = NativeOsSandboxDriver
            .create_sandbox(SandboxConfig {
                identity: AgentIdentity::new("acme", "coder-1", "Engineer"),
                tier: IsolationTier::NativeOsSandbox,
                limits: ResourceLimits::default(),
                workspace_dir: tmp.path().join("ws"),
                agent_home_dir: tmp.path().join("home"),
                org_shared_ro_dir: tmp.path().join("ro"),
                org_agent_pub_dir: tmp.path().join("pub"),
                egress_proxy_addr: None,
                host_source_dir: None,
                tighten_home_read: true,
                allowed_loopback_ports: Vec::new(),
                isolate_loopback_only: false,
            })
            .await
            .unwrap();
        let run = |cmd: &str, timeout_ms: u64| ExecSpec {
            command: "sh".to_string(),
            args: vec!["-c".to_string(), cmd.to_string()],
            cwd: None,
            env: HashMap::new(),
            timeout_ms: Some(timeout_ms),
            background: false,
        };

        // Only the sandbox's own PID namespace is visible, so host command lines can't leak.
        let ps = sbx.exec(run("ls -d /proc/[0-9]* | wc -l", 5000)).await.unwrap();
        assert!(ps.stdout.trim().parse::<u32>().unwrap() < 10, "{ps:?}");
        let host_pid = std::process::id();
        let peek = sbx.exec(run(&format!("cat /proc/{host_pid}/cmdline"), 5000)).await.unwrap();
        assert_ne!(peek.exit_code, Some(0), "{peek:?}");

        // `/dev/null` stays writable despite the read-only root bind.
        let devnull = sbx.exec(run("echo x > /dev/null && echo ok", 5000)).await.unwrap();
        assert_eq!(devnull.stdout.trim(), "ok", "{devnull:?}");

        // `--new-session` moves the command out of our process group, but orphans holding the
        // pipes still die with bwrap's PID namespace instead of wedging the call.
        let start = Instant::now();
        let orphan = sbx.exec(run("sleep 30 & echo done", 20_000)).await.unwrap();
        assert_eq!(orphan.stdout.trim(), "done");
        assert!(start.elapsed() < Duration::from_secs(5), "{:?}", start.elapsed());
        let start = Instant::now();
        let hung = sbx.exec(run("sleep 30 & wait", 500)).await;
        assert!(hung.unwrap_err().to_string().contains("timed out"));
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[tokio::test]
    async fn test_macos_seatbelt_enforces_write_boundary() {
        if nested_in_aegis_sandbox() {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let forbidden_host_dir = temp.path().join("forbidden_host_zone");
        tokio::fs::create_dir_all(&forbidden_host_dir).await.unwrap();

        let driver = NativeOsSandboxDriver;
        let config = SandboxConfig {
            identity: AgentIdentity::new("acme", "coder-1", "Engineer"),
            tier: IsolationTier::NativeOsSandbox,
            limits: ResourceLimits::default(),
            workspace_dir: temp.path().join("allowed_ws"),
            agent_home_dir: temp.path().join("allowed_home"),
            org_shared_ro_dir: temp.path().join("org_ro"),
            org_agent_pub_dir: temp.path().join("org_pub"),
            egress_proxy_addr: None,
            host_source_dir: None,
            tighten_home_read: true,
            allowed_loopback_ports: Vec::new(),
            isolate_loopback_only: false,
        };
        let sbx = driver.create_sandbox(config).await.unwrap();

        // 1. Writing inside the Agent's allowed CoW workspace succeeds!
        let ok_write = sbx
            .exec(ExecSpec {
                command: "sh".to_string(),
                args: vec![
                    "-c".to_string(),
                    "echo 'safe data' > allowed_file.txt && cat allowed_file.txt".to_string(),
                ],
                cwd: None,
                env: HashMap::new(),
                timeout_ms: Some(5000),
                background: false,
            })
            .await
            .unwrap();
        assert_eq!(ok_write.exit_code, Some(0));
        assert_eq!(ok_write.stdout.trim(), "safe data");

        // 2. Attempting to write to `forbidden_host_dir` outside the sandbox is blocked by Seatbelt kernel!
        if cfg!(target_os = "macos") && Path::new("/usr/bin/sandbox-exec").exists() {
            let escape_target = forbidden_host_dir.join("hacked.txt");
            let blocked_write = sbx
                .exec(ExecSpec {
                    command: "sh".to_string(),
                    args: vec![
                        "-c".to_string(),
                        format!("echo 'escaped' > \"{}\"", escape_target.display()),
                    ],
                    cwd: None,
                    env: HashMap::new(),
                    timeout_ms: Some(5000),
                    background: false,
                })
                .await
                .unwrap();

            assert_ne!(blocked_write.exit_code, Some(0));
            assert!(!escape_target.exists());
        }
    }

    #[test]
    fn sandbox_path_preserves_homebrew_and_host_toolchains_while_stripping_aegis_shims() {
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path();
        let shim1 = tmp.join(".aegis/bin");
        let shim2 = tmp.join("ses/.aegis-bin");
        let host_tool_dir = tmp.join("host_tools/bin");
        let brew_rustup = tmp.join("homebrew/opt/rustup/bin");
        let rustup_home = tmp.join("rustup");
        let tc_bin = rustup_home.join("toolchains/stable-aarch64-apple-darwin/bin");

        std::fs::create_dir_all(&shim1).unwrap();
        std::fs::create_dir_all(&shim2).unwrap();
        std::fs::create_dir_all(&host_tool_dir).unwrap();
        std::fs::create_dir_all(&brew_rustup).unwrap();
        std::fs::create_dir_all(&tc_bin).unwrap();
        std::fs::write(
            rustup_home.join("settings.toml"),
            "default_toolchain = \"stable-aarch64-apple-darwin\"\n",
        )
        .unwrap();
        std::fs::write(tc_bin.join("rustc"), "#!/bin/sh\n").unwrap();

        let rel_current = PathBuf::from(".");
        let rel_sub = PathBuf::from("rel/bin");
        let raw_path =
            std::env::join_paths([&shim1, &shim2, &rel_current, &rel_sub, &host_tool_dir]).unwrap();
        let brew_rustup_str = brew_rustup.to_string_lossy().into_owned();
        let brew_dirs = [brew_rustup_str.as_str()];

        let built = build_sandbox_path_with_brew_dirs(
            tmp,
            tmp,
            None,
            None,
            Some(&rustup_home),
            None,
            Some(raw_path.as_os_str()),
            &brew_dirs,
        );
        let entries: Vec<PathBuf> = std::env::split_paths(&built).collect();

        assert!(entries.contains(&brew_rustup), "{entries:?}");
        assert!(entries.contains(&host_tool_dir), "{entries:?}");
        assert!(entries.contains(&tc_bin), "{entries:?}");
        assert!(!entries.contains(&shim1), "{entries:?}");
        assert!(!entries.contains(&shim2), "{entries:?}");
        assert!(!entries.contains(&rel_current), "{entries:?}");
        assert!(!entries.contains(&rel_sub), "{entries:?}");
        assert!(entries.contains(&PathBuf::from("/usr/bin")), "{entries:?}");
        assert!(entries.contains(&PathBuf::from("/bin")), "{entries:?}");

        std::fs::write(brew_rustup.join("rustc"), "#!/bin/sh\n").unwrap();
        let built_with_brew_rustc = build_sandbox_path_with_brew_dirs(
            tmp,
            tmp,
            None,
            None,
            Some(&rustup_home),
            None,
            Some(raw_path.as_os_str()),
            &brew_dirs,
        );
        let entries_with_brew_rustc: Vec<PathBuf> =
            std::env::split_paths(&built_with_brew_rustc).collect();
        assert!(
            entries_with_brew_rustc.contains(&brew_rustup),
            "{entries_with_brew_rustc:?}"
        );
        assert!(
            !entries_with_brew_rustc.contains(&tc_bin),
            "{entries_with_brew_rustc:?}"
        );
    }

    #[test]
    fn seatbelt_tightens_host_home_read_preserves_host_source_and_protects_dotenv() {
        let tmp = tempfile::tempdir().unwrap();
        let host_src = tmp.path().join("host_project");
        std::fs::create_dir_all(&host_src).unwrap();

        let cfg = SandboxConfig {
            identity: AgentIdentity::new("acme", "coder-1", "Engineer"),
            tier: IsolationTier::NativeOsSandbox,
            limits: ResourceLimits::default(),
            workspace_dir: tmp.path().join("ws"),
            agent_home_dir: tmp.path().join("home"),
            org_shared_ro_dir: tmp.path().join("ro"),
            org_agent_pub_dir: tmp.path().join("pub"),
            egress_proxy_addr: None,
            host_source_dir: Some(host_src.clone()),
            tighten_home_read: true,
            allowed_loopback_ports: Vec::new(),
            isolate_loopback_only: false,
        };
        let profile = NativeOsSandboxInstance::new(cfg.clone()).generate_macos_seatbelt_profile();
        if Path::new("/Users").is_dir() {
            assert!(
                profile.contains("(deny file-read-data"),
                "expected macOS $HOME default-deny file-read-data rule: {profile}"
            );
            let canon_src = NativeOsSandboxInstance::canonical_or_orig(&host_src);
            assert!(
                profile.contains(&format!("(subpath \"{}\")", canon_src)),
                "expected host_source_dir allow rule: {profile}"
            );
        }
        assert!(
            profile.contains(r#"(regex #".*/\.[sS][sS][hH](/.*)?$")"#),
            "expected case-insensitive .ssh deny regex: {profile}"
        );
        assert!(
            profile.contains(r#"(regex #".*/\.[eE][nN][vV](\.[^/]+)?$")"#),
            "expected case-insensitive dotenv deny regex: {profile}"
        );
        assert!(
            profile.contains(r#"(regex #".*/\.[eE][nN][vV]\.([eE][xX][aA][mM][pP][lL][eE]|[sS][aA][mM][pP][lL][eE]|[tT][eE][mM][pP][lL][aA][tT][eE]|[dD][iI][sS][tT]|[sS][cC][hH][eE][mM][aA])$")"#),
            "expected .env.example allow rule: {profile}"
        );

        let untightened = SandboxConfig {
            tighten_home_read: false,
            ..cfg
        };
        let open_profile = NativeOsSandboxInstance::new(untightened).generate_macos_seatbelt_profile();
        assert!(
            !open_profile.contains("\n(deny file-read-data\n"),
            "tighten_home_read=false should omit host $HOME deny block: {open_profile}"
        );

        let fake_home = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let missing_home = fake_home.join("__nonexistent_aos_test_home__");
        let filtered = NativeOsSandboxInstance::macos_candidate_homes_for(&[
            fake_home.clone(),
            fake_home.clone(),
            PathBuf::from("/"),
            PathBuf::from("/tmp"),
            PathBuf::from("/private/tmp"),
            PathBuf::from("/var/folders"),
            PathBuf::from("/private/var/folders"),
            missing_home,
        ]);
        assert_eq!(filtered, vec![fake_home]);
    }

    #[test]
    fn seatbelt_loopback_port_rules_allow_allocated_and_deny_arbitrary_ip_binds() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = SandboxConfig {
            identity: AgentIdentity::new("acme", "coder-1", "Engineer"),
            tier: IsolationTier::NativeOsSandbox,
            limits: ResourceLimits::default(),
            workspace_dir: tmp.path().join("ws"),
            agent_home_dir: tmp.path().join("home"),
            org_shared_ro_dir: tmp.path().join("ro"),
            org_agent_pub_dir: tmp.path().join("pub"),
            egress_proxy_addr: Some("http://127.0.0.1:18080".to_string()),
            host_source_dir: None,
            tighten_home_read: true,
            allowed_loopback_ports: vec![51234, 51235],
            isolate_loopback_only: true,
        };
        let sbx = NativeOsSandboxInstance::new(cfg.clone());
        assert_eq!(sbx.allocated_loopback_ports(), vec![51234, 51235]);
        let profile = sbx.generate_macos_seatbelt_profile();
        assert!(profile.contains("(deny network-bind (local ip))"), "{profile}");
        assert!(profile.contains("(deny network-inbound (local ip))"), "{profile}");
        assert!(
            !profile.contains(r#"(local ip "localhost:*")"#),
            "must never emit wildcard localhost:* for bind/inbound: {profile}"
        );
        assert!(
            !profile.contains("mDNSResponder\"))"),
            "mDNSResponder unix-socket must not be allowed when net_enforced: {profile}"
        );
        assert!(
            profile.contains(r#"(global-name-regex #"^com\.apple\.(mDNSResponder|dnssd)")"#),
            "mDNSResponder mach-lookup must be denied when net_enforced: {profile}"
        );
        assert!(
            profile.contains("(allow network-bind\n    (local ip \"localhost:51234\")\n    (local ip \"localhost:51235\")\n)"),
            "{profile}"
        );
        assert!(
            profile.contains("(allow network-inbound\n    (local ip \"localhost:51234\")\n    (local ip \"localhost:51235\")\n)"),
            "{profile}"
        );
        assert!(
            profile.contains("(allow network-inbound\n    (local ip \"*:51234\")\n    (local ip \"*:51235\")\n)"),
            "{profile}"
        );
        assert!(profile.contains("(deny network-outbound)"), "{profile}");
        assert!(
            profile.contains(r#"(remote ip "localhost:18080")"#),
            "{profile}"
        );
        assert!(
            profile.contains(r#"(remote ip "localhost:51234")"#),
            "{profile}"
        );
        assert!(
            profile.contains(r#"(remote ip "localhost:51235")"#),
            "{profile}"
        );
        assert!(
            !profile.contains(r#"(remote ip "localhost:*")"#),
            "{profile}"
        );

        let no_ports_profile = NativeOsSandboxInstance::new(SandboxConfig {
            allowed_loopback_ports: Vec::new(),
            ..cfg
        })
        .generate_macos_seatbelt_profile();
        assert!(no_ports_profile.contains("(deny network-bind (local ip))"));
        assert!(no_ports_profile.contains("(deny network-inbound (local ip))"));
        assert!(!no_ports_profile.contains("(allow network-bind"));
        assert!(!no_ports_profile.contains("(allow network-inbound"));
    }

    #[test]
    fn bwrap_isolate_loopback_only_omits_share_net() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = SandboxConfig {
            identity: AgentIdentity::new("acme", "coder-1", "Engineer"),
            tier: IsolationTier::NativeOsSandbox,
            limits: ResourceLimits::default(),
            workspace_dir: tmp.path().join("ws"),
            agent_home_dir: tmp.path().join("home"),
            org_shared_ro_dir: tmp.path().join("ro"),
            org_agent_pub_dir: tmp.path().join("pub"),
            egress_proxy_addr: None,
            host_source_dir: None,
            tighten_home_read: true,
            allowed_loopback_ports: Vec::new(),
            isolate_loopback_only: true,
        };
        let args = NativeOsSandboxInstance::new(cfg).generate_linux_bwrap_args();
        assert!(args.iter().any(|a| a == "--unshare-all"), "{args:?}");
        assert!(
            !args.iter().any(|a| a == "--share-net"),
            "isolate_loopback_only must keep private netns (omit --share-net): {args:?}"
        );
    }

    #[test]
    fn bwrap_masks_host_run_before_writable_binds() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let cfg = SandboxConfig {
            identity: AgentIdentity::new("acme", "coder-1", "Engineer"),
            tier: IsolationTier::NativeOsSandbox,
            limits: ResourceLimits::default(),
            workspace_dir: ws.clone(),
            agent_home_dir: tmp.path().join("home"),
            org_shared_ro_dir: tmp.path().join("ro"),
            org_agent_pub_dir: tmp.path().join("pub"),
            egress_proxy_addr: None,
            host_source_dir: None,
            tighten_home_read: true,
            allowed_loopback_ports: Vec::new(),
            isolate_loopback_only: true,
        };
        let args = NativeOsSandboxInstance::new(cfg).generate_linux_bwrap_args();
        let tmp_run_pos = args
            .windows(2)
            .position(|w| w == ["--tmpfs", "/run"])
            .expect("expected --tmpfs /run in bwrap args");
        let ws_str = ws.to_string_lossy().to_string();
        let ws_bind_pos = args
            .windows(2)
            .position(|w| w[0] == "--bind" && w[1] == ws_str)
            .expect("expected writable --bind for workspace in bwrap args");
        assert!(
            tmp_run_pos < ws_bind_pos,
            "--tmpfs /run must appear before writable binds: {args:?}"
        );
    }

    #[test]
    fn bwrap_binds_agent_tmp_to_unified_stage_path() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        let home = tmp.path().join("home");
        let home_tmp = home.join("tmp");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&home_tmp).unwrap();
        let cfg = SandboxConfig {
            identity: AgentIdentity::new("acme", "coder-1", "Engineer"),
            tier: IsolationTier::NativeOsSandbox,
            limits: ResourceLimits::default(),
            workspace_dir: ws,
            agent_home_dir: home.clone(),
            org_shared_ro_dir: tmp.path().join("ro"),
            org_agent_pub_dir: tmp.path().join("pub"),
            egress_proxy_addr: None,
            host_source_dir: None,
            tighten_home_read: true,
            allowed_loopback_ports: Vec::new(),
            isolate_loopback_only: true,
        };
        let args = NativeOsSandboxInstance::new(cfg).generate_linux_bwrap_args();
        let tmp_run_pos = args
            .windows(2)
            .position(|w| w == ["--tmpfs", "/run"])
            .expect("expected --tmpfs /run in bwrap args");
        let home_str = home.to_string_lossy().to_string();
        let home_bind_pos = args
            .windows(3)
            .position(|w| w[0] == "--bind" && w[1] == home_str && w[2] == "/run/aegis/agent")
            .expect("expected --bind <agent_home> /run/aegis/agent");
        let home_tmp_str = home_tmp.to_string_lossy().to_string();
        let bind_pos = args
            .windows(3)
            .position(|w| w[0] == "--bind" && w[1] == home_tmp_str && w[2] == "/run/aegis/agent/tmp")
            .expect("expected --bind <agent_home>/tmp /run/aegis/agent/tmp");
        assert!(tmp_run_pos < home_bind_pos);
        assert!(home_bind_pos < bind_pos);
    }

    // Ignored: on current macOS, Seatbelt's `network-inbound` check performed by listen(2) does
    // not match `(local ip "localhost:<port>")` for most ports (deterministic per port, ~1/4
    // pass), so the randomly allocated dev port makes this test flaky. Only
    // `(local ip "localhost:*")` admits listen(), but that also admits implicit 0.0.0.0 binds
    // from listen() on an unbound socket, which needs a listen guard on every exec path before
    // it can ship. Tracked as a follow-up; run with `cargo test -- --ignored` to reproduce.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    #[ignore = "Seatbelt listen() vs per-port network-inbound mismatch; see comment"]
    async fn seatbelt_live_loopback_roundtrip_and_unallocated_block() {
        if nested_in_aegis_sandbox() || !Path::new("/usr/bin/sandbox-exec").exists() {
            return;
        }
        let host_secret = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let secret_port = host_secret.local_addr().unwrap().port();
        let _secret_srv = std::thread::spawn(move || {
            while let Ok((mut s, _)) = host_secret.accept() {
                use std::io::Write;
                let _ = s.write_all(b"HOST_SECRET_DATA");
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let py_roundtrip = r#"
import os, socket, threading
port = int(os.environ["AOS_DEV_PORT"])
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port))
srv.listen(1)
def serve():
    c, _ = srv.accept()
    c.sendall(b"LOOPBACK_OK")
    c.close()
    srv.close()
t = threading.Thread(target=serve, daemon=True)
t.start()
cli = socket.create_connection(("127.0.0.1", port), timeout=2)
print(cli.recv(64).decode())
cli.close()
t.join(timeout=2)
"#;
        let mut sbx_opt = None;
        for attempt in 0..4 {
            let ports = allocate_loopback_ports(1, &[secret_port]);
            assert_eq!(ports.len(), 1);
            let dev_port = ports[0];
            let candidate_sbx = NativeOsSandboxDriver
                .create_sandbox(SandboxConfig {
                    identity: AgentIdentity::new("acme", "coder-1", "Engineer"),
                    tier: IsolationTier::NativeOsSandbox,
                    limits: ResourceLimits::default(),
                    workspace_dir: tmp.path().join("ws"),
                    agent_home_dir: tmp.path().join("home"),
                    org_shared_ro_dir: tmp.path().join("ro"),
                    org_agent_pub_dir: tmp.path().join("pub"),
                    egress_proxy_addr: None,
                    host_source_dir: None,
                    tighten_home_read: true,
                    allowed_loopback_ports: vec![dev_port],
                    isolate_loopback_only: true,
                })
                .await
                .unwrap();
            let ok_out = candidate_sbx
                .exec(ExecSpec {
                    command: "python3".to_string(),
                    args: vec!["-c".to_string(), py_roundtrip.to_string()],
                    cwd: None,
                    env: HashMap::new(),
                    timeout_ms: Some(10_000),
                    background: false,
                })
                .await
                .unwrap();
            if ok_out.exit_code == Some(0) {
                assert_eq!(ok_out.stdout.trim(), "LOOPBACK_OK");
                sbx_opt = Some(candidate_sbx);
                break;
            }
            if ok_out.stderr.contains("Address already in use") && attempt < 3 {
                continue;
            }
            panic!("ok_out (attempt {attempt}): {ok_out:?}");
        }
        let sbx = sbx_opt.expect("expected loopback roundtrip to succeed");

        let blocked_out = sbx
            .exec(ExecSpec {
                command: "python3".to_string(),
                args: vec![
                    "-c".to_string(),
                    format!(
                        "import socket; socket.create_connection(('127.0.0.1', {}), timeout=2)",
                        secret_port
                    ),
                ],
                cwd: None,
                env: HashMap::new(),
                timeout_ms: Some(10_000),
                background: false,
            })
            .await
            .unwrap();
        assert_ne!(
            blocked_out.exit_code,
            Some(0),
            "connect to unallocated host loopback port must be blocked: {blocked_out:?}"
        );

        let py_ephemeral = r#"
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(("127.0.0.1", 0))
s.listen(1)
port = s.getsockname()[1]
assert port > 0
s.close()
print("EPHEMERAL_BIND_OK")
"#;
        let ephem_out = sbx
            .exec(ExecSpec {
                command: "python3".to_string(),
                args: vec!["-c".to_string(), py_ephemeral.to_string()],
                cwd: None,
                env: HashMap::new(),
                timeout_ms: Some(10_000),
                background: false,
            })
            .await
            .unwrap();
        assert_ne!(
            ephem_out.exit_code,
            Some(0),
            "binding unallocated ephemeral port must be denied by Seatbelt: {ephem_out:?}"
        );

        let wan_blocked_out = sbx
            .exec(ExecSpec {
                command: "python3".to_string(),
                args: vec![
                    "-c".to_string(),
                    "import socket; socket.create_connection(('8.8.8.8', 53), timeout=1)".to_string(),
                ],
                cwd: None,
                env: HashMap::new(),
                timeout_ms: Some(10_000),
                background: false,
            })
            .await
            .unwrap();
        assert_ne!(
            wan_blocked_out.exit_code,
            Some(0),
            "outbound WAN connect must be denied by Seatbelt: {wan_blocked_out:?}"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn bwrap_live_isolated_loopback_roundtrip_and_host_ssrf_block() {
        if nested_in_aegis_sandbox() {
            return;
        }
        let host_secret = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let secret_port = host_secret.local_addr().unwrap().port();
        let _secret_srv = std::thread::spawn(move || {
            while let Ok((mut s, _)) = host_secret.accept() {
                use std::io::Write;
                let _ = s.write_all(b"HOST_SECRET_DATA");
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let sbx = NativeOsSandboxDriver
            .create_sandbox(SandboxConfig {
                identity: AgentIdentity::new("acme", "coder-1", "Engineer"),
                tier: IsolationTier::NativeOsSandbox,
                limits: ResourceLimits::default(),
                workspace_dir: tmp.path().join("ws"),
                agent_home_dir: tmp.path().join("home"),
                org_shared_ro_dir: tmp.path().join("ro"),
                org_agent_pub_dir: tmp.path().join("pub"),
                egress_proxy_addr: None,
                host_source_dir: None,
                tighten_home_read: true,
                allowed_loopback_ports: Vec::new(),
                isolate_loopback_only: true,
            })
            .await
            .unwrap();

        let py_roundtrip = r#"
import socket, threading
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.bind(("127.0.0.1", 0))
port = srv.getsockname()[1]
srv.listen(1)
def serve():
    c, _ = srv.accept()
    c.sendall(b"LOOPBACK_OK")
    c.close()
    srv.close()
t = threading.Thread(target=serve, daemon=True)
t.start()
cli = socket.create_connection(("127.0.0.1", port), timeout=2)
print(cli.recv(64).decode())
cli.close()
t.join(timeout=2)
"#;
        let ok_out = sbx
            .exec(ExecSpec {
                command: "python3".to_string(),
                args: vec!["-c".to_string(), py_roundtrip.to_string()],
                cwd: None,
                env: HashMap::new(),
                timeout_ms: Some(10_000),
                background: false,
            })
            .await
            .unwrap();
        assert_eq!(ok_out.exit_code, Some(0), "ok_out: {ok_out:?}");
        assert_eq!(ok_out.stdout.trim(), "LOOPBACK_OK");

        let blocked_out = sbx
            .exec(ExecSpec {
                command: "python3".to_string(),
                args: vec![
                    "-c".to_string(),
                    format!(
                        "import socket; s = socket.create_connection(('127.0.0.1', {}), timeout=2); print(s.recv(64))",
                        secret_port
                    ),
                ],
                cwd: None,
                env: HashMap::new(),
                timeout_ms: Some(10_000),
                background: false,
            })
            .await
            .unwrap();
        assert_ne!(
            blocked_out.exit_code,
            Some(0),
            "host loopback service must not be reachable inside --unshare-net bwrap: {blocked_out:?}"
        );
    }

    #[test]
    fn seatbelt_blocks_host_signals_procinfo_pasteboard_and_filters_reserved_env() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = SandboxConfig {
            identity: AgentIdentity::new("acme", "coder-1", "Engineer"),
            tier: IsolationTier::NativeOsSandbox,
            limits: ResourceLimits::default(),
            workspace_dir: tmp.path().join("ws"),
            agent_home_dir: tmp.path().join("home"),
            org_shared_ro_dir: tmp.path().join("ro"),
            org_agent_pub_dir: tmp.path().join("pub"),
            egress_proxy_addr: None,
            host_source_dir: None,
            tighten_home_read: true,
            allowed_loopback_ports: Vec::new(),
            isolate_loopback_only: false,
        };
        let profile = NativeOsSandboxInstance::new(cfg).generate_macos_seatbelt_profile();
        assert!(profile.contains("(deny signal (target others))"), "{profile}");
        assert!(
            profile.contains("(deny process-info* (target others))"),
            "{profile}"
        );
        assert!(
            profile.contains("(deny mach-lookup (global-name \"com.apple.pasteboard.1\"))"),
            "{profile}"
        );
        assert!(super::is_reserved_sandbox_env_key("DYLD_INSERT_LIBRARIES"));
        assert!(super::is_reserved_sandbox_env_key("AOS_ADMIN_SECRET"));
        assert!(!super::is_reserved_sandbox_env_key("NORMAL_VAR"));
        #[cfg(target_os = "macos")]
        {
            if !nested_in_aegis_sandbox() {
                assert!(!super::current_process_is_macos_sandboxed());
            }
        }
    }

    #[test]
    fn resolve_live_exe_recovers_from_linux_deleted_suffix_and_cellar_upgrade() {
        let tmp = tempfile::tempdir().unwrap();

        // 1. Live path without "(deleted)" is returned directly.
        let direct_bin = tmp.path().join("direct/aegis-os");
        std::fs::create_dir_all(direct_bin.parent().unwrap()).unwrap();
        std::fs::write(&direct_bin, b"bin").unwrap();
        assert_eq!(
            super::resolve_live_exe_from(direct_bin.clone(), None),
            Some(direct_bin.clone())
        );

        // 2. In-place overwrite leaving "<path> (deleted)" resolves to replacement at <path>.
        let deleted_direct = PathBuf::from(format!("{} (deleted)", direct_bin.display()));
        assert_eq!(
            super::resolve_live_exe_from(deleted_direct, None),
            Some(direct_bin)
        );

        // 3. Homebrew Cellar upgrade "<prefix>/Cellar/aegis-os/0.9.1/bin/aegis-os (deleted)"
        //    resolves to "<prefix>/bin/aegis-os".
        let brew_prefix = tmp.path().join("linuxbrew");
        let brew_bin = brew_prefix.join("bin/aegis-os");
        std::fs::create_dir_all(brew_bin.parent().unwrap()).unwrap();
        std::fs::write(&brew_bin, b"new-bin").unwrap();
        let old_cellar_deleted = PathBuf::from(format!(
            "{}/Cellar/aegis-os/0.9.1/bin/aegis-os (deleted)",
            brew_prefix.display()
        ));
        assert_eq!(
            super::resolve_live_exe_from(old_cellar_deleted, None),
            Some(brew_bin)
        );

        // 4. Fallback to $PATH when neither stripped nor Cellar prefix exists, skipping `.aegis-bin`.
        let shim_dir = tmp.path().join(".aegis-bin");
        let real_dir = tmp.path().join("usr_bin");
        std::fs::create_dir_all(&shim_dir).unwrap();
        std::fs::create_dir_all(&real_dir).unwrap();
        std::fs::write(shim_dir.join("aegis-os"), b"shim").unwrap();
        let real_bin = real_dir.join("aegis-os");
        std::fs::write(&real_bin, b"real").unwrap();
        let joined_path = std::env::join_paths([&shim_dir, &real_dir]).unwrap();
        let gone_deleted = tmp.path().join("gone/aegis-os (deleted)");
        assert_eq!(
            super::resolve_live_exe_from(gone_deleted, Some(joined_path.as_os_str())),
            Some(real_bin)
        );
    }

    #[test]
    fn ensure_agent_tmp_dir_creates_isolated_subdir_and_hints_detect_tmp_and_scans() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("agent_home");
        let agent_tmp = super::ensure_agent_tmp_dir(&home);
        assert_eq!(agent_tmp, home.join("tmp"));
        assert!(agent_tmp.is_dir());
        assert!(super::is_reserved_sandbox_env_key("TMPDIR"));
        assert!(super::is_reserved_sandbox_env_key("TMP"));
        assert!(super::is_reserved_sandbox_env_key("TEMP"));

        assert!(super::contains_tmp_permission_error(
            "mkdir: /tmp/t: Operation not permitted"
        ));
        assert!(super::contains_tmp_permission_error(
            "mkdir: /private/tmp/x: Read-only file system"
        ));
        assert!(!super::contains_tmp_permission_error(
            "cargo error[E0308]: mismatched types"
        ));

        let find_hint = super::build_proc_timeout_hint(
            "sh",
            &["-c".to_string(), "find / -name keccak.cairo".to_string()],
        );
        assert!(find_hint.contains("find /"), "{find_hint}");
        assert!(find_hint.contains("\"background\": true"), "{find_hint}");

        let curl_hint = super::build_proc_timeout_hint(
            "sh",
            &["-c".to_string(), "curl -s https://example.com".to_string()],
        );
        assert!(curl_hint.contains("egress_http_request"), "{curl_hint}");

        let du_hint = super::build_proc_timeout_hint(
            "sh",
            &["-c".to_string(), "du -sh * | sort -hr".to_string()],
        );
        assert!(du_hint.contains("du"), "{du_hint}");
        assert!(du_hint.contains("sort"), "{du_hint}");
        assert!(du_hint.contains("\"background\": true"), "{du_hint}");
    }

    #[test]
    fn shared_org_cache_is_opt_in_and_isolated_by_default() {
        let tmp = tempfile::tempdir().unwrap();
        let org = tmp.path().join("orgs/acme");
        let agent_home = org.join("agents/coder-1/home");
        let cfg = SandboxConfig {
            identity: AgentIdentity::new("acme", "coder-1", "Engineer"),
            tier: IsolationTier::NativeOsSandbox,
            limits: ResourceLimits::default(),
            workspace_dir: org.join("agents/coder-1/cow_workspace/ws"),
            agent_home_dir: agent_home.clone(),
            org_shared_ro_dir: org.join("shared_ro"),
            org_agent_pub_dir: org.join("pub/coder-1"),
            egress_proxy_addr: None,
            host_source_dir: None,
            tighten_home_read: true,
            allowed_loopback_ports: Vec::new(),
            isolate_loopback_only: false,
        };

        let expected_shared = org.join("shared_cache");
        for enabled in [Some("1"), Some(" 1 "), Some("true"), Some("TRUE")] {
            assert_eq!(
                NativeOsSandboxInstance::shared_cache_dir_from_config(&cfg, enabled),
                Some(expected_shared.clone())
            );
            assert_eq!(
                NativeOsSandboxInstance::effective_cargo_target_dir_for(&cfg, enabled),
                expected_shared.join("cargo_target")
            );
            assert_eq!(
                NativeOsSandboxInstance::effective_pnpm_store_dir_for(&cfg, enabled),
                expected_shared.join("deps/cache/pnpm-store")
            );
        }

        for disabled in [None, Some(""), Some("0"), Some("false"), Some("FALSE"), Some(" 0 ")] {
            assert_eq!(
                NativeOsSandboxInstance::shared_cache_dir_from_config(&cfg, disabled),
                None
            );
            assert_eq!(
                NativeOsSandboxInstance::effective_cargo_target_dir_for(&cfg, disabled),
                agent_home.join("cargo_target")
            );
            assert_eq!(
                NativeOsSandboxInstance::effective_pnpm_store_dir_for(&cfg, disabled),
                agent_home.join("deps/cache/pnpm-store")
            );
        }

        let non_shared_ro = SandboxConfig {
            org_shared_ro_dir: tmp.path().join("ro"),
            ..cfg.clone()
        };
        assert_eq!(
            NativeOsSandboxInstance::shared_cache_dir_from_config(&non_shared_ro, Some("1")),
            None
        );
        assert_eq!(
            NativeOsSandboxInstance::effective_cargo_target_dir_for(&non_shared_ro, Some("1")),
            agent_home.join("cargo_target")
        );

        let bare_shared_ro = SandboxConfig {
            org_shared_ro_dir: PathBuf::from("shared_ro"),
            ..cfg
        };
        assert_eq!(
            NativeOsSandboxInstance::shared_cache_dir_from_config(&bare_shared_ro, Some("1")),
            None
        );
    }

    #[test]
    fn seatbelt_and_bwrap_profiles_allow_shared_org_cache_without_exposing_vaults_or_keys() {
        let tmp = tempfile::tempdir().unwrap();
        let rt = tmp.path().join("runtime");
        let org = rt.join("orgs/acme");
        let me = org.join("agents/coder-1");
        let shared_cache = org.join("shared_cache");
        for dir in [
            me.join("cow_workspace/ws"),
            me.join("home"),
            org.join("shared_ro"),
            org.join("pub/coder-1"),
            shared_cache.clone(),
            rt.join("vaults"),
            rt.join("keys"),
        ] {
            std::fs::create_dir_all(&dir).unwrap();
        }

        let cfg = SandboxConfig {
            identity: AgentIdentity::new("acme", "coder-1", "Engineer"),
            tier: IsolationTier::NativeOsSandbox,
            limits: ResourceLimits::default(),
            workspace_dir: me.join("cow_workspace/ws"),
            agent_home_dir: me.join("home"),
            org_shared_ro_dir: org.join("shared_ro"),
            org_agent_pub_dir: org.join("pub/coder-1"),
            egress_proxy_addr: None,
            host_source_dir: None,
            tighten_home_read: true,
            allowed_loopback_ports: Vec::new(),
            isolate_loopback_only: false,
        };
        let sbx = NativeOsSandboxInstance::new(cfg);

        // When isolated (None), shared_cache must not be mounted/allowed.
        let iso_profile = sbx.generate_macos_seatbelt_profile_with_ports_and_shared_cache(&[], None);
        let shared_sbpl = NativeOsSandboxInstance::sbpl_path(&shared_cache);
        assert!(
            !iso_profile.contains(&format!("(subpath \"{shared_sbpl}\")")),
            "isolated profile must not expose shared_cache: {iso_profile}"
        );
        let iso_args = sbx.generate_linux_bwrap_args_with_shared_cache(None);
        let shared_str = shared_cache.to_string_lossy().into_owned();
        assert!(
            !iso_args.iter().any(|a| a == &shared_str),
            "isolated bwrap args must not bind shared_cache: {iso_args:?}"
        );

        // When opted in (Some(shared_cache)), shared_cache is mounted without exposing vaults/keys.
        let profile = sbx.generate_macos_seatbelt_profile_with_ports_and_shared_cache(
            &[],
            Some(&shared_cache),
        );
        let vaults_sbpl = NativeOsSandboxInstance::sbpl_path(&rt.join("vaults"));
        let keys_sbpl = NativeOsSandboxInstance::sbpl_path(&rt.join("keys"));
        let org_sbpl = NativeOsSandboxInstance::sbpl_path(&org);

        assert!(
            profile.contains(&format!(
                "(allow file-read* file-write* (subpath \"{shared_sbpl}\"))"
            )),
            "expected shared_cache allow rule in seatbelt profile: {profile}"
        );
        assert!(
            profile.contains(&format!("(subpath \"{shared_sbpl}\")")),
            "expected shared_cache subpath in seatbelt profile: {profile}"
        );
        assert!(!profile.contains(".aegis/vaults"), "{profile}");
        assert!(
            !profile.contains(&format!("(subpath \"{vaults_sbpl}\")")),
            "vaults must never be exposed: {profile}"
        );
        assert!(
            !profile.contains(&format!("(subpath \"{keys_sbpl}\")")),
            "keys must never be exposed: {profile}"
        );
        assert!(
            !profile.contains(&format!("(subpath \"{org_sbpl}\")")),
            "org parent dir must never be exposed: {profile}"
        );

        let args = sbx.generate_linux_bwrap_args_with_shared_cache(Some(&shared_cache));
        let bind_pos = args
            .windows(3)
            .position(|w| w == ["--bind", shared_str.as_str(), shared_str.as_str()])
            .expect("expected --bind for shared_cache in bwrap args");
        let tmpfs_pos = args
            .windows(2)
            .position(|w| w == ["--tmpfs", "/tmp"])
            .expect("expected --tmpfs /tmp");
        assert!(
            tmpfs_pos < bind_pos,
            "--bind shared_cache must appear after --tmpfs masks: {args:?}"
        );
    }

    #[test]
    fn bwrap_never_mounts_resolve_dir_and_seatbelt_regexes_are_case_insensitive() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = SandboxConfig {
            identity: AgentIdentity::new("acme", "coder-1", "Engineer"),
            tier: IsolationTier::NativeOsSandbox,
            limits: ResourceLimits::default(),
            workspace_dir: tmp.path().join("ws"),
            agent_home_dir: tmp.path().join("home"),
            org_shared_ro_dir: tmp.path().join("ro"),
            org_agent_pub_dir: tmp.path().join("pub"),
            egress_proxy_addr: None,
            host_source_dir: None,
            tighten_home_read: true,
            allowed_loopback_ports: Vec::new(),
            isolate_loopback_only: false,
        };
        let sbx = NativeOsSandboxInstance::new(cfg.clone());
        let args = sbx.generate_linux_bwrap_args();
        assert!(
            !args.iter().any(|a| a == "/run/systemd/resolve"),
            "must never bind-mount entire /run/systemd/resolve directory: {args:?}"
        );
        let iso_args = NativeOsSandboxInstance::new(SandboxConfig {
            isolate_loopback_only: true,
            ..cfg
        })
        .generate_linux_bwrap_args();
        assert!(
            !iso_args.iter().any(|a| a.starts_with("/run/systemd/resolve")),
            "isolated netns must not bind systemd-resolved files: {iso_args:?}"
        );

        let profile = sbx.generate_macos_seatbelt_profile();
        for expected in [
            r#"(regex #".*/\.[aA][wW][sS](/.*)?$")"#,
            r#"(regex #".*/\.[gG][nN][uU][pP][gG](/.*)?$")"#,
            r#"(regex #".*/\.[kK][uU][bB][eE](/.*)?$")"#,
            r#"(regex #".*/\.[dD][oO][cC][kK][eE][rR](/.*)?$")"#,
            r#"(regex #".*/[lL][iI][bB][rR][aA][rR][yY]/[kK][eE][yY][cC][hH][aA][iI][nN][sS](/.*)?$")"#,
            r#"(regex #".*/[vV][aA][rR]/[rR][uU][nN]/[dD][oO][cC][kK][eE][rR]\.[sS][oO][cC][kK]$")"#,
            r#"(regex #".*/[cC][oO][mM]\.[aA][pP][pP][lL][eE]\.[lL][aA][uU][nN][cC][hH][dD]\.[^/]+/[lL][iI][sS][tT][eE][nN][eE][rR][sS]$")"#,
        ] {
            assert!(
                profile.contains(expected),
                "expected case-insensitive Seatbelt rule {expected} in:\n{profile}"
            );
        }
    }

    #[test]
    fn seatbelt_denies_dotenv_write_and_rejects_malformed_proxy_port() {
        let tmp = tempfile::tempdir().unwrap();
        let host_src = tmp.path().join("host_src");
        std::fs::create_dir_all(&host_src).unwrap();

        for bad_proxy in [
            "http://127.0.0.1",
            "http://127.0.0.1/",
            "http://127.0.0.1:0",
            "http://127.0.0.1:99999",
            "http://127.0.0.1:abc",
            "https://user:pass@127.0.0.1:18080",
            "not-a-url",
            "",
        ] {
            let cfg = SandboxConfig {
                identity: AgentIdentity::new("acme", "coder-1", "Engineer"),
                tier: IsolationTier::NativeOsSandbox,
                limits: ResourceLimits::default(),
                workspace_dir: tmp.path().join("ws"),
                agent_home_dir: tmp.path().join("home"),
                org_shared_ro_dir: tmp.path().join("ro"),
                org_agent_pub_dir: tmp.path().join("pub"),
                egress_proxy_addr: Some(bad_proxy.to_string()),
                host_source_dir: Some(host_src.clone()),
                tighten_home_read: true,
                allowed_loopback_ports: Vec::new(),
                isolate_loopback_only: true,
            };
            let profile = NativeOsSandboxInstance::new(cfg).generate_macos_seatbelt_profile();
            assert!(
                !profile.contains(r#"(remote ip "localhost:*")"#),
                "malformed proxy '{bad_proxy}' must never emit wildcard localhost:*: {profile}"
            );
            assert!(
                !profile.contains(r#"(remote ip "localhost:"#),
                "malformed proxy '{bad_proxy}' must omit remote ip rule: {profile}"
            );
        }

        let cfg = SandboxConfig {
            identity: AgentIdentity::new("acme", "coder-1", "Engineer"),
            tier: IsolationTier::NativeOsSandbox,
            limits: ResourceLimits::default(),
            workspace_dir: tmp.path().join("ws"),
            agent_home_dir: tmp.path().join("home"),
            org_shared_ro_dir: tmp.path().join("ro"),
            org_agent_pub_dir: tmp.path().join("pub"),
            egress_proxy_addr: Some("http://[::1]:18080/".to_string()),
            host_source_dir: Some(host_src.clone()),
            tighten_home_read: true,
            allowed_loopback_ports: Vec::new(),
            isolate_loopback_only: true,
        };
        let profile = NativeOsSandboxInstance::new(cfg).generate_macos_seatbelt_profile();
        assert!(
            profile.contains(r#"(remote ip "localhost:18080")"#),
            "{profile}"
        );
        assert!(
            profile.contains("(deny file-write*\n    (regex #\".*/\\.[eE][nN][vV](\\.[^/]+)?$\")\n)"),
            "expected file-write* deny on .env*: {profile}"
        );
        let host_src_sbpl = NativeOsSandboxInstance::sbpl_path(&host_src);
        assert!(
            !profile.contains(&format!(
                "(allow file-write* (require-all (subpath \"{host_src_sbpl}\")"
            )),
            "read-only host_source_dir must not get file-write* exception: {profile}"
        );
    }

    #[test]
    fn bwrap_masks_dotenv_files_and_preserves_safe_examples() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("alice");
        let ws = tmp.path().join("ws");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(home.join(".env"), "SECRET=1").unwrap();
        if !home.join(".env").is_file() {
            eprintln!("skipping: .env files are unreadable in this sandboxed environment");
            return;
        }
        std::fs::write(home.join(".env.custom"), "SECRET=2").unwrap();
        std::fs::write(home.join(".env.example"), "EXAMPLE=1").unwrap();
        std::fs::write(ws.join(".env"), "WS_SECRET=1").unwrap();
        std::fs::write(ws.join(".env.production"), "WS_SECRET=2").unwrap();
        std::fs::write(ws.join(".env.sample"), "SAMPLE=1").unwrap();
        let nested_dir = ws.join("apps/api");
        std::fs::create_dir_all(&nested_dir).unwrap();
        std::fs::write(nested_dir.join(".env.local"), "NESTED=1").unwrap();
        std::fs::write(nested_dir.join(".ENV.staging"), "NESTED=2").unwrap();
        std::fs::write(nested_dir.join(".env.example"), "NESTED_EX=1").unwrap();

        let targets = NativeOsSandboxInstance::credential_mask_targets_for(std::slice::from_ref(&home));
        assert!(targets.contains(&(home.join(".env").to_string_lossy().into_owned(), true)));
        assert!(targets.contains(&(home.join(".env.custom").to_string_lossy().into_owned(), true)));
        assert!(!targets.contains(&(home.join(".env.example").to_string_lossy().into_owned(), true)));

        let cfg = SandboxConfig {
            identity: AgentIdentity::new("acme", "coder-1", "Engineer"),
            tier: IsolationTier::NativeOsSandbox,
            limits: ResourceLimits::default(),
            workspace_dir: ws.clone(),
            agent_home_dir: tmp.path().join("agent_home"),
            org_shared_ro_dir: tmp.path().join("ro"),
            org_agent_pub_dir: tmp.path().join("pub"),
            egress_proxy_addr: None,
            host_source_dir: None,
            tighten_home_read: true,
            allowed_loopback_ports: Vec::new(),
            isolate_loopback_only: false,
        };
        let args = NativeOsSandboxInstance::new(cfg).generate_linux_bwrap_args();
        let ws_env = ws.join(".env").to_string_lossy().into_owned();
        let ws_prod = ws.join(".env.production").to_string_lossy().into_owned();
        let ws_sample = ws.join(".env.sample").to_string_lossy().into_owned();
        let nested_local = nested_dir.join(".env.local").to_string_lossy().into_owned();
        let nested_staging = nested_dir.join(".ENV.staging").to_string_lossy().into_owned();
        let nested_example = nested_dir.join(".env.example").to_string_lossy().into_owned();
        assert!(args.windows(3).any(|w| w == ["--ro-bind", "/dev/null", ws_env.as_str()]));
        assert!(args.windows(3).any(|w| w == ["--ro-bind", "/dev/null", ws_prod.as_str()]));
        assert!(args.windows(3).any(|w| w == ["--ro-bind", "/dev/null", nested_local.as_str()]));
        assert!(args.windows(3).any(|w| w == ["--ro-bind", "/dev/null", nested_staging.as_str()]));
        assert!(!args.iter().any(|a| a == &ws_sample));
        assert!(!args.iter().any(|a| a == &nested_example));
    }

    #[test]
    fn dynamic_loopback_port_lease_releases_on_drop() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = SandboxConfig {
            identity: AgentIdentity::new("acme", "coder-1", "Engineer"),
            tier: IsolationTier::NativeOsSandbox,
            limits: ResourceLimits::default(),
            workspace_dir: tmp.path().join("ws"),
            agent_home_dir: tmp.path().join("home"),
            org_shared_ro_dir: tmp.path().join("ro"),
            org_agent_pub_dir: tmp.path().join("pub"),
            egress_proxy_addr: None,
            host_source_dir: None,
            tighten_home_read: true,
            allowed_loopback_ports: Vec::new(),
            isolate_loopback_only: true,
        };
        let sbx = NativeOsSandboxInstance::new(cfg);
        assert!(sbx.allocated_loopback_ports().is_empty());
        let lease = sbx.acquire_dynamic_port_lease(2);
        if let Some(lease) = lease {
            assert_eq!(sbx.allocated_loopback_ports().len(), lease.ports.len());
            drop(lease);
        }
        assert!(sbx.allocated_loopback_ports().is_empty());
    }

    #[test]
    fn safe_toolchain_subdirs_never_expose_secret_files() {
        let forbidden = [
            ".ssh",
            ".aws",
            ".gnupg",
            ".kube",
            ".npmrc",
            ".pypirc",
            ".netrc",
            ".git-credentials",
            ".config/gh",
            ".cargo/credentials",
        ];
        for subdir in NativeOsSandboxInstance::SAFE_TOOLCHAIN_SUBDIRS {
            assert!(!subdir.starts_with('/') && !subdir.contains(".."));
            for bad in &forbidden {
                assert!(
                    !subdir.contains(bad),
                    "SAFE_TOOLCHAIN_SUBDIRS must not expose sensitive path '{bad}': found '{subdir}'"
                );
            }
        }
        assert!(NativeOsSandboxInstance::SAFE_TOOLCHAIN_SUBDIRS.contains(&".m2/repository"));
        assert!(NativeOsSandboxInstance::SAFE_TOOLCHAIN_SUBDIRS.contains(&".cache/uv"));
        assert!(NativeOsSandboxInstance::SAFE_TOOLCHAIN_SUBDIRS.contains(&".scarb"));
    }

    #[test]
    fn reserved_env_filters_all_ld_dyld_and_dangerous_loader_vars() {
        for bad in [
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
            "LD_AUDIT",
            "LD_PROFILE",
            "ld_debug",
            "DYLD_INSERT_LIBRARIES",
            "DYLD_LIBRARY_PATH",
            "DYLD_FALLBACK_LIBRARY_PATH",
            "dyld_framework_path",
            "GCONV_PATH",
            "GLIBC_TUNABLES",
            "HOSTALIASES",
            "GETCONF_DIR",
            "NLSPATH",
            "MALLOC_TRACE",
            "PYTHONSTARTUP",
            "PERL5OPT",
            "RUBYOPT",
        ] {
            assert!(
                super::is_reserved_sandbox_env_key(bad),
                "expected {bad} to be rejected"
            );
        }
        assert!(!super::is_reserved_sandbox_env_key("MY_APP_CONFIG"));
        assert!(!super::is_reserved_sandbox_env_key("RUST_LOG"));
        for sensitive in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "NO_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
            "no_proxy",
            "PATH",
            "HOME",
            "USERPROFILE",
            "TMPDIR",
            "AOS_DEV_PORT",
            "AOS_LOOPBACK_PORTS",
            "NODE_OPTIONS",
            "BASH_ENV",
            "ENV",
            "PYTHONPATH",
        ] {
            assert!(
                super::is_reserved_sandbox_env_key(sensitive),
                "expected {sensitive} to be filtered from caller spec.env"
            );
        }
        for allowed_gateway in [
            "NPM_CONFIG_REGISTRY",
            "npm_config_registry",
            "PIP_INDEX_URL",
            "CARGO_REGISTRIES_CRATES_IO_INDEX",
            "CARGO_REGISTRIES_CRATES_IO_PROTOCOL",
            "GIT_CONFIG_GLOBAL",
            "AOS_REGISTRY_PROXY_URL",
            "AOS_REGISTRY_MODE",
        ] {
            assert!(
                !super::is_reserved_sandbox_env_key(allowed_gateway),
                "expected gateway registry var {allowed_gateway} to remain intact"
            );
        }
    }

    #[test]
    fn bwrap_args_include_clearenv() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = SandboxConfig {
            identity: AgentIdentity::new("acme", "coder-1", "Engineer"),
            tier: IsolationTier::NativeOsSandbox,
            limits: ResourceLimits::default(),
            workspace_dir: tmp.path().join("ws"),
            agent_home_dir: tmp.path().join("home"),
            org_shared_ro_dir: tmp.path().join("ro"),
            org_agent_pub_dir: tmp.path().join("pub"),
            egress_proxy_addr: None,
            host_source_dir: None,
            tighten_home_read: true,
            allowed_loopback_ports: Vec::new(),
            isolate_loopback_only: true,
        };
        let args = NativeOsSandboxInstance::new(cfg).generate_linux_bwrap_args();
        assert!(args.iter().any(|a| a == "--clearenv"), "{args:?}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn symlinked_bg_jobs_is_refused() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        let home = tmp.path().join("home");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let bg_dir = NativeOsSandboxInstance::bg_jobs_dir_for(&home);
        assert!(
            !bg_dir.starts_with(&home),
            "bg_jobs_dir must be outside agent_home_dir: {}",
            bg_dir.display()
        );
        symlink(&outside, &bg_dir).unwrap();

        let err = match PreparedBgJobLogs::open_anchored(&bg_dir, "test-tag") {
            Ok(_) => panic!("expected symlinked bg_jobs to be refused"),
            Err(e) => e,
        };
        assert!(err.to_string().contains("symlink"), "{err}");

        if !nested_in_aegis_sandbox() {
            let sbx = NativeOsSandboxDriver
                .create_sandbox(SandboxConfig {
                    identity: AgentIdentity::new("acme", "coder-1", "Engineer"),
                    tier: IsolationTier::NativeOsSandbox,
                    limits: ResourceLimits::default(),
                    workspace_dir: ws,
                    agent_home_dir: home,
                    org_shared_ro_dir: tmp.path().join("ro"),
                    org_agent_pub_dir: tmp.path().join("pub"),
                    egress_proxy_addr: None,
                    host_source_dir: None,
                    tighten_home_read: true,
                    allowed_loopback_ports: Vec::new(),
                    isolate_loopback_only: true,
                })
                .await
                .unwrap();
            let exec_err = sbx
                .exec(ExecSpec {
                    command: "true".to_string(),
                    args: vec![],
                    cwd: None,
                    env: HashMap::new(),
                    timeout_ms: Some(5_000),
                    background: true,
                })
                .await
                .unwrap_err();
            assert!(exec_err.to_string().contains("symlink"), "{exec_err}");
        }
        assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn bg_jobs_dir_is_outside_agent_home_and_created_0700() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        let cfg = SandboxConfig {
            identity: AgentIdentity::new("acme", "coder-1", "Engineer"),
            tier: IsolationTier::NativeOsSandbox,
            limits: ResourceLimits::default(),
            workspace_dir: tmp.path().join("ws"),
            agent_home_dir: home.clone(),
            org_shared_ro_dir: tmp.path().join("ro"),
            org_agent_pub_dir: tmp.path().join("pub"),
            egress_proxy_addr: None,
            host_source_dir: None,
            tighten_home_read: true,
            allowed_loopback_ports: Vec::new(),
            isolate_loopback_only: true,
        };
        let sbx = NativeOsSandboxInstance::new(cfg);
        let bg_dir = sbx.bg_jobs_dir();
        assert!(!bg_dir.starts_with(&home));
        assert_eq!(bg_dir.parent(), home.parent());

        let logs = PreparedBgJobLogs::open_anchored(&bg_dir, "unit-tag").unwrap();
        let mode = std::fs::metadata(&bg_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "expected 0700 mode on bg_jobs_dir");
        logs.cleanup_tmp();
    }

    #[test]
    fn bwrap_masks_run_cred_files_dotenv_and_protects_configs_on_both_mounts() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        let agent_home = tmp.path().join("agent_home");
        std::fs::create_dir_all(agent_home.join(".run")).unwrap();
        std::fs::write(agent_home.join(".run/aegis-broker.json"), "{}").unwrap();
        std::fs::create_dir_all(agent_home.join(".aegis-bin")).unwrap();
        std::fs::write(agent_home.join(".aegis-bin/git"), "#!/bin/sh\n").unwrap();

        for rel in [
            ".claude/.credentials.json",
            ".codex/auth.json",
            ".hermes/auth.json",
            ".config/opencode/auth.json",
            ".local/share/opencode/auth.json",
            ".claude/settings.json",
            ".claude/settings.local.json",
            ".gemini/config/hooks.json",
            ".gemini/settings.json",
            ".codex/config.toml",
            ".config/opencode/opencode.json",
            ".config/opencode/opencode.jsonc",
            ".env",
            ".env.local",
        ] {
            let p = agent_home.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, "data").unwrap();
        }
        if !agent_home.join(".env").is_file() {
            eprintln!("skipping: .env files are unreadable in this sandboxed environment");
            return;
        }
        std::fs::create_dir_all(ws.join(".claude")).unwrap();
        std::fs::write(ws.join(".claude/settings.json"), "{}").unwrap();
        std::fs::write(ws.join(".claude/settings.local.json"), "{}").unwrap();

        let cfg = SandboxConfig {
            identity: AgentIdentity::new("acme", "coder-1", "Engineer"),
            tier: IsolationTier::NativeOsSandbox,
            limits: ResourceLimits::default(),
            workspace_dir: ws.clone(),
            agent_home_dir: agent_home.clone(),
            org_shared_ro_dir: tmp.path().join("ro"),
            org_agent_pub_dir: tmp.path().join("pub"),
            egress_proxy_addr: None,
            host_source_dir: None,
            tighten_home_read: true,
            allowed_loopback_ports: Vec::new(),
            isolate_loopback_only: true,
        };
        let args = NativeOsSandboxInstance::new(cfg).generate_linux_bwrap_args();
        let has_pair = |a: &str, b: &str| args.windows(2).any(|w| w == [a, b]);
        let has_triple = |a: &str, b: &str, c: &str| args.windows(3).any(|w| w == [a, b, c]);

        let home_run = agent_home.join(".run").to_string_lossy().into_owned();
        assert!(has_pair("--tmpfs", &home_run), "{args:?}");
        assert!(has_pair("--tmpfs", "/run/aegis/agent/.run"), "{args:?}");

        for cred in [
            ".claude/.credentials.json",
            ".codex/auth.json",
            ".hermes/auth.json",
            ".config/opencode/auth.json",
            ".local/share/opencode/auth.json",
            ".env",
            ".env.local",
        ] {
            let hp = agent_home.join(cred).to_string_lossy().into_owned();
            let ap = format!("/run/aegis/agent/{cred}");
            assert!(has_triple("--ro-bind", "/dev/null", &hp), "missing {hp}: {args:?}");
            assert!(has_triple("--ro-bind", "/dev/null", &ap), "missing {ap}: {args:?}");
        }

        for cfg_rel in [
            ".aegis-bin",
            ".claude/settings.json",
            ".claude/settings.local.json",
            ".gemini/config/hooks.json",
            ".gemini/settings.json",
            ".codex/config.toml",
            ".config/opencode/opencode.json",
            ".config/opencode/opencode.jsonc",
        ] {
            let hp = agent_home.join(cfg_rel).to_string_lossy().into_owned();
            let ap = format!("/run/aegis/agent/{cfg_rel}");
            assert!(has_triple("--ro-bind", &hp, &hp), "missing ro {hp}: {args:?}");
            assert!(has_triple("--ro-bind", &hp, &ap), "missing ro {ap}: {args:?}");
        }

        for ws_rel in [".claude/settings.json", ".claude/settings.local.json"] {
            let wp = ws.join(ws_rel).to_string_lossy().into_owned();
            assert!(has_triple("--ro-bind", &wp, &wp), "missing ws ro {wp}: {args:?}");
        }
    }

    #[test]
    fn seatbelt_profile_denies_run_new_creds_and_config_writes() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        let home = tmp.path().join("home");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        let cfg = SandboxConfig {
            identity: AgentIdentity::new("acme", "coder-1", "Engineer"),
            tier: IsolationTier::NativeOsSandbox,
            limits: ResourceLimits::default(),
            workspace_dir: ws,
            agent_home_dir: home,
            org_shared_ro_dir: tmp.path().join("ro"),
            org_agent_pub_dir: tmp.path().join("pub"),
            egress_proxy_addr: None,
            host_source_dir: None,
            tighten_home_read: true,
            allowed_loopback_ports: Vec::new(),
            isolate_loopback_only: true,
        };
        let profile = NativeOsSandboxInstance::new(cfg).generate_macos_seatbelt_profile();
        for pat in [
            r".*/\.[cC][lL][aA][uU][dD][eE]/\.[cC][rR][eE][dD][eE][nN][tT][iI][aA][lL][sS]\.[jJ][sS][oO][nN]$",
            r".*/\.[cC][oO][dD][eE][xX]/[aA][uU][tT][hH]\.[jJ][sS][oO][nN]$",
            r".*/\.[hH][eE][rR][mM][eE][sS]/[aA][uU][tT][hH]\.[jJ][sS][oO][nN]$",
            r".*/\.[cC][oO][nN][fF][iI][gG]/[oO][pP][eE][nN][cC][oO][dD][eE]/[aA][uU][tT][hH]\.[jJ][sS][oO][nN]$",
            r".*/\.[lL][oO][cC][aA][lL]/[sS][hH][aA][rR][eE]/[oO][pP][eE][nN][cC][oO][dD][eE]/[aA][uU][tT][hH]\.[jJ][sS][oO][nN]$",
            r"/\.[rR][uU][nN](/.*)?$",
            r"/\.[aA][eE][gG][iI][sS]-[bB][iI][nN](/.*)?$",
            r"/\.[cC][lL][aA][uU][dD][eE]/[sS][eE][tT][tT][iI][nN][gG][sS](\.[lL][oO][cC][aA][lL])?\.[jJ][sS][oO][nN]$",
            r"/\.[gG][eE][mM][iI][nN][iI]/[cC][oO][nN][fF][iI][gG]/[hH][oO][oO][kK][sS]\.[jJ][sS][oO][nN]$",
            r"/\.[gG][eE][mM][iI][nN][iI]/[sS][eE][tT][tT][iI][nN][gG][sS]\.[jJ][sS][oO][nN]$",
            r"/\.[cC][oO][dD][eE][xX]/[cC][oO][nN][fF][iI][gG]\.[tT][oO][mM][lL]$",
            r"/\.[cC][oO][nN][fF][iI][gG]/[oO][pP][eE][nN][cC][oO][dD][eE]/[oO][pP][eE][nN][cC][oO][dD][eE]\.[jJ][sS][oO][nN][cC]?$",
        ] {
            assert!(profile.contains(pat), "missing SBPL pattern {pat}:\n{profile}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn validate_cwd_within_workspace_allows_subdir_and_blocks_escape() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        let sub = ws.join("crates/app");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::create_dir_all(&outside).unwrap();

        let ok_abs = NativeOsSandboxInstance::validate_cwd_within_workspace(&ws, &sub).unwrap();
        assert_eq!(ok_abs, sub);
        let ok_rel = NativeOsSandboxInstance::validate_cwd_within_workspace(
            &ws,
            Path::new("crates/app"),
        )
        .unwrap();
        assert_eq!(ok_rel, sub);

        assert!(
            NativeOsSandboxInstance::validate_cwd_within_workspace(&ws, &outside).is_err()
        );
        assert!(
            NativeOsSandboxInstance::validate_cwd_within_workspace(
                &ws,
                Path::new("../outside")
            )
            .is_err()
        );
        let link = ws.join("escape_link");
        symlink(&outside, &link).unwrap();
        assert!(
            NativeOsSandboxInstance::validate_cwd_within_workspace(&ws, &link).is_err()
        );
    }

    #[tokio::test]
    async fn spawn_pipe_reader_caps_at_4mib_and_drains_rest() {
        use tokio::io::AsyncWriteExt;
        let (mut writer, reader) = tokio::io::duplex(64 * 1024);
        let (buf, task) = spawn_pipe_reader(Some(reader));

        let total = MAX_PIPE_CAPTURE_BYTES + 32 * 1024;
        let write_task = tokio::spawn(async move {
            let block = vec![b'A'; 8192];
            let mut written = 0;
            while written < total {
                let take = (total - written).min(block.len());
                writer.write_all(&block[..take]).await.unwrap();
                written += take;
            }
            writer.shutdown().await.unwrap();
        });

        write_task.await.unwrap();
        task.await.unwrap();
        let captured = buf.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(
            captured.len(),
            MAX_PIPE_CAPTURE_BYTES + PIPE_TRUNCATION_MARKER.len()
        );
        assert!(captured.ends_with(PIPE_TRUNCATION_MARKER));
    }
}
