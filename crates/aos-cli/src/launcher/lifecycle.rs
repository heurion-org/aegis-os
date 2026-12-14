use super::*;

pub(super) fn bwrap_supports_bind_fd(path: &Path) -> bool {
    std::process::Command::new(path)
        .arg("--help")
        .output()
        .map(|out| {
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            text.contains("--bind-fd") && text.contains("--ro-bind-fd")
        })
        .unwrap_or(false)
}

pub(super) fn probe_bwrap_userns(path: &Path) -> Result<(), String> {
    let out = std::process::Command::new(path)
        .args([
            "--unshare-user",
            "--unshare-net",
            "--ro-bind",
            "/",
            "/",
            "--",
            "/bin/true",
        ])
        .output()
        .map_err(|e| format!("failed to execute {}: {e}", path.display()))?;
    if out.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    let apparmor_restricted = std::fs::read_to_string(
        "/proc/sys/kernel/apparmor_restrict_unprivileged_userns",
    )
    .map(|s| s.trim() == "1")
    .unwrap_or(false);
    if apparmor_restricted
        && (stderr.contains("setting up uid map") || stderr.contains("Permission denied"))
    {
        return Err(format!(
            "{stderr} — Ubuntu 24.04+ sets kernel.apparmor_restrict_unprivileged_userns=1 without \
             an AppArmor profile for /usr/bin/bwrap. Install /etc/apparmor.d/bwrap (`abi <abi/4.0>, \
             include <tunables/global> profile bwrap {} flags=(unconfined) {{ userns, }}`) and run \
             `sudo apparmor_parser -r /etc/apparmor.d/bwrap`.",
            path.display()
        ));
    }
    Err(if stderr.is_empty() {
        format!("exit status {}", out.status)
    } else {
        stderr
    })
}

pub(super) fn is_claude_command(command: &[String]) -> bool {
    command
        .first()
        .and_then(|c| Path::new(c).file_name())
        .and_then(|s| s.to_str())
        .is_some_and(|name| name == "claude" || name.starts_with("claude-"))
}

pub(super) fn is_codex_command(command: &[String]) -> bool {
    command
        .first()
        .and_then(|c| Path::new(c).file_name())
        .and_then(|s| s.to_str())
        .is_some_and(|name| name == "codex" || name.starts_with("codex-"))
}

pub(super) fn is_opencode_command(command: &[String]) -> bool {
    command
        .first()
        .and_then(|c| Path::new(c).file_name())
        .and_then(|s| s.to_str())
        .is_some_and(|name| name.contains("opencode"))
}

pub(super) fn is_hermes_command(command: &[String]) -> bool {
    command
        .first()
        .and_then(|c| Path::new(c).file_name())
        .and_then(|s| s.to_str())
        .is_some_and(|name| name == "hermes" || name.starts_with("hermes-"))
}

pub(super) fn command_binary_name(command: &[String]) -> Option<&str> {
    command
        .first()
        .and_then(|c| Path::new(c).file_name())
        .and_then(|s| s.to_str())
}

pub(super) fn is_agy_command(command: &[String]) -> bool {
    command_binary_name(command)
        .is_some_and(|name| name == "agy" || name.starts_with("agy-") || name.contains("antigravity"))
}

pub(super) fn is_agy_or_gemini_command(command: &[String]) -> bool {
    is_agy_command(command)
        || command_binary_name(command)
            .is_some_and(|name| name == "gemini" || name.starts_with("gemini-"))
}

pub(super) fn is_hermes_config_subcommand(command: &[String]) -> bool {
    is_hermes_command(command)
        && command
            .get(1)
            .map(String::as_str)
            .is_some_and(|sub| matches!(sub, "setup" | "config" | "model" | "auth" | "login"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct HostLifecycleInvocation {
    pub(super) client: &'static str,
    pub(super) subcommand: String,
    pub(super) quiet_banner: bool,
}

fn canonical_host_lifecycle_client_name(name: &str) -> Option<&'static str> {
    match name {
        "claude" => Some("claude"),
        "codex" => Some("codex"),
        "opencode" => Some("opencode"),
        "agy" | "antigravity" => Some("agy"),
        "hermes" => Some("hermes"),
        _ => None,
    }
}

pub(super) fn canonical_host_lifecycle_client(command: &[String]) -> Option<&'static str> {
    let prog = command.first()?;
    let p = Path::new(prog);
    if p.components().count() > 1 && !p.is_absolute() {
        return None;
    }
    let name = p.file_name().and_then(|s| s.to_str())?;
    if p.components().count() == 1 && prog != name {
        return None;
    }
    canonical_host_lifecycle_client_name(name)
}

fn is_safe_lifecycle_value(val: &str) -> bool {
    !val.is_empty()
        && !val.starts_with('-')
        && !val.contains("..")
        && !val.contains('/')
        && !val.contains('\\')
        && val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
}

fn check_allowed_flags(
    args: &[String],
    bool_flags: &[&str],
    value_flags: &[&str],
    max_positionals: usize,
) -> bool {
    let mut idx = 0;
    let mut positionals = 0;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if bool_flags.contains(&arg) {
            idx += 1;
            continue;
        }
        if value_flags.contains(&arg) {
            let Some(val) = args.get(idx + 1).map(String::as_str) else {
                return false;
            };
            if !is_safe_lifecycle_value(val) {
                return false;
            }
            idx += 2;
            continue;
        }
        if let Some((flag, val)) = arg.split_once('=') {
            if value_flags.contains(&flag) && is_safe_lifecycle_value(val) {
                idx += 1;
                continue;
            }
            return false;
        }
        if arg.starts_with('-') {
            return false;
        }
        if positionals < max_positionals && is_safe_lifecycle_value(arg) {
            positionals += 1;
            idx += 1;
            continue;
        }
        return false;
    }
    true
}

/// Classify host CLI self-update / install / uninstall invocations that must write to
/// host toolchain locations outside Seatbelt / bubblewrap read-only mounts.
/// Uses a strict canonical binary check and per-client allowlist of permitted lifecycle
/// subcommands and flags to prevent prompt/flag smuggling into unsandboxed host execution.
pub(super) fn classify_host_lifecycle_subcommand(command: &[String]) -> Option<HostLifecycleInvocation> {
    if command.len() < 2 || command.iter().any(|a| a == "--") {
        return None;
    }
    let client = canonical_host_lifecycle_client(command)?;

    match client {
        "agy" => {
            let sub = command[1].as_str();
            if matches!(sub, "update" | "self-update" | "install" | "uninstall")
                && check_allowed_flags(
                    &command[2..],
                    &[
                        "--skip-path",
                        "--check",
                        "--yes",
                        "-y",
                        "--force",
                        "--quiet",
                        "-q",
                        "--help",
                        "-h",
                        "--version",
                        "-V",
                    ],
                    &["--channel"],
                    0,
                )
            {
                return Some(HostLifecycleInvocation {
                    client: "agy",
                    subcommand: sub.to_string(),
                    quiet_banner: false,
                });
            }
            None
        }
        "claude" => {
            let sub = command[1].as_str();
            if matches!(sub, "update" | "upgrade" | "install" | "uninstall")
                && check_allowed_flags(
                    &command[2..],
                    &[
                        "--version",
                        "-v",
                        "-V",
                        "--help",
                        "-h",
                        "--yes",
                        "-y",
                        "--force",
                        "--check",
                    ],
                    &["--target", "--channel"],
                    1,
                )
            {
                return Some(HostLifecycleInvocation {
                    client: "claude",
                    subcommand: sub.to_string(),
                    quiet_banner: false,
                });
            }
            None
        }
        "opencode" => {
            let mut idx = 1;
            while let Some(arg) = command.get(idx).map(String::as_str) {
                if arg == "--print-logs" {
                    idx += 1;
                } else if let Some(val) = arg.strip_prefix("--log-level=") {
                    if !is_safe_lifecycle_value(val) {
                        return None;
                    }
                    idx += 1;
                } else if arg == "--log-level" {
                    let val = command.get(idx + 1).map(String::as_str)?;
                    if !is_safe_lifecycle_value(val) {
                        return None;
                    }
                    idx += 2;
                } else {
                    break;
                }
            }
            let sub = command.get(idx).map(String::as_str)?;
            if matches!(sub, "upgrade" | "update" | "uninstall")
                && check_allowed_flags(
                    &command[idx + 1..],
                    &[
                        "--print-logs",
                        "--help",
                        "-h",
                        "--version",
                        "-v",
                        "-V",
                        "--yes",
                        "-y",
                        "--force",
                        "--check",
                    ],
                    &["--method", "--channel", "--log-level"],
                    0,
                )
            {
                return Some(HostLifecycleInvocation {
                    client: "opencode",
                    subcommand: sub.to_string(),
                    quiet_banner: false,
                });
            }
            None
        }
        "hermes" => {
            let sub_idx = match command.get(1).map(String::as_str) {
                Some("update" | "uninstall") => Some(1),
                Some("-p" | "--profile")
                    if command.get(2).is_some_and(|p| is_safe_lifecycle_value(p))
                        && matches!(
                            command.get(3).map(String::as_str),
                            Some("update" | "uninstall")
                        ) =>
                {
                    Some(3)
                }
                Some(arg)
                    if arg
                        .strip_prefix("--profile=")
                        .is_some_and(is_safe_lifecycle_value)
                        && matches!(
                            command.get(2).map(String::as_str),
                            Some("update" | "uninstall")
                        ) =>
                {
                    Some(2)
                }
                _ => None,
            }?;
            let sub = command[sub_idx].as_str();
            if check_allowed_flags(
                &command[sub_idx + 1..],
                &[
                    "--check",
                    "--gateway",
                    "--no-gateway-restart",
                    "--yes",
                    "-y",
                    "--force",
                    "--help",
                    "-h",
                    "--version",
                    "-v",
                    "-V",
                ],
                &[],
                0,
            ) {
                return Some(HostLifecycleInvocation {
                    client: "hermes",
                    subcommand: sub.to_string(),
                    quiet_banner: false,
                });
            }
            None
        }
        "codex" => {
            let sub = command[1].as_str();
            if matches!(sub, "update" | "upgrade" | "self-update" | "uninstall")
                && check_allowed_flags(
                    &command[2..],
                    &[
                        "--check",
                        "--yes",
                        "-y",
                        "--force",
                        "--help",
                        "-h",
                        "--version",
                        "-v",
                        "-V",
                    ],
                    &["--channel"],
                    0,
                )
            {
                return Some(HostLifecycleInvocation {
                    client: "codex",
                    subcommand: sub.to_string(),
                    quiet_banner: false,
                });
            }
            None
        }
        _ => None,
    }
}

pub(super) fn classify_pure_info_subcommand(command: &[String]) -> Option<HostLifecycleInvocation> {
    if command.len() != 2 {
        return None;
    }
    let client = canonical_host_lifecycle_client(command)?;
    if matches!(
        command[1].as_str(),
        "--version" | "-v" | "-V" | "--help" | "-h"
    ) {
        Some(HostLifecycleInvocation {
            client,
            subcommand: command[1].clone(),
            quiet_banner: true,
        })
    } else {
        None
    }
}

/// Remove `~/.aegis/bin` shims and relative entries (e.g., `.`, `""`) from `PATH`
/// before spawning host lifecycle commands so subshells do not recurse through shims.
pub(super) fn sanitize_host_lifecycle_path(path_os: Option<&std::ffi::OsStr>) -> Option<std::ffi::OsString> {
    let raw = path_os?;
    let clean: Vec<PathBuf> = std::env::split_paths(raw)
        .filter(|dir| !dir.as_os_str().is_empty() && dir.is_absolute() && !is_aegis_shim_dir(dir))
        .collect();
    std::env::join_paths(clean).ok()
}

pub(super) fn find_in_given_path(bin: &str, path_os: Option<&std::ffi::OsStr>) -> Option<PathBuf> {
    if bin.is_empty() || bin.contains('/') || bin.contains('\\') {
        return None;
    }
    let raw = path_os?;
    for dir in std::env::split_paths(raw) {
        if dir.as_os_str().is_empty() || !dir.is_absolute() || is_aegis_shim_dir(&dir) {
            continue;
        }
        let candidate = dir.join(bin);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

pub(super) fn resolve_host_agent_binary(
    program: &str,
    path_os: Option<&std::ffi::OsStr>,
) -> anyhow::Result<PathBuf> {
    let p = Path::new(program);
    if p.components().count() > 1 && !p.is_absolute() {
        bail!("aos run: refusing relative binary path `{program}` for host lifecycle execution");
    }
    let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
    if (p.components().count() == 1 && program != name)
        || canonical_host_lifecycle_client_name(name).is_none()
    {
        bail!("aos run: `{program}` is not a canonical host lifecycle agent binary");
    }
    if let Some(found) = find_in_given_path(name, path_os) {
        return Ok(found);
    }
    bail!(
        "aos run: real binary for `{program}` not found on host PATH (outside .aegis/bin)"
    );
}

pub(super) fn refresh_stale_agent_binary_path(command: &mut [String]) {
    let Some(first) = command.first() else {
        return;
    };
    let p = Path::new(first);
    if p.components().count() > 1 && (p.parent().is_some_and(is_aegis_shim_dir) || !p.is_file()) {
        if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
            if let Some(found) = find_in_path(name) {
                command[0] = found.display().to_string();
            }
        }
    }
}

pub(super) fn audit_host_lifecycle_command(
    runtime_dir: &Path,
    identity: &AgentIdentity,
    lifecycle: &HostLifecycleInvocation,
    bin: &Path,
    args: &[String],
) {
    let audit_dir = runtime_dir.join("audit");
    let _ = std::fs::create_dir_all(&audit_dir);
    let _ = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(audit_dir.join("host_lifecycle.jsonl"))
        .and_then(|mut file| {
            writeln!(
                file,
                "{}",
                json!({
                    "event": "host.lifecycle",
                    "client": lifecycle.client,
                    "subcommand": lifecycle.subcommand,
                    "binary": bin.display().to_string(),
                    "args": args,
                    "org_id": identity.org_id,
                    "agent_id": identity.agent_id,
                    "pid": std::process::id(),
                    "timestamp_ms": chrono::Utc::now().timestamp_millis(),
                })
            )
        });
}

pub(super) async fn run_host_lifecycle_command(
    identity: &AgentIdentity,
    runtime_dir: &Path,
    command: &[String],
    host_home: &Path,
    lifecycle: &HostLifecycleInvocation,
) -> anyhow::Result<i32> {
    let bin = resolve_host_agent_binary(&command[0], std::env::var_os("PATH").as_deref())?;
    audit_host_lifecycle_command(runtime_dir, identity, lifecycle, &bin, &command[1..]);
    if !lifecycle.quiet_banner {
        eprintln!(
            "Aegis · host lifecycle · {}/{} (running `{} {}` on host outside sandbox)",
            identity.org_id, identity.agent_id, lifecycle.client, lifecycle.subcommand
        );
    }
    let mut cmd = Command::new(&bin);
    cmd.args(&command[1..])
        .env("AOS_ENFORCEMENT", "unsandboxed")
        .env("AOS_UNSANDBOXED", "1")
        .env_remove("AOS_SESSION_ID")
        .env_remove("AOS_CONTROL_SOCKET");
    if host_home.is_dir() {
        cmd.current_dir(host_home);
    }
    if let Some(clean_path) = sanitize_host_lifecycle_path(std::env::var_os("PATH").as_deref()) {
        cmd.env("PATH", clean_path);
    }
    let mut child = cmd
        .spawn()
        .with_context(|| format!("launching host lifecycle command `{}`", bin.display()))?;
    let status = child.wait().await?;
    Ok(exit_code(status))
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(super) fn is_informational_agent_invocation(command: &[String]) -> bool {
    command
        .iter()
        .any(|arg| matches!(arg.as_str(), "--version" | "--help" | "-V" | "-h"))
}

#[cfg(target_os = "macos")]
pub(super) fn reserve_loopback_port() -> Option<u16> {
    std::net::TcpListener::bind("127.0.0.1:0")
        .ok()
        .and_then(|l| l.local_addr().ok())
        .map(|a| a.port())
}

/// Antigravity (`agy` >= 1.5.30) starts an in-process language server on `127.0.0.1:0`
/// and aborts with `listen tcp 127.0.0.1:0: bind: operation not permitted` when Seatbelt
/// denies loopback binds. The port is ephemeral, so it cannot be pre-allocated like the
/// hermes/opencode pinned ports. `network-outbound` stays restricted to the egress proxy and
/// the explicitly allocated ports, so the agent still cannot reach other host loopback services.
///
/// CAVEAT (verified on macOS 27): Seatbelt's `(local ip "localhost:…")` filter also admits
/// `INADDR_ANY` (`0.0.0.0`) binds, and accepted connections are not filtered by remote address.
/// A listener the agent opens on `0.0.0.0` is therefore reachable from the LAN. This is the
/// same exposure the allocated dev ports already have, widened here from 2 ports to any port.
///
/// Mitigations: (1) well-known service ports are denied in-kernel below (port squatting, e.g.
/// capturing an OAuth loopback redirect); (2) the parent's `listen_guard` kills any session
/// process listening on a non-loopback address or a non-ephemeral port.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(super) fn macos_agy_loopback_listen_rules(command: &[String]) -> String {
    if !is_agy_command(command) || aos_core::ablated("net_isolation") {
        return String::new();
    }
    let mut rules = String::from(
        "\n(allow network-bind (local ip \"localhost:*\"))\n(allow network-inbound (local ip \"localhost:*\"))\n(deny network-bind",
    );
    for port in SQUAT_SENSITIVE_PORTS_EXTRA.iter().copied().chain(1..=1023) {
        rules.push_str(&format!("\n    (local ip \"localhost:{port}\")"));
    }
    rules.push_str("\n)\n");
    rules
}

/// Well-known local service / OAuth-callback ports above 1023 that an agent must never own.
const SQUAT_SENSITIVE_PORTS_EXTRA: &[u16] = &[
    1080, 1433, 1521, 2375, 2376, 3000, 3001, 3306, 4000, 4200, 5000, 5001, 5173, 5432, 5672, 5900,
    6379, 6443, 7000, 7001, 8000, 8008, 8080, 8081, 8085, 8443, 8787, 8888, 9000, 9090, 9200, 9229,
    9418, 11211, 11434, 15672, 27017,
];

#[cfg(target_os = "macos")]
pub(super) struct ShortTempDir(pub(super) PathBuf);

#[cfg(target_os = "macos")]
impl ShortTempDir {
    pub(super) fn create(prefix: &str) -> anyhow::Result<Self> {
        let p = PathBuf::from(format!(
            "/tmp/{prefix}-{}",
            &uuid::Uuid::new_v4().simple().to_string()[..12]
        ));
        aos_core::security::create_private_dir_0700(&p)?;
        Ok(Self(p))
    }
}

#[cfg(target_os = "macos")]
impl Drop for ShortTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod agy_loopback_tests {
    use super::*;

    fn cmd(args: &[&str]) -> Vec<String> {
        args.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn agy_gets_loopback_only_listen_rules() {
        for c in [cmd(&["agy"]), cmd(&["/Users/x/.local/bin/agy", "-c"])] {
            let rules = macos_agy_loopback_listen_rules(&c);
            assert!(
                rules.contains("(allow network-bind (local ip \"localhost:*\"))"),
                "{rules}"
            );
            assert!(
                rules.contains("(allow network-inbound (local ip \"localhost:*\"))"),
                "{rules}"
            );
            assert!(!rules.contains("network-outbound"), "{rules}");
            assert!(
                !rules.contains("\"*:"),
                "must not allow non-loopback binds: {rules}"
            );
            let deny_at = rules.find("(deny network-bind").expect("deny block");
            assert!(
                deny_at > rules.find("(allow network-bind").unwrap(),
                "deny must follow allow"
            );
            for p in [22, 80, 443, 1023, 3000, 5432, 8080, 8085, 11434] {
                assert!(
                    rules[deny_at..].contains(&format!("\"localhost:{p}\"")),
                    "port {p} not denied"
                );
            }
            assert!(!rules[deny_at..].contains("\"localhost:49152\""));
        }
    }

    #[test]
    fn other_agents_get_no_extra_listen_rules() {
        for c in [
            cmd(&["claude"]),
            cmd(&["codex"]),
            cmd(&["opencode"]),
            cmd(&["hermes"]),
        ] {
            assert_eq!(macos_agy_loopback_listen_rules(&c), "");
        }
    }
}
