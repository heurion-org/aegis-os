use super::*;

/// Prefer the stable Homebrew symlink when `current_exe()` resolves into a versioned Cellar
/// path so `~/.aegis/bin/*` shims do not break after `brew upgrade aegis-os`.
pub(super) fn stable_aegis_exe_for_shim() -> PathBuf {
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("aegis-os"));
    if exe.to_string_lossy().contains("/Cellar/aegis-os/") {
        for cand in [
            "/opt/homebrew/bin/aegis-os",
            "/usr/local/bin/aegis-os",
            "/home/linuxbrew/.linuxbrew/bin/aegis-os",
        ] {
            let p = Path::new(cand);
            if p.is_file() {
                return p.to_path_buf();
            }
        }
    }
    exe
}

#[allow(dead_code)]
pub(crate) fn install_enforced_shims_with_path(
    home_dir: &Path,
    dry_run: bool,
    path_override: Option<&std::ffi::OsStr>,
) -> anyhow::Result<()> {
    install_enforced_shims_with_options(home_dir, dry_run, path_override, false)
}

pub(super) fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

pub(crate) fn install_enforced_shims_with_options(
    home_dir: &Path,
    dry_run: bool,
    path_override: Option<&std::ffi::OsStr>,
    quiet: bool,
) -> anyhow::Result<()> {
    let shim_dir = home_dir.join(".aegis").join("bin");
    let aegis = stable_aegis_exe_for_shim();
    let path_val = path_override
        .map(|p| p.to_os_string())
        .or_else(|| std::env::var_os("PATH"));
    let mut agents = Vec::new();
    for agent in ["claude", "codex", "agy", "opencode", "hermes"] {
        let mut real = None;
        let shim_canon = std::fs::canonicalize(&shim_dir).ok();
        if let Some(ref path_env) = path_val {
            for dir in std::env::split_paths(path_env) {
                if !dir.is_absolute() {
                    continue;
                }
                let Ok(canon_dir) = std::fs::canonicalize(&dir) else {
                    continue;
                };
                if dir == shim_dir
                    || canon_dir == shim_dir
                    || shim_canon.as_ref() == Some(&canon_dir)
                    || dir.ends_with(".aegis/bin")
                    || canon_dir.ends_with(".aegis/bin")
                {
                    continue;
                }
                let candidate = canon_dir.join(agent);
                if is_executable_file(&candidate) {
                    real = Some(candidate);
                    break;
                }
            }
        }
        let Some(real) = real else {
            continue;
        };
        let real_q = shell_single_quote(&real.to_string_lossy());
        let aegis_q = shell_single_quote(&aegis.to_string_lossy());
        let script = format!(
            "#!/bin/sh\n\
             if [ \"${{AOS_UNSANDBOXED:-}}\" = \"1\" ] || [ \"${{AOS_ENFORCEMENT:-}}\" = \"unsandboxed\" ]; then\n\
               exec {real_q} \"$@\"\n\
             fi\n\
             exec {aegis_q} --workspace \"$PWD\" run -- {real_q} \"$@\"\n",
        );
        let path = shim_dir.join(agent);
        if dry_run {
            if !quiet {
                println!("  - would write {} -> {}", path.display(), real.display());
            }
        } else {
            std::fs::create_dir_all(&shim_dir)?;
            aos_core::session::write_bytes_atomic_synced(&path, script.as_bytes())?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))?;
            }
        }
        agents.push(agent);
    }
    if agents.is_empty() {
        if !quiet {
            println!("\n[enforce] Aegis launcher shims:");
            println!("  - no supported agents found on PATH");
        }
    } else {
        let path_block_present =
            install_shell_path_block_with_options(home_dir, &shim_dir, dry_run, quiet)?;
        if !quiet {
            println!("\n[enforce] Aegis launcher shims:");
            for agent in &agents {
                println!("  - {}", shim_dir.join(agent).display());
            }
            if path_block_present {
                if !dry_run {
                    println!(
                        "  PATH block present; new shells will prefer {}",
                        shim_dir.display()
                    );
                }
            } else {
                println!(
                    "  Add this to your shell profile: export PATH={}:$PATH",
                    shell_single_quote(&shim_dir.to_string_lossy())
                );
            }
        }
    }
    Ok(())
}

pub(super) fn file_mentions_aegis(path: &Path) -> bool {
    std::fs::read_to_string(path)
        .map(|text| text.contains("aegis-os") || text.contains("Aegis OS"))
        .unwrap_or(false)
}

pub(super) fn format_doctor_disk_status(avail_bytes: u64, total_bytes: u64) -> String {
    let avail_gb = avail_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
    let pct = if total_bytes > 0 {
        (avail_bytes as f64 / total_bytes as f64) * 100.0
    } else {
        0.0
    };
    if crate::hooks::is_low_disk(avail_bytes, total_bytes) {
        format!(
            "WARN ({:.2} GB free, {:.1}% — run `aegis-os disk` or `aegis-os gc --dry-run`)",
            avail_gb, pct
        )
    } else {
        format!("OK ({:.2} GB free, {:.1}%)", avail_gb, pct)
    }
}

pub(super) fn find_executable_on_path(bin: &str, path_env: Option<&std::ffi::OsStr>) -> Option<PathBuf> {
    let path_env = path_env?;
    for dir in std::env::split_paths(path_env) {
        if !dir.is_absolute() {
            continue;
        }
        let Ok(canon_dir) = std::fs::canonicalize(&dir) else {
            continue;
        };
        let cand = canon_dir.join(bin);
        if is_executable_file(&cand) {
            return Some(cand);
        }
    }
    None
}

pub(super) fn probe_rust_toolchain_status(path_env: Option<&std::ffi::OsStr>) -> String {
    if find_executable_on_path("cargo", path_env).is_none() {
        return "not on PATH (skipped)".to_string();
    }
    let Some(rustc_bin) = find_executable_on_path("rustc", path_env) else {
        return "WARN (`rustc` not found on PATH; run `rustup toolchain install stable --force`)"
            .to_string();
    };
    match std::process::Command::new(&rustc_bin).arg("-vV").output() {
        Ok(out) if out.status.success() => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let release = stdout
                .lines()
                .find_map(|line| line.strip_prefix("release:").map(str::trim))
                .filter(|s| !s.is_empty());
            match release {
                Some(ver) => format!("ok (rustc {ver})"),
                None => "ok".to_string(),
            }
        }
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let detail = stderr
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty())
                .unwrap_or("non-zero exit");
            format!(
                "WARN (`rustc -vV` failed: {detail}; run `rustup toolchain install stable --force`)"
            )
        }
        Err(err) => {
            format!(
                "WARN (`rustc -vV` failed: {err}; run `rustup toolchain install stable --force`)"
            )
        }
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub(super) struct PathShimOrderEntry {
    pub(super) agent: String,
    pub(super) shim_installed: bool,
    pub(super) resolved_first: Option<PathBuf>,
    pub(super) status: String,
}

pub(super) fn inspect_path_shim_order(
    home_dir: &Path,
    path_env: Option<&std::ffi::OsStr>,
) -> Vec<PathShimOrderEntry> {
    let shim_dir = home_dir.join(".aegis").join("bin");
    let shim_dir_canon = std::fs::canonicalize(&shim_dir).unwrap_or_else(|_| shim_dir.clone());
    ["claude", "codex", "agy", "opencode", "hermes"]
        .into_iter()
        .map(|agent| {
            let shim_path = shim_dir.join(agent);
            let shim_installed = is_executable_file(&shim_path);
            let resolved_first = find_executable_on_path(agent, path_env);
            let status = match (shim_installed, resolved_first.as_ref()) {
                (true, Some(first)) => {
                    let expected = shim_dir_canon.join(agent);
                    if *first == expected || *first == shim_path {
                        "shim_first".to_string()
                    } else {
                        "shadowed".to_string()
                    }
                }
                (true, None) => "not_on_path".to_string(),
                (false, Some(_)) => "direct_no_shim".to_string(),
                (false, None) => "not_installed".to_string(),
            };
            PathShimOrderEntry {
                agent: agent.to_string(),
                shim_installed,
                resolved_first,
                status,
            }
        })
        .collect()
}

#[cfg(target_os = "linux")]
pub(super) fn probe_bwrap_live(bwrap: &str) -> Result<String, String> {
    let help = std::process::Command::new(bwrap)
        .arg("--help")
        .output()
        .map(|o| {
            format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            )
        })
        .unwrap_or_default();
    if !(help.contains("--bind-fd") && help.contains("--ro-bind-fd")) {
        return Err(format!(
            "`{bwrap}` is too old (missing --bind-fd/--ro-bind-fd; need bubblewrap >= 0.10)"
        ));
    }

    let out = std::process::Command::new(bwrap)
        .args([
            "--unshare-user",
            "--unshare-net",
            "--ro-bind",
            "/",
            "/",
            "--",
            "true",
        ])
        .output()
        .map_err(|e| format!("failed to execute `{bwrap}`: {e}"))?;
    if out.status.success() {
        return Ok(format!(
            "READY (`{bwrap}` supports --bind-fd and passed live `--unshare-user ... true` probe)"
        ));
    }
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    let apparmor_restricted =
        std::fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
            .map(|s| s.trim() == "1")
            .unwrap_or(false);
    if apparmor_restricted
        && (stderr.contains("setting up uid map") || stderr.contains("Permission denied"))
    {
        return Err(format!(
            "{stderr} — Ubuntu 24.04+ sets kernel.apparmor_restrict_unprivileged_userns=1 without an AppArmor profile for `{bwrap}`"
        ));
    }
    Err(if stderr.is_empty() {
        format!("`{bwrap} --unshare-user ... true` failed ({})", out.status)
    } else {
        stderr
    })
}

pub(crate) async fn run_doctor(home_dir: &Path) -> anyhow::Result<()> {
    let opts = crate::DOCTOR_OPTIONS
        .try_with(|o| (o.runtime_dir.clone(), o.json))
        .ok();
    let (runtime_dir, json_out) = opts.unwrap_or_else(|| {
        (
            aos_sandbox::microvm::default_runtime_dir_for_vm(),
            false,
        )
    });
    run_doctor_with_options(home_dir, &runtime_dir, json_out).await
}

pub(crate) async fn run_doctor_with_options(
    home_dir: &Path,
    runtime_dir: &Path,
    json_out: bool,
) -> anyhow::Result<()> {
    let path_env = std::env::var_os("PATH");
    let checks = vec![
        ("AGY MCP Config", InstallClient::Agy, home_dir.join(".gemini/config/mcp_config.json")),
        ("AGY Lifecycle Hooks", InstallClient::Agy, home_dir.join(".gemini/config/hooks.json")),
        ("AGY Auto-Allow Rules", InstallClient::Agy, home_dir.join(".gemini/antigravity-cli/settings.json")),
        ("AGY Global Rules", InstallClient::Agy, home_dir.join(".gemini/config/GEMINI.md")),
        ("Claude Code MCP Config", InstallClient::Claude, home_dir.join(".claude.json")),
        ("Claude Code Permissions", InstallClient::Claude, home_dir.join(".claude/settings.json")),
        ("Codex CLI Config", InstallClient::Codex, home_dir.join(".codex/config.toml")),
        ("OpenCode Config", InstallClient::Opencode, home_dir.join(".config/opencode/opencode.json")),
        ("OpenCode Rules", InstallClient::Opencode, home_dir.join(".config/opencode/AGENTS.md")),
        (
            "OpenCode Aegis Plugin",
            InstallClient::Opencode,
            home_dir.join(".config/opencode/plugins/aegis-os.js"),
        ),
        (
            "AGY Runtime Skill",
            InstallClient::Agy,
            home_dir.join(".gemini/config/skills/aegis-os-runtime/SKILL.md"),
        ),
        (
            "Claude Runtime Skill",
            InstallClient::Claude,
            home_dir.join(".claude/skills/aegis-os-runtime/SKILL.md"),
        ),
        (
            "Codex Runtime Skill",
            InstallClient::Codex,
            home_dir.join(".codex/skills/aegis-os-runtime/SKILL.md"),
        ),
        (
            "OpenCode Runtime Skill",
            InstallClient::Opencode,
            home_dir.join(".config/opencode/skills/aegis-os-runtime/SKILL.md"),
        ),
    ];

    let mut integration_rows = Vec::new();
    for (name, client, path) in checks {
        let status = if !path.exists() {
            if is_client_detected(home_dir, client, path_env.as_deref()) {
                "MISSING (Run `aegis-os install`)".to_string()
            } else {
                "SKIPPED (client not detected; pass `--all-clients` to configure)".to_string()
            }
        } else if file_mentions_aegis(&path) {
            "OK (Aegis entry found)".to_string()
        } else {
            "PRESENT (no Aegis entry found)".to_string()
        };
        integration_rows.push((name, status, path));
    }

    let shim_dir = home_dir.join(".aegis").join("bin");
    let shims: Vec<String> = ["claude", "codex", "agy", "opencode", "hermes"]
        .into_iter()
        .filter(|agent| shim_dir.join(agent).is_file())
        .map(str::to_string)
        .collect();
    let shim_first = path_env
        .as_ref()
        .and_then(|path| std::env::split_paths(path).next())
        .map(|first| first == shim_dir || std::fs::canonicalize(&first).ok() == std::fs::canonicalize(&shim_dir).ok())
        .unwrap_or(false);
    let path_shim_order = inspect_path_shim_order(home_dir, path_env.as_deref());

    let mut aegis_binaries = Vec::new();
    if let Some(ref p_env) = path_env {
        let mut seen = std::collections::BTreeSet::new();
        for dir in std::env::split_paths(p_env) {
            if !dir.is_absolute() {
                continue;
            }
            let Ok(canon_dir) = std::fs::canonicalize(&dir) else {
                continue;
            };
            let cand = canon_dir.join("aegis-os");
            if cand.is_file() && seen.insert(cand.clone()) {
                let ver = std::process::Command::new(&cand)
                    .arg("--version")
                    .output()
                    .ok()
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                    .unwrap_or_else(|| "unknown".to_string());
                aegis_binaries.push((cand, ver));
            }
        }
    }

    let disk_space = crate::hooks::fs_disk_space_bytes(home_dir);
    let rust_status = probe_rust_toolchain_status(path_env.as_deref());

    #[cfg(target_os = "linux")]
    let (enforced_ready, enforced_detail) = match aos_sandbox::linux_bwrap_path() {
        Some(bwrap) => match probe_bwrap_live(bwrap) {
            Ok(msg) => (true, msg),
            Err(reason) => (false, format!("BLOCKED ({reason})")),
        },
        None => (false, "BLOCKED (install bubblewrap >= 0.10)".to_string()),
    };
    #[cfg(not(target_os = "linux"))]
    let (enforced_ready, enforced_detail) = if Path::new("/usr/bin/sandbox-exec").exists() {
        (
            true,
            "READY (macOS Seatbelt MVP; shadow cwd, no path remap)".to_string(),
        )
    } else {
        (false, "BLOCKED (/usr/bin/sandbox-exec is missing)".to_string())
    };

    let probe = aos_sandbox::microvm::probe_microvm_host(runtime_dir);

    if json_out {
        let report = serde_json::json!({
            "home_dir": home_dir,
            "runtime_dir": runtime_dir,
            "integrations": integration_rows.iter().map(|(name, status, path)| serde_json::json!({
                "name": name,
                "status": status,
                "path": path,
            })).collect::<Vec<_>>(),
            "enforcement": {
                "shims": shims,
                "shim_dir": shim_dir,
                "shim_first_on_path": shim_first,
                "agent_path_order": path_shim_order,
                "broker": "per-session Unix/TCP control socket started by `aegis-os run`",
            },
            "binary_resolution": aegis_binaries.iter().map(|(path, version)| serde_json::json!({
                "path": path,
                "version": version,
            })).collect::<Vec<_>>(),
            "host_environment": {
                "disk_avail_bytes": disk_space.map(|(a, _)| a),
                "disk_total_bytes": disk_space.map(|(_, t)| t),
                "disk_status": disk_space.map(|(a, t)| format_doctor_disk_status(a, t)).unwrap_or_else(|| "unavailable".to_string()),
                "rust_toolchain": rust_status,
            },
            "enforced_runtime": {
                "ready": enforced_ready,
                "detail": enforced_detail,
            },
            "microvm_optional": {
                "optional": true,
                "note": "Only required for `--isolated` hardware-virtualized MicroVMs; standard local bwrap/seatbelt workflows do not require MicroVM/KVM.",
                "probe": probe,
            },
        });
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    println!("Aegis OS Integration Health Check (`aegis-os doctor`):");
    println!("  Home Dir:    {}", home_dir.display());
    println!("  Runtime Dir: {}", runtime_dir.display());
    for (name, status, path) in &integration_rows {
        println!("  - {:<26} [{}] -> {}", name, status, path.display());
    }

    println!("\nEnforcement & PATH Shim Order:");
    if shims.is_empty() {
        println!(
            "  - mode: unconfined for direct CLI launch (no PATH shims; run `aegis-os install` or launch via `aegis-os run -- <agent>`)"
        );
    } else if shim_first {
        println!(
            "  - mode: enforced available via PATH shim ({})",
            shims.join(", ")
        );
    } else {
        println!(
            "  - mode: shims installed ({}) but {} is not first in PATH",
            shims.join(", "),
            shim_dir.display()
        );
    }
    for entry in &path_shim_order {
        if entry.shim_installed || entry.resolved_first.is_some() {
            let first_str = entry
                .resolved_first
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "not on PATH".to_string());
            println!(
                "  - which {:<10} [{}] -> {}",
                entry.agent, entry.status, first_str
            );
        }
    }
    println!("  - broker: per-session Unix/TCP control socket is started by `aegis-os run`");
    println!(
        "  - l7: base-url routes available for Anthropic / OpenAI / Gemini / DeepSeek / Mistral / Groq / xAI / OpenRouter"
    );
    println!("  - generic https: CONNECT-only domain allowlist (no L7 without opt-in MITM)");

    if !aegis_binaries.is_empty() {
        println!("\nBinary Resolution on PATH:");
        for (cand, ver) in &aegis_binaries {
            println!("  - {} ({})", cand.display(), ver);
        }
    }

    println!("\nHost Environment:");
    match disk_space {
        Some((avail, total)) => {
            println!(
                "  - disk ({}): {}",
                home_dir.display(),
                format_doctor_disk_status(avail, total)
            );
        }
        None => {
            println!("  - disk ({}): unavailable", home_dir.display());
        }
    }
    println!("  - rust toolchain: {}", rust_status);

    println!("\nEnforced Runtime (Phase 1):");
    println!("  - status: {enforced_detail}");
    if enforced_ready {
        println!("  - launch: `aegis-os --workspace . run -- claude`");
    }

    println!("\nHardware-Isolated Runtime (--isolated MicroVM / KVM) [optional]:");
    println!("  - platform: {} ({})", probe.os, probe.arch);
    println!("  - hypervisor [optional]: {}", probe.hypervisor_detail);
    match (&probe.vmm_backend, &probe.vmm_path) {
        (Some(kind), Some(path)) => println!("  - vmm [optional]: {} ({})", kind.as_str(), path.display()),
        _ => println!("  - vmm [optional]: MISSING (only needed for `--isolated`; install vfkit/krunkit on macOS or cloud-hypervisor on Linux)"),
    }
    if cfg!(target_os = "linux") {
        match &probe.virtiofsd_path {
            Some(p) => println!("  - virtiofsd [optional]: {}", p.display()),
            None => println!("  - virtiofsd [optional]: MISSING (only needed for `--isolated` on Linux)"),
        }
    }
    println!(
        "  - vm images ({}) [optional]: {} ({})",
        probe.images_dir.display(),
        if probe.images_ready { "READY" } else { "MISSING" },
        probe.images_detail
    );
    if probe.ready {
        println!("  - status: READY (hardware-isolated Zero-NIC MicroVM)");
        println!("  - launch: `aegis-os --workspace . run --isolated -- claude`");
    } else {
        println!("  - status: NOT READY [optional] (only needed for `--isolated`; standard local workflows do not require MicroVM/KVM)");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_executable_on_path_rejects_relative_and_canonicalizes() {
        let tmp = tempfile::tempdir().unwrap();
        let bin_dir = tmp.path().join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let exe = bin_dir.join("mytool");
        std::fs::write(&exe, b"#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let rel_path = std::ffi::OsStr::new(".");
        assert!(find_executable_on_path("mytool", Some(rel_path)).is_none());

        let joined = std::env::join_paths([Path::new("relative_dir"), bin_dir.as_path()]).unwrap();
        let found = find_executable_on_path("mytool", Some(&joined)).unwrap();
        assert_eq!(found, std::fs::canonicalize(&exe).unwrap());
    }

    #[test]
    fn inspect_path_shim_order_detects_shim_first_and_shadowed() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let shim_dir = home.join(".aegis/bin");
        let real_dir = tmp.path().join("usr_bin");
        std::fs::create_dir_all(&shim_dir).unwrap();
        std::fs::create_dir_all(&real_dir).unwrap();

        let mk_exec = |p: &Path| {
            std::fs::write(p, b"#!/bin/sh\n").unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
        };
        mk_exec(&shim_dir.join("claude"));
        mk_exec(&real_dir.join("claude"));
        mk_exec(&real_dir.join("codex"));

        let shim_first_path =
            std::env::join_paths([shim_dir.as_path(), real_dir.as_path()]).unwrap();
        let entries = inspect_path_shim_order(&home, Some(&shim_first_path));
        assert_eq!(
            entries.iter().find(|e| e.agent == "claude").unwrap().status,
            "shim_first"
        );
        assert_eq!(
            entries.iter().find(|e| e.agent == "codex").unwrap().status,
            "direct_no_shim"
        );

        let shadowed_path =
            std::env::join_paths([real_dir.as_path(), shim_dir.as_path()]).unwrap();
        let shadowed = inspect_path_shim_order(&home, Some(&shadowed_path));
        assert_eq!(
            shadowed.iter().find(|e| e.agent == "claude").unwrap().status,
            "shadowed"
        );
    }
}
