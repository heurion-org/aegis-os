//! Aegis OS MicroVM Guest PID-1 / Unix Harness Entrypoint (`aegis-guest-init`).

use anyhow::{bail, Context};
use aos_guest_init::{GuestBootConfig, DEFAULT_GUEST_PROXY_PORT};
#[cfg(any(target_os = "linux", test))]
use std::path::Path;
use std::path::PathBuf;

#[cfg(any(target_os = "linux", test))]
fn write_dmesg_restrict_at(path: &Path) -> anyhow::Result<()> {
    std::fs::write(path, b"1\n").with_context(|| {
        format!(
            "writing 1 to {} to restrict unprivileged dmesg access",
            path.display()
        )
    })
}

#[cfg(target_os = "linux")]
fn mask_proc_cmdline_pid1() -> anyhow::Result<()> {
    // SAFETY: `/dev/null` and `/proc/cmdline` are static NUL-terminated strings; NULL fstype/data are valid for bind mounts.
    let rc_bind = unsafe {
        libc::mount(
            c"/dev/null".as_ptr(),
            c"/proc/cmdline".as_ptr(),
            std::ptr::null(),
            libc::MS_BIND | libc::MS_RDONLY,
            std::ptr::null(),
        )
    };
    if rc_bind != 0 {
        let err = std::io::Error::last_os_error();
        eprintln!("aegis-guest-init PID 1 error: failed to bind-mount /dev/null over /proc/cmdline: {err}");
        bail!("failed to mask /proc/cmdline with /dev/null: {err}");
    }
    // SAFETY: `/proc/cmdline` is a static NUL-terminated string; NULL source/fstype/data are valid for MS_BIND | MS_REMOUNT.
    let rc_remount = unsafe {
        libc::mount(
            std::ptr::null(),
            c"/proc/cmdline".as_ptr(),
            std::ptr::null(),
            libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY,
            std::ptr::null(),
        )
    };
    if rc_remount != 0 {
        let err = std::io::Error::last_os_error();
        eprintln!("aegis-guest-init PID 1 error: failed to remount /proc/cmdline read-only: {err}");
        bail!("failed to remount masked /proc/cmdline read-only: {err}");
    }
    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--pid1") || std::process::id() == 1 {
        #[cfg(target_os = "linux")]
        {
            async fn run_pid1() -> anyhow::Result<()> {
                aos_guest_init::bootstrap_linux_early()?;
                if let Err(err) =
                    write_dmesg_restrict_at(Path::new("/proc/sys/kernel/dmesg_restrict"))
                {
                    eprintln!("aegis-guest-init PID 1 error: {err:#}");
                    return Err(err);
                }
                let cmdline = std::fs::read_to_string("/proc/cmdline")
                    .context("reading /proc/cmdline in MicroVM guest")?;
                let cfg = GuestBootConfig::from_kernel_cmdline(&cmdline)?;
                // Mask /proc/cmdline so non-root guest processes cannot read boot tokens.
                mask_proc_cmdline_pid1()?;
                aos_guest_init::mount_linux_virtiofs_shares(&cfg)?;
                let mut sigchld =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::child())
                        .context("installing SIGCHLD zombie reaper in PID 1")?;
                let reaper = tokio::spawn(async move {
                    while sigchld.recv().await.is_some() {
                        for _ in 0..5 {
                            if !aos_guest_init::has_active_direct_children() {
                                let mut status: libc::c_int = 0;
                                // SAFETY: `&mut status` is a valid `c_int` out-pointer for non-blocking zombie reaping.
                                while unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) } > 0
                                {
                                }
                                break;
                            }
                            let si_pid = {
                                // SAFETY: `libc::siginfo_t` is a C POD struct valid when zero-initialized.
                                let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
                                // SAFETY: `&mut info` is a valid writable `siginfo_t` buffer.
                                let rc = unsafe {
                                    libc::waitid(
                                        libc::P_ALL,
                                        0,
                                        &mut info,
                                        libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                                    )
                                };
                                if rc == 0 {
                                    // SAFETY: `waitid` succeeded and populated `info.si_pid()`.
                                    unsafe { info.si_pid() }
                                } else {
                                    0
                                }
                            };
                            if si_pid <= 0 {
                                break;
                            }
                            if !aos_guest_init::is_direct_child_pid(si_pid as u32) {
                                let mut status: libc::c_int = 0;
                                // SAFETY: `si_pid > 0` and `&mut status` is a valid `c_int` out-pointer.
                                unsafe {
                                    libc::waitpid(si_pid, &mut status, libc::WNOHANG);
                                }
                                continue;
                            }
                            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                        }
                    }
                });
                let res = aos_guest_init::serve_guest_vsock(cfg).await;
                reaper.abort();
                res?;
                Ok(())
            }
            if let Err(err) = run_pid1().await {
                eprintln!("aegis-guest-init PID 1 fatal: {err:#}");
            }
            // SAFETY: running as PID 1 inside MicroVM; `sync` and `reboot(RB_POWER_OFF)` cleanly power down the guest.
            unsafe {
                libc::sync();
                libc::reboot(libc::RB_POWER_OFF);
            }
            return Ok(());
        }
        #[cfg(not(target_os = "linux"))]
        {
            bail!("--pid1 is only supported inside a Linux MicroVM guest");
        }
    }

    let mut exec_sock: Option<PathBuf> = None;
    let mut egress_sock: Option<PathBuf> = None;
    let mut auth_token: Option<String> = None;
    let mut bridge_token: Option<String> = None;
    let mut ws_dest = PathBuf::from(".");
    let mut home_dest = PathBuf::from("/tmp/aegis-guest-home");
    let mut ro_dest = PathBuf::from("/tmp/aegis-guest-ro");
    let mut pub_dest = PathBuf::from("/tmp/aegis-guest-pub");
    let mut proxy_bind = format!("127.0.0.1:{DEFAULT_GUEST_PROXY_PORT}");

    let mut idx = 1usize;
    while idx < args.len() {
        let take_next = |i: &mut usize, flag: &str| -> anyhow::Result<String> {
            *i += 1;
            args.get(*i)
                .cloned()
                .with_context(|| format!("{flag} requires a value"))
        };
        match args[idx].as_str() {
            "--unix-exec" => exec_sock = Some(PathBuf::from(take_next(&mut idx, "--unix-exec")?)),
            "--unix-egress" => {
                egress_sock = Some(PathBuf::from(take_next(&mut idx, "--unix-egress")?))
            }
            "--auth-token" => auth_token = Some(take_next(&mut idx, "--auth-token")?),
            "--bridge-token" => bridge_token = Some(take_next(&mut idx, "--bridge-token")?),
            "--ws-dest" => ws_dest = PathBuf::from(take_next(&mut idx, "--ws-dest")?),
            "--home-dest" => home_dest = PathBuf::from(take_next(&mut idx, "--home-dest")?),
            "--ro-dest" => ro_dest = PathBuf::from(take_next(&mut idx, "--ro-dest")?),
            "--pub-dest" => pub_dest = PathBuf::from(take_next(&mut idx, "--pub-dest")?),
            "--proxy-bind" => proxy_bind = take_next(&mut idx, "--proxy-bind")?,
            "--help" | "-h" => {
                println!(
                    "aegis-guest-init (--pid1 | --unix-exec <sock> --auth-token <tok> [--unix-egress <sock>] [--bridge-token <tok>] [--ws-dest <dir>] [--home-dest <dir>])"
                );
                return Ok(());
            }
            other => bail!("unknown argument '{other}'"),
        }
        idx += 1;
    }

    let exec_sock = exec_sock.context("pass --pid1 or --unix-exec <sock>")?;
    let auth_token = auth_token.context("--auth-token is required with --unix-exec")?;
    let cfg = GuestBootConfig {
        ws_dest,
        home_dest,
        ro_dest,
        pub_dest,
        host_ro_dest: None,
        auth_token,
        bridge_token,
        proxy_port: DEFAULT_GUEST_PROXY_PORT,
    };
    let (_addr, handle) =
        aos_guest_init::serve_guest_unix(&exec_sock, egress_sock, &proxy_bind, cfg).await?;
    handle.await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_dmesg_restrict_writes_one_newline_and_fails_when_missing() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("dmesg_restrict");
        write_dmesg_restrict_at(&target).unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "1\n");

        let missing = tmp.path().join("nonexistent_dir/dmesg_restrict");
        assert!(write_dmesg_restrict_at(&missing).is_err());
    }
}
