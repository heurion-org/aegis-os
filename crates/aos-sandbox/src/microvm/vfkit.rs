//! macOS Apple Virtualization (`vfkit` / `krunkit`) command-line builder & REST lifecycle client.

use anyhow::{bail, Context};
use aos_guest_init::{GUEST_CONTROL_VSOCK_PORT, GUEST_EGRESS_VSOCK_PORT};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

const VMM_REST_IO_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_VMM_REST_RESPONSE_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VfkitFlavor {
    Vfkit,
    Krunkit,
}

/// Host directory exposed to the guest via `vfkit` / `krunkit` `virtio-fs`.
///
/// Note: upstream `vfkit` CLI rejects `,readonly` / `readOnly=true` options on
/// `--device virtio-fs` (`unknown option for virtio-fs devices`), so read-only
/// enforcement for `aegis_ro` relies on `aos-guest-init` mounting it with
/// `MS_RDONLY` inside the guest rather than an invalid CLI flag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VfkitMountSpec {
    pub shared_dir: PathBuf,
    pub mount_tag: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VfkitLaunchSpec {
    pub flavor: VfkitFlavor,
    pub cpus: u32,
    pub memory_mb: u64,
    pub kernel: PathBuf,
    pub initrd: PathBuf,
    pub cmdline: String,
    pub serial_log: PathBuf,
    pub rest_sock: PathBuf,
    pub exec_vsock_sock: PathBuf,
    pub egress_vsock_sock: PathBuf,
    pub mounts: Vec<VfkitMountSpec>,
}

fn validate_vmm_path_or_tag(label: &str, value: &str) -> anyhow::Result<()> {
    if value.is_empty() {
        bail!("vfkit argument '{label}' must not be empty");
    }
    if value.chars().any(|c| matches!(c, ',' | '\n' | '\r' | '\0')) {
        bail!("vfkit argument '{label}' contains forbidden delimiter or control character");
    }
    Ok(())
}

fn validate_vmm_cmdline(cmdline: &str) -> anyhow::Result<()> {
    if cmdline.chars().any(|c| matches!(c, ',' | '\n' | '\r' | '\0')) {
        bail!("vfkit kernel cmdline contains forbidden delimiter or control character");
    }
    Ok(())
}

/// Builds `vfkit` / `krunkit` launch flags with zero virtual network interfaces (`virtio-net` omitted),
/// strict `virtio-fs` shared directory allowlist, and two `virtio-vsock` bridges (`10700` control,
/// `18080` host egress proxy), validating all path/tag arguments against option delimiters.
pub fn try_build_vfkit_args(spec: &VfkitLaunchSpec) -> anyhow::Result<Vec<String>> {
    let kernel = spec.kernel.display().to_string();
    let initrd = spec.initrd.display().to_string();
    let serial_log = spec.serial_log.display().to_string();
    let exec_vsock = spec.exec_vsock_sock.display().to_string();
    let egress_vsock = spec.egress_vsock_sock.display().to_string();
    let rest_sock = spec.rest_sock.display().to_string();

    validate_vmm_path_or_tag("kernel", &kernel)?;
    validate_vmm_path_or_tag("initrd", &initrd)?;
    validate_vmm_cmdline(&spec.cmdline)?;
    validate_vmm_path_or_tag("serial_log", &serial_log)?;
    validate_vmm_path_or_tag("exec_vsock_sock", &exec_vsock)?;
    validate_vmm_path_or_tag("egress_vsock_sock", &egress_vsock)?;
    validate_vmm_path_or_tag("rest_sock", &rest_sock)?;

    let mut args = vec![
        "--cpus".to_string(),
        spec.cpus.max(1).to_string(),
        "--memory".to_string(),
        spec.memory_mb.max(256).to_string(),
        "--bootloader".to_string(),
        format!("linux,kernel={kernel},initrd={initrd},cmdline={}", spec.cmdline),
        "--device".to_string(),
        "virtio-rng".to_string(),
        "--device".to_string(),
        format!("virtio-serial,logFilePath={serial_log}"),
    ];

    for m in &spec.mounts {
        let shared_dir = m.shared_dir.display().to_string();
        validate_vmm_path_or_tag("mount.shared_dir", &shared_dir)?;
        validate_vmm_path_or_tag("mount.mount_tag", &m.mount_tag)?;
        args.push("--device".to_string());
        args.push(format!(
            "virtio-fs,sharedDir={shared_dir},mountTag={}",
            m.mount_tag
        ));
    }

    // Port 10700: guest `aos-guest-init` listens on AF_VSOCK; host connects via `exec.s` (`connect`).
    args.push("--device".to_string());
    args.push(format!(
        "virtio-vsock,port={GUEST_CONTROL_VSOCK_PORT},socketURL={exec_vsock},connect"
    ));

    // Port 18080: host `spawn_host_bridge` listens on `egress.s`; guest connects out (`listen`).
    args.push("--device".to_string());
    args.push(format!(
        "virtio-vsock,port={GUEST_EGRESS_VSOCK_PORT},socketURL={egress_vsock},listen"
    ));

    args.push("--restful-uri".to_string());
    args.push(format!("unix://{rest_sock}"));
    Ok(args)
}

/// Builds `vfkit` / `krunkit` launch flags with zero virtual network interfaces (`virtio-net` omitted),
/// strict `virtio-fs` shared directory allowlist, and two `virtio-vsock` bridges (`10700` control,
/// `18080` host egress proxy).
pub fn build_vfkit_args(spec: &VfkitLaunchSpec) -> Vec<String> {
    try_build_vfkit_args(spec).expect("invalid vfkit launch specification")
}

/// Calls `vfkit` / `krunkit` `--restful-uri` control socket (`POST /vm/state` -> `"Pause"` / `"Resume"` / `"HardStop"`).
pub async fn vfkit_set_vm_state(rest_sock: &Path, state: &str) -> anyhow::Result<()> {
    let mut stream = tokio::time::timeout(VMM_REST_IO_TIMEOUT, UnixStream::connect(rest_sock))
        .await
        .with_context(|| format!("timed out connecting to VMM REST socket {}", rest_sock.display()))?
        .with_context(|| format!("connecting to VMM REST socket {}", rest_sock.display()))?;
    let body = serde_json::json!({ "state": state }).to_string();
    let req = format!(
        "POST /vm/state HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    tokio::time::timeout(VMM_REST_IO_TIMEOUT, async {
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await?;
        Ok::<_, std::io::Error>(())
    })
    .await
    .context("timed out writing VMM REST state request")??;

    let mut resp = Vec::new();
    tokio::time::timeout(
        VMM_REST_IO_TIMEOUT,
        (&mut stream)
            .take(MAX_VMM_REST_RESPONSE_BYTES as u64)
            .read_to_end(&mut resp),
    )
    .await
    .context("timed out reading VMM REST state response")??;
    let head = String::from_utf8_lossy(&resp);
    let status_line = head.lines().next().unwrap_or("");
    if !status_line.contains(" 200") && !status_line.contains(" 202") && !status_line.contains(" 204") {
        bail!("VMM state transition '{state}' failed: {status_line}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_spec(cmdline: &str) -> VfkitLaunchSpec {
        VfkitLaunchSpec {
            flavor: VfkitFlavor::Vfkit,
            cpus: 2,
            memory_mb: 512,
            kernel: PathBuf::from("/vm/vmlinuz"),
            initrd: PathBuf::from("/vm/initrd"),
            cmdline: cmdline.to_string(),
            serial_log: PathBuf::from("/tmp/serial.log"),
            rest_sock: PathBuf::from("/tmp/rest.s"),
            exec_vsock_sock: PathBuf::from("/tmp/exec.s"),
            egress_vsock_sock: PathBuf::from("/tmp/egress.s"),
            mounts: vec![VfkitMountSpec {
                shared_dir: PathBuf::from("/tmp/ws"),
                mount_tag: "aegis_ws".to_string(),
            }],
        }
    }

    #[test]
    fn validate_vmm_cmdline_rejects_commas_and_control_chars() {
        assert!(try_build_vfkit_args(&sample_spec("console=hvc0 rdinit=/init quiet")).is_ok());
        for bad in [
            "console=hvc0,initrd=/evil",
            "console=hvc0,115200",
            "console=hvc0\nevil=1",
            "console=hvc0\revil=1",
            "console=hvc0\0evil=1",
        ] {
            let err = try_build_vfkit_args(&sample_spec(bad)).unwrap_err();
            assert!(
                err.to_string().contains("forbidden"),
                "unexpected error for {bad:?}: {err}"
            );
        }
    }
}
