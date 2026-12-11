//! Linux KVM (`cloud-hypervisor` + `virtiofsd`) command-line builders & HTTP REST lifecycle client.

use anyhow::{bail, Context};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

const VMM_REST_IO_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_VMM_REST_RESPONSE_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudHvMountSpec {
    pub tag: String,
    pub socket: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudHvLaunchSpec {
    pub cpus: u32,
    pub memory_mb: u64,
    pub kernel: PathBuf,
    pub initramfs: PathBuf,
    pub cmdline: String,
    pub api_sock: PathBuf,
    pub serial_log: PathBuf,
    pub vsock_mux_sock: PathBuf,
    pub vsock_cid: u32,
    pub fs_mounts: Vec<CloudHvMountSpec>,
}

fn validate_vmm_path_or_tag(label: &str, value: &str) -> anyhow::Result<()> {
    if value.is_empty() {
        bail!("cloud-hypervisor argument '{label}' must not be empty");
    }
    if value.chars().any(|c| matches!(c, ',' | '\n' | '\r' | '\0')) {
        bail!("cloud-hypervisor argument '{label}' contains forbidden delimiter or control character");
    }
    Ok(())
}

fn validate_vmm_cmdline(cmdline: &str) -> anyhow::Result<()> {
    if cmdline.chars().any(|c| matches!(c, '\n' | '\r' | '\0')) {
        bail!("cloud-hypervisor kernel cmdline contains forbidden control character");
    }
    Ok(())
}

pub fn try_build_virtiofsd_args_with_readonly(
    sock: &Path,
    shared_dir: &Path,
    readonly: bool,
) -> anyhow::Result<Vec<String>> {
    let sock_str = sock.display().to_string();
    let shared_str = shared_dir.display().to_string();
    validate_vmm_path_or_tag("virtiofsd.socket_path", &sock_str)?;
    validate_vmm_path_or_tag("virtiofsd.shared_dir", &shared_str)?;
    let mut args = vec![
        "--socket-path".to_string(),
        sock_str,
        "--shared-dir".to_string(),
        shared_str,
        "--cache".to_string(),
        "auto".to_string(),
    ];
    if readonly {
        args.push("--readonly".to_string());
    }
    Ok(args)
}

pub fn try_build_virtiofsd_args(sock: &Path, shared_dir: &Path) -> anyhow::Result<Vec<String>> {
    try_build_virtiofsd_args_with_readonly(sock, shared_dir, false)
}

pub fn build_virtiofsd_args(sock: &Path, shared_dir: &Path) -> Vec<String> {
    try_build_virtiofsd_args(sock, shared_dir).expect("invalid virtiofsd launch arguments")
}

/// Builds `cloud-hypervisor` launch flags with `--memory ...,shared=on` for `virtiofsd`,
/// zero `--net` virtual network devices, and `--vsock` mux for guest control + egress,
/// validating all path/tag arguments against option delimiters.
pub fn try_build_cloud_hypervisor_args(spec: &CloudHvLaunchSpec) -> anyhow::Result<Vec<String>> {
    let api_sock = spec.api_sock.display().to_string();
    let kernel = spec.kernel.display().to_string();
    let initramfs = spec.initramfs.display().to_string();
    let serial_log = spec.serial_log.display().to_string();
    let vsock_mux = spec.vsock_mux_sock.display().to_string();

    validate_vmm_path_or_tag("api_sock", &api_sock)?;
    validate_vmm_path_or_tag("kernel", &kernel)?;
    validate_vmm_path_or_tag("initramfs", &initramfs)?;
    validate_vmm_cmdline(&spec.cmdline)?;
    validate_vmm_path_or_tag("serial_log", &serial_log)?;
    validate_vmm_path_or_tag("vsock_mux_sock", &vsock_mux)?;

    let mut args = vec![
        "--api-socket".to_string(),
        api_sock,
        "--cpus".to_string(),
        format!("boot={}", spec.cpus.max(1)),
        "--memory".to_string(),
        format!("size={}M,shared=on", spec.memory_mb.max(256)),
        "--kernel".to_string(),
        kernel,
        "--initramfs".to_string(),
        initramfs,
        "--cmdline".to_string(),
        spec.cmdline.clone(),
        "--serial".to_string(),
        format!("file={serial_log}"),
        "--console".to_string(),
        "off".to_string(),
        "--rng".to_string(),
        "src=/dev/urandom".to_string(),
    ];

    if !spec.fs_mounts.is_empty() {
        args.push("--fs".to_string());
        for m in &spec.fs_mounts {
            let sock = m.socket.display().to_string();
            validate_vmm_path_or_tag("fs_mount.tag", &m.tag)?;
            validate_vmm_path_or_tag("fs_mount.socket", &sock)?;
            args.push(format!(
                "tag={},socket={sock},num_queues=1,queue_size=512",
                m.tag
            ));
        }
    }

    args.push("--vsock".to_string());
    args.push(format!("cid={},socket={vsock_mux}", spec.vsock_cid));
    Ok(args)
}

/// Builds `cloud-hypervisor` launch flags with `--memory ...,shared=on` for `virtiofsd`,
/// zero `--net` virtual network devices, and `--vsock` mux for guest control + egress.
pub fn build_cloud_hypervisor_args(spec: &CloudHvLaunchSpec) -> Vec<String> {
    try_build_cloud_hypervisor_args(spec).expect("invalid cloud-hypervisor launch specification")
}

/// Sends a PUT action to Cloud Hypervisor's `--api-socket` (`/api/v1/vm.pause`, `vm.resume`, `vm.shutdown`).
pub async fn cloud_hv_api_put(api_sock: &Path, action_path: &str) -> anyhow::Result<()> {
    let mut stream = tokio::time::timeout(VMM_REST_IO_TIMEOUT, UnixStream::connect(api_sock))
        .await
        .with_context(|| {
            format!(
                "timed out connecting to cloud-hypervisor API socket {}",
                api_sock.display()
            )
        })?
        .with_context(|| {
            format!(
                "connecting to cloud-hypervisor API socket {}",
                api_sock.display()
            )
        })?;
    let req = format!(
        "PUT {action_path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    tokio::time::timeout(VMM_REST_IO_TIMEOUT, async {
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await?;
        Ok::<_, std::io::Error>(())
    })
    .await
    .context("timed out writing cloud-hypervisor API request")??;

    let mut resp = Vec::new();
    tokio::time::timeout(
        VMM_REST_IO_TIMEOUT,
        (&mut stream)
            .take(MAX_VMM_REST_RESPONSE_BYTES as u64)
            .read_to_end(&mut resp),
    )
    .await
    .context("timed out reading cloud-hypervisor API response")??;
    let head = String::from_utf8_lossy(&resp);
    let status_line = head.lines().next().unwrap_or("");
    if !status_line.contains(" 200") && !status_line.contains(" 204") {
        bail!("cloud-hypervisor API PUT {action_path} failed: {status_line}");
    }
    Ok(())
}
