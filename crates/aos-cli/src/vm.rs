//! Local MicroVM runtime management (`aegis-os vm status|pull|verify`).

use crate::installer;
use anyhow::{bail, Context};
use aos_sandbox::microvm::{
    default_vm_images_dir, host_vm_arch, probe_microvm_host, verify_cached_vm_images,
    MicroVmHostProbe, VerifiedVmImages, VmImageManifest,
};
use clap::Subcommand;
use sha2::{Digest, Sha256};
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

const MAX_MANIFEST_BYTES: usize = 256 * 1024;
const MAX_KERNEL_BYTES: usize = 128 * 1024 * 1024;
const MAX_INITRAMFS_BYTES: usize = 256 * 1024 * 1024;

#[derive(Debug, Clone, Subcommand)]
pub(crate) enum VmAction {
    /// Inspect host hypervisor, VMM backend, and cached MicroVM image verification status.
    Status {
        /// Output machine-readable JSON diagnostics.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Download or import SHA-256 verified kernel + initramfs images for this host architecture.
    Pull {
        /// Release tag (defaults to the current CLI version tag).
        #[arg(long)]
        tag: Option<String>,
        /// Import manifest.json, kernel, initramfs, and optional .sig files from a local directory.
        #[arg(long)]
        from_dir: Option<PathBuf>,
        /// Replace an already verified cached VM image bundle.
        #[arg(long, default_value_t = false)]
        force: bool,
    },
    /// Verify cached MicroVM kernel & initramfs integrity without network access.
    Verify,
}

pub(crate) async fn handle_vm_command(action: VmAction, runtime_dir: &Path) -> anyhow::Result<()> {
    match action {
        VmAction::Status { json } => {
            let probe = probe_microvm_host(runtime_dir);
            let out = render_vm_status(&probe, json)?;
            println!("{out}");
            Ok(())
        }
        VmAction::Pull {
            tag,
            from_dir,
            force,
        } => {
            let verified =
                pull_vm_images(runtime_dir, tag.as_deref(), from_dir.as_deref(), force)?;
            println!(
                "Verified MicroVM images installed at {} (version={}, arch={})",
                verified.dir.display(),
                verified.manifest.version,
                verified.manifest.arch
            );
            println!("  kernel:    {}", verified.kernel_path.display());
            println!("  initramfs: {}", verified.initramfs_path.display());
            Ok(())
        }
        VmAction::Verify => {
            let images_dir = default_vm_images_dir(runtime_dir);
            let verified = verify_cached_vm_images(&images_dir)?;
            println!(
                "MicroVM images verified at {} (version={}, arch={})",
                verified.dir.display(),
                verified.manifest.version,
                verified.manifest.arch
            );
            println!(
                "  kernel:    {} (sha256:{})",
                verified.kernel_path.display(),
                verified.manifest.kernel_sha256
            );
            println!(
                "  initramfs: {} (sha256:{})",
                verified.initramfs_path.display(),
                verified.manifest.initramfs_sha256
            );
            Ok(())
        }
    }
}

pub(crate) fn render_vm_status(probe: &MicroVmHostProbe, json: bool) -> anyhow::Result<String> {
    if json {
        return Ok(serde_json::to_string_pretty(probe)?);
    }

    let mut lines = Vec::new();
    lines.push(format!(
        "Aegis OS MicroVM Host Diagnostics ({} / {})",
        probe.os, probe.arch
    ));
    lines.push(format!("  hypervisor:  {}", probe.hypervisor_detail));
    match (&probe.vmm_backend, &probe.vmm_path) {
        (Some(kind), Some(path)) => {
            lines.push(format!("  vmm:         {} ({})", kind.as_str(), path.display()))
        }
        _ => lines.push(
            "  vmm:         MISSING (install vfkit/krunkit on macOS or cloud-hypervisor on Linux)"
                .to_string(),
        ),
    }
    if probe.os == "linux" {
        match &probe.virtiofsd_path {
            Some(p) => lines.push(format!("  virtiofsd:   {}", p.display())),
            None => lines.push("  virtiofsd:   MISSING (required for virtio-fs mounts)".to_string()),
        }
    }
    lines.push(format!(
        "  images ({}): {} ({})",
        probe.images_dir.display(),
        if probe.images_ready {
            "READY"
        } else {
            "MISSING"
        },
        probe.images_detail
    ));
    lines.push(format!(
        "  status:      {}",
        if probe.ready {
            "READY (hardware-isolated Zero-NIC MicroVM)"
        } else {
            "NOT READY (fail-closed; install VMM and run `aegis-os vm pull`)"
        }
    ));
    Ok(lines.join("\n"))
}

fn ensure_not_symlink(path: &Path) -> anyhow::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!("refusing symlink path {}", path.display());
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err).with_context(|| format!("inspecting path {}", path.display())),
    }
}

fn read_regular_file_limited(path: &Path, max_bytes: usize) -> anyhow::Result<Vec<u8>> {
    let meta = std::fs::symlink_metadata(path)
        .with_context(|| format!("missing VM bundle file {}", path.display()))?;
    if meta.file_type().is_symlink() {
        bail!("refusing symlinked VM bundle file {}", path.display());
    }
    if !meta.file_type().is_file() {
        bail!("VM bundle path {} is not a regular file", path.display());
    }
    if meta.len() as usize > max_bytes {
        bail!(
            "VM bundle file {} exceeds size limit ({} > {} bytes)",
            path.display(),
            meta.len(),
            max_bytes
        );
    }
    std::fs::read(path).with_context(|| format!("reading {}", path.display()))
}

fn write_regular_file_0644(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    ensure_not_symlink(path)?;
    if path.exists() {
        std::fs::remove_file(path)
            .with_context(|| format!("removing previous file {}", path.display()))?;
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o644);
    }
    let mut f = opts
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

fn download_bytes(url: &str, max_bytes: usize) -> anyhow::Result<Vec<u8>> {
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(std::time::Duration::from_secs(15))
        .timeout_read(std::time::Duration::from_secs(120))
        .build();
    match agent.get(url).call() {
        Ok(resp) => {
            let mut reader = resp.into_reader().take((max_bytes + 1) as u64);
            let mut buf = Vec::new();
            reader
                .read_to_end(&mut buf)
                .with_context(|| format!("reading response from {url}"))?;
            if buf.len() > max_bytes {
                bail!("download from {url} exceeded max size ({max_bytes} bytes)");
            }
            Ok(buf)
        }
        Err(ureq::Error::Status(404, _)) => {
            if url.ends_with(".sig") {
                bail!(
                    "failed downloading signature {url} (HTTP 404 Not Found): release/mirror is missing the OpenSSH `.sig` signature file. Verify `--tag` matches a signed MicroVM release, or import a local verified bundle via `aegis-os vm pull --from-dir <dir>`."
                );
            }
            bail!(
                "failed downloading {url} (HTTP 404 Not Found): verify `--tag` exists and includes MicroVM assets for this architecture, or pass `--from-dir <dir>`."
            );
        }
        Err(err) => bail!("failed downloading {url}: {err}"),
    }
}

fn normalize_tag(tag: Option<&str>) -> anyhow::Result<String> {
    let raw = tag
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(env!("CARGO_PKG_VERSION"));
    let normalized = if raw.starts_with('v') {
        raw.to_string()
    } else {
        format!("v{raw}")
    };
    crate::installer::validate_release_tag(&normalized)?;
    Ok(normalized)
}

fn is_loopback_http_url(url: &str) -> bool {
    let Some(rest) = url
        .get(..7)
        .filter(|p| p.eq_ignore_ascii_case("http://"))
        .map(|_| &url[7..])
    else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((inside, after_bracket)) = after_open.split_once(']') else {
            return false;
        };
        if !after_bracket.is_empty() {
            let Some(port_str) = after_bracket.strip_prefix(':') else {
                return false;
            };
            if port_str.is_empty() || port_str.parse::<u16>().is_err() {
                return false;
            }
        }
        return inside
            .parse::<std::net::Ipv6Addr>()
            .is_ok_and(|ip| ip.is_loopback());
    }
    let host = match authority.rsplit_once(':') {
        Some((h, port_str)) if !port_str.is_empty() && port_str.parse::<u16>().is_ok() => h,
        Some(_) => return false,
        None => authority,
    };
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|ip| ip.is_loopback())
}

fn validate_vm_image_base_url(url: &str) -> anyhow::Result<()> {
    if let Some(rest) = url
        .get(..8)
        .filter(|p| p.eq_ignore_ascii_case("https://"))
        .map(|_| &url[8..])
    {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if !authority.is_empty() && !authority.contains('@') {
            return Ok(());
        }
        bail!("invalid AOS_VM_IMAGE_BASE_URL '{url}'");
    }
    if is_loopback_http_url(url) {
        return Ok(());
    }
    bail!("AOS_VM_IMAGE_BASE_URL must use https:// for non-loopback URLs (got '{url}')");
}

fn resolve_vm_image_base_url_with(
    tag: Option<&str>,
    custom_override: Option<&str>,
) -> anyhow::Result<String> {
    let normalized = normalize_tag(tag)?;
    if let Some(custom) = custom_override.map(str::trim).filter(|s| !s.is_empty()) {
        let trimmed = custom.trim_end_matches('/').to_string();
        validate_vm_image_base_url(&trimmed)?;
        return Ok(trimmed);
    }
    Ok(format!(
        "https://github.com/heurion-org/aegis-os/releases/download/{normalized}"
    ))
}

fn resolve_vm_image_base_url(tag: Option<&str>) -> anyhow::Result<String> {
    let custom = aos_core::security::env_var_with_legacy(
        "AOS_VM_IMAGE_BASE_URL",
        "AEGIS_VM_IMAGE_BASE_URL",
    );
    resolve_vm_image_base_url_with(tag, custom.as_deref())
}

fn vm_require_signature_from_env() -> bool {
    aos_core::security::env_var_with_legacy(
        "AOS_VM_REQUIRE_SIGNATURE",
        "AEGIS_VM_REQUIRE_SIGNATURE",
    )
    .is_some_and(|v| {
        let t = v.trim();
        t == "1" || t.eq_ignore_ascii_case("true")
    })
}

fn ensure_safe_rel_name(raw: &str) -> anyhow::Result<&str> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed == "."
        || trimmed == ".."
    {
        bail!("unsafe VM image filename '{raw}'");
    }
    Ok(trimmed)
}

fn maybe_verify_sig_bytes(
    label: &str,
    payload_bytes: &[u8],
    sig_bytes: Option<&[u8]>,
    require_sig: bool,
    work_dir: &Path,
) -> anyhow::Result<()> {
    let Some(sig) = sig_bytes else {
        if require_sig {
            bail!("missing required OpenSSH signature for {label}");
        }
        return Ok(());
    };
    let safe_name = label.replace(['/', '\\'], "_");
    let data_path = work_dir.join(&safe_name);
    let sig_path = work_dir.join(format!("{safe_name}.sig"));
    write_regular_file_0644(&data_path, payload_bytes)?;
    write_regular_file_0644(&sig_path, sig)?;
    installer::verify_openssh_signature(&data_path, &sig_path, work_dir)
        .with_context(|| format!("verifying OpenSSH signature for {label}"))
}

fn verify_sha256_matches(label: &str, bytes: &[u8], expected_hex: &str) -> anyhow::Result<()> {
    let expected = expected_hex
        .trim()
        .strip_prefix("sha256:")
        .unwrap_or(expected_hex.trim())
        .to_ascii_lowercase();
    let actual = hex::encode(Sha256::digest(bytes));
    if actual != expected {
        bail!("SHA-256 mismatch for {label}: expected {expected}, actual {actual}");
    }
    Ok(())
}

pub(crate) fn pull_vm_images(
    runtime_dir: &Path,
    tag: Option<&str>,
    from_dir: Option<&Path>,
    force: bool,
) -> anyhow::Result<VerifiedVmImages> {
    pull_vm_images_with_base(runtime_dir, tag, from_dir, force, None)
}

fn pull_vm_images_with_base(
    runtime_dir: &Path,
    tag: Option<&str>,
    from_dir: Option<&Path>,
    force: bool,
    base_url_override: Option<&str>,
) -> anyhow::Result<VerifiedVmImages> {
    let requested_tag = match tag {
        Some(t) => Some(normalize_tag(Some(t))?),
        None => None,
    };
    ensure_not_symlink(runtime_dir)?;
    let images_root = runtime_dir.join("vm-images");
    ensure_not_symlink(&images_root)?;
    let dest_dir = default_vm_images_dir(runtime_dir);
    ensure_not_symlink(&dest_dir)?;

    if !force && dest_dir.exists() {
        if let Ok(cached) = verify_cached_vm_images(&dest_dir) {
            let tag_matches = requested_tag.as_deref().is_none_or(|req| {
                cached.manifest.version.trim_start_matches('v') == req.trim_start_matches('v')
            });
            if tag_matches {
                return Ok(cached);
            }
        }
    }

    let arch = host_vm_arch();
    let sig_stage = tempfile::tempdir().context("creating temporary signature staging dir")?;

    let (manifest_bytes, manifest_sig, kernel_bytes, kernel_sig, initrd_bytes, initrd_sig, manifest) =
        if let Some(src_dir) = from_dir {
            let src_meta = std::fs::symlink_metadata(src_dir)
                .with_context(|| format!("inspecting source VM dir {}", src_dir.display()))?;
            if src_meta.file_type().is_symlink() || !src_meta.file_type().is_dir() {
                bail!("--from-dir {} must be a real non-symlink directory", src_dir.display());
            }
            let manifest_path = src_dir.join("manifest.json");
            let m_bytes = read_regular_file_limited(&manifest_path, MAX_MANIFEST_BYTES)?;
            let manifest: VmImageManifest = serde_json::from_slice(&m_bytes)
                .with_context(|| format!("parsing {}", manifest_path.display()))?;
            if manifest.arch != arch {
                bail!(
                    "manifest arch '{}' does not match host arch '{arch}'",
                    manifest.arch
                );
            }
            let k_name = ensure_safe_rel_name(&manifest.kernel_file)?.to_string();
            let i_name = ensure_safe_rel_name(&manifest.initramfs_file)?.to_string();

            let k_bytes = read_regular_file_limited(&src_dir.join(&k_name), MAX_KERNEL_BYTES)?;
            let i_bytes =
                read_regular_file_limited(&src_dir.join(&i_name), MAX_INITRAMFS_BYTES)?;

            let read_opt_sig = |name: &str| -> anyhow::Result<Option<Vec<u8>>> {
                let p = src_dir.join(format!("{name}.sig"));
                if std::fs::symlink_metadata(&p).is_ok() {
                    Ok(Some(read_regular_file_limited(&p, 64 * 1024)?))
                } else {
                    Ok(None)
                }
            };
            let m_sig = read_opt_sig("manifest.json")?;
            let k_sig = read_opt_sig(&k_name)?;
            let i_sig = read_opt_sig(&i_name)?;
            (m_bytes, m_sig, k_bytes, k_sig, i_bytes, i_sig, manifest)
        } else {
            let base = match base_url_override {
                Some(explicit) => resolve_vm_image_base_url_with(tag, Some(explicit))?,
                None => resolve_vm_image_base_url(tag)?,
            };
            let m_url = format!("{base}/aegis-vm-{arch}-manifest.json");
            let m_bytes = download_bytes(&m_url, MAX_MANIFEST_BYTES)?;
            let manifest: VmImageManifest = serde_json::from_slice(&m_bytes)
                .with_context(|| format!("parsing manifest downloaded from {m_url}"))?;
            if manifest.arch != arch {
                bail!(
                    "remote manifest arch '{}' does not match host arch '{arch}'",
                    manifest.arch
                );
            }
            let k_name = ensure_safe_rel_name(&manifest.kernel_file)?;
            let i_name = ensure_safe_rel_name(&manifest.initramfs_file)?;

            let m_sig = download_bytes(&format!("{m_url}.sig"), 64 * 1024)?;
            let k_url = format!("{base}/aegis-vm-{arch}-{k_name}");
            let i_url = format!("{base}/aegis-vm-{arch}-{i_name}");
            let k_bytes = download_bytes(&k_url, MAX_KERNEL_BYTES)?;
            let i_bytes = download_bytes(&i_url, MAX_INITRAMFS_BYTES)?;
            let k_sig = download_bytes(&format!("{k_url}.sig"), 64 * 1024)?;
            let i_sig = download_bytes(&format!("{i_url}.sig"), 64 * 1024)?;
            (
                m_bytes,
                Some(m_sig),
                k_bytes,
                Some(k_sig),
                i_bytes,
                Some(i_sig),
                manifest,
            )
        };

    // Unconditionally require OpenSSH Ed25519 signatures for all remote pulls; for local
    // `--from-dir` bundles, enforce across all files if any signature is present or required.
    let require_sigs = from_dir.is_none()
        || manifest_sig.is_some()
        || kernel_sig.is_some()
        || initrd_sig.is_some()
        || vm_require_signature_from_env();

    maybe_verify_sig_bytes(
        "manifest.json",
        &manifest_bytes,
        manifest_sig.as_deref(),
        require_sigs,
        sig_stage.path(),
    )?;
    maybe_verify_sig_bytes(
        &manifest.kernel_file,
        &kernel_bytes,
        kernel_sig.as_deref(),
        require_sigs,
        sig_stage.path(),
    )?;
    maybe_verify_sig_bytes(
        &manifest.initramfs_file,
        &initrd_bytes,
        initrd_sig.as_deref(),
        require_sigs,
        sig_stage.path(),
    )?;

    verify_sha256_matches(&manifest.kernel_file, &kernel_bytes, &manifest.kernel_sha256)?;
    verify_sha256_matches(
        &manifest.initramfs_file,
        &initrd_bytes,
        &manifest.initramfs_sha256,
    )?;

    let parent_dir = dest_dir.parent().unwrap_or(runtime_dir);
    std::fs::create_dir_all(parent_dir)
        .with_context(|| format!("creating VM image cache parent {}", parent_dir.display()))?;
    ensure_not_symlink(parent_dir)?;
    ensure_not_symlink(&dest_dir)?;
    if dest_dir.exists() {
        for name in [
            "manifest.json",
            manifest.kernel_file.as_str(),
            manifest.initramfs_file.as_str(),
        ] {
            ensure_not_symlink(&dest_dir.join(name))?;
        }
    }

    // Write verified files into a sibling staging dir, run aos_sandbox::microvm verifier,
    // and atomically swap into `dest_dir` so partial state is never exposed.
    let stage_dir = tempfile::Builder::new()
        .prefix(".vm-stage-")
        .tempdir_in(parent_dir)
        .context("creating temporary VM image staging dir")?;
    write_regular_file_0644(&stage_dir.path().join("manifest.json"), &manifest_bytes)?;
    write_regular_file_0644(
        &stage_dir.path().join(&manifest.kernel_file),
        &kernel_bytes,
    )?;
    write_regular_file_0644(
        &stage_dir.path().join(&manifest.initramfs_file),
        &initrd_bytes,
    )?;
    let _staged = verify_cached_vm_images(stage_dir.path())?;

    let staged_path = stage_dir.keep();
    if dest_dir.exists() {
        let backup_path = parent_dir.join(format!(
            ".vm-backup-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        if let Err(err) = std::fs::rename(&dest_dir, &backup_path) {
            let _ = std::fs::remove_dir_all(&staged_path);
            return Err(err).with_context(|| {
                format!(
                    "moving existing VM image cache {} aside",
                    dest_dir.display()
                )
            });
        }
        if let Err(err) = std::fs::rename(&staged_path, &dest_dir) {
            let _ = std::fs::rename(&backup_path, &dest_dir);
            let _ = std::fs::remove_dir_all(&staged_path);
            return Err(err).with_context(|| {
                format!(
                    "atomically installing VM image cache at {}",
                    dest_dir.display()
                )
            });
        }
        let _ = std::fs::remove_dir_all(&backup_path);
    } else if let Err(err) = std::fs::rename(&staged_path, &dest_dir) {
        let _ = std::fs::remove_dir_all(&staged_path);
        return Err(err).with_context(|| {
            format!(
                "atomically installing VM image cache at {}",
                dest_dir.display()
            )
        });
    }

    verify_cached_vm_images(&dest_dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aos_sandbox::microvm::VmmBackendKind;

    #[test]
    fn render_vm_status_supports_json_and_human_formats() {
        let probe = MicroVmHostProbe {
            os: "macos".to_string(),
            arch: host_vm_arch().to_string(),
            hypervisor_supported: true,
            hypervisor_detail: "Apple Hypervisor.framework available".to_string(),
            vmm_backend: Some(VmmBackendKind::Vfkit),
            vmm_path: Some(PathBuf::from("/opt/homebrew/bin/vfkit")),
            virtiofsd_path: None,
            images_dir: PathBuf::from("/tmp/vm-images"),
            images_ready: false,
            images_detail: "missing VM image directory".to_string(),
            ready: false,
        };

        let text = render_vm_status(&probe, false).expect("human status");
        assert!(text.contains("vfkit (/opt/homebrew/bin/vfkit)"));
        assert!(text.contains("NOT READY"));

        let json = render_vm_status(&probe, true).expect("json status");
        let parsed: MicroVmHostProbe = serde_json::from_str(&json).expect("valid json probe");
        assert_eq!(parsed.vmm_backend, Some(VmmBackendKind::Vfkit));
        assert!(!parsed.ready);
    }

    #[test]
    fn pull_from_dir_verifies_valid_bundle_and_rejects_tampered_or_symlinked_bundles() {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("bundle");
        let rt_dir = tmp.path().join("runtime");
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::create_dir_all(&rt_dir).unwrap();

        let kernel = b"fake-arm64-kernel-bytes";
        let initrd = b"fake-initramfs-cpio-gz";
        let manifest = VmImageManifest {
            version: "0.7.0-test".to_string(),
            arch: host_vm_arch().to_string(),
            kernel_file: "vmlinuz".to_string(),
            initramfs_file: "initramfs.cpio.gz".to_string(),
            kernel_sha256: hex::encode(Sha256::digest(kernel)),
            initramfs_sha256: hex::encode(Sha256::digest(initrd)),
        };
        std::fs::write(src_dir.join("vmlinuz"), kernel).unwrap();
        std::fs::write(src_dir.join("initramfs.cpio.gz"), initrd).unwrap();
        std::fs::write(
            src_dir.join("manifest.json"),
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();

        let verified = pull_vm_images(&rt_dir, None, Some(&src_dir), false)
            .expect("valid offline bundle should install");
        assert_eq!(verified.manifest.version, "0.7.0-test");
        assert!(verify_cached_vm_images(&default_vm_images_dir(&rt_dir)).is_ok());

        // Tamper kernel bytes in source bundle -> fail-closed SHA-256 rejection without corrupting cache.
        std::fs::write(src_dir.join("vmlinuz"), b"tampered-kernel").unwrap();
        let err = pull_vm_images(&rt_dir, None, Some(&src_dir), true)
            .expect_err("tampered kernel must fail");
        assert!(err.to_string().contains("SHA-256 mismatch"));
        assert!(verify_cached_vm_images(&default_vm_images_dir(&rt_dir)).is_ok());

        // Symlink attack in cached target path -> refuse symlink.
        #[cfg(unix)]
        {
            let rt_sym = tmp.path().join("runtime-sym");
            let img_dir = default_vm_images_dir(&rt_sym);
            std::fs::create_dir_all(&img_dir).unwrap();
            let decoy = tmp.path().join("decoy");
            std::fs::write(&decoy, kernel).unwrap();
            std::os::unix::fs::symlink(&decoy, img_dir.join("vmlinuz")).unwrap();
            std::fs::write(src_dir.join("vmlinuz"), kernel).unwrap();
            let err = pull_vm_images(&rt_sym, None, Some(&src_dir), true)
                .expect_err("symlinked destination file must be rejected");
            assert!(err.to_string().contains("symlink"));
        }
    }

    #[test]
    fn normalize_tag_and_base_url_enforce_validation_and_https() {
        assert_eq!(normalize_tag(None).unwrap(), format!("v{}", env!("CARGO_PKG_VERSION")));
        assert_eq!(normalize_tag(Some("0.7.0")).unwrap(), "v0.7.0");
        assert_eq!(normalize_tag(Some("v0.8.0-rc.1")).unwrap(), "v0.8.0-rc.1");

        for bad in ["../evil", "v0.7.0/../../x", "v0.7.0;id", "v0.7.0?x=1"] {
            assert!(
                normalize_tag(Some(bad)).is_err(),
                "must reject invalid tag {bad}"
            );
        }

        assert!(resolve_vm_image_base_url_with(None, Some("https://cdn.example.com/vm/")).is_ok());
        assert!(resolve_vm_image_base_url_with(None, Some("http://127.0.0.1:8080/vm")).is_ok());
        assert!(resolve_vm_image_base_url_with(None, Some("http://localhost:8080/vm")).is_ok());
        assert!(resolve_vm_image_base_url_with(None, Some("http://[::1]:8080/vm")).is_ok());

        for bad_url in [
            "http://cdn.example.com/vm",
            "http://192.168.1.10/vm",
            "ftp://cdn.example.com/vm",
            "https://user@cdn.example.com/vm",
            "http://user@127.0.0.1:8080/vm",
        ] {
            assert!(
                resolve_vm_image_base_url_with(None, Some(bad_url)).is_err(),
                "must reject insecure/invalid base URL {bad_url}"
            );
        }
    }

    #[test]
    fn remote_pull_fails_closed_when_signature_is_missing() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let arch = host_vm_arch().to_string();
        let kernel = b"remote-kernel-bytes".to_vec();
        let initrd = b"remote-initrd-bytes".to_vec();
        let manifest = VmImageManifest {
            version: "0.7.0-test".to_string(),
            arch: arch.clone(),
            kernel_file: "vmlinuz".to_string(),
            initramfs_file: "initramfs.cpio.gz".to_string(),
            kernel_sha256: hex::encode(Sha256::digest(&kernel)),
            initramfs_sha256: hex::encode(Sha256::digest(&initrd)),
        };
        let manifest_bytes = serde_json::to_vec(&manifest).unwrap();

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_srv = std::sync::Arc::clone(&stop);
        listener.set_nonblocking(true).unwrap();

        let server = std::thread::spawn(move || {
            while !stop_srv.load(std::sync::atomic::Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let mut req_buf = [0u8; 2048];
                        let n = stream.read(&mut req_buf).unwrap_or(0);
                        let req_str = String::from_utf8_lossy(&req_buf[..n]);
                        let path = req_str
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .unwrap_or("/");
                        let manifest_path = format!("/aegis-vm-{arch}-manifest.json");
                        if path == manifest_path {
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                manifest_bytes.len()
                            );
                            let _ = stream.write_all(hdr.as_bytes());
                            let _ = stream.write_all(&manifest_bytes);
                        } else {
                            let _ = stream.write_all(
                                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            );
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let rt_dir = tmp.path().join("runtime");
        std::fs::create_dir_all(&rt_dir).unwrap();
        let base = format!("http://{addr}");
        let err = pull_vm_images_with_base(&rt_dir, Some("v0.7.0"), None, true, Some(&base))
            .expect_err("remote pull without .sig must fail closed");
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(
            err.to_string().contains("404") || err.to_string().contains("failed downloading"),
            "unexpected error: {err}"
        );
        assert!(
            err.to_string().contains("--from-dir"),
            "404 .sig error should include actionable hint: {err}"
        );
        let _ = server.join();
    }

    #[test]
    fn pull_with_mismatched_tag_bypasses_stale_cache() {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("bundle");
        let rt_dir = tmp.path().join("runtime");
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::create_dir_all(&rt_dir).unwrap();

        let kernel = b"cached-kernel";
        let initrd = b"cached-initrd";
        let manifest = VmImageManifest {
            version: "0.7.0".to_string(),
            arch: host_vm_arch().to_string(),
            kernel_file: "vmlinuz".to_string(),
            initramfs_file: "initramfs.cpio.gz".to_string(),
            kernel_sha256: hex::encode(Sha256::digest(kernel)),
            initramfs_sha256: hex::encode(Sha256::digest(initrd)),
        };
        std::fs::write(src_dir.join("vmlinuz"), kernel).unwrap();
        std::fs::write(src_dir.join("initramfs.cpio.gz"), initrd).unwrap();
        std::fs::write(
            src_dir.join("manifest.json"),
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();

        let cached = pull_vm_images(&rt_dir, None, Some(&src_dir), false).unwrap();
        assert_eq!(cached.manifest.version, "0.7.0");

        // Matching tag returns cached bundle even with unreachable base URL.
        let hit = pull_vm_images_with_base(
            &rt_dir,
            Some("v0.7.0"),
            None,
            false,
            Some("http://127.0.0.1:1"),
        )
        .unwrap();
        assert_eq!(hit.manifest.version, "0.7.0");

        // Different `--tag` must NOT return the cached v0.7.0 bundle.
        let miss = pull_vm_images_with_base(
            &rt_dir,
            Some("v0.8.0"),
            None,
            false,
            Some("http://127.0.0.1:1"),
        );
        assert!(miss.is_err(), "mismatched --tag must bypass cache and attempt fetch");
    }

    #[test]
    fn vm_env_vars_prefer_aos_with_legacy_aegis_fallback() {
        static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        struct EnvGuard(Vec<(&'static str, Option<std::ffi::OsString>)>);
        impl Drop for EnvGuard {
            fn drop(&mut self) {
                for (k, v) in self.0.drain(..) {
                    match v {
                        Some(val) => std::env::set_var(k, val),
                        None => std::env::remove_var(k),
                    }
                }
            }
        }

        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let keys = [
            "AOS_VM_IMAGE_BASE_URL",
            "AEGIS_VM_IMAGE_BASE_URL",
            "AOS_VM_REQUIRE_SIGNATURE",
            "AEGIS_VM_REQUIRE_SIGNATURE",
        ];
        let _guard = EnvGuard(
            keys.iter()
                .map(|&k| (k, std::env::var_os(k)))
                .collect(),
        );
        for k in keys {
            std::env::remove_var(k);
        }

        // Legacy AEGIS_VM_IMAGE_BASE_URL works as fallback.
        std::env::set_var("AEGIS_VM_IMAGE_BASE_URL", "https://legacy.example.com/vm/");
        assert_eq!(
            resolve_vm_image_base_url(Some("v0.9.0")).unwrap(),
            "https://legacy.example.com/vm"
        );

        // Canonical AOS_VM_IMAGE_BASE_URL takes precedence over AEGIS_VM_IMAGE_BASE_URL.
        std::env::set_var("AOS_VM_IMAGE_BASE_URL", "https://canonical.example.com/vm/");
        assert_eq!(
            resolve_vm_image_base_url(Some("v0.9.0")).unwrap(),
            "https://canonical.example.com/vm"
        );

        // Validation errors cite canonical AOS_VM_IMAGE_BASE_URL.
        std::env::set_var("AOS_VM_IMAGE_BASE_URL", "http://insecure.example.com/vm");
        let err = resolve_vm_image_base_url(Some("v0.9.0")).unwrap_err();
        assert!(
            err.to_string().contains("AOS_VM_IMAGE_BASE_URL"),
            "unexpected error: {err}"
        );

        // Signature requirement prefers AOS_VM_REQUIRE_SIGNATURE and falls back to AEGIS_.
        assert!(!vm_require_signature_from_env());
        std::env::set_var("AEGIS_VM_REQUIRE_SIGNATURE", "true");
        assert!(vm_require_signature_from_env());
        std::env::set_var("AOS_VM_REQUIRE_SIGNATURE", "0");
        assert!(!vm_require_signature_from_env());
        std::env::set_var("AOS_VM_REQUIRE_SIGNATURE", "1");
        assert!(vm_require_signature_from_env());
    }
}
