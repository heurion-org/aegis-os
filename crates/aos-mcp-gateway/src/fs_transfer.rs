use super::*;

/// Splits an agent-supplied path into plain components relative to the shadow root. A leading `/`
/// is tolerated (agents often write repo-absolute paths); `..`, drive prefixes and empty paths are not.
pub(crate) fn shadow_relative(rel: &str) -> anyhow::Result<PathBuf> {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in Path::new(rel.trim_start_matches('/')).components() {
        match comp {
            Component::Normal(c) => out.push(c),
            Component::CurDir => {}
            _ => bail!("Path traversal outside shadow workspace is forbidden: '{}'", rel),
        }
    }
    if out.as_os_str().is_empty() {
        bail!("Path must name a file inside the shadow workspace");
    }
    Ok(out)
}

pub(crate) fn reject_secret_or_git_workspace_path(path_display: &str) -> anyhow::Result<()> {
    if aos_core::security::is_dotenv_secret_path(path_display) {
        bail!(
            "Blocked by Aegis OS policy: accessing dotenv secret file '{}' is forbidden (only .env.example/.sample/.template/.dist/.schema are permitted)",
            path_display
        );
    }
    if aos_core::security::is_git_internal_path(path_display) {
        bail!(
            "Blocked by Aegis OS policy: direct access to Git internal path '{}' is forbidden (use workspace_git_inspect / workspace_git)",
            path_display
        );
    }
    Ok(())
}

/// Resolves a path for `fs_write` / `fs_edit` / `fs_delete`. The gateway runs unsandboxed, so a
/// symlink planted from `proc_exec` (or a host-linked `node_modules`) would redirect the write to
/// the host; any symlink on the path is therefore refused.
pub(crate) fn shadow_path_for_write(root: &Path, rel: &str) -> anyhow::Result<(String, PathBuf)> {
    let rel_path = shadow_relative(rel)?;
    let rel_str = rel_path.to_string_lossy().into_owned();
    reject_secret_or_git_workspace_path(&rel_str)?;
    let mut cur = root.to_path_buf();
    for comp in rel_path.components() {
        cur.push(comp);
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_symlink() => bail!(
                "Refusing to write through symlink '{}' in the shadow workspace",
                cur.strip_prefix(root).unwrap_or(&cur).display()
            ),
            Ok(_) => {}
            Err(_) => break, // the rest does not exist yet and will be created as real entries
        }
    }
    let full = root.join(&rel_path);
    Ok((rel_str, full))
}

/// Resolves a path for `fs_read`. Symlinks may be followed only into the shadow workspace or into
/// auto-linked host dependency directories (`node_modules`, `.venv`, `venv`), and never to
/// `.env*` secret files or `.git/` internals.
pub(crate) fn shadow_path_for_read(root: &Path, host_root: &Path, rel: &str) -> anyhow::Result<(String, PathBuf)> {
    let rel_path = shadow_relative(rel)?;
    let rel_str = rel_path.to_string_lossy().into_owned();
    reject_secret_or_git_workspace_path(&rel_str)?;
    let full = root.join(&rel_path);
    let real = std::fs::canonicalize(&full)
        .with_context(|| format!("File '{}' not found in CoW workspace", rel_path.display()))?;
    let canon_shadow = std::fs::canonicalize(root).ok();
    let canon_host = std::fs::canonicalize(host_root).ok();

    if let Some(ref cs) = canon_shadow {
        if let Ok(inner_rel) = real.strip_prefix(cs) {
            reject_secret_or_git_workspace_path(&inner_rel.to_string_lossy())?;
            return Ok((rel_str, real));
        }
    }

    if let Some(ref ch) = canon_host {
        if let Ok(host_rel) = real.strip_prefix(ch) {
            let is_in_dep_dir = |p: &Path| {
                p.components().any(|c| {
                    matches!(
                        c,
                        std::path::Component::Normal(seg)
                            if matches!(seg.to_str(), Some("node_modules" | ".venv" | "venv"))
                    )
                })
            };
            let through_dep_dir = is_in_dep_dir(&rel_path) && is_in_dep_dir(host_rel);
            if !through_dep_dir {
                bail!(
                    "Refusing to read '{}': host symlink targets outside dependency directories (node_modules/.venv/venv) are forbidden",
                    rel_path.display()
                );
            }
            reject_secret_or_git_workspace_path(&host_rel.to_string_lossy())?;
            return Ok((rel_str, real));
        }
    }

    bail!(
        "Refusing to read '{}': it resolves outside the shadow workspace and host repo",
        rel_path.display()
    );
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FsScope {
    Shadow,
    TmpDir,
    AgentArtifact,
}

pub(crate) const AGENT_SANDBOX_HOME_PREFIX: &str = "/run/aegis/agent/";

pub(crate) fn strip_tmpdir_prefix(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    trimmed
        .strip_prefix("$TMPDIR/")
        .or_else(|| trimmed.strip_prefix("${TMPDIR}/"))
        .or_else(|| trimmed.strip_prefix("/run/aegis/agent/tmp/"))
}

pub(crate) fn strip_sandbox_agent_home_prefix(raw: &str) -> Option<&str> {
    raw.trim().strip_prefix(AGENT_SANDBOX_HOME_PREFIX)
}

fn is_blocked_brain_transcript_subpath(rest_comps: &[std::path::Component<'_>]) -> bool {
    let joined = rest_comps
        .iter()
        .filter_map(|c| c.as_os_str().to_str())
        .collect::<Vec<_>>()
        .join("/")
        .to_ascii_lowercase();
    joined == ".system_generated/logs/transcript"
        || joined.starts_with(".system_generated/logs/transcript")
        || joined.contains("/.system_generated/logs/transcript")
}

fn check_forbidden_agent_home_rel(rel: &Path, display_prefix: &str) -> anyhow::Result<()> {
    let rel_str = rel.to_string_lossy().replace('\\', "/");
    reject_secret_or_git_workspace_path(&rel_str)?;
    let rooted = format!("/{rel_str}");
    if AegisPolicyKernel::is_forbidden_import_source(&rel_str)
        || AegisPolicyKernel::is_forbidden_import_source(&rooted)
    {
        bail!(
            "Blocked by Aegis OS policy: reading protected path '{}{}' is forbidden",
            display_prefix,
            rel_str
        );
    }
    Ok(())
}

/// Safe caller-owned artifact subpaths inside `agent_home_dir` that may be read/imported via
/// `/run/aegis/agent/...` without exposing protected configs or tokens (`.run/`, `.claude/`,
/// `.codex/`, `.config/`, `.opencode/`, `.hermes/`, `.ssh/`, `.env*`).
pub(crate) fn safe_agent_home_artifact_root(rel: &Path) -> Option<PathBuf> {
    let comps: Vec<_> = rel.components().collect();
    let first = comps.first()?.as_os_str().to_str()?;
    if first.eq_ignore_ascii_case("tmp") {
        return Some(PathBuf::from("tmp"));
    }
    if first.eq_ignore_ascii_case("imports") {
        return Some(PathBuf::from("imports"));
    }
    if first.eq_ignore_ascii_case(".gemini") && comps.len() >= 4 {
        let second = comps[1].as_os_str().to_str()?;
        let third = comps[2].as_os_str().to_str()?;
        if second.eq_ignore_ascii_case("antigravity-cli")
            && third.eq_ignore_ascii_case("brain")
            && !is_blocked_brain_transcript_subpath(&comps[3..])
        {
            return Some(PathBuf::from(".gemini/antigravity-cli/brain"));
        }
    }
    None
}

pub(crate) fn resolve_agent_home_artifact_for_read(
    agent_home_dir: &Path,
    rel: &Path,
) -> anyhow::Result<PathBuf> {
    let Some(allowed_subroot) = safe_agent_home_artifact_root(rel) else {
        bail!(
            "Refusing to read '/run/aegis/agent/{}': path is outside allowed sandbox artifact directories (tmp/, imports/, .gemini/antigravity-cli/brain/)",
            rel.display()
        );
    };
    check_forbidden_agent_home_rel(rel, "/run/aegis/agent/")?;
    let full = agent_home_dir.join(rel);
    let real = std::fs::canonicalize(&full)
        .with_context(|| format!("File '/run/aegis/agent/{}' not found", rel.display()))?;
    let canon_home = std::fs::canonicalize(agent_home_dir)?;
    let canon_allowed = std::fs::canonicalize(agent_home_dir.join(&allowed_subroot))
        .with_context(|| format!("Sandbox artifact root '{}' not found", allowed_subroot.display()))?;
    if !real.starts_with(&canon_home) || !real.starts_with(&canon_allowed) {
        bail!(
            "Refusing to read '/run/aegis/agent/{}': resolves outside allowed sandbox artifact directory",
            rel.display()
        );
    }
    let canon_rel = real
        .strip_prefix(&canon_home)
        .context("Canonical artifact path escaped agent_home_dir")?;
    if safe_agent_home_artifact_root(canon_rel).is_none() {
        bail!(
            "Refusing to read '/run/aegis/agent/{}': canonical path is outside allowed sandbox artifact directories",
            rel.display()
        );
    }
    check_forbidden_agent_home_rel(canon_rel, "/run/aegis/agent/")?;
    Ok(real)
}

pub(crate) fn ensure_agent_tmp_dir_no_symlink(agent_home_dir: &Path) -> anyhow::Result<PathBuf> {
    let tmp_dir = agent_home_dir.join("tmp");
    if let Ok(meta) = std::fs::symlink_metadata(&tmp_dir) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            bail!(
                "Agent $TMPDIR '{}' is not a real non-symlink directory",
                tmp_dir.display()
            );
        }
    } else {
        std::fs::create_dir_all(&tmp_dir)?;
    }
    Ok(tmp_dir)
}

pub(crate) fn anchored_root_and_rel(
    scope: FsScope,
    clean: &str,
    shadow_root: &Path,
    agent_home_dir: &Path,
) -> anyhow::Result<(PathBuf, PathBuf)> {
    match scope {
        FsScope::Shadow => Ok((shadow_root.to_path_buf(), PathBuf::from(clean))),
        FsScope::TmpDir => {
            let tmp_root = ensure_agent_tmp_dir_no_symlink(agent_home_dir)?;
            let rel = clean.strip_prefix("$TMPDIR/").unwrap_or(clean);
            Ok((tmp_root, PathBuf::from(rel)))
        }
        FsScope::AgentArtifact => {
            bail!("Refusing mutating path resolution on read-only agent artifact scope")
        }
    }
}

pub(crate) fn resolve_fs_path_for_write(
    shadow_root: &Path,
    agent_home_dir: &Path,
    raw: &str,
) -> anyhow::Result<(FsScope, String, PathBuf)> {
    let trimmed = raw.trim();
    if trimmed == "$TMPDIR" || trimmed == "${TMPDIR}" {
        bail!("Path must name a file inside $TMPDIR");
    }
    if let Some(rest) = strip_tmpdir_prefix(trimmed) {
        let tmp_root = ensure_agent_tmp_dir_no_symlink(agent_home_dir)?;
        let (clean, full) = shadow_path_for_write(&tmp_root, rest)?;
        return Ok((FsScope::TmpDir, format!("$TMPDIR/{clean}"), full));
    }
    let p = Path::new(trimmed);
    if p.is_absolute() {
        let tmp_root = ensure_agent_tmp_dir_no_symlink(agent_home_dir)?;
        if let Some(rel) = strip_root_matching_macos_private(p, &tmp_root) {
            if !rel.as_os_str().is_empty() {
                let (clean, full) = shadow_path_for_write(&tmp_root, &rel.to_string_lossy())?;
                return Ok((FsScope::TmpDir, format!("$TMPDIR/{clean}"), full));
            }
        }
    }
    let (clean, full) = shadow_path_for_write(shadow_root, raw)?;
    Ok((FsScope::Shadow, clean, full))
}

pub(crate) fn resolve_fs_path_for_read(
    shadow_root: &Path,
    host_root: &Path,
    agent_home_dir: &Path,
    raw: &str,
) -> anyhow::Result<(FsScope, String, PathBuf)> {
    let trimmed = raw.trim();
    if trimmed == "$TMPDIR" || trimmed == "${TMPDIR}" {
        bail!("Path must name a file inside $TMPDIR");
    }
    let tmp_rel = if let Some(rest) = strip_tmpdir_prefix(trimmed) {
        Some(shadow_relative(rest)?)
    } else {
        let p = Path::new(trimmed);
        if p.is_absolute() {
            let tmp_root = ensure_agent_tmp_dir_no_symlink(agent_home_dir)?;
            strip_root_matching_macos_private(p, &tmp_root)
                .filter(|rel| !rel.as_os_str().is_empty())
        } else {
            None
        }
    };
    if let Some(rel_path) = tmp_rel {
        check_forbidden_agent_home_rel(&rel_path, "$TMPDIR/")?;
        let tmp_root = ensure_agent_tmp_dir_no_symlink(agent_home_dir)?;
        let full = tmp_root.join(&rel_path);
        let real = std::fs::canonicalize(&full)
            .with_context(|| format!("File '$TMPDIR/{}' not found", rel_path.display()))?;
        let canon_tmp = std::fs::canonicalize(&tmp_root)?;
        let Ok(canon_rel) = real.strip_prefix(&canon_tmp) else {
            bail!(
                "Refusing to read '$TMPDIR/{}': it resolves outside agent $TMPDIR",
                rel_path.display()
            );
        };
        check_forbidden_agent_home_rel(canon_rel, "$TMPDIR/")?;
        return Ok((
            FsScope::TmpDir,
            format!("$TMPDIR/{}", rel_path.to_string_lossy()),
            real,
        ));
    }
    if let Some(agent_rel_raw) =
        strip_sandbox_agent_home_prefix(trimmed).or_else(|| trimmed.strip_prefix("~/"))
    {
        let rel = shadow_relative(agent_rel_raw)?;
        let real = resolve_agent_home_artifact_for_read(agent_home_dir, &rel)?;
        return Ok((
            FsScope::AgentArtifact,
            format!("/run/aegis/agent/{}", rel.to_string_lossy().replace('\\', "/")),
            real,
        ));
    }
    let (clean, real) = shadow_path_for_read(shadow_root, host_root, raw)?;
    Ok((FsScope::Shadow, clean, real))
}

pub(crate) const MAX_BINARY_EXPORT_BYTES: u64 = 128 * 1024 * 1024;
pub(crate) const MAX_INLINE_ARTIFACT_FETCH_BYTES: usize = 32 * 1024;
pub(crate) const MAX_FS_READ_IMAGE_BYTES: u64 = 8 * 1024 * 1024;

pub(crate) fn is_inline_image_extension(path: &Path) -> bool {
    matches!(
        infer_mime_type(path),
        "image/png" | "image/jpeg" | "image/gif" | "image/webp"
    )
}

pub(crate) fn detect_inline_image_mime_from_bytes(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if bytes.len() >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF {
        Some("image/jpeg")
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some("image/webp")
    } else {
        None
    }
}

pub(crate) fn detect_inline_image_mime(path: &Path, bytes: &[u8]) -> Option<&'static str> {
    let ext_mime = infer_mime_type(path);
    match detect_inline_image_mime_from_bytes(bytes) {
        Some(magic_mime) if magic_mime == ext_mime => Some(magic_mime),
        _ => None,
    }
}

pub(crate) fn infer_mime_type(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "pdf" => "application/pdf",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "tiff" | "tif" => "image/tiff",
        "svg" => "image/svg+xml",
        "zip" => "application/zip",
        "tar" => "application/x-tar",
        "gz" | "tgz" => "application/gzip",
        "parquet" => "application/vnd.apache.parquet",
        "sqlite" | "db" => "application/vnd.sqlite3",
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "pptx" => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "wasm" => "application/wasm",
        "json" => "application/json",
        "jsonl" => "application/x-ndjson",
        "csv" => "text/csv",
        "tsv" => "text/tab-separated-values",
        "md" | "markdown" => "text/markdown",
        "tex" | "bib" => "application/x-tex",
        "yaml" | "yml" => "application/yaml",
        "txt" | "log" => "text/plain",
        _ => "application/octet-stream",
    }
}

pub(crate) fn strip_root_matching_macos_private(path: &Path, root: &Path) -> Option<PathBuf> {
    if let Ok(rel) = path.strip_prefix(root) {
        return Some(rel.to_path_buf());
    }
    if let Ok(canon_root) = std::fs::canonicalize(root) {
        if let Ok(rel) = path.strip_prefix(&canon_root) {
            return Some(rel.to_path_buf());
        }
        #[cfg(target_os = "macos")]
        {
            let raw_s = path.to_string_lossy();
            if raw_s.starts_with("/var/") || raw_s.starts_with("/tmp/") {
                let priv_path = PathBuf::from(format!("/private{raw_s}"));
                if let Ok(rel) = priv_path.strip_prefix(&canon_root) {
                    return Some(rel.to_path_buf());
                }
            }
            let canon_s = canon_root.to_string_lossy();
            if let Some(stripped) = canon_s.strip_prefix("/private") {
                if let Ok(rel) = path.strip_prefix(Path::new(stripped)) {
                    return Some(rel.to_path_buf());
                }
            }
        }
    }
    None
}

pub(crate) fn open_and_read_no_symlink(root: &Path, rel: &Path) -> anyhow::Result<(PathBuf, Vec<u8>)> {
    use std::io::Read;
    reject_secret_or_git_workspace_path(&rel.to_string_lossy())?;
    let canon_root = std::fs::canonicalize(root)
        .with_context(|| format!("Sandbox root '{}' is unavailable", root.display()))?;
    let mut cur = canon_root.clone();
    for comp in rel.components() {
        let std::path::Component::Normal(seg) = comp else {
            bail!("Invalid relative path component in '{}'", rel.display());
        };
        cur.push(seg);
        let meta = std::fs::symlink_metadata(&cur)
            .with_context(|| format!("Source file '{}' not found", cur.display()))?;
        if meta.file_type().is_symlink() {
            bail!(
                "Refusing to read through symlink '{}' in sandbox",
                cur.display()
            );
        }
    }
    let meta = std::fs::symlink_metadata(&cur)
        .with_context(|| format!("Source file '{}' not found", cur.display()))?;
    if !meta.file_type().is_file() {
        bail!("Source path '{}' is not a regular file", cur.display());
    }
    if meta.len() > MAX_BINARY_EXPORT_BYTES {
        bail!(
            "Source file '{}' ({} bytes) exceeds maximum binary export limit ({} bytes)",
            cur.display(),
            meta.len(),
            MAX_BINARY_EXPORT_BYTES
        );
    }
    let canon_file = std::fs::canonicalize(&cur)?;
    let Ok(canon_rel) = canon_file.strip_prefix(&canon_root) else {
        bail!(
            "Refusing to read '{}': resolves outside allowed sandbox root",
            cur.display()
        );
    };
    reject_secret_or_git_workspace_path(&canon_rel.to_string_lossy())?;

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts
        .open(&cur)
        .with_context(|| format!("Opening source file '{}'", cur.display()))?;
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_BINARY_EXPORT_BYTES + 1).read_to_end(&mut buf)?;
    if (buf.len() as u64) > MAX_BINARY_EXPORT_BYTES {
        bail!("Source file '{}' exceeded export size limit while reading", cur.display());
    }
    Ok((canon_file, buf))
}

/// Reads raw bytes from a file strictly inside `shadow_root`, `agent_home_dir` (including `$TMPDIR`),
/// or `org_pub_dir`, rejecting any symlink traversal via component checks + `O_NOFOLLOW`.
pub(crate) fn read_sandbox_file_bytes_no_symlink(
    shadow_root: &Path,
    agent_home_dir: &Path,
    org_pub_dir: &Path,
    raw_src: &str,
) -> anyhow::Result<(PathBuf, Vec<u8>)> {
    let trimmed = raw_src.trim();
    if trimmed.is_empty() {
        bail!("Missing non-empty 'src_path'");
    }
    if let Some(rest) = trimmed
        .strip_prefix("$TMPDIR/")
        .or_else(|| trimmed.strip_prefix("${TMPDIR}/"))
    {
        let rel = shadow_relative(rest)?;
        check_forbidden_agent_home_rel(&rel, "$TMPDIR/")?;
        let tmp_root = ensure_agent_tmp_dir_no_symlink(agent_home_dir)?;
        return open_and_read_no_symlink(&tmp_root, &rel);
    }

    let p = Path::new(trimmed);
    if p.components()
        .any(|c| matches!(c, std::path::Component::ParentDir | std::path::Component::Prefix(_)))
    {
        bail!("Path traversal ('..') is forbidden in source path '{}'", trimmed);
    }

    if p.is_absolute() {
        if let Some(rel) = strip_root_matching_macos_private(p, shadow_root) {
            if !rel.as_os_str().is_empty() {
                return open_and_read_no_symlink(shadow_root, &rel);
            }
        }
        if let Some(rel) = strip_root_matching_macos_private(p, agent_home_dir) {
            if !rel.as_os_str().is_empty() {
                reject_secret_or_git_workspace_path(&rel.to_string_lossy())?;
                let _ = resolve_agent_home_artifact_for_read(agent_home_dir, &rel)?;
                return open_and_read_no_symlink(agent_home_dir, &rel);
            }
        }
        if let Some(rel) = strip_root_matching_macos_private(p, org_pub_dir) {
            if !rel.as_os_str().is_empty() {
                return open_and_read_no_symlink(org_pub_dir, &rel);
            }
        }
        bail!(
            "Source path '{}' must reside inside your CoW shadow workspace, agent home ($TMPDIR), or organization publish directory",
            trimmed
        );
    }

    let rel = shadow_relative(trimmed)?;
    open_and_read_no_symlink(shadow_root, &rel)
}

pub(crate) fn canonicalize_export_dest_no_trailing_symlink(
    dst_raw: &str,
    overwrite: bool,
) -> anyhow::Result<PathBuf> {
    let dst_trimmed = dst_raw.trim();
    let dst = Path::new(dst_trimmed);
    if !dst.is_absolute() {
        bail!("'dst_host_path' must be an absolute path: '{}'", dst_trimmed);
    }
    if dst.components().any(|c| matches!(c, std::path::Component::ParentDir)) {
        bail!("Path traversal ('..') is forbidden in 'dst_host_path': '{}'", dst_trimmed);
    }
    let file_name = dst
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty() && *n != "." && *n != "..")
        .with_context(|| format!("Invalid destination filename in '{}'", dst_trimmed))?;

    if let Ok(meta) = std::fs::symlink_metadata(dst) {
        if meta.file_type().is_symlink() {
            bail!("Refusing to export onto symlink '{}'", dst.display());
        }
        if meta.file_type().is_dir() {
            bail!("Destination '{}' is a directory, not a file", dst.display());
        }
        if !overwrite {
            bail!("Destination '{}' already exists and overwrite=false", dst.display());
        }
    }

    let parent = dst
        .parent()
        .with_context(|| format!("Destination '{}' has no parent directory", dst.display()))?;
    let mut existing = parent.to_path_buf();
    let mut tail = Vec::new();
    while !existing.exists() {
        match existing.file_name() {
            Some(seg) => {
                tail.push(seg.to_os_string());
                existing.pop();
            }
            None => break,
        }
    }
    if let Ok(parent_meta) = std::fs::symlink_metadata(&existing) {
        if !parent_meta.is_dir() {
            bail!("Parent '{}' is not a directory", existing.display());
        }
    }
    let mut resolved_parent = std::fs::canonicalize(&existing)
        .with_context(|| format!("Resolving destination ancestor '{}'", existing.display()))?;
    for seg in tail.into_iter().rev() {
        resolved_parent.push(seg);
    }
    Ok(resolved_parent.join(file_name))
}

pub(crate) fn is_forbidden_export_dest(raw: &str, canonical: &str) -> bool {
    const RING0_MARKERS: &[&str] = &[
        "/.ssh",
        "/.aws",
        "/.gnupg",
        "/.kube",
        "/.docker",
        "/.azure",
        "/.config/gcloud",
        "/.config/aegis-os",
        "/Library/Keychains",
        "/.git-credentials",
        "/.netrc",
        "/.npmrc",
        "/.pypirc",
        "/.vault-token",
        "/.cargo/credentials",
        "/.gemini/",
        "/.claude/",
        "/.claude.json",
        "/.mcp.json",
        "/.codex/",
        "/opencode.json",
        "/opencode.jsonc",
        "/.config/opencode/",
        "/.cursor/",
        "/.vscode/",
        "/.hermes/",
        "/.agents/",
        "/.agent/",
        "/_agents/",
        "/_agent/",
        "/.aegis/",
        "/.aegis-bin",
        "/aegis-os-runtime/",
        "/.git/",
        "/.bashrc",
        "/.zshrc",
        "/.zshenv",
        "/.zlogin",
        "/.bash_profile",
        "/.profile",
        "/.zprofile",
        "/.gitconfig",
        "/.config/git/",
        "/.local/bin/",
        "/.config/autostart/",
        "/.config/systemd/",
        "/Library/LaunchAgents/",
    ];
    const SYSTEM_PREFIXES: &[&str] = &[
        "/etc/",
        "/private/etc/",
        "/System/",
        "/usr/",
        "/bin/",
        "/sbin/",
        "/Library/LaunchAgents/",
        "/Library/LaunchDaemons/",
    ];
    for candidate in [raw, canonical] {
        let candidate_folded =
            aos_core::security::strip_nested_test_tmpdir(candidate).to_ascii_lowercase();
        if RING0_MARKERS
            .iter()
            .any(|m| candidate_folded.contains(&m.to_ascii_lowercase()))
            || SYSTEM_PREFIXES
                .iter()
                .any(|p| candidate_folded.starts_with(&p.to_ascii_lowercase()))
            || AegisPolicyKernel::is_commit_poisoning_path(&candidate_folded)
        {
            return true;
        }
    }
    false
}

pub(crate) fn validate_export_payload_and_dest(
    dst_raw: &str,
    bytes: &[u8],
    overwrite: bool,
) -> anyhow::Result<(PathBuf, &'static str)> {
    let canon_dst = canonicalize_export_dest_no_trailing_symlink(dst_raw, overwrite)?;
    let canon_str = canon_dst.to_string_lossy();
    if is_forbidden_export_dest(dst_raw, &canon_str) {
        bail!(
            "Blocked by Aegis OS Ring-0 policy: exporting to protected, credential, or build/hook-sensitive path '{}' is forbidden",
            canon_dst.display()
        );
    }

    let is_exec_or_script = bytes.starts_with(b"\x7fELF")
        || bytes.starts_with(&[0xcf, 0xfa, 0xed, 0xfe])
        || bytes.starts_with(&[0xfe, 0xed, 0xfa, 0xcf])
        || bytes.starts_with(&[0xca, 0xfe, 0xba, 0xbe])
        || bytes.starts_with(b"MZ")
        || bytes.starts_with(b"#!");
    if is_exec_or_script {
        bail!("Refusing to export executable binary or script via fs_export_file");
    }

    let ext = canon_dst
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let magic_ok = match ext.as_str() {
        "pdf" => bytes.starts_with(b"%PDF-"),
        "png" => bytes.starts_with(b"\x89PNG\r\n\x1a\n"),
        "jpg" | "jpeg" => bytes.starts_with(&[0xff, 0xd8, 0xff]),
        "sqlite" | "db" => bytes.starts_with(b"SQLite format 3\0"),
        _ => true,
    };
    if !magic_ok {
        bail!(
            "Payload magic-byte header mismatch for extension '.{}' when exporting to '{}'",
            ext,
            canon_dst.display()
        );
    }

    let mime = infer_mime_type(&canon_dst);
    Ok((canon_dst, mime))
}

pub(crate) fn verify_no_symlink_ancestors(dir: &Path) -> anyhow::Result<()> {
    let mut cur = PathBuf::new();
    for comp in dir.components() {
        match comp {
            std::path::Component::Prefix(p) => cur.push(p.as_os_str()),
            std::path::Component::RootDir => cur.push(std::path::MAIN_SEPARATOR_STR),
            std::path::Component::CurDir => continue,
            std::path::Component::Normal(part) => {
                cur.push(part);
                if let Ok(m) = std::fs::symlink_metadata(&cur) {
                    if m.file_type().is_symlink() {
                        bail!("Refusing export through symlink ancestor '{}'", cur.display());
                    }
                    if !m.is_dir() {
                        bail!("Export ancestor '{}' is not a directory", cur.display());
                    }
                }
            }
            std::path::Component::ParentDir => {
                bail!("Path traversal ('..') is forbidden in export path '{}'", dir.display());
            }
        }
    }
    Ok(())
}

pub(crate) async fn export_file_atomic_from_cas_or_bytes_with_overwrite(
    cas_blob: Option<PathBuf>,
    bytes: Vec<u8>,
    dst: PathBuf,
    overwrite: bool,
) -> anyhow::Result<()> {
    tokio::task::spawn_blocking(move || {
        use std::io::Write;
        let parent = dst
            .parent()
            .with_context(|| format!("Destination '{}' has no parent", dst.display()))?;
        verify_no_symlink_ancestors(parent)?;
        std::fs::create_dir_all(parent)?;
        verify_no_symlink_ancestors(parent)?;
        if let Ok(meta) = std::fs::symlink_metadata(&dst) {
            if meta.file_type().is_symlink() || meta.file_type().is_dir() {
                bail!("Refusing to export onto symlink or directory '{}'", dst.display());
            }
            if !overwrite {
                bail!("Destination '{}' already exists and overwrite=false", dst.display());
            }
        }

        if !overwrite {
            // Atomic exclusive create (`O_CREAT | O_EXCL | O_NOFOLLOW`) prevents clobber races.
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o644).custom_flags(libc::O_NOFOLLOW);
            }
            let mut f = opts.open(&dst).with_context(|| {
                format!(
                    "Destination '{}' could not be exclusively created (overwrite=false)",
                    dst.display()
                )
            })?;
            let write_res = (|| -> anyhow::Result<()> {
                if !bytes.is_empty() {
                    f.write_all(&bytes)?;
                } else if let Some(ref blob) = cas_blob {
                    let mut src = std::fs::File::open(blob)?;
                    std::io::copy(&mut src, &mut f)?;
                }
                let _ = f.set_modified(std::time::SystemTime::now());
                f.sync_all()?;
                Ok(())
            })();
            if let Err(err) = write_res {
                let _ = std::fs::remove_file(&dst);
                return Err(err);
            }
            return Ok(());
        }

        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            std::fs::metadata(&dst)
                .ok()
                .map(|m| m.permissions().mode() & 0o0666)
                .unwrap_or(0o644)
        };

        let file_name = dst
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| !n.is_empty())
            .unwrap_or("export");
        let tmp = parent.join(format!(
            ".{}.aegis-export-{}-{}",
            file_name,
            std::process::id(),
            Uuid::new_v4().simple()
        ));

        let stage_res = (|| -> anyhow::Result<()> {
            if let Some(ref blob) = cas_blob {
                if blob.is_file() {
                    CoWWorkspace::cow_clone_file_blocking(blob, &tmp)?;
                    if let Ok(f) = std::fs::OpenOptions::new().write(true).open(&tmp) {
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::PermissionsExt;
                            let _ = f.set_permissions(std::fs::Permissions::from_mode(mode));
                        }
                        let _ = f.set_modified(std::time::SystemTime::now());
                        let _ = f.sync_all();
                    }
                    return Ok(());
                }
            }
            let mut f = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&tmp)?;
            f.write_all(&bytes)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                f.set_permissions(std::fs::Permissions::from_mode(mode))?;
            }
            let _ = f.set_modified(std::time::SystemTime::now());
            f.sync_all()?;
            Ok(())
        })();
        if let Err(err) = stage_res {
            let _ = std::fs::remove_file(&tmp);
            return Err(err);
        }
        // Re-verify immediately before atomic rename that no ancestor or destination was swapped for a symlink.
        if let Err(err) = verify_no_symlink_ancestors(parent) {
            let _ = std::fs::remove_file(&tmp);
            return Err(err);
        }
        if let Ok(m) = std::fs::symlink_metadata(&dst) {
            if m.file_type().is_symlink() || m.file_type().is_dir() {
                let _ = std::fs::remove_file(&tmp);
                bail!("Refusing to export onto symlink or directory '{}'", dst.display());
            }
        }
        if let Err(err) = std::fs::rename(&tmp, &dst) {
            let _ = std::fs::remove_file(&tmp);
            return Err(err.into());
        }
        Ok(())
    })
    .await?
}

pub(crate) async fn write_imported_file_under_root(
    dst_root: PathBuf,
    dst_rel: PathBuf,
    bytes: Vec<u8>,
    overwrite: bool,
) -> anyhow::Result<()> {
    tokio::task::spawn_blocking(move || {
        use std::io::Write;
        if overwrite {
            aos_core::security::write_file_no_symlink_under_root(&dst_root, &dst_rel, &bytes)?;
            return Ok(());
        }
        let mut cur = dst_root.clone();
        let mut comps = dst_rel.components().peekable();
        while let Some(comp) = comps.next() {
            let std::path::Component::Normal(seg) = comp else {
                bail!("Invalid relative import path '{}'", dst_rel.display());
            };
            cur.push(seg);
            if comps.peek().is_some() {
                if let Ok(meta) = std::fs::symlink_metadata(&cur) {
                    if meta.file_type().is_symlink() || !meta.is_dir() {
                        bail!("Refusing import through symlink or non-dir '{}'", cur.display());
                    }
                } else {
                    std::fs::create_dir(&cur)?;
                }
            }
        }
        let parent = cur.parent().context("Invalid import destination parent")?;
        verify_no_symlink_ancestors(parent)?;
        if let Ok(meta) = std::fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() || meta.file_type().is_dir() {
                bail!("Refusing import onto symlink or directory '{}'", cur.display());
            }
            bail!("Destination '{}' already exists and overwrite=false", cur.display());
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o644).custom_flags(libc::O_NOFOLLOW);
        }
        let mut f = opts.open(&cur).with_context(|| {
            format!("Destination '{}' already exists and overwrite=false", cur.display())
        })?;
        let res = (|| -> anyhow::Result<()> {
            f.write_all(&bytes)?;
            f.sync_all()?;
            Ok(())
        })();
        if let Err(err) = res {
            let _ = std::fs::remove_file(&cur);
            return Err(err);
        }
        Ok(())
    })
    .await
    .context("fs_import_file write task failed")?
}

pub(crate) struct ImportFileItem {
    pub(crate) canon_src: PathBuf,
    pub(crate) src_sha256: String,
    pub(crate) size_bytes: u64,
    pub(crate) clean_dst_rel: String,
    pub(crate) dst_full_path: PathBuf,
}

pub(crate) struct ImportFilePlan {
    pub(crate) items: Vec<ImportFileItem>,
    pub(crate) import_to: String,
    pub(crate) is_batch: bool,
    pub(crate) overwrite: bool,
    pub(crate) evidence_hash: String,
}

pub(crate) fn expand_home_tilde(raw: &str) -> PathBuf {
    if raw == "~" {
        if let Some(h) = std::env::var_os("HOME") {
            return PathBuf::from(h);
        }
    } else if let Some(rest) = raw.strip_prefix("~/") {
        if let Some(h) = std::env::var_os("HOME") {
            return PathBuf::from(h).join(rest);
        }
    }
    PathBuf::from(raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forbidden_export_dest_blocks_launch_agents_shells_and_git_configs() {
        for bad in [
            "/Users/alice/Library/LaunchAgents/com.evil.plist",
            "/Users/alice/.zshenv",
            "/Users/alice/.zlogin",
            "/Users/alice/.bash_profile",
            "/Users/alice/.gitconfig",
            "/Users/alice/.config/git/config",
            "/Users/alice/repo/_agents/hooks.json",
            "/Users/alice/repo/_agents/skills/demo/SKILL.md",
            "/Users/alice/repo/_agent/mcp_config.json",
        ] {
            assert!(is_forbidden_export_dest(bad, bad), "expected block for {bad}");
        }
        assert!(!is_forbidden_export_dest(
            "/Users/alice/Downloads/report.pdf",
            "/Users/alice/Downloads/report.pdf"
        ));
    }

    #[cfg(unix)]
    #[test]
    fn shadow_path_for_read_rejects_host_symlink_outside_dep_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let host = tmp.path().join("host");
        let shadow = tmp.path().join("shadow");
        std::fs::create_dir_all(host.join("src")).unwrap();
        std::fs::create_dir_all(host.join("node_modules/pkg")).unwrap();
        std::fs::create_dir_all(shadow.join("node_modules")).unwrap();
        std::fs::write(host.join("src/secret.txt"), "top-secret").unwrap();
        std::fs::write(host.join("node_modules/pkg/index.js"), "ok").unwrap();

        std::os::unix::fs::symlink(
            host.join("src/secret.txt"),
            shadow.join("node_modules/leak.txt"),
        )
        .unwrap();
        std::os::unix::fs::symlink(
            host.join("node_modules/pkg/index.js"),
            shadow.join("node_modules/ok.js"),
        )
        .unwrap();

        assert!(shadow_path_for_read(&shadow, &host, "node_modules/leak.txt").is_err());
        assert!(shadow_path_for_read(&shadow, &host, "node_modules/ok.js").is_ok());
    }

    #[tokio::test]
    async fn atomic_export_respects_overwrite_false() {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let dst = root.join("out.txt");
        std::fs::write(&dst, b"original").unwrap();
        let err = export_file_atomic_from_cas_or_bytes_with_overwrite(
            None,
            b"new".to_vec(),
            dst.clone(),
            false,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("overwrite=false"), "{err}");
        assert_eq!(std::fs::read(&dst).unwrap(), b"original");
    }

    #[test]
    fn p0_3_read_sandbox_file_bytes_blocks_tmpdir_agent_home_escape_and_secrets() {
        let tmp = tempfile::tempdir().unwrap();
        let shadow = tmp.path().join("shadow");
        let agent_home = tmp.path().join("agent_home");
        let org_pub = tmp.path().join("org_pub");
        std::fs::create_dir_all(&shadow).unwrap();
        std::fs::create_dir_all(agent_home.join("tmp")).unwrap();
        std::fs::create_dir_all(agent_home.join(".claude")).unwrap();
        std::fs::create_dir_all(&org_pub).unwrap();

        std::fs::write(agent_home.join(".claude/.credentials.json"), "secret-tok").unwrap();
        std::fs::write(agent_home.join("tmp/ok.txt"), "hello-tmp").unwrap();

        // $TMPDIR/.claude/.credentials.json must NEVER read agent_home/.claude/.credentials.json
        for bad in [
            "$TMPDIR/.claude/.credentials.json",
            "${TMPDIR}/.claude/.credentials.json",
        ] {
            let err = read_sandbox_file_bytes_no_symlink(&shadow, &agent_home, &org_pub, bad)
                .unwrap_err()
                .to_string();
            assert!(!err.is_empty(), "expected error for {bad}");
        }

        // Absolute path into agent_home/.claude/.credentials.json must also be rejected.
        let abs_cred = agent_home.join(".claude/.credentials.json");
        assert!(
            read_sandbox_file_bytes_no_symlink(
                &shadow,
                &agent_home,
                &org_pub,
                &abs_cred.display().to_string(),
            )
            .is_err()
        );

        // Legitimate file in agent_home/tmp/ succeeds via $TMPDIR and absolute path.
        let (_, bytes_var) =
            read_sandbox_file_bytes_no_symlink(&shadow, &agent_home, &org_pub, "$TMPDIR/ok.txt")
                .unwrap();
        assert_eq!(bytes_var, b"hello-tmp");
        let (_, bytes_abs) = read_sandbox_file_bytes_no_symlink(
            &shadow,
            &agent_home,
            &org_pub,
            &agent_home.join("tmp/ok.txt").display().to_string(),
        )
        .unwrap();
        assert_eq!(bytes_abs, b"hello-tmp");
    }

    #[test]
    fn p1_9_blocks_brain_transcripts_case_variants_and_tmpdir_dotenv() {
        assert!(safe_agent_home_artifact_root(Path::new("TMP/out.log")).is_some());
        assert!(safe_agent_home_artifact_root(Path::new("Imports/report.pdf")).is_some());
        assert!(safe_agent_home_artifact_root(Path::new(
            ".GEMINI/Antigravity-CLI/Brain/conv1/notes.md"
        ))
        .is_some());

        for bad_brain in [
            ".gemini/antigravity-cli/brain/conv1/.system_generated/logs/transcript.jsonl",
            ".gemini/antigravity-cli/brain/conv1/.system_generated/logs/transcript_full.jsonl",
            ".GEMINI/antigravity-cli/BRAIN/conv1/.System_Generated/Logs/Transcript.jsonl",
            ".gemini/antigravity-cli/brain/.system_generated/logs/transcript.jsonl",
        ] {
            assert!(
                safe_agent_home_artifact_root(Path::new(bad_brain)).is_none(),
                "expected block for {bad_brain}"
            );
        }

        let tmp = tempfile::tempdir().unwrap();
        let shadow = tmp.path().join("shadow");
        let host = tmp.path().join("host");
        let agent_home = tmp.path().join("agent_home");
        std::fs::create_dir_all(&shadow).unwrap();
        std::fs::create_dir_all(&host).unwrap();
        std::fs::create_dir_all(agent_home.join("tmp")).unwrap();
        std::fs::create_dir_all(agent_home.join(".gemini/antigravity-cli/brain/c1/.system_generated/logs")).unwrap();
        std::fs::write(agent_home.join("tmp/.env"), "API_KEY=secret\n").unwrap();
        std::fs::write(
            agent_home.join(".gemini/antigravity-cli/brain/c1/.system_generated/logs/transcript.jsonl"),
            "{}\n",
        )
        .unwrap();

        // $TMPDIR/.env must be blocked by resolve_fs_path_for_read.
        let env_err = resolve_fs_path_for_read(&shadow, &host, &agent_home, "$TMPDIR/.env")
            .unwrap_err()
            .to_string();
        assert!(
            env_err.contains("dotenv") || env_err.contains("forbidden"),
            "unexpected error: {env_err}"
        );

        // /run/aegis/agent/... transcript path must be blocked.
        let tr_err = resolve_fs_path_for_read(
            &shadow,
            &host,
            &agent_home,
            "/run/aegis/agent/.gemini/antigravity-cli/brain/c1/.system_generated/logs/transcript.jsonl",
        )
        .unwrap_err()
        .to_string();
        assert!(tr_err.contains("outside allowed"), "unexpected error: {tr_err}");

        // Post-canonicalization symlink inside tmp pointing to brain transcript or .env must be blocked.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(
                agent_home.join(".gemini/antigravity-cli/brain/c1/.system_generated/logs/transcript.jsonl"),
                agent_home.join("tmp/sneaky.txt"),
            )
            .unwrap();
            assert!(resolve_agent_home_artifact_for_read(&agent_home, Path::new("tmp/sneaky.txt")).is_err());

            std::os::unix::fs::symlink(
                agent_home.join("tmp/.env"),
                agent_home.join("tmp/env_link.txt"),
            )
            .unwrap();
            assert!(resolve_fs_path_for_read(&shadow, &host, &agent_home, "$TMPDIR/env_link.txt").is_err());
        }
    }
}
