use super::*;

const DIR_SIZE_MAX_DEPTH: usize = 64;
const DIR_SIZE_MAX_ENTRIES: usize = 500_000;

/// Symlink-safe bounded recursive directory byte counter.
/// Uses `symlink_metadata`, skips symlinks, and caps traversal depth and entry count.
pub fn compute_dir_size_bytes(root: &Path) -> u64 {
    let Ok(root_meta) = std::fs::symlink_metadata(root) else {
        return 0;
    };
    if root_meta.file_type().is_symlink() {
        return 0;
    }
    if root_meta.is_file() {
        return root_meta.len();
    }
    if !root_meta.is_dir() {
        return 0;
    }

    let mut total = 0u64;
    let mut visited = 0usize;
    let mut stack = vec![(root.to_path_buf(), 0usize)];

    while let Some((dir, depth)) = stack.pop() {
        if visited >= DIR_SIZE_MAX_ENTRIES {
            break;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if visited >= DIR_SIZE_MAX_ENTRIES {
                break;
            }
            visited += 1;
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_file() {
                total = total.saturating_add(meta.len());
            } else if meta.is_dir() && depth < DIR_SIZE_MAX_DEPTH {
                stack.push((path, depth + 1));
            }
        }
    }
    total
}

/// Safely removes transient build/cache subdirectories (`cargo_target`, `.cargo_target`,
/// `node_modules/.cache`, `__pycache__`, `tmp`) inside hibernated workspace trees while
/// preserving user source files, `.git`, non-cache directories, and never following symlinks.
/// Returns the total bytes reclaimed.
pub fn prune_hibernated_workspace_caches(ws_root: &Path, agent_shadows_root: Option<&Path>) -> u64 {
    fn prune_tree(root: &Path) -> u64 {
        let Ok(root_meta) = std::fs::symlink_metadata(root) else {
            return 0;
        };
        if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
            return 0;
        }
        let mut reclaimed = 0u64;
        let mut visited = 0usize;
        let mut stack = vec![(root.to_path_buf(), 0usize)];

        while let Some((dir, depth)) = stack.pop() {
            if visited >= DIR_SIZE_MAX_ENTRIES {
                break;
            }
            let parent_is_node_modules = dir
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n == "node_modules");
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                if visited >= DIR_SIZE_MAX_ENTRIES {
                    break;
                }
                visited += 1;
                let path = entry.path();
                let Ok(meta) = std::fs::symlink_metadata(&path) else {
                    continue;
                };
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    continue;
                }
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if name.eq_ignore_ascii_case(".git") {
                    continue;
                }
                let is_transient_cache = matches!(
                    name,
                    "cargo_target" | ".cargo_target" | "__pycache__" | "tmp"
                ) || (parent_is_node_modules && name == ".cache");

                if is_transient_cache {
                    let bytes = compute_dir_size_bytes(&path);
                    if std::fs::remove_dir_all(&path).is_ok() {
                        reclaimed = reclaimed.saturating_add(bytes);
                    }
                } else if depth < DIR_SIZE_MAX_DEPTH {
                    stack.push((path, depth + 1));
                }
            }
        }
        reclaimed
    }

    let mut total_reclaimed = prune_tree(ws_root);
    if let Some(shadows_root) = agent_shadows_root {
        total_reclaimed = total_reclaimed.saturating_add(prune_tree(shadows_root));
    }
    total_reclaimed
}

impl PaasControlPlane {
    fn org_op_lock(state_file: &Path, org_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        use std::collections::HashMap;
        use std::sync::{Mutex as StdMutex, OnceLock};
        type OrgOpLockMap = HashMap<(PathBuf, String), Arc<tokio::sync::Mutex<()>>>;
        static LOCKS: OnceLock<StdMutex<OrgOpLockMap>> = OnceLock::new();
        let map = LOCKS.get_or_init(|| StdMutex::new(HashMap::new()));
        let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .entry((state_file.to_path_buf(), org_id.to_string()))
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    async fn resolve_target_org(&self, org_id: &str, workspace_id: &str) -> String {
        if org_id != "*" {
            return org_id.to_string();
        }
        self.reload().await;
        self.state
            .read()
            .await
            .workspaces
            .iter()
            .find(|w| w.workspace_id == workspace_id)
            .map(|w| w.org_id.clone())
            .unwrap_or_else(|| org_id.to_string())
    }

    pub(super) fn sanitize_source_url_credentials(raw: &str) -> String {
        let trimmed = raw.trim();
        let Some(scheme_end) = trimmed.find("://") else {
            return trimmed.to_string();
        };
        let scheme_and_sep = &trimmed[..scheme_end + 3];
        let rest = &trimmed[scheme_end + 3..];
        let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..auth_end];
        let suffix = &rest[auth_end..];
        if let Some((_, host_port)) = authority.rsplit_once('@') {
            format!("{scheme_and_sep}{host_port}{suffix}")
        } else {
            trimmed.to_string()
        }
    }

    pub async fn list_workspaces(&self, org_id: Option<&str>) -> Vec<CloudWorkspaceRecord> {
        self.reload().await;
        self.state
            .read()
            .await
            .workspaces
            .iter()
            .filter(|w| org_id.is_none_or(|o| o == "*" || w.org_id == o))
            .cloned()
            .map(|mut w| {
                w.source_url = Self::sanitize_source_url_credentials(&w.source_url);
                w
            })
            .collect()
    }

    pub async fn get_workspace(
        &self,
        org_id: &str,
        workspace_id: &str,
    ) -> Option<CloudWorkspaceRecord> {
        self.reload().await;
        self.state
            .read()
            .await
            .workspaces
            .iter()
            .find(|w| (org_id == "*" || w.org_id == org_id) && w.workspace_id == workspace_id)
            .cloned()
            .map(|mut w| {
                w.source_url = Self::sanitize_source_url_credentials(&w.source_url);
                w
            })
    }

    pub(super) fn validate_identifier(kind: &str, value: &str) -> anyhow::Result<()> {
        let trimmed = value.trim();
        if trimmed.is_empty()
            || trimmed == "."
            || trimmed == ".."
            || trimmed.starts_with('-')
            || trimmed.contains("..")
            || !trimmed
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            bail!(
                "Invalid {} '{}': only ASCII alphanumeric, '-', '_', and '.' are allowed",
                kind,
                value
            );
        }
        Ok(())
    }

    pub(super) fn validate_branch_name(branch: &str) -> anyhow::Result<()> {
        let trimmed = branch.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('-')
            || trimmed.starts_with('/')
            || trimmed.ends_with('/')
            || trimmed.ends_with('.')
            || trimmed.ends_with(".lock")
            || trimmed.contains("..")
            || trimmed.contains("//")
            || trimmed.contains("@{")
            || !trimmed
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/'))
        {
            bail!("Invalid git branch name '{}'", branch);
        }
        Ok(())
    }

    fn extract_git_host_and_port(url: &str) -> Option<(String, u16)> {
        let trimmed = url.trim();
        let lower = trimmed.to_ascii_lowercase();
        let (default_port, authority_rest) = if let Some(r) = lower.strip_prefix("https://") {
            (443u16, r.split(['/', '?']).next().unwrap_or(""))
        } else if let Some(r) = lower.strip_prefix("http://") {
            (80u16, r.split(['/', '?']).next().unwrap_or(""))
        } else if let Some(r) = lower.strip_prefix("ssh://") {
            (22u16, r.split(['/', '?']).next().unwrap_or(""))
        } else if let Some(r) = lower.strip_prefix("git://") {
            (9418u16, r.split(['/', '?']).next().unwrap_or(""))
        } else if !lower.contains("://") && lower.contains('@') && lower.contains(':') {
            let after_at = lower.rsplit('@').next().unwrap_or("");
            let host_only = after_at.split(':').next().unwrap_or("");
            return (!host_only.is_empty()).then(|| (host_only.trim_end_matches('.').to_string(), 22));
        } else {
            return None;
        };

        let host_port = authority_rest.rsplit('@').next().unwrap_or(authority_rest);
        let (host, port) = if let Some(after_open) = host_port.strip_prefix('[') {
            let (h, after_close) = after_open.split_once(']')?;
            let p = if let Some(ps) = after_close.strip_prefix(':') {
                ps.parse::<u16>().ok()?
            } else {
                default_port
            };
            (h, p)
        } else if let Some((h, ps)) = host_port.rsplit_once(':') {
            if h.contains(':') {
                return None;
            }
            (h, ps.parse::<u16>().ok()?)
        } else {
            (host_port, default_port)
        };
        let clean = host.trim_end_matches('.');
        if clean.is_empty() || port == 0 {
            None
        } else {
            Some((clean.to_string(), port))
        }
    }

    fn is_obfuscated_ip_host(host: &str) -> bool {
        if host.parse::<u32>().is_ok()
            || host.starts_with("0x")
            || host.starts_with("0X")
        {
            return true;
        }
        let segs: Vec<&str> = host.split('.').collect();
        segs.len() == 4
            && segs
                .iter()
                .all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit() || b == b'x' || b == b'X'))
            && segs.iter().any(|s| {
                (s.len() > 1 && s.starts_with('0')) || s.starts_with("0x") || s.starts_with("0X")
            })
    }

    pub(crate) fn is_ssrf_or_internal_git_url(url: &str) -> bool {
        let lower = url.trim().to_ascii_lowercase();
        if lower.starts_with("file://")
            || lower.starts_with("ext::")
            || lower.starts_with("fd::")
        {
            return true;
        }
        let Some((host, _port)) = Self::extract_git_host_and_port(&lower) else {
            return lower.contains("://") || lower.contains('@');
        };
        if host.is_empty()
            || host == "localhost"
            || host.ends_with(".localhost")
            || host == "metadata.google.internal"
            || host == "metadata.goog"
            || host.ends_with(".internal")
            || Self::is_obfuscated_ip_host(&host)
        {
            return true;
        }
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            return aos_core::security::is_forbidden_outbound_ip(ip);
        }
        false
    }

    pub(super) async fn start_git_ssrf_guard_proxy() -> anyhow::Result<(String, GitSsrfProxyGuard)> {
        use base64::Engine as _;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        const HEADER_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
        const IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
        const TUNNEL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);
        const MAX_HEADER_LINE_BYTES: usize = 8192;
        const MAX_TOTAL_HEADER_BYTES: usize = 64 * 1024;
        const MAX_HEADER_COUNT: usize = 64;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let auth_user = format!("aegis-git-{}", uuid::Uuid::new_v4().simple());
        let auth_pass = format!("{}", uuid::Uuid::new_v4().simple());
        let expected_auth = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("{auth_user}:{auth_pass}"))
        );
        let proxy_url = format!("http://{auth_user}:{auth_pass}@{addr}");
        let expected_auth_srv = expected_auth.clone();

        let handle = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let expected_auth_conn = expected_auth_srv.clone();
                tokio::spawn(async move {
                    let mut reader = BufReader::new(stream);
                    let mut req_line = String::new();
                    let mut header_lines = Vec::new();
                    let read_res = tokio::time::timeout(HEADER_READ_TIMEOUT, async {
                        let mut total_bytes = 0usize;
                        let n = reader.read_line(&mut req_line).await.unwrap_or(0);
                        if n == 0 || req_line.len() > MAX_HEADER_LINE_BYTES {
                            return Err(400u16);
                        }
                        total_bytes += req_line.len();
                        loop {
                            let mut line = String::new();
                            let hn = reader.read_line(&mut line).await.unwrap_or(0);
                            if hn == 0 || line == "\r\n" || line == "\n" {
                                break;
                            }
                            if line.len() > MAX_HEADER_LINE_BYTES
                                || header_lines.len() >= MAX_HEADER_COUNT
                                || total_bytes.saturating_add(line.len()) > MAX_TOTAL_HEADER_BYTES
                            {
                                return Err(431u16);
                            }
                            total_bytes += line.len();
                            header_lines.push(line);
                        }
                        Ok(())
                    })
                    .await;
                    match read_res {
                        Ok(Ok(())) => {}
                        Ok(Err(code)) => {
                            let mut client = reader.into_inner();
                            let msg = if code == 431 {
                                b"HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n".as_slice()
                            } else {
                                b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n".as_slice()
                            };
                            let _ = tokio::time::timeout(IO_TIMEOUT, client.write_all(msg)).await;
                            return;
                        }
                        Err(_) => {
                            let mut client = reader.into_inner();
                            let _ = tokio::time::timeout(
                                IO_TIMEOUT,
                                client.write_all(
                                    b"HTTP/1.1 408 Request Timeout\r\nConnection: close\r\n\r\n",
                                ),
                            )
                            .await;
                            return;
                        }
                    }

                    let provided_auth = header_lines.iter().find_map(|h| {
                        let (k, v) = h.split_once(':')?;
                        if k.trim().eq_ignore_ascii_case("proxy-authorization") {
                            Some(v.trim())
                        } else {
                            None
                        }
                    });
                    if !provided_auth
                        .is_some_and(|v| Self::secrets_match(v, &expected_auth_conn))
                    {
                        let mut client = reader.into_inner();
                        let _ = tokio::time::timeout(
                            IO_TIMEOUT,
                            client.write_all(
                                b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"aegis-git-ssrf-proxy\"\r\nConnection: close\r\n\r\n",
                            ),
                        )
                        .await;
                        return;
                    }

                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let target = parts.next().unwrap_or("");
                    let buffered_tail = reader.buffer().to_vec();
                    let mut client = reader.into_inner();

                    let connect_validated = |host: String, port: u16| async move {
                        if !matches!(port, 443 | 80) {
                            return Err(());
                        }
                        let lower_host = host.to_ascii_lowercase();
                        if lower_host == "localhost"
                            || lower_host.ends_with(".localhost")
                            || lower_host.ends_with(".local")
                            || lower_host.ends_with(".internal")
                        {
                            return Err(());
                        }
                        let addrs: Vec<std::net::SocketAddr> =
                            tokio::net::lookup_host((lower_host.as_str(), port))
                                .await
                                .map_err(|_| ())?
                                .collect();
                        if addrs.is_empty()
                            || addrs
                                .iter()
                                .any(|a| aos_core::security::is_forbidden_outbound_ip(a.ip()))
                        {
                            return Err(());
                        }
                        for a in addrs {
                            if let Ok(Ok(s)) = tokio::time::timeout(
                                std::time::Duration::from_secs(15),
                                tokio::net::TcpStream::connect(a),
                            )
                            .await
                            {
                                return Ok(s);
                            }
                        }
                        Err(())
                    };

                    if method.eq_ignore_ascii_case("CONNECT") {
                        let Some((host, port)) = parse_ssrf_proxy_authority(target, None) else {
                            let _ = tokio::time::timeout(
                                IO_TIMEOUT,
                                client.write_all(
                                    b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n",
                                ),
                            )
                            .await;
                            return;
                        };
                        let Ok(mut upstream) = connect_validated(host, port).await else {
                            let _ = tokio::time::timeout(
                                IO_TIMEOUT,
                                client.write_all(
                                    b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n",
                                ),
                            )
                            .await;
                            return;
                        };
                        if !matches!(
                            tokio::time::timeout(
                                IO_TIMEOUT,
                                client.write_all(
                                    b"HTTP/1.1 200 Connection Established\r\n\r\n",
                                ),
                            )
                            .await,
                            Ok(Ok(()))
                        ) {
                            return;
                        }
                        if !buffered_tail.is_empty()
                            && !matches!(
                                tokio::time::timeout(
                                    IO_TIMEOUT,
                                    upstream.write_all(&buffered_tail),
                                )
                                .await,
                                Ok(Ok(()))
                            )
                        {
                            return;
                        }
                        let _ = tokio::time::timeout(
                            TUNNEL_TIMEOUT,
                            tokio::io::copy_bidirectional(&mut client, &mut upstream),
                        )
                        .await;
                    } else if let Some(rest) = target
                        .strip_prefix("http://")
                        .or_else(|| target.strip_prefix("HTTP://"))
                    {
                        let (auth, path) = match rest.find(['/', '?', '#']) {
                            Some(idx) => {
                                if rest.as_bytes()[idx] == b'/' {
                                    (&rest[..idx], rest[idx..].to_string())
                                } else {
                                    (&rest[..idx], format!("/{}", &rest[idx..]))
                                }
                            }
                            None => (rest, "/".to_string()),
                        };
                        let Some((host, port)) = parse_ssrf_proxy_authority(auth, Some(80)) else {
                            let _ = tokio::time::timeout(
                                IO_TIMEOUT,
                                client.write_all(
                                    b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n",
                                ),
                            )
                            .await;
                            return;
                        };
                        let Ok(mut upstream) = connect_validated(host, port).await else {
                            let _ = tokio::time::timeout(
                                IO_TIMEOUT,
                                client.write_all(
                                    b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n",
                                ),
                            )
                            .await;
                            return;
                        };
                        let mut head = format!("{method} {path} HTTP/1.1\r\n");
                        for h in &header_lines {
                            let low = h.to_ascii_lowercase();
                            if !low.starts_with("proxy-connection:")
                                && !low.starts_with("proxy-authorization:")
                            {
                                head.push_str(h);
                            }
                        }
                        head.push_str("\r\n");
                        if !matches!(
                            tokio::time::timeout(IO_TIMEOUT, upstream.write_all(head.as_bytes()))
                                .await,
                            Ok(Ok(()))
                        ) {
                            return;
                        }
                        if !buffered_tail.is_empty()
                            && !matches!(
                                tokio::time::timeout(
                                    IO_TIMEOUT,
                                    upstream.write_all(&buffered_tail),
                                )
                                .await,
                                Ok(Ok(()))
                            )
                        {
                            return;
                        }
                        let _ = tokio::time::timeout(
                            TUNNEL_TIMEOUT,
                            tokio::io::copy_bidirectional(&mut client, &mut upstream),
                        )
                        .await;
                    } else {
                        let _ = tokio::time::timeout(
                            IO_TIMEOUT,
                            client.write_all(
                                b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n",
                            ),
                        )
                        .await;
                    }
                    let _ = tokio::time::timeout(IO_TIMEOUT, client.shutdown()).await;
                });
            }
        });
        Ok((proxy_url, GitSsrfProxyGuard { handle, password: auth_pass }))
    }

    pub(super) async fn validate_remote_git_url(url: &str) -> anyhow::Result<()> {
        let trimmed = url.trim();
        let lower = trimmed.to_ascii_lowercase();
        if trimmed.is_empty()
            || trimmed.starts_with('-')
            || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            bail!("Unsupported or unsafe workspace source_url '{}'", url);
        }
        if !lower.starts_with("https://") && !lower.starts_with("http://") {
            bail!(
                "Unsupported remote git scheme in source_url '{}' (only https:// or http:// permitted for cloud workspaces; ssh/git@ is disallowed)",
                url
            );
        }
        if Self::is_ssrf_or_internal_git_url(trimmed) {
            bail!(
                "Refusing to clone internal or loopback git URL '{}'",
                url
            );
        }
        let (host, port) = Self::extract_git_host_and_port(trimmed)
            .with_context(|| format!("Invalid git URL '{}'", url))?;
        if host.parse::<std::net::IpAddr>().is_err() {
            let addrs: Vec<std::net::SocketAddr> =
                tokio::net::lookup_host((host.as_str(), port))
                    .await
                    .with_context(|| format!("DNS lookup failed for git host '{}'", host))?
                    .collect();
            if addrs.is_empty() {
                bail!("No DNS records resolved for git host '{}'", host);
            }
            for addr in addrs {
                if aos_core::security::is_forbidden_outbound_ip(addr.ip()) {
                    bail!(
                        "Refusing to clone git URL '{}': host resolved to forbidden IP '{}'",
                        url,
                        addr.ip()
                    );
                }
            }
        }
        Ok(())
    }

    pub(super) fn validate_local_source_dir(&self, src_path: &Path) -> anyhow::Result<PathBuf> {
        let canon = std::fs::canonicalize(src_path)
            .with_context(|| format!("Failed to resolve source directory '{}'", src_path.display()))?;
        if let Some(rt_root) = self.state_file.parent() {
            let canon_rt = std::fs::canonicalize(rt_root).unwrap_or_else(|_| rt_root.to_path_buf());
            if canon.starts_with(&canon_rt) {
                bail!(
                    "Refusing to clone from inside Aegis runtime state directory '{}'",
                    canon.display()
                );
            }
        }
        if let Ok(canon_ws_root) = std::fs::canonicalize(&self.workspaces_root) {
            if canon.starts_with(&canon_ws_root) {
                bail!(
                    "Refusing to clone from another tenant workspace directory '{}'",
                    canon.display()
                );
            }
        }
        if let Some(home) = std::env::var_os("HOME")
            .map(PathBuf::from)
            .and_then(|h| std::fs::canonicalize(&h).ok())
        {
            if canon == home || home.starts_with(&canon) {
                bail!(
                    "Refusing to provision workspace from user home or ancestor '{}'",
                    canon.display()
                );
            }
        }
        let s = canon.to_string_lossy();
        const FORBIDDEN_PREFIXES: &[&str] = &[
            "/etc",
            "/private/etc",
            "/root",
            "/proc",
            "/sys",
            "/dev",
            "/boot",
            "/var/run",
            "/private/var/run",
            "/private/tmp",
            "/run",
            "/usr",
            "/bin",
            "/sbin",
            "/lib",
            "/system",
            "/library",
        ];
        let lower_s = s.to_ascii_lowercase();
        if s == "/"
            || FORBIDDEN_PREFIXES
                .iter()
                .any(|p| lower_s == *p || lower_s.starts_with(&format!("{p}/")))
            || aos_policy::AegisPolicyKernel::is_forbidden_import_source(&s)
            || crate::fs_transfer::is_forbidden_export_dest(&s, &s)
        {
            bail!(
                "Refusing to provision workspace from restricted host path '{}'",
                canon.display()
            );
        }
        Ok(canon)
    }

    pub(super) fn host_repo_path_for_write(root: &Path, rel: &str) -> anyhow::Result<(String, PathBuf)> {
        use std::path::Component;
        let mut rel_path = PathBuf::new();
        for comp in Path::new(rel.trim_start_matches('/')).components() {
            match comp {
                Component::Normal(c) => rel_path.push(c),
                Component::CurDir => {}
                _ => bail!("Path traversal outside workspace is forbidden: '{}'", rel),
            }
        }
        if rel_path.as_os_str().is_empty() {
            bail!("Empty relative path is forbidden");
        }
        if rel_path.components().any(|c| {
            c.as_os_str()
                .to_str()
                .is_some_and(|s| s.eq_ignore_ascii_case(".git"))
        }) {
            bail!("Refusing to write inside .git directory");
        }
        let mut cur = root.to_path_buf();
        for comp in rel_path.components() {
            cur.push(comp);
            match std::fs::symlink_metadata(&cur) {
                Ok(meta) if meta.file_type().is_symlink() => bail!(
                    "Refusing to write through symlink '{}' in cloud workspace",
                    cur.strip_prefix(root).unwrap_or(&cur).display()
                ),
                Ok(_) => {}
                Err(_) => break,
            }
        }
        let full = root.join(&rel_path);
        Ok((rel_path.to_string_lossy().into_owned(), full))
    }

    /// Provision a Cloud Workspace from a local directory or remote Git URL, initialize a Git baseline,
    /// enforce tenant plan concurrency limits, and spawn isolated CoW shadow workspaces.
    pub async fn provision_workspace(
        &self,
        kernel: &AegisRuntimeKernel,
        org_id: &str,
        workspace_id: &str,
        source_url_or_path: &str,
        branch: &str,
        agents: Vec<String>,
    ) -> anyhow::Result<CloudWorkspaceRecord> {
        self.provision_workspace_with_policy(
            kernel,
            org_id,
            workspace_id,
            source_url_or_path,
            branch,
            agents,
            true,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn provision_workspace_with_policy(
        &self,
        kernel: &AegisRuntimeKernel,
        org_id: &str,
        workspace_id: &str,
        source_url_or_path: &str,
        branch: &str,
        agents: Vec<String>,
        allow_local_source: bool,
    ) -> anyhow::Result<CloudWorkspaceRecord> {
        let org_id = org_id.trim();
        Self::validate_identifier("org_id", org_id)?;
        let org_lock_arc = Self::org_op_lock(&self.state_file, org_id);
        let _org_lock = org_lock_arc.lock().await;
        self.reload().await;
        let ws_id = if workspace_id.trim().is_empty() {
            format!("ws-{}", &Uuid::new_v4().to_string()[..8])
        } else {
            workspace_id.trim().to_string()
        };
        Self::validate_identifier("workspace_id", &ws_id)?;
        let branch = if branch.trim().is_empty() {
            "main"
        } else {
            branch.trim()
        };
        Self::validate_branch_name(branch)?;
        let source_url_or_path = source_url_or_path.trim();
        let lower_source = source_url_or_path.to_ascii_lowercase();
        let is_cloud_sync = source_url_or_path == "." || source_url_or_path == "cloud-sync";
        let is_remote_git = lower_source.starts_with("http://")
            || lower_source.starts_with("https://")
            || lower_source.starts_with("git@");
        if source_url_or_path.starts_with('-')
            || lower_source.starts_with("file://")
            || lower_source.starts_with("ext::")
            || lower_source.starts_with("fd::")
        {
            bail!(
                "Unsupported or unsafe workspace source_url '{}'",
                source_url_or_path
            );
        }
        if lower_source.starts_with("git@") {
            bail!(
                "Unsupported remote git scheme in source_url '{}': git@ SSH URLs are disallowed for cloud workspaces",
                source_url_or_path
            );
        }
        if Self::is_ssrf_or_internal_git_url(source_url_or_path) {
            bail!(
                "Refusing to clone internal or loopback git URL '{}'",
                source_url_or_path
            );
        }
        if is_remote_git {
            Self::validate_remote_git_url(source_url_or_path).await?;
        } else if !is_cloud_sync && !allow_local_source {
            bail!(
                "LOCAL_SOURCE_FORBIDDEN: Provisioning a cloud workspace from a local host directory ('{}') is restricted to the server operator; use source_url='cloud-sync' with /v1/workspaces/sync-up or an https:// Git URL",
                source_url_or_path
            );
        }

        let agent_list = if agents.is_empty() {
            vec!["cloud-coder-1".to_string()]
        } else {
            agents
        };
        for ag in &agent_list {
            Self::validate_identifier("agent_id", ag)?;
        }

        // Check tenant plan workspace count and concurrency limits
        let (plan_tier, max_agents, other_ws_count) = {
            let state = self.state.read().await;
            let tier = state
                .tenants
                .iter()
                .find(|t| t.org_id == org_id)
                .map(|t| t.plan_tier)
                .unwrap_or(PlanTier::Community);
            let max_ag = state
                .tenants
                .iter()
                .find(|t| t.org_id == org_id)
                .map(|t| t.max_concurrent_agents)
                .unwrap_or_else(|| tier.max_concurrent_agents());
            let other_ws = state
                .workspaces
                .iter()
                .filter(|w| w.org_id == org_id && w.workspace_id != ws_id)
                .count();
            (tier, max_ag, other_ws)
        };
        if other_ws_count >= plan_tier.max_workspaces() {
            bail!(
                "Tenant '{}' plan ({}) allows at most {} cloud workspace (upgrade to Pro for multiple workspaces)",
                org_id,
                plan_tier.as_str(),
                plan_tier.max_workspaces()
            );
        }
        if agent_list.len() > max_agents {
            bail!(
                "Tenant '{}' plan allows at most {} concurrent cloud agents (requested {})",
                org_id,
                max_agents,
                agent_list.len()
            );
        }

        let vault_status = kernel.ensure_org_vault(org_id).await?;
        let host_repo = if vault_status.encrypted {
            vault_status
                .mount_dir
                .join("paas_workspaces")
                .join(&ws_id)
                .join("host_repo")
        } else {
            self.workspaces_root
                .join(org_id)
                .join(&ws_id)
                .join("host_repo")
        };
        if host_repo.exists() {
            let _ = tokio::fs::remove_dir_all(&host_repo).await;
        }
        if let Some(parent) = host_repo.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }

        let sanitized_source_url = Self::sanitize_source_url_credentials(source_url_or_path);
        let src_path = Path::new(source_url_or_path);
        if is_remote_git {
            let parent_dir = host_repo
                .parent()
                .map(|p| p.to_path_buf())
                .context("cloud workspace host_repo missing parent directory")?;
            let clone_url = source_url_or_path.to_string();
            let clone_branch = branch.to_string();
            let clone_dst = host_repo.to_string_lossy().into_owned();
            let is_http_remote =
                lower_source.starts_with("http://") || lower_source.starts_with("https://");
            let proxy_guard = if is_http_remote {
                Some(Self::start_git_ssrf_guard_proxy().await?)
            } else {
                None
            };
            let proxy_url = proxy_guard.as_ref().map(|(u, _)| u.clone());
            let git_bin = crate::resolve_system_git_binary()?;
            let mut cmd = tokio::process::Command::new(&git_bin);
            cmd.kill_on_drop(true);
            cmd.current_dir(&parent_dir);
            cmd.env_clear();
            if let Ok(path) = std::env::var("PATH") {
                cmd.env("PATH", path);
            }
            cmd.env("GIT_CONFIG_NOSYSTEM", "1");
            cmd.env("GIT_CONFIG_GLOBAL", "/dev/null");
            cmd.env("GIT_TERMINAL_PROMPT", "0");
            cmd.env("GCM_INTERACTIVE", "never");
            cmd.arg("-C")
                .arg(&parent_dir)
                .arg("--literal-pathspecs")
                .arg("-c")
                .arg("core.hooksPath=/dev/null")
                .arg("-c")
                .arg("core.fsmonitor=false")
                .arg("-c")
                .arg("core.sshCommand=false")
                .arg("-c")
                .arg("protocol.file.allow=never")
                .arg("-c")
                .arg("protocol.ext.allow=never")
                .arg("-c")
                .arg("protocol.fd.allow=never")
                .arg("-c")
                .arg("http.followRedirects=false");
            if let Some(ref p) = proxy_url {
                cmd.arg("-c")
                    .arg(format!("http.proxy={p}"))
                    .arg("-c")
                    .arg(format!("https.proxy={p}"));
            }
            cmd.arg("clone")
                .arg("--depth")
                .arg("1")
                .arg("--branch")
                .arg(&clone_branch)
                .arg("--")
                .arg(&clone_url)
                .arg(&clone_dst);

            let output = tokio::time::timeout(
                std::time::Duration::from_secs(120),
                cmd.output(),
            )
            .await
            .map_err(|_| anyhow::anyhow!("git clone timed out after 120s for '{}'", sanitized_source_url))?
            .context("git clone task failed")?;
            let proxy_pass = proxy_guard.as_ref().map(|(_, g)| g.password.clone());
            drop(proxy_guard);
            if !output.status.success() {
                let mut err_msg = String::from_utf8_lossy(&output.stderr).trim().to_string();
                if let Some(ref pw) = proxy_pass {
                    err_msg = err_msg.replace(pw, "[REDACTED]");
                }
                if sanitized_source_url != clone_url {
                    err_msg = err_msg.replace(&clone_url, &sanitized_source_url);
                }
                bail!(
                    "git clone failed for '{}' (branch '{}'): {}",
                    sanitized_source_url,
                    branch,
                    err_msg
                );
            }
            if sanitized_source_url != clone_url {
                let repo_clean = host_repo.clone();
                let sanitized_remote = sanitized_source_url.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    if let Ok(git_bin) = crate::resolve_system_git_binary() {
                        let _ = crate::run_sanitized_host_git(
                            &git_bin,
                            &repo_clean,
                            &[],
                            &[
                                "remote".into(),
                                "set-url".into(),
                                "origin".into(),
                                sanitized_remote,
                            ],
                        );
                    }
                })
                .await;
            }
        } else if allow_local_source && !is_cloud_sync && src_path.exists() && src_path.is_dir() {
            let safe_src = self.validate_local_source_dir(src_path)?;
            CoWWorkspace::cow_sync_dir(&safe_src, &host_repo).await?;
        } else {
            tokio::fs::create_dir_all(&host_repo).await?;
            tokio::fs::write(
                host_repo.join("README.md"),
                format!("# Cloud Workspace `{}` (`{}`)\n", ws_id, sanitized_source_url),
            )
            .await?;
        }

        if !host_repo.join(".git").exists() {
            let repo_init = host_repo.clone();
            let branch_owned = branch.to_string();
            tokio::task::spawn_blocking(move || {
                if let Ok(git_bin) = crate::resolve_system_git_binary() {
                    let _ = crate::run_sanitized_host_git(
                        &git_bin,
                        &repo_init,
                        &[],
                        &["init".into(), "-b".into(), branch_owned],
                    );
                    let _ = crate::run_sanitized_host_git(
                        &git_bin,
                        &repo_init,
                        &[],
                        &["config".into(), "user.name".into(), "Aegis Cloud PaaS".into()],
                    );
                    let _ = crate::run_sanitized_host_git(
                        &git_bin,
                        &repo_init,
                        &[],
                        &["config".into(), "user.email".into(), "paas@aegis-os.dev".into()],
                    );
                    let _ = crate::run_sanitized_host_git(&git_bin, &repo_init, &[], &["add".into(), "-A".into()]);
                    let _ = crate::run_sanitized_host_git(
                        &git_bin,
                        &repo_init,
                        &[],
                        &[
                            "commit".into(),
                            "-m".into(),
                            "chore: initial cloud workspace baseline".into(),
                            "--allow-empty".into(),
                        ],
                    );
                }
            })
            .await?;
        }

        for agent_id in &agent_list {
            let identity = AgentIdentity::new(org_id, agent_id.clone(), "Aegis Cloud Agent");
            kernel
                .ensure_agent_environment(
                    identity,
                    &host_repo,
                    IsolationTier::NativeOsSandbox,
                    vec!["*".to_string()],
                )
                .await?;
        }

        let host_repo_for_size = host_repo.clone();
        let disk_usage_bytes =
            tokio::task::spawn_blocking(move || compute_dir_size_bytes(&host_repo_for_size))
                .await
                .unwrap_or(0);
        let repo_bytes = disk_usage_bytes.max(4096);
        let cow_saved = repo_bytes.saturating_mul(agent_list.len() as u64);
        let now = Utc::now().timestamp_millis();

        let record = CloudWorkspaceRecord {
            workspace_id: ws_id.clone(),
            org_id: org_id.to_string(),
            source_url: sanitized_source_url,
            branch: branch.to_string(),
            host_repo_path: host_repo.clone(),
            agents: agent_list.clone(),
            created_at_ms: now,
            status: WorkspaceLifecycleState::Active,
            last_active_ms: now,
            hibernated_at_ms: None,
            cow_saved_bytes: cow_saved,
            disk_usage_bytes,
        };

        let org_owned = org_id.to_string();
        let ws_id_owned = ws_id.clone();
        let rec_insert = record.clone();
        let insert_res = self
            .with_state_mut(move |state| {
                let tier = state
                    .tenants
                    .iter()
                    .find(|t| t.org_id == org_owned)
                    .map(|t| t.plan_tier)
                    .unwrap_or(PlanTier::Community);
                let max_ag = state
                    .tenants
                    .iter()
                    .find(|t| t.org_id == org_owned)
                    .map(|t| t.max_concurrent_agents)
                    .unwrap_or_else(|| tier.max_concurrent_agents());
                let other_ws_count = state
                    .workspaces
                    .iter()
                    .filter(|w| w.org_id == org_owned && w.workspace_id != ws_id_owned)
                    .count();
                if other_ws_count >= tier.max_workspaces() {
                    bail!(
                        "Tenant '{}' plan ({}) allows at most {} cloud workspace (upgrade to Pro for multiple workspaces)",
                        org_owned,
                        tier.as_str(),
                        tier.max_workspaces()
                    );
                }
                if rec_insert.agents.len() > max_ag {
                    bail!(
                        "Tenant '{}' plan allows at most {} concurrent cloud agents (requested {})",
                        org_owned,
                        max_ag,
                        rec_insert.agents.len()
                    );
                }
                let other_disk: u64 = state
                    .workspaces
                    .iter()
                    .filter(|w| w.org_id == org_owned && w.workspace_id != ws_id_owned)
                    .map(|w| w.disk_usage_bytes)
                    .sum();
                let total_disk = other_disk.saturating_add(rec_insert.disk_usage_bytes);
                if total_disk > tier.max_workspace_disk_bytes() {
                    bail!(
                        "QUOTA_EXCEEDED: Tenant '{}' ({} plan) disk usage ({} bytes) exceeds max workspace disk quota of {} bytes.",
                        org_owned,
                        tier.as_str(),
                        total_disk,
                        tier.max_workspace_disk_bytes()
                    );
                }
                state
                    .workspaces
                    .retain(|w| !(w.org_id == org_owned && w.workspace_id == ws_id_owned));
                state.workspaces.push(rec_insert);
                if let Some(t) = state.tenants.iter_mut().find(|t| t.org_id == org_owned) {
                    t.total_disk_usage_bytes = total_disk;
                    t.updated_at_ms = now;
                }
                Ok(())
            })
            .await;
        if let Err(err) = insert_res {
            kernel.evict_agent_environments(org_id, &agent_list).await;
            let _ = tokio::fs::remove_dir_all(&host_repo).await;
            return Err(err);
        }
        let _ = self
            .record_usage(org_id, Some(&ws_id), 1, 0, cow_saved)
            .await;
        Ok(record)
    }

    /// Transition a Cloud Workspace into Scale-to-Zero (`Hibernated`), releasing in-memory sandbox
    /// handles, pruning transient build/cache directories, and updating workspace/tenant disk usage.
    pub async fn hibernate_workspace(
        &self,
        kernel: &AegisRuntimeKernel,
        org_id: &str,
        workspace_id: &str,
    ) -> anyhow::Result<CloudWorkspaceRecord> {
        let target_org = self.resolve_target_org(org_id, workspace_id).await;
        let org_lock_arc = Self::org_op_lock(&self.state_file, &target_org);
        let _org_lock = org_lock_arc.lock().await;

        let now = Utc::now().timestamp_millis();
        let org_owned = org_id.to_string();
        let ws_owned = workspace_id.to_string();
        let (record, has_other_active) = self
            .with_state_mut(move |state| {
                let ws = state
                    .workspaces
                    .iter_mut()
                    .find(|w| {
                        (org_owned == "*" || w.org_id == org_owned) && w.workspace_id == ws_owned
                    })
                    .with_context(|| {
                        format!("Cloud workspace '{}/{}' not found", org_owned, ws_owned)
                    })?;
                ws.status = WorkspaceLifecycleState::Hibernated;
                ws.hibernated_at_ms = Some(now);
                let cloned = ws.clone();
                if let Some(t) = state.tenants.iter_mut().find(|t| t.org_id == cloned.org_id) {
                    t.updated_at_ms = now;
                }
                let has_other = state.workspaces.iter().any(|w| {
                    w.org_id == cloned.org_id
                        && w.workspace_id != cloned.workspace_id
                        && w.status == WorkspaceLifecycleState::Active
                });
                Ok((cloned, has_other))
            })
            .await?;
        kernel
            .evict_agent_environments(&record.org_id, &record.agents)
            .await;
        let _ = kernel.ensure_org_vault(&record.org_id).await;

        let ws_root = record.host_repo_path.clone();
        let org_agents_dir = kernel
            .runtime_data_root
            .join("orgs")
            .join(&record.org_id)
            .join("agents");
        let agents_for_prune = record.agents.clone();
        let new_disk_bytes = tokio::task::spawn_blocking(move || {
            if !has_other_active {
                prune_hibernated_workspace_caches(&ws_root, Some(&org_agents_dir));
            } else {
                prune_hibernated_workspace_caches(&ws_root, None);
                let canon_ws = std::fs::canonicalize(&ws_root).unwrap_or_else(|_| ws_root.clone());
                let ws_hash = aos_core::session::workspace_id_for_path(&canon_ws);
                for agent_id in &agents_for_prune {
                    let agent_dir = org_agents_dir.join(agent_id);
                    let per_ws_dir = agent_dir.join("workspaces").join(&ws_hash);
                    if per_ws_dir.exists() {
                        prune_hibernated_workspace_caches(&per_ws_dir, None);
                    }
                    let default_cow = agent_dir.join("cow_workspace");
                    let matches_default = std::fs::read_to_string(default_cow.join(".host_source_root"))
                        .ok()
                        .map(|s| PathBuf::from(s.trim()))
                        .is_some_and(|p| p == canon_ws);
                    if matches_default {
                        prune_hibernated_workspace_caches(&default_cow, None);
                    }
                }
            }
            compute_dir_size_bytes(&ws_root)
        })
        .await
        .unwrap_or(record.disk_usage_bytes);

        let rec_org = record.org_id.clone();
        let rec_ws_id = record.workspace_id.clone();
        let (updated_record, has_other_active_now) = self
            .with_state_mut(move |state| {
                let mut out = None;
                if let Some(ws) = state
                    .workspaces
                    .iter_mut()
                    .find(|w| w.org_id == rec_org && w.workspace_id == rec_ws_id)
                {
                    ws.disk_usage_bytes = new_disk_bytes;
                    out = Some(ws.clone());
                }
                let total_disk: u64 = state
                    .workspaces
                    .iter()
                    .filter(|w| w.org_id == rec_org)
                    .map(|w| w.disk_usage_bytes)
                    .sum();
                if let Some(t) = state.tenants.iter_mut().find(|t| t.org_id == rec_org) {
                    t.total_disk_usage_bytes = total_disk;
                    t.updated_at_ms = now;
                }
                let has_other_now = state
                    .workspaces
                    .iter()
                    .any(|w| w.org_id == rec_org && w.status == WorkspaceLifecycleState::Active);
                Ok((out, has_other_now))
            })
            .await?;
        let updated_record = updated_record.unwrap_or_else(|| {
            let mut fallback = record;
            fallback.disk_usage_bytes = new_disk_bytes;
            fallback
        });

        if !has_other_active_now {
            let vault = kernel.vault.clone();
            let lock_org_id = updated_record.org_id.clone();
            let _ = tokio::task::spawn_blocking(move || vault.lock_org(&lock_org_id)).await;
        }
        Ok(updated_record)
    }

    /// Automatically Scale-to-Zero (`Hibernate`) any active Cloud Workspaces whose inactivity
    /// exceeds their tenant plan's `idle_hibernate_timeout_ms` (Free = 15m, Pro = 2h, Team = 12h).
    pub async fn hibernate_idle_workspaces(
        &self,
        kernel: &AegisRuntimeKernel,
        idle_override_ms: Option<i64>,
    ) -> anyhow::Result<Vec<String>> {
        self.reload().await;
        let now = Utc::now().timestamp_millis();
        let candidates: Vec<(String, String)> = {
            let state = self.state.read().await;
            state
                .workspaces
                .iter()
                .filter(|w| w.status == WorkspaceLifecycleState::Active)
                .filter_map(|w| {
                    let tier = state
                        .tenants
                        .iter()
                        .find(|t| t.org_id == w.org_id)
                        .map(|t| t.plan_tier)
                        .unwrap_or(PlanTier::Community);
                    let threshold_ms =
                        idle_override_ms.unwrap_or_else(|| tier.idle_hibernate_timeout_ms());
                    let last = if w.last_active_ms > 0 {
                        w.last_active_ms
                    } else {
                        w.created_at_ms
                    };
                    if now.saturating_sub(last) >= threshold_ms {
                        Some((w.org_id.clone(), w.workspace_id.clone()))
                    } else {
                        None
                    }
                })
                .collect()
        };

        let mut hibernated_ids = Vec::new();
        for (org, ws_id) in candidates {
            if self.hibernate_workspace(kernel, &org, &ws_id).await.is_ok() {
                hibernated_ids.push(format!("{}/{}", org, ws_id));
            }
        }
        Ok(hibernated_ids)
    }

    /// Delete a Cloud Workspace and evict its in-memory sandbox handles.
    pub async fn delete_workspace(
        &self,
        kernel: &AegisRuntimeKernel,
        org_id: &str,
        workspace_id: &str,
    ) -> anyhow::Result<Value> {
        let target_org = self.resolve_target_org(org_id, workspace_id).await;
        let org_lock_arc = Self::org_op_lock(&self.state_file, &target_org);
        let _org_lock = org_lock_arc.lock().await;

        let now = Utc::now().timestamp_millis();
        let org_owned = org_id.to_string();
        let ws_owned = workspace_id.to_string();
        let (removed, total_disk) = self
            .with_state_mut(move |state| {
                let idx = state
                    .workspaces
                    .iter()
                    .position(|w| {
                        (org_owned == "*" || w.org_id == org_owned) && w.workspace_id == ws_owned
                    })
                    .with_context(|| {
                        format!("Cloud workspace '{}/{}' not found", org_owned, ws_owned)
                    })?;
                let removed = state.workspaces.remove(idx);
                let total_disk: u64 = state
                    .workspaces
                    .iter()
                    .filter(|w| w.org_id == removed.org_id)
                    .map(|w| w.disk_usage_bytes)
                    .sum();
                if let Some(t) = state.tenants.iter_mut().find(|t| t.org_id == removed.org_id) {
                    t.total_disk_usage_bytes = total_disk;
                    t.updated_at_ms = now;
                }
                Ok((removed, total_disk))
            })
            .await?;
        kernel
            .evict_agent_environments(&removed.org_id, &removed.agents)
            .await;
        let _ = kernel.ensure_org_vault(&removed.org_id).await;
        if let Some(ws_dir) = removed.host_repo_path.parent() {
            let _ = tokio::fs::remove_dir_all(ws_dir).await;
        }
        Ok(json!({
            "status": "deleted",
            "org_id": removed.org_id,
            "workspace_id": removed.workspace_id,
            "total_disk_usage_bytes": total_disk
        }))
    }

    /// Remove every record of an org: keys, workspaces (and their files), usage, billing,
    /// pending claims and approver. Refuses an org with an active subscription unless `force`.
    pub async fn delete_org(
        &self,
        kernel: &AegisRuntimeKernel,
        org_id: &str,
        force: bool,
    ) -> anyhow::Result<Value> {
        if org_id.is_empty()
            || org_id == "*"
            || org_id.contains('/')
            || org_id.contains("..")
            || aos_vfs::vault::sanitize_and_validate_org_id(org_id).is_err()
        {
            bail!("Invalid org_id '{}'", org_id);
        }
        let org_lock_arc = Self::org_op_lock(&self.state_file, org_id);
        let _org_lock = org_lock_arc.lock().await;
        let org_owned = org_id.to_string();
        let (workspaces, mut counts) = self
            .with_state_mut(move |state| {
                if !force
                    && state
                        .subscriptions
                        .iter()
                        .any(|s| s.org_id == org_owned && s.status == "active")
                {
                    bail!(
                        "Org '{}' has an active subscription; cancel it first or pass force",
                        org_owned
                    );
                }
                let mut counts = serde_json::Map::new();
                macro_rules! purge {
                    ($field:ident) => {{
                        let before = state.$field.len();
                        state.$field.retain(|r| r.org_id != org_owned);
                        counts.insert(stringify!($field).to_string(), json!(before - state.$field.len()));
                    }};
                }
                let workspaces: Vec<CloudWorkspaceRecord> = state
                    .workspaces
                    .iter()
                    .filter(|w| w.org_id == org_owned)
                    .cloned()
                    .collect();
                purge!(api_keys);
                purge!(workspaces);
                purge!(tenants);
                purge!(subscriptions);
                purge!(pending_claims);
                purge!(approvers);
                purge!(approver_enrollments);
                Ok((workspaces, counts))
            })
            .await?;
        for ws in &workspaces {
            kernel.evict_agent_environments(&ws.org_id, &ws.agents).await;
        }
        {
            let mut agents = kernel.agents.write().await;
            agents.retain(|_, env| env.identity.org_id != org_id);
        }
        {
            let mut bridged = kernel.hot_bridged_mcp_servers.write().await;
            bridged.retain(|(o, _), _| o != org_id);
        }
        {
            let mut oauth_sessions = kernel.mcp_oauth_sessions.write().await;
            oauth_sessions.retain(|_, s| s.org_id != org_id);
        }
        kernel.mcp_proxy_pool.drop_org_backends(org_id).await;
        let (mcp_servers_purged, mcp_outbox_purged) =
            kernel.mcp_firewall.purge_org(org_id).await.unwrap_or((0, 0));
        let mcp_bundles_purged = kernel.mcp_bundles.purge_org(org_id).await.unwrap_or(0);
        let mut mcp_realms_purged = 0usize;
        for realm in kernel.mcp_oauth.list_realms_redacted(Some(org_id)).await {
            if let Some(realm_id) = realm.get("realm_id").and_then(|v| v.as_str()) {
                if kernel.mcp_oauth.purge_realm(org_id, realm_id).await.unwrap_or(false) {
                    mcp_realms_purged += 1;
                }
            }
        }
        kernel.relay.purge_org(org_id).await;
        kernel.egress.purge_org(org_id).await;

        let org_disk_dir = kernel.runtime_data_root.join("orgs").join(org_id);
        let org_disk_existed = tokio::fs::try_exists(&org_disk_dir).await.unwrap_or(false);
        let ws_disk_dir = self.workspaces_root.join(org_id);
        let ws_disk_existed = tokio::fs::try_exists(&ws_disk_dir).await.unwrap_or(false);
        let vault = kernel.vault.clone();
        let destroy_org_id = org_id.to_string();
        let _ = tokio::task::spawn_blocking(move || vault.destroy_org(&destroy_org_id)).await;
        #[cfg(unix)]
        if let Ok(meta) = tokio::fs::symlink_metadata(&org_disk_dir).await {
            if !meta.file_type().is_symlink() && meta.is_dir() {
                use std::os::unix::fs::PermissionsExt;
                let _ = tokio::fs::set_permissions(
                    &org_disk_dir,
                    std::fs::Permissions::from_mode(0o700),
                )
                .await;
            }
        }
        let _ = tokio::fs::remove_dir_all(&org_disk_dir).await;
        let _ = tokio::fs::remove_dir_all(&ws_disk_dir).await;

        counts.insert("mcp_servers".to_string(), json!(mcp_servers_purged));
        counts.insert("mcp_outbox".to_string(), json!(mcp_outbox_purged));
        counts.insert("mcp_bundles".to_string(), json!(mcp_bundles_purged));
        counts.insert("mcp_realms".to_string(), json!(mcp_realms_purged));
        counts.insert(
            "org_dirs".to_string(),
            json!((org_disk_existed || ws_disk_existed) as u64),
        );
        let found = counts.values().any(|n| n.as_u64() != Some(0));
        Ok(json!({ "status": if found { "deleted" } else { "not_found" }, "org_id": org_id, "removed": counts }))
    }

    /// Wake a `Hibernated` Cloud Workspace back to `Active` in milliseconds by re-attaching CoW directories.
    pub async fn wake_workspace_if_needed(
        &self,
        kernel: &AegisRuntimeKernel,
        org_id: &str,
        workspace_id: &str,
    ) -> anyhow::Result<(CloudWorkspaceRecord, u64)> {
        let target_org = self.resolve_target_org(org_id, workspace_id).await;
        let org_lock_arc = Self::org_op_lock(&self.state_file, &target_org);
        let _org_lock = org_lock_arc.lock().await;
        self.wake_workspace_if_needed_unlocked(kernel, org_id, workspace_id)
            .await
    }

    async fn wake_workspace_if_needed_unlocked(
        &self,
        kernel: &AegisRuntimeKernel,
        org_id: &str,
        workspace_id: &str,
    ) -> anyhow::Result<(CloudWorkspaceRecord, u64)> {
        let started = std::time::Instant::now();
        let now = Utc::now().timestamp_millis();
        let org_owned = org_id.to_string();
        let ws_owned = workspace_id.to_string();
        let record = self
            .with_state_mut(move |state| {
                let ws = state
                    .workspaces
                    .iter_mut()
                    .find(|w| {
                        (org_owned == "*" || w.org_id == org_owned) && w.workspace_id == ws_owned
                    })
                    .with_context(|| {
                        format!("Cloud workspace '{}/{}' not found", org_owned, ws_owned)
                    })?;
                let was_hib = ws.status == WorkspaceLifecycleState::Hibernated;
                ws.status = WorkspaceLifecycleState::Active;
                ws.last_active_ms = now;
                ws.hibernated_at_ms = None;
                let cloned = ws.clone();
                if was_hib {
                    if let Some(t) = state.tenants.iter_mut().find(|t| t.org_id == cloned.org_id) {
                        t.wake_count = t.wake_count.saturating_add(1);
                        t.updated_at_ms = now;
                    }
                }
                Ok(cloned)
            })
            .await?;

        kernel.ensure_org_vault(&record.org_id).await?;
        for agent_id in &record.agents {
            let identity = AgentIdentity::new(&record.org_id, agent_id.clone(), "Aegis Cloud Agent");
            kernel
                .ensure_agent_environment(
                    identity,
                    &record.host_repo_path,
                    IsolationTier::NativeOsSandbox,
                    vec!["*".to_string()],
                )
                .await?;
        }
        let wake_ms = started.elapsed().as_millis() as u64;
        Ok((record, wake_ms))
    }

    /// Upload a source-only bundle from the developer's local workstation into the Cloud Workspace's
    /// baseline repository and auto-rebase all active CoW agent branches.
    pub async fn sync_up_source_bundle(
        &self,
        kernel: &AegisRuntimeKernel,
        org_id: &str,
        workspace_id: &str,
        files: Vec<SourceFileEntry>,
    ) -> anyhow::Result<Value> {
        self.sync_up_source_bundle_inner(kernel, org_id, workspace_id, files, None)
            .await
    }

    #[cfg(test)]
    pub(crate) async fn sync_up_source_bundle_with_disk_limit(
        &self,
        kernel: &AegisRuntimeKernel,
        org_id: &str,
        workspace_id: &str,
        files: Vec<SourceFileEntry>,
        max_disk_bytes: u64,
    ) -> anyhow::Result<Value> {
        self.sync_up_source_bundle_inner(
            kernel,
            org_id,
            workspace_id,
            files,
            Some(max_disk_bytes),
        )
        .await
    }

    async fn sync_up_source_bundle_inner(
        &self,
        kernel: &AegisRuntimeKernel,
        org_id: &str,
        workspace_id: &str,
        files: Vec<SourceFileEntry>,
        max_disk_override: Option<u64>,
    ) -> anyhow::Result<Value> {
        let target_org = self.resolve_target_org(org_id, workspace_id).await;
        let org_lock_arc = Self::org_op_lock(&self.state_file, &target_org);
        let _org_lock = org_lock_arc.lock().await;

        let (ws, _) = self
            .wake_workspace_if_needed_unlocked(kernel, org_id, workspace_id)
            .await?;

        let all_deleted = files.iter().all(|e| e.deleted);
        let incoming_bundle_bytes: u64 = files
            .iter()
            .filter(|e| !e.deleted)
            .fold(0u64, |acc, e| acc.saturating_add(e.content.len() as u64));

        let (plan_tier, other_ws_disk_bytes) = {
            let state = self.state.read().await;
            let tier = state
                .tenants
                .iter()
                .find(|t| t.org_id == ws.org_id)
                .map(|t| t.plan_tier)
                .unwrap_or(PlanTier::Community);
            let other_sum: u64 = state
                .workspaces
                .iter()
                .filter(|w| w.org_id == ws.org_id && w.workspace_id != ws.workspace_id)
                .map(|w| w.disk_usage_bytes)
                .sum();
            (tier, other_sum)
        };

        let max_bundle_bytes = plan_tier.max_sync_bundle_bytes();
        if !all_deleted && incoming_bundle_bytes > max_bundle_bytes {
            bail!(
                "QUOTA_EXCEEDED: Sync bundle size ({} bytes) exceeds {} plan limit of {} bytes. Split the upload or upgrade your plan.",
                incoming_bundle_bytes,
                plan_tier.as_str(),
                max_bundle_bytes
            );
        }

        let host_repo_for_cur = ws.host_repo_path.clone();
        let current_ws_disk_bytes =
            tokio::task::spawn_blocking(move || compute_dir_size_bytes(&host_repo_for_cur))
                .await
                .unwrap_or(ws.disk_usage_bytes);
        let current_tenant_disk_bytes = other_ws_disk_bytes.saturating_add(current_ws_disk_bytes);

        let mut planned_sizes: std::collections::HashMap<String, (u64, u64)> =
            std::collections::HashMap::new();
        for entry in &files {
            let Ok((clean, dest)) = Self::host_repo_path_for_write(&ws.host_repo_path, &entry.path)
            else {
                continue;
            };
            let new_len = if entry.deleted {
                0u64
            } else {
                entry.content.len() as u64
            };
            if let Some(pair) = planned_sizes.get_mut(&clean) {
                pair.1 = new_len;
            } else {
                let old_len = match tokio::fs::symlink_metadata(&dest).await {
                    Ok(meta) if meta.is_file() => meta.len(),
                    _ => 0,
                };
                planned_sizes.insert(clean, (old_len, new_len));
            }
        }
        let net_delta_bytes: i128 = planned_sizes
            .values()
            .map(|(old_len, new_len)| *new_len as i128 - *old_len as i128)
            .sum();

        let max_disk_bytes =
            max_disk_override.unwrap_or_else(|| plan_tier.max_workspace_disk_bytes());
        if !all_deleted && net_delta_bytes > 0 {
            let projected_total = current_tenant_disk_bytes.saturating_add(net_delta_bytes as u64);
            if projected_total > max_disk_bytes {
                bail!(
                    "QUOTA_EXCEEDED: Tenant '{}' ({} plan) disk usage ({} current + {} net = {} bytes) exceeds max workspace disk quota of {} bytes. Delete files or upgrade your plan.",
                    ws.org_id,
                    plan_tier.as_str(),
                    current_tenant_disk_bytes,
                    net_delta_bytes,
                    projected_total,
                    max_disk_bytes
                );
            }
        }

        let mut updated_paths = Vec::new();
        let mut deleted_paths = Vec::new();

        for entry in files {
            let Ok((clean, dest)) = Self::host_repo_path_for_write(&ws.host_repo_path, &entry.path)
            else {
                continue;
            };
            if entry.deleted {
                if dest.exists() {
                    let _ = tokio::fs::remove_file(&dest).await;
                    deleted_paths.push(clean);
                }
            } else {
                if let Some(parent) = dest.parent() {
                    tokio::fs::create_dir_all(parent).await?;
                }
                tokio::fs::write(&dest, entry.content.as_bytes()).await?;
                updated_paths.push(clean);
            }
        }

        // Propagate updated host baseline into every agent's CoW shadow workspace
        let mut rebased_agents = Vec::new();
        for agent_id in &ws.agents {
            let id = AgentIdentity::new(&ws.org_id, agent_id.clone(), "Aegis Cloud Agent");
            if let Ok(report) = kernel.refresh_agent_workspace(&id).await {
                rebased_agents.push(json!({
                    "agent_id": agent_id,
                    "updates": report.total_updates(),
                    "conflicts": report.conflicts
                }));
            }
        }

        let host_repo_for_new = ws.host_repo_path.clone();
        let new_ws_disk_bytes =
            tokio::task::spawn_blocking(move || compute_dir_size_bytes(&host_repo_for_new))
                .await
                .unwrap_or(0);
        let ws_org_owned = ws.org_id.clone();
        let ws_id_owned = ws.workspace_id.clone();
        let now = Utc::now().timestamp_millis();
        let new_tenant_disk_bytes = self
            .with_state_mut(move |state| {
                if let Some(w) = state
                    .workspaces
                    .iter_mut()
                    .find(|w| w.org_id == ws_org_owned && w.workspace_id == ws_id_owned)
                {
                    w.disk_usage_bytes = new_ws_disk_bytes;
                    w.last_active_ms = now;
                }
                let total_disk: u64 = state
                    .workspaces
                    .iter()
                    .filter(|w| w.org_id == ws_org_owned)
                    .map(|w| w.disk_usage_bytes)
                    .sum();
                if let Some(t) = state.tenants.iter_mut().find(|t| t.org_id == ws_org_owned) {
                    t.total_disk_usage_bytes = total_disk;
                    t.updated_at_ms = now;
                }
                Ok(total_disk)
            })
            .await?;

        let _ = self
            .record_usage(&ws.org_id, Some(&ws.workspace_id), 1, 0, 0)
            .await;

        Ok(json!({
            "status": "synced_up",
            "org_id": ws.org_id,
            "workspace_id": ws.workspace_id,
            "updated_files_count": updated_paths.len(),
            "deleted_files_count": deleted_paths.len(),
            "updated_files": updated_paths,
            "deleted_files": deleted_paths,
            "rebased_agents": rebased_agents,
            "disk_usage_bytes": new_ws_disk_bytes,
            "total_disk_usage_bytes": new_tenant_disk_bytes
        }))
    }

    /// Inspect an Agent's uncommitted CoW shadow workspace changes (or host repo changes) and export
    /// a unified source diff + verified text-only `changed_source_files` for safe `aegis-os cloud pull`.
    pub async fn inspect_agent_diff(
        &self,
        kernel: &AegisRuntimeKernel,
        org_id: &str,
        agent_id: &str,
        workspace_id: Option<&str>,
    ) -> anyhow::Result<Value> {
        let mut target_host_repo = None;
        if let Some(ws_id) = workspace_id {
            if let Ok((ws, _)) = self.wake_workspace_if_needed(kernel, org_id, ws_id).await {
                target_host_repo = Some(ws.host_repo_path);
            }
        } else {
            let _ = kernel.ensure_org_vault(org_id).await;
            let list = self.list_workspaces(Some(org_id)).await;
            if let Some(first) = list.first() {
                target_host_repo = Some(first.host_repo_path.clone());
            }
        }

        let identity = AgentIdentity::new(org_id, agent_id, "Aegis Cloud Agent");
        if let Some(ref host_repo) = target_host_repo {
            let _ = kernel
                .ensure_agent_environment(
                    identity.clone(),
                    host_repo,
                    IsolationTier::NativeOsSandbox,
                    vec!["*".to_string()],
                )
                .await;
        }

        let env = kernel.get_agent_environment(&identity).await?;
        let _ = env.workspace.refresh_from_host().await;
        let diffs = env.workspace.diff(None).await?;

        let shadow_root = env.workspace.shadow_root();
        let host_root = env.workspace.host_source_root();

        let mut unified_diff = String::new();
        let mut changed_source_files: Vec<SourceFileEntry> = Vec::new();
        let mut skipped_binaries: Vec<String> = Vec::new();

        for d in &diffs {
            let rel = d.relative_path.trim_start_matches('/').to_string();
            let shadow_file = shadow_root.join(&rel);
            let host_file = host_root.join(&rel);

            let change_tag = format!("{:?}", d.change_type).to_lowercase();
            if change_tag.contains("deleted") || !shadow_file.exists() {
                let old_text = tokio::fs::read_to_string(&host_file).await.unwrap_or_default();
                unified_diff.push_str(&format!("--- a/{rel}\n+++ /dev/null\n"));
                for line in old_text.lines().take(80) {
                    unified_diff.push_str(&format!("-{line}\n"));
                }
                changed_source_files.push(SourceFileEntry {
                    path: rel,
                    content: String::new(),
                    deleted: true,
                });
                continue;
            }

            let raw_bytes = tokio::fs::read(&shadow_file).await.unwrap_or_default();
            // Reject binary files (containing NUL bytes) from source-only sync
            if raw_bytes.iter().take(8000).any(|&b| b == 0) {
                skipped_binaries.push(rel);
                continue;
            }
            let Ok(new_text) = String::from_utf8(raw_bytes) else {
                skipped_binaries.push(rel);
                continue;
            };
            let old_text = tokio::fs::read_to_string(&host_file).await.unwrap_or_default();

            unified_diff.push_str(&format!("--- a/{rel}\n+++ b/{rel}\n"));
            let old_lines: Vec<&str> = old_text.lines().collect();
            let new_lines: Vec<&str> = new_text.lines().collect();
            let mut prefix = 0usize;
            while prefix < old_lines.len()
                && prefix < new_lines.len()
                && old_lines[prefix] == new_lines[prefix]
            {
                prefix += 1;
            }
            let mut old_end = old_lines.len();
            let mut new_end = new_lines.len();
            while old_end > prefix
                && new_end > prefix
                && old_lines[old_end - 1] == new_lines[new_end - 1]
            {
                old_end -= 1;
                new_end -= 1;
            }
            if prefix < old_end || prefix < new_end {
                unified_diff.push_str(&format!(
                    "@@ -{},{} +{},{} @@\n",
                    prefix + 1,
                    old_end.saturating_sub(prefix),
                    prefix + 1,
                    new_end.saturating_sub(prefix)
                ));
                for line in &old_lines[prefix..old_end] {
                    unified_diff.push_str(&format!("-{line}\n"));
                }
                for line in &new_lines[prefix..new_end] {
                    unified_diff.push_str(&format!("+{line}\n"));
                }
            }

            changed_source_files.push(SourceFileEntry {
                path: rel,
                content: new_text,
                deleted: false,
            });
        }

        Ok(json!({
            "org_id": org_id,
            "agent_id": agent_id,
            "workspace_id": workspace_id.unwrap_or("default"),
            "changes_count": diffs.len(),
            "changes": diffs,
            "unified_diff": unified_diff,
            "changed_source_files": changed_source_files,
            "skipped_binaries": skipped_binaries
        }))
    }

    /// Merge an Agent's CoW Shadow Workspace into the Cloud Workspace's Git repository,
    /// create a dedicated feature branch, commit the changes, and export a unified Git patch & PR bundle.
    pub async fn export_workspace_pr(
        &self,
        kernel: &AegisRuntimeKernel,
        identity: &AgentIdentity,
        workspace_id: Option<&str>,
        branch_name: &str,
        commit_title: &str,
        overwrite_binaries: bool,
    ) -> anyhow::Result<Value> {
        let target_branch = if branch_name.trim().is_empty() {
            format!("aegis/{}/{}", identity.org_id, identity.agent_id)
        } else {
            branch_name.trim().to_string()
        };
        Self::validate_branch_name(&target_branch)?;
        let title = if commit_title.trim().is_empty() {
            format!(
                "feat({}): automated multi-agent CoW merge commit",
                identity.agent_id
            )
        } else {
            commit_title.trim().to_string()
        };

        let env = kernel.get_agent_environment(identity).await?;
        let _ = env.workspace.refresh_from_host().await?;
        let touched = env.workspace.changed_since_baseline().await?;
        if let Some(msg) = kernel.claim_conflict_for_paths(identity, &touched).await? {
            bail!("{}", msg);
        }
        let base_dir = env
            .workspace
            .shadow_root()
            .parent()
            .map(|p| p.join("baseline_snapshot"))
            .filter(|p| p.exists())
            .unwrap_or_else(|| env.workspace.host_source_root().to_path_buf());
        let diffs = CoWWorkspace::diff_dirs(&base_dir, env.workspace.shadow_root(), None)
            .await
            .unwrap_or_default();
        let (_payload, evidence_hash) =
            aos_core::compute_diff_evidence(&diffs, overwrite_binaries, false);
        let audit_metadata = json!({
            "paths": touched.clone(),
            "host_root": env.workspace.host_source_root().display().to_string(),
            "overwrite_binaries": overwrite_binaries,
            "skip_verify": false,
            "evidence_hash": evidence_hash,
            "branch_name": target_branch,
            "evidence": {
                "changed_files_count": diffs.len(),
                "paths": touched.clone(),
                "evidence_hash": evidence_hash,
                "overwrite_binaries": overwrite_binaries,
                "skip_verify": false,
            }
        });

        let matched_rule = match kernel
            .authorize_and_audit(
                identity,
                "workspace_commit",
                &identity.org_id,
                "/workspace",
                audit_metadata,
            )
            .await?
        {
            PolicyDecision::Allow { matched_rule } => matched_rule,
            PolicyDecision::Ask {
                escalation_id,
                reason,
                suggested_lease_scope,
            } => {
                if let Some(diff_dir) = self.state_file.parent().map(|p| p.join("escalation_diffs")) {
                    let _ = tokio::fs::create_dir_all(&diff_dir).await;
                    let _ = aos_core::session::write_json_pretty_atomic(
                        &diff_dir.join(format!("{}.json", escalation_id)),
                        &diffs,
                    )
                    .await;
                }
                let approval_ticket = self
                    .issue_escalation_ticket(&identity.org_id, &escalation_id, 1_800_000)
                    .await;
                return Ok(json!({
                    "status": "approval_required",
                    "escalation_id": escalation_id,
                    "approval_ticket": approval_ticket,
                    "reason": reason,
                    "suggested_lease_scope": suggested_lease_scope,
                    "evidence_hash": evidence_hash
                }));
            }
            PolicyDecision::Deny { reason } => {
                bail!("Policy Denied syscall 'workspace_export_pr': {}", reason);
            }
        };

        let _host_commit_lock = env.workspace.acquire_host_commit_lock().await?;
        let frozen_dir = env
            .workspace
            .shadow_root()
            .parent()
            .unwrap_or_else(|| env.workspace.shadow_root())
            .join(format!("pr_frozen_{}", &Uuid::new_v4().to_string()[..8]));
        let commit_res: anyhow::Result<Vec<String>> = async {
            CoWWorkspace::cow_sync_dir(env.workspace.shadow_root(), &frozen_dir).await?;
            let frozen_diffs =
                CoWWorkspace::diff_dirs(&base_dir, &frozen_dir, None)
                    .await
                    .unwrap_or_default();
            let frozen_paths: Vec<String> = frozen_diffs
                .iter()
                .map(|d| d.relative_path.clone())
                .collect();
            if let Some(msg) = kernel
                .claim_conflict_for_paths(identity, &frozen_paths)
                .await?
            {
                bail!("{}", msg);
            }
            if let Some(bad) = frozen_paths.iter().find(|p| {
                AegisPolicyKernel::is_commit_poisoning_path(p)
                    && !touched.iter().any(|old| old == *p)
            }) {
                bail!(
                    "Refusing PR export: shadow path '{}' was introduced after authorization",
                    bad
                );
            }
            if matched_rule.contains("#sha256:") {
                let (_, recomputed) =
                    aos_core::compute_diff_evidence(&frozen_diffs, overwrite_binaries, false);
                if recomputed != evidence_hash {
                    bail!(
                        "PR export aborted: shadow workspace changed after SHA-256 pinned approval ({} != {})",
                        recomputed,
                        evidence_hash
                    );
                }
            }
            env.workspace
                .commit_frozen_to_host_with_options(&frozen_dir, None, overwrite_binaries)
                .await
        }
        .await;
        let _ = tokio::fs::remove_dir_all(&frozen_dir).await;
        drop(_host_commit_lock);
        let committed_files = commit_res?;

        let host_root = env.workspace.host_source_root().to_path_buf();
        let git_trailer = format!(
            "Aegis-OS-Verified: principal={}/{} workspace={} files={} merge=4tier-cow",
            identity.org_id,
            identity.agent_id,
            workspace_id.unwrap_or("default"),
            committed_files.len()
        );
        let pr_markdown_badge = format!(
            "[![Verified by Aegis OS](https://img.shields.io/badge/Aegis_OS-CoW_Verified_%28{}_files%29-0A7D52)](https://github.com/heurion-org/aegis-os)\n\
             > 🛡️ **Transactional Agent PR (`{}/{}`)** · `{}` file(s) merged with zero host-overwrite conflicts · Try locally: `brew install heurion-org/aegis-os/aegis-os && aegis-os audit-me`",
            committed_files.len(),
            identity.org_id,
            identity.agent_id,
            committed_files.len()
        );

        let host_root_git = host_root.clone();
        let agent_owned = identity.agent_id.clone();
        let org_owned = identity.org_id.clone();
        let branch_owned = target_branch.clone();
        let title_owned = title.clone();
        let trailer_owned = git_trailer.clone();
        let (commit_sha, unified_patch) = tokio::task::spawn_blocking(move || -> anyhow::Result<(String, String)> {
            let git_bin = crate::resolve_system_git_binary()?;
            if !host_root_git.join(".git").exists() {
                let _ = crate::run_sanitized_host_git(
                    &git_bin,
                    &host_root_git,
                    &[],
                    &["init".into(), "-b".into(), "main".into()],
                );
            }
            let _ = crate::run_sanitized_host_git(
                &git_bin,
                &host_root_git,
                &[],
                &["config".into(), "user.name".into(), agent_owned.clone()],
            );
            let _ = crate::run_sanitized_host_git(
                &git_bin,
                &host_root_git,
                &[],
                &[
                    "config".into(),
                    "user.email".into(),
                    format!("{}@{}.aegis-os.dev", agent_owned, org_owned),
                ],
            );
            let _ = crate::run_sanitized_host_git(
                &git_bin,
                &host_root_git,
                &[],
                &["checkout".into(), "-B".into(), branch_owned],
            );
            let _ = crate::run_sanitized_host_git(&git_bin, &host_root_git, &[], &["add".into(), "-A".into()]);
            let _ = crate::run_sanitized_host_git(
                &git_bin,
                &host_root_git,
                &[],
                &[
                    "commit".into(),
                    "-m".into(),
                    title_owned,
                    "-m".into(),
                    trailer_owned,
                    "--allow-empty".into(),
                ],
            );
            let commit_sha = crate::run_sanitized_host_git(
                &git_bin,
                &host_root_git,
                &[],
                &["rev-parse".into(), "HEAD".into()],
            )
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default();
            let unified_patch = crate::run_sanitized_host_git(
                &git_bin,
                &host_root_git,
                &[],
                &["format-patch".into(), "-1".into(), "--stdout".into()],
            )
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
            .unwrap_or_default();
            Ok((commit_sha, unified_patch))
        })
        .await
        .context("git PR export task failed")??;

        let _ = self
            .record_usage(&identity.org_id, workspace_id, 1, 0, 0)
            .await;

        Ok(json!({
            "status": "pr_bundle_exported",
            "org_id": identity.org_id,
            "agent_id": identity.agent_id,
            "workspace_id": workspace_id.unwrap_or("default"),
            "host_root": host_root,
            "committed_files": committed_files,
            "git_branch": target_branch,
            "git_commit_sha": commit_sha,
            "commit_title": title,
            "git_trailer": git_trailer,
            "pr_markdown_badge": pr_markdown_badge,
            "unified_patch": unified_patch,
            "github_pr_payload": {
                "title": title,
                "head": target_branch,
                "base": "main",
                "body": format!(
                    "Automated 4-Tier LCS Diff3 CoW merge committed by Aegis OS principal `{}/{}`.\n\nCommitted files ({}):\n{}\n\n---\n{}\n\n`{}`",
                    identity.org_id,
                    identity.agent_id,
                    committed_files.len(),
                    committed_files.iter().map(|f| format!("- `{}`", f)).collect::<Vec<_>>().join("\n"),
                    pr_markdown_badge,
                    git_trailer
                )
            }
        }))
    }
}

pub(super) struct GitSsrfProxyGuard {
    handle: tokio::task::JoinHandle<()>,
    password: String,
}

impl Drop for GitSsrfProxyGuard {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

pub(super) fn parse_ssrf_proxy_authority(
    raw: &str,
    default_port: Option<u16>,
) -> Option<(String, u16)> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
        || trimmed.contains('[')
        || trimmed.contains(']')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.contains('@')
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.matches(':').count() > 1
    {
        return None;
    }
    let (host, port) = if let Some((h, ps)) = trimmed.split_once(':') {
        let p = ps.parse::<u16>().ok()?;
        (h, p)
    } else {
        (trimmed, default_port?)
    };
    if host.is_empty() || !matches!(port, 443 | 80) {
        return None;
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        if aos_core::security::is_forbidden_outbound_ip(ip) {
            return None;
        }
    }
    Some((host.to_ascii_lowercase(), port))
}

#[cfg(test)]
mod p1_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn parse_ssrf_proxy_authority_blocks_ipv6_queries_userinfo_and_non_443_80_ports() {
        assert_eq!(
            parse_ssrf_proxy_authority("github.com:443", None),
            Some(("github.com".to_string(), 443))
        );
        assert_eq!(
            parse_ssrf_proxy_authority("example.com", Some(80)),
            Some(("example.com".to_string(), 80))
        );
        assert_eq!(parse_ssrf_proxy_authority("example.com", None), None);
        assert_eq!(parse_ssrf_proxy_authority("github.com:8443", None), None);
        assert_eq!(parse_ssrf_proxy_authority("[::1]:443", None), None);
        assert_eq!(parse_ssrf_proxy_authority("github.com?x=1:443", None), None);
        assert_eq!(parse_ssrf_proxy_authority("user@github.com:443", None), None);
        assert_eq!(parse_ssrf_proxy_authority("127.0.0.1:443", None), None);
    }

    #[tokio::test]
    async fn git_ssrf_proxy_requires_ephemeral_auth_restricts_ports_and_aborts_on_drop() {
        let (proxy_url, guard) = PaasControlPlane::start_git_ssrf_guard_proxy().await.unwrap();
        let at_pos = proxy_url.find('@').expect("ephemeral credentials required in URL");
        let addr_str = proxy_url[at_pos + 1..].to_string();
        assert!(!guard.password.is_empty());

        // 1. Unauthenticated CONNECT returns 407 Proxy Authentication Required.
        let mut s1 = tokio::net::TcpStream::connect(&addr_str).await.unwrap();
        s1.write_all(b"CONNECT github.com:443 HTTP/1.1\r\nHost: github.com:443\r\n\r\n")
            .await
            .unwrap();
        let mut resp1 = Vec::new();
        s1.read_to_end(&mut resp1).await.unwrap();
        let r1 = String::from_utf8_lossy(&resp1);
        assert!(r1.contains("407 Proxy Authentication Required"), "got: {r1}");

        // 2. Authenticated CONNECT to disallowed port 8443 returns 403 Forbidden.
        use base64::Engine as _;
        let creds = proxy_url.strip_prefix("http://").unwrap()[..at_pos - "http://".len()].to_string();
        let auth_hdr = format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(creds));
        let mut s2 = tokio::net::TcpStream::connect(&addr_str).await.unwrap();
        let req2 = format!(
            "CONNECT github.com:8443 HTTP/1.1\r\nHost: github.com:8443\r\nProxy-Authorization: {auth_hdr}\r\n\r\n"
        );
        s2.write_all(req2.as_bytes()).await.unwrap();
        let mut resp2 = Vec::new();
        s2.read_to_end(&mut resp2).await.unwrap();
        let r2 = String::from_utf8_lossy(&resp2);
        assert!(r2.contains("403 Forbidden"), "got: {r2}");

        // 3. Dropping guard aborts the proxy accept loop.
        drop(guard);
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        assert!(tokio::net::TcpStream::connect(&addr_str).await.is_err());
    }

    #[test]
    fn p1_14_host_repo_path_rejects_git_case_insensitively() {
        let root = PathBuf::from("/tmp/fake_ws");
        assert!(PaasControlPlane::host_repo_path_for_write(&root, ".git/config").is_err());
        assert!(PaasControlPlane::host_repo_path_for_write(&root, ".GIT/hooks/pre-commit").is_err());
        assert!(PaasControlPlane::host_repo_path_for_write(&root, "sub/.Git/HEAD").is_err());
        assert!(PaasControlPlane::host_repo_path_for_write(&root, "src/main.rs").is_ok());
    }

    #[tokio::test]
    async fn p1_14_delete_org_purges_all_subsystems_and_hibernate_preserves_active_agents() {
        let tmp = tempfile::tempdir().unwrap();
        let rt = tmp.path().join("rt");
        let kernel = AegisRuntimeKernel::new(&rt).await.unwrap();

        // Provision workspace + seed MCP server, relay device, and org disk files.
        let _ws = kernel
            .paas
            .provision_workspace_with_policy(
                &kernel,
                "purge-org",
                "ws-1",
                "cloud-sync",
                "main",
                vec!["agent-1".to_string()],
                true,
            )
            .await
            .unwrap();
        kernel
            .paas
            .check_and_enforce_paywall("purge-org", "agent-1", "read_file")
            .await
            .unwrap();

        let org_disk_dir = rt.join("orgs/purge-org");
        std::fs::create_dir_all(&org_disk_dir).unwrap();
        std::fs::write(org_disk_dir.join("stale.txt"), "old").unwrap();

        // Hibernate must NOT clear active_agents paywall tracking!
        kernel
            .paas
            .hibernate_workspace(&kernel, "purge-org", "ws-1")
            .await
            .unwrap();
        let paywall_err = kernel
            .paas
            .check_and_enforce_paywall("purge-org", "agent-2", "read_file")
            .await
            .unwrap_err();
        assert_eq!(paywall_err["code"], "PAYWALL_CONCURRENT_AGENTS_LIMIT");

        kernel
            .mcp_firewall
            .register_http_server_with_options(
                "purge-org",
                "ext-srv",
                "https://mcp.example.com/mcp",
                std::collections::BTreeMap::new(),
                crate::mcp_firewall::McpServerPolicy::default(),
                None,
                None,
                false,
            )
            .await
            .unwrap();
        let dev_key = aos_relay::DeviceIdentityKey::generate().unwrap();
        let dev_id = dev_key.device_id();
        let pop_sig = {
            use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
            let tr = aos_relay::crypto::device_register_pop_transcript(
                "purge-org",
                &dev_id,
                &dev_key.public_key_sec1(),
            );
            B64.encode(dev_key.sign(&tr).unwrap())
        };
        kernel
            .relay
            .store
            .register_device_with_pop(
                "purge-org",
                aos_relay::RelayPlanTier::Pro,
                "laptop",
                "linux",
                &dev_key.public_key_b64(),
                None,
                Some(&pop_sig),
                None,
            )
            .await
            .unwrap();

        let res = kernel.paas.delete_org(&kernel, "purge-org", true).await.unwrap();
        assert_eq!(res["status"], "deleted");
        assert!(kernel.mcp_firewall.list_servers(Some("purge-org")).await.is_empty());
        assert!(kernel.relay.store.list_devices("purge-org").await.is_empty());
        assert!(!org_disk_dir.exists(), "org disk dir must be deleted");
        assert!(kernel.paas.list_tenants(Some("purge-org")).await.is_empty());
    }
}
