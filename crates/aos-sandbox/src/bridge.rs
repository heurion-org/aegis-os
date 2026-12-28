//! Linux egress bridge: lets a sandbox living in its own network namespace reach *only* its own
//! identity-pinned egress proxy.
//!
//! Bubblewrap with `--unshare-net` gives the sandboxed process a private loopback with no route to
//! the host, so the host-side proxy (`127.0.0.1:<port>`) is unreachable. macOS Seatbelt can instead
//! allow "outbound to exactly this loopback port". To get the same property on Linux without
//! weakening the namespace, traffic is relayed through a filesystem Unix socket:
//!
//! ```text
//!  sandbox netns                          host
//!  child --TCP--> 127.0.0.1:<port>        proxy (identity pinned)
//!                      |  (shim)               ^
//!                      +--- unix socket ---> host bridge --TCP--+
//! ```
//!
//! The sandbox keeps no other network path: `curl --noproxy '*'` to anything else still fails.
//!
//! Because `--ro-bind / /` makes the host filesystem visible, a sandbox could otherwise `connect()`
//! to *another* agent's bridge socket and borrow that agent's proxy identity. Each bridge therefore
//! requires a random per-instance token as the first bytes on every connection. The token is only
//! handed to this sandbox's shim (via the environment, and removed before the user command runs),
//! and PID namespaces hide other sandboxes' environments.

use anyhow::{bail, Context};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{copy_bidirectional, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::sync::Semaphore;

/// Environment variable carrying the bridge token into the in-sandbox shim.
pub const BRIDGE_TOKEN_ENV: &str = "AOS_BRIDGE_TOKEN";
/// Environment variable carrying the host->sandbox preview bridge token into the shim.
pub const PREVIEW_TOKEN_ENV: &str = "AOS_PREVIEW_TOKEN";
/// Environment variable carrying the sandbox->host explicit port-forward bridge token into the shim.
pub const HOST_PORT_TOKEN_ENV: &str = "AOS_HOST_PORT_TOKEN";
/// Token length in bytes (a UUIDv4 in simple hex form).
pub const TOKEN_LEN: usize = 32;
/// Conservative limit for `sockaddr_un.sun_path` (108 on Linux, 104 on macOS).
pub const MAX_SOCKET_PATH: usize = 100;
/// Timeout for authenticating incoming bridge connections.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum concurrent accepted connections per bridge listener.
const MAX_CONCURRENT_BRIDGE_CONNS: usize = 256;

/// Handles transient `accept()` errors so temporary kernel/resource failures
/// (e.g. `ECONNABORTED`, `EINTR`, `EMFILE`) do not permanently kill a listener loop.
async fn should_continue_after_accept_error(err: &std::io::Error) -> bool {
    if matches!(
        err.raw_os_error(),
        Some(libc::EBADF) | Some(libc::EINVAL) | Some(libc::ENOTSOCK) | Some(libc::EOPNOTSUPP)
    ) {
        return false;
    }
    if !matches!(
        err.kind(),
        std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::WouldBlock
    ) {
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    true
}

/// Strips a URL scheme and trailing slash: `http://127.0.0.1:1234/` -> `127.0.0.1:1234`.
pub fn proxy_host_port(proxy_url: &str) -> String {
    proxy_url
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .trim_end_matches('/')
        .to_string()
}

/// Generates a fresh bridge token.
pub fn new_token() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

/// 256-bit secret drawn directly from the OS CSPRNG (`/dev/urandom`), hex-encoded (64 chars).
/// Used for principal credentials (`agent.token`, `human.token`) where the full 256 bits of
/// entropy are claimed; fails closed instead of falling back to a weaker source.
pub fn new_secret_token() -> std::io::Result<String> {
    use std::io::Read;
    let mut buf = [0u8; 32];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut buf)?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

/// Constant-time comparison of two equal-length byte strings.
fn token_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Reads a `TOKEN_LEN`-byte handshake token from `stream` within `timeout` and verifies it in
/// constant time against `expected`.
async fn read_and_verify_token(stream: &mut UnixStream, expected: &str, timeout: Duration) -> bool {
    let mut presented = [0u8; TOKEN_LEN];
    matches!(
        tokio::time::timeout(timeout, stream.read_exact(&mut presented)).await,
        Ok(Ok(_)) if token_eq(&presented, expected.as_bytes())
    )
}

/// Host side: listens on `sock` and relays every authenticated connection to the TCP proxy at
/// `proxy_addr`. Abort the returned handle (and remove `sock`) when the sandbox exits.
pub fn spawn_host_bridge(
    sock: &Path,
    proxy_addr: String,
    token: String,
) -> anyhow::Result<tokio::task::JoinHandle<()>> {
    spawn_host_bridge_with_limits(sock, proxy_addr, token, HANDSHAKE_TIMEOUT, MAX_CONCURRENT_BRIDGE_CONNS)
}

fn spawn_host_bridge_with_limits(
    sock: &Path,
    proxy_addr: String,
    token: String,
    handshake_timeout: Duration,
    max_conns: usize,
) -> anyhow::Result<tokio::task::JoinHandle<()>> {
    if sock.as_os_str().len() > MAX_SOCKET_PATH {
        bail!(
            "egress bridge socket path is too long ({} bytes): {}",
            sock.as_os_str().len(),
            sock.display()
        );
    }
    let _ = std::fs::remove_file(sock);
    let listener = UnixListener::bind(sock)
        .with_context(|| format!("binding egress bridge socket {}", sock.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(sock, std::fs::Permissions::from_mode(0o600));
    }
    let sem = Arc::new(Semaphore::new(max_conns.max(1)));
    Ok(tokio::spawn(async move {
        loop {
            let Ok(permit) = sem.clone().acquire_owned().await else {
                break;
            };
            let (mut conn, _) = match listener.accept().await {
                Ok(v) => v,
                Err(err) => {
                    drop(permit);
                    if should_continue_after_accept_error(&err).await {
                        continue;
                    }
                    break;
                }
            };
            let proxy_addr = proxy_addr.clone();
            let token = token.clone();
            tokio::spawn(async move {
                let _permit = permit;
                if !read_and_verify_token(&mut conn, &token, handshake_timeout).await {
                    return;
                }
                if let Ok(mut upstream) = TcpStream::connect(&proxy_addr).await {
                    let _ = copy_bidirectional(&mut conn, &mut upstream).await;
                }
            });
        }
    }))
}

/// Connects (as the unconfined host) to a Unix socket that sits in a sandbox-writable directory
/// without following a sandbox-planted symlink or non-socket.
///
/// The sandbox could otherwise replace the socket with a symlink to any socket the host user can
/// reach (`docker.sock`, `$SSH_AUTH_SOCK`, another session's control socket) and turn the host
/// bridge into a confused deputy. On Linux the path is opened with `O_PATH|O_NOFOLLOW`, verified to
/// be a socket owned by the current uid, and connected through `/proc/self/fd/N`, so the inode that
/// is checked is the inode that is connected (no check/use race). Elsewhere, `lstat` rejects
/// symlinks and non-sockets before connecting.
pub(crate) async fn connect_sandbox_socket_nofollow(sock: &Path) -> std::io::Result<UnixStream> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let not_socket = || {
        std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "preview socket is not a socket owned by the current user",
        )
    };
    // SAFETY: `getuid` has no preconditions.
    let uid = unsafe { libc::getuid() };
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::io::AsRawFd;
        let handle = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(sock)?;
        let meta = handle.metadata()?;
        if !meta.file_type().is_socket() || meta.uid() != uid {
            return Err(not_socket());
        }
        let via_fd = format!("/proc/self/fd/{}", handle.as_raw_fd());
        let stream = UnixStream::connect(&via_fd).await;
        drop(handle);
        stream
    }
    #[cfg(not(target_os = "linux"))]
    {
        let meta = std::fs::symlink_metadata(sock)?;
        if !meta.file_type().is_socket() || meta.uid() != uid {
            return Err(not_socket());
        }
        UnixStream::connect(sock).await
    }
}

/// Host side (preview): listens strictly on `127.0.0.1:<host_port>` and relays every
/// connection inward to the in-sandbox `UnixListener` at `unix_sock`, authenticating with the
/// 32-byte `token` prefix.
pub fn spawn_host_preview_bridge(
    host_port: u16,
    unix_sock: std::path::PathBuf,
    token: String,
) -> anyhow::Result<(u16, tokio::task::JoinHandle<()>)> {
    if unix_sock.as_os_str().len() > MAX_SOCKET_PATH {
        bail!(
            "preview bridge socket path is too long ({} bytes): {}",
            unix_sock.as_os_str().len(),
            unix_sock.display()
        );
    }
    let std_listener = std::net::TcpListener::bind(("127.0.0.1", host_port))
        .with_context(|| format!("binding host preview port 127.0.0.1:{host_port}"))?;
    let bound_port = std_listener.local_addr()?.port();
    std_listener.set_nonblocking(true)?;
    let listener = TcpListener::from_std(std_listener)?;
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_BRIDGE_CONNS));
    let handle = tokio::spawn(async move {
        loop {
            let Ok(permit) = sem.clone().acquire_owned().await else {
                break;
            };
            let (mut tcp, _) = match listener.accept().await {
                Ok(v) => v,
                Err(err) => {
                    drop(permit);
                    if should_continue_after_accept_error(&err).await {
                        continue;
                    }
                    break;
                }
            };
            let sock = unix_sock.clone();
            let token = token.clone();
            tokio::spawn(async move {
                let _permit = permit;
                // `sock` lives in a directory the sandbox can write: never follow it by path.
                let connected = tokio::time::timeout(
                    HANDSHAKE_TIMEOUT,
                    connect_sandbox_socket_nofollow(&sock),
                )
                .await;
                if let Ok(Ok(mut unix)) = connected {
                    if tokio::time::timeout(HANDSHAKE_TIMEOUT, unix.write_all(token.as_bytes()))
                        .await
                        .is_ok_and(|r| r.is_ok())
                    {
                        let _ = copy_bidirectional(&mut tcp, &mut unix).await;
                    }
                }
            });
        }
    });
    Ok((bound_port, handle))
}

/// Sandbox side (preview): binds `preview_sock` inside the shared preview directory, verifies the
/// 32-byte `token` prefix on incoming host connections, and forwards traffic to `127.0.0.1:<port>`
/// inside the sandbox network namespace.
pub(crate) fn spawn_inward_preview_relay(
    port: u16,
    preview_sock: &Path,
    token: String,
) -> anyhow::Result<tokio::task::JoinHandle<()>> {
    spawn_inward_preview_relay_with_limits(
        port,
        preview_sock,
        token,
        HANDSHAKE_TIMEOUT,
        MAX_CONCURRENT_BRIDGE_CONNS,
    )
}

fn spawn_inward_preview_relay_with_limits(
    port: u16,
    preview_sock: &Path,
    token: String,
    handshake_timeout: Duration,
    max_conns: usize,
) -> anyhow::Result<tokio::task::JoinHandle<()>> {
    if preview_sock.as_os_str().len() > MAX_SOCKET_PATH {
        bail!(
            "egress-shim: preview socket path is too long ({} bytes): {}",
            preview_sock.as_os_str().len(),
            preview_sock.display()
        );
    }
    if let Some(parent) = preview_sock.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::remove_file(preview_sock);
    let listener = UnixListener::bind(preview_sock)
        .with_context(|| format!("egress-shim: binding preview socket {}", preview_sock.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(preview_sock, std::fs::Permissions::from_mode(0o600));
    }
    let sem = Arc::new(Semaphore::new(max_conns.max(1)));
    Ok(tokio::spawn(async move {
        loop {
            let Ok(permit) = sem.clone().acquire_owned().await else {
                break;
            };
            let (mut unix, _) = match listener.accept().await {
                Ok(v) => v,
                Err(err) => {
                    drop(permit);
                    if should_continue_after_accept_error(&err).await {
                        continue;
                    }
                    break;
                }
            };
            let expected = token.clone();
            tokio::spawn(async move {
                let _permit = permit;
                if !read_and_verify_token(&mut unix, &expected, handshake_timeout).await {
                    return;
                }
                if let Ok(mut tcp) = TcpStream::connect(("127.0.0.1", port)).await {
                    let _ = copy_bidirectional(&mut unix, &mut tcp).await;
                }
            });
        }
    }))
}

/// Sandbox side: binds optional outbound egress `listen` relay (`BRIDGE_TOKEN_ENV`) and optional
/// inward host->sandbox `previews` relays (`PREVIEW_TOKEN_ENV`), strips both tokens from the
/// environment, and runs `cmd` to completion.
pub async fn run_shim_with_previews(
    listen: Option<&str>,
    sock: Option<&Path>,
    previews: &[(u16, std::path::PathBuf)],
    cmd: &[String],
) -> anyhow::Result<i32> {
    run_shim_with_bridges(listen, sock, previews, &[], cmd).await
}

/// Sandbox side: extends [`run_shim_with_previews`] with explicit outward sandbox->host loopback
/// port forwards (`HOST_PORT_TOKEN_ENV`). Each `(port, fwd_sock)` listens strictly on
/// `127.0.0.1:<port>` inside the sandbox network namespace and relays authenticated traffic to the
/// host-side bridge socket bound strictly to that single host port.
pub async fn run_shim_with_bridges(
    listen: Option<&str>,
    sock: Option<&Path>,
    previews: &[(u16, std::path::PathBuf)],
    host_forwards: &[(u16, std::path::PathBuf)],
    cmd: &[String],
) -> anyhow::Result<i32> {
    let bridge_token = if listen.is_some() && sock.is_some() {
        Some(
            std::env::var(BRIDGE_TOKEN_ENV)
                .with_context(|| format!("egress-shim: {BRIDGE_TOKEN_ENV} is not set"))?,
        )
    } else {
        None
    };
    let preview_token = if !previews.is_empty() {
        Some(
            std::env::var(PREVIEW_TOKEN_ENV)
                .with_context(|| format!("egress-shim: {PREVIEW_TOKEN_ENV} is not set"))?,
        )
    } else {
        None
    };
    let host_port_token = if !host_forwards.is_empty() {
        Some(
            std::env::var(HOST_PORT_TOKEN_ENV)
                .with_context(|| format!("egress-shim: {HOST_PORT_TOKEN_ENV} is not set"))?,
        )
    } else {
        None
    };

    let Some((program, args)) = cmd.split_first() else {
        bail!("egress-shim: no command given");
    };
    let mut relays: Vec<tokio::task::JoinHandle<()>> = Vec::new();

    if let (Some(listen), Some(sock), Some(token)) = (listen, sock, bridge_token) {
        if token.len() != TOKEN_LEN {
            bail!("egress-shim: malformed bridge token");
        }
        // Bind before starting the command so the very first request cannot race the listener.
        let listener = TcpListener::bind(listen)
            .await
            .with_context(|| format!("egress-shim: binding {listen}"))?;
        let sock = sock.to_path_buf();
        let relay_token = token;
        let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_BRIDGE_CONNS));
        relays.push(tokio::spawn(async move {
            loop {
                let Ok(permit) = sem.clone().acquire_owned().await else {
                    break;
                };
                let (mut tcp, _) = match listener.accept().await {
                    Ok(v) => v,
                    Err(err) => {
                        drop(permit);
                        if should_continue_after_accept_error(&err).await {
                            continue;
                        }
                        break;
                    }
                };
                let sock = sock.clone();
                let token = relay_token.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Ok(mut unix) = UnixStream::connect(&sock).await {
                        if unix.write_all(token.as_bytes()).await.is_ok() {
                            let _ = copy_bidirectional(&mut tcp, &mut unix).await;
                        }
                    }
                });
            }
        }));
    }

    if let Some(preview_token) = preview_token {
        if preview_token.len() != TOKEN_LEN {
            bail!("egress-shim: malformed preview token");
        }
        for (port, preview_sock) in previews {
            relays.push(spawn_inward_preview_relay(
                *port,
                preview_sock,
                preview_token.clone(),
            )?);
        }
    }

    if let Some(host_port_token) = host_port_token {
        if host_port_token.len() != TOKEN_LEN {
            bail!("egress-shim: malformed host-port token");
        }
        for (port, fwd_sock) in host_forwards {
            let listener = TcpListener::bind(("127.0.0.1", *port))
                .await
                .with_context(|| format!("egress-shim: binding host-port 127.0.0.1:{port}"))?;
            let sock = fwd_sock.clone();
            let relay_token = host_port_token.clone();
            let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_BRIDGE_CONNS));
            relays.push(tokio::spawn(async move {
                loop {
                    let Ok(permit) = sem.clone().acquire_owned().await else {
                        break;
                    };
                    let (mut tcp, _) = match listener.accept().await {
                        Ok(v) => v,
                        Err(err) => {
                            drop(permit);
                            if should_continue_after_accept_error(&err).await {
                                continue;
                            }
                            break;
                        }
                    };
                    let sock = sock.clone();
                    let token = relay_token.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Ok(mut unix) = UnixStream::connect(&sock).await {
                            if unix.write_all(token.as_bytes()).await.is_ok() {
                                let _ = copy_bidirectional(&mut tcp, &mut unix).await;
                            }
                        }
                    });
                }
            }));
        }
    }

    #[cfg(target_os = "linux")]
    // SAFETY: `prctl(PR_SET_DUMPABLE, 0, ...)` is a process-scoped syscall with integer arguments.
    unsafe {
        // Prevent the untrusted child from reading `/proc/<ppid>/environ` or `/proc/<ppid>/mem`.
        let _ = libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }

    let status = tokio::process::Command::new(program)
        .args(args)
        .env_remove(BRIDGE_TOKEN_ENV)
        .env_remove(PREVIEW_TOKEN_ENV)
        .env_remove(HOST_PORT_TOKEN_ENV)
        .status()
        .await;
    for relay in relays {
        relay.abort();
    }
    let status = status.with_context(|| format!("egress-shim: spawning {program}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return Ok(128 + sig);
        }
    }
    Ok(status.code().unwrap_or(1))
}

/// Sandbox side: binds `listen` (the proxy's own `host:port`, so `HTTP_PROXY` keeps working inside
/// the namespace) and relays connections to the host bridge at `sock`, then runs `cmd` to
/// completion and returns its exit code. The token is read from [`BRIDGE_TOKEN_ENV`] and is not
/// passed on to `cmd`.
pub async fn run_shim(listen: &str, sock: &Path, cmd: &[String]) -> anyhow::Result<i32> {
    run_shim_with_previews(Some(listen), Some(sock), &[], cmd).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_port_strips_scheme() {
        assert_eq!(proxy_host_port("http://127.0.0.1:18080"), "127.0.0.1:18080");
        assert_eq!(proxy_host_port("http://127.0.0.1:18080/"), "127.0.0.1:18080");
    }

    #[test]
    fn token_comparison() {
        let t = new_token();
        assert_eq!(t.len(), TOKEN_LEN);
        assert!(token_eq(t.as_bytes(), t.as_bytes()));
        assert!(!token_eq(t.as_bytes(), new_token().as_bytes()));
        assert!(!token_eq(b"short", t.as_bytes()));
    }

    /// Round trip without any namespace: client -> shim listener -> unix socket -> host bridge ->
    /// upstream TCP echo server. A connection that presents the wrong token must get nothing.
    #[tokio::test]
    async fn relays_with_token_and_rejects_without() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = upstream.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    if let Ok(n) = s.read(&mut buf).await {
                        let _ = s.write_all(&buf[..n]).await;
                    }
                });
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("b.sock");
        let token = new_token();
        let _bridge = spawn_host_bridge(&sock, upstream_addr, token.clone()).unwrap();

        // Authenticated path.
        let mut good = UnixStream::connect(&sock).await.unwrap();
        good.write_all(token.as_bytes()).await.unwrap();
        good.write_all(b"ping").await.unwrap();
        let mut out = [0u8; 4];
        good.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"ping");

        // Wrong token: connection is dropped without being relayed.
        let mut bad = UnixStream::connect(&sock).await.unwrap();
        bad.write_all(new_token().as_bytes()).await.unwrap();
        bad.write_all(b"ping").await.unwrap();
        let mut sink = Vec::new();
        let n = bad.read_to_end(&mut sink).await.unwrap_or(0);
        assert_eq!(n, 0, "unauthenticated connection must not reach the proxy");
    }

    #[tokio::test]
    async fn preview_bridge_relays_inward_with_token_and_rejects_unauthenticated() {
        // Inside an outer Aegis Seatbelt/Landlock sandbox, arbitrary loopback connects outside
        // AOS_LOOPBACK_PORTS are denied by kernel policy; run this live on host / GitHub CI.
        if std::env::var_os("AOS_SANDBOX_ID").is_some() {
            return;
        }
        let Ok(app_srv) = std::net::TcpListener::bind("127.0.0.1:0") else {
            return;
        };
        let app_port = app_srv.local_addr().unwrap().port();
        app_srv.set_nonblocking(true).unwrap();
        let app_listener = TcpListener::from_std(app_srv).unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = app_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    if let Ok(n) = s.read(&mut buf).await {
                        let _ = s.write_all(&buf[..n]).await;
                    }
                });
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("p.s");
        let token = new_token();
        let _inward = spawn_inward_preview_relay(app_port, &sock, token.clone()).unwrap();
        let (host_port, _host_bridge) = spawn_host_preview_bridge(0, sock.clone(), token).unwrap();

        let mut host_client = TcpStream::connect(("127.0.0.1", host_port)).await.unwrap();
        host_client.write_all(b"hello-preview").await.unwrap();
        let mut echoed = [0u8; 13];
        host_client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"hello-preview");

        let mut bad = UnixStream::connect(&sock).await.unwrap();
        bad.write_all(new_token().as_bytes()).await.unwrap();
        bad.write_all(b"evil").await.unwrap();
        let mut sink = Vec::new();
        let n = bad.read_to_end(&mut sink).await.unwrap_or(0);
        assert_eq!(n, 0, "unauthenticated unix connection must not reach sandbox app");
    }

    #[tokio::test]
    async fn stalled_handshake_times_out_and_frees_capacity() {
        // Verify handshake timeout directly over UnixStream::pair (works even inside Seatbelt).
        let (mut srv_side, mut cli_side) = UnixStream::pair().unwrap();
        cli_side.write_all(b"partial").await.unwrap();
        assert!(
            !read_and_verify_token(&mut srv_side, &new_token(), Duration::from_millis(60)).await
        );
        drop(cli_side);

        if std::env::var_os("AOS_SANDBOX_ID").is_some() {
            return;
        }
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = upstream.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 16];
                    if let Ok(n) = s.read(&mut buf).await {
                        let _ = s.write_all(&buf[..n]).await;
                    }
                });
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("t.sock");
        let token = new_token();
        let _bridge = spawn_host_bridge_with_limits(
            &sock,
            upstream_addr,
            token.clone(),
            Duration::from_millis(80),
            1,
        )
        .unwrap();

        // Slowloris peer connects, sends only 1 byte, and stalls. With max_conns=1 it would
        // wedge all future clients forever unless the handshake timeout drops it.
        let mut stalled = UnixStream::connect(&sock).await.unwrap();
        stalled.write_all(b"x").await.unwrap();
        let mut buf = Vec::new();
        let n = tokio::time::timeout(Duration::from_secs(2), stalled.read_to_end(&mut buf))
            .await
            .expect("stalled connection should be closed by handshake timeout")
            .unwrap_or(0);
        assert_eq!(n, 0);

        // Once the stalled peer times out, the single semaphore permit is released.
        let mut good = UnixStream::connect(&sock).await.unwrap();
        good.write_all(token.as_bytes()).await.unwrap();
        good.write_all(b"ok").await.unwrap();
        let mut out = [0u8; 2];
        good.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"ok");
    }

    #[tokio::test]
    async fn run_shim_with_previews_strips_tokens_from_child_env() {
        let token = new_token();
        std::env::set_var(BRIDGE_TOKEN_ENV, &token);
        std::env::set_var(PREVIEW_TOKEN_ENV, &token);
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("b.s");
        let code = run_shim_with_previews(
            Some("127.0.0.1:0"),
            Some(&sock),
            &[],
            &[
                "sh".to_string(),
                "-c".to_string(),
                format!(
                    "test -z \"${{{BRIDGE_TOKEN_ENV}:-}}\" && test -z \"${{{PREVIEW_TOKEN_ENV}:-}}\""
                ),
            ],
        )
        .await
        .unwrap();
        std::env::remove_var(BRIDGE_TOKEN_ENV);
        std::env::remove_var(PREVIEW_TOKEN_ENV);
        assert_eq!(code, 0);
    }

    #[tokio::test]
    async fn host_port_forward_relays_tcp_with_token_and_rejects_bad_token() {
        let host_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host_port = host_listener.local_addr().unwrap().port();
        let echo = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = host_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    if let Ok(n) = stream.read(&mut buf).await {
                        if n > 0 {
                            let _ = stream.write_all(&buf[..n]).await;
                        }
                    }
                });
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("hp.s");
        let token = new_token();
        let bridge = spawn_host_bridge(&sock, format!("127.0.0.1:{host_port}"), token.clone())
            .expect("spawn_host_bridge");

        // Wrong 32-byte token must be rejected without reaching the host echo server.
        let mut bad = UnixStream::connect(&sock).await.unwrap();
        bad.write_all(b"00000000000000000000000000000000").await.unwrap();
        bad.write_all(b"ping-aegis-team").await.unwrap();
        let mut bad_buf = [0u8; 16];
        let bad_n = bad.read(&mut bad_buf).await.unwrap_or(0);
        assert_eq!(bad_n, 0, "wrong token must not relay traffic");

        // Valid 32-byte token round-trips payload cleanly.
        let mut good = UnixStream::connect(&sock).await.unwrap();
        good.write_all(token.as_bytes()).await.unwrap();
        good.write_all(b"ping-aegis-team").await.unwrap();
        let mut good_buf = [0u8; 15];
        good.read_exact(&mut good_buf).await.unwrap();
        assert_eq!(&good_buf, b"ping-aegis-team");

        bridge.abort();
        echo.abort();
    }
}
