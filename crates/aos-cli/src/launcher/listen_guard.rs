//! macOS listener guard for Seatbelt-confined agents.
//!
//! Seatbelt cannot express "listen on loopback only": `(local ip "localhost:…")` also admits
//! `INADDR_ANY`/`::` binds, and accepted connections are not filtered by peer address. An agent
//! that may listen therefore can open a LAN-reachable socket that bypasses the egress
//! allowlist (a peer connects in and pulls data). This guard closes that gap from the
//! unsandboxed parent: it polls the TCP listening sockets of every process that belongs to
//! this session's sandbox and SIGKILLs any process holding a listener that violates policy.
//!
//! Session membership is decided with `sandbox_check(2)` against the live profile, not by
//! process ancestry, so double-forked daemons reparented to launchd are still covered:
//! a process is "ours" iff it is sandboxed, may read this session's `agent_home`, and is
//! denied reading a host-only marker file that only this session's profile denies.
//!
//! Policy for a LISTEN socket owned by a session process:
//! - port in `allowed_ports` (pre-allocated dev / pinned ports): allowed on any address
//!   (keeps dev servers that bind `::` working, as before);
//! - otherwise: allowed only on a loopback address AND on a kernel ephemeral port
//!   (>= `EPHEMERAL_FIRST`). Everything else is killed and audited.
//!
//! Residual: the guard polls, so a violating listener can exist for up to one interval.

use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Default macOS `net.inet.ip.portrange.first`.
pub(super) const EPHEMERAL_FIRST: u16 = 49152;
const POLL_INTERVAL: Duration = Duration::from_millis(150);

// sys/proc_info.h
const PROC_PIDLISTFDS: libc::c_int = 1;
const PROC_PIDTBSDINFO: libc::c_int = 3;
const PROC_PIDFDSOCKETINFO: libc::c_int = 3;
const PROX_FDTYPE_SOCKET: u32 = 2;
const SOCKINFO_TCP: i32 = 2;
const TSI_S_LISTEN: i32 = 1;
const INI_IPV4: u8 = 0x1;
const INI_IPV6: u8 = 0x2;
// `struct socket_fdinfo` byte offsets (proc_fileinfo = 24 bytes, then socket_info).
const OFF_SOI_FAMILY: usize = 24 + 160;
const OFF_SOI_KIND: usize = 24 + 232;
const OFF_PROTO: usize = 24 + 240;
const OFF_INSI_LPORT: usize = OFF_PROTO + 4;
const OFF_INSI_VFLAG: usize = OFF_PROTO + 24;
const OFF_INSI_LADDR: usize = OFF_PROTO + 48;
const OFF_TCPSI_STATE: usize = OFF_PROTO + 80;
const SOCKET_FDINFO_BUF: usize = 1024;

// libsystem_sandbox; `type` 1 = SANDBOX_FILTER_PATH. The path must exist.
extern "C" {
    fn sandbox_check(
        pid: libc::pid_t,
        operation: *const libc::c_char,
        filter_type: libc::c_int,
        ...
    ) -> libc::c_int;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct TcpListener {
    pub(super) addr: IpAddr,
    pub(super) port: u16,
}

/// Parses a `PROC_PIDFDSOCKETINFO` buffer; returns `Some` only for TCP sockets in LISTEN.
pub(super) fn parse_tcp_listener(buf: &[u8]) -> Option<TcpListener> {
    if buf.len() < OFF_TCPSI_STATE + 4 {
        return None;
    }
    let rd_i32 = |off: usize| i32::from_ne_bytes(buf[off..off + 4].try_into().unwrap());
    if rd_i32(OFF_SOI_KIND) != SOCKINFO_TCP || rd_i32(OFF_TCPSI_STATE) != TSI_S_LISTEN {
        return None;
    }
    let family = rd_i32(OFF_SOI_FAMILY);
    let port = u16::from_be(rd_i32(OFF_INSI_LPORT) as u16);
    let vflag = buf[OFF_INSI_VFLAG];
    let laddr: [u8; 16] = buf[OFF_INSI_LADDR..OFF_INSI_LADDR + 16].try_into().unwrap();
    let addr = if family == libc::AF_INET || (vflag & INI_IPV4 != 0 && vflag & INI_IPV6 == 0) {
        IpAddr::V4(Ipv4Addr::new(laddr[12], laddr[13], laddr[14], laddr[15]))
    } else if family == libc::AF_INET6 {
        IpAddr::V6(Ipv6Addr::from(laddr))
    } else {
        return None;
    };
    Some(TcpListener { addr, port })
}

fn is_loopback(addr: &IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

/// Returns `Some(reason)` when the listener violates policy.
pub(super) fn listener_violation(l: &TcpListener, allowed_ports: &[u16]) -> Option<&'static str> {
    if allowed_ports.contains(&l.port) {
        return None;
    }
    if !is_loopback(&l.addr) {
        return Some("non-loopback listener");
    }
    if l.port < EPHEMERAL_FIRST {
        return Some("listener on non-ephemeral port");
    }
    None
}

fn list_all_pids() -> Vec<libc::pid_t> {
    // SAFETY: a NULL buffer asks for the required count.
    let n = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
    if n <= 0 {
        return Vec::new();
    }
    let mut pids = vec![0 as libc::pid_t; n as usize + 64];
    let bytes = (pids.len() * std::mem::size_of::<libc::pid_t>()) as libc::c_int;
    // SAFETY: `pids` has room for `bytes` bytes.
    let got = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast(), bytes) };
    pids.truncate(got.max(0) as usize);
    pids.retain(|p| *p > 0);
    pids
}

fn bsd_info(pid: libc::pid_t) -> Option<libc::proc_bsdinfo> {
    // SAFETY: proc_bsdinfo is plain old data; zeroed is a valid bit pattern.
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    // SAFETY: `info` is a valid buffer of `size` bytes.
    let got = unsafe {
        libc::proc_pidinfo(
            pid,
            PROC_PIDTBSDINFO,
            0,
            (&mut info as *mut libc::proc_bsdinfo).cast(),
            size,
        )
    };
    (got == size).then_some(info)
}

fn list_socket_fds(pid: libc::pid_t) -> Vec<i32> {
    // SAFETY: a NULL buffer asks for the required size.
    let need = unsafe { libc::proc_pidinfo(pid, PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0) };
    if need <= 0 {
        return Vec::new();
    }
    let entry = std::mem::size_of::<libc::proc_fdinfo>();
    let mut fds: Vec<libc::proc_fdinfo> = Vec::with_capacity(need as usize / entry + 16);
    let cap = (fds.capacity() * entry) as libc::c_int;
    // SAFETY: `fds` has capacity for `cap` bytes; we set_len to what the kernel wrote.
    let got = unsafe { libc::proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds.as_mut_ptr().cast(), cap) };
    if got <= 0 {
        return Vec::new();
    }
    // SAFETY: the kernel initialized `got` bytes of whole proc_fdinfo entries.
    unsafe { fds.set_len(got as usize / entry) };
    fds.into_iter()
        .filter(|f| f.proc_fdtype == PROX_FDTYPE_SOCKET)
        .map(|f| f.proc_fd)
        .collect()
}

pub(super) fn tcp_listeners_of(pid: libc::pid_t) -> Vec<TcpListener> {
    let mut out = Vec::new();
    for fd in list_socket_fds(pid) {
        let mut buf = [0u64; SOCKET_FDINFO_BUF / 8];
        // SAFETY: `buf` is SOCKET_FDINFO_BUF bytes, larger than struct socket_fdinfo.
        let got = unsafe {
            libc::proc_pidfdinfo(
                pid,
                fd,
                PROC_PIDFDSOCKETINFO,
                buf.as_mut_ptr().cast(),
                SOCKET_FDINFO_BUF as libc::c_int,
            )
        };
        if got <= 0 {
            continue;
        }
        // SAFETY: reinterpreting the initialized u64 buffer as bytes.
        let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), got as usize) };
        if let Some(l) = parse_tcp_listener(bytes) {
            out.push(l);
        }
    }
    out
}

fn sandbox_denies_read(pid: libc::pid_t, path: &CString) -> bool {
    let op = c"file-read-data";
    // SAFETY: valid NUL-terminated strings; filter type 1 (path) takes one `const char *`.
    unsafe { sandbox_check(pid, op.as_ptr(), 1, path.as_ptr()) != 0 }
}

fn is_sandboxed(pid: libc::pid_t) -> bool {
    // SAFETY: NULL operation asks only whether `pid` is sandboxed.
    unsafe { sandbox_check(pid, std::ptr::null(), 0) == 1 }
}

pub(super) struct ListenGuardConfig {
    /// Directory every session process may read (the agent home).
    pub(super) member_probe: PathBuf,
    /// Existing host-only file that only this session's profile denies reading.
    pub(super) marker: PathBuf,
    pub(super) allowed_ports: Vec<u16>,
    pub(super) audit_path: PathBuf,
    pub(super) session_id: String,
}

/// SBPL rule that tags this session's profile so the guard can recognise its processes.
pub(super) fn marker_seatbelt_rule(marker: &Path) -> String {
    format!(
        "\n(deny file-read-data (literal \"{}\"))\n",
        super::sbpl_quote(marker)
    )
}

/// Creates the marker file (0600) and returns its canonical path.
pub(super) fn create_marker(dir: &Path) -> anyhow::Result<PathBuf> {
    let path = dir.join(".aegis-listen-guard");
    std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(std::fs::canonicalize(&path)?)
}

pub(super) struct ListenGuard {
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Drop for ListenGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

pub(super) fn spawn(cfg: ListenGuardConfig) -> anyhow::Result<ListenGuard> {
    let probe = CString::new(
        std::fs::canonicalize(&cfg.member_probe)?
            .as_os_str()
            .as_encoded_bytes(),
    )?;
    let marker = CString::new(cfg.marker.as_os_str().as_encoded_bytes())?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_t = stop.clone();
    let handle = std::thread::Builder::new()
        .name("aegis-listen-guard".into())
        .spawn(move || run(cfg, probe, marker, stop_t))?;
    Ok(ListenGuard {
        stop,
        handle: Some(handle),
    })
}

fn run(cfg: ListenGuardConfig, probe: CString, marker: CString, stop: Arc<AtomicBool>) {
    // SAFETY: getuid/getpid have no preconditions.
    let (uid, me) = unsafe { (libc::getuid(), libc::getpid()) };
    // (pid, start_sec, start_usec) -> is session member
    let mut members: HashMap<(libc::pid_t, u64, u64), bool> = HashMap::new();
    let mut killed: HashSet<libc::pid_t> = HashSet::new();
    while !stop.load(Ordering::SeqCst) {
        let pids = list_all_pids();
        let live: HashSet<libc::pid_t> = pids.iter().copied().collect();
        members.retain(|k, _| live.contains(&k.0));
        killed.retain(|p| live.contains(p));
        for pid in pids {
            if pid == me || killed.contains(&pid) {
                continue;
            }
            let Some(info) = bsd_info(pid) else { continue };
            if info.pbi_uid != uid {
                continue;
            }
            let key = (pid, info.pbi_start_tvsec, info.pbi_start_tvusec);
            let member = *members.entry(key).or_insert_with(|| {
                is_sandboxed(pid)
                    && !sandbox_denies_read(pid, &probe)
                    && sandbox_denies_read(pid, &marker)
            });
            if !member {
                continue;
            }
            for l in tcp_listeners_of(pid) {
                if let Some(reason) = listener_violation(&l, &cfg.allowed_ports) {
                    // SAFETY: plain kill(2) on a pid we just observed.
                    unsafe { libc::kill(pid, libc::SIGKILL) };
                    killed.insert(pid);
                    report(&cfg, pid, &info, &l, reason);
                    break;
                }
            }
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}

fn report(
    cfg: &ListenGuardConfig,
    pid: libc::pid_t,
    info: &libc::proc_bsdinfo,
    l: &TcpListener,
    reason: &str,
) {
    let comm: String = info
        .pbi_comm
        .iter()
        .take_while(|c| **c != 0)
        .map(|c| *c as u8 as char)
        .collect();
    eprintln!(
        "\r\nAegis · listen-guard killed pid {pid} ({comm}): {reason} on {}:{}\r",
        l.addr, l.port
    );
    if let Some(parent) = cfg.audit_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&cfg.audit_path)
        .and_then(|mut f| {
            writeln!(
                f,
                "{}",
                serde_json::json!({
                    "event": "sandbox.listen_guard.kill",
                    "session_id": cfg.session_id,
                    "pid": pid,
                    "comm": comm,
                    "addr": l.addr.to_string(),
                    "port": l.port,
                    "reason": reason,
                    "timestamp_ms": chrono::Utc::now().timestamp_millis(),
                })
            )
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn l(addr: &str, port: u16) -> TcpListener {
        TcpListener {
            addr: addr.parse().unwrap(),
            port,
        }
    }

    #[test]
    fn policy_allows_loopback_ephemeral_and_allocated_ports_only() {
        let allowed = [51000u16];
        assert_eq!(listener_violation(&l("127.0.0.1", 65070), &allowed), None);
        assert_eq!(listener_violation(&l("::1", 60000), &allowed), None);
        assert_eq!(
            listener_violation(&l("::ffff:127.0.0.1", 60000), &allowed),
            None
        );
        assert_eq!(
            listener_violation(&l("0.0.0.0", 51000), &allowed),
            None,
            "allocated dev port keeps any-address"
        );
        assert!(listener_violation(&l("0.0.0.0", 60000), &allowed).is_some());
        assert!(listener_violation(&l("::", 60000), &allowed).is_some());
        assert!(listener_violation(&l("192.168.1.5", 60000), &allowed).is_some());
        assert!(listener_violation(&l("127.0.0.1", 8085), &allowed).is_some());
        assert!(listener_violation(&l("127.0.0.1", 11434), &allowed).is_some());
    }

    /// Validates the hand-written `socket_fdinfo` offsets against real kernel data.
    #[test]
    fn reads_own_listeners_with_correct_address_and_port() {
        // Inside an Aegis sandbox only the allocated loopback ports may be bound.
        let ports: Vec<u16> = std::env::var("AOS_LOOPBACK_PORTS")
            .ok()
            .map(|s| s.split(',').filter_map(|p| p.trim().parse().ok()).collect())
            .unwrap_or_default();
        let (p_v4, p_any) = (
            ports.first().copied().unwrap_or(0),
            ports.get(1).copied().unwrap_or(0),
        );
        let Ok(v4) = std::net::TcpListener::bind(("127.0.0.1", p_v4))
            .or_else(|_| std::net::TcpListener::bind(("127.0.0.1", 0)))
        else {
            eprintln!("skipping: cannot bind a loopback listener in this sandbox");
            return;
        };
        let p4 = v4.local_addr().unwrap().port();
        let any6 = std::net::TcpListener::bind(("::", p_any));
        // SAFETY: getpid has no preconditions.
        let me = unsafe { libc::getpid() };
        let found = tcp_listeners_of(me);
        assert!(
            found.contains(&TcpListener {
                addr: "127.0.0.1".parse().unwrap(),
                port: p4
            }),
            "expected 127.0.0.1:{p4} in {found:?}"
        );
        if let Ok(any6) = any6 {
            let p6 = any6.local_addr().unwrap().port();
            assert!(
                found.contains(&TcpListener {
                    addr: "::".parse().unwrap(),
                    port: p6
                }),
                "expected [::]:{p6} in {found:?}"
            );
        }
        // A connected (non-listening) socket must not be reported.
        let _c = std::net::TcpStream::connect(("127.0.0.1", p4)).unwrap();
        let again = tcp_listeners_of(me);
        assert_eq!(
            again.iter().filter(|x| x.port == p4).count(),
            1,
            "{again:?}"
        );
    }
}
