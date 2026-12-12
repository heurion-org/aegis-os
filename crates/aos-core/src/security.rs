//! Shared security primitives for Aegis OS (Single Source of Truth).
//!
//! Centralizes constant-time comparisons, outbound SSRF IP filtering, `.env*` & `.git/` red-line
//! path checks, atomic private `0o700` directory creation, and test-only nested sandbox path
//! stripping so security guards across crates cannot drift.

use std::ffi::OsStr;
use std::io::{self, Read as _, Write as _};
use std::net::IpAddr;
use std::path::Path;

/// Constant-time exact byte slice comparison. Rejects empty or unequal-length slices.
pub fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.is_empty() || a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Constant-time exact string comparison. Rejects empty or unequal-length strings.
pub fn ct_eq_str(a: &str, b: &str) -> bool {
    ct_eq_bytes(a.as_bytes(), b.as_bytes())
}

/// Constant-time ASCII case-insensitive comparison for hexadecimal HMAC/SHA-256 digests.
/// Rejects empty or unequal-length strings.
pub fn ct_eq_hex(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.is_empty() || a.len() != b.len() {
        return false;
    }
    a.iter()
        .zip(b)
        .fold(0u8, |acc, (x, y)| {
            acc | (x.to_ascii_lowercase() ^ y.to_ascii_lowercase())
        })
        == 0
}

/// Returns `true` for loopback, private RFC1918, CGNAT, link-local / cloud metadata, ULA,
/// unspecified, multicast, or IPv4-mapped equivalents that untrusted outbound traffic
/// must never reach directly.
pub fn is_forbidden_outbound_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_forbidden_outbound_ip(IpAddr::V4(v4));
            }
            let segs = v6.segments();
            // IPv4-compatible IPv6 (::/96), NAT64 (64:ff9b::/96, 64:ff9b:1::/48),
            // discard-only (100::/64), Teredo (2001::/32), benchmarking (2001:2::/48),
            // documentation (2001:db8::/32), 6to4 (2002::/16), and site-local (fec0::/10).
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unicast_link_local()
                || v6.is_unique_local()
                || segs[..6] == [0, 0, 0, 0, 0, 0]
                || (segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0, 0, 0, 0])
                || (segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001)
                || (segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0)
                || (segs[0] == 0x2001 && segs[1] == 0x0000)
                || (segs[0] == 0x2001 && segs[1] == 0x0002 && segs[2] == 0x0000)
                || (segs[0] == 0x2001 && segs[1] == 0x0db8)
                || segs[0] == 0x2002
                || (segs[0] & 0xffc0) == 0xfec0
        }
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || v4.is_multicast()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0b1100_0000) == 64)
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
                || o[0] >= 240
        }
    }
}

/// Returns `true` when an HTTP `Host` header refers strictly to a loopback host
/// (`localhost`, any `127.0.0.0/8` IPv4 address, or bracketed `[::1]` / IPv6 loopback),
/// with an optional valid numeric `:port`. Rejects empty values, invalid ports,
/// unbracketed colons, userinfo, paths, or trailing characters.
pub fn is_loopback_host_header(host_header: &str) -> bool {
    let host = host_header.trim();
    if host.is_empty() {
        return false;
    }
    if let Some(rest) = host.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return false;
        };
        let inside = &rest[..end];
        let port_part = &rest[end + 1..];
        if !port_part.is_empty() {
            let Some(port_str) = port_part.strip_prefix(':') else {
                return false;
            };
            if port_str.is_empty()
                || !port_str.bytes().all(|b| b.is_ascii_digit())
                || port_str.parse::<u16>().is_err()
            {
                return false;
            }
        }
        return inside
            .parse::<std::net::Ipv6Addr>()
            .is_ok_and(|ip| ip.is_loopback());
    }
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if host
        .parse::<std::net::Ipv4Addr>()
        .is_ok_and(|ip| ip.is_loopback())
    {
        return true;
    }
    if let Some((name, port_str)) = host.rsplit_once(':') {
        if name.contains(':') {
            return false;
        }
        if port_str.is_empty()
            || !port_str.bytes().all(|b| b.is_ascii_digit())
            || port_str.parse::<u16>().is_err()
        {
            return false;
        }
        return name.eq_ignore_ascii_case("localhost")
            || name
                .parse::<std::net::Ipv4Addr>()
                .is_ok_and(|ip| ip.is_loopback());
    }
    false
}

/// Returns `true` when `file_name` names a dotenv secret file (case-insensitive), allowing
/// non-secret templates (`.env.example`, `.env.sample`, `.env.template`, `.env.dist`, `.env.schema`).
pub fn is_dotenv_secret_filename(file_name: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();
    (lower == ".env" || lower.starts_with(".env."))
        && !matches!(
            lower.as_str(),
            ".env.example" | ".env.sample" | ".env.template" | ".env.dist" | ".env.schema"
        )
}

/// Returns `true` when `path` targets a dotenv secret file (case-insensitive across separators).
pub fn is_dotenv_secret_path(path: &str) -> bool {
    let norm = path.trim().replace('\\', "/");
    let trimmed = norm.trim_end_matches('/');
    let file_name = trimmed.rsplit('/').next().unwrap_or("");
    is_dotenv_secret_filename(file_name)
}

/// Returns `true` when any path segment equals `.git` (case-insensitive, e.g. `.git`,
/// `.git/config`, `sub/.GIT/hooks/pre-commit`).
pub fn is_git_internal_path(path: &str) -> bool {
    let norm = path.trim().replace('\\', "/").to_ascii_lowercase();
    norm.split('/').any(|seg| seg == ".git")
}

#[cfg(unix)]
fn fchmod_private_dir_0700(path: &Path) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "path contains interior NUL byte",
        )
    })?;
    // SAFETY: `c_path` is NUL-terminated; O_NOFOLLOW refuses symlinks on the leaf component.
    let raw = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        let err = io::Error::last_os_error();
        return match err.raw_os_error() {
            Some(libc::ELOOP) => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("refusing symlink at private directory '{}'", path.display()),
            )),
            Some(libc::ENOTDIR) => {
                if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
                    Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("refusing symlink at private directory '{}'", path.display()),
                    ))
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!(
                            "non-directory exists at private directory '{}'",
                            path.display()
                        ),
                    ))
                }
            }
            _ => Err(err),
        };
    }
    // SAFETY: `raw` is a newly opened valid directory descriptor.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: `fd` refers to the opened directory inode itself (not a symlink).
    if unsafe { libc::fchmod(fd.as_raw_fd(), 0o700) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Creates a private directory with mode `0o700` atomically on Unix (refusing to follow a symlink
/// at `path`).
pub fn create_private_dir_0700(path: &Path) -> std::io::Result<()> {
    // Strip trailing slashes so POSIX `O_NOFOLLOW` inspects the leaf symlink itself.
    let path = path.ancestors().next().unwrap_or(path);
    #[cfg(unix)]
    {
        match fchmod_private_dir_0700(path) {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }

        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)?;
        fchmod_private_dir_0700(path)
    }
    #[cfg(not(unix))]
    {
        match std::fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!("refusing symlink at private directory '{}'", path.display()),
                    ));
                }
                if !meta.is_dir() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        format!(
                            "non-directory exists at private directory '{}'",
                            path.display()
                        ),
                    ));
                }
                return Ok(());
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
        std::fs::create_dir_all(path)
    }
}

fn extract_normal_segments_allow_empty(rel: &Path) -> io::Result<Vec<&OsStr>> {
    let mut segs = Vec::new();
    for comp in rel.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::Normal(seg) => segs.push(seg),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "relative path '{}' must contain only normal path segments",
                        rel.display()
                    ),
                ));
            }
        }
    }
    Ok(segs)
}

fn extract_normal_segments(rel: &Path) -> io::Result<Vec<&OsStr>> {
    let segs = extract_normal_segments_allow_empty(rel)?;
    if segs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "relative path must not be empty",
        ));
    }
    Ok(segs)
}

/// Entry kind returned by [`read_dir_entries_no_symlink_under_root`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnchoredEntryKind {
    Dir,
    File,
    Symlink,
    Other,
}

#[cfg(unix)]
mod unix_anchored {
    use super::*;
    use std::ffi::{CStr, CString};
    use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    fn to_cstring(s: &OsStr) -> io::Result<CString> {
        CString::new(s.as_bytes()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "path segment contains interior NUL byte",
            )
        })
    }

    fn unique_temp_name() -> String {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        format!(".aegis-tmp-{}-{}-{}", std::process::id(), seq, nanos)
    }

    pub(super) fn open_dir_anchored(
        root: &Path,
        dir_segments: &[&OsStr],
        create_missing: bool,
    ) -> io::Result<OwnedFd> {
        let c_root = to_cstring(root.as_os_str())?;
        // SAFETY: `c_root` is a NUL-terminated path and flags open an existing directory FD.
        let root_raw = unsafe {
            libc::open(
                c_root.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if root_raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `root_raw` is a newly opened valid file descriptor.
        let mut cur_fd = unsafe { OwnedFd::from_raw_fd(root_raw) };

        for seg in dir_segments {
            let c_seg = to_cstring(seg)?;
            let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
            // SAFETY: `cur_fd` is a valid directory FD and `c_seg` is a NUL-terminated segment.
            let mut next_raw = unsafe { libc::openat(cur_fd.as_raw_fd(), c_seg.as_ptr(), flags) };
            if next_raw < 0 {
                let err = io::Error::last_os_error();
                if create_missing && err.raw_os_error() == Some(libc::ENOENT) {
                    // SAFETY: `cur_fd` is a valid directory FD and `c_seg` is a NUL-terminated segment.
                    let mk = unsafe { libc::mkdirat(cur_fd.as_raw_fd(), c_seg.as_ptr(), 0o755) };
                    if mk < 0 {
                        let mk_err = io::Error::last_os_error();
                        if mk_err.raw_os_error() != Some(libc::EEXIST) {
                            return Err(mk_err);
                        }
                    }
                    // SAFETY: retry opening the newly created directory segment with O_NOFOLLOW.
                    next_raw = unsafe { libc::openat(cur_fd.as_raw_fd(), c_seg.as_ptr(), flags) };
                }
            }
            if next_raw < 0 {
                let err = io::Error::last_os_error();
                if matches!(err.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR)) {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "refusing symlink or non-directory segment '{}' under '{}'",
                            seg.to_string_lossy(),
                            root.display()
                        ),
                    ));
                }
                return Err(err);
            }
            // SAFETY: `next_raw` is a newly opened valid directory FD.
            cur_fd = unsafe { OwnedFd::from_raw_fd(next_raw) };
        }

        Ok(cur_fd)
    }

    fn open_regular_file_nofollow_at(
        parent_fd: &OwnedFd,
        leaf: &OsStr,
    ) -> io::Result<(std::fs::File, libc::stat)> {
        let c_leaf = to_cstring(leaf)?;
        // SAFETY: `parent_fd` is a valid directory FD and `c_leaf` is NUL-terminated.
        // O_NONBLOCK prevents opening a FIFO/named pipe from blocking indefinitely before fstat.
        let raw = unsafe {
            libc::openat(
                parent_fd.as_raw_fd(),
                c_leaf.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if raw < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ELOOP) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("refusing symlink '{}'", leaf.to_string_lossy()),
                ));
            }
            return Err(err);
        }
        // SAFETY: `raw` is a newly opened valid file descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        // SAFETY: `libc::stat` is a C POD struct valid when zero-initialized.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `fd` is a valid open file descriptor and `&mut st` is a valid `stat` buffer.
        if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } < 0 {
            return Err(io::Error::last_os_error());
        }
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing non-regular file",
            ));
        }
        Ok((std::fs::File::from(fd), st))
    }

    fn stat_regular_or_missing_at(
        parent_fd: &OwnedFd,
        c_leaf: &CStr,
    ) -> io::Result<Option<libc::stat>> {
        // SAFETY: `libc::stat` is a C POD struct valid when zero-initialized.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `parent_fd` is a valid directory FD and `c_leaf` is NUL-terminated.
        let stat_rc = unsafe {
            libc::fstatat(
                parent_fd.as_raw_fd(),
                c_leaf.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if stat_rc == 0 {
            if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "refusing to overwrite symlink or non-regular file",
                ));
            }
            Ok(Some(st))
        } else {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                Ok(None)
            } else {
                Err(err)
            }
        }
    }

    fn create_temp_regular_at(
        parent_fd: &OwnedFd,
        mode: libc::c_uint,
    ) -> io::Result<(std::fs::File, CString)> {
        let tmp_name = unique_temp_name();
        let c_tmp = to_cstring(OsStr::new(&tmp_name))?;
        // SAFETY: `parent_fd` is a valid directory FD, `c_tmp` is NUL-terminated, and `mode`
        // is passed as `libc::c_uint` for C variadic promotion soundness on ARM64 macOS.
        let tmp_raw = unsafe {
            libc::openat(
                parent_fd.as_raw_fd(),
                c_tmp.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                mode,
            )
        };
        if tmp_raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `tmp_raw` is a newly created valid file descriptor.
        let file = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(tmp_raw) });
        Ok((file, c_tmp))
    }

    fn unlink_at_best_effort(parent_fd: &OwnedFd, c_name: &CStr) {
        // SAFETY: best-effort cleanup of temp sibling inside `parent_fd`.
        unsafe {
            libc::unlinkat(parent_fd.as_raw_fd(), c_name.as_ptr(), 0);
        }
    }

    fn commit_temp_file_at(
        parent_fd: &OwnedFd,
        c_tmp: &CStr,
        c_leaf: &CStr,
    ) -> io::Result<()> {
        if let Err(err) = stat_regular_or_missing_at(parent_fd, c_leaf) {
            unlink_at_best_effort(parent_fd, c_tmp);
            return Err(err);
        }
        // SAFETY: both `c_tmp` and `c_leaf` reside inside the anchored `parent_fd`.
        if unsafe {
            libc::renameat(
                parent_fd.as_raw_fd(),
                c_tmp.as_ptr(),
                parent_fd.as_raw_fd(),
                c_leaf.as_ptr(),
            )
        } < 0
        {
            let err = io::Error::last_os_error();
            unlink_at_best_effort(parent_fd, c_tmp);
            return Err(err);
        }
        Ok(())
    }

    pub(super) fn write_file(root: &Path, segs: &[&OsStr], bytes: &[u8]) -> io::Result<()> {
        let (dir_segments, leaf) = segs.split_at(segs.len() - 1);
        let parent_fd = open_dir_anchored(root, dir_segments, true)?;
        let c_leaf = to_cstring(leaf[0])?;

        let mode: libc::c_uint = match stat_regular_or_missing_at(&parent_fd, &c_leaf)? {
            Some(st) => libc::c_uint::from(st.st_mode & 0o777),
            None => 0o644,
        };

        let (mut file, c_tmp) = create_temp_regular_at(&parent_fd, mode)?;
        if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
            drop(file);
            unlink_at_best_effort(&parent_fd, &c_tmp);
            return Err(err);
        }
        drop(file);

        commit_temp_file_at(&parent_fd, &c_tmp, &c_leaf)
    }

    pub(super) fn read_file(root: &Path, segs: &[&OsStr]) -> io::Result<Vec<u8>> {
        let (dir_segments, leaf) = segs.split_at(segs.len() - 1);
        let parent_fd = open_dir_anchored(root, dir_segments, false)?;
        let (mut file, _) = open_regular_file_nofollow_at(&parent_fd, leaf[0])?;
        let mut out = Vec::new();
        file.read_to_end(&mut out)?;
        Ok(out)
    }

    fn remove_entry(root: &Path, segs: &[&OsStr], allow_symlink: bool) -> io::Result<bool> {
        let (dir_segments, leaf) = segs.split_at(segs.len() - 1);
        let parent_fd = match open_dir_anchored(root, dir_segments, false) {
            Ok(fd) => fd,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(err),
        };
        let c_leaf = to_cstring(leaf[0])?;

        // SAFETY: `libc::stat` is a C POD struct valid when zero-initialized.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `parent_fd` is valid, `c_leaf` is NUL-terminated, and `&mut st` is writable.
        let stat_rc = unsafe {
            libc::fstatat(
                parent_fd.as_raw_fd(),
                c_leaf.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if stat_rc < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                return Ok(false);
            }
            return Err(err);
        }
        let fmt = st.st_mode & libc::S_IFMT;
        let allowed = fmt == libc::S_IFREG || (allow_symlink && fmt == libc::S_IFLNK);
        if !allowed {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                if allow_symlink {
                    "refusing to delete non-regular/non-symlink entry"
                } else {
                    "refusing to delete symlink or non-regular file"
                },
            ));
        }

        // SAFETY: `parent_fd` is valid and `c_leaf` was verified as an allowed entry type.
        if unsafe { libc::unlinkat(parent_fd.as_raw_fd(), c_leaf.as_ptr(), 0) } < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                return Ok(false);
            }
            return Err(err);
        }
        Ok(true)
    }

    pub(super) fn remove_file(root: &Path, segs: &[&OsStr]) -> io::Result<bool> {
        remove_entry(root, segs, false)
    }

    pub(super) fn remove_file_or_symlink(root: &Path, segs: &[&OsStr]) -> io::Result<bool> {
        remove_entry(root, segs, true)
    }

    pub(super) fn create_symlink(root: &Path, segs: &[&OsStr], target: &Path) -> io::Result<()> {
        let (dir_segments, leaf) = segs.split_at(segs.len() - 1);
        let parent_fd = open_dir_anchored(root, dir_segments, true)?;
        let c_leaf = to_cstring(leaf[0])?;
        let c_target = to_cstring(target.as_os_str())?;
        // SAFETY: `parent_fd` is a valid anchored directory FD and both `c_target` and `c_leaf`
        // are valid NUL-terminated C strings. `symlinkat` fails with EEXIST if `c_leaf` exists.
        if unsafe { libc::symlinkat(c_target.as_ptr(), parent_fd.as_raw_fd(), c_leaf.as_ptr()) } < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(super) fn copy_file_between_roots(
        src_root: &Path,
        src_segs: &[&OsStr],
        dst_root: &Path,
        dst_segs: &[&OsStr],
    ) -> io::Result<()> {
        let (src_dirs, src_leaf) = src_segs.split_at(src_segs.len() - 1);
        let src_parent_fd = open_dir_anchored(src_root, src_dirs, false)?;
        let (mut src_file, src_st) = open_regular_file_nofollow_at(&src_parent_fd, src_leaf[0])?;

        let (dst_dirs, dst_leaf) = dst_segs.split_at(dst_segs.len() - 1);
        let dst_parent_fd = open_dir_anchored(dst_root, dst_dirs, true)?;
        let c_dst_leaf = to_cstring(dst_leaf[0])?;
        let _ = stat_regular_or_missing_at(&dst_parent_fd, &c_dst_leaf)?;

        let mode: libc::c_uint = libc::c_uint::from(src_st.st_mode & 0o777);
        let (mut dst_file, c_tmp) = create_temp_regular_at(&dst_parent_fd, mode)?;

        let copy_res = (|| -> io::Result<()> {
            std::io::copy(&mut src_file, &mut dst_file)?;
            let times = [
                libc::timespec {
                    tv_sec: 0,
                    tv_nsec: libc::UTIME_OMIT,
                },
                libc::timespec {
                    tv_sec: src_st.st_mtime,
                    tv_nsec: src_st.st_mtime_nsec,
                },
            ];
            // SAFETY: `dst_file` is a valid open file descriptor and `times` points to 2 `timespec`s.
            if unsafe { libc::futimens(dst_file.as_raw_fd(), times.as_ptr()) } < 0 {
                return Err(io::Error::last_os_error());
            }
            dst_file.sync_all()?;
            Ok(())
        })();
        drop(dst_file);

        if let Err(err) = copy_res {
            unlink_at_best_effort(&dst_parent_fd, &c_tmp);
            return Err(err);
        }

        commit_temp_file_at(&dst_parent_fd, &c_tmp, &c_dst_leaf)
    }

    pub(super) fn touch_mtime(root: &Path, segs: &[&OsStr]) -> io::Result<()> {
        let (dir_segments, leaf) = segs.split_at(segs.len() - 1);
        let parent_fd = open_dir_anchored(root, dir_segments, false)?;
        let c_leaf = to_cstring(leaf[0])?;
        if stat_regular_or_missing_at(&parent_fd, &c_leaf)?.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("regular file '{}' not found", leaf[0].to_string_lossy()),
            ));
        }
        // SAFETY: `parent_fd` is a valid directory FD, `c_leaf` is NUL-terminated, and
        // `std::ptr::null()` sets timestamps to current time without following leaf symlinks.
        if unsafe {
            libc::utimensat(
                parent_fd.as_raw_fd(),
                c_leaf.as_ptr(),
                std::ptr::null(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(super) fn open_regular_file(
        root: &Path,
        segs: &[&OsStr],
    ) -> io::Result<(std::fs::File, libc::stat)> {
        let (dir_segments, leaf) = segs.split_at(segs.len() - 1);
        let parent_fd = open_dir_anchored(root, dir_segments, false)?;
        open_regular_file_nofollow_at(&parent_fd, leaf[0])
    }

    pub(super) fn read_dir_entries(
        root: &Path,
        segs: &[&OsStr],
    ) -> io::Result<Vec<(std::ffi::OsString, AnchoredEntryKind)>> {
        struct DirGuard(*mut libc::DIR);
        impl Drop for DirGuard {
            fn drop(&mut self) {
                // SAFETY: `self.0` is a valid open `DIR*` from `fdopendir`.
                unsafe {
                    libc::closedir(self.0);
                }
            }
        }

        let dir_fd = open_dir_anchored(root, segs, false)?;
        let raw_fd = dir_fd.into_raw_fd();
        // SAFETY: `raw_fd` is a valid open directory FD transferred to `fdopendir`.
        let dir_ptr = unsafe { libc::fdopendir(raw_fd) };
        if dir_ptr.is_null() {
            let err = io::Error::last_os_error();
            // SAFETY: `fdopendir` failed, so we retain ownership of `raw_fd` and close it cleanly.
            drop(unsafe { OwnedFd::from_raw_fd(raw_fd) });
            return Err(err);
        }
        let guard = DirGuard(dir_ptr);
        // SAFETY: `guard.0` is a valid `DIR*`.
        let dirfd = unsafe { libc::dirfd(guard.0) };
        let mut entries = Vec::new();
        loop {
            // SAFETY: `guard.0` is a valid `DIR*`; `readdir` returns NULL at end of stream.
            let ent = unsafe { libc::readdir(guard.0) };
            if ent.is_null() {
                break;
            }
            // SAFETY: `ent` is non-null and `d_name` is a NUL-terminated C string inside it.
            let c_name = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
            let name_bytes = c_name.to_bytes();
            if name_bytes == b"." || name_bytes == b".." {
                continue;
            }
            // SAFETY: `libc::stat` is a C POD struct valid when zero-initialized.
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            // SAFETY: `dirfd` is valid and `c_name` is a NUL-terminated entry name inside it.
            let rc = unsafe {
                libc::fstatat(dirfd, c_name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW)
            };
            if rc < 0 {
                continue;
            }
            let kind = match st.st_mode & libc::S_IFMT {
                libc::S_IFDIR => AnchoredEntryKind::Dir,
                libc::S_IFREG => AnchoredEntryKind::File,
                libc::S_IFLNK => AnchoredEntryKind::Symlink,
                _ => AnchoredEntryKind::Other,
            };
            entries.push((OsStr::from_bytes(name_bytes).to_os_string(), kind));
        }
        Ok(entries)
    }
}

#[cfg(not(unix))]
mod non_unix_anchored {
    use super::*;

    fn reject_symlink_ancestors(root: &Path, dir_segments: &[&OsStr]) -> io::Result<std::path::PathBuf> {
        let mut cur = root.to_path_buf();
        for seg in dir_segments {
            cur.push(seg);
            if let Ok(meta) = std::fs::symlink_metadata(&cur) {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("refusing symlink or non-directory '{}'", cur.display()),
                    ));
                }
            }
        }
        Ok(cur)
    }

    pub(super) fn write_file(root: &Path, segs: &[&OsStr], bytes: &[u8]) -> io::Result<()> {
        let (dir_segments, leaf) = segs.split_at(segs.len() - 1);
        let parent = reject_symlink_ancestors(root, dir_segments)?;
        std::fs::create_dir_all(&parent)?;
        let dst = parent.join(leaf[0]);
        if let Ok(meta) = std::fs::symlink_metadata(&dst) {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "refusing to overwrite symlink or non-regular file",
                ));
            }
        }
        std::fs::write(dst, bytes)
    }

    pub(super) fn read_file(root: &Path, segs: &[&OsStr]) -> io::Result<Vec<u8>> {
        let (dir_segments, leaf) = segs.split_at(segs.len() - 1);
        let parent = reject_symlink_ancestors(root, dir_segments)?;
        let dst = parent.join(leaf[0]);
        let meta = std::fs::symlink_metadata(&dst)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing to read symlink or non-regular file",
            ));
        }
        std::fs::read(dst)
    }

    pub(super) fn remove_file(root: &Path, segs: &[&OsStr]) -> io::Result<bool> {
        let (dir_segments, leaf) = segs.split_at(segs.len() - 1);
        let parent = reject_symlink_ancestors(root, dir_segments)?;
        let dst = parent.join(leaf[0]);
        match std::fs::symlink_metadata(&dst) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "refusing to delete symlink or non-regular file",
                    ));
                }
                std::fs::remove_file(dst)?;
                Ok(true)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    pub(super) fn remove_file_or_symlink(root: &Path, segs: &[&OsStr]) -> io::Result<bool> {
        let (dir_segments, leaf) = segs.split_at(segs.len() - 1);
        let parent = reject_symlink_ancestors(root, dir_segments)?;
        let dst = parent.join(leaf[0]);
        match std::fs::symlink_metadata(&dst) {
            Ok(meta) => {
                if !meta.file_type().is_symlink() && !meta.is_file() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "refusing to delete non-regular/non-symlink entry",
                    ));
                }
                std::fs::remove_file(dst)?;
                Ok(true)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    pub(super) fn create_symlink(_root: &Path, _segs: &[&OsStr], _target: &Path) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "create_symlink_no_symlink_under_root is only supported on Unix",
        ))
    }

    pub(super) fn copy_file_between_roots(
        src_root: &Path,
        src_segs: &[&OsStr],
        dst_root: &Path,
        dst_segs: &[&OsStr],
    ) -> io::Result<()> {
        let bytes = read_file(src_root, src_segs)?;
        write_file(dst_root, dst_segs, &bytes)
    }

    pub(super) fn touch_mtime(root: &Path, segs: &[&OsStr]) -> io::Result<()> {
        let (dir_segments, leaf) = segs.split_at(segs.len() - 1);
        let parent = reject_symlink_ancestors(root, dir_segments)?;
        let dst = parent.join(leaf[0]);
        let meta = std::fs::symlink_metadata(&dst)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing symlink or non-regular file",
            ));
        }
        let f = std::fs::OpenOptions::new().write(true).open(&dst)?;
        f.set_modified(std::time::SystemTime::now())
    }
}

/// Atomically writes `bytes` to `rel` strictly anchored under `root`, traversing every directory
/// component via `openat(..., O_DIRECTORY | O_NOFOLLOW)` on Unix so a concurrent symlink swap
/// in `proc_exec` cannot redirect writes outside `root`. Preserves existing regular file mode.
pub fn write_file_no_symlink_under_root(root: &Path, rel: &Path, bytes: &[u8]) -> io::Result<()> {
    let segs = extract_normal_segments(rel)?;
    #[cfg(unix)]
    {
        unix_anchored::write_file(root, &segs, bytes)
    }
    #[cfg(not(unix))]
    {
        non_unix_anchored::write_file(root, &segs, bytes)
    }
}

/// Reads `rel` strictly anchored under `root` without following any intermediate or leaf symlink.
pub fn read_file_no_symlink_under_root(root: &Path, rel: &Path) -> io::Result<Vec<u8>> {
    let segs = extract_normal_segments(rel)?;
    #[cfg(unix)]
    {
        unix_anchored::read_file(root, &segs)
    }
    #[cfg(not(unix))]
    {
        non_unix_anchored::read_file(root, &segs)
    }
}

/// Removes `rel` strictly anchored under `root` without following any intermediate or leaf symlink.
/// Returns `Ok(true)` if removed or `Ok(false)` if an intermediate directory or leaf did not exist.
pub fn remove_file_no_symlink_under_root(root: &Path, rel: &Path) -> io::Result<bool> {
    let segs = extract_normal_segments(rel)?;
    #[cfg(unix)]
    {
        unix_anchored::remove_file(root, &segs)
    }
    #[cfg(not(unix))]
    {
        non_unix_anchored::remove_file(root, &segs)
    }
}

/// Removes a regular file OR a symlink at `rel` strictly anchored under `root` without following
/// any intermediate directory symlinks. Refuses directories and non-regular entries.
pub fn remove_file_or_symlink_no_symlink_under_root(root: &Path, rel: &Path) -> io::Result<bool> {
    let segs = extract_normal_segments(rel)?;
    #[cfg(unix)]
    {
        unix_anchored::remove_file_or_symlink(root, &segs)
    }
    #[cfg(not(unix))]
    {
        non_unix_anchored::remove_file_or_symlink(root, &segs)
    }
}

/// Atomically creates a symlink at `rel` pointing to `target`, strictly anchored under `root`
/// via `openat(..., O_DIRECTORY | O_NOFOLLOW)` and `symlinkat`. Fails if any intermediate
/// directory is a symlink or if `rel` already exists.
pub fn create_symlink_no_symlink_under_root(
    root: &Path,
    rel: &Path,
    target: &Path,
) -> io::Result<()> {
    let segs = extract_normal_segments(rel)?;
    #[cfg(unix)]
    {
        unix_anchored::create_symlink(root, &segs, target)
    }
    #[cfg(not(unix))]
    {
        non_unix_anchored::create_symlink(root, &segs, target)
    }
}

/// Copies a regular file from `src_root/src_rel` to `dst_root/dst_rel` strictly using anchored
/// directory FD traversal (`openat(..., O_DIRECTORY | O_NOFOLLOW)`), `O_CREAT | O_EXCL | O_NOFOLLOW`
/// temp sibling, `futimens` mtime preservation, and `renameat`, never following symlinks.
pub fn copy_file_no_symlink_between_roots(
    src_root: &Path,
    src_rel: &Path,
    dst_root: &Path,
    dst_rel: &Path,
) -> io::Result<()> {
    let src_segs = extract_normal_segments(src_rel)?;
    let dst_segs = extract_normal_segments(dst_rel)?;
    #[cfg(unix)]
    {
        unix_anchored::copy_file_between_roots(src_root, &src_segs, dst_root, &dst_segs)
    }
    #[cfg(not(unix))]
    {
        non_unix_anchored::copy_file_between_roots(src_root, &src_segs, dst_root, &dst_segs)
    }
}

/// Updates the modification timestamp of the regular file at `rel` strictly anchored under `root`
/// without following any intermediate or leaf symlink.
pub fn touch_mtime_no_symlink_under_root(root: &Path, rel: &Path) -> io::Result<()> {
    let segs = extract_normal_segments(rel)?;
    #[cfg(unix)]
    {
        unix_anchored::touch_mtime(root, &segs)
    }
    #[cfg(not(unix))]
    {
        non_unix_anchored::touch_mtime(root, &segs)
    }
}

/// Opens a directory `rel_dir` strictly anchored under `root` via `openat(..., O_DIRECTORY | O_NOFOLLOW)`.
#[cfg(unix)]
pub fn open_dir_no_symlink_under_root(
    root: &Path,
    rel_dir: &Path,
    create_missing: bool,
) -> io::Result<std::os::fd::OwnedFd> {
    let segs = extract_normal_segments_allow_empty(rel_dir)?;
    unix_anchored::open_dir_anchored(root, &segs, create_missing)
}

/// Opens a regular file `rel` strictly anchored under `root` without following any intermediate or
/// leaf symlink, returning the opened `File` and its `fstat` metadata.
#[cfg(unix)]
pub fn open_regular_file_no_symlink_under_root(
    root: &Path,
    rel: &Path,
) -> io::Result<(std::fs::File, libc::stat)> {
    let segs = extract_normal_segments(rel)?;
    unix_anchored::open_regular_file(root, &segs)
}

/// Lists directory entries at `rel_dir` strictly anchored under `root` without following any
/// intermediate or leaf symlink.
#[cfg(unix)]
pub fn read_dir_entries_no_symlink_under_root(
    root: &Path,
    rel_dir: &Path,
) -> io::Result<Vec<(std::ffi::OsString, AnchoredEntryKind)>> {
    let segs = extract_normal_segments_allow_empty(rel_dir)?;
    unix_anchored::read_dir_entries(root, &segs)
}

/// Reads `primary` from the process environment, falling back to `legacy` if `primary` is unset
/// or whitespace-only.
pub fn env_var_with_legacy(primary: &str, legacy: &str) -> Option<String> {
    for key in [primary, legacy] {
        if let Ok(val) = std::env::var(key) {
            if !val.trim().is_empty() {
                return Some(val);
            }
        }
    }
    None
}

/// Returns `true` when nested test sandbox execution is explicitly enabled via
/// `AOS_ALLOW_NESTED_TEST_SANDBOX=1` (with legacy fallback `AEGIS_ALLOW_NESTED_TEST_SANDBOX=1`).
pub fn allow_nested_test_sandbox_env() -> bool {
    env_var_with_legacy(
        "AOS_ALLOW_NESTED_TEST_SANDBOX",
        "AEGIS_ALLOW_NESTED_TEST_SANDBOX",
    )
    .is_some_and(|v| v.trim() == "1")
}

/// Strips outer nested test harness temp prefixes so red-line path checks inside nested test
/// sandboxes inspect the inner relative/logical path rather than the outer `/agent_home/.tmp...`
/// wrapper. Compiled out to an identity function in release builds without `nested-test-sandbox`.
#[cfg(not(any(test, feature = "nested-test-sandbox")))]
#[inline(always)]
pub const fn strip_nested_test_tmpdir(s: &str) -> &str {
    s
}

/// Strips outer nested test harness temp prefixes when running unit/integration tests inside an
/// Aegis sandbox (`AOS_ALLOW_NESTED_TEST_SANDBOX=1` or `AOS_SANDBOX_ID`, with legacy fallback
/// `AEGIS_ALLOW_NESTED_TEST_SANDBOX=1`).
#[cfg(any(test, feature = "nested-test-sandbox"))]
pub fn strip_nested_test_tmpdir(s: &str) -> &str {
    if !allow_nested_test_sandbox_env()
        && std::env::var_os("AOS_SANDBOX_ID").is_none()
    {
        return s;
    }

    let temp_dir_str = std::env::temp_dir().to_string_lossy().into_owned();
    let temp_norm = temp_dir_str.trim_end_matches('/');

    let needles = [
        "/agent_home/tmp/.tmp",
        "/agent_home/.tmp",
        "/home/tmp/.tmp",
        "/home/.tmp",
    ];

    for needle in needles {
        let Some(idx) = s.find(needle) else {
            continue;
        };
        let prefix = &s[..idx];
        if prefix.contains("/../") || prefix.ends_with("/..") {
            return s;
        }
        if needle.starts_with("/home/") {
            if !(prefix.contains("/.aegis/orgs/") && prefix.contains("/agents/")) {
                continue;
            }
            let dir_end = if needle.starts_with("/home/tmp/") {
                idx + "/home/tmp/".len()
            } else {
                idx + "/home/".len()
            };
            let rest = &s[dir_end..];
            return match rest.find('/') {
                Some(slash) => &rest[slash..],
                None => "",
            };
        }

        let has_allowed_prefix = s.starts_with("/tmp/")
            || s.starts_with("/private/tmp/")
            || s.starts_with("/var/folders/")
            || s.starts_with("/private/var/folders/")
            || s.contains("/.aegis/")
            || (!temp_norm.is_empty() && s.starts_with(&format!("{temp_norm}/")));
        if !has_allowed_prefix {
            continue;
        }
        let dir_end = if needle.starts_with("/agent_home/tmp/") {
            idx + "/agent_home/tmp/".len()
        } else {
            idx + "/agent_home/".len()
        };
        let rest = &s[dir_end..];
        return match rest.find('/') {
            Some(slash) => &rest[slash..],
            None => "",
        };
    }

    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn ct_eq_str_is_exact_and_rejects_empty() {
        assert!(ct_eq_str("secret-123", "secret-123"));
        assert!(!ct_eq_str("Secret-123", "secret-123"));
        assert!(!ct_eq_str("secret-12", "secret-123"));
        assert!(!ct_eq_str("", ""));
        assert!(!ct_eq_bytes(&[], b"a"));
    }

    #[test]
    fn ct_eq_hex_is_case_insensitive_and_rejects_empty() {
        assert!(ct_eq_hex("deadBEEF", "DEADbeef"));
        assert!(!ct_eq_hex("deadbeef", "deadbeee"));
        assert!(!ct_eq_hex("", ""));
    }

    #[test]
    fn forbidden_outbound_ips_cover_v4_v6_and_cgnat() {
        assert!(is_forbidden_outbound_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(is_forbidden_outbound_ip(IpAddr::V4(Ipv4Addr::new(
            100, 64, 0, 1
        ))));
        assert!(is_forbidden_outbound_ip(IpAddr::V4(Ipv4Addr::new(
            169, 254, 169, 254
        ))));
        assert!(is_forbidden_outbound_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(is_forbidden_outbound_ip(
            "::ffff:127.0.0.1".parse().unwrap()
        ));
        assert!(is_forbidden_outbound_ip("fd00:ec2::254".parse().unwrap()));
        // IPv4-compatible, NAT64, discard-only, Teredo, benchmarking, and 6to4
        assert!(is_forbidden_outbound_ip("::8.8.8.8".parse().unwrap()));
        assert!(is_forbidden_outbound_ip("64:ff9b::8.8.8.8".parse().unwrap()));
        assert!(is_forbidden_outbound_ip("64:ff9b:1::1".parse().unwrap()));
        assert!(is_forbidden_outbound_ip("100::1".parse().unwrap()));
        assert!(is_forbidden_outbound_ip("2001::1".parse().unwrap()));
        assert!(is_forbidden_outbound_ip("2001:2::1".parse().unwrap()));
        assert!(is_forbidden_outbound_ip("2002:0808:0808::".parse().unwrap()));
        // Public v4 and v6 remain permitted
        assert!(!is_forbidden_outbound_ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
        assert!(!is_forbidden_outbound_ip(
            "2606:4700:4700::1111".parse().unwrap()
        ));
    }

    #[test]
    fn dotenv_and_git_internal_paths_detected_case_insensitively() {
        assert!(is_dotenv_secret_path(".env"));
        assert!(is_dotenv_secret_path("apps/api/.ENV.production"));
        assert!(!is_dotenv_secret_path(".env.example"));
        assert!(!is_dotenv_secret_path("config/.ENV.SAMPLE"));
        assert!(is_git_internal_path(".git"));
        assert!(is_git_internal_path(".GIT/config"));
        assert!(is_git_internal_path("sub/.git/hooks/pre-commit"));
        assert!(!is_git_internal_path("src/github.rs"));
    }

    #[cfg(unix)]
    #[test]
    fn create_private_dir_0700_sets_mode_and_rejects_symlinks() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let tmp = tempfile::tempdir().unwrap();
        let priv_dir = tmp.path().join("private");
        create_private_dir_0700(&priv_dir).unwrap();
        let mode = std::fs::metadata(&priv_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);

        let target = tmp.path().join("target");
        std::fs::create_dir(&target).unwrap();
        let link = tmp.path().join("link");
        symlink(&target, &link).unwrap();
        assert!(create_private_dir_0700(&link).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn anchored_no_symlink_fs_ops_work_and_block_symlinks() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let outside_file = outside.join("victim.txt");
        std::fs::write(&outside_file, b"keep-me").unwrap();

        // Nested create + mode preservation + read + remove
        let rel = Path::new("nested/dir/app.txt");
        write_file_no_symlink_under_root(&root, rel, b"v1").unwrap();
        std::fs::set_permissions(root.join(rel), std::fs::Permissions::from_mode(0o755)).unwrap();
        write_file_no_symlink_under_root(&root, rel, b"v2").unwrap();
        let mode = std::fs::metadata(root.join(rel)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);
        assert_eq!(read_file_no_symlink_under_root(&root, rel).unwrap(), b"v2");
        assert!(remove_file_no_symlink_under_root(&root, rel).unwrap());
        assert!(!remove_file_no_symlink_under_root(&root, rel).unwrap());

        // Intermediate directory symlink is rejected across write/read/remove
        symlink(&outside, root.join("esc_dir")).unwrap();
        let via_dir = Path::new("esc_dir/victim.txt");
        assert_eq!(
            write_file_no_symlink_under_root(&root, via_dir, b"pwn")
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            read_file_no_symlink_under_root(&root, via_dir)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            remove_file_no_symlink_under_root(&root, via_dir)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(std::fs::read(&outside_file).unwrap(), b"keep-me");

        // Leaf symlink is rejected across write/read/remove
        let real_sub = root.join("sub");
        std::fs::create_dir_all(&real_sub).unwrap();
        symlink(&outside_file, real_sub.join("leaf_link")).unwrap();
        let via_leaf = Path::new("sub/leaf_link");
        assert_eq!(
            write_file_no_symlink_under_root(&root, via_leaf, b"pwn")
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            read_file_no_symlink_under_root(&root, via_leaf)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            remove_file_no_symlink_under_root(&root, via_leaf)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(std::fs::read(&outside_file).unwrap(), b"keep-me");

        // Parent traversal and absolute path are rejected
        assert!(write_file_no_symlink_under_root(&root, Path::new("../x"), b"a").is_err());
        assert!(write_file_no_symlink_under_root(&root, Path::new("/etc/passwd"), b"a").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn anchored_read_file_rejects_fifo_immediately() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        std::fs::create_dir_all(&root).unwrap();
        let fifo_path = root.join("pipe.fifo");
        let c_fifo = CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
        // SAFETY: `c_fifo` is a valid NUL-terminated path string in the temp directory.
        let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo failed: {}", io::Error::last_os_error());

        let err = read_file_no_symlink_under_root(&root, Path::new("pipe.fifo")).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn loopback_host_header_accepts_loopback_and_rejects_invalid() {
        for ok in [
            "localhost",
            "LOCALHOST",
            "localhost:8080",
            "LocalHost:443",
            "127.0.0.1",
            "127.0.0.1:18080",
            "127.0.1.5:3000",
            "[::1]",
            "[::1]:8080",
            "[0:0:0:0:0:0:0:1]:9000",
            " 127.0.0.1:80 ",
        ] {
            assert!(is_loopback_host_header(ok), "expected loopback for {ok:?}");
        }

        for bad in [
            "",
            "   ",
            "example.com",
            "localhost.evil.com",
            "127.0.0.1.evil.com",
            "127.0.0.1:",
            "127.0.0.1:abc",
            "127.0.0.1:+80",
            "127.0.0.1:99999",
            "127.0.0.1:80/path",
            "127.0.0.1:80 trailing",
            "user@localhost",
            "::1",
            "::1:8080",
            "[::1",
            "[::1]junk",
            "[::1]:",
            "[::1]:99999",
            "[::1]:+80",
            "[fe80::1]",
            "[::ffff:127.0.0.1]",
            "192.168.1.1",
        ] {
            assert!(!is_loopback_host_header(bad), "expected rejection for {bad:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn anchored_symlink_copy_and_dir_ops_block_escapes() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let tmp = tempfile::tempdir().unwrap();
        let src_root = tmp.path().join("src_root");
        let dst_root = tmp.path().join("dst_root");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(src_root.join("sub")).unwrap();
        std::fs::create_dir_all(&dst_root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();

        let src_file = src_root.join("sub/data.bin");
        std::fs::write(&src_file, b"hello-anchored").unwrap();
        std::fs::set_permissions(&src_file, std::fs::Permissions::from_mode(0o750)).unwrap();

        // Copy between roots creates missing subdirs and preserves mode + mtime.
        let rel = Path::new("sub/data.bin");
        copy_file_no_symlink_between_roots(&src_root, rel, &dst_root, rel).unwrap();
        assert_eq!(
            std::fs::read(dst_root.join(rel)).unwrap(),
            b"hello-anchored"
        );
        let dst_meta = std::fs::symlink_metadata(dst_root.join(rel)).unwrap();
        assert_eq!(dst_meta.permissions().mode() & 0o777, 0o750);
        assert_eq!(
            dst_meta.modified().unwrap(),
            std::fs::metadata(&src_file).unwrap().modified().unwrap()
        );

        // Symlink creation + removal under root.
        let link_rel = Path::new("apps/web/node_modules");
        create_symlink_no_symlink_under_root(&dst_root, link_rel, Path::new("/nonexistent/nm"))
            .unwrap();
        assert!(std::fs::symlink_metadata(dst_root.join(link_rel))
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(remove_file_or_symlink_no_symlink_under_root(&dst_root, link_rel).unwrap());
        assert!(!remove_file_or_symlink_no_symlink_under_root(&dst_root, link_rel).unwrap());

        // Intermediate symlink under dst_root is rejected for copy, create_symlink, and remove.
        symlink(&outside, dst_root.join("esc_dir")).unwrap();
        assert_eq!(
            copy_file_no_symlink_between_roots(
                &src_root,
                rel,
                &dst_root,
                Path::new("esc_dir/pwn.bin"),
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            create_symlink_no_symlink_under_root(
                &dst_root,
                Path::new("esc_dir/link"),
                Path::new("/tmp"),
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::PermissionDenied
        );
        std::fs::write(outside.join("keep.txt"), b"keep").unwrap();
        assert_eq!(
            remove_file_or_symlink_no_symlink_under_root(&dst_root, Path::new("esc_dir/keep.txt"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(std::fs::read(outside.join("keep.txt")).unwrap(), b"keep");

        // Intermediate and leaf symlinks under src_root are rejected for copy.
        symlink(&outside, src_root.join("src_esc")).unwrap();
        assert_eq!(
            copy_file_no_symlink_between_roots(
                &src_root,
                Path::new("src_esc/keep.txt"),
                &dst_root,
                Path::new("out.txt"),
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::PermissionDenied
        );
        symlink(outside.join("keep.txt"), src_root.join("leaf_link")).unwrap();
        assert_eq!(
            copy_file_no_symlink_between_roots(
                &src_root,
                Path::new("leaf_link"),
                &dst_root,
                Path::new("out.txt"),
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::PermissionDenied
        );

        // read_dir_entries_no_symlink_under_root rejects intermediate symlinks and classifies entries.
        let entries = read_dir_entries_no_symlink_under_root(&dst_root, Path::new("sub")).unwrap();
        assert_eq!(
            entries,
            vec![(
                std::ffi::OsString::from("data.bin"),
                AnchoredEntryKind::File
            )]
        );
        assert_eq!(
            read_dir_entries_no_symlink_under_root(&dst_root, Path::new("esc_dir"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn nested_test_sandbox_env_prefers_aos_with_legacy_aegis_fallback() {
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
            "AOS_ALLOW_NESTED_TEST_SANDBOX",
            "AEGIS_ALLOW_NESTED_TEST_SANDBOX",
            "AOS_SANDBOX_ID",
        ];
        let _guard = EnvGuard(
            keys.iter()
                .map(|&k| (k, std::env::var_os(k)))
                .collect(),
        );
        for k in keys {
            std::env::remove_var(k);
        }

        assert!(!allow_nested_test_sandbox_env());
        let sample = "/tmp/agent_home/.tmp123/workspace/src/main.rs";
        assert_eq!(strip_nested_test_tmpdir(sample), sample);

        // Legacy AEGIS_ALLOW_NESTED_TEST_SANDBOX=1 works as fallback.
        std::env::set_var("AEGIS_ALLOW_NESTED_TEST_SANDBOX", "1");
        assert!(allow_nested_test_sandbox_env());
        assert_eq!(strip_nested_test_tmpdir(sample), "/workspace/src/main.rs");

        // Canonical AOS_ALLOW_NESTED_TEST_SANDBOX=0 overrides legacy AEGIS_=1.
        std::env::set_var("AOS_ALLOW_NESTED_TEST_SANDBOX", "0");
        assert!(!allow_nested_test_sandbox_env());
        assert_eq!(strip_nested_test_tmpdir(sample), sample);

        // Canonical AOS_ALLOW_NESTED_TEST_SANDBOX=1 overrides legacy AEGIS_=0.
        std::env::set_var("AEGIS_ALLOW_NESTED_TEST_SANDBOX", "0");
        std::env::set_var("AOS_ALLOW_NESTED_TEST_SANDBOX", "1");
        assert!(allow_nested_test_sandbox_env());
        assert_eq!(strip_nested_test_tmpdir(sample), "/workspace/src/main.rs");
    }
}
