//! Aegis OS Flight Recorder (`aos-recorder`)
//!
//! Records an immutable audit trail of all syscalls, policy evaluations,
//! snapshot IDs, IPC messages, and egress decisions per Organization and Agent.

use aos_core::{AuditEvent, FlightRecorder};
use async_trait::async_trait;
use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio::sync::RwLock;

const MAX_IN_MEMORY_EVENTS: usize = 4096;
const DEFAULT_MAX_SEGMENT_BYTES: u64 = 16 * 1024 * 1024;
const MAX_AUDIT_LINE_BYTES: usize = 4 * 1024 * 1024;

pub struct AegisFlightRecorder {
    events: Arc<RwLock<VecDeque<AuditEvent>>>,
    jsonl_log_path: Option<PathBuf>,
    max_segment_bytes: u64,
    state_mutex: Arc<tokio::sync::Mutex<()>>,
}

impl Default for AegisFlightRecorder {
    fn default() -> Self {
        Self::new(None)
    }
}

impl AegisFlightRecorder {
    pub fn new(jsonl_log_path: Option<PathBuf>) -> Self {
        let initial = jsonl_log_path
            .as_deref()
            .map(Self::load_events_from_disk)
            .unwrap_or_default();
        let max_segment_bytes = std::env::var("AOS_RECORDER_MAX_SEGMENT_BYTES")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(DEFAULT_MAX_SEGMENT_BYTES);
        Self {
            events: Arc::new(RwLock::new(initial)),
            jsonl_log_path,
            max_segment_bytes,
            state_mutex: Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    pub fn with_max_segment_bytes(mut self, max_segment_bytes: u64) -> Self {
        self.max_segment_bytes = max_segment_bytes.max(1);
        self
    }

    fn open_readonly_nofollow(path: &Path) -> std::io::Result<std::fs::File> {
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(aos_core::session::UNIX_O_NOFOLLOW);
        }
        let file = opts.open(path)?;
        if !file.metadata()?.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("refusing non-regular audit log '{}'", path.display()),
            ));
        }
        Ok(file)
    }

    fn open_rw_nofollow(path: &Path) -> std::io::Result<std::fs::File> {
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(aos_core::session::UNIX_O_NOFOLLOW);
        }
        let file = opts.open(path)?;
        if !file.metadata()?.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("refusing non-regular audit log '{}'", path.display()),
            ));
        }
        Ok(file)
    }

    fn read_bounded_audit_line<R: BufRead>(
        reader: &mut R,
        buf: &mut Vec<u8>,
    ) -> std::io::Result<usize> {
        buf.clear();
        let n = reader
            .by_ref()
            .take((MAX_AUDIT_LINE_BYTES as u64).saturating_add(1))
            .read_until(b'\n', buf)?;
        if buf.len() > MAX_AUDIT_LINE_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("audit log line exceeded {MAX_AUDIT_LINE_BYTES} byte limit"),
            ));
        }
        Ok(n)
    }

    fn segment_prefix_suffix(active_path: &Path) -> Option<(PathBuf, String, String)> {
        let parent = active_path.parent()?.to_path_buf();
        let file_name = active_path.file_name()?.to_str()?;
        let (prefix, suffix) = match active_path.extension().and_then(|e| e.to_str()) {
            Some(ext) if !ext.is_empty() => {
                let stem = active_path.file_stem()?.to_str()?;
                (format!("{stem}.seg-"), format!(".{ext}"))
            }
            _ => (format!("{file_name}.seg-"), String::new()),
        };
        Some((parent, prefix, suffix))
    }

    fn inspect_rotated_segments(active_path: &Path) -> Result<Vec<(u64, PathBuf)>, String> {
        let Some((parent, prefix, suffix)) = Self::segment_prefix_suffix(active_path) else {
            return Ok(Vec::new());
        };
        let entries = match std::fs::read_dir(&parent) {
            Ok(e) => e,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(format!("failed reading audit dir '{}': {err}", parent.display())),
        };
        let mut out = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            let Some(rest) = name_str.strip_prefix(&prefix) else {
                continue;
            };
            let Some(seq_str) = rest.strip_suffix(&suffix) else {
                continue;
            };
            if seq_str.is_empty() || !seq_str.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let Ok(seq) = seq_str.parse::<u64>() else {
                continue;
            };
            let Ok(ft) = entry.file_type() else {
                return Err(format!(
                    "failed inspecting audit segment '{}'",
                    entry.path().display()
                ));
            };
            if ft.is_symlink() || !ft.is_file() {
                return Err(format!(
                    "refusing symlink or non-regular audit segment '{}'",
                    entry.path().display()
                ));
            }
            out.push((seq, entry.path()));
        }
        out.sort_by_key(|(seq, _)| *seq);
        for (idx, (seq, _)) in out.iter().enumerate() {
            let expected = (idx as u64) + 1;
            if *seq != expected {
                return Err(format!(
                    "audit log rotated segment numbering gap: expected segment {expected}, found {seq}"
                ));
            }
        }
        Ok(out)
    }

    fn list_rotated_segments(active_path: &Path) -> Vec<(u64, PathBuf)> {
        let Some((parent, prefix, suffix)) = Self::segment_prefix_suffix(active_path) else {
            return Vec::new();
        };
        let Ok(entries) = std::fs::read_dir(&parent) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() || !ft.is_file() {
                continue;
            }
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if let Some(rest) = name_str.strip_prefix(&prefix) {
                if let Some(seq_str) = rest.strip_suffix(&suffix) {
                    if !seq_str.is_empty() && seq_str.bytes().all(|b| b.is_ascii_digit()) {
                        if let Ok(seq) = seq_str.parse::<u64>() {
                            out.push((seq, entry.path()));
                        }
                    }
                }
            }
        }
        out.sort_by_key(|(seq, _)| *seq);
        out
    }

    fn all_segments_chronological(active_path: &Path) -> Vec<PathBuf> {
        let mut segs: Vec<PathBuf> = Self::list_rotated_segments(active_path)
            .into_iter()
            .map(|(_, p)| p)
            .collect();
        if Self::open_readonly_nofollow(active_path).is_ok() {
            segs.push(active_path.to_path_buf());
        }
        segs
    }

    fn next_rotated_segment_path(active_path: &Path) -> anyhow::Result<PathBuf> {
        let (parent, prefix, suffix) = Self::segment_prefix_suffix(active_path).ok_or_else(|| {
            anyhow::anyhow!(
                "cannot derive rotated segment path for '{}'",
                active_path.display()
            )
        })?;
        let next_seq = Self::list_rotated_segments(active_path)
            .last()
            .map(|(seq, _)| seq.saturating_add(1))
            .unwrap_or(1);
        Ok(parent.join(format!("{prefix}{next_seq:06}{suffix}")))
    }

    fn load_events_from_disk(path: &Path) -> VecDeque<AuditEvent> {
        let mut ring = VecDeque::new();
        for seg in Self::all_segments_chronological(path) {
            let Ok(file) = Self::open_readonly_nofollow(&seg) else {
                continue;
            };
            let mut reader = BufReader::new(file);
            let mut buf = Vec::new();
            loop {
                match Self::read_bounded_audit_line(&mut reader, &mut buf) {
                    Ok(0) => break,
                    Ok(_) => {
                        let Ok(s) = std::str::from_utf8(&buf) else {
                            continue;
                        };
                        let trimmed = s.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        if let Ok(ev) = serde_json::from_str::<AuditEvent>(trimmed) {
                            if ring.len() >= MAX_IN_MEMORY_EVENTS {
                                ring.pop_front();
                            }
                            ring.push_back(ev);
                        }
                    }
                    Err(_) => break,
                }
            }
        }
        ring
    }

    fn query_events_from_disk(
        path: &Path,
        org_id: &str,
        agent_id: Option<&str>,
        limit: usize,
    ) -> anyhow::Result<Vec<AuditEvent>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let segments = Self::all_segments_chronological(path);
        let mut collected = Vec::with_capacity(limit.min(256));
        for seg in segments.into_iter().rev() {
            let remaining = limit.saturating_sub(collected.len());
            if remaining == 0 {
                break;
            }
            let file = match Self::open_readonly_nofollow(&seg) {
                Ok(f) => f,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err.into()),
            };
            let mut reader = BufReader::new(file);
            let mut buf = Vec::new();
            let mut seg_ring = VecDeque::with_capacity(remaining.min(256));
            loop {
                let n = Self::read_bounded_audit_line(&mut reader, &mut buf)?;
                if n == 0 {
                    break;
                }
                let Ok(s) = std::str::from_utf8(&buf) else {
                    continue;
                };
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(ev) = serde_json::from_str::<AuditEvent>(trimmed) {
                    if ev.org_id == org_id && agent_id.is_none_or(|a| ev.agent_id == a) {
                        if seg_ring.len() >= remaining {
                            seg_ring.pop_front();
                        }
                        seg_ring.push_back(ev);
                    }
                }
            }
            collected.extend(seg_ring.into_iter().rev());
        }
        Ok(collected)
    }

    fn trace_task_from_disk(
        path: &Path,
        org_id: &str,
        task_id: &str,
    ) -> anyhow::Result<Vec<AuditEvent>> {
        let mut out = Vec::new();
        let task_res = format!("task:{task_id}");
        for seg in Self::all_segments_chronological(path) {
            let file = match Self::open_readonly_nofollow(&seg) {
                Ok(f) => f,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err.into()),
            };
            let mut reader = BufReader::new(file);
            let mut buf = Vec::new();
            loop {
                if Self::read_bounded_audit_line(&mut reader, &mut buf)? == 0 {
                    break;
                }
                let Ok(s) = std::str::from_utf8(&buf) else {
                    continue;
                };
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(ev) = serde_json::from_str::<AuditEvent>(trimmed) {
                    if ev.org_id == org_id
                        && (ev.task_id.as_deref() == Some(task_id)
                            || ev.details.get("task_id").and_then(|v| v.as_str()) == Some(task_id)
                            || ev.details.get("msg_id").and_then(|v| v.as_str()) == Some(task_id)
                            || ev.details.get("correlation_id").and_then(|v| v.as_str())
                                == Some(task_id)
                            || ev.resource == task_res)
                    {
                        out.push(ev);
                    }
                }
            }
        }
        Ok(out)
    }

    fn last_hash_from_disk(path: &Path) -> anyhow::Result<Option<String>> {
        let mut file = match Self::open_readonly_nofollow(path) {
            Ok(f) => f,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err.into()),
        };
        let len = file.metadata()?.len();
        if len == 0 {
            return Ok(None);
        }
        let start = len.saturating_sub(65_536);
        file.seek(SeekFrom::Start(start))?;
        let mut tail = Vec::new();
        (&mut file).take(65_537).read_to_end(&mut tail)?;

        let slices: Vec<&[u8]> = tail.split(|&b| b == b'\n').collect();
        for (idx, slice) in slices.into_iter().enumerate().rev() {
            if slice.iter().all(|b| b.is_ascii_whitespace()) {
                continue;
            }
            if start > 0 && idx == 0 {
                // Trailing event exceeded 64 KiB and starts before `start`; fall back to streaming scan.
                break;
            }
            let s = std::str::from_utf8(slice).map_err(|e| {
                anyhow::anyhow!(
                    "audit log '{}' ends with invalid UTF-8 bytes: {}",
                    path.display(),
                    e
                )
            })?;
            let ev = serde_json::from_str::<AuditEvent>(s.trim()).map_err(|e| {
                anyhow::anyhow!(
                    "audit log '{}' ends with corrupt or truncated JSON line: {}",
                    path.display(),
                    e
                )
            })?;
            let h = ev.event_hash.ok_or_else(|| {
                anyhow::anyhow!(
                    "last audit event '{}' in '{}' is missing event_hash",
                    ev.event_id,
                    path.display()
                )
            })?;
            return Ok(Some(h));
        }

        if start > 0 {
            let file = Self::open_readonly_nofollow(path)?;
            let mut reader = BufReader::new(file);
            let mut buf = Vec::new();
            let mut last_ev: Option<AuditEvent> = None;
            let mut line_idx = 0usize;
            loop {
                if Self::read_bounded_audit_line(&mut reader, &mut buf)? == 0 {
                    break;
                }
                let s = std::str::from_utf8(&buf).map_err(|e| {
                    anyhow::anyhow!(
                        "corrupt audit log '{}' invalid UTF-8 bytes on line {}: {}",
                        path.display(),
                        line_idx + 1,
                        e
                    )
                })?;
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    let ev = serde_json::from_str::<AuditEvent>(trimmed).map_err(|e| {
                        anyhow::anyhow!(
                            "corrupt audit log '{}' malformed JSON on line {}: {}",
                            path.display(),
                            line_idx + 1,
                            e
                        )
                    })?;
                    last_ev = Some(ev);
                }
                line_idx += 1;
            }
            let Some(last) = last_ev else {
                // File (>64 KiB) contains only ASCII whitespace.
                return Ok(None);
            };
            let h = last.event_hash.clone().ok_or_else(|| {
                anyhow::anyhow!(
                    "last audit event '{}' in '{}' is missing event_hash",
                    last.event_id,
                    path.display()
                )
            })?;
            return Ok(Some(h));
        }

        // File (<=64 KiB) contains only ASCII whitespace.
        Ok(None)
    }

    /// Detects an unterminated (no trailing `\n`) crash-truncated final line in `path`, writes it
    /// to a `0o600` `.quarantine.<ts>` sibling file, and truncates `path` cleanly back to the end
    /// of the last complete `\n`-terminated entry. Newline-terminated corrupt lines are NOT
    /// quarantined so strict fail-closed integrity checks continue to reject them.
    fn quarantine_incomplete_tail_blocking(path: &Path) -> anyhow::Result<Option<PathBuf>> {
        let meta = match std::fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err.into()),
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            anyhow::bail!("refusing symlink or non-regular audit log '{}'", path.display());
        }
        let len = meta.len();
        if len == 0 {
            return Ok(None);
        }

        let mut file = Self::open_rw_nofollow(path)?;
        file.seek(SeekFrom::End(-1))?;
        let mut last_byte = [0u8; 1];
        file.read_exact(&mut last_byte)?;
        if last_byte[0] == b'\n' {
            return Ok(None);
        }

        // Find the byte offset of the last '\n' (start of the unterminated final line).
        file.seek(SeekFrom::Start(0))?;
        let mut reader = BufReader::new(&file);
        let mut offset = 0u64;
        let mut last_line_start = 0u64;
        let mut buf = Vec::new();
        loop {
            let n = Self::read_bounded_audit_line(&mut reader, &mut buf)?;
            if n == 0 {
                break;
            }
            if buf.ends_with(b"\n") {
                offset += n as u64;
                last_line_start = offset;
            } else {
                break;
            }
        }

        let is_valid_complete_json = std::str::from_utf8(&buf)
            .ok()
            .and_then(|s| serde_json::from_str::<AuditEvent>(s.trim()).ok())
            .is_some();
        if is_valid_complete_json || buf.iter().all(|b| b.is_ascii_whitespace()) {
            return Ok(None);
        }

        let quarantine_name = format!(
            "{}.quarantine.{}-{}-{}",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("audit.jsonl"),
            chrono::Utc::now().timestamp_millis(),
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        );
        let quarantine_path = path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(quarantine_name);
        let mut q_opts = std::fs::OpenOptions::new();
        q_opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            q_opts
                .mode(0o600)
                .custom_flags(aos_core::session::UNIX_O_NOFOLLOW);
        }
        let mut q_file = q_opts.open(&quarantine_path)?;
        q_file.write_all(&buf)?;
        q_file.sync_all()?;

        drop(reader);
        file.set_len(last_line_start)?;
        file.sync_all()?;
        Ok(Some(quarantine_path))
    }

    fn file_needs_leading_newline(path: &Path) -> bool {
        let Ok(mut file) = Self::open_readonly_nofollow(path) else {
            return false;
        };
        let Ok(meta) = file.metadata() else {
            return false;
        };
        if meta.len() == 0 {
            return false;
        }
        if file.seek(SeekFrom::End(-1)).is_err() {
            return false;
        }
        let mut last = [0u8; 1];
        match file.read_exact(&mut last) {
            Ok(()) => last[0] != b'\n',
            Err(_) => false,
        }
    }

    fn prepare_active_segment_for_append(
        path: &Path,
        max_segment_bytes: u64,
    ) -> anyhow::Result<(Option<String>, bool)> {
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() || !meta.is_file() {
                anyhow::bail!("refusing symlink or non-regular audit log '{}'", path.display());
            }
        }
        let _ = Self::quarantine_incomplete_tail_blocking(path)?;

        let active_len = match std::fs::symlink_metadata(path) {
            Ok(m) => {
                if m.file_type().is_symlink() || !m.is_file() {
                    anyhow::bail!("refusing symlink or non-regular audit log '{}'", path.display());
                }
                m.len()
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => 0,
            Err(err) => return Err(err.into()),
        };

        if active_len > 0 {
            if let Some(last_hash) = Self::last_hash_from_disk(path)? {
                if active_len >= max_segment_bytes {
                    let rotated_path = Self::next_rotated_segment_path(path)?;
                    std::fs::rename(path, &rotated_path)?;
                    return Ok((Some(last_hash), false));
                }
                let needs_nl = Self::file_needs_leading_newline(path);
                return Ok((Some(last_hash), needs_nl));
            }
            // Active file is whitespace-only: truncate cleanly and chain from latest rotated segment.
            let file = Self::open_rw_nofollow(path)?;
            file.set_len(0)?;
            file.sync_all()?;
        }

        // Active segment does not exist or is empty: chain from the latest rotated segment if present.
        if let Some((_, latest_rotated)) = Self::list_rotated_segments(path).into_iter().last() {
            let last_hash = Self::last_hash_from_disk(&latest_rotated)?;
            return Ok((last_hash, false));
        }

        Ok((None, false))
    }

    fn verify_chain_from_segments_blocking(
        segments: Vec<PathBuf>,
        org_id: Option<&str>,
    ) -> anyhow::Result<serde_json::Value> {
        let mut expected_prev = AuditEvent::GENESIS_HASH.to_string();
        let mut verified = true;
        let mut tampered_event_id: Option<String> = None;
        let mut tampered_index: Option<usize> = None;
        let mut total_events = 0usize;
        let mut chained_events = 0usize;
        let mut org_events = 0usize;

        for seg in segments {
            let file = match Self::open_readonly_nofollow(&seg) {
                Ok(f) => f,
                Err(err) => {
                    return Ok(serde_json::json!({
                        "verified": false,
                        "total_events": total_events,
                        "chained_events": 0,
                        "org_events": 0,
                        "head_hash": AuditEvent::GENESIS_HASH,
                        "tampered_event_id": serde_json::Value::Null,
                        "tampered_index": total_events,
                        "error": format!("failed to read audit log '{}': {}", seg.display(), err),
                    }));
                }
            };
            let mut reader = BufReader::new(file);
            let mut buf = Vec::new();
            let mut line_num = 0usize;
            loop {
                let n = match Self::read_bounded_audit_line(&mut reader, &mut buf) {
                    Ok(n) => n,
                    Err(err) => {
                        return Ok(serde_json::json!({
                            "verified": false,
                            "total_events": total_events,
                            "chained_events": 0,
                            "org_events": 0,
                            "head_hash": AuditEvent::GENESIS_HASH,
                            "tampered_event_id": serde_json::Value::Null,
                            "tampered_index": total_events,
                            "error": format!("failed to read audit log '{}': {}", seg.display(), err),
                        }));
                    }
                };
                if n == 0 {
                    break;
                }
                line_num += 1;
                let s = match std::str::from_utf8(&buf) {
                    Ok(s) => s.trim(),
                    Err(e) => {
                        return Ok(serde_json::json!({
                            "verified": false,
                            "total_events": total_events,
                            "chained_events": 0,
                            "org_events": 0,
                            "head_hash": AuditEvent::GENESIS_HASH,
                            "tampered_event_id": serde_json::Value::Null,
                            "tampered_index": total_events,
                            "error": format!("invalid UTF-8 bytes on line {}: {}", line_num, e),
                        }));
                    }
                };
                if s.is_empty() {
                    continue;
                }
                let ev = match serde_json::from_str::<AuditEvent>(s) {
                    Ok(ev) => ev,
                    Err(e) => {
                        return Ok(serde_json::json!({
                            "verified": false,
                            "total_events": total_events,
                            "chained_events": 0,
                            "org_events": 0,
                            "head_hash": AuditEvent::GENESIS_HASH,
                            "tampered_event_id": serde_json::Value::Null,
                            "tampered_index": total_events,
                            "error": format!("malformed audit JSON on line {}: {}", line_num, e),
                        }));
                    }
                };

                let idx = total_events;
                total_events += 1;
                if org_id.is_none_or(|o| ev.org_id == o) {
                    org_events += 1;
                }
                if verified {
                    let (Some(ref prev), Some(ref hash)) = (&ev.prev_hash, &ev.event_hash) else {
                        verified = false;
                        tampered_event_id = Some(ev.event_id.clone());
                        tampered_index = Some(idx);
                        continue;
                    };
                    chained_events += 1;
                    let computed = ev.compute_hash(&expected_prev);
                    if prev != &expected_prev || hash != &computed {
                        verified = false;
                        tampered_event_id = Some(ev.event_id.clone());
                        tampered_index = Some(idx);
                        continue;
                    }
                    expected_prev = hash.clone();
                }
            }
        }

        Ok(serde_json::json!({
            "verified": verified,
            "total_events": total_events,
            "chained_events": chained_events,
            "org_events": org_events,
            "head_hash": expected_prev,
            "tampered_event_id": tampered_event_id,
            "tampered_index": tampered_index,
        }))
    }

    /// Explicitly quarantines any incomplete (non-newline-terminated, truncated) final JSONL line
    /// on the active audit segment without corrupting valid prior entries.
    pub async fn quarantine_truncated_tail(&self) -> anyhow::Result<Option<PathBuf>> {
        let _guard = self.state_mutex.lock().await;
        let Some(ref path) = self.jsonl_log_path else {
            return Ok(None);
        };
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let _file_lock = aos_core::session::acquire_file_lock(path).await?;
        let p = path.clone();
        tokio::task::spawn_blocking(move || Self::quarantine_incomplete_tail_blocking(&p)).await?
    }

    fn extract_task_id(event: &AuditEvent) -> Option<String> {
        if let Some(ref tid) = event.task_id {
            if !tid.is_empty() {
                return Some(tid.clone());
            }
        }
        for key in ["task_id", "correlation_id"] {
            if let Some(tid) = event.details.get(key).and_then(|v| v.as_str()) {
                if !tid.is_empty() {
                    return Some(tid.to_string());
                }
            }
        }
        if let Some(rest) = event.resource.strip_prefix("task:") {
            if !rest.is_empty() {
                return Some(rest.to_string());
            }
        }
        None
    }

    /// Verifies the tamper-evident SHA-256 hash chain across all recorded audit events.
    pub async fn verify_chain(&self, org_id: Option<&str>) -> anyhow::Result<serde_json::Value> {
        let _guard = self.state_mutex.lock().await;
        let _file_lock = if let Some(ref path) = self.jsonl_log_path {
            if let Some(parent) = path.parent() {
                tokio::fs::create_dir_all(parent).await?;
            }
            Some(aos_core::session::acquire_file_lock(path).await?)
        } else {
            None
        };

        if let Some(ref path) = self.jsonl_log_path {
            match std::fs::symlink_metadata(path) {
                Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
                    return Ok(serde_json::json!({
                        "verified": false,
                        "total_events": 0,
                        "chained_events": 0,
                        "org_events": 0,
                        "head_hash": AuditEvent::GENESIS_HASH,
                        "tampered_event_id": serde_json::Value::Null,
                        "tampered_index": 0,
                        "error": format!("refusing symlink or non-regular audit log '{}'", path.display()),
                    }));
                }
                Err(err) if err.kind() != std::io::ErrorKind::NotFound => {
                    return Ok(serde_json::json!({
                        "verified": false,
                        "total_events": 0,
                        "chained_events": 0,
                        "org_events": 0,
                        "head_hash": AuditEvent::GENESIS_HASH,
                        "tampered_event_id": serde_json::Value::Null,
                        "tampered_index": 0,
                        "error": format!("failed inspecting audit log '{}': {}", path.display(), err),
                    }));
                }
                _ => {}
            }
            if let Err(err) = Self::inspect_rotated_segments(path) {
                return Ok(serde_json::json!({
                    "verified": false,
                    "total_events": 0,
                    "chained_events": 0,
                    "org_events": 0,
                    "head_hash": AuditEvent::GENESIS_HASH,
                    "tampered_event_id": serde_json::Value::Null,
                    "tampered_index": 0,
                    "error": err,
                }));
            }
            let segments = Self::all_segments_chronological(path);
            if !segments.is_empty() {
                let org_owned = org_id.map(str::to_string);
                return tokio::task::spawn_blocking(move || {
                    Self::verify_chain_from_segments_blocking(segments, org_owned.as_deref())
                })
                .await?;
            }
        }

        let events = self.events.read().await;
        let mut expected_prev = AuditEvent::GENESIS_HASH.to_string();
        let mut verified = true;
        let mut tampered_event_id: Option<String> = None;
        let mut tampered_index: Option<usize> = None;
        let mut chained_events = 0usize;
        let mut org_events = 0usize;

        for (idx, ev) in events.iter().enumerate() {
            if org_id.is_none_or(|o| ev.org_id == o) {
                org_events += 1;
            }
            let (Some(ref prev), Some(ref hash)) = (&ev.prev_hash, &ev.event_hash) else {
                verified = false;
                tampered_event_id = Some(ev.event_id.clone());
                tampered_index = Some(idx);
                break;
            };
            chained_events += 1;
            let computed = ev.compute_hash(&expected_prev);
            if prev != &expected_prev || hash != &computed {
                verified = false;
                tampered_event_id = Some(ev.event_id.clone());
                tampered_index = Some(idx);
                break;
            }
            expected_prev = hash.clone();
        }

        Ok(serde_json::json!({
            "verified": verified,
            "total_events": events.len(),
            "chained_events": chained_events,
            "org_events": org_events,
            "head_hash": expected_prev,
            "tampered_event_id": tampered_event_id,
            "tampered_index": tampered_index,
        }))
    }

    /// Returns all audit events in chronological order correlated with `task_id` inside `org_id`.
    pub async fn trace_task(&self, org_id: &str, task_id: &str) -> anyhow::Result<Vec<AuditEvent>> {
        let _guard = self.state_mutex.lock().await;
        let _file_lock = if let Some(ref path) = self.jsonl_log_path {
            if let Some(parent) = path.parent() {
                tokio::fs::create_dir_all(parent).await?;
            }
            Some(aos_core::session::acquire_file_lock(path).await?)
        } else {
            None
        };
        if let Some(ref path) = self.jsonl_log_path {
            if !Self::all_segments_chronological(path).is_empty() {
                let p = path.clone();
                let org_owned = org_id.to_string();
                let task_owned = task_id.to_string();
                return tokio::task::spawn_blocking(move || {
                    Self::trace_task_from_disk(&p, &org_owned, &task_owned)
                })
                .await?;
            }
        }
        let events = self.events.read().await;
        Ok(events
            .iter()
            .filter(|ev| {
                ev.org_id == org_id
                    && (ev.task_id.as_deref() == Some(task_id)
                        || ev.details.get("task_id").and_then(|v| v.as_str()) == Some(task_id)
                        || ev.details.get("msg_id").and_then(|v| v.as_str()) == Some(task_id)
                        || ev.details.get("correlation_id").and_then(|v| v.as_str()) == Some(task_id)
                        || ev.resource == format!("task:{task_id}"))
            })
            .cloned()
            .collect())
    }
}

#[async_trait]
impl FlightRecorder for AegisFlightRecorder {
    async fn record(&self, mut event: AuditEvent) -> anyhow::Result<()> {
        let _guard = self.state_mutex.lock().await;
        if event.task_id.is_none() {
            event.task_id = Self::extract_task_id(&event);
        }

        if let Some(ref path) = self.jsonl_log_path {
            if let Some(parent) = path.parent() {
                tokio::fs::create_dir_all(parent).await?;
            }
            let _file_lock = aos_core::session::acquire_file_lock(path).await?;
            let path_for_blocking = path.clone();
            let max_bytes = self.max_segment_bytes;
            let (last_hash, needs_leading_newline) = tokio::task::spawn_blocking(move || {
                Self::prepare_active_segment_for_append(&path_for_blocking, max_bytes)
            })
            .await??;
            let prev_hash =
                last_hash.unwrap_or_else(|| AuditEvent::GENESIS_HASH.to_string());
            let event_hash = event.compute_hash(&prev_hash);
            event.prev_hash = Some(prev_hash);
            event.event_hash = Some(event_hash);
            if let Ok(meta) = tokio::fs::symlink_metadata(path).await {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    anyhow::bail!("refusing symlink or non-regular audit log '{}'", path.display());
                }
            }
            let mut opts = tokio::fs::OpenOptions::new();
            opts.create(true).append(true);
            #[cfg(unix)]
            opts.mode(0o600)
                .custom_flags(aos_core::session::UNIX_O_NOFOLLOW);
            let mut file = opts.open(path).await?;
            let json_line = serde_json::to_string(&event)?;
            let line = if needs_leading_newline {
                format!("\n{json_line}\n")
            } else {
                format!("{json_line}\n")
            };
            file.write_all(line.as_bytes()).await?;
            file.flush().await?;
            file.sync_data().await?;
        } else {
            let prev_hash = self
                .events
                .read()
                .await
                .iter()
                .rev()
                .find_map(|e| e.event_hash.clone())
                .unwrap_or_else(|| AuditEvent::GENESIS_HASH.to_string());
            let event_hash = event.compute_hash(&prev_hash);
            event.prev_hash = Some(prev_hash);
            event.event_hash = Some(event_hash);
        }

        let mut guard = self.events.write().await;
        if guard.len() >= MAX_IN_MEMORY_EVENTS {
            guard.pop_front();
        }
        guard.push_back(event);
        Ok(())
    }

    async fn query_events(
        &self,
        org_id: &str,
        agent_id: Option<&str>,
        limit: usize,
    ) -> anyhow::Result<Vec<AuditEvent>> {
        let _guard = self.state_mutex.lock().await;
        let _file_lock = if let Some(ref path) = self.jsonl_log_path {
            if let Some(parent) = path.parent() {
                tokio::fs::create_dir_all(parent).await?;
            }
            Some(aos_core::session::acquire_file_lock(path).await?)
        } else {
            None
        };
        if let Some(ref path) = self.jsonl_log_path {
            if !Self::all_segments_chronological(path).is_empty() {
                let p = path.clone();
                let org_owned = org_id.to_string();
                let agent_owned = agent_id.map(str::to_string);
                return tokio::task::spawn_blocking(move || {
                    Self::query_events_from_disk(
                        &p,
                        &org_owned,
                        agent_owned.as_deref(),
                        limit,
                    )
                })
                .await?;
            }
        }
        let events = self.events.read().await;
        let filtered: Vec<AuditEvent> = events
            .iter()
            .rev()
            .filter(|e| {
                e.org_id == org_id && agent_id.is_none_or(|a| e.agent_id == a)
            })
            .take(limit)
            .cloned()
            .collect();
        Ok(filtered)
    }

    async fn verify_chain(&self, org_id: Option<&str>) -> anyhow::Result<serde_json::Value> {
        AegisFlightRecorder::verify_chain(self, org_id).await
    }

    async fn trace_task(&self, org_id: &str, task_id: &str) -> anyhow::Result<Vec<AuditEvent>> {
        AegisFlightRecorder::trace_task(self, org_id, task_id).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn hash_chain_verifies_and_detects_tampering() {
        let dir = std::env::temp_dir().join(format!("aos-recorder-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("audit.jsonl");
        let rec = AegisFlightRecorder::new(Some(log_path.clone()));

        rec.record(AuditEvent {
            event_id: "ev-1".to_string(),
            timestamp_ms: 1000,
            org_id: "acme".to_string(),
            agent_id: "agy-lead".to_string(),
            action: "ipc_request".to_string(),
            resource: "task:t-100".to_string(),
            policy_decision: "allow".to_string(),
            snapshot_id: None,
            details: json!({"task_id": "t-100"}),
            task_id: None,
            prev_hash: None,
            event_hash: None,
        })
        .await
        .unwrap();

        rec.record(AuditEvent {
            event_id: "ev-2".to_string(),
            timestamp_ms: 2000,
            org_id: "acme".to_string(),
            agent_id: "claude-worker".to_string(),
            action: "coord_claim".to_string(),
            resource: "src/lib.rs".to_string(),
            policy_decision: "allow".to_string(),
            snapshot_id: None,
            details: json!({"task_id": "t-100", "paths": ["src/lib.rs"]}),
            task_id: None,
            prev_hash: None,
            event_hash: None,
        })
        .await
        .unwrap();

        let report = rec.verify_chain(Some("acme")).await.unwrap();
        assert_eq!(report["verified"], true);
        assert_eq!(report["chained_events"], 2);

        let trace = rec.trace_task("acme", "t-100").await.unwrap();
        assert_eq!(trace.len(), 2);
        assert_eq!(trace[0].event_id, "ev-1");
        assert_eq!(trace[1].event_id, "ev-2");
        assert_eq!(trace[1].prev_hash, trace[0].event_hash);

        // Tamper with the first line on disk
        let raw = std::fs::read_to_string(&log_path).unwrap();
        let tampered = raw.replacen("\"policy_decision\":\"allow\"", "\"policy_decision\":\"tampered\"", 1);
        std::fs::write(&log_path, tampered).unwrap();

        let bad_report = rec.verify_chain(Some("acme")).await.unwrap();
        assert_eq!(bad_report["verified"], false);
        assert_eq!(bad_report["tampered_event_id"], "ev-1");
    }

    #[tokio::test]
    async fn prefix_truncation_and_corrupt_json_fail_verification() {
        let dir = std::env::temp_dir().join(format!("aos-rec-sec-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("audit.jsonl");
        let rec = AegisFlightRecorder::new(Some(log_path.clone()));

        for idx in 1..=2 {
            rec.record(AuditEvent {
                event_id: format!("ev-{idx}"),
                timestamp_ms: idx * 1000,
                org_id: "acme".to_string(),
                agent_id: "agy-lead".to_string(),
                action: "fs_write".to_string(),
                resource: "main.rs".to_string(),
                policy_decision: "allow".to_string(),
                snapshot_id: None,
                details: json!({}),
                task_id: None,
                prev_hash: None,
                event_hash: None,
            })
            .await
            .unwrap();
        }
        assert_eq!(rec.verify_chain(None).await.unwrap()["verified"], true);

        // 1. Truncating the first event breaks anchoring to GENESIS_HASH and must fail.
        let full = std::fs::read_to_string(&log_path).unwrap();
        let second_only = full.lines().nth(1).unwrap().to_string() + "\n";
        std::fs::write(&log_path, &second_only).unwrap();
        assert_eq!(rec.verify_chain(None).await.unwrap()["verified"], false);

        // 2. Appending malformed JSON / non-UTF8 bytes must fail strict verification.
        std::fs::write(&log_path, format!("{full}{{corrupt-line\n")).unwrap();
        assert_eq!(rec.verify_chain(None).await.unwrap()["verified"], false);
    }

    #[tokio::test]
    async fn phase3_record_handles_missing_trailing_newline_without_full_read() {
        let dir = std::env::temp_dir().join(format!("aos-rec-phase3-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("audit.jsonl");

        let mut ev1 = AuditEvent {
            event_id: "ev-1".to_string(),
            timestamp_ms: 1000,
            org_id: "acme".to_string(),
            agent_id: "agy-lead".to_string(),
            action: "fs_write".to_string(),
            resource: "a.rs".to_string(),
            policy_decision: "allow".to_string(),
            snapshot_id: None,
            details: json!({}),
            task_id: None,
            prev_hash: Some(AuditEvent::GENESIS_HASH.to_string()),
            event_hash: None,
        };
        ev1.event_hash = Some(ev1.compute_hash(AuditEvent::GENESIS_HASH));
        let line1 = serde_json::to_string(&ev1).unwrap();
        assert!(!line1.ends_with('\n'));
        std::fs::write(&log_path, &line1).unwrap();

        let rec = AegisFlightRecorder::new(Some(log_path.clone()));
        rec.record(AuditEvent {
            event_id: "ev-2".to_string(),
            timestamp_ms: 2000,
            org_id: "acme".to_string(),
            agent_id: "agy-lead".to_string(),
            action: "fs_write".to_string(),
            resource: "b.rs".to_string(),
            policy_decision: "allow".to_string(),
            snapshot_id: None,
            details: json!({}),
            task_id: None,
            prev_hash: None,
            event_hash: None,
        })
        .await
        .unwrap();

        let raw = std::fs::read_to_string(&log_path).unwrap();
        assert!(raw.ends_with('\n'));
        let lines: Vec<&str> = raw.split('\n').filter(|l| !l.is_empty()).collect();
        assert_eq!(lines.len(), 2, "expected 2 JSONL lines, got: {raw:?}");
        for line in &lines {
            serde_json::from_str::<AuditEvent>(line).expect("each line must be valid JSON");
        }

        let report = rec.verify_chain(None).await.unwrap();
        assert_eq!(report["verified"], true, "report: {report}");
        assert_eq!(report["chained_events"], 2);
    }

    #[tokio::test]
    async fn record_fails_closed_on_corrupt_tail_and_sets_0600_mode() {
        let dir = std::env::temp_dir().join(format!("aos-rec-hardening-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("audit.jsonl");
        let rec = AegisFlightRecorder::new(Some(log_path.clone()));

        let ev = |id: &str| AuditEvent {
            event_id: id.to_string(),
            timestamp_ms: 1000,
            org_id: "acme".to_string(),
            agent_id: "agy-lead".to_string(),
            action: "fs_write".to_string(),
            resource: "a.rs".to_string(),
            policy_decision: "allow".to_string(),
            snapshot_id: None,
            details: json!({}),
            task_id: None,
            prev_hash: None,
            event_hash: None,
        };
        rec.record(ev("ev-1")).await.unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&log_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // 1. Corrupt/truncated trailing JSON line must fail closed instead of skipping backwards.
        let mut raw = std::fs::read(&log_path).unwrap();
        raw.extend_from_slice(b"{\"event_id\":\"truncated\"\n");
        std::fs::write(&log_path, &raw).unwrap();
        assert!(rec.record(ev("ev-2")).await.is_err());

        // 2. Non-UTF-8 trailing bytes must fail closed.
        let mut bad_utf8 = std::fs::read(&log_path).unwrap();
        bad_utf8.pop(); // remove \n
        bad_utf8.extend_from_slice(&[0xff, 0xfe, b'\n']);
        std::fs::write(&log_path, &bad_utf8).unwrap();
        assert!(rec.record(ev("ev-3")).await.is_err());

        // 3. Trailing event with event_hash: None must fail closed.
        let no_hash_line = serde_json::to_string(&ev("ev-nohash")).unwrap();
        std::fs::write(&log_path, format!("{no_hash_line}\n")).unwrap();
        assert!(rec.record(ev("ev-4")).await.is_err());
    }

    #[tokio::test]
    async fn query_events_filters_while_streaming_without_cross_org_eviction() {
        let dir = std::env::temp_dir().join(format!("aos-rec-stream-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("audit.jsonl");

        // Write 1 event for org-alpha followed by 4200 events for org-beta (> MAX_IN_MEMORY_EVENTS).
        let mut raw = String::new();
        let mut prev = AuditEvent::GENESIS_HASH.to_string();
        let mut ev_a = AuditEvent {
            event_id: "ev-alpha-1".to_string(),
            timestamp_ms: 1000,
            org_id: "org-alpha".to_string(),
            agent_id: "agent-a".to_string(),
            action: "fs_read".to_string(),
            resource: "a.rs".to_string(),
            policy_decision: "allow".to_string(),
            snapshot_id: None,
            details: json!({}),
            task_id: None,
            prev_hash: Some(prev.clone()),
            event_hash: None,
        };
        let h_a = ev_a.compute_hash(&prev);
        ev_a.event_hash = Some(h_a.clone());
        prev = h_a;
        raw.push_str(&serde_json::to_string(&ev_a).unwrap());
        raw.push('\n');

        for i in 0..4200 {
            let mut ev_b = AuditEvent {
                event_id: format!("ev-beta-{i}"),
                timestamp_ms: 2000 + i as i64,
                org_id: "org-beta".to_string(),
                agent_id: "agent-b".to_string(),
                action: "fs_read".to_string(),
                resource: "b.rs".to_string(),
                policy_decision: "allow".to_string(),
                snapshot_id: None,
                details: json!({}),
                task_id: None,
                prev_hash: Some(prev.clone()),
                event_hash: None,
            };
            let h_b = ev_b.compute_hash(&prev);
            ev_b.event_hash = Some(h_b.clone());
            prev = h_b;
            raw.push_str(&serde_json::to_string(&ev_b).unwrap());
            raw.push('\n');
        }
        std::fs::write(&log_path, raw).unwrap();

        let rec = AegisFlightRecorder::new(Some(log_path));
        let alpha_events = rec.query_events("org-alpha", None, 10).await.unwrap();
        assert_eq!(alpha_events.len(), 1);
        assert_eq!(alpha_events[0].event_id, "ev-alpha-1");
        let report = rec.verify_chain(Some("org-alpha")).await.unwrap();
        assert_eq!(report["verified"], true);
        assert_eq!(report["total_events"], 4201);
        assert_eq!(report["org_events"], 1);
    }

    #[tokio::test]
    async fn size_based_segment_rotation_and_crash_truncated_tail_quarantine() {
        let dir = std::env::temp_dir().join(format!("aos-rec-rot-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("audit.jsonl");
        let rec = AegisFlightRecorder::new(Some(log_path.clone())).with_max_segment_bytes(450);

        for i in 1..=6 {
            rec.record(AuditEvent {
                event_id: format!("ev-{i}"),
                timestamp_ms: i * 1000,
                org_id: "acme".to_string(),
                agent_id: "agy-lead".to_string(),
                action: "fs_write".to_string(),
                resource: "task:t-rot".to_string(),
                policy_decision: "allow".to_string(),
                snapshot_id: None,
                details: json!({ "idx": i }),
                task_id: Some("t-rot".to_string()),
                prev_hash: None,
                event_hash: None,
            })
            .await
            .unwrap();
        }

        let rotated = AegisFlightRecorder::list_rotated_segments(&log_path);
        assert!(
            !rotated.is_empty(),
            "expected at least one rotated audit segment"
        );
        let report = rec.verify_chain(None).await.unwrap();
        assert_eq!(report["verified"], true, "report: {report}");
        assert_eq!(report["chained_events"], 6);

        let queried = rec.query_events("acme", None, 4).await.unwrap();
        assert_eq!(
            queried.iter().map(|e| e.event_id.as_str()).collect::<Vec<_>>(),
            vec!["ev-6", "ev-5", "ev-4", "ev-3"]
        );
        let traced = rec.trace_task("acme", "t-rot").await.unwrap();
        assert_eq!(traced.len(), 6);

        // Simulate crash mid-write leaving an unterminated partial final JSONL line (no trailing '\n').
        let mut active_bytes = std::fs::read(&log_path).unwrap();
        active_bytes.extend_from_slice(b"{\"event_id\":\"ev-crash-partial\",\"timesta");
        std::fs::write(&log_path, active_bytes).unwrap();

        // Next record quarantines the partial tail safely and preserves the valid prior chain.
        rec.record(AuditEvent {
            event_id: "ev-7".to_string(),
            timestamp_ms: 7000,
            org_id: "acme".to_string(),
            agent_id: "agy-lead".to_string(),
            action: "fs_write".to_string(),
            resource: "after_recovery.rs".to_string(),
            policy_decision: "allow".to_string(),
            snapshot_id: None,
            details: json!({}),
            task_id: None,
            prev_hash: None,
            event_hash: None,
        })
        .await
        .unwrap();

        let quarantine_files: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".quarantine."))
            .collect();
        assert_eq!(quarantine_files.len(), 1);
        let q_contents = std::fs::read(quarantine_files[0].path()).unwrap();
        assert_eq!(q_contents, b"{\"event_id\":\"ev-crash-partial\",\"timesta");

        let report_after = rec.verify_chain(None).await.unwrap();
        assert_eq!(report_after["verified"], true, "report_after: {report_after}");
        assert_eq!(report_after["chained_events"], 7);
    }

    #[tokio::test]
    async fn symlink_active_log_segment_gaps_whitespace_recovery_uuid_quarantine_and_bounded_lines() {
        let dir = std::env::temp_dir().join(format!("aos-rec-p1-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let make_ev = |id: &str| AuditEvent {
            event_id: id.to_string(),
            timestamp_ms: 1000,
            org_id: "acme".to_string(),
            agent_id: "agy-lead".to_string(),
            action: "fs_write".to_string(),
            resource: "a.rs".to_string(),
            policy_decision: "allow".to_string(),
            snapshot_id: None,
            details: json!({}),
            task_id: None,
            prev_hash: None,
            event_hash: None,
        };

        // 1. Whitespace-only active audit file recovers safely without breaking chain or verification.
        let ws_log = dir.join("ws.jsonl");
        std::fs::write(&ws_log, "   \n\t  \n   ").unwrap();
        let rec_ws = AegisFlightRecorder::new(Some(ws_log.clone()));
        assert_eq!(rec_ws.verify_chain(None).await.unwrap()["verified"], true);
        rec_ws.record(make_ev("ev-ws-1")).await.unwrap();
        let ws_rep = rec_ws.verify_chain(None).await.unwrap();
        assert_eq!(ws_rep["verified"], true, "ws_rep: {ws_rep}");
        assert_eq!(ws_rep["chained_events"], 1);

        // Whitespace-only active file after rotated segments chains from the latest rotated segment.
        let rot_ws_log = dir.join("rot_ws.jsonl");
        let rec_rot = AegisFlightRecorder::new(Some(rot_ws_log.clone())).with_max_segment_bytes(10);
        rec_rot.record(make_ev("ev-r1")).await.unwrap();
        rec_rot.record(make_ev("ev-r2")).await.unwrap();
        rec_rot.record(make_ev("ev-r3")).await.unwrap();
        // `ev-r1` and `ev-r2` are now in rotated segments 1 and 2; `ev-r3` was in active `rot_ws.jsonl`.
        std::fs::write(&rot_ws_log, "   \n  ").unwrap();
        assert_eq!(rec_rot.verify_chain(None).await.unwrap()["verified"], true);
        rec_rot.record(make_ev("ev-r4")).await.unwrap();
        let rot_rep = rec_rot.verify_chain(None).await.unwrap();
        assert_eq!(rot_rep["verified"], true, "rot_rep: {rot_rep}");
        assert_eq!(rot_rep["chained_events"], 3);

        // 2. Active symlink fails verification and is excluded by all_segments_chronological.
        #[cfg(unix)]
        {
            let target = dir.join("real_target.jsonl");
            std::fs::write(&target, "").unwrap();
            let sym_log = dir.join("sym.jsonl");
            std::os::unix::fs::symlink(&target, &sym_log).unwrap();
            assert!(AegisFlightRecorder::all_segments_chronological(&sym_log).is_empty());
            let rec_sym = AegisFlightRecorder::new(Some(sym_log));
            let sym_rep = rec_sym.verify_chain(None).await.unwrap();
            assert_eq!(sym_rep["verified"], false, "sym_rep: {sym_rep}");
        }

        // 3. Segment numbering gap returns verified: false.
        let gap_log = dir.join("gap.jsonl");
        let rec_gap = AegisFlightRecorder::new(Some(gap_log.clone())).with_max_segment_bytes(10);
        rec_gap.record(make_ev("ev-g1")).await.unwrap();
        rec_gap.record(make_ev("ev-g2")).await.unwrap();
        rec_gap.record(make_ev("ev-g3")).await.unwrap();
        let seg1 = dir.join("gap.seg-000001.jsonl");
        assert!(seg1.exists());
        std::fs::remove_file(&seg1).unwrap();
        let gap_rep = rec_gap.verify_chain(None).await.unwrap();
        assert_eq!(gap_rep["verified"], false, "gap_rep: {gap_rep}");

        // 4. Repeated quarantines get unique UUID suffixes and don't clobber each other.
        let q_log = dir.join("quar.jsonl");
        let rec_q = AegisFlightRecorder::new(Some(q_log.clone()));
        rec_q.record(make_ev("ev-q1")).await.unwrap();
        for n in 1..=2 {
            let mut raw = std::fs::read(&q_log).unwrap();
            raw.extend_from_slice(format!("{{\"partial\":{n}").as_bytes());
            std::fs::write(&q_log, raw).unwrap();
            rec_q.quarantine_truncated_tail().await.unwrap().unwrap();
        }
        let q_count = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("quar.jsonl.quarantine."))
            .count();
        assert_eq!(q_count, 2);

        // 5. Oversized malformed line is bounded and fails closed without OOM.
        let big_log = dir.join("big.jsonl");
        let mut big_bytes = vec![b'a'; MAX_AUDIT_LINE_BYTES + 128];
        big_bytes.push(b'\n');
        std::fs::write(&big_log, big_bytes).unwrap();
        let rec_big = AegisFlightRecorder::new(Some(big_log));
        let big_rep = rec_big.verify_chain(None).await.unwrap();
        assert_eq!(big_rep["verified"], false, "big_rep: {big_rep}");
    }
}
