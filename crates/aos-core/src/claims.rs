//! Advisory-but-enforced file claims for multi-agent coordination.
//!
//! Stored in the Organization KV store under `coordination/claims` as
//! `{ "<glob>": { "owner": "agy-3f2a9c", "expires_at_ms": 1792530000000, "note": "..." } }`.
//! Enforced by the PreToolUse hook (native and MCP writes) and by `workspace_commit`.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const CLAIMS_NAMESPACE: &str = "coordination";
pub const CLAIMS_KEY: &str = "claims";
/// Default claim lifetime when the caller does not specify one.
pub const DEFAULT_CLAIM_TTL_SECS: i64 = 2 * 60 * 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ClaimMode {
    Read,
    #[default]
    Write,
}

impl ClaimMode {
    pub fn from_name(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "read" => Some(Self::Read),
            "write" => Some(Self::Write),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claim {
    pub owner: String,
    pub expires_at_ms: i64,
    #[serde(default)]
    pub note: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    /// Read claims may coexist with other read claims; write claims are exclusive.
    #[serde(default)]
    pub mode: ClaimMode,
}

pub type ClaimTable = BTreeMap<String, Claim>;

const CLAIM_KEY_SEP: char = '\u{1f}';
pub const MAX_CLAIM_GLOB_CHARS: usize = 512;
pub const MAX_CLAIM_GLOB_SEGMENTS: usize = 64;
const MAX_MATCH_PATH_CHARS: usize = 4096;
const MAX_MATCH_PATH_SEGMENTS: usize = 256;

fn normalize_claim_segments(input: &str, is_pattern: bool) -> Option<Vec<String>> {
    if input.contains(CLAIM_KEY_SEP) || input.contains('\0') {
        return None;
    }
    let max_chars = if is_pattern {
        MAX_CLAIM_GLOB_CHARS
    } else {
        MAX_MATCH_PATH_CHARS
    };
    let max_segs = if is_pattern {
        MAX_CLAIM_GLOB_SEGMENTS
    } else {
        MAX_MATCH_PATH_SEGMENTS
    };
    if input.chars().count() > max_chars {
        return None;
    }
    let norm = input.replace('\\', "/");
    let has_trailing_slash = is_pattern && norm.ends_with('/');
    let mut segs = Vec::new();
    for seg in norm.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return None;
        }
        segs.push(seg.to_string());
        if segs.len() > max_segs {
            return None;
        }
    }
    if has_trailing_slash && !segs.is_empty() && segs.last().map(String::as_str) != Some("**") {
        if segs.len() >= max_segs {
            return None;
        }
        segs.push("**".to_string());
    }
    Some(segs)
}

fn sanitize_claim_glob_for_key(glob: &str) -> String {
    if glob.contains(CLAIM_KEY_SEP)
        || glob.contains('\0')
        || glob.chars().count() > MAX_CLAIM_GLOB_CHARS
    {
        return String::new();
    }
    let norm = glob.replace('\\', "/");
    let has_trailing_slash = norm.ends_with('/');
    let mut segs = Vec::new();
    for seg in norm.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return String::new();
        }
        segs.push(seg);
        if segs.len() > MAX_CLAIM_GLOB_SEGMENTS {
            return String::new();
        }
    }
    if segs.is_empty() {
        return String::new();
    }
    if has_trailing_slash
        && segs.last().copied() != Some("**")
        && segs.len() >= MAX_CLAIM_GLOB_SEGMENTS
    {
        return String::new();
    }
    let mut out = segs.join("/");
    if has_trailing_slash {
        out.push('/');
    }
    out
}

/// Read claims need to coexist with other read claims on the same glob. The KV table is keyed by
/// a single string, so read claims get an owner suffix; `claim_glob` strips it for matching.
pub fn claim_key(glob: &str, owner: &str, mode: ClaimMode) -> String {
    let clean_glob = sanitize_claim_glob_for_key(glob);
    let clean_owner: String = owner
        .chars()
        .filter(|&c| c != CLAIM_KEY_SEP && c != '\0')
        .collect();
    match mode {
        ClaimMode::Read => format!("{clean_glob}{CLAIM_KEY_SEP}{clean_owner}"),
        ClaimMode::Write => clean_glob,
    }
}

pub fn claim_glob(key: &str) -> &str {
    key.split(CLAIM_KEY_SEP).next().unwrap_or(key)
}

/// Parses the KV value, tolerating values that were stored as a JSON-encoded string and
/// silently skipping malformed entries (legacy free-form notes).
pub fn parse_claims(value: &serde_json::Value) -> ClaimTable {
    let obj = match value {
        serde_json::Value::String(s) => serde_json::from_str::<serde_json::Value>(s).unwrap_or_default(),
        other => other.clone(),
    };
    let mut table = ClaimTable::new();
    if let Some(map) = obj.as_object() {
        for (glob, v) in map {
            if let Ok(c) = serde_json::from_value::<Claim>(v.clone()) {
                table.insert(glob.clone(), c);
            }
        }
    }
    table
}

/// Glob match on `/`-separated relative paths: `**` = any number of segments (incl. zero),
/// `*` = any chars within one segment, `?` = one char. A pattern ending in `/` matches the subtree.
pub fn glob_match(pattern: &str, path: &str) -> bool {
    let Some(p_owned) = normalize_claim_segments(pattern, true) else {
        return false;
    };
    let Some(s_owned) = normalize_claim_segments(path, false) else {
        return false;
    };
    if p_owned.is_empty() || s_owned.is_empty() {
        return false;
    }
    let p: Vec<&str> = p_owned.iter().map(String::as_str).collect();
    let s: Vec<&str> = s_owned.iter().map(String::as_str).collect();
    match_segments(&p, &s)
}

fn match_segments(p: &[&str], s: &[&str]) -> bool {
    let mut pi = 0usize;
    let mut si = 0usize;
    let mut star_pi: Option<usize> = None;
    let mut star_si = 0usize;

    while si < s.len() {
        if pi < p.len() && p[pi] == "**" {
            star_pi = Some(pi);
            pi += 1;
            star_si = si;
        } else if pi < p.len() && match_one(p[pi], s[si]) {
            pi += 1;
            si += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_si += 1;
            si = star_si;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == "**" {
        pi += 1;
    }
    pi == p.len()
}

fn match_one(pat: &str, seg: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let s: Vec<char> = seg.chars().collect();
    let mut pi = 0usize;
    let mut si = 0usize;
    let mut star_pi: Option<usize> = None;
    let mut star_si = 0usize;

    while si < s.len() {
        if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_si = si;
        } else if pi < p.len() && (p[pi] == '?' || p[pi] == s[si]) {
            pi += 1;
            si += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_si += 1;
            si = star_si;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Returns the first live claim on `rel_path` held by someone other than `me`.
/// `owner_is_live(owner)` lets callers drop claims whose owner has disappeared (heartbeat `Gone`).
/// The default requester mode is `Write`, so every existing caller keeps exclusive semantics.
pub fn find_conflict<'a>(
    table: &'a ClaimTable,
    rel_path: &str,
    me: &str,
    now_ms: i64,
    owner_is_live: impl Fn(&str) -> bool,
) -> Option<(&'a String, &'a Claim)> {
    find_conflict_for(
        table,
        rel_path,
        me,
        now_ms,
        owner_is_live,
        ClaimMode::Write,
    )
}

/// Mode-aware conflict lookup: read/read is compatible; anything involving a write conflicts.
pub fn find_conflict_for<'a>(
    table: &'a ClaimTable,
    rel_path: &str,
    me: &str,
    now_ms: i64,
    owner_is_live: impl Fn(&str) -> bool,
    requester_mode: ClaimMode,
) -> Option<(&'a String, &'a Claim)> {
    table.iter().find(|(glob, c)| {
        c.owner != me
            && c.expires_at_ms > now_ms
            && owner_is_live(&c.owner)
            && (requester_mode == ClaimMode::Write || c.mode == ClaimMode::Write)
            && glob_match(claim_glob(glob), rel_path)
    })
}

pub fn conflict_message(glob: &str, claim: &Claim, rel_path: &str, now_ms: i64) -> String {
    let glob = claim_glob(glob);
    let mins = ((claim.expires_at_ms - now_ms) / 60_000).max(0);
    format!(
        "[Aegis OS coordination] `{rel_path}` is claimed by `{owner}` (pattern `{glob}`, expires in {mins} min{note}). \
         Coordinate first: mcp_aegis-os_ipc_send {{\"to_agent\":\"{owner}\",\"subject\":\"Request: release {glob}\",\"payload\":{{\"ack_required\":true}}}} \
         or wait for release via mcp_aegis-os_ipc_wait {{\"claim_paths\":[\"{glob}\"],\"auto_claim\":true}} instead of writing this file.",
        owner = claim.owner,
        note = if claim.note.is_empty() { String::new() } else { format!(", note: {}", claim.note) }
    )
}

/// Drops expired claims (housekeeping on every write to the table).
pub fn prune_expired(table: &mut ClaimTable, now_ms: i64) {
    table.retain(|_, c| c.expires_at_ms > now_ms);
}

fn normalize_glob_segments(pattern: &str) -> Option<Vec<String>> {
    normalize_claim_segments(pattern, true).filter(|segs| !segs.is_empty())
}

fn segment_patterns_may_overlap(pat_a: &str, pat_b: &str) -> bool {
    let a: Vec<char> = pat_a.chars().collect();
    let b: Vec<char> = pat_b.chars().collect();
    let m = a.len();
    let n = b.len();
    let mut row = vec![false; n + 1];
    let mut next = vec![false; n + 1];
    row[0] = true;

    for i in 0..=m {
        next.fill(false);
        let a_ch = a.get(i).copied();
        for j in 0..=n {
            if !row[j] {
                continue;
            }
            if a_ch == Some('*') {
                next[j] = true;
                if j < n {
                    row[j + 1] = true;
                }
            }
            if let Some(&b_ch) = b.get(j) {
                if b_ch == '*' {
                    row[j + 1] = true;
                    if a_ch.is_some() {
                        next[j] = true;
                    }
                }
                if let Some(ach) = a_ch {
                    if ach != '*' && b_ch != '*' && (ach == '?' || b_ch == '?' || ach == b_ch) {
                        next[j + 1] = true;
                    }
                }
            }
        }
        if a_ch.is_some() {
            std::mem::swap(&mut row, &mut next);
        }
    }
    row[n]
}

fn segments_may_overlap(pa: &[String], pb: &[String]) -> bool {
    let m = pa.len();
    let n = pb.len();
    let mut row = vec![false; n + 1];
    let mut next = vec![false; n + 1];
    row[0] = true;

    for i in 0..=m {
        next.fill(false);
        let a_seg = pa.get(i).map(String::as_str);
        for j in 0..=n {
            if !row[j] {
                continue;
            }
            if a_seg == Some("**") {
                next[j] = true;
                if j < n {
                    row[j + 1] = true;
                }
            }
            if let Some(b_seg) = pb.get(j).map(String::as_str) {
                if b_seg == "**" {
                    row[j + 1] = true;
                    if a_seg.is_some() {
                        next[j] = true;
                    }
                }
                if let Some(aseg) = a_seg {
                    if aseg != "**"
                        && b_seg != "**"
                        && segment_patterns_may_overlap(aseg, b_seg)
                    {
                        next[j + 1] = true;
                    }
                }
            }
        }
        if a_seg.is_some() {
            std::mem::swap(&mut row, &mut next);
        }
    }
    row[n]
}

/// Checks whether two glob patterns `pat_a` and `pat_b` can match a common file path, either
/// over concrete `workspace_files` or via exact segment-level NFA intersection.
pub fn globs_may_overlap(pat_a: &str, pat_b: &str, workspace_files: &[String]) -> bool {
    let pat_a = claim_glob(pat_a);
    let pat_b = claim_glob(pat_b);
    let Some(pa) = normalize_glob_segments(pat_a) else {
        return false;
    };
    let Some(pb) = normalize_glob_segments(pat_b) else {
        return false;
    };
    if workspace_files
        .iter()
        .any(|f| glob_match(pat_a, f) && glob_match(pat_b, f))
    {
        return true;
    }
    segments_may_overlap(&pa, &pb)
}

/// Releases all claims bound to `task_id`, returning `Vec<(glob, owner)>` of released entries.
pub fn release_claims_for_task(table: &mut ClaimTable, task_id: &str) -> Vec<(String, String)> {
    let mut released = Vec::new();
    table.retain(|glob, claim| {
        if claim.task_id.as_deref() == Some(task_id) {
            released.push((claim_glob(glob).to_string(), claim.owner.clone()));
            false
        } else {
            true
        }
    });
    released
}

/// Releases claims owned by `owner` that match or overlap any of `committed_paths`, returning the
/// released glob patterns.
pub fn release_claims_matching_paths(
    table: &mut ClaimTable,
    owner: &str,
    committed_paths: &[String],
) -> Vec<String> {
    if committed_paths.is_empty() {
        return Vec::new();
    }
    let mut released = Vec::new();
    table.retain(|glob, claim| {
        if claim.owner == owner
            && committed_paths
                .iter()
                .any(|p| glob_match(claim_glob(glob), p))
        {
            released.push(claim_glob(glob).to_string());
            false
        } else {
            true
        }
    });
    released
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn globs() {
        assert!(glob_match("crates/aos-vfs/**", "crates/aos-vfs/src/lib.rs"));
        assert!(glob_match("crates/aos-vfs/", "crates/aos-vfs/src/lib.rs"));
        assert!(glob_match("crates/*/src/lib.rs", "crates/aos-ipc/src/lib.rs"));
        assert!(glob_match("**/*.tex", "paper/main.tex"));
        assert!(glob_match("paper/main.tex", "./paper/main.tex"));
        assert!(!glob_match("crates/*/lib.rs", "crates/a/src/lib.rs"));
        assert!(!glob_match("crates/aos-vfs/**", "crates/aos-vfsx/src/lib.rs"));
        assert!(glob_match("crates/aos-?fs/**", "crates/aos-vfs/Cargo.toml"));
    }

    #[test]
    fn conflicts_respect_owner_expiry_and_liveness() {
        let v = json!({
            "crates/aos-vfs/**": {"owner": "agy-aaaaaa", "expires_at_ms": 2_000, "note": "refresh"},
            "paper/**": {"owner": "agy-bbbbbb", "expires_at_ms": 500},
            "legacy": "free-form note"
        });
        let t = parse_claims(&v);
        assert_eq!(t.len(), 2, "malformed legacy entry skipped");
        let live = |_: &str| true;
        assert!(find_conflict(&t, "crates/aos-vfs/src/lib.rs", "agy-cccccc", 1_000, live).is_some());
        assert!(find_conflict(&t, "crates/aos-vfs/src/lib.rs", "agy-aaaaaa", 1_000, live).is_none(), "own claim");
        assert!(find_conflict(&t, "paper/main.tex", "agy-cccccc", 1_000, live).is_none(), "expired");
        assert!(
            find_conflict(&t, "crates/aos-vfs/src/lib.rs", "agy-cccccc", 1_000, |o| o != "agy-aaaaaa").is_none(),
            "owner gone"
        );
        let (g, c) = find_conflict(&t, "crates/aos-vfs/src/lib.rs", "x", 1_000, live).unwrap();
        let msg = conflict_message(g, c, "crates/aos-vfs/src/lib.rs", 1_000);
        assert!(msg.contains("agy-aaaaaa") && msg.contains("ipc_send"), "{msg}");
    }

    #[test]
    fn read_claim_keys_preserve_the_underlying_glob() {
        let key = claim_key("paper/**", "reader-a", ClaimMode::Read);
        assert_eq!(claim_glob(&key), "paper/**");
        assert_eq!(claim_key("paper/**", "reader-a", ClaimMode::Write), "paper/**");
    }

    #[test]
    fn read_claims_coexist_but_writes_conflict() {
        let mut table = ClaimTable::new();
        table.insert(
            "paper/**".to_string(),
            Claim {
                owner: "reader-a".to_string(),
                expires_at_ms: 2_000,
                note: String::new(),
                task_id: None,
                mode: ClaimMode::Read,
            },
        );
        let live = |_: &str| true;
        assert!(find_conflict_for(
            &table,
            "paper/main.tex",
            "reader-b",
            1_000,
            live,
            ClaimMode::Read
        )
        .is_none());
        assert!(find_conflict_for(
            &table,
            "paper/main.tex",
            "writer-b",
            1_000,
            live,
            ClaimMode::Write
        )
        .is_some());

        table.insert(
            "code/**".to_string(),
            Claim {
                owner: "writer-a".to_string(),
                expires_at_ms: 2_000,
                note: String::new(),
                task_id: None,
                mode: ClaimMode::Write,
            },
        );
        assert!(find_conflict_for(
            &table,
            "code/lib.rs",
            "reader-b",
            1_000,
            live,
            ClaimMode::Read
        )
        .is_some());
    }

    #[test]
    fn read_claim_keys_are_stripped_from_release_and_overlap_paths() {
        let mut table = ClaimTable::new();
        table.insert(
            claim_key("src/lib.rs", "reader-a", ClaimMode::Read),
            Claim {
                owner: "reader-a".to_string(),
                expires_at_ms: 2_000,
                note: String::new(),
                task_id: Some("task-1".to_string()),
                mode: ClaimMode::Read,
            },
        );
        assert!(globs_may_overlap(
            &claim_key("src/lib.rs", "reader-a", ClaimMode::Read),
            "src/lib.rs",
            &[]
        ));
        assert_eq!(
            release_claims_matching_paths(&mut table, "reader-a", &["src/lib.rs".to_string()]),
            vec!["src/lib.rs".to_string()]
        );

        let mut table = ClaimTable::new();
        table.insert(
            claim_key("paper/**", "reader-a", ClaimMode::Read),
            Claim {
                owner: "reader-a".to_string(),
                expires_at_ms: 2_000,
                note: String::new(),
                task_id: Some("task-1".to_string()),
                mode: ClaimMode::Read,
            },
        );
        assert_eq!(
            release_claims_for_task(&mut table, "task-1"),
            vec![("paper/**".to_string(), "reader-a".to_string())]
        );
    }

    #[test]
    fn parses_string_encoded_tables() {
        let v = serde_json::Value::String(r#"{"a/**":{"owner":"o","expires_at_ms":9}}"#.to_string());
        assert_eq!(parse_claims(&v).len(), 1);
    }

    #[test]
    fn glob_match_resists_exponential_backtracking() {
        let pat = "**/*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*b";
        let path = "a/a/a/a/a/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaac";
        assert!(!glob_match(pat, path));
    }

    #[test]
    fn globs_may_overlap_detects_wildcard_and_subtree_intersections() {
        assert!(globs_may_overlap(
            "crates/*/src/lib.rs",
            "crates/aos-vfs/**",
            &[]
        ));
        assert!(globs_may_overlap(
            "crates/aos-vfs/**",
            "crates/*/src/lib.rs",
            &[]
        ));
        assert!(!globs_may_overlap(
            "crates/aos-vfs/**",
            "crates/aos-ipc/**",
            &[]
        ));
        assert!(!globs_may_overlap(
            "crates/*/src/lib.rs",
            "crates/*/src/main.rs",
            &[]
        ));
        assert!(globs_may_overlap(
            "**/*.rs",
            "crates/aos-core/src/claims.rs",
            &[]
        ));
    }

    #[test]
    fn task_and_commit_claim_auto_release() {
        let mut table = parse_claims(&json!({
            "crates/aos-vfs/**": {"owner": "agy-a", "expires_at_ms": 9_000, "task_id": "task-1"},
            "crates/aos-ipc/src/lib.rs": {"owner": "agy-a", "expires_at_ms": 9_000, "task_id": "task-2"},
            "crates/aos-core/**": {"owner": "agy-b", "expires_at_ms": 9_000, "task_id": "task-1"}
        }));
        let committed = vec!["crates/aos-ipc/src/lib.rs".to_string()];
        let rel_commit = release_claims_matching_paths(&mut table, "agy-a", &committed);
        assert_eq!(rel_commit, vec!["crates/aos-ipc/src/lib.rs".to_string()]);
        assert_eq!(table.len(), 2);

        let rel_task = release_claims_for_task(&mut table, "task-1");
        assert_eq!(rel_task.len(), 2);
        assert!(table.is_empty());
    }

    #[test]
    fn normalizes_backslashes_collapses_dot_and_rejects_traversal_and_sep() {
        assert!(glob_match("crates\\aos-vfs\\**", "crates/./aos-vfs/src\\lib.rs"));
        assert!(!glob_match("crates/../secret/**", "secret/a.txt"));
        assert!(!glob_match("crates/**", "crates/../secret/a.txt"));
        assert!(!glob_match("crates/**\u{1f}spoof", "crates/a.txt"));
        assert!(!glob_match("crates/**", "crates/a\u{1f}b.txt"));
        assert!(!globs_may_overlap("../secret/**", "**", &[]));
        assert!(normalize_glob_segments("src/**\u{1f}other").is_none());

        let k = claim_key(".\\src\\.\\lib.rs", "owner\u{1f}x", ClaimMode::Read);
        assert_eq!(claim_glob(&k), "src/lib.rs");
        assert_eq!(claim_key("src/**\u{1f}spoof", "me", ClaimMode::Write), "");
        assert_eq!(claim_key("../etc/passwd", "me", ClaimMode::Write), "");

        // Literal committed paths containing glob metacharacters do not release unrelated claims
        let mut table = parse_claims(&json!({
            "docs/readme.md": {"owner": "agy-a", "expires_at_ms": 9_000},
            "src/lib.rs": {"owner": "agy-a", "expires_at_ms": 9_000}
        }));
        let rel = release_claims_matching_paths(&mut table, "agy-a", &["docs/*.md".to_string()]);
        assert!(rel.is_empty(), "literal path must not be treated as a wildcard pattern: {rel:?}");
    }

    #[test]
    fn glob_caps_length_and_segments_and_handles_pathological_overlap_and_utf8() {
        let too_long = "a".repeat(MAX_CLAIM_GLOB_CHARS + 1);
        assert!(!glob_match(&too_long, &too_long));
        assert!(!globs_may_overlap(&too_long, "**", &[]));
        assert_eq!(claim_key(&too_long, "me", ClaimMode::Write), "");

        let too_many_segs = vec!["a"; MAX_CLAIM_GLOB_SEGMENTS + 1].join("/");
        assert!(!glob_match(&too_many_segs, &too_many_segs));
        assert!(!globs_may_overlap(&too_many_segs, "**", &[]));
        assert_eq!(claim_key(&too_many_segs, "me", ClaimMode::Write), "");

        let at_limit = "a".repeat(MAX_CLAIM_GLOB_CHARS);
        assert!(glob_match(&at_limit, &at_limit));

        // Pathological wildcards with rolling-row char DP finish quickly without exponential blowup.
        let patho_a = format!("**/{}b", "*a".repeat(40));
        let patho_b = format!("**/{}c", "*a".repeat(40));
        assert!(!globs_may_overlap(&patho_a, &patho_b, &[]));
        assert!(globs_may_overlap(&patho_a, &format!("**/{}*", "*a".repeat(40)), &[]));

        // `?` matches a single Unicode char, not a single byte.
        assert!(glob_match("docs/?_note.md", "docs/é_note.md"));
        assert!(globs_may_overlap("docs/?_note.md", "docs/é_note.md", &[]));
        assert!(!globs_may_overlap("docs/??_note.md", "docs/é_note.md", &[]));
    }
}
