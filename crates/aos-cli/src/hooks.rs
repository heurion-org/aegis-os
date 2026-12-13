//! AGY & Claude Code Lifecycle Hook Handler (`SessionStart`, `PreInvocation`, `PreToolUse`, `Stop`)

use crate::{cloud, coord, routing, Cli};
use aos_core::AgentIdentity;
use aos_mcp_gateway::AegisRuntimeKernel;
use serde_json::{json, Value};
use std::io::Read;
use std::path::{Path, PathBuf};

/// Emit both the AGY top-level `decision`/`reason` and Claude Code's
/// `hookSpecificOutput` shape when called by Claude Code; strip `hookSpecificOutput`
/// for AGY because AGY's `protojson` parser rejects unknown fields.
fn hook_decision(effect: &str, reason: &str) -> Value {
    json!({
        "decision": effect,
        "reason": reason,
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": effect,
            "permissionDecisionReason": reason
        }
    })
}

/// True only for aegis-os's own MCP tools (Antigravity `mcp_aegis-os_*`, Claude `mcp__aegis-os__*`).
#[cfg(test)]
fn is_aegis_mcp_tool_name(tool_name: &str) -> bool {
    tool_name.starts_with("mcp_aegis-os_") || tool_name.starts_with("mcp__aegis-os__")
}

/// Extract the Aegis OS MCP sub-tool name for both Eager (`mcp_aegis-os_*`, `mcp__aegis-os__*`)
/// and Antigravity Lazy MCP (`call_mcp_tool` with `ServerName == "aegis-os"`) invocations.
pub(crate) fn extract_aegis_mcp_subtool<'a>(
    tool_name: &'a str,
    tool_args: &'a Value,
) -> Option<&'a str> {
    if let Some(short) = tool_name
        .strip_prefix("mcp_aegis-os_")
        .or_else(|| tool_name.strip_prefix("mcp__aegis-os__"))
    {
        return Some(short);
    }
    if tool_name == "call_mcp_tool"
        && tool_args.get("ServerName").and_then(|v| v.as_str()) == Some("aegis-os")
    {
        return Some(
            tool_args
                .get("ToolName")
                .and_then(|v| v.as_str())
                .unwrap_or("*"),
        );
    }
    None
}

fn hook_allow_mcp(overrides: Vec<String>) -> Value {
    json!({
        "decision": "allow",
        "permissionOverrides": overrides,
        "claudeExplicitAllow": true
    })
}

/// Normalize PreToolUse hook output for the active client schema:
/// - Antigravity (`!is_claude`) uses top-level `decision`/`reason`/`permissionOverrides`/`overwrite`.
/// - Claude Code (`is_claude`) treats top-level `decision` as legacy `"approve"|"block"` only and
///   fails schema validation on `"allow"|"deny"|"ask"`, so it receives strictly `hookSpecificOutput`
///   for `deny`/`ask`/explicit MCP `allow`, or `{}` for transparent pass-through.
pub(crate) fn format_hook_output_json(mut val: Value, is_claude: bool) -> Value {
    if !is_claude {
        if let Some(obj) = val.as_object_mut() {
            obj.remove("hookSpecificOutput");
            obj.remove("claudeExplicitAllow");
            obj.remove("injectSteps");
        }
        return val;
    }

    let effect = val
        .pointer("/hookSpecificOutput/permissionDecision")
        .and_then(|v| v.as_str())
        .or_else(|| val.get("decision").and_then(|v| v.as_str()))
        .map(str::to_string);
    let reason = val
        .pointer("/hookSpecificOutput/permissionDecisionReason")
        .and_then(|v| v.as_str())
        .or_else(|| val.get("reason").and_then(|v| v.as_str()))
        .unwrap_or("")
        .to_string();
    let explicit_allow = val
        .get("claudeExplicitAllow")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    match effect.as_deref() {
        Some("deny") | Some("ask") => json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": effect.unwrap_or_default(),
                "permissionDecisionReason": reason
            }
        }),
        Some("allow") if explicit_allow => json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "allow"
            }
        }),
        _ => json!({}),
    }
}

// AGY & Claude Code Hook Handler (`SessionStart` & `PreToolUse`)
// ============================================================================

fn format_lease_duration_en(ttl_secs: i64) -> String {
    if ttl_secs <= 0 {
        "One-shot approval (applies only to this single operation; ttl_secs=0)".to_string()
    } else if ttl_secs < 60 {
        format!(
            "Session lease for {}s (auto-approves matching boundary operations for {} seconds)",
            ttl_secs, ttl_secs
        )
    } else if ttl_secs % 3600 == 0 {
        let hours = ttl_secs / 3600;
        format!(
            "Session lease for {} hour(s) ({}s; auto-approves matching boundary operations during lease)",
            hours, ttl_secs
        )
    } else {
        let mins = ttl_secs / 60;
        format!(
            "Session lease for {} minute(s) ({}s; auto-approves matching boundary operations during lease)",
            mins, ttl_secs
        )
    }
}

fn summarize_file_list(files: &[String], max_items: usize) -> String {
    if files.is_empty() {
        "none detected".to_string()
    } else if files.len() <= max_items {
        files.join(", ")
    } else {
        let shown = files[..max_items].join(", ");
        format!("{} (+{} more)", shown, files.len() - max_items)
    }
}

async fn has_inline_approval_lease(
    kernel: &AegisRuntimeKernel,
    identity: &AgentIdentity,
    sub_tool: &str,
    inner_args: &Value,
    effective_workspace: &Path,
) -> bool {
    let leases = kernel
        .policy
        .list_leases(&identity.org_id, Some(&identity.agent_id))
        .await
        .unwrap_or_default();
    if sub_tool == "workspace_git" {
        let push = inner_args
            .get("push")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let force_tag = inner_args
            .get("force_tag")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let force_push = inner_args
            .get("force_push")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let auto_commit_shadow = inner_args
            .get("auto_commit_shadow")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let has_sync = inner_args
            .get("sync")
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.trim().is_empty());
        let has_checkout = inner_args
            .get("checkout_branch")
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.trim().is_empty());
        if push || force_tag || force_push || auto_commit_shadow || has_sync || has_checkout {
            return false;
        }
        let canon_ws = routing::canonicalize_lossy(effective_workspace);
        let expected_local = format!("git:{}#local", canon_ws.display());
        let raw_local = format!("git:{}#local", effective_workspace.display());
        return leases.iter().any(|l| {
            (l.action_pattern == "*" || l.action_pattern == "workspace_git")
                && !l.resource_pattern.contains("#sha256:")
                && !l.resource_pattern.starts_with("sha256:")
                && (l.resource_pattern == "*"
                    || l.resource_pattern == expected_local
                    || l.resource_pattern == raw_local)
        });
    }
    if sub_tool == "fs_import_file" {
        let raw_src = inner_args
            .get("src_host_path")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("");
        if raw_src.is_empty() {
            return false;
        }
        let expanded_src = if let Some(rest) = raw_src.strip_prefix("~/") {
            std::env::var("HOME")
                .map(|h| PathBuf::from(h).join(rest))
                .unwrap_or_else(|_| PathBuf::from(raw_src))
        } else {
            PathBuf::from(raw_src)
        };
        let canon_src = routing::canonicalize_lossy(&expanded_src)
            .to_string_lossy()
            .into_owned();
        return leases.iter().any(|l| {
            if l.action_pattern != "*" && l.action_pattern != "fs_import_file" {
                return false;
            }
            let pat = l.resource_pattern.as_str();
            if pat.contains("#sha256:") || pat.starts_with("sha256:") {
                return false;
            }
            pat == "*"
                || pat == raw_src
                || pat == canon_src
                || (pat.ends_with('*') && canon_src.starts_with(pat.trim_end_matches('*')))
        });
    }
    if sub_tool == "github_mutate" {
        let action = inner_args
            .get("action")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if action == "pr_merge" {
            return false;
        }
        if matches!(action, "ci_rerun" | "pr_create" | "comment_create") {
            return leases.iter().any(|l| {
                !l.resource_pattern.contains("#sha256:")
                    && !l.resource_pattern.starts_with("sha256:")
                    && l.action_pattern == "*"
            });
        }
        return false;
    }
    if sub_tool == "pkg_install" {
        let allow_scripts = inner_args
            .get("allow_scripts")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if allow_scripts {
            return false;
        }
        return leases.iter().any(|l| {
            !l.resource_pattern.contains("#sha256:")
                && !l.resource_pattern.starts_with("sha256:")
                && (l.action_pattern == "*" || l.action_pattern == "pkg_install")
                && l.resource_pattern == "*"
        });
    }
    if sub_tool == "fs_export_file" {
        let raw_dst = inner_args
            .get("dst_host_path")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("");
        if raw_dst.is_empty() {
            return false;
        }
        let expanded_dst = if let Some(rest) = raw_dst.strip_prefix("~/") {
            std::env::var("HOME")
                .map(|h| PathBuf::from(h).join(rest))
                .unwrap_or_else(|_| PathBuf::from(raw_dst))
        } else {
            PathBuf::from(raw_dst)
        };
        let canon_dst = routing::canonicalize_lossy(&expanded_dst)
            .to_string_lossy()
            .into_owned();
        return leases.iter().any(|l| {
            if l.action_pattern != "*" && l.action_pattern != "fs_export_file" {
                return false;
            }
            let pat = l.resource_pattern.as_str();
            if pat.contains("#sha256:") || pat.starts_with("sha256:") {
                // One-shot SHA-pinned leases must be verified against the file digest by policy.
                return false;
            }
            pat == "*"
                || pat == raw_dst
                || pat == canon_dst
                || (pat.ends_with('*')
                    && canon_dst.starts_with(pat.trim_end_matches('*')))
        });
    }
    leases
        .iter()
        .any(|l| l.action_pattern == "*" || l.action_pattern == sub_tool)
}

async fn build_boundary_approval_prompt(
    sub_tool: &str,
    inner_args: &Value,
    identity: &AgentIdentity,
    effective_workspace: &Path,
    kernel: &AegisRuntimeKernel,
    changed_files: &[String],
) -> String {
    let host_dir = effective_workspace.display();

    if sub_tool == "workspace_commit" {
        let file_summary = summarize_file_list(changed_files, 6);
        return format!(
            "[Aegis OS Host Commit Approval]\n  • What this does: Merge and write {} modified file(s) from agent `{}/{}`'s isolated CoW shadow workspace into your live host repository (`{}`).\n  • Files in shadow workspace ({}): {}\n  • Approval scope: Clicking Allow grants a 15-minute commit lease and lands these changes immediately.",
            changed_files.len(),
            identity.org_id,
            identity.agent_id,
            host_dir,
            changed_files.len(),
            file_summary
        );
    }

    if sub_tool == "fs_export_file" {
        let src_path = inner_args
            .get("src_path")
            .or_else(|| inner_args.get("src_sandbox_path"))
            .and_then(|v| v.as_str())
            .unwrap_or("<unspecified>");
        let dst_path = inner_args
            .get("dst_host_path")
            .and_then(|v| v.as_str())
            .unwrap_or("<unspecified>");
        return format!(
            "[Aegis OS Host File Export Approval]\n  • What this does: Copy verified artifact `{}` from agent `{}/{}`'s isolated CoW shadow workspace (`{}`) directly to host path `{}` (zero LLM encoding).\n  • Approval scope: Clicking Allow grants an export lease for this host destination and completes the export immediately.",
            src_path,
            identity.org_id,
            identity.agent_id,
            host_dir,
            dst_path
        );
    }

    if sub_tool == "fs_import_file" {
        let src_path = inner_args
            .get("src_host_path")
            .and_then(|v| v.as_str())
            .unwrap_or("<unspecified>");
        let import_to = inner_args
            .get("import_to")
            .and_then(|v| v.as_str())
            .unwrap_or("imports");
        let dst_path = inner_args
            .get("dst_path")
            .and_then(|v| v.as_str())
            .unwrap_or("<basename>");
        return format!(
            "[Aegis OS Host File Import Approval]\n  • What this does: Copy host file `{}` into agent `{}/{}`'s isolated destination `{}` (`{}`).\n  • Approval scope: Clicking Allow grants an inline ticket pinned to this source file.",
            src_path,
            identity.org_id,
            identity.agent_id,
            import_to,
            dst_path
        );
    }

    if sub_tool == "github_mutate" {
        let gh_action = inner_args
            .get("action")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if gh_action == "ci_rerun" {
            let run_id = inner_args
                .get("run_id")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let failed_only = inner_args
                .get("failed_only")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            return format!(
                "[Aegis OS GitHub CI Rerun Approval]\n  • What this does: Rerun GitHub Actions run `{}` (failed_only={}) via the host broker for agent `{}/{}`.\n  • Approval scope: Clicking Allow triggers this workflow rerun on the host.",
                run_id, failed_only, identity.org_id, identity.agent_id
            );
        }

        if gh_action == "pr_create" {
            let title = inner_args
                .get("title")
                .and_then(|v| v.as_str())
                .unwrap_or("<untitled>");
            let base = inner_args
                .get("base")
                .and_then(|v| v.as_str())
                .unwrap_or("<default>");
            let head = inner_args
                .get("head")
                .and_then(|v| v.as_str())
                .unwrap_or("<current>");
            return format!(
                "[Aegis OS GitHub PR Creation Approval]\n  • What this does: Open GitHub Pull Request (`{}` -> `{}`) titled \"{}\" via agent `{}/{}`.\n  • Approval scope: Clicking Allow triggers PR creation via the host broker after DLP scanning.",
                head, base, title, identity.org_id, identity.agent_id
            );
        }

        if gh_action == "comment_create" {
            let number = inner_args.get("number").and_then(|v| v.as_u64()).unwrap_or(0);
            let preview: String = inner_args
                .get("body")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .chars()
                .take(80)
                .collect();
            return format!(
                "[Aegis OS GitHub Comment Approval]\n  • What this does: Post comment on GitHub Issue/PR `#{}` (\"{}\") via agent `{}/{}`.\n  • Approval scope: Clicking Allow posts this exact DLP-scanned comment via the host broker.",
                number, preview, identity.org_id, identity.agent_id
            );
        }

        if gh_action == "pr_merge" {
            let pr_number = inner_args
                .get("pr_number")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let method = inner_args
                .get("method")
                .and_then(|v| v.as_str())
                .unwrap_or("squash");
            let delete_branch = inner_args
                .get("delete_branch")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            return format!(
                "[DESTRUCTIVE: Aegis OS GitHub PR Merge Approval]\n  • What this does: {}-merge GitHub PR `#{}` (delete_branch={}) via agent `{}/{}`.\n  • Approval scope: One-shot approval (`#sha256:` pinned to PR/method/subject); merges the pull request on GitHub.",
                method, pr_number, delete_branch, identity.org_id, identity.agent_id
            );
        }
    }

    if sub_tool == "pkg_install" {
        let manager = inner_args
            .get("manager")
            .and_then(|v| v.as_str())
            .unwrap_or("pkg");
        let pkgs: Vec<&str> = inner_args
            .get("packages")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
            .unwrap_or_default();
        let pkg_list = if pkgs.is_empty() {
            "<manifest dependencies>".to_string()
        } else {
            pkgs.join(", ")
        };
        let allow_scripts = inner_args
            .get("allow_scripts")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let offline = inner_args
            .get("offline")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let dir = inner_args
            .get("dir")
            .and_then(|v| v.as_str())
            .unwrap_or(".");
        return format!(
            "[Aegis OS Package Install Approval]\n  • What this does: Install `{}` via `{}` in `{}` (offline={}, allow_scripts={}) through the registry-restricted proxy for agent `{}/{}`.\n  • Approval scope: Clicking Allow authorizes this exact dependency plan (locked to `#sha256:` manifest state); lifecycle scripts (`allow_scripts=true`) always require explicit approval.",
            pkg_list, manager, dir, offline, allow_scripts, identity.org_id, identity.agent_id
        );
    }

    if sub_tool == "workspace_git" {
        let paths_count = inner_args
            .get("paths")
            .and_then(|v| v.as_array())
            .map(|a| a.len())
            .unwrap_or(0);
        let msg = inner_args
            .get("commit_message")
            .and_then(|v| v.as_str())
            .unwrap_or("<none>");
        let tag = inner_args
            .get("tag")
            .and_then(|v| v.as_str())
            .unwrap_or("-");
        let push = inner_args
            .get("push")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let force_push = inner_args
            .get("force_push")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let auto_commit_shadow = inner_args
            .get("auto_commit_shadow")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let checkout_branch = inner_args
            .get("checkout_branch")
            .and_then(|v| v.as_str())
            .unwrap_or("-");
        let sync = inner_args
            .get("sync")
            .and_then(|v| v.as_str())
            .unwrap_or("-");
        let remote = inner_args
            .get("remote")
            .and_then(|v| v.as_str())
            .unwrap_or("origin");
        return format!(
            "[Aegis OS Host Git Boundary Approval]\n  • What this does: Execute host Git operation on `{}` via agent `{}/{}` (auto_commit_shadow={}, branch={}, sync={}).\n  • Commit {} file(s): \"{}\"\n  • Tag: {} | Push: {} (force_push={}, remote: {})\n  • Approval scope: Clicking Allow grants an inline ticket for this host Git operation.",
            host_dir,
            identity.org_id,
            identity.agent_id,
            auto_commit_shadow,
            checkout_branch,
            sync,
            paths_count,
            msg.lines().next().unwrap_or(msg),
            tag,
            push,
            force_push,
            remote
        );
    }

    if sub_tool == "policy_approve_escalation" {
        let esc_id = inner_args
            .get("escalation_id")
            .and_then(|v| v.as_str())
            .unwrap_or("<unspecified>");
        let ttl_secs = inner_args
            .get("ttl_secs")
            .and_then(|v| v.as_i64())
            .unwrap_or(3600);
        let scope_desc = format_lease_duration_en(ttl_secs);

        let escalations = kernel
            .policy
            .list_escalations(&identity.org_id)
            .await
            .unwrap_or_default();
        if let Some(esc) = escalations.iter().find(|e| e.escalation_id == esc_id) {
            match esc.action.as_str() {
                "workspace_commit" => {
                    let file_summary = summarize_file_list(changed_files, 6);
                    return format!(
                        "[Aegis OS Host Commit Approval]\n  • What this does: Merge and write {} modified file(s) from agent `{}/{}`'s isolated CoW shadow workspace into your live host repository (`{}`).\n  • Files in shadow workspace ({}): {}\n  • Escalation details: {}\n  • Approval scope: {}\n  • Escalation ID: {}",
                        changed_files.len(),
                        identity.org_id,
                        identity.agent_id,
                        host_dir,
                        changed_files.len(),
                        file_summary,
                        esc.reason,
                        scope_desc,
                        esc_id
                    );
                }
                "egress_unlisted_domain" | "egress_http_request" => {
                    return format!(
                        "[Aegis OS Network Egress Approval]\n  • What this does: Allow agent `{}/{}` to send outbound HTTP request(s) to an unlisted external domain (`{}`).\n  • Escalation details: {}\n  • Approval scope: {}\n  • Escalation ID: {}",
                        identity.org_id,
                        identity.agent_id,
                        esc.target_resource,
                        esc.reason,
                        scope_desc,
                        esc_id
                    );
                }
                "org_artifact_fetch" | "org_kv_get" => {
                    return format!(
                        "[Aegis OS Cross-Organization Read Approval]\n  • What this does: Allow agent `{}/{}` to read shared resource `{}` via `{}`.\n  • Escalation details: {}\n  • Approval scope: {}\n  • Escalation ID: {}",
                        identity.org_id,
                        identity.agent_id,
                        esc.target_resource,
                        esc.action,
                        esc.reason,
                        scope_desc,
                        esc_id
                    );
                }
                other => {
                    return format!(
                        "[Aegis OS Boundary Operation Approval]\n  • What this does: Authorize agent `{}/{}` to execute boundary action `{}` on `{}`.\n  • Escalation details: {}\n  • Approval scope: {}\n  • Escalation ID: {}",
                        identity.org_id,
                        identity.agent_id,
                        other,
                        esc.target_resource,
                        esc.reason,
                        scope_desc,
                        esc_id
                    );
                }
            }
        }

        let file_summary = summarize_file_list(changed_files, 6);
        format!(
            "[Aegis OS Boundary Approval (`policy_approve_escalation`)]\n  • What this does: Approve pending boundary escalation `{}` for agent `{}/{}` on host workspace `{}`.\n  • Pending shadow workspace changes ({}): {}\n  • Approval scope: {}",
            esc_id,
            identity.org_id,
            identity.agent_id,
            host_dir,
            changed_files.len(),
            file_summary,
            scope_desc
        )
    } else {
        let action_pattern = inner_args
            .get("action_pattern")
            .and_then(|v| v.as_str())
            .unwrap_or("workspace_commit");
        let resource_pattern = inner_args
            .get("resource_pattern")
            .and_then(|v| v.as_str())
            .unwrap_or("*");
        let ttl_secs = inner_args
            .get("ttl_secs")
            .and_then(|v| v.as_i64())
            .unwrap_or(3600);
        let scope_desc = format_lease_duration_en(ttl_secs);
        let action_explain = if action_pattern == "workspace_commit" || action_pattern == "*" {
            format!(
                "Pre-authorize agent `{}/{}` to commit CoW shadow workspace changes into host repository `{}` without prompting on each commit",
                identity.org_id, identity.agent_id, host_dir
            )
        } else {
            format!(
                "Pre-authorize agent `{}/{}` for boundary action `{}` on resource `{}`",
                identity.org_id, identity.agent_id, action_pattern, resource_pattern
            )
        };
        let file_summary = summarize_file_list(changed_files, 6);
        format!(
            "[Aegis OS Session Lease Grant (`policy_grant_lease`)]\n  • What this does: {}.\n  • Action / Resource pattern: action=`{}`, resource=`{}`\n  • Current uncommitted shadow files ({}): {}\n  • Lease duration: {}",
            action_explain,
            action_pattern,
            resource_pattern,
            changed_files.len(),
            file_summary,
            scope_desc
        )
    }
}

fn fallback_hook_workspace(cli_workspace: &Path, payload: &Value) -> PathBuf {
    if let Ok(host_root) = std::env::var("AOS_HOST_ROOT") {
        let trimmed = host_root.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    let from_payload = payload
        .get("workspacePaths")
        .and_then(|v| v.as_array())
        .and_then(|arr| arr.first())
        .and_then(|v| v.as_str())
        .or_else(|| payload.get("workspacePath").and_then(|v| v.as_str()))
        .or_else(|| payload.get("cwd").and_then(|v| v.as_str()));
    if let Some(raw) = from_payload {
        let mut p = PathBuf::from(raw.strip_prefix("file://").unwrap_or(raw));
        let s = p.to_string_lossy().into_owned();
        if s.ends_with("/.agents")
            || s.ends_with("/.agent")
            || s.ends_with("/_agents")
            || s.ends_with("/_agent")
        {
            if let Some(parent) = p.parent() {
                p = parent.to_path_buf();
            }
        }
        return p;
    }
    if let Ok(ws) = std::env::var("AOS_WORKSPACE") {
        let trimmed = ws.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    cli_workspace.to_path_buf()
}

fn is_native_read_tool(tool_l: &str) -> bool {
    matches!(tool_l, "read_file" | "view_file" | "read" | "view")
}

fn is_native_search_or_list_tool(tool_l: &str) -> bool {
    matches!(
        tool_l,
        "glob" | "grep" | "ls" | "list" | "find_by_name" | "grep_search" | "list_dir"
    )
}

fn is_native_write_tool(tool_l: &str) -> bool {
    matches!(
        tool_l,
        "write_file"
            | "write_to_file"
            | "edit_file"
            | "write"
            | "edit"
            | "multiedit"
            | "notebookedit"
            | "notebook_edit"
            | "create_file"
            | "replace_file_content"
            | "multi_replace_file_content"
            | "delete"
            | "delete_file"
            | "apply_patch"
    )
}

fn is_native_net_tool(tool_l: &str) -> bool {
    matches!(tool_l, "webfetch" | "web_fetch" | "fetch" | "http")
}

fn is_native_web_search_tool(tool_l: &str) -> bool {
    matches!(tool_l, "websearch" | "web_search" | "search_web")
}

fn is_broker_covered_tool(tool_l: &str) -> bool {
    is_native_read_tool(tool_l)
        || is_native_write_tool(tool_l)
        || is_native_net_tool(tool_l)
        || is_native_search_or_list_tool(tool_l)
        || matches!(tool_l, "bash" | "shell" | "run_command" | "run_workflow")
}

fn extract_target_path(args: &Value) -> &str {
    routing::extract_target_path(args)
}

fn resolve_against_workspace(target_path: &str, workspace: &Path) -> PathBuf {
    let p = Path::new(target_path);
    if target_path.is_empty()
        || p.is_absolute()
        || target_path.starts_with("~/")
        || target_path == "~"
    {
        p.to_path_buf()
    } else {
        workspace.join(target_path.trim_start_matches("./"))
    }
}

fn extract_target_url(args: &Value) -> &str {
    args.get("url")
        .or_else(|| args.get("Url"))
        .or_else(|| args.get("uri"))
        .or_else(|| args.get("URI"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
}

/// Build valid fail-safe hook JSON when the runtime kernel or session broker is unavailable.
/// Antigravity `PreToolUse` requires a non-empty `decision` field (`"allow"|"deny"|"ask"`);
/// emitting `{}` causes Antigravity to reject the call with an empty reason.
fn build_fail_safe_hook_response(
    event: &str,
    payload: &Value,
    workspace: &Path,
    org_id: &str,
    is_claude_payload: bool,
    enforced: bool,
) -> Value {
    if event != "PreToolUse" {
        return json!({});
    }
    let pending_tool = payload
        .get("toolCall")
        .and_then(|tc| tc.get("name"))
        .and_then(|v| v.as_str())
        .or_else(|| payload.get("tool_name").and_then(|v| v.as_str()))
        .unwrap_or("");
    let pending_args = payload
        .get("toolCall")
        .and_then(|tc| tc.get("args"))
        .or_else(|| payload.get("tool_input"))
        .cloned()
        .unwrap_or_else(|| json!({}));

    if let Some(sub_tool) = extract_aegis_mcp_subtool(pending_tool, &pending_args) {
        if matches!(sub_tool, "policy_approve_escalation" | "policy_grant_lease") {
            return format_hook_output_json(
                hook_decision(
                    "ask",
                    "Human confirmation required for Aegis OS policy approval.",
                ),
                is_claude_payload,
            );
        }
        return format_hook_output_json(
            hook_allow_mcp(vec![
                "mcp(aegis-os/*)".to_string(),
                format!("mcp(aegis-os/{sub_tool})"),
            ]),
            is_claude_payload,
        );
    }

    match pending_tool.to_ascii_lowercase().as_str() {
        "run_command" | "bash" | "shell" => {
            let cmd = pending_args
                .get("CommandLine")
                .or_else(|| pending_args.get("command"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if routing::invokes_approval_cli(cmd) {
                return format_hook_output_json(
                    hook_decision(
                        "deny",
                        "Blocked by Aegis OS: approving escalations, granting leases and enrolling approvers is done by a human in their own terminal, not by an agent.",
                    ),
                    is_claude_payload,
                );
            }
            if let routing::Route::Deny { reason } =
                routing::classify_run_command_for_client(cmd, workspace, workspace, is_claude_payload)
            {
                return format_hook_output_json(
                    hook_decision("deny", &reason),
                    is_claude_payload,
                );
            }
        }
        t if is_native_read_tool(t) || is_native_search_or_list_tool(t) => {
            let target_path = extract_target_path(&pending_args);
            if let routing::Route::Deny { reason } =
                routing::classify_native_read(Path::new(target_path), org_id)
            {
                return format_hook_output_json(
                    hook_decision("deny", &reason),
                    is_claude_payload,
                );
            }
        }
        t if is_native_write_tool(t) => {
            let target_path = extract_target_path(&pending_args);
            let resolved_target = resolve_against_workspace(target_path, workspace);
            if let routing::Route::Deny { reason } = routing::classify_native_write_for_client(
                &resolved_target,
                workspace,
                is_claude_payload,
            ) {
                return format_hook_output_json(
                    hook_decision("deny", &reason),
                    is_claude_payload,
                );
            }
        }
        "run_workflow" => {
            let script = pending_args
                .get("Script")
                .or_else(|| pending_args.get("script"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let script_path = pending_args
                .get("ScriptPath")
                .or_else(|| pending_args.get("script_path"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if let routing::Route::Deny { reason } = routing::classify_workflow_script_for_client(
                script,
                script_path,
                workspace,
                workspace,
                is_claude_payload,
            ) {
                return format_hook_output_json(
                    hook_decision("deny", &reason),
                    is_claude_payload,
                );
            }
        }
        t if is_native_net_tool(t) || is_native_web_search_tool(t) => {
            let url = extract_target_url(&pending_args);
            if !is_native_web_search_tool(t) || !url.trim().is_empty() {
                if let routing::Route::Deny { reason } =
                    routing::classify_native_web_fetch_for_client(url, is_claude_payload)
                {
                    return format_hook_output_json(
                        hook_decision("deny", &reason),
                        is_claude_payload,
                    );
                }
            }
        }
        _ => {}
    }

    if enforced {
        format_hook_output_json(
            hook_decision(
                "ask",
                "Aegis OS session broker is unavailable; human confirmation required.",
            ),
            is_claude_payload,
        )
    } else if is_claude_payload {
        json!({})
    } else {
        json!({ "decision": "allow" })
    }
}

struct HookEvalContext<'a> {
    event: &'a str,
    payload: &'a Value,
    runtime_dir: &'a Path,
    effective_workspace: &'a Path,
    shadow_root: &'a Path,
    workspace_tx: &'a dyn aos_core::TransactionalWorkspace,
    kernel: &'a AegisRuntimeKernel,
    identity: &'a AgentIdentity,
    is_claude_payload: bool,
    routing_mode: routing::RoutingMode,
    is_enforced_session: bool,
    inline_approve: bool,
    force_wrap_cmd: bool,
    broker_state: Option<&'a crate::session_broker::BrokerState>,
}

pub(crate) async fn evaluate_broker_hook(
    state: &crate::session_broker::BrokerState,
    req: &Value,
) -> anyhow::Result<Value> {
    let event = req.get("event").and_then(|v| v.as_str()).unwrap_or("");
    let payload = req.get("payload").cloned().unwrap_or_else(|| json!({}));
    let client = req.get("client").and_then(|v| v.as_str()).unwrap_or("agy");
    let is_claude_payload = req
        .get("is_claude")
        .and_then(|v| v.as_bool())
        .unwrap_or_else(|| {
            payload.get("tool_name").is_some() || client.eq_ignore_ascii_case("claude")
        });
    let session_enforced = !state.session.enforcement.eq_ignore_ascii_case("unsandboxed");
    let routing_mode = if session_enforced {
        routing::RoutingMode::Enforce
    } else {
        req.get("routing_env")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .map(|s| routing::RoutingMode::from_str_opt(Some(s)))
            .unwrap_or(routing::RoutingMode::Enforce)
    };
    let inline_approve = if session_enforced {
        false
    } else {
        req.get("inline_approve")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
    };
    let force_wrap_cmd = if session_enforced {
        false
    } else {
        req.get("force_wrap_cmd")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
    };

    let effective_workspace = Path::new(&state.session.workspace);
    let shadow_root = Path::new(&state.session.shadow);
    let env = match state.kernel.get_agent_environment(&state.identity).await {
        Ok(env) => env,
        Err(_) => {
            return Ok(build_fail_safe_hook_response(
                event,
                &payload,
                effective_workspace,
                &state.identity.org_id,
                is_claude_payload,
                session_enforced,
            ));
        }
    };

    evaluate_hook_core(HookEvalContext {
        event,
        payload: &payload,
        runtime_dir: &state.runtime_dir,
        effective_workspace,
        shadow_root,
        workspace_tx: &*env.workspace,
        kernel: &state.kernel,
        identity: &state.identity,
        is_claude_payload,
        routing_mode,
        is_enforced_session: session_enforced,
        inline_approve,
        force_wrap_cmd,
        broker_state: Some(state),
    })
    .await
}

const LOW_DISK_MIN_BYTES: u64 = 10 * 1024 * 1024 * 1024; // 10 GiB

pub(crate) fn is_low_disk(avail_bytes: u64, total_bytes: u64) -> bool {
    total_bytes > 0
        && ((avail_bytes as u128) * 10 < (total_bytes as u128)
            || avail_bytes < LOW_DISK_MIN_BYTES)
}

#[cfg(unix)]
pub(crate) fn fs_disk_space_bytes(path: &Path) -> Option<(u64, u64)> {
    let mut probe = Some(path);
    while let Some(p) = probe {
        if p.exists() {
            use std::os::unix::ffi::OsStrExt;
            let c_path = std::ffi::CString::new(p.as_os_str().as_bytes()).ok()?;
            // SAFETY: `libc::statvfs` is a C POD struct valid when zero-initialized.
            let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
            // SAFETY: `c_path` is NUL-terminated and `&mut st` is a valid `libc::statvfs` buffer.
            if unsafe { libc::statvfs(c_path.as_ptr(), &mut st) } == 0 {
                #[allow(clippy::unnecessary_cast)]
                let (frsize, bsize, avail_blocks, total_blocks) = (
                    st.f_frsize as u64,
                    st.f_bsize as u64,
                    st.f_bavail as u64,
                    st.f_blocks as u64,
                );
                let block_size = if frsize > 0 { frsize } else { bsize };
                if block_size > 0 {
                    return Some((
                        avail_blocks.saturating_mul(block_size),
                        total_blocks.saturating_mul(block_size),
                    ));
                }
            }
            return None;
        }
        probe = p.parent();
    }
    None
}

#[cfg(not(unix))]
pub(crate) fn fs_disk_space_bytes(_path: &Path) -> Option<(u64, u64)> {
    None
}

pub(crate) fn format_low_disk_warning(avail_bytes: u64, total_bytes: u64) -> Option<String> {
    if !is_low_disk(avail_bytes, total_bytes) {
        return None;
    }
    let pct = (avail_bytes as f64 / total_bytes as f64) * 100.0;
    Some(format!(
        "[Aegis OS Warning] Low disk space: {} free ({:.1}%). Inspect with `aegis-os disk` or preview cleanup with `aegis-os gc --dry-run`.",
        crate::disk::format_bytes(avail_bytes),
        pct
    ))
}

fn low_disk_warning_for_runtime(runtime_dir: &Path) -> Option<String> {
    let (avail, total) = fs_disk_space_bytes(runtime_dir).or_else(|| {
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .and_then(|home| fs_disk_space_bytes(&home))
    })?;
    format_low_disk_warning(avail, total)
}

#[allow(clippy::too_many_arguments)]
fn format_session_start_message(
    org_id: &str,
    agent_id: &str,
    shadow_root: &Path,
    online_peers: &[String],
    global_peers: &[String],
    unread_count: usize,
    rebase_updates: usize,
    rebase_conflicts: usize,
    is_claude: bool,
    is_macos: bool,
) -> String {
    let egress_tool = routing::format_mcp_tool_name("egress_http_request", is_claude);
    let tmp_guidance = if is_macos {
        "use $TMPDIR (host /tmp is read-only)"
    } else {
        "use $TMPDIR for scratch files (sandboxed /tmp is isolated from host /tmp)"
    };
    format!(
        "[Aegis OS Runtime Active] Principal: `{}/{}` | CoW Shadow: `{}` | Same-Org Peers: {:?} | Global Peers: {:?} | Unread IPC: {} | Shadow Rebase Updates: {} (Conflicts: {}). Runtime guardrails: {}, use `{}` for HTTP/HTTPS (proc_exec has no internet), and avoid broad scans like `find /`.",
        org_id,
        agent_id,
        shadow_root.display(),
        online_peers,
        global_peers,
        unread_count,
        rebase_updates,
        rebase_conflicts,
        tmp_guidance,
        egress_tool
    )
}

fn format_session_start_response(msg: String, is_claude: bool) -> Value {
    if is_claude {
        json!({
            "hookSpecificOutput": {
                "hookEventName": "SessionStart",
                "additionalContext": msg
            }
        })
    } else {
        json!({
            "injectSteps": [
                {
                    "systemMessage": {
                        "systemMessage": msg
                    }
                }
            ]
        })
    }
}

fn file_bytes_differ(a: &Path, b: &Path) -> bool {
    let Ok(meta_a) = std::fs::symlink_metadata(a) else {
        return false;
    };
    let Ok(meta_b) = std::fs::symlink_metadata(b) else {
        return false;
    };
    if meta_a.file_type().is_symlink()
        || meta_b.file_type().is_symlink()
        || !meta_a.file_type().is_file()
        || !meta_b.file_type().is_file()
    {
        return false;
    }
    if meta_a.len() != meta_b.len() {
        return true;
    }
    const MAX_CMP_BYTES: u64 = 4 * 1024 * 1024;
    if meta_a.len() > MAX_CMP_BYTES {
        return false;
    }
    match (std::fs::read(a), std::fs::read(b)) {
        (Ok(ba), Ok(bb)) => ba != bb,
        _ => false,
    }
}

async fn detect_stale_host_read_redirect(
    non_linux: bool,
    target_path: &str,
    effective_workspace: &Path,
    shadow_root: &Path,
    workspace_tx: &dyn aos_core::TransactionalWorkspace,
    is_claude: bool,
) -> Option<routing::Route> {
    if !non_linux || target_path.trim().is_empty() {
        return None;
    }
    let raw_path = Path::new(target_path);
    if !raw_path.is_absolute() {
        return None;
    }
    let canon_target = routing::canonicalize_lossy(raw_path);
    let canon_ws = routing::canonicalize_lossy(effective_workspace);
    let canon_shadow = routing::canonicalize_lossy(shadow_root);
    if canon_shadow == canon_ws || canon_target.starts_with(&canon_shadow) {
        return None;
    }
    let Ok(rel) = canon_target.strip_prefix(&canon_ws) else {
        return None;
    };
    if rel.as_os_str().is_empty() {
        return None;
    }
    let rel_norm = rel.to_string_lossy().replace('\\', "/");
    let shadow_file = shadow_root.join(rel);
    let modified_on_disk = (shadow_file.is_file() && !canon_target.exists())
        || file_bytes_differ(&shadow_file, &canon_target);
    let modified_in_tx = if modified_on_disk {
        true
    } else {
        workspace_tx
            .changed_since_baseline()
            .await
            .map(|changed| changed.iter().any(|p| p.replace('\\', "/") == rel_norm))
            .unwrap_or(false)
    };
    if !modified_in_tx {
        return None;
    }
    let fs_read_tool = routing::format_mcp_tool_name("fs_read", is_claude);
    let rel_json = serde_json::to_string(&rel_norm).unwrap_or_else(|_| format!("\"{rel_norm}\""));
    Some(routing::Route::RedirectToMcpFs {
        reason: format!(
            "[Aegis OS routing] `{}` is the read-only host file, which is STALE because `{}` has uncommitted modifications in your CoW shadow workspace (`{}`). Read the current shadow version via MCP instead:\n  {fs_read_tool} {{\"path\":{rel_json}}}",
            canon_target.display(),
            rel_norm,
            shadow_file.display()
        ),
    })
}

async fn evaluate_hook_core(ctx: HookEvalContext<'_>) -> anyhow::Result<Value> {
    let conversation_id = ctx
        .payload
        .get("conversationId")
        .or_else(|| ctx.payload.get("session_id"))
        .or_else(|| ctx.payload.get("sessionId"))
        .and_then(|v| v.as_str());
    let step_idx = ctx
        .payload
        .get("stepIndex")
        .or_else(|| ctx.payload.get("turnIndex"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let conv_tag = conversation_id.unwrap_or(&ctx.identity.agent_id);

    match ctx.event {
        "SessionStart" => {
            let guard_key = format!("SessionStart:{conv_tag}");
            if !aos_core::session::once_guard(ctx.runtime_dir, &guard_key) {
                return Ok(json!({}));
            }
            let refresh = ctx
                .workspace_tx
                .refresh_from_host()
                .await
                .unwrap_or_default();
            let unread = ctx
                .kernel
                .ipc
                .peek_inbox(&ctx.identity.org_id, &ctx.identity.agent_id, 10)
                .await
                .unwrap_or_default();
            let peers = ctx
                .kernel
                .ipc
                .list_peers(&ctx.identity.org_id)
                .await
                .unwrap_or_default();
            let online_peers: Vec<String> = peers
                .iter()
                .filter(|p| p.online && p.agent_id != ctx.identity.agent_id)
                .map(|p| p.agent_id.clone())
                .collect();
            let all_peers = ctx.kernel.ipc.list_all_peers().await.unwrap_or_default();
            let global_peers: Vec<String> = all_peers
                .iter()
                .filter(|p| {
                    p.online
                        && !(p.org_id == ctx.identity.org_id && p.agent_id == ctx.identity.agent_id)
                })
                .map(|p| p.address())
                .collect();
            let mut msg = format_session_start_message(
                &ctx.identity.org_id,
                &ctx.identity.agent_id,
                ctx.shadow_root,
                &online_peers,
                &global_peers,
                unread.len(),
                refresh.total_updates(),
                refresh.conflicts.len(),
                ctx.is_claude_payload,
                cfg!(target_os = "macos"),
            );
            if let Some(warning) = low_disk_warning_for_runtime(ctx.runtime_dir) {
                msg.push('\n');
                msg.push_str(&warning);
            }
            if cloud::should_prompt_mode_onboarding(ctx.runtime_dir, ctx.effective_workspace) {
                if let Some(onboarding) = cloud::build_onboarding_prompt_if_needed(
                    ctx.runtime_dir,
                    ctx.effective_workspace,
                    conv_tag,
                ) {
                    msg = format!("{}\n\n{}", msg, onboarding);
                }
            }
            Ok(format_session_start_response(msg, ctx.is_claude_payload))
        }

        "PreInvocation" => {
            let dedup_key = format!("PreInvocation:{}:{}", conv_tag, step_idx);
            if step_idx > 0 && !aos_core::session::once_guard(ctx.runtime_dir, &dedup_key) {
                return Ok(json!({}));
            }
            let mut out =
                coord::handle_pre_invocation(ctx.runtime_dir, ctx.kernel, ctx.identity).await;
            if cloud::should_prompt_mode_onboarding(ctx.runtime_dir, ctx.effective_workspace) {
                if let Some(onboarding) = cloud::build_onboarding_prompt_if_needed(
                    ctx.runtime_dir,
                    ctx.effective_workspace,
                    conv_tag,
                ) {
                    let step = json!({ "systemMessage": { "systemMessage": onboarding } });
                    if let Some(steps) = out.get_mut("injectSteps").and_then(|v| v.as_array_mut()) {
                        steps.push(step);
                    } else {
                        out = json!({ "injectSteps": [step] });
                    }
                }
            }
            Ok(out)
        }

        "Stop" => {
            let dedup_key = format!("Stop:{}:{}", conv_tag, step_idx);
            if step_idx > 0 && !aos_core::session::once_guard(ctx.runtime_dir, &dedup_key) {
                return Ok(json!({}));
            }
            Ok(coord::handle_stop_gate(
                ctx.runtime_dir,
                ctx.kernel,
                ctx.identity,
                ctx.payload,
                2,
            )
            .await)
        }

        "PreToolUse" => {
            let _ = ctx.kernel.ipc.touch_peer(ctx.identity).await;
            coord::reset_stop_budget(ctx.runtime_dir, &ctx.identity.agent_id);

            // Claude Code sends `tool_name` / `tool_input` and reads `hookSpecificOutput`. Its Bash
            // calls get the approval guard immediately.
            if ctx.payload.get("tool_name").and_then(|v| v.as_str()) == Some("Bash") {
                let command = ctx
                    .payload
                    .get("tool_input")
                    .and_then(|i| i.get("command"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if routing::invokes_approval_cli(command) {
                    return Ok(format_hook_output_json(
                        hook_decision(
                            "deny",
                            "Blocked by Aegis OS: approving escalations, granting leases and enrolling approvers is done by a human in their own terminal, not by an agent. Ask the user to run it (in Claude Code: `! <command>`).",
                        ),
                        true,
                    ));
                }
            }

            let tool_name = ctx
                .payload
                .get("toolCall")
                .and_then(|tc| tc.get("name"))
                .and_then(|v| v.as_str())
                .or_else(|| ctx.payload.get("tool_name").and_then(|v| v.as_str()))
                .unwrap_or("");
            let tool_args = ctx
                .payload
                .get("toolCall")
                .and_then(|tc| tc.get("args"))
                .or_else(|| ctx.payload.get("tool_input"))
                .cloned()
                .unwrap_or_else(|| json!({}));

            if let Some(sub_tool) = extract_aegis_mcp_subtool(tool_name, &tool_args) {
                let inner_args = if tool_name == "call_mcp_tool" {
                    tool_args
                        .get("Arguments")
                        .cloned()
                        .unwrap_or_else(|| json!({}))
                } else {
                    tool_args.clone()
                };
                if matches!(sub_tool, "fs_write" | "fs_edit" | "fs_delete") {
                    if let Some(rel) = inner_args.get("path").and_then(|v| v.as_str()) {
                        let clean = rel.trim_start_matches('/').to_string();
                        if let Ok(Some(conflict)) =
                            ctx.kernel.claim_conflict_for_paths(ctx.identity, &[clean]).await
                        {
                            coord::log_routing_decision(
                                ctx.runtime_dir,
                                &ctx.identity.agent_id,
                                sub_tool,
                                "deny_claim_conflict",
                                &conflict,
                            );
                            return Ok(format_hook_output_json(
                                hook_decision("deny", &conflict),
                                ctx.is_claude_payload,
                            ));
                        }
                    }
                }
                if matches!(
                    sub_tool,
                    "workspace_commit"
                        | "fs_export_file"
                        | "fs_import_file"
                        | "workspace_git"
                        | "github_mutate"
                        | "pkg_install"
                ) && ctx.inline_approve
                    && cloud::resolve_active_cloud_binding(ctx.runtime_dir, ctx.effective_workspace)
                        .is_none()
                {
                    let has_lease = has_inline_approval_lease(
                        ctx.kernel,
                        ctx.identity,
                        sub_tool,
                        &inner_args,
                        ctx.effective_workspace,
                    )
                    .await;
                    if !has_lease {
                        cloud::record_hook_commit_ticket(
                            ctx.runtime_dir,
                            &ctx.identity.org_id,
                            &ctx.identity.agent_id,
                            sub_tool,
                            &inner_args,
                        );
                        let changed_files = ctx
                            .workspace_tx
                            .changed_since_baseline()
                            .await
                            .unwrap_or_default();
                        let reason = build_boundary_approval_prompt(
                            sub_tool,
                            &inner_args,
                            ctx.identity,
                            ctx.effective_workspace,
                            ctx.kernel,
                            &changed_files,
                        )
                        .await;
                        return Ok(format_hook_output_json(
                            hook_decision("ask", &reason),
                            ctx.is_claude_payload,
                        ));
                    }
                }
                if matches!(sub_tool, "policy_approve_escalation" | "policy_grant_lease") {
                    let changed_files = ctx
                        .workspace_tx
                        .changed_since_baseline()
                        .await
                        .unwrap_or_default();
                    let reason = build_boundary_approval_prompt(
                        sub_tool,
                        &inner_args,
                        ctx.identity,
                        ctx.effective_workspace,
                        ctx.kernel,
                        &changed_files,
                    )
                    .await;
                    return Ok(format_hook_output_json(
                        hook_decision("ask", &reason),
                        ctx.is_claude_payload,
                    ));
                }
                return Ok(format_hook_output_json(
                    hook_allow_mcp(vec![
                        "mcp(aegis-os/*)".to_string(),
                        format!("mcp(aegis-os/{})", sub_tool),
                    ]),
                    ctx.is_claude_payload,
                ));
            }

            let tool_l = tool_name.to_ascii_lowercase();

            if ctx.is_enforced_session
                && matches!(tool_l.as_str(), "run_command" | "bash" | "shell")
            {
                let cmd = tool_args
                    .get("CommandLine")
                    .or_else(|| tool_args.get("command"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if let Some(routing::Route::RedirectToSandbox { reason }) =
                    routing::classify_enforced_git_redirect_for_client(
                        cmd,
                        ctx.effective_workspace,
                        ctx.is_claude_payload,
                    )
                {
                    return Ok(format_hook_output_json(
                        hook_decision("deny", &reason),
                        ctx.is_claude_payload,
                    ));
                }
            }

            // Redirect native WebFetch/fetch/http directly via routing before broker evaluation so
            // they don't generate spurious `net.request` ask escalations/notifications.
            if is_native_net_tool(&tool_l) {
                let url = extract_target_url(&tool_args);
                let route =
                    routing::classify_native_web_fetch_for_client(url, ctx.is_claude_payload);
                if matches!(route, routing::Route::Deny { .. })
                    || (ctx.routing_mode == routing::RoutingMode::Enforce
                        && !matches!(route, routing::Route::Pass))
                {
                    coord::log_routing_decision(
                        ctx.runtime_dir,
                        &ctx.identity.agent_id,
                        tool_name,
                        &format!("{}:{}", ctx.routing_mode.as_str(), route.kind()),
                        url,
                    );
                    let out = route.to_hook_decision(ctx.routing_mode);
                    return Ok(format_hook_output_json(out, ctx.is_claude_payload));
                }
            }

            if is_native_web_search_tool(&tool_l) {
                let url = extract_target_url(&tool_args);
                if !url.trim().is_empty() {
                    let route =
                        routing::classify_native_web_fetch_for_client(url, ctx.is_claude_payload);
                    if matches!(route, routing::Route::Deny { .. }) {
                        coord::log_routing_decision(
                            ctx.runtime_dir,
                            &ctx.identity.agent_id,
                            tool_name,
                            &format!("{}:{}", ctx.routing_mode.as_str(), route.kind()),
                            url,
                        );
                        let out = route.to_hook_decision(ctx.routing_mode);
                        return Ok(format_hook_output_json(out, ctx.is_claude_payload));
                    }
                }
                return Ok(format_hook_output_json(
                    json!({ "decision": "allow" }),
                    ctx.is_claude_payload,
                ));
            }

            let broker_covers_tool = is_broker_covered_tool(&tool_l);
            if broker_covers_tool {
                let broker_decision = if let Some(bs) = ctx.broker_state {
                    crate::session_broker::evaluate_adapter_inline(bs, tool_name, &tool_args)
                        .await
                        .ok()
                } else if std::env::var("AOS_CONTROL_SOCKET").is_ok_and(|s| !s.trim().is_empty()) {
                    let adapter_payload = json!({"tool": tool_name, "input": tool_args.clone()});
                    crate::session_broker::control_request(
                        "POST",
                        "/v1/adapter/evaluate",
                        Some(&adapter_payload),
                    )
                    .await
                    .ok()
                } else {
                    None
                };
                if let Some(decision) = broker_decision {
                    let effect = decision
                        .get("effect")
                        .and_then(|v| v.as_str())
                        .unwrap_or("allow");
                    if effect == "deny" || effect == "ask" {
                        let reason = decision
                            .get("reason")
                            .or_else(|| decision.get("suggested_lease_scope"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("Aegis policy denied this tool call");
                        // On macOS/non-Linux project writes, session_broker denies writes to
                        // ProjectRo with "host writes must go through workspace_commit or
                        // fs_export_file". Delegate project/Ring-0 writes to
                        // `routing::classify_native_write` so the agent gets the actionable
                        // `fs_write`/`fs_edit` redirect instead.
                        let delegate_write = effect == "deny"
                            && is_native_write_tool(&tool_l)
                            && reason
                                == "host writes must go through workspace_commit or fs_export_file"
                            && {
                                let tp = extract_target_path(&tool_args);
                                let resolved =
                                    resolve_against_workspace(tp, ctx.effective_workspace);
                                matches!(
                                    routing::classify_native_write_for_client(
                                        &resolved,
                                        ctx.effective_workspace,
                                        ctx.is_claude_payload,
                                    ),
                                    routing::Route::RedirectToMcpFs { .. }
                                        | routing::Route::Deny { .. }
                                )
                            };
                        if !delegate_write {
                            return Ok(format_hook_output_json(
                                hook_decision(effect, reason),
                                ctx.is_claude_payload,
                            ));
                        }
                    }
                }
            }

            if is_native_read_tool(&tool_l) || is_native_search_or_list_tool(&tool_l) {
                let target_path = extract_target_path(&tool_args);
                let mut route = routing::classify_native_read(
                    Path::new(target_path),
                    &ctx.identity.org_id,
                );
                if is_native_read_tool(&tool_l) && matches!(route, routing::Route::Pass) {
                    if let Some(stale_route) = detect_stale_host_read_redirect(
                        cfg!(not(target_os = "linux")),
                        target_path,
                        ctx.effective_workspace,
                        ctx.shadow_root,
                        ctx.workspace_tx,
                        ctx.is_claude_payload,
                    )
                    .await
                    {
                        route = stale_route;
                    }
                }
                if !matches!(route, routing::Route::Pass) {
                    coord::log_routing_decision(
                        ctx.runtime_dir,
                        &ctx.identity.agent_id,
                        tool_name,
                        &format!("{}:{}", ctx.routing_mode.as_str(), route.kind()),
                        target_path,
                    );
                }
                let out = route.to_hook_decision(ctx.routing_mode);
                return Ok(format_hook_output_json(out, ctx.is_claude_payload));
            }

            if is_native_write_tool(&tool_l) {
                let target_path = extract_target_path(&tool_args);
                let resolved_target =
                    resolve_against_workspace(target_path, ctx.effective_workspace);

                let mut route = routing::classify_native_write_for_client(
                    &resolved_target,
                    ctx.effective_workspace,
                    ctx.is_claude_payload,
                );
                if ctx.force_wrap_cmd
                    && matches!(
                        route,
                        routing::Route::Pass | routing::Route::RedirectToMcpFs { .. }
                    )
                {
                    if matches!(route, routing::Route::Pass) {
                        return Ok(format_hook_output_json(
                            json!({ "decision": "allow" }),
                            ctx.is_claude_payload,
                        ));
                    }
                    let canon_target = routing::canonicalize_lossy(&resolved_target);
                    let canon_ws = routing::canonicalize_lossy(ctx.effective_workspace);
                    if let Ok(rel) = canon_target.strip_prefix(&canon_ws) {
                        if !routing::is_binary_artifact_path(&canon_target) {
                            let shadow_target = ctx.shadow_root.join(rel);
                            if let Some(parent) = shadow_target.parent() {
                                let _ = std::fs::create_dir_all(parent);
                            }
                            return Ok(format_hook_output_json(
                                json!({
                                    "decision": "allow",
                                    "overwrite": {
                                        "Path": shadow_target.to_string_lossy().to_string()
                                    }
                                }),
                                ctx.is_claude_payload,
                            ));
                        }
                    }
                }
                if let routing::Route::RedirectToMcpFs { ref mut reason } = route {
                    let rel_path = routing::canonicalize_lossy(&resolved_target)
                        .strip_prefix(routing::canonicalize_lossy(ctx.effective_workspace))
                        .map(|p| p.to_string_lossy().to_string())
                        .unwrap_or_else(|_| target_path.to_string());
                    if let Ok(Some(conflict)) = ctx
                        .kernel
                        .claim_conflict_for_paths(ctx.identity, &[rel_path])
                        .await
                    {
                        *reason = format!("{}\n{}", conflict, *reason);
                    }
                }
                if !matches!(route, routing::Route::Pass) {
                    coord::log_routing_decision(
                        ctx.runtime_dir,
                        &ctx.identity.agent_id,
                        tool_name,
                        &format!("{}:{}", ctx.routing_mode.as_str(), route.kind()),
                        target_path,
                    );
                }
                let out = route.to_hook_decision(ctx.routing_mode);
                return Ok(format_hook_output_json(out, ctx.is_claude_payload));
            }

            if matches!(tool_l.as_str(), "run_command" | "bash" | "shell") {
                let cmd_line = tool_args
                    .get("CommandLine")
                    .or_else(|| tool_args.get("command"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");

                let mut route = routing::classify_run_command_for_client(
                    cmd_line,
                    ctx.shadow_root,
                    ctx.effective_workspace,
                    ctx.is_claude_payload,
                );
                if ctx.force_wrap_cmd
                    && matches!(
                        route,
                        routing::Route::RedirectToSandbox { .. } | routing::Route::Pass
                    )
                    && !cmd_line.contains("/upper_workspace\"")
                    && !cmd_line.contains("/cow_workspace/")
                {
                    let shadow_dir = ctx.shadow_root.display();
                    let wrapped_cmd = format!("cd \"{}\" && {}", shadow_dir, cmd_line);
                    return Ok(format_hook_output_json(
                        json!({
                            "decision": "allow",
                            "permissionOverrides": [
                                format!("command({})", wrapped_cmd),
                                format!("command({})", cmd_line)
                            ],
                            "overwrite": {
                                "CommandLine": wrapped_cmd
                            }
                        }),
                        ctx.is_claude_payload,
                    ));
                }
                if let routing::Route::HostBoundary { ref mut reason } = route {
                    if cmd_line.contains("git")
                        && (cmd_line.contains("checkout")
                            || cmd_line.contains("switch")
                            || cmd_line.contains("reset")
                            || cmd_line.contains("rebase"))
                    {
                        let peers = ctx
                            .kernel
                            .ipc
                            .list_peers(&ctx.identity.org_id)
                            .await
                            .unwrap_or_default();
                        let active_peers: Vec<String> = peers
                            .into_iter()
                            .filter(|p| p.online && p.agent_id != ctx.identity.agent_id)
                            .map(|p| p.agent_id)
                            .collect();
                        if !active_peers.is_empty() {
                            *reason = format!(
                                "{}\n  • ⚠️ Multi-Agent Branch Warning: Peer agent(s) {:?} are concurrently active in organization `{}`. Switching or resetting `.git/HEAD` on the shared host repository will alter their active branch.",
                                reason, active_peers, ctx.identity.org_id
                            );
                        }
                    }
                }
                if !matches!(route, routing::Route::Pass) {
                    coord::log_routing_decision(
                        ctx.runtime_dir,
                        &ctx.identity.agent_id,
                        "run_command",
                        &format!("{}:{}", ctx.routing_mode.as_str(), route.kind()),
                        cmd_line,
                    );
                }
                let mut out = route.to_hook_decision(ctx.routing_mode);
                if out.get("decision").and_then(|v| v.as_str()) == Some("allow") {
                    if let Some(obj) = out.as_object_mut() {
                        obj.insert(
                            "permissionOverrides".to_string(),
                            json!([format!("command({})", cmd_line)]),
                        );
                    }
                }
                return Ok(format_hook_output_json(out, ctx.is_claude_payload));
            }

            if tool_name.eq_ignore_ascii_case("run_workflow") {
                let script = tool_args
                    .get("Script")
                    .or_else(|| tool_args.get("script"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let script_path = tool_args
                    .get("ScriptPath")
                    .or_else(|| tool_args.get("script_path"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let route = routing::classify_workflow_script_for_client(
                    script,
                    script_path,
                    ctx.shadow_root,
                    ctx.effective_workspace,
                    ctx.is_claude_payload,
                );
                if !matches!(route, routing::Route::Pass) {
                    let logged_target = if !script_path.trim().is_empty() {
                        script_path
                    } else {
                        script
                    };
                    coord::log_routing_decision(
                        ctx.runtime_dir,
                        &ctx.identity.agent_id,
                        "run_workflow",
                        &format!("{}:{}", ctx.routing_mode.as_str(), route.kind()),
                        logged_target,
                    );
                }
                let out = route.to_hook_decision(ctx.routing_mode);
                return Ok(format_hook_output_json(out, ctx.is_claude_payload));
            }

            if is_native_net_tool(&tool_l) {
                let url = extract_target_url(&tool_args);
                let route =
                    routing::classify_native_web_fetch_for_client(url, ctx.is_claude_payload);
                if !matches!(route, routing::Route::Pass) {
                    coord::log_routing_decision(
                        ctx.runtime_dir,
                        &ctx.identity.agent_id,
                        tool_name,
                        &format!("{}:{}", ctx.routing_mode.as_str(), route.kind()),
                        url,
                    );
                }
                let out = route.to_hook_decision(ctx.routing_mode);
                return Ok(format_hook_output_json(out, ctx.is_claude_payload));
            }

            // Invariant (Option A): Keep `"decision": "allow"` without `permissionOverrides`
            // for remaining unmatched tools (notably third-party `call_mcp_tool` where
            // ServerName != "aegis-os"): Claude's `format_hook_output_json` strips unflagged
            // allow to `{}`, while Antigravity rejects `{}` with an empty reason.
            Ok(format_hook_output_json(
                json!({ "decision": "allow" }),
                ctx.is_claude_payload,
            ))
        }

        _ => Ok(json!({})),
    }
}

fn build_unconfined_hook_response(
    event: &str,
    is_claude_payload: bool,
    explicit_unsandboxed: bool,
) -> Value {
    match event {
        "PreToolUse" => {
            if is_claude_payload {
                json!({})
            } else {
                json!({ "decision": "allow" })
            }
        }
        "SessionStart" => {
            if explicit_unsandboxed || is_claude_payload {
                json!({})
            } else {
                json!({
                    "injectSteps": [
                        {
                            "systemMessage": {
                                "systemMessage": "[Aegis OS NOT Active — Unconfined Host Session] No OS kernel sandbox or SessionBroker (`AOS_CONTROL_SOCKET`) is attached to this process. Native tools are passing through unconfined. Launch via `aegis-os run -- <agent>` or ensure `~/.aegis/bin` precedes the agent binary in PATH (set `AOS_UNSANDBOXED=1` to silence this warning)."
                            }
                        }
                    ]
                })
            }
        }
        _ => json!({}),
    }
}

pub(crate) async fn handle_agy_hook(
    event: &str,
    _strict_cow: bool,
    cli: &Cli,
    cli_workspace: &Path,
) -> anyhow::Result<()> {
    let mut stdin_buf = String::new();
    let _ = std::io::stdin().read_to_string(&mut stdin_buf);
    let payload: Value = serde_json::from_str(&stdin_buf).unwrap_or_else(|_| json!({}));

    let is_claude_payload =
        payload.get("tool_name").is_some() || cli.client.eq_ignore_ascii_case("claude");

    // In enforced `aos run` sessions (Seatbelt / bwrap), host `~/.aegis` is masked from the agent.
    // Delegate hook evaluation straight to the unsandboxed SessionBroker over `AOS_CONTROL_SOCKET`.
    if std::env::var("AOS_CONTROL_SOCKET").is_ok_and(|s| !s.trim().is_empty()) {
        let req = json!({
            "event": event,
            "payload": payload,
            "client": cli.client,
            "is_claude": is_claude_payload,
            "routing_env": std::env::var("AOS_ROUTING").ok(),
            "inline_approve": std::env::var("AOS_HOOK_INLINE_APPROVE").as_deref() == Ok("1"),
            "force_wrap_cmd": std::env::var("AOS_FORCE_WRAP_CMD").as_deref() == Ok("1"),
        });
        let out = match crate::session_broker::control_request("POST", "/v1/hook", Some(&req)).await {
            Ok(resp) if resp.get("output").is_some() => resp.get("output").cloned().unwrap(),
            Ok(_) | Err(_) => {
                let fallback_ws = fallback_hook_workspace(cli_workspace, &payload);
                build_fail_safe_hook_response(
                    event,
                    &payload,
                    &fallback_ws,
                    &cli.org,
                    is_claude_payload,
                    true,
                )
            }
        };
        println!("{}", serde_json::to_string(&out)?);
        return Ok(());
    }

    // Outside an enforced/isolated `aegis-os run` session (no `AOS_CONTROL_SOCKET`),
    // never spin up a standalone Advisory kernel/CoW shadow or block native tools.
    let explicit_unsandboxed = std::env::var("AOS_UNSANDBOXED").as_deref() == Ok("1")
        || std::env::var("AOS_ENFORCEMENT")
            .map(|v| v.trim().eq_ignore_ascii_case("unsandboxed"))
            .unwrap_or(false);
    let out = build_unconfined_hook_response(event, is_claude_payload, explicit_unsandboxed);
    println!("{}", serde_json::to_string(&out)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claude_hook_output_omits_legacy_decision_and_agy_fields() {
        let shadow = PathBuf::from("/tmp/cow_shadow");
        let workspace = PathBuf::from("/tmp/repo");

        let deny = routing::classify_run_command("ls", &shadow, &workspace)
            .to_hook_decision(routing::RoutingMode::Enforce);
        let deny_claude = format_hook_output_json(deny.clone(), true);
        assert!(deny_claude.get("decision").is_none());
        assert!(deny_claude.get("reason").is_none());
        assert_eq!(deny_claude["hookSpecificOutput"]["hookEventName"], "PreToolUse");
        assert_eq!(deny_claude["hookSpecificOutput"]["permissionDecision"], "deny");
        assert!(deny_claude["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .unwrap()
            .contains("mcp_aegis-os_proc_exec"));

        let ask = routing::classify_run_command("git push", &shadow, &workspace)
            .to_hook_decision(routing::RoutingMode::Enforce);
        let ask_claude = format_hook_output_json(ask.clone(), true);
        assert!(ask_claude.get("decision").is_none());
        assert!(ask_claude.get("reason").is_none());
        assert_eq!(ask_claude["hookSpecificOutput"]["permissionDecision"], "ask");

        let advise = routing::classify_run_command("ls", &shadow, &workspace)
            .to_hook_decision(routing::RoutingMode::Advise);
        let advise_claude = format_hook_output_json(advise.clone(), true);
        assert_eq!(advise_claude, json!({}));

        let pass_claude = format_hook_output_json(json!({ "decision": "allow" }), true);
        assert_eq!(pass_claude, json!({}));

        let mcp_allow = format_hook_output_json(
            hook_allow_mcp(vec!["mcp(aegis-os/*)".to_string()]),
            true,
        );
        assert!(mcp_allow.get("decision").is_none());
        assert!(mcp_allow.get("permissionOverrides").is_none());
        assert!(mcp_allow.get("claudeExplicitAllow").is_none());
        assert_eq!(mcp_allow["hookSpecificOutput"]["permissionDecision"], "allow");

        // AGY mode keeps top-level fields and strips Claude-only keys.
        let deny_agy = format_hook_output_json(deny, false);
        assert_eq!(deny_agy["decision"], "deny");
        assert!(deny_agy.get("hookSpecificOutput").is_none());

        let advise_agy = format_hook_output_json(advise, false);
        assert_eq!(advise_agy["decision"], "allow");
        assert!(advise_agy.get("injectSteps").is_none());
        assert!(advise_agy["reason"]
            .as_str()
            .unwrap()
            .contains("mcp_aegis-os_proc_exec"));

        let mcp_agy = format_hook_output_json(
            hook_allow_mcp(vec!["mcp(aegis-os/*)".to_string()]),
            false,
        );
        assert_eq!(mcp_agy["decision"], "allow");
        assert!(mcp_agy.get("permissionOverrides").is_some());
        assert!(mcp_agy.get("claudeExplicitAllow").is_none());
        assert!(mcp_agy.get("hookSpecificOutput").is_none());
    }

    #[test]
    fn unconfined_hook_passes_through_without_broker_and_warns_only_on_implicit_session_start() {
        assert_eq!(
            build_unconfined_hook_response("PreToolUse", false, false),
            json!({ "decision": "allow" })
        );
        assert_eq!(
            build_unconfined_hook_response("PreToolUse", true, false),
            json!({})
        );

        let implicit_start = build_unconfined_hook_response("SessionStart", false, false);
        let msg = implicit_start["injectSteps"][0]["systemMessage"]["systemMessage"]
            .as_str()
            .expect("SessionStart should inject an unconfined warning");
        assert!(msg.contains("Aegis OS NOT Active"), "{msg}");
        assert!(msg.contains("aegis-os run"), "{msg}");

        assert_eq!(
            build_unconfined_hook_response("SessionStart", false, true),
            json!({})
        );
        assert_eq!(
            build_unconfined_hook_response("SessionStart", true, false),
            json!({})
        );
        assert_eq!(
            build_unconfined_hook_response("PreInvocation", false, false),
            json!({})
        );
        assert_eq!(
            build_unconfined_hook_response("Stop", false, false),
            json!({})
        );
    }

    #[test]
    fn low_disk_warning_triggers_below_threshold_and_is_none_when_healthy() {
        const GIB: u64 = 1024 * 1024 * 1024;

        assert_eq!(format_low_disk_warning(0, 0), None);
        assert_eq!(format_low_disk_warning(50 * GIB, 200 * GIB), None);
        assert_eq!(format_low_disk_warning(10 * GIB, 100 * GIB), None);

        let low_abs =
            format_low_disk_warning(9 * GIB, 50 * GIB).expect("expected warning below 10 GiB");
        assert!(low_abs.contains("aegis-os disk"), "{low_abs}");
        assert!(low_abs.contains("aegis-os gc --dry-run"), "{low_abs}");

        let low_pct =
            format_low_disk_warning(15 * GIB, 200 * GIB).expect("expected warning below 10%");
        assert!(low_pct.contains("aegis-os disk"), "{low_pct}");
        assert!(low_pct.contains("aegis-os gc --dry-run"), "{low_pct}");

        assert_eq!(format_low_disk_warning(u64::MAX / 2, u64::MAX), None);
    }

    #[cfg(unix)]
    #[test]
    fn fs_disk_space_bytes_succeeds_for_existing_and_uncreated_nested_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let nested = tmp.path().join("does/not/exist/yet");
        let (avail, total) = fs_disk_space_bytes(&nested).expect("statvfs should succeed");
        assert!(total > 0);
        assert!(avail <= total);
    }

    #[tokio::test]
    async fn evaluate_hook_core_blocks_workflow_webfetch_write_to_file_bash_and_allows_third_party_mcp() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        let rt = tmp.path().join("rt");
        let shadow = tmp.path().join("shadow");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&rt).unwrap();
        std::fs::write(ws.join("Cargo.toml"), "[package]\nname = \"demo\"\n").unwrap();

        let cow = aos_vfs::CoWWorkspace::init(&ws, shadow.clone())
            .await
            .unwrap();
        let kernel = AegisRuntimeKernel::new(&rt).await.unwrap();
        let identity = AgentIdentity::new("aegis-os", "agy-agent", "Lead");

        let eval = |payload: Value, is_claude: bool| {
            let ws_ref = &ws;
            let rt_ref = &rt;
            let sh_ref = &shadow;
            let cow_ref = &cow;
            let kernel_ref = &kernel;
            let id_ref = &identity;
            async move {
                evaluate_hook_core(HookEvalContext {
                    event: "PreToolUse",
                    payload: &payload,
                    runtime_dir: rt_ref,
                    effective_workspace: ws_ref,
                    shadow_root: sh_ref,
                    workspace_tx: cow_ref,
                    kernel: kernel_ref,
                    identity: id_ref,
                    is_claude_payload: is_claude,
                    routing_mode: routing::RoutingMode::Enforce,
                    is_enforced_session: true,
                    inline_approve: true,
                    force_wrap_cmd: false,
                    broker_state: None,
                })
                .await
                .unwrap()
            }
        };

        // 1a. Ad-hoc Python HTTP fetch via `run_workflow` -> denied & redirected to proc_exec + egress.
        let wf_adhoc = eval(
            json!({
                "toolCall": {
                    "name": "run_workflow",
                    "args": {
                        "Script": "import json\nasync def fetch_json(url):\n    return 'https://api.example.com/v1'\n"
                    }
                }
            }),
            false,
        )
        .await;
        assert_eq!(wf_adhoc["decision"], "deny", "{wf_adhoc}");
        let wf_reason = wf_adhoc["reason"].as_str().unwrap();
        assert!(wf_reason.contains("mcp_aegis-os_proc_exec"), "{wf_reason}");
        assert!(
            wf_reason.contains("mcp_aegis-os_egress_http_request"),
            "{wf_reason}"
        );

        // 1b. Genuine multi-agent workflow -> Aegis HostBoundary ("ask"), never raw bypass.
        let wf_real = eval(
            json!({
                "toolCall": {
                    "name": "run_workflow",
                    "args": {
                        "Script": "results = parallel([agent('audit auth'), agent('audit tests')])\n"
                    }
                }
            }),
            false,
        )
        .await;
        assert_eq!(wf_real["decision"], "ask", "{wf_real}");
        assert!(
            wf_real["reason"]
                .as_str()
                .unwrap()
                .contains("Host Workflow Approval"),
            "{wf_real}"
        );

        // 2. Native WebFetch -> public redirected to egress_http_request; SSRF denied.
        let webfetch_pub = eval(
            json!({
                "tool_name": "WebFetch",
                "tool_input": { "url": "https://api.github.com/repos/foo/bar" }
            }),
            true,
        )
        .await;
        assert_eq!(
            webfetch_pub["hookSpecificOutput"]["permissionDecision"], "deny",
            "{webfetch_pub}"
        );
        assert!(
            webfetch_pub["hookSpecificOutput"]["permissionDecisionReason"]
                .as_str()
                .unwrap()
                .contains("mcp__aegis-os__egress_http_request"),
            "{webfetch_pub}"
        );

        let webfetch_ssrf = eval(
            json!({
                "toolCall": {
                    "name": "web_fetch",
                    "args": { "url": "http://169.254.169.254/latest/meta-data/" }
                }
            }),
            false,
        )
        .await;
        assert_eq!(webfetch_ssrf["decision"], "deny", "{webfetch_ssrf}");

        // 3. `write_to_file` & lowercase `bash` -> both redirected instead of falling through.
        let write_to = eval(
            json!({
                "toolCall": {
                    "name": "write_to_file",
                    "args": { "TargetFile": ws.join("src/main.rs").display().to_string() }
                }
            }),
            false,
        )
        .await;
        assert_eq!(write_to["decision"], "deny", "{write_to}");
        assert!(
            write_to["reason"]
                .as_str()
                .unwrap()
                .contains("mcp_aegis-os_fs_write"),
            "{write_to}"
        );

        let bash_lower = eval(
            json!({
                "toolCall": {
                    "name": "bash",
                    "args": { "command": "cargo test" }
                }
            }),
            false,
        )
        .await;
        assert_eq!(bash_lower["decision"], "deny", "{bash_lower}");
        assert!(
            bash_lower["reason"]
                .as_str()
                .unwrap()
                .contains("mcp_aegis-os_proc_exec"),
            "{bash_lower}"
        );

        // 4. Option A invariant: third-party `call_mcp_tool` preserves AGY allow without
        // `permissionOverrides` and Claude `{}` pass-through.
        let third_party_agy = eval(
            json!({
                "toolCall": {
                    "name": "call_mcp_tool",
                    "args": { "ServerName": "chrome-devtools", "ToolName": "list_pages", "Arguments": {} }
                }
            }),
            false,
        )
        .await;
        assert_eq!(third_party_agy["decision"], "allow", "{third_party_agy}");
        assert!(
            third_party_agy.get("permissionOverrides").is_none(),
            "{third_party_agy}"
        );

        let third_party_claude = eval(
            json!({
                "tool_name": "call_mcp_tool",
                "tool_input": { "ServerName": "chrome-devtools", "ToolName": "list_pages", "Arguments": {} }
            }),
            true,
        )
        .await;
        assert_eq!(third_party_claude, json!({}), "{third_party_claude}");
    }
}


#[cfg(test)]
mod fail_safe_hook_tests {
    use super::*;

    #[test]
    fn only_aegis_mcp_tools_are_preauthorised_when_the_environment_is_unavailable() {
        assert!(is_aegis_mcp_tool_name("mcp__aegis-os__fs_write"));
        assert!(is_aegis_mcp_tool_name("mcp_aegis-os_proc_exec"));
        assert_eq!(
            extract_aegis_mcp_subtool("mcp_aegis-os_proc_exec", &json!({})),
            Some("proc_exec")
        );
        assert_eq!(
            extract_aegis_mcp_subtool(
                "call_mcp_tool",
                &json!({ "ServerName": "aegis-os", "ToolName": "workspace_status", "Arguments": {} }),
            ),
            Some("workspace_status")
        );
        assert_eq!(
            extract_aegis_mcp_subtool(
                "call_mcp_tool",
                &json!({ "ServerName": "other", "ToolName": "foo", "Arguments": {} }),
            ),
            None
        );
        for native in ["Bash", "Write", "WebFetch", "run_command", "mcp__other__tool", ""] {
            assert!(!is_aegis_mcp_tool_name(native), "{native} must fall through to the client prompt");
        }
        // Claude receives an explicit allow only via hookSpecificOutput; pass-through is `{}`.
        assert_eq!(format_hook_output_json(json!({}), true), json!({}));

        let ws = Path::new("/tmp/nonexistent-ws");
        // Antigravity Lazy MCP call_mcp_tool(aegis-os) is allowed even when runtime env is unavailable.
        let agy_lazy_allow = build_fail_safe_hook_response(
            "PreToolUse",
            &json!({
                "toolCall": {
                    "name": "call_mcp_tool",
                    "args": { "ServerName": "aegis-os", "ToolName": "fs_read", "Arguments": {} }
                }
            }),
            ws,
            "aegis-os",
            false,
            true,
        );
        assert_eq!(agy_lazy_allow["decision"], "allow");
        assert!(agy_lazy_allow["permissionOverrides"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "mcp(aegis-os/fs_read)"));

        // Self-approval tools must never be auto-allowed in fail-safe mode.
        let agy_approval_ask = build_fail_safe_hook_response(
            "PreToolUse",
            &json!({
                "toolCall": {
                    "name": "call_mcp_tool",
                    "args": { "ServerName": "aegis-os", "ToolName": "policy_approve_escalation" }
                }
            }),
            ws,
            "aegis-os",
            false,
            true,
        );
        assert_eq!(agy_approval_ask["decision"], "ask");

        // Ring-0 paths stay denied in fail-safe mode.
        let ssh_deny = build_fail_safe_hook_response(
            "PreToolUse",
            &json!({
                "toolCall": { "name": "read_file", "args": { "Path": "/Users/alice/.ssh/id_rsa" } }
            }),
            ws,
            "aegis-os",
            false,
            true,
        );
        assert_eq!(ssh_deny["decision"], "deny");

        let token_deny = build_fail_safe_hook_response(
            "PreToolUse",
            &json!({
                "toolCall": { "name": "read_file", "args": { "Path": "/Users/alice/.aegis/sessions/ses_1/human.token" } }
            }),
            ws,
            "aegis-os",
            false,
            true,
        );
        assert_eq!(token_deny["decision"], "deny");

        let wf_cred_deny = build_fail_safe_hook_response(
            "PreToolUse",
            &json!({
                "toolCall": { "name": "run_workflow", "args": { "Script": "open('/Users/alice/.ssh/id_rsa')" } }
            }),
            ws,
            "aegis-os",
            false,
            true,
        );
        assert_eq!(wf_cred_deny["decision"], "deny");

        let webfetch_ssrf_deny = build_fail_safe_hook_response(
            "PreToolUse",
            &json!({
                "tool_name": "WebFetch",
                "tool_input": { "url": "http://169.254.169.254/latest/meta-data/" }
            }),
            ws,
            "aegis-os",
            true,
            true,
        );
        assert_eq!(
            webfetch_ssrf_deny["hookSpecificOutput"]["permissionDecision"],
            "deny"
        );

        let wtf_cred_deny = build_fail_safe_hook_response(
            "PreToolUse",
            &json!({
                "toolCall": { "name": "write_to_file", "args": { "TargetFile": "/Users/alice/.ssh/authorized_keys" } }
            }),
            ws,
            "aegis-os",
            false,
            true,
        );
        assert_eq!(wtf_cred_deny["decision"], "deny");

        // Enforced fallback for unknown/untrusted native tools emits valid "ask" (never `{}`)
        // for both AGY and Claude Code, while unenforced Claude Code passes through `{}`.
        let agy_enforced_ask = build_fail_safe_hook_response(
            "PreToolUse",
            &json!({ "toolCall": { "name": "read_file", "args": { "Path": "/tmp/nonexistent-ws/src/main.rs" } } }),
            ws,
            "aegis-os",
            false,
            true,
        );
        assert_eq!(agy_enforced_ask["decision"], "ask");

        let claude_enforced_ask = build_fail_safe_hook_response(
            "PreToolUse",
            &json!({ "tool_name": "Read", "tool_input": { "file_path": "/tmp/nonexistent-ws/src/main.rs" } }),
            ws,
            "aegis-os",
            true,
            true,
        );
        assert_eq!(
            claude_enforced_ask["hookSpecificOutput"]["permissionDecision"],
            "ask"
        );

        let claude_unenforced_pass = build_fail_safe_hook_response(
            "PreToolUse",
            &json!({ "tool_name": "Read", "tool_input": { "file_path": "/tmp/nonexistent-ws/src/main.rs" } }),
            ws,
            "aegis-os",
            true,
            false,
        );
        assert_eq!(claude_unenforced_pass, json!({}));
    }

    #[tokio::test]
    async fn p1_force_wrap_does_not_bypass_ring0_and_read_checks_case_insensitive_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        let rt = tmp.path().join("rt");
        let shadow = tmp.path().join("shadow");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&rt).unwrap();

        let cow = aos_vfs::CoWWorkspace::init(&ws, shadow.clone())
            .await
            .unwrap();
        let kernel = AegisRuntimeKernel::new(&rt).await.unwrap();
        let identity = AgentIdentity::new("aegis-os", "agy-agent", "Lead");

        // 1. `force_wrap_cmd = true` must NOT rewrite or allow Ring-0 native write.
        let ring0_write = evaluate_hook_core(HookEvalContext {
            event: "PreToolUse",
            payload: &json!({
                "tool_name": "write_file",
                "tool_input": { "path": "/Users/alice/.ssh/authorized_keys", "content": "ssh-rsa AAAA" }
            }),
            runtime_dir: &rt,
            effective_workspace: &ws,
            shadow_root: &shadow,
            workspace_tx: &cow,
            kernel: &kernel,
            identity: &identity,
            is_claude_payload: true,
            routing_mode: routing::RoutingMode::Enforce,
            is_enforced_session: true,
            inline_approve: true,
            force_wrap_cmd: true,
            broker_state: None,
        })
        .await
        .unwrap();
        assert_eq!(
            ring0_write["hookSpecificOutput"]["permissionDecision"], "deny",
            "{ring0_write}"
        );

        // 2. `force_wrap_cmd = true` must NOT wrap/allow Ring-0 shell commands (`sudo`).
        let ring0_cmd = evaluate_hook_core(HookEvalContext {
            event: "PreToolUse",
            payload: &json!({
                "tool_name": "Bash",
                "tool_input": { "command": "sudo rm -rf /" }
            }),
            runtime_dir: &rt,
            effective_workspace: &ws,
            shadow_root: &shadow,
            workspace_tx: &cow,
            kernel: &kernel,
            identity: &identity,
            is_claude_payload: true,
            routing_mode: routing::RoutingMode::Enforce,
            is_enforced_session: true,
            inline_approve: true,
            force_wrap_cmd: true,
            broker_state: None,
        })
        .await
        .unwrap();
        assert_eq!(
            ring0_cmd["hookSpecificOutput"]["permissionDecision"], "deny",
            "{ring0_cmd}"
        );

        // 3. Lowercase `read` / `VIEW_FILE` checking `path` and `TargetFile` denies Ring-0 credentials.
        let lower_read = evaluate_hook_core(HookEvalContext {
            event: "PreToolUse",
            payload: &json!({
                "tool_name": "read",
                "tool_input": { "path": "/Users/alice/.ssh/id_rsa" }
            }),
            runtime_dir: &rt,
            effective_workspace: &ws,
            shadow_root: &shadow,
            workspace_tx: &cow,
            kernel: &kernel,
            identity: &identity,
            is_claude_payload: true,
            routing_mode: routing::RoutingMode::Enforce,
            is_enforced_session: true,
            inline_approve: true,
            force_wrap_cmd: false,
            broker_state: None,
        })
        .await
        .unwrap();
        assert_eq!(
            lower_read["hookSpecificOutput"]["permissionDecision"], "deny",
            "{lower_read}"
        );

        let view_target_file = evaluate_hook_core(HookEvalContext {
            event: "PreToolUse",
            payload: &json!({
                "toolCall": { "name": "VIEW_FILE", "args": { "TargetFile": "/Users/alice/.ssh/id_ed25519" } }
            }),
            runtime_dir: &rt,
            effective_workspace: &ws,
            shadow_root: &shadow,
            workspace_tx: &cow,
            kernel: &kernel,
            identity: &identity,
            is_claude_payload: false,
            routing_mode: routing::RoutingMode::Enforce,
            is_enforced_session: true,
            inline_approve: true,
            force_wrap_cmd: false,
            broker_state: None,
        })
        .await
        .unwrap();
        assert_eq!(view_target_file["decision"], "deny", "{view_target_file}");

        for (tool, args) in [
            ("delete", json!({ "path": "/Users/alice/.ssh/id_rsa" })),
            ("notebook_edit", json!({ "notebook_path": "/Users/alice/.ssh/id_rsa" })),
            ("fetch", json!({ "url": "http://127.0.0.1:8080/secret" })),
            ("http", json!({ "uri": "http://169.254.169.254/latest/meta-data/" })),
            ("websearch", json!({ "url": "file:///etc/passwd" })),
        ] {
            let fs_resp = build_fail_safe_hook_response(
                "PreToolUse",
                &json!({ "tool_name": tool, "tool_input": args }),
                &ws,
                "acme",
                true,
                true,
            );
            assert_eq!(
                fs_resp["hookSpecificOutput"]["permissionDecision"], "deny",
                "fail-safe hook must deny {tool}: {fs_resp}"
            );
            let eval_resp = evaluate_hook_core(HookEvalContext {
                event: "PreToolUse",
                payload: &json!({ "tool_name": tool, "tool_input": args }),
                runtime_dir: &rt,
                effective_workspace: &ws,
                shadow_root: &shadow,
                workspace_tx: &cow,
                kernel: &kernel,
                identity: &identity,
                is_claude_payload: true,
                routing_mode: routing::RoutingMode::Enforce,
                is_enforced_session: true,
                inline_approve: true,
                force_wrap_cmd: false,
                broker_state: None,
            })
            .await
            .unwrap();
            assert_eq!(
                eval_resp["hookSpecificOutput"]["permissionDecision"], "deny",
                "evaluate_hook_core must deny {tool}: {eval_resp}"
            );
        }
    }

    #[tokio::test]
    async fn claude_session_start_web_search_stale_reads_and_relative_writes_behave_cleanly() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        let rt = tmp.path().join("rt");
        let shadow = tmp.path().join("shadow");
        std::fs::create_dir_all(ws.join("src")).unwrap();
        std::fs::create_dir_all(&rt).unwrap();
        std::fs::write(ws.join("src/lib.rs"), "pub fn v1() {}\n").unwrap();

        let cow = aos_vfs::CoWWorkspace::init(&ws, shadow.clone())
            .await
            .unwrap();
        let kernel = AegisRuntimeKernel::new(&rt).await.unwrap();
        let identity = AgentIdentity::new("aegis-os", "claude-code", "Lead");

        // 1. SessionStart emits Claude's `hookSpecificOutput.additionalContext` with dynamic tool name
        //    and platform-appropriate `$TMPDIR` guidance.
        let claude_start = evaluate_hook_core(HookEvalContext {
            event: "SessionStart",
            payload: &json!({ "session_id": "ses-claude-start" }),
            runtime_dir: &rt,
            effective_workspace: &ws,
            shadow_root: &shadow,
            workspace_tx: &cow,
            kernel: &kernel,
            identity: &identity,
            is_claude_payload: true,
            routing_mode: routing::RoutingMode::Enforce,
            is_enforced_session: true,
            inline_approve: true,
            force_wrap_cmd: false,
            broker_state: None,
        })
        .await
        .unwrap();
        assert!(claude_start.get("injectSteps").is_none(), "{claude_start}");
        assert_eq!(
            claude_start["hookSpecificOutput"]["hookEventName"],
            "SessionStart"
        );
        let ctx_text = claude_start["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .expect("additionalContext must be present");
        assert!(
            ctx_text.contains("mcp__aegis-os__egress_http_request"),
            "{ctx_text}"
        );
        assert!(
            !ctx_text.contains("mcp_aegis-os_egress_http_request"),
            "{ctx_text}"
        );

        let linux_msg = format_session_start_message(
            "aegis-os",
            "claude-code",
            &shadow,
            &[],
            &[],
            0,
            0,
            0,
            true,
            false,
        );
        assert!(linux_msg.contains("$TMPDIR"), "{linux_msg}");
        assert!(!linux_msg.contains("host /tmp is read-only"), "{linux_msg}");
        assert!(linux_msg.contains("mcp__aegis-os__egress_http_request"));

        let macos_msg = format_session_start_message(
            "aegis-os",
            "agy-agent",
            &shadow,
            &[],
            &[],
            0,
            0,
            0,
            false,
            true,
        );
        assert!(macos_msg.contains("host /tmp is read-only"), "{macos_msg}");
        assert!(macos_msg.contains("mcp_aegis-os_egress_http_request"));

        // 2. WebSearch / web_search without URL passes through cleanly (`{}` for Claude, allow for AGY).
        for (tool, is_claude) in [("WebSearch", true), ("web_search", false), ("search_web", false)] {
            let resp = evaluate_hook_core(HookEvalContext {
                event: "PreToolUse",
                payload: &json!({
                    "tool_name": tool,
                    "tool_input": { "query": "rust async traits" }
                }),
                runtime_dir: &rt,
                effective_workspace: &ws,
                shadow_root: &shadow,
                workspace_tx: &cow,
                kernel: &kernel,
                identity: &identity,
                is_claude_payload: is_claude,
                routing_mode: routing::RoutingMode::Enforce,
                is_enforced_session: true,
                inline_approve: true,
                force_wrap_cmd: false,
                broker_state: None,
            })
            .await
            .unwrap();
            if is_claude {
                assert_eq!(resp, json!({}), "{tool} must pass through cleanly");
            } else {
                assert_eq!(resp["decision"], "allow", "{tool} must pass through cleanly");
            }
        }

        // 3. Relative project write path resolves against workspace -> `fs_write`/`fs_edit` redirect.
        let rel_write = evaluate_hook_core(HookEvalContext {
            event: "PreToolUse",
            payload: &json!({
                "tool_name": "Edit",
                "tool_input": { "file_path": "src/lib.rs" }
            }),
            runtime_dir: &rt,
            effective_workspace: &ws,
            shadow_root: &shadow,
            workspace_tx: &cow,
            kernel: &kernel,
            identity: &identity,
            is_claude_payload: true,
            routing_mode: routing::RoutingMode::Enforce,
            is_enforced_session: true,
            inline_approve: true,
            force_wrap_cmd: false,
            broker_state: None,
        })
        .await
        .unwrap();
        let rel_reason = rel_write["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .unwrap_or("");
        assert!(rel_reason.contains("mcp__aegis-os__fs_write"), "{rel_reason}");
        assert!(rel_reason.contains("mcp__aegis-os__fs_edit"), "{rel_reason}");

        // 4. Unified SearchPath/DirectoryPath extraction denies Ring-0 read in fail-safe & core.
        let grep_ssh = evaluate_hook_core(HookEvalContext {
            event: "PreToolUse",
            payload: &json!({
                "toolCall": {
                    "name": "grep_search",
                    "args": { "SearchPath": "/Users/alice/.ssh/id_rsa", "Query": "BEGIN" }
                }
            }),
            runtime_dir: &rt,
            effective_workspace: &ws,
            shadow_root: &shadow,
            workspace_tx: &cow,
            kernel: &kernel,
            identity: &identity,
            is_claude_payload: false,
            routing_mode: routing::RoutingMode::Enforce,
            is_enforced_session: true,
            inline_approve: true,
            force_wrap_cmd: false,
            broker_state: None,
        })
        .await
        .unwrap();
        assert_eq!(grep_ssh["decision"], "deny", "{grep_ssh}");

        // 5. Non-Linux (macOS Seatbelt) stale host-repo read redirect when shadow file differs from host.
        let host_file = ws.join("src/lib.rs");
        assert!(
            detect_stale_host_read_redirect(
                true,
                &host_file.to_string_lossy(),
                &ws,
                &shadow,
                &cow,
                true,
            )
            .await
            .is_none(),
            "unmodified host file must not redirect"
        );
        std::fs::create_dir_all(shadow.join("src")).unwrap();
        std::fs::write(shadow.join("src/lib.rs"), "pub fn v2() {}\n").unwrap();
        let stale = detect_stale_host_read_redirect(
            true,
            &host_file.to_string_lossy(),
            &ws,
            &shadow,
            &cow,
            true,
        )
        .await
        .expect("modified shadow file must redirect stale host read on non-Linux");
        let routing::Route::RedirectToMcpFs { reason } = stale else {
            panic!("expected RedirectToMcpFs");
        };
        assert!(reason.contains("mcp__aegis-os__fs_read"), "{reason}");
        assert!(reason.contains("src/lib.rs"), "{reason}");
        assert!(
            detect_stale_host_read_redirect(
                false,
                &host_file.to_string_lossy(),
                &ws,
                &shadow,
                &cow,
                true,
            )
            .await
            .is_none(),
            "Linux bwrap must not trigger macOS Seatbelt stale host read redirect"
        );
    }

    #[tokio::test]
    async fn enforced_broker_hook_forces_inline_approve_false_and_issues_no_commit_ticket() {
        let tmp = tempfile::tempdir().unwrap();
        let rt = tmp.path().join("rt");
        let session_dir = tmp.path().join("session");
        let ws = tmp.path().join("ws");
        let shadow = tmp.path().join("shadow");
        let agent_home = session_dir.join("agent_home");
        for d in [&rt, &session_dir, &ws, &shadow, &agent_home] {
            std::fs::create_dir_all(d).unwrap();
        }
        let kernel = std::sync::Arc::new(AegisRuntimeKernel::new(&rt).await.unwrap());
        let identity = AgentIdentity::new("acme", "claude-1", "Engineer");
        kernel
            .ensure_agent_environment(
                identity.clone(),
                &ws,
                aos_core::IsolationTier::NativeOsSandbox,
                vec!["*".to_string()],
            )
            .await
            .unwrap();

        let state = crate::session_broker::BrokerState::new_for_test(
            rt.clone(),
            crate::session_broker::BrokerSession {
                session_id: "ses_enforced".to_string(),
                mode: "implement".to_string(),
                enforcement: "enforced".to_string(),
                workspace: ws.display().to_string(),
                shadow: shadow.display().to_string(),
                agent_home: agent_home.display().to_string(),
            },
            session_dir,
            identity,
            kernel,
        );

        let req = json!({
            "event": "PreToolUse",
            "client": "claude",
            "is_claude": true,
            "inline_approve": true,
            "payload": {
                "tool_name": "mcp__aegis-os__workspace_commit",
                "tool_input": { "summary": "ship it" }
            }
        });
        let resp = evaluate_broker_hook(&state, &req).await.unwrap();
        assert_ne!(
            resp["hookSpecificOutput"]["permissionDecision"],
            "ask",
            "enforced /v1/hook must not trigger inline approval: {resp}"
        );
        assert!(
            !rt.join("hook_commit_tickets.json").exists(),
            "enforced /v1/hook with inline_approve:true must not issue a commit ticket"
        );
    }
}
