use crate::*;

/// Tools that mint leases. They stay callable in-process (CLI `aegis-os policy approve`, dashboard,
/// benches) but are never exposed to agents over MCP: an agent must not approve its own escalation.
pub const HUMAN_ONLY_TOOLS: &[&str] = &["policy_approve_escalation", "policy_grant_lease"];

/// MCP tool annotations, `(name, readOnlyHint, destructiveHint, idempotentHint, openWorldHint)`,
/// declared on every tool so hosts can decide what to confirm. "Read-only" means the call leaves the
/// shadow workspace, host repo and shared Org state untouched; "open world" means it can reach
/// systems outside the runtime. Keep in step with each handler when its behaviour changes.
pub const TOOL_ANNOTATIONS: &[(&str, bool, bool, bool, bool)] = &[
    ("fs_read", true, false, true, false),
    ("fs_write", false, true, true, false),
    ("fs_edit", false, true, false, false),
    ("fs_delete", false, true, true, false),
    ("fs_glob", true, false, true, false),
    ("fs_grep", true, false, true, false),
    ("fs_export_file", false, true, true, false),
    ("fs_import_file", false, true, true, false),
    // Auto-rebases the shadow onto the host before reporting.
    ("workspace_status", false, false, true, false),
    ("workspace_sync", false, false, true, false),
    ("workspace_checkpoint", false, true, false, false),
    ("workspace_commit", false, true, false, false),
    ("workspace_switch", false, false, true, false),
    ("workspace_git_inspect", true, false, true, false),
    ("workspace_git", false, true, false, true),
    ("github_inspect", true, false, true, true),
    ("github_mutate", false, true, false, true),
    // Arbitrary sandboxed commands; network policy depends on the sandbox profile.
    ("proc_exec", false, true, false, true),
    ("pkg_install", false, true, false, true),
    ("host_exec", false, true, false, true),
    ("collab_spawn", false, false, false, true),
    ("org_artifact", false, false, true, false),
    ("org_kv", false, false, false, false),
    ("ipc_list_peers", true, false, true, false),
    ("ipc_task", false, false, false, false),
    ("ipc_send", false, false, false, false),
    ("ipc_inbox", false, false, true, false),
    // Forwards approved HTTP/HTTPS requests upstream and may persist response files locally.
    ("egress_http_request", false, true, false, true),
    ("coord_lock", false, false, true, false),
    ("policy_list_escalations", true, false, true, false),
    ("memory_policy_evaluate", true, false, true, false),
    ("runtime_configure_mode", false, false, true, true),
    ("mcp_list_installed", true, false, true, false),
    ("mcp_discover", true, false, true, true),
    ("mcp_request_install", false, false, false, true),
    ("mcp_hot_list_tools", true, false, true, true),
    ("mcp_hot_call_tool", false, true, false, true),
];

/// Runtime capability flags used for dynamic `tools/list` capability unlocking.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DynamicToolCapabilities {
    pub collab_active: bool,
    pub host_exec_enabled: bool,
    pub collab_spawn_enabled: bool,
    pub memory_enabled: bool,
    pub external_mcp_installed: bool,
    pub external_mcp_hot_bridged: bool,
    pub stdio_bridge_mode: bool,
}

/// Controls how many built-in Aegis runtime MCP tools are advertised via `tools/list`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GatewayToolProfile {
    /// Slim coding-only core (`fs_*`, `proc_exec`, `egress_http_request`, workspace core, escalation list).
    Minimal,
    /// Default profile: Core essential tools + dynamic capability unlocking.
    #[default]
    Core,
    /// Core + multi-agent coordination / IPC / OrgCAS / GitHub collaboration tools.
    Collab,
    /// Full profile: all active runtime tools.
    Full,
}

impl GatewayToolProfile {
    #[allow(non_upper_case_globals)]
    pub const Standard: Self = Self::Full;

    pub fn from_str_or_env(explicit: Option<&str>) -> Self {
        let env_val = std::env::var("AOS_MCP_TOOL_PROFILE").ok();
        let raw = explicit
            .or(env_val.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("core")
            .to_ascii_lowercase();
        match raw.as_str() {
            "minimal" => Self::Minimal,
            "collab" => Self::Collab,
            "full" | "standard" => Self::Full,
            _ => Self::Core,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Minimal => "minimal",
            Self::Core => "core",
            Self::Collab => "collab",
            Self::Full => "full",
        }
    }

    pub fn allows_tool(self, name: &str) -> bool {
        const MINIMAL_TOOLS: &[&str] = &[
            "fs_read",
            "fs_write",
            "fs_edit",
            "fs_delete",
            "fs_glob",
            "fs_grep",
            "fs_export_file",
            "fs_import_file",
            "proc_exec",
            "egress_http_request",
            "workspace_status",
            "workspace_checkpoint",
            "workspace_commit",
            "policy_list_escalations",
        ];
        const CORE_TOOLS: &[&str] = &[
            "fs_read",
            "fs_write",
            "fs_edit",
            "fs_delete",
            "fs_glob",
            "fs_grep",
            "fs_export_file",
            "fs_import_file",
            "proc_exec",
            "egress_http_request",
            "pkg_install",
            "workspace_status",
            "workspace_checkpoint",
            "workspace_commit",
            "workspace_git_inspect",
            "workspace_git",
            "policy_list_escalations",
        ];
        const COLLAB_EXTRA_TOOLS: &[&str] = &[
            "workspace_sync",
            "coord_lock",
            "ipc_list_peers",
            "ipc_send",
            "ipc_inbox",
            "ipc_task",
            "org_artifact",
            "org_kv",
            "github_inspect",
            "github_mutate",
        ];

        match self {
            Self::Minimal => MINIMAL_TOOLS.contains(&name),
            Self::Core => CORE_TOOLS.contains(&name),
            Self::Collab => CORE_TOOLS.contains(&name) || COLLAB_EXTRA_TOOLS.contains(&name),
            Self::Full => true,
        }
    }

    pub fn allows_tool_with_caps(self, name: &str, caps: DynamicToolCapabilities) -> bool {
        const COLLAB_DYNAMIC_TOOLS: &[&str] = &[
            "workspace_sync",
            "coord_lock",
            "ipc_list_peers",
            "ipc_send",
            "ipc_inbox",
            "ipc_task",
            "org_artifact",
            "org_kv",
        ];

        match self {
            Self::Minimal => self.allows_tool(name),
            Self::Core => {
                self.allows_tool(name)
                    || (caps.collab_active && COLLAB_DYNAMIC_TOOLS.contains(&name))
                    || (caps.host_exec_enabled && name == "host_exec")
                    || (caps.collab_spawn_enabled && name == "collab_spawn")
                    || (caps.memory_enabled && name == "memory_policy_evaluate")
                    || ((caps.external_mcp_installed || caps.external_mcp_hot_bridged)
                        && matches!(
                            name,
                            "mcp_list_installed" | "mcp_discover" | "mcp_request_install"
                        ))
                    || (caps.external_mcp_hot_bridged
                        && matches!(name, "mcp_hot_list_tools" | "mcp_hot_call_tool"))
                    || (caps.stdio_bridge_mode && name == "runtime_configure_mode")
                    || (caps.stdio_bridge_mode
                        && std::env::var_os("AOS_SESSION_ID").is_none()
                        && name == "workspace_switch")
            }
            Self::Collab => {
                self.allows_tool(name)
                    || (caps.host_exec_enabled && name == "host_exec")
                    || (caps.collab_spawn_enabled && name == "collab_spawn")
                    || (caps.memory_enabled && name == "memory_policy_evaluate")
                    || ((caps.external_mcp_installed || caps.external_mcp_hot_bridged)
                        && matches!(
                            name,
                            "mcp_list_installed" | "mcp_discover" | "mcp_request_install"
                        ))
                    || (caps.external_mcp_hot_bridged
                        && matches!(name, "mcp_hot_list_tools" | "mcp_hot_call_tool"))
                    || (caps.stdio_bridge_mode && name == "runtime_configure_mode")
            }
            Self::Full => name != "runtime_configure_mode" || caps.stdio_bridge_mode,
        }
    }
}

impl AegisRuntimeKernel {
    pub fn mcp_tools_schema() -> Value {
        Self::mcp_tools_schema_for_profile(GatewayToolProfile::Full)
    }

    pub fn mcp_tools_schema_for_profile(profile: GatewayToolProfile) -> Value {
        Self::filter_and_annotate_tools(|name| profile.allows_tool(name))
    }

    pub fn mcp_tools_schema_for_profile_with_caps(
        profile: GatewayToolProfile,
        caps: DynamicToolCapabilities,
    ) -> Value {
        Self::filter_and_annotate_tools(|name| profile.allows_tool_with_caps(name, caps))
    }

    fn filter_and_annotate_tools(predicate: impl Fn(&str) -> bool) -> Value {
        let mut schema = Self::mcp_tools_schema_unannotated();
        if let Some(tools) = schema["tools"].as_array_mut() {
            tools.retain(|tool| {
                let name = tool["name"].as_str().unwrap_or_default();
                predicate(name)
            });
            for tool in tools {
                let name = tool["name"].as_str().unwrap_or_default();
                if let Some(&(_, read_only, destructive, idempotent, open_world)) =
                    TOOL_ANNOTATIONS.iter().find(|(n, ..)| *n == name)
                {
                    tool["annotations"] = json!({
                        "readOnlyHint": read_only,
                        "destructiveHint": destructive,
                        "idempotentHint": idempotent,
                        "openWorldHint": open_world,
                    });
                }
            }
        }
        schema
    }

    fn mcp_tools_schema_unannotated() -> Value {
        json!({
            "tools": [
                {
                    "name": "fs_read",
                    "description": "[Zero-Prompt] Read a file inside the Agent's Copy-on-Write shadow workspace or `$TMPDIR/...` scratch dir. For PNG/JPEG/GIF/WebP images up to 8 MiB, defaults (`encoding='auto'`) return native MCP multimodal ImageContent directly so you can inspect screenshots and generated images without exporting or calling host `Read`. Supports optional 1-based `start_line`/`end_line` slicing for UTF-8 text (40 KiB cap per call).",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "path": { "type": "string" },
                            "start_line": {
                                "type": "integer",
                                "minimum": 1,
                                "description": "Optional 1-based inclusive starting line number."
                            },
                            "end_line": {
                                "type": "integer",
                                "minimum": 1,
                                "description": "Optional 1-based inclusive ending line number."
                            },
                            "encoding": {
                                "type": "string",
                                "enum": ["auto", "utf8", "image", "base64"],
                                "description": "Optional output encoding ('auto' default: returns native MCP image content for PNG/JPEG/GIF/WebP up to 8 MiB and UTF-8 text otherwise; 'utf8'; 'image' — cannot be combined with start_line/end_line; or 'base64' JSON for small binary payloads)."
                            }
                        },
                        "required": ["path"]
                    }
                },
                {
                    "name": "fs_write",
                    "description": "[Zero-Prompt] Create or overwrite a file in the Agent's CoW shadow workspace or `$TMPDIR/...` scratch dir without modifying the host (files under `$TMPDIR/` are excluded from workspace_checkpoint diff/commit).",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "path": { "type": "string" },
                            "content": { "type": "string" },
                            "encoding": {
                                "type": "string",
                                "enum": ["utf8", "base64"],
                                "description": "Optional content encoding ('utf8' default, or 'base64' for binary payloads)."
                            }
                        },
                        "required": ["path", "content"]
                    }
                },
                {
                    "name": "fs_edit",
                    "description": "[Zero-Prompt] Surgically replace `target` with `replacement` in a file inside the CoW shadow workspace or `$TMPDIR/...` scratch dir. Requires a unique match unless `replace_all: true` is set.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "path": { "type": "string" },
                            "target": { "type": "string" },
                            "replacement": { "type": "string" },
                            "replace_all": {
                                "type": "boolean",
                                "description": "If true, replace all occurrences of `target` in the file (default: false, which rejects ambiguous multi-match edits)."
                            }
                        },
                        "required": ["path", "target", "replacement"]
                    }
                },
                {
                    "name": "fs_delete",
                    "description": "[Zero-Prompt] Delete a file inside the Agent's CoW shadow workspace or `$TMPDIR/...` scratch dir.",
                    "inputSchema": {
                        "type": "object",
                        "properties": { "path": { "type": "string" } },
                        "required": ["path"]
                    }
                },
                {
                    "name": "fs_glob",
                    "description": "[Zero-Prompt] List files matching a glob (`*`, `**`, `?`) or substring filter inside the Agent's CoW shadow workspace (or pass `pattern: \"$TMPDIR/...\"` to list agent scratch files).",
                    "inputSchema": {
                        "type": "object",
                        "properties": { "pattern": { "type": "string" } }
                    }
                },
                {
                    "name": "fs_grep",
                    "description": "[Zero-Prompt] Search file contents inside the Agent's CoW shadow workspace (or `$TMPDIR/...` when `path_glob` starts with `$TMPDIR`) using bounded text or regex matching, skipping `.git` and `.env*` secrets.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "pattern": {
                                "type": "string",
                                "description": "Text or regular expression pattern to search for."
                            },
                            "path_glob": {
                                "type": "string",
                                "description": "Optional glob (`*`, `**`, `?`) or substring path filter (or `$TMPDIR/...` to search agent scratch files)."
                            },
                            "case_insensitive": {
                                "type": "boolean",
                                "description": "Perform case-insensitive matching (default: false)."
                            },
                            "regex": {
                                "type": "boolean",
                                "description": "Treat `pattern` as a regular expression (default: false)."
                            },
                            "max_matches": {
                                "type": "integer",
                                "minimum": 1,
                                "maximum": 500,
                                "description": "Maximum number of line matches to return (default: 100, max: 500)."
                            }
                        },
                        "required": ["pattern"]
                    }
                },
                {
                    "name": "fs_export_file",
                    "description": "[Lease-Gated Zero-Copy] Export a deliverable file or binary artifact (e.g. PDF, PNG, ZIP, Parquet) directly from your CoW shadow workspace, $TMPDIR, or Org CAS (`artifact://...`) to an explicit host path for the user or host applications without encoding bytes in tool arguments. NOTE: Exported host paths (including host `/tmp`) are NOT visible inside the agent sandbox — NEVER use `fs_export_file` to inspect files yourself (use `fs_read` on workspace-relative paths or `$TMPDIR`, which returns PNG/JPEG/GIF/WebP images natively). Validates magic headers, freezes a SHA-256 CAS snapshot before approval, and writes atomically via OS CoW clone/copy.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "src_path": {
                                "type": "string",
                                "description": "Source path inside CoW shadow, $TMPDIR/agent_home, org pub dir, or `artifact://<org>/sha256:<hash>`."
                            },
                            "dst_host_path": {
                                "type": "string",
                                "description": "Absolute destination path on the host filesystem."
                            },
                            "overwrite": {
                                "type": "boolean",
                                "description": "Overwrite existing regular file at destination (default: true)."
                            },
                            "totp": {
                                "type": "string",
                                "description": "Optional 6-digit TOTP authenticator code for Cloud mode approval."
                            }
                        },
                        "required": ["src_path", "dst_host_path"]
                    }
                },
                {
                    "name": "fs_import_file",
                    "description": "[Lease-Gated] Request human approval (SHA-256 pinned) to import one or a batch of regular host files from outside the workspace (e.g. ~/Documents, ~/Downloads) or caller-owned sandbox artifact paths (`/run/aegis/agent/.gemini/antigravity-cli/brain/...`, `~/.gemini/antigravity-cli/brain/...`, `/run/aegis/agent/tmp/...`, which are also directly readable via `fs_read` and `proc_exec`) into `<agent_home>/imports/` (default, keeps git diff clean) or explicitly into your CoW shadow (`import_to: 'shadow'`). Pass `src_host_path` (single, alias `host_path`) OR `files: [{ src_host_path, dst_path? }]` (batch under a single approval). Credential paths and `.env*` secrets are strictly blocked.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "src_host_path": {
                                "type": "string",
                                "description": "Absolute host file path (or ~/...) to import (for single-file import)."
                            },
                            "host_path": {
                                "type": "string",
                                "description": "Alias for `src_host_path` (for single-file import)."
                            },
                            "dst_path": {
                                "type": "string",
                                "description": "Optional relative filename/subpath at destination (defaults to source file basename)."
                            },
                            "files": {
                                "type": "array",
                                "description": "Optional batch list (up to 64 files) to import under a single human approval.",
                                "items": {
                                    "type": "object",
                                    "properties": {
                                        "src_host_path": { "type": "string" },
                                        "host_path": { "type": "string", "description": "Alias for `src_host_path`." },
                                        "dst_path": { "type": "string" }
                                    }
                                }
                            },
                            "import_to": {
                                "type": "string",
                                "enum": ["imports", "shadow"],
                                "description": "Destination root: 'imports' writes to `<agent_home>/imports/<dst_path>` (default); 'shadow' writes into the CoW shadow workspace."
                            },
                            "overwrite": {
                                "type": "boolean",
                                "description": "Overwrite existing destination file if present (default: true)."
                            },
                            "totp": {
                                "type": "string",
                                "description": "Optional 6-digit TOTP authenticator code for Cloud mode approval."
                            }
                        }
                    }
                },
                {
                    "name": "workspace_status",
                    "description": "[Zero-Prompt] Get full status of the CoW shadow workspace, snapshots, unread IPC messages, and pending escalations.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "include_diffs": {
                                "type": "boolean",
                                "description": "Include full `preview_diff` patch text in `uncommitted_changes` (default false to keep responses compact; paths, change types, sizes, and SHA-256 digests are always included)."
                            }
                        }
                    }
                },
                {
                    "name": "workspace_sync",
                    "description": "[Zero-Prompt] Rebase and 3-way merge host commits from peer Agents into your CoW shadow workspace, updating file mtimes and returning a detailed RefreshReport (including any conflict_details). Optionally adopt uncommitted shadow edits from a crashed/dead peer via `adopt_orphaned_agent`.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "adopt_orphaned_agent": {
                                "type": "string",
                                "description": "Optional dead/crashed peer agent_id whose uncommitted shadow edits should be adopted into your shadow workspace."
                            }
                        }
                    }
                },
                {
                    "name": "workspace_checkpoint",
                    "description": "[Zero-Prompt] Manage CoW shadow workspace checkpoints: create a point-in-time snapshot (`action: 'snapshot'`), auto-rebase and diff uncommitted changes relative to host or a snapshot (`action: 'diff'`), or revert the shadow workspace to a previous snapshot (`action: 'rollback'`).",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "action": {
                                "type": "string",
                                "enum": ["snapshot", "diff", "rollback"],
                                "description": "Checkpoint operation to perform."
                            },
                            "label": {
                                "type": "string",
                                "description": "Optional descriptive label when `action: 'snapshot'` (default: 'manual-checkpoint')."
                            },
                            "snapshot_id": {
                                "type": "string",
                                "description": "Snapshot ID (optional base for `action: 'diff'`; required target for `action: 'rollback'`)."
                            }
                        },
                        "required": ["action"]
                    }
                },
                {
                    "name": "workspace_commit",
                    "description": "[Lease-Gated] Auto-rebase against host, 3-way merge non-overlapping text hunks, optionally run a sandboxed pre-commit verification command (`verify_cmd`, e.g., `cargo check --offline`) against the merged shadow tree, and atomically commit changes back to the host directory.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "paths": { "type": "array", "items": { "type": "string" } },
                            "overwrite_binaries": {
                                "type": "boolean",
                                "description": "If true, allow your shadow copy of concurrently modified binary artifacts (e.g. PDFs) to overwrite the host copy."
                            },
                            "verify_cmd": {
                                "type": "string",
                                "description": "Optional shell command executed inside the OS kernel sandbox after Phase-1 3-way merge staging and before Phase-2 host commit; aborts commit if exit code != 0."
                            },
                            "verify_timeout_ms": {
                                "type": "integer",
                                "description": "Optional timeout in milliseconds for `verify_cmd` (default: 30000)."
                            },
                            "task_id": {
                                "type": "string",
                                "description": "Optional A2A task id. When set, approval binds the resulting lease to this task."
                            },
                            "release_claims": {
                                "type": "boolean",
                                "description": "If true (default), automatically release this Agent's file claims matching the committed paths and notify waiting peers."
                            },
                            "skip_verify": {
                                "type": "boolean",
                                "description": "Skip configured repository pre-commit verification gate (escalates as sensitive if configured)."
                            },
                            "totp": {
                                "type": "string",
                                "description": "Optional 6-digit TOTP authenticator code provided by the human user in chat to approve a Cloud boundary escalation inline (for pure CLI / SSH sessions)."
                            }
                        }
                    }
                },
                {
                    "name": "workspace_switch",
                    "description": "[Zero-Prompt in Umbrella / Lease-Gated Outside] Switch this session's active CoW shadow workspace to a sibling, child, or specified project directory.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "path": {
                                "type": "string",
                                "description": "Target project directory path (absolute, or relative to current workspace / umbrella container / parent)."
                            },
                            "org_id": {
                                "type": "string",
                                "description": "Optional organization ID override (defaults to preserving the current org ID, e.g. 'personal')."
                            },
                            "totp": {
                                "type": "string",
                                "description": "Optional 6-digit TOTP authenticator code for Cloud mode approval."
                            }
                        },
                        "required": ["path"]
                    }
                },
                {
                    "name": "workspace_git_inspect",
                    "description": "[Zero-Prompt Read-Only] Inspect host Git repository status (plus pending CoW shadow file count), branches, recent commits, diffs, tags, remotes, or commit metadata safely with DLP secret redaction.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "mode": {
                                "type": "string",
                                "enum": ["status", "branch", "log", "diff", "tag", "remote", "show"],
                                "description": "Read-only Git query mode (default: 'status')."
                            },
                            "limit": {
                                "type": "integer",
                                "description": "Maximum log entries to return in 'log' mode (1..=100, default 20)."
                            },
                            "rev": {
                                "type": "string",
                                "description": "Optional safe commit/ref/range for 'log', 'diff', or 'show'."
                            },
                            "paths": {
                                "type": "array",
                                "items": { "type": "string" },
                                "description": "Optional repo-relative path filters for 'status', 'log', 'diff', or 'show'."
                            },
                            "repo": {
                                "type": "string",
                                "description": "Optional child repository subpath relative to workspace root for multi-repo workspaces."
                            }
                        }
                    }
                },
                {
                    "name": "workspace_git",
                    "description": "[Lease-Gated] Single-approval host Git transaction: optionally verify & land CoW shadow changes (`auto_commit_shadow: true`), switch/create branches (`checkout_branch`), sync (`fetch`/`pull_ff_only`/`pull_rebase`), stage & commit explicit paths (with trailers), tag, and push (or `--force-with-lease` with sensitive escalation).",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "auto_commit_shadow": {
                                "type": "boolean",
                                "description": "If true, verify (`verify_cmd`) and land uncommitted CoW shadow changes to host atomically BEFORE `git add/commit` under a single SHA-256-pinned approval."
                            },
                            "repo": {
                                "type": "string",
                                "description": "Optional child repository subpath relative to workspace root for multi-repo workspaces."
                            },
                            "verify_cmd": {
                                "type": "string",
                                "description": "Optional sandboxed verification command before landing shadow changes when `auto_commit_shadow: true`."
                            },
                            "verify_timeout_ms": {
                                "type": "integer",
                                "description": "Optional timeout in milliseconds for `verify_cmd` (default: 30000)."
                            },
                            "skip_verify": {
                                "type": "boolean",
                                "description": "Skip configured repo verify gate during `auto_commit_shadow` (escalates as sensitive if configured)."
                            },
                            "overwrite_binaries": {
                                "type": "boolean",
                                "description": "Allow shadow binary overwrite during `auto_commit_shadow` (escalates as sensitive)."
                            },
                            "checkout_branch": {
                                "type": "string",
                                "description": "Optional validated branch name to checkout on the host repo."
                            },
                            "create_branch": {
                                "type": "boolean",
                                "description": "Create `checkout_branch` (`git checkout -b`) instead of switching to an existing branch."
                            },
                            "sync": {
                                "type": "string",
                                "enum": ["fetch", "pull_ff_only", "pull_rebase"],
                                "description": "Optional remote sync operation (`fetch`, `pull_ff_only`, or `pull_rebase`) followed by CoW shadow refresh."
                            },
                            "paths": {
                                "type": "array",
                                "items": { "type": "string" },
                                "description": "Explicit repo-relative file paths to stage & commit (auto-populated from CoW shadow when omitted with `auto_commit_shadow: true` + `commit_message`)."
                            },
                            "commit_message": {
                                "type": "string",
                                "description": "Commit message summary/body."
                            },
                            "trailers": {
                                "type": "array",
                                "items": { "type": "string" },
                                "description": "Optional commit trailer lines (e.g. `Aegis-OS-Verified: ...`)."
                            },
                            "tag": {
                                "type": "string",
                                "description": "Optional Git tag name to create on HEAD (e.g. `v0.4.8`)."
                            },
                            "force_tag": {
                                "type": "boolean",
                                "description": "Force-move an existing tag (`git tag -f` / `git push --force`; escalates as sensitive)."
                            },
                            "push": {
                                "type": "boolean",
                                "description": "Push branch and/or tag to the configured remote after commit/tag."
                            },
                            "force_push": {
                                "type": "boolean",
                                "description": "Force-push branch using `--force-with-lease` (requires `push: true`; escalates as HIGH RISK sensitive)."
                            },
                            "remote": {
                                "type": "string",
                                "description": "Configured remote name (default: `origin`; raw URLs are forbidden on normal operations)."
                            },
                            "bootstrap_repo": {
                                "type": "boolean",
                                "description": "[HIGH RISK · One-Shot Only] Initialize `.git` (if absent) and bind `origin` to an allowlisted GitHub URL (`bootstrap_remote_url`). Never overwrites an existing remote."
                            },
                            "bootstrap_remote_url": {
                                "type": "string",
                                "description": "Allowlisted GitHub URL (`https://github.com/<owner>/<repo>[.git]` or `git@github.com:<owner>/<repo>[.git]`) used only when `bootstrap_repo: true`."
                            },
                            "bootstrap_branch": {
                                "type": "string",
                                "description": "Initial branch name for `git init -b` when `bootstrap_repo: true` (default: `main`)."
                            },
                            "branch": {
                                "type": "string",
                                "description": "Optional branch name to push (defaults to `checkout_branch` or current HEAD branch)."
                            },
                            "totp": {
                                "type": "string",
                                "description": "Optional 6-digit TOTP authenticator code for Cloud mode approval."
                            }
                        }
                    }
                },
                {
                    "name": "github_inspect",
                    "description": "[Zero-Prompt Same-Repo / Approval Cross-Repo] Read-only GitHub inspection via the host broker with DLP secret redaction: inspect CI workflow runs & failed logs (`kind: 'ci'`), Pull Requests & diffs (`kind: 'pr'`), or Issues (`kind: 'issue'`).",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "kind": {
                                "type": "string",
                                "enum": ["ci", "pr", "issue"],
                                "description": "GitHub resource kind to inspect: 'ci', 'pr', or 'issue'."
                            },
                            "repo": {
                                "type": "string",
                                "description": "GitHub repository slug (`owner/name`); auto-detected from host `.git/config` `origin` remote when omitted (cross-repo queries require approval)."
                            },
                            "workspace_repo": {
                                "type": "string",
                                "description": "Optional child repository subpath relative to workspace root used to auto-detect origin owner/name in multi-repo workspaces."
                            },
                            "run_id": {
                                "type": "integer",
                                "description": "(`kind: 'ci'`) Optional GitHub Actions workflow run ID to inspect (returns status + failed log tail)."
                            },
                            "job_id": {
                                "type": "integer",
                                "description": "(`kind: 'ci'`) Optional GitHub Actions job ID to inspect logs for directly."
                            },
                            "branch": {
                                "type": "string",
                                "description": "(`kind: 'ci'`) Optional branch filter when listing recent workflow runs."
                            },
                            "failed_only": {
                                "type": "boolean",
                                "description": "(`kind: 'ci'`) Fetch only failed step logs (`--log-failed`, default true) vs full log (`--log`) when `run_id` is given."
                            },
                            "tail_lines": {
                                "type": "integer",
                                "description": "(`kind: 'ci'`) Maximum trailing log lines to return after DLP secret redaction (1..=400, default 120)."
                            },
                            "pr_number": {
                                "type": "integer",
                                "description": "(`kind: 'pr'`) Pull Request number to inspect (lists PRs when omitted)."
                            },
                            "issue_number": {
                                "type": "integer",
                                "description": "(`kind: 'issue'`) Issue number to inspect (lists issues when omitted)."
                            },
                            "state": {
                                "type": "string",
                                "enum": ["open", "closed", "merged", "all"],
                                "description": "(`kind: 'pr'|'issue'`) Filter state when listing (default: 'open'; 'merged' is PR-only)."
                            },
                            "limit": {
                                "type": "integer",
                                "description": "Maximum items to return when listing (1..=20 for `ci` default 8; 1..=30 for `pr`/`issue` default 10)."
                            },
                            "include_comments": { "type": "boolean" },
                            "include_checks": { "type": "boolean" },
                            "include_diff": { "type": "boolean" }
                        },
                        "required": ["kind"]
                    }
                },
                {
                    "name": "github_mutate",
                    "description": "[Lease-Gated] Perform DLP-guarded GitHub mutations via the host broker after human approval: rerun Actions workflows (`action: 'ci_rerun'`), create a Pull Request (`action: 'pr_create'`), post a PR/Issue comment (`action: 'comment_create'`), or merge a Pull Request (`action: 'pr_merge'`, destructive one-shot approval).",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "action": {
                                "type": "string",
                                "enum": ["ci_rerun", "pr_create", "comment_create", "pr_merge"],
                                "description": "GitHub mutation to execute."
                            },
                            "repo": {
                                "type": "string",
                                "description": "GitHub repository slug (`owner/name`); defaults to host `origin`."
                            },
                            "workspace_repo": {
                                "type": "string",
                                "description": "Optional child repository subpath relative to workspace root used to auto-detect origin owner/name in multi-repo workspaces."
                            },
                            "run_id": {
                                "type": "integer",
                                "description": "(`ci_rerun`) GitHub Actions workflow run ID to rerun."
                            },
                            "failed_only": {
                                "type": "boolean",
                                "description": "(`ci_rerun`) Rerun only failed jobs (`--failed`, default true)."
                            },
                            "job_id": {
                                "type": "integer",
                                "description": "(`ci_rerun`) Optional specific job ID to rerun."
                            },
                            "title": {
                                "type": "string",
                                "description": "(`pr_create`) Pull Request title."
                            },
                            "body": {
                                "type": "string",
                                "description": "(`pr_create` / `comment_create` / `pr_merge`) Markdown body text (checked fail-closed by DLP)."
                            },
                            "base": {
                                "type": "string",
                                "description": "(`pr_create`) Target base branch."
                            },
                            "head": {
                                "type": "string",
                                "description": "(`pr_create`) Source head branch."
                            },
                            "draft": {
                                "type": "boolean",
                                "description": "(`pr_create`) Create PR as draft."
                            },
                            "number": {
                                "type": "integer",
                                "description": "(`comment_create`) Target Pull Request or Issue number."
                            },
                            "pr_number": {
                                "type": "integer",
                                "description": "(`pr_merge`) Pull Request number to merge."
                            },
                            "method": {
                                "type": "string",
                                "enum": ["merge", "squash", "rebase"],
                                "description": "(`pr_merge`) Merge strategy (default: 'squash')."
                            },
                            "delete_branch": {
                                "type": "boolean",
                                "description": "(`pr_merge`) Whether to delete the remote head branch after merge (default: false)."
                            },
                            "subject": {
                                "type": "string",
                                "description": "(`pr_merge`) Optional custom merge commit subject (checked fail-closed by DLP)."
                            },
                            "totp": {
                                "type": "string",
                                "description": "Optional 6-digit TOTP authenticator code for Cloud mode approval."
                            }
                        },
                        "required": ["action"]
                    }
                },
                {
                    "name": "proc_exec",
                    "description": "[Zero-Prompt] PREFERRED over native shell tools (run_command/Bash): execute a command (e.g. `sh -c \"grep -rn foo crates | head\"`, `cargo test`) kernel-confined inside the Agent's OS sandbox. Sandbox facts: (1) NO outbound internet (`curl`/`wget` fail — use `egress_http_request` for HTTP/HTTPS and `pkg_install` for packages); (2) on macOS Seatbelt host `/tmp` and `/private/tmp` are denied — always use `$TMPDIR` (writable, pre-created inside agent home); (3) avoid broad root scans like `find /` (use `which` or workspace paths); (4) pass `background: true` and poll `poll_pid` for tasks >30s. cwd = your CoW shadow workspace (host `node_modules`/`.venv` auto-linked read-only); writes stay in shadow until `workspace_commit`. Isolated 127.0.0.1 ports are exposed via `$AOS_DEV_PORT` and `$AOS_LOOPBACK_PORTS` (`loopback_ports`).",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "command": { "type": "string" },
                            "args": { "type": "array", "items": { "type": "string" } },
                            "cwd": { "type": "string" },
                            "timeout_ms": { "type": "integer" },
                            "background": { "type": "boolean" },
                            "poll_pid": { "type": "integer" },
                            "wait_ms": {
                                "type": "integer",
                                "minimum": 0,
                                "maximum": 15000,
                                "description": "Optional milliseconds (0..=15000) to wait while polling `poll_pid` before returning if the job is still running."
                            },
                            "kill_pid": {
                                "type": "integer",
                                "minimum": 1,
                                "description": "Stop a running background job started by this agent cleanly (SIGTERM then SIGKILL)."
                            },
                            "stdout_offset": {
                                "type": "integer",
                                "minimum": 0,
                                "description": "Optional byte offset into stdout when polling a background job with `poll_pid`."
                            },
                            "stderr_offset": {
                                "type": "integer",
                                "minimum": 0,
                                "description": "Optional byte offset into stderr when polling a background job with `poll_pid`."
                            },
                            "tail_bytes": {
                                "type": "integer",
                                "minimum": 0,
                                "maximum": 262144,
                                "description": "Maximum bytes of stdout/stderr to return when polling `poll_pid` (default 32768, max 262144; returns trailing bytes unless offset is set)."
                            },
                            "loopback_ports": {
                                "type": "integer",
                                "description": "Optional count of isolated 127.0.0.1 loopback ports (0..=8) to allocate for local dev/mock servers (exposed via $AOS_DEV_PORT and $AOS_LOOPBACK_PORTS)."
                            }
                        }
                    }
                },
                {
                    "name": "pkg_install",
                    "description": "[Lease-Gated] Install packages into the isolated CoW shadow workspace (`npm`/`pnpm`/`yarn`/`bun`/`pip`/`uv`/`cargo`/`go`) with unlinked dependency dirs (host stays untouched, CoW diff tracks only manifests/lockfiles) and an ephemeral registry-allowlisted egress proxy. Lifecycle scripts stay disabled by default (`allow_scripts: false`).",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "manager": {
                                "type": "string",
                                "enum": ["npm", "pnpm", "yarn", "bun", "pip", "uv", "cargo", "go"],
                                "description": "Package manager ecosystem to run inside the isolated CoW shadow."
                            },
                            "packages": {
                                "type": "array",
                                "items": { "type": "string" },
                                "description": "Optional package specifiers (e.g. [\"zod@^3.23.0\"]); omit or pass [] to install from existing lockfile/manifest."
                            },
                            "cwd": {
                                "type": "string",
                                "description": "Optional CoW shadow relative subdirectory (defaults to workspace root `.`)."
                            },
                            "dev": {
                                "type": "boolean",
                                "description": "Install as devDependency (JS/Rust)."
                            },
                            "allow_scripts": {
                                "type": "boolean",
                                "description": "Allow package lifecycle/build scripts (default false; true triggers elevated `pkg_install_scripts` approval)."
                            },
                            "offline": {
                                "type": "boolean",
                                "description": "Run strictly offline (`--offline` / `--no-index`) with zero egress proxy."
                            },
                            "timeout_ms": {
                                "type": "integer",
                                "description": "Optional execution timeout in milliseconds (default 180000)."
                            },
                            "totp": {
                                "type": "string",
                                "description": "Optional 6-digit TOTP authenticator code for Cloud mode approval."
                            }
                        },
                        "required": ["manager"]
                    }
                },
                {
                    "name": "host_exec",
                    "description": "[HIGH RISK · SHA-256 Frozen Approval] Execute an unsandboxed host-brokered sibling process from an enforced SessionBroker (e.g. WardRun/sandbox benchmarks, containers, or simulators) with inputs frozen read-only, environment scrubbed, process group reaped, output files harvested into shadow, and outputs DLP-redacted.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "program": {
                                "type": "string",
                                "description": "Host binary path or executable name resolved on clean host PATH (inline -c/-e flags and privilege escalation binaries are rejected)."
                            },
                            "script": {
                                "type": "string",
                                "description": "Workspace-relative script path (required for interpreters like python3/bash/node); frozen read-only and SHA-256 pinned before human approval."
                            },
                            "args": {
                                "type": "array",
                                "items": { "type": "string" },
                                "description": "Additional command-line arguments passed after script."
                            },
                            "inputs": {
                                "type": "array",
                                "items": { "type": "string" },
                                "description": "Optional extra workspace-relative files/modules to freeze into the read-only execution bundle."
                            },
                            "output_files": {
                                "type": "array",
                                "items": { "type": "string" },
                                "description": "Optional relative artifact/report paths to harvest back into CoW shadow after execution."
                            },
                            "pass_env": {
                                "type": "array",
                                "items": { "type": "string" },
                                "description": "Optional non-sensitive host environment variable names to forward explicitly."
                            },
                            "timeout_ms": {
                                "type": "integer",
                                "description": "Execution timeout in milliseconds (default 120000, max 900000)."
                            },
                            "rationale": {
                                "type": "string",
                                "description": "Reason why host-brokered sibling execution outside the OS sandbox is needed."
                            },
                            "totp": {
                                "type": "string",
                                "description": "Optional 6-digit TOTP authenticator code for Cloud mode approval."
                            }
                        },
                        "required": ["program"]
                    }
                },
                {
                    "name": "org_artifact",
                    "description": "[Zero-Prompt Intra-Org] Publish or fetch immutable artifacts in the Organization's CAS store: `action: 'publish'` (UTF-8 `content`, `content_base64`, or sandbox `source_path`) or `action: 'fetch'` (by `uri`, optionally writing raw bytes directly to `dest_path`).",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "action": {
                                "type": "string",
                                "enum": ["publish", "fetch"],
                                "description": "Artifact operation to perform."
                            },
                            "name": {
                                "type": "string",
                                "description": "(`publish`) Artifact name."
                            },
                            "content": {
                                "type": "string",
                                "description": "(`publish`) UTF-8 content."
                            },
                            "content_base64": {
                                "type": "string",
                                "description": "(`publish`) Optional base64-encoded binary content (alternative to `content` / `source_path`)."
                            },
                            "source_path": {
                                "type": "string",
                                "description": "(`publish`) Optional path inside CoW shadow or $TMPDIR/agent_home to publish raw bytes without passing content through JSON."
                            },
                            "content_type": { "type": "string" },
                            "metadata": { "type": "object" },
                            "uri": {
                                "type": "string",
                                "description": "(`fetch`) Artifact URI (`artifact://<org>/sha256:<hash>`)."
                            },
                            "dest_path": {
                                "type": "string",
                                "description": "(`fetch`) Optional relative path in your CoW shadow workspace to write raw artifact bytes directly without JSON serialization."
                            }
                        },
                        "required": ["action"]
                    }
                },
                {
                    "name": "org_kv",
                    "description": "[Zero-Prompt Intra-Org] Store or read versioned key-value entries in the Organization shared store (`action: 'put' | 'get'`).",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "action": {
                                "type": "string",
                                "enum": ["put", "get"],
                                "description": "KV operation to perform."
                            },
                            "namespace": { "type": "string" },
                            "key": { "type": "string" },
                            "value": {},
                            "expected_version": { "type": "integer" }
                        },
                        "required": ["action", "key"]
                    }
                },
                {
                    "name": "ipc_list_peers",
                    "description": "[Zero-Prompt] Discover current-Organization peers (`peers`) and, when `scope` is `'all'` or `'global'` for local workstation peers, the Global Workstation Peer List across all active repositories (`global_peers`, with Google A2A `agent_card`, `<org_id>/<agent_id>` address, `skills`, client, PID, liveness, and `workspace_root`). Automatically prunes exited client processes.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "scope": {
                                "type": "string",
                                "enum": ["org", "all", "global"],
                                "description": "Optional scope ('org' default returns same-org `peers`; 'all' or 'global' also returns workstation-wide `global_peers` for local workstation callers)."
                            },
                            "skill_tag": {
                                "type": "string",
                                "description": "Optional A2A skill ID, tag, or keyword filter."
                            }
                        }
                    }
                },
                {
                    "name": "ipc_task",
                    "description": "[Zero-Prompt] Inspect, list, or transition stateful Google A2A Tasks: `action: 'list'` (default, list org tasks), `action: 'get'` (fetch task + subtasks + audit trace by `task_id`), or `action: 'update'` (transition `state` and optionally attach output `artifacts`).",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "action": {
                                "type": "string",
                                "enum": ["list", "get", "update"],
                                "description": "Task operation (default: 'list')."
                            },
                            "task_id": {
                                "type": "string",
                                "description": "(`get` / `update`) Target A2A Task ID."
                            },
                            "include_audit_trace": {
                                "type": "boolean",
                                "description": "(`get`) If true (default), include the task's Flight Recorder audit trail and SHA-256 hash chain verification."
                            },
                            "scope": {
                                "type": "string",
                                "enum": ["org"],
                                "default": "org",
                                "description": "(`list`) Listing scope (organization-only)."
                            },
                            "agent_id": {
                                "type": "string",
                                "description": "(`list`) Optional assignee agent filter."
                            },
                            "state": {
                                "type": "string",
                                "enum": ["submitted", "working", "input-required", "completed", "failed", "canceled", "rejected"],
                                "description": "(`update`) Target A2A Task state."
                            },
                            "message": { "type": "string" },
                            "artifacts": { "type": "array" },
                            "expected_revision": {
                                "type": "integer",
                                "description": "(`update`) Optional CAS revision; rejects the update if the task has moved."
                            }
                        }
                    }
                },
                {
                    "name": "ipc_send",
                    "description": "[Zero-Prompt] Send an IPC message to peer Agent(s): direct message (`action: 'send'`, default), topic broadcast (`action: 'publish'`), structured A2A task delegation (`action: 'request'`), or reply to a `request` (`action: 'reply'`).",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "action": {
                                "type": "string",
                                "enum": ["send", "publish", "request", "reply"],
                                "description": "Message mode (default: 'send', or 'publish' if `topic` is set without `to_agent`)."
                            },
                            "to_agent": {
                                "type": "string",
                                "description": "(`send` / `request`) Peer `<agent_id>` or global `<org_id>/<agent_id>` address from `ipc_list_peers`."
                            },
                            "topic": {
                                "type": "string",
                                "description": "(`publish`) Broadcast topic name."
                            },
                            "msg_id": {
                                "type": "string",
                                "description": "(`reply`) Original `request` message ID."
                            },
                            "subject": { "type": "string" },
                            "payload": { "type": "object" },
                            "attachments": { "type": "array", "items": { "type": "string" } },
                            "success": {
                                "type": "boolean",
                                "description": "(`reply`) Whether the delegated task succeeded (default: true)."
                            },
                            "timeout_secs": {
                                "type": "integer",
                                "description": "(`request`) Optional task timeout in seconds."
                            },
                            "parent_task_id": {
                                "type": "string",
                                "description": "(`request`) Optional parent A2A task ID."
                            },
                            "depends_on": {
                                "type": "array",
                                "items": { "type": "string" },
                                "description": "(`request`) Optional prerequisite task IDs."
                            }
                        }
                    }
                },
                {
                    "name": "ipc_inbox",
                    "description": "[Zero-Prompt] Read, acknowledge, or wait on your Agent IPC mailbox and A2A synchronization events: `action: 'recv'` (default, fetch messages), `action: 'ack'` (mark `msg_id` processed), or `action: 'wait'` (wait without busy-polling until `task_id` updates, `wait_for_inbox` receives mail, or `claim_paths` are released).",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "action": {
                                "type": "string",
                                "enum": ["recv", "ack", "wait"],
                                "description": "Inbox operation (default: 'recv')."
                            },
                            "unread_only": {
                                "type": "boolean",
                                "description": "(`recv`) Return only unread/pending messages (default: true)."
                            },
                            "limit": {
                                "type": "integer",
                                "description": "(`recv`) Maximum messages to return (default: 20)."
                            },
                            "msg_id": {
                                "type": "string",
                                "description": "(`ack`) Message ID to acknowledge."
                            },
                            "task_id": {
                                "type": "string",
                                "description": "(`wait`) Optional A2A task ID to watch for state transitions or completion."
                            },
                            "since_revision": {
                                "type": "integer",
                                "description": "(`wait`) Optional task revision baseline."
                            },
                            "claim_paths": {
                                "type": "array",
                                "items": { "type": "string" },
                                "description": "(`wait`) Optional repo paths/globs to wait on until released by peers."
                            },
                            "auto_claim": {
                                "type": "boolean",
                                "description": "(`wait`) If true (default), automatically claim `claim_paths` and run `refresh_from_host` once released."
                            },
                            "wait_for_inbox": {
                                "type": "boolean",
                                "description": "(`wait`) If true, wake up as soon as any unread message arrives in this Agent's inbox."
                            },
                            "timeout_ms": {
                                "type": "integer",
                                "description": "(`wait`) Maximum wait duration in milliseconds (default: 15000, max: 120000)."
                            }
                        }
                    }
                },
                {
                    "name": "collab_spawn",
                    "description": "[Human-Approved Cross-Repo Orchestration] Request spawning an isolated sandboxed sibling agent in another repository with a tracked A2A task handoff. Runs detached by default so this session can coordinate multiple sibling agents concurrently. Every spawn requires a separate one-shot SHA-256-pinned human approval.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "workspace": {
                                "type": "string",
                                "description": "Absolute path to the target repository/workspace directory."
                            },
                            "task": {
                                "type": "string",
                                "description": "Task brief delivered to the sibling agent via A2A IPC."
                            },
                            "command": {
                                "type": "array",
                                "items": { "type": "string" },
                                "description": "Agent command to run inside the sibling sandbox (default: [\"claude\"])."
                            },
                            "subject": {
                                "type": "string",
                                "description": "Optional short task title."
                            },
                            "org": {
                                "type": "string",
                                "description": "Optional target org_id (defaults to target workspace directory name)."
                            },
                            "agent": {
                                "type": "string",
                                "description": "Optional target agent_id (auto-generated if omitted)."
                            },
                            "allow_host_ports": {
                                "type": "array",
                                "items": { "type": "integer" },
                                "description": "Optional explicit host 127.0.0.1 ports to bridge to the sibling sandbox (max 8)."
                            },
                            "detach": {
                                "type": "boolean",
                                "description": "Run sibling detached in the background so multiple sibling agents can work concurrently (default: true)."
                            }
                        },
                        "required": ["workspace", "task"]
                    }
                },
                {
                    "name": "egress_http_request",
                    "description": "[Boundary-Sanitized Host Proxy] Execute an approved outbound HTTP/HTTPS request from the host broker (since `proc_exec` has no internet). Supports full `url` (defaults `execute: true`) or legacy `target_domain`/`path` inspection (`execute: false`). Applies Org domain allowlists, Vault secret injection, and response DLP redaction. Pass `save_to` (`$TMPDIR/...` or shadow-relative path) to save large responses directly inside the sandbox; responses >32 KiB automatically spill to `$TMPDIR/egress-*.txt` so `proc_exec`/`fs_read` can read them directly without `fs_import_file`.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "url": { "type": "string", "description": "Full https:// (or allowed loopback http://) URL to fetch. Setting `url` defaults `execute` to true." },
                            "target_domain": { "type": "string", "description": "Legacy/inspection domain if `url` is omitted." },
                            "method": { "type": "string", "description": "HTTP method (GET, POST, PUT, PATCH, DELETE, HEAD). Defaults to GET." },
                            "path": { "type": "string", "description": "Path + query when using `target_domain` without `url`." },
                            "headers": { "type": "object" },
                            "body": { "type": "string", "description": "Optional request body string (e.g., JSON-RPC payload)." },
                            "execute": { "type": "boolean", "description": "Forward upstream over HTTP/HTTPS (default true when `url` is passed, false for legacy `target_domain`-only checks)." },
                            "timeout_ms": { "type": "integer", "description": "Request timeout in ms (1000..=60000, default 15000)." },
                            "save_to": { "type": "string", "description": "Optional sandbox path (`$TMPDIR/...` or shadow-relative path) to save the full response body (up to 4 MiB; UTF-8 text is DLP-redacted, binary files are written raw) so `proc_exec`/`fs_read` can process it without `fs_import_file`. Responses >32 KiB automatically spill to `$TMPDIR/egress-*.txt`." },
                            "totp": { "type": "string", "description": "Optional 6-digit TOTP authenticator code for Cloud mode approval." }
                        }
                    }
                },
                {
                    "name": "coord_lock",
                    "description": "[Zero-Prompt Intra-Org] Claim or release advisory file locks on repo paths/globs (e.g. `crates/aos-vfs/**`) for a TTL (`action: 'claim' | 'release'`). `mode: \"write\"` (default) is exclusive; `mode: \"read\"` may coexist with other read claims but conflicts with writes. Peers are notified automatically; writes to write-claimed paths are blocked until release or expiry.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "action": {
                                "type": "string",
                                "enum": ["claim", "release"],
                                "description": "Lock operation to perform."
                            },
                            "paths": {
                                "type": "array",
                                "items": { "type": "string" },
                                "description": "Repo paths/globs (required for `claim`; optional for `release` to release all claims)."
                            },
                            "ttl_secs": { "type": "integer" },
                            "note": { "type": "string" },
                            "mode": {
                                "type": "string",
                                "enum": ["read", "write"],
                                "description": "Claim mode; defaults to write."
                            },
                            "task_id": {
                                "type": "string",
                                "description": "Optional A2A task ID to bind the claim to."
                            }
                        },
                        "required": ["action"]
                    }
                },
                {
                    "name": "policy_list_escalations",
                    "description": "List pending boundary authorization escalations for the Organization.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "include_resolved": {
                                "type": "boolean",
                                "description": "If true, include historical approved/denied/expired escalations (default: false, returns pending only)."
                            }
                        }
                    }
                },
                {
                    "name": "memory_policy_evaluate",
                    "description": "[UOMP] Evaluate a memory read/write request against Aegis policy. Returns allow, ask (with escalation_id), or deny. Does not read memory data.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "action": { "type": "string", "enum": ["read", "write", "delete"] },
                            "resource": { "type": "string", "description": "UOMP memory resource, e.g. memory:tag:notes/projects or memory:key:note.projects.plan" }
                        },
                        "required": ["action", "resource"]
                    }
                },
                {
                    "name": "runtime_configure_mode",
                    "description": "[Zero-Prompt] Configure or switch the current workspace's Aegis OS execution mode directly from the Coding Agent (`mode`: `\"cloud\"` for Zero-Local-Load Cloud Sandbox, `\"pro\"` for Pro Multi-Agent Cloud Sandbox, `\"local\"` for Free Local CoW Sandbox mode, or `\"status\"` to inspect current mode). Credentials are automatically loaded from local `~/.aegis-os/cloud_bindings.json` or auto-provisioned by the local runtime — NEVER ask the user to paste raw `ak_live_*` API keys into chat.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "mode": {
                                "type": "string",
                                "enum": ["cloud", "pro", "local", "status"],
                                "description": "Target execution mode (`\"cloud\"` or `\"pro\"` to offload to Aegis Cloud Sandbox, `\"local\"` for local CoW sandbox, `\"status\"` to inspect)."
                            },
                            "endpoint": {
                                "type": "string",
                                "description": "Optional Aegis Cloud PaaS endpoint URL (defaults to `https://heurion.org` or saved endpoint)."
                            },
                            "plan_tier": {
                                "type": "string",
                                "description": "Optional subscription tier (`pro`, `team`, `enterprise`, `community`)."
                            }
                        },
                        "required": ["mode"]
                    }
                },
                {
                    "name": "mcp_list_installed",
                    "description": "[Zero-Prompt Read-Only] Inspect Aegis-managed external MCP servers, Bundle skills, OAuth/static auth posture, DLP/Outbox policy, and Option B Hot-Bridge state (never exposes secrets).",
                    "inputSchema": {
                        "type": "object",
                        "properties": {}
                    }
                },
                {
                    "name": "mcp_discover",
                    "description": "[Zero-Prompt Read-Only] Search configured Open MCP Registries (e.g. `registry.modelcontextprotocol.io`) and workspace signals (`.aegis/mcp.json`, `.mcp.json`), ranked Tier 1 (Verified Remote HTTP+OAuth) -> Tier 2 (Remote Static Key) -> Tier 3 (Sandboxed Local Stdio).",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "query": { "type": "string", "description": "Search keywords or capability intent (e.g. `linear`, `postgres`, `sentry`)." },
                            "limit": { "type": "integer", "description": "Maximum candidates to return (1..=25, default 8)." },
                            "include_workspace_recommendations": { "type": "boolean", "description": "Include local repo manifest / context recommendations (default true)." }
                        },
                        "required": ["query"]
                    }
                },
                {
                    "name": "mcp_request_install",
                    "description": "[Human-Approval Gated · Option B] Propose installing an external MCP server or bundle (`target`: registry name, URL, `npm:<pkg>`, `pypi:<pkg>`, or bundle slug). Opens Host Web Approval Console where the human reviews Trust Tier/risks and optionally completes OAuth or seals API keys directly into Vault; once approved, enables immediate use via `mcp_hot_list_tools` / `mcp_hot_call_tool` and auto-promotes to a native 1:1 proxy on next session launch.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "target": { "type": "string", "description": "Registry name (`app.linear/mcp`), HTTPS URL, bundle shorthand (`heurion`), `npm:<pkg>`, or `pypi:<pkg>`." },
                            "server_id": { "type": "string", "description": "Optional explicit server alias slug." },
                            "scope": { "type": "string", "enum": ["org", "workspace"], "description": "`org` (global across repos, default) or `workspace` (also records zero-secret declaration in `.aegis/mcp.json`)." },
                            "reason": { "type": "string", "description": "Why the agent needs this external MCP." },
                            "allow_local_http": { "type": "boolean", "description": "Allow plaintext http:// loopback endpoints (local dev/testing only)." },
                            "totp": { "type": "string", "description": "Optional 6-digit TOTP authenticator code for Cloud mode approval." }
                        },
                        "required": ["target"]
                    }
                },
                {
                    "name": "mcp_hot_list_tools",
                    "description": "[Option B Hot Session Bridge] List upstream tools for an external MCP newly approved & installed during this live session via `mcp_request_install` (fails closed for unapproved servers).",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "server_id": { "type": "string", "description": "Hot-bridged external MCP server ID." }
                        },
                        "required": ["server_id"]
                    }
                },
                {
                    "name": "mcp_hot_call_tool",
                    "description": "[Option B Hot Session Bridge · Firewall/DLP/Outbox Enforced] Invoke a tool on an external MCP newly approved & installed during this live session. Enforces identical Firewall, DLP pseudonymization, UntrustedExternal taint, and SHA-256 Outbox gates as native proxies.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "server_id": { "type": "string", "description": "Hot-bridged external MCP server ID." },
                            "tool_name": { "type": "string", "description": "Upstream MCP tool name." },
                            "arguments": { "type": "object", "description": "JSON arguments for the upstream MCP tool." },
                            "dry_run": { "type": "boolean", "description": "Preview policy/DLP evaluation without executing writes (default false)." }
                        },
                        "required": ["server_id", "tool_name"]
                    }
                }
            ]
        })
    }


/// Concise operational instructions returned in the MCP `initialize` result so every client
/// knows Aegis OS sandbox boundaries from handshake before attempting failing shell commands.
pub const MCP_SERVER_INSTRUCTIONS: &str = concat!(
    "Aegis OS Runtime (MCP-First, Kernel-Sandboxed):\n",
    "- Repo edits & builds: use `fs_read`/`fs_write`/`fs_edit`/`fs_glob` + `proc_exec` (writes stay in CoW shadow until `workspace_commit` or `workspace_git`). Pass workspace-relative paths or `$TMPDIR/...`: never try to read host `~/.aegis/.../upper_workspace` directly.\n",
    "- Viewing images: `fs_read` returns PNG/JPEG/GIF/WebP images (<= 8 MiB) natively as multimodal MCP ImageContent; never call `fs_export_file` to `/tmp` just to inspect files yourself (host `/tmp` is invisible inside the sandbox).\n",
    "- Outbound network: `proc_exec` has NO internet (`curl`/`wget`/network fail); use `egress_http_request` (`url` defaults `execute: true`) for HTTP/HTTPS and `pkg_install` for packages.\n",
    "- Temp files on macOS: host `/tmp` and `/private/tmp` are read-only in Seatbelt; always use `$TMPDIR` (`<agent_home>/tmp`).\n",
    "- Host visibility: Seatbelt (`tighten_home_read`) hides host `$HOME` paths outside the active workspace (e.g. `~/Library`, `~/.aegis`, sibling repos); use `host_exec` or ask the user for host-wide diagnostics (`tmutil`, `diskutil`, `du ~/Library`).\n",
    "- Long tasks & scans: never run `find /` or synchronous `du` across large `target/`/`node_modules/` dirs (especially `du ... | sort`, which buffers stdout); scope searches to workspace subdirs and pass `\"background\": true` + `\"poll_pid\"` for tasks >30s. Read `aegis_hint` on errors."
);

}
