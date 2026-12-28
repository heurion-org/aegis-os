use super::*;

#[derive(Parser)]
#[command(
    name = "aegis-os",
    version,
    about = "Aegis OS: Zero-Config Agent Operating System Runtime for AGY, Claude Code & Codex"
)]
pub(crate) struct Cli {
    /// Organization ID. Defaults to `auto` (resolves via `AOS_ORG`/`AOS_ORG_ID`, Cloud binding, `~/.aegis/config.toml`, Cloud auth, trusted `.aegis/project.toml`, or `personal`).
    #[arg(long, global = true, default_value = "auto")]
    pub(crate) org: String,

    /// Agent ID. Defaults to `auto` (inferred from `--client`, e.g. `agy`, `claude`, `codex`).
    #[arg(long, global = true, default_value = "auto")]
    pub(crate) agent: String,

    /// Client type (`agy`, `claude`, `codex`, `cli`) used for auto-configuring identity & hooks.
    #[arg(long, global = true, default_value = "agy")]
    pub(crate) client: String,

    /// Agent role description.
    #[arg(long, global = true, default_value = "Autonomous Coding Agent")]
    pub(crate) role: String,

    /// Target project workspace directory (defaults to current working directory `.`).
    #[arg(long, global = true, default_value = ".")]
    pub(crate) workspace: PathBuf,

    /// Shared Aegis OS runtime state directory (`AOS_RUNTIME_DIR`, then `~/.aegis`).
    #[arg(long, global = true, default_value_os_t = default_runtime_dir())]
    pub(crate) runtime_dir: PathBuf,

    #[command(subcommand)]
    pub(crate) command: Commands,
}

#[derive(Subcommand)]
pub(crate) enum AgentAction {
    /// List detected agents and Phase 1 enforcement availability
    List,
    /// Register a declarative third-party adapter manifest
    Add { manifest: PathBuf },
    /// Check one agent's binary, config and bubblewrap support
    Doctor { id: String },
    /// Test binary/config, or live adapter hello/heartbeat/MCP inside `aegis-os run`
    Test { id: String },
}

#[derive(Subcommand)]
pub(crate) enum AdapterAction {
    /// Announce client/version/capabilities to the live session broker
    Hello {
        #[arg(long, default_value = "unknown")]
        client: String,
        #[arg(long, default_value = "unknown")]
        version: String,
        /// JSON object, e.g. '{"read_only":true,"binary_write":false}'
        #[arg(long)]
        capabilities: Option<String>,
    },
    /// Read the last hello/capability announcement
    Capabilities,
    /// Evaluate a native tool call against the live session broker
    Evaluate {
        tool: String,
        /// JSON object with tool input (path, command, url, ...)
        #[arg(long)]
        input: Option<String>,
    },
    /// Record an effect after a tool call
    Effect {
        tool: String,
        #[arg(long)]
        effect: String,
        #[arg(long)]
        input: Option<String>,
    },
    /// Send a session heartbeat
    Heartbeat,
    /// Query session metadata through the control socket
    Session,
}

#[derive(Subcommand)]
pub(crate) enum ArtifactAction {
    /// List organization CAS artifacts
    List,
    /// Fetch one artifact by URI or SHA-256
    Fetch {
        uri: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
pub(crate) enum ApprovalAction {
    /// List launcher commit approval tickets
    List,
    /// Show one approval ticket and its evidence
    Show { id: String },
    /// Approve a launcher commit ticket
    Approve { id: String },
    /// Deny a launcher commit ticket
    Deny { id: String },
    /// Serve a local web approval console
    Serve {
        #[arg(long, default_value_t = 7817)]
        port: u16,
        /// Optional fixed token; defaults to a random token
        #[arg(long)]
        token: Option<String>,
    },
}

#[derive(Subcommand)]
pub(crate) enum DeviceAction {
    /// Generate a QR pairing code on this Workstation for a laptop or mobile device
    Pair {
        /// Friendly name for this Workstation
        #[arg(long)]
        name: Option<String>,
        /// Pairing code validity window in seconds
        #[arg(long, default_value_t = 300)]
        ttl_secs: i64,
        /// Print pairing code and exit immediately without waiting for claim/approval
        #[arg(long, default_value_t = false)]
        no_wait: bool,
    },
    /// Join an existing trust ring using a pairing code (`aegis-pair:...`)
    Join {
        /// Pairing code printed by `aegis-os devices pair`
        pair_code: String,
        /// Friendly name for this device (e.g. `macbook-pro`)
        #[arg(long)]
        name: Option<String>,
    },
    /// List locally pinned and cloud-registered devices
    List {
        /// Machine-readable JSON output
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Revoke a paired device immediately (cuts active relay connections)
    Revoke {
        /// Device ID to revoke (e.g. `dev_...`)
        device_id: String,
    },
}

#[derive(Subcommand)]
pub(crate) enum HandoffAction {
    /// Package, encrypt client-side, and upload an offline E2EE handoff snapshot for a workspace
    Push {
        /// Optional Session ID (defaults to a fresh handoff session ID)
        session_id: Option<String>,
        /// Optional summary note included in `.aegis/HANDOFF.md`
        #[arg(short = 'm', long)]
        note: Option<String>,
        /// Pin this handoff so TTL garbage collection preserves it
        #[arg(long, default_value_t = false)]
        pin: bool,
    },
    /// Download and decrypt an offline E2EE handoff bundle (`--apply` restores files in an isolated branch)
    Pull {
        /// Session ID or Handoff ID
        session_id: String,
        /// Restore files and `.aegis/HANDOFF.md` into target workspace (creates `aegis/handoff-*` git branch)
        #[arg(long, default_value_t = false)]
        apply: bool,
        /// Target workspace directory (defaults to `--workspace`)
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// List encrypted offline handoff bundles and storage quota usage
    List {
        /// Machine-readable JSON output
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Delete an encrypted handoff bundle and reclaim orphaned chunks
    Rm {
        /// Handoff ID (`hnd_...`)
        handoff_id: String,
    },
}

#[derive(Subcommand)]
pub(crate) enum ConfigAction {
    /// Show effective resolved organization, workspace, execution mode, and config sources
    Show {
        /// Output machine-readable JSON
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub(crate) enum Commands {
    // ------------------------------------------------------------------------
    // Core Workflow
    // ------------------------------------------------------------------------

    /// [One-Step Global Setup] Automatically configure AGY, Claude Code, and Codex CLI globally
    #[command(next_help_heading = "Core Workflow")]
    Install {
        /// Optional custom home directory (defaults to `$HOME`; useful for testing/sandboxing)
        #[arg(long)]
        home_dir: Option<PathBuf>,
        /// Only print what would be configured without writing files
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        /// Install ~/.aegis/bin shims so agents launch through `aegis-os run` (enabled by default; kept for compatibility)
        #[arg(long, hide = true, default_value_t = false)]
        enforce: bool,
        /// Skip ~/.aegis/bin PATH shims (only configure client hooks/MCP; use `aegis-os run -- <agent>` manually)
        #[arg(long, default_value_t = false, conflicts_with = "enforce")]
        no_shim: bool,
        /// Suppress detailed per-client installation output
        #[arg(long, short = 'q', default_value_t = false)]
        quiet: bool,
        /// Configure all supported clients (AGY, Claude Code, Codex, OpenCode) even if not detected
        #[arg(long, default_value_t = false)]
        all_clients: bool,
        /// Configure only specific client(s) (`agy`, `claude`, `codex`, `opencode`); repeatable
        #[arg(long, value_name = "ID", conflicts_with = "all_clients")]
        client: Vec<String>,
    },

    /// Initialize project-local `.agents/` rules and workspace configuration
    #[command(name = "init", alias = "setup-agy", next_help_heading = "Core Workflow")]
    Init {
        #[arg(long, default_value_t = true)]
        strict_cow: bool,
    },

    /// Launch an agent process tree inside the enforced runtime (Linux bwrap / macOS Seatbelt)
    #[command(next_help_heading = "Core Workflow")]
    Run {
        /// Session mode (`implement` only in Phase 1)
        #[arg(long, default_value = "implement")]
        mode: String,
        /// Workspace domain profile (`auto`, `code`, `docs`, `data`, `binary`, `app_state`, `memory`, `mixed`)
        #[arg(long, default_value = "auto")]
        profile: String,
        /// Alias for `--mode observe`
        #[arg(long, default_value_t = false)]
        read_only: bool,
        /// Enforcement level (`enforced` or `isolated`; `unsandboxed` for break-glass bypass)
        #[arg(long, default_value = "enforced")]
        enforcement: String,
        /// Break-glass bypass: run directly on host without OS sandbox (NOT a security boundary)
        #[arg(long, visible_alias = "no-enforce", default_value_t = false)]
        unsandboxed: bool,
        /// Session spend cap in USD for L7 model API calls
        #[arg(long)]
        budget_usd: Option<f64>,
        /// Session total token cap for L7 model API calls
        #[arg(long)]
        max_tokens: Option<u64>,
        /// Outbound L7 DLP policy (`block`, `pseudonymize`, `off`)
        #[arg(long)]
        dlp_mode: Option<String>,
        /// Path to `.aegis/dlp.json` policy and custom pseudonym/pricing overrides
        #[arg(long)]
        dlp_config: Option<PathBuf>,
        /// Consecutive identical/failing tool turns before tripping loop breaker (`0` disables)
        #[arg(long)]
        max_loop_streak: Option<u32>,
        /// Plane 3 read-only registry proxy mode (`open-ro`, `lockfile`, `off`)
        #[arg(long, default_value = "open-ro")]
        registry_mode: String,
        /// Additional registry ecosystem routes explicitly permitted in `lockfile` mode
        #[arg(long = "registry-allow")]
        registry_allow: Vec<String>,
        /// Allow npm/pnpm/yarn lifecycle install scripts (`preinstall`/`postinstall`; disabled by default)
        #[arg(long, default_value_t = false)]
        allow_install_scripts: bool,
        /// Explicitly allow outbound connections from the sandbox to specific host 127.0.0.1 port(s) (repeatable or comma-separated, max 8; all other host ports stay denied)
        #[arg(long = "allow-host-port", value_delimiter = ',')]
        allow_host_ports: Vec<u16>,
        /// Run inside a dedicated hardware-virtualized zero-NIC MicroVM (`vfkit` / `cloud-hypervisor`, fail-closed)
        #[arg(long, default_value_t = false)]
        isolated: bool,
        /// vCPU count allocated to MicroVM when `--isolated` is enabled
        #[arg(long, default_value_t = 2)]
        vcpus: u32,
        /// Memory size in MiB allocated to MicroVM when `--isolated` is enabled
        #[arg(long, default_value_t = 2048)]
        mem_mb: u64,
        /// MCP Gateway tool exposure profile (`core`, `full`, `minimal`, `collab`, `standard`)
        #[arg(long)]
        tool_profile: Option<String>,
        /// Require E2EE cross-device relay sharing for this session (fails if not logged in)
        #[arg(long, default_value_t = false)]
        share: bool,
        /// Keep this session strictly local (do not announce to E2EE cloud relay)
        #[arg(long, default_value_t = false)]
        local_only: bool,
        /// Start the agent in the background and detach immediately (`aegis-os attach <id>` to connect)
        #[arg(long, default_value_t = false)]
        detach: bool,
        /// Resume from an existing stopped Aegis session ID (`ses_...`) or native agent conversation ID
        #[arg(long = "resume", value_name = "SESSION_OR_CONVERSATION_ID")]
        resume_session: Option<String>,
        /// Return exit code 10 (instead of 0) when the agent exits cleanly with pending shadow changes
        #[arg(long, default_value_t = false)]
        exit_code_on_changes: bool,
        /// Internal flag used by `--detach` child process
        #[arg(long, hide = true, default_value_t = false)]
        internal_detached_host: bool,
        /// Internal flag used by `--detach` to pass a pre-generated session ID
        #[arg(long, hide = true)]
        internal_session_id: Option<String>,
        /// Route Claude Code / Anthropic API traffic via an alternative provider or OpenCode config (`opencode`, `opencode-go`, `codex`, `chatgpt`, `openrouter`, `deepseek`, `openai`, `gemini`, `groq`, `mistral`, `xai`, `ollama`, or `http(s)://...`)
        #[arg(long)]
        via: Option<String>,
        /// Override target model for `--via` (e.g. `deepseek/deepseek-chat`, `google/gemini-2.5-pro`, `qwen3-coder:32b`)
        #[arg(long)]
        model: Option<String>,
        /// Agent command and arguments, after `--`
        #[arg(
            trailing_var_arg = true,
            allow_hyphen_values = true,
            required_unless_present = "resume_session"
        )]
        cmd: Vec<String>,
    },

    /// Show the latest (or named) enforced session
    #[command(next_help_heading = "Core Workflow")]
    Status {
        /// Session ID (e.g. `ses_...`); defaults to the latest session
        #[arg(value_name = "SESSION_ID", conflicts_with = "session")]
        session_id: Option<String>,
        #[arg(long)]
        session: Option<String>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Diff the latest (or named) session shadow against its baseline snapshot
    #[command(next_help_heading = "Core Workflow")]
    Diff {
        /// Session ID (e.g. `ses_...`); defaults to the latest session
        #[arg(value_name = "SESSION_ID", conflicts_with = "session")]
        session_id: Option<String>,
        #[arg(long)]
        session: Option<String>,
        /// Print unified-diff previews (enabled by default; kept for compatibility)
        #[arg(long, default_value_t = false)]
        render: bool,
        /// Show only changed file paths without unified diffs
        #[arg(long, visible_alias = "stat", default_value_t = false)]
        names_only: bool,
        /// Output machine-readable JSON with cryptographic diff evidence (`diff_hash`)
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Run the domain verification gate for the latest (or named) session
    #[command(hide = true)]
    Verify {
        /// Session ID (e.g. `ses_...`); defaults to the latest session
        #[arg(value_name = "SESSION_ID", conflicts_with = "session")]
        session_id: Option<String>,
        #[arg(long)]
        session: Option<String>,
        /// Override `.aegis/verify.json` / AOS_VERIFY_CMD
        #[arg(long)]
        cmd: Option<String>,
    },

    /// Commit the latest (or named) session shadow to the host workspace (human action)
    #[command(next_help_heading = "Core Workflow")]
    Commit {
        /// Session ID (e.g. `ses_...`); defaults to the latest session
        #[arg(value_name = "SESSION_ID", conflicts_with = "session")]
        session_id: Option<String>,
        #[arg(long)]
        session: Option<String>,
        /// Optional path filter
        #[arg(long = "path")]
        paths: Vec<String>,
        /// Explicitly allow commit-poisoning paths (.git/hooks, build.rs, CI config, ...)
        #[arg(long, default_value_t = false)]
        allow_sensitive: bool,
        /// Skip the interactive confirmation (still requires --allow-sensitive for sensitive paths)
        #[arg(long, short = 'y', default_value_t = false)]
        yes: bool,
        /// Cryptographic TOCTOU guard: abort if the current shadow diff SHA-256 does not match this expected hash
        #[arg(long, alias = "diff-hash")]
        expected_diff_hash: Option<String>,
        /// Keep the CoW shadow and agent_home after a full commit instead of auto-compacting
        #[arg(long, default_value_t = false)]
        keep_shadow: bool,
        /// Overwrite binary files concurrently modified on host and in the shadow
        #[arg(long, default_value_t = false)]
        overwrite_binaries: bool,
    },

    /// Discard the latest (or named) session shadow
    #[command(next_help_heading = "Core Workflow")]
    Discard {
        /// Session ID (e.g. `ses_...`); defaults to the latest session
        #[arg(value_name = "SESSION_ID", conflicts_with = "session")]
        session_id: Option<String>,
        #[arg(long)]
        session: Option<String>,
        /// Confirm discarding a live or dirty session with uncommitted shadow changes
        #[arg(long, short = 'y', default_value_t = false)]
        yes: bool,
    },

    /// List, inspect, compact, or remove local and shared cloud Agent sessions
    #[command(next_help_heading = "Core Workflow")]
    Sessions {
        /// Machine-readable JSON output
        #[arg(long, default_value_t = false)]
        json: bool,
        /// Sort order for local sessions (`time` or `size`)
        #[arg(long, value_enum, default_value_t = SessionSort::Time)]
        sort: SessionSort,
        /// Filter local sessions by workspace path
        #[arg(long, visible_alias = "dir")]
        project: Option<PathBuf>,
        /// Filter local sessions to the active workspace (`--workspace` / cwd)
        #[arg(long, default_value_t = false)]
        here: bool,
        /// Filter by status (`running`, `stale`, `exited`, `failed`, `committed`, `discarded`, `compacted`)
        #[arg(long)]
        status: Option<String>,
        /// Only show sessions with uncommitted CoW shadow changes
        #[arg(long, default_value_t = false)]
        dirty: bool,
        /// Maximum number of local sessions to display (ignored when `--all` is passed)
        #[arg(long, default_value_t = 20)]
        limit: usize,
        /// Show all matching local sessions without truncation
        #[arg(long, default_value_t = false)]
        all: bool,
        /// Skip querying remote cloud sessions
        #[arg(long, default_value_t = false)]
        local_only: bool,
        #[command(subcommand)]
        action: Option<SessionsAction>,
    },

    /// Attach interactively (or read-only with `--observe`) to a live local or E2EE remote session
    #[command(next_help_heading = "Core Workflow")]
    Attach {
        /// Session ID (e.g. `ses_...`)
        session_id: String,
        /// Attach in read-only observe mode (blocks PTY input, resize, and signals)
        #[arg(long, default_value_t = false)]
        observe: bool,
    },

    /// Explore K isolated CoW strategy/hypothesis paths in parallel (`run`, `status`, `diff`, `apply`, `resume`, `discard`)
    #[command(visible_alias = "paths", hide = true)]
    Explore {
        #[command(subcommand)]
        action: explore::ExploreAction,
    },

    // ------------------------------------------------------------------------
    // Security & Console
    // ------------------------------------------------------------------------

    /// Open the local Aegis Web Console (`dashboard`, `approvals`, `mcp`, `devices`)
    #[command(visible_aliases = ["ui", "web"], next_help_heading = "Security & Console")]
    Console {
        /// Loopback TCP port to listen on (falls back to an ephemeral port if default port is busy)
        #[arg(long, default_value_t = 7819)]
        port: u16,
        /// Initial tab (`dashboard`, `approvals`, `mcp`, `devices`)
        #[arg(long, default_value = "dashboard")]
        tab: String,
        /// Do not auto-open the system browser
        #[arg(long, default_value_t = false)]
        no_browser: bool,
        /// Pre-enable plaintext http:// loopback registries for local testing
        #[arg(long, default_value_t = false)]
        allow_local_http: bool,
    },

    /// Run a 5-second local Coding Agent Security & Approval Fatigue Audit and generate a shareable report (`audit-me`)
    #[command(name = "audit-me", visible_aliases = ["checkup", "risk-scan"], hide = true)]
    AuditMe {
        /// Optional custom home directory (defaults to `$HOME`)
        #[arg(long)]
        home_dir: Option<PathBuf>,
        /// Output only the copy-pasteable Markdown share card (for GitHub PRs, X, Reddit, Slack)
        #[arg(long, visible_alias = "markdown", default_value_t = false)]
        share: bool,
        /// Output raw JSON diagnostic report
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Approve (or `--deny`) the latest pending boundary escalation or commit ticket (auto-detects Local vs. Cloud mode)
    #[command(next_help_heading = "Security & Console")]
    Approve {
        /// Escalation or commit ticket ID (e.g. `esc-...`); defaults to the latest pending item when omitted
        escalation_id: Option<String>,
        /// Grant a scoped Session Lease (`--grant-lease=false` for one-shot approval)
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        grant_lease: bool,
        #[arg(long, alias = "ttl", default_value_t = 3600)]
        ttl_secs: u64,
        /// Reject the escalation instead of approving it
        #[arg(long, default_value_t = false)]
        deny: bool,
        /// List pending policy escalations (`esc-*`) and launcher commit approval tickets
        #[arg(long, default_value_t = false)]
        list: bool,
        /// Approver's 6-digit authenticator code (Cloud mode only; prompted when omitted)
        #[arg(long)]
        code: Option<String>,
        /// Open the interactive Web Approval Console (`/approve`) in the default browser
        #[arg(long, default_value_t = false)]
        web: bool,
    },

    /// Manage launcher commit approval tickets
    #[command(hide = true)]
    Approvals {
        #[command(subcommand)]
        action: ApprovalAction,
    },

    /// Explain the latest (or named) session's approval and audit trail
    #[command(next_help_heading = "Security & Console")]
    Why {
        /// Session ID (e.g. `ses_...`); defaults to the latest session
        #[arg(value_name = "SESSION_ID", conflicts_with = "session")]
        session_id: Option<String>,
        #[arg(long)]
        session: Option<String>,
    },

    /// Inspect pending boundary escalations and grant Session Leases
    #[command(hide = true)]
    Policy {
        #[command(subcommand)]
        action: PolicyAction,
    },

    /// Manage per-organization encrypted OrgVault persistence & crash recovery
    #[command(next_help_heading = "Security & Console")]
    Vault {
        #[command(subcommand)]
        action: VaultAction,
    },

    // ------------------------------------------------------------------------
    // Extensions & Cloud
    // ------------------------------------------------------------------------

    /// Zero-Trust MCP Registry, Hub & Firewall (`ui`, `search`, `install`, `remove`, `status`, `doctor`, `login`, `adopt`, `outbox`)
    #[command(next_help_heading = "Extensions & Cloud")]
    Mcp {
        #[command(subcommand)]
        action: mcp_guard::McpAction,
    },

    /// Local memory commands
    #[command(next_help_heading = "Extensions & Cloud")]
    Memory {
        #[command(subcommand)]
        action: MemoryAction,
    },

    /// Manage Aegis Cloud Sandbox bindings (`up`/`down`), source-only sync (`push`/`pull`), and Scale-to-Zero
    #[command(next_help_heading = "Extensions & Cloud")]
    Cloud {
        #[command(subcommand)]
        action: cloud::CloudAction,
    },

    /// Connect to an Aegis Team Gateway (`join`/`sync`/`status`/`leave`) for managed LLM keys & remote MCPs
    #[command(next_help_heading = "Extensions & Cloud")]
    Team {
        #[command(subcommand)]
        action: team::TeamAction,
    },

    /// Coordinate multiple cross-repo sandboxed sessions (`status`/`send`/`spawn`/`diff`/`commit`)
    #[command(next_help_heading = "Extensions & Cloud")]
    Collab {
        #[command(subcommand)]
        action: collab::CollabAction,
    },

    /// Monitor and interact with the Organization's Inter-Agent Communication (IPC) Bus
    #[command(hide = true)]
    Ipc {
        #[command(subcommand)]
        action: IpcAction,
    },

    /// Inspect Google A2A multi-agent tasks
    #[command(hide = true)]
    A2a {
        #[command(subcommand)]
        action: A2aAction,
    },

    /// Manage paired devices in your E2EE cross-device trust ring (`pair`, `join`, `list`, `revoke`)
    #[command(hide = true)]
    Devices {
        #[command(subcommand)]
        action: DeviceAction,
    },

    /// Encrypt, deduplicate, and restore offline session handoff bundles (`push`, `pull`, `list`, `rm`)
    #[command(hide = true)]
    Handoff {
        #[command(subcommand)]
        action: HandoffAction,
    },

    /// Publish session artifacts to the organization SHA-256 CAS
    #[command(hide = true)]
    Publish {
        #[arg(long)]
        session: Option<String>,
        /// File or directory (relative to the shadow); defaults to changed files
        #[arg(long = "path")]
        paths: Vec<String>,
    },

    /// Inspect or fetch organization CAS artifacts
    #[command(hide = true)]
    Artifacts {
        #[command(subcommand)]
        action: ArtifactAction,
    },

    /// Display the Mission Control dashboard for all Agents, CoW Workspaces, IPC & Escalations
    #[command(hide = true)]
    Top,

    // ------------------------------------------------------------------------
    // Maintenance & Diagnostics
    // ------------------------------------------------------------------------

    /// Check installation health for AGY, Claude Code, Codex CLI, and sandbox readiness
    #[command(next_help_heading = "Maintenance & Diagnostics")]
    Doctor {
        #[arg(long)]
        home_dir: Option<PathBuf>,
        /// Output machine-readable JSON diagnostics
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Inspect effective resolved organization, workspace, execution mode, and config sources
    #[command(next_help_heading = "Maintenance & Diagnostics")]
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },

    /// Inspect Agent support and Phase 1 enforcement readiness
    #[command(hide = true)]
    Agent {
        #[command(subcommand)]
        action: AgentAction,
    },

    /// Inspect Aegis OS runtime disk usage across vaults, CoW shadows, build caches, and sessions
    #[command(visible_alias = "du", hide = true)]
    Disk {
        /// Maximum number of largest entries to show in the top consumers list
        #[arg(long, default_value_t = 20)]
        top: usize,
        /// Output raw JSON report
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Reclaim offline agent caches, scratch dirs, old exited sessions, and clean shadows under `--runtime-dir` (default `~/.aegis`)
    #[command(visible_alias = "prune", next_help_heading = "Maintenance & Diagnostics")]
    Gc {
        /// Only prune items older than N days (`0` skips age filtering for eligible offline items)
        #[arg(long, default_value_t = 7)]
        older_than_days: u64,
        /// Also include clean offline CoW shadow workspaces (`cow_workspace`)
        #[arg(long, default_value_t = false)]
        include_shadows: bool,
        /// Allow deleting dirty offline CoW shadows (requires `--include-shadows`; discards unrecovered edits)
        #[arg(long, default_value_t = false)]
        force_dirty: bool,
        /// Preview reclaimable space without deleting anything (default behavior unless `--yes` is passed)
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        /// Apply planned deletions and vault compactions (required to actually free disk space)
        #[arg(long, short = 'y', default_value_t = false, conflicts_with = "dry_run")]
        yes: bool,
        /// Compact unmounted APFS `.sparsebundle` vaults via `hdiutil compact` on macOS (skips mounted vaults with lock hint)
        #[arg(long, default_value_t = false)]
        compact_vaults: bool,
        /// Keep at most N full (uncompacted) sessions per workspace; compact older clean sessions
        #[arg(long)]
        keep_last: Option<usize>,
        /// Compact oldest clean sessions until total session payload is under this limit (in GiB)
        #[arg(long)]
        max_gb: Option<f64>,
        /// Compact eligible old sessions (preserve audit metadata) instead of deleting session directories
        #[arg(long, default_value_t = false)]
        compact_only: bool,
        /// Output raw JSON plan/result
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// View local usage analytics (pass `--fleet` for GitHub Release downloads & remote fleet metrics)
    #[command(visible_alias = "telemetry", hide = true)]
    Stats {
        /// Optional Aegis Cloud endpoint URL (e.g. `https://cloud.aegis-os.dev`)
        #[arg(long)]
        endpoint: Option<String>,
        /// Optional operator/admin token for remote `/v1/telemetry/stats`
        #[arg(long)]
        admin_secret: Option<String>,
        /// GitHub repository (`owner/repo`) for live Star/Fork and Release binary download metrics (used with `--fleet`)
        #[arg(long, default_value = "heurion-org/aegis-os")]
        repo: String,
        /// Fetch remote GitHub release/star metrics and remote cloud fleet stats (`AOS_CLOUD_ENDPOINT`)
        #[arg(long, default_value_t = false)]
        fleet: bool,
        /// Output raw JSON
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Diagnose local agent sandbox stalls & retries from zero-PII friction telemetry (`~/.aegis/friction_events.jsonl`)
    #[command(hide = true)]
    Insights {
        /// Trailing window in days (default: 30)
        #[arg(long, default_value_t = 30)]
        days: u32,
        /// Output machine-readable JSON
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Preview or submit anonymized aggregate friction metrics (defaults to `--dry-run`; passes NO code, paths, domains, or commands)
    #[command(hide = true)]
    Feedback {
        /// Trailing window in days (default: 30)
        #[arg(long, default_value_t = 30)]
        days: u32,
        /// Print preview JSON locally without sending (default behavior unless `--send` is passed)
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        /// Explicitly upload the zero-PII aggregate summary to telemetry endpoint
        #[arg(long, default_value_t = false, conflicts_with = "dry_run")]
        send: bool,
        /// Override telemetry endpoint URL (defaults to `AOS_TELEMETRY_URL` / `AOS_CLOUD_ENDPOINT` / https://heurion.org/aegis-cloud)
        #[arg(long)]
        endpoint: Option<String>,
    },

    /// Inspect host MicroVM readiness and manage verified kernel/initramfs images (`status`, `pull`, `verify`)
    #[command(hide = true)]
    Vm {
        #[command(subcommand)]
        action: vm::VmAction,
    },

    /// Upgrade Aegis OS in-place (Homebrew / Source / Cargo / Signed Release) and refresh client integrations
    #[command(visible_aliases = ["update", "self-update"], next_help_heading = "Maintenance & Diagnostics")]
    Upgrade {
        /// Check current version vs latest available release and inspect client config drift
        #[arg(long, default_value_t = false)]
        check: bool,
        /// Upgrade source (`auto`, `release`, `brew`, `source`, `cargo`)
        #[arg(long, default_value = "auto")]
        method: String,
        /// Target release tag (e.g. `v0.4.6`) when upgrading via `release` or `cargo`
        #[arg(long, visible_alias = "target-version")]
        tag: Option<String>,
        /// Explicit path to local Aegis OS source checkout (for `--method source`)
        #[arg(long)]
        source_dir: Option<PathBuf>,
        /// Build offline when using `--method source` (or skip remote lookup with `--check`)
        #[arg(long, default_value_t = false)]
        offline: bool,
        /// Skip binary upgrade and only re-sync client MCP/Hook/rule integrations and shims
        #[arg(long, default_value_t = false)]
        refresh_only: bool,
        /// Upgrade the binary only without updating client MCP/Hook configurations
        #[arg(long, default_value_t = false)]
        no_refresh: bool,
        /// Print detected install method and upgrade plan without modifying files or binary
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        /// Show detailed download URLs, internal paths, and client refresh logs
        #[arg(long, short = 'v', default_value_t = false)]
        verbose: bool,
        /// Optional custom home directory for post-upgrade client refresh (defaults to `$HOME`)
        #[arg(long)]
        home_dir: Option<PathBuf>,
    },

    /// Remove Aegis PATH shims, client MCP/Hook/rule integrations, and optionally runtime/vault data
    #[command(next_help_heading = "Maintenance & Diagnostics")]
    Uninstall {
        /// Only remove ~/.aegis/bin shims and shell PATH block; keep client MCP/Hook integrations
        #[arg(long, default_value_t = false)]
        shim_only: bool,
        /// Also lock/destroy all OrgVaults, delete ~/.aegis runtime state, and remove master KEK material
        #[arg(long, default_value_t = false)]
        purge: bool,
        /// Also remove Aegis-generated files inside `<workspace>/.agents/`
        #[arg(long, default_value_t = false)]
        workspace_clean: bool,
        /// Preview what would be removed without modifying files or vaults
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        /// Confirm destructive `--purge` non-interactively
        #[arg(long, short = 'y', default_value_t = false)]
        yes: bool,
        /// Optional custom home directory (defaults to `$HOME`; useful for testing/sandboxing)
        #[arg(long)]
        home_dir: Option<PathBuf>,
    },

    // ------------------------------------------------------------------------
    // Hidden / Internal / Legacy Compatibility Commands
    // ------------------------------------------------------------------------

    /// Print the latest enforced session directory (Phase 1)
    #[command(hide = true)]
    Last,

    /// Agent Adapter Protocol client (talk to the per-session broker)
    #[command(hide = true)]
    Adapter {
        #[command(subcommand)]
        action: AdapterAction,
    },

    /// Inspect and manage the Agent's Copy-on-Write Shadow Workspace
    #[command(hide = true)]
    Workspace {
        #[command(subcommand)]
        action: WorkspaceAction,
    },

    /// Start Aegis OS as an MCP Server over Stdio (used automatically by `agy`, `claude`, and `codex`)
    #[command(hide = true)]
    McpStdio,

    /// [Internal] In-sandbox MCP stdio → session broker bridge
    #[command(hide = true)]
    McpBridge,

    /// Native lifecycle hook handler for AGY & Claude Code (`SessionStart`, `PreToolUse`)
    #[command(hide = true)]
    AgyHook {
        #[arg(long, default_value = "PreToolUse")]
        event: String,
        #[arg(long, default_value_t = true)]
        strict_cow: bool,
    },

    /// Start the local Aegis Memory Gateway for remote UOMP Agents (alias for `aegis-os memory gateway`)
    #[command(hide = true)]
    MemoryGateway {
        /// Listen address (put a TLS 1.3 / mTLS terminator in front in production).
        #[arg(long, default_value = "127.0.0.1:9443")]
        listen: String,
        /// Local UOMP Memory Guard base URL.
        #[arg(long, default_value = "http://127.0.0.1:9374")]
        guard_url: String,
        /// Path to the UOMP Ed25519 public JWK.
        #[arg(long)]
        public_key: PathBuf,
        /// Expected UOMP token audience (Gateway public URL).
        #[arg(long)]
        audience: String,
        /// Allowed request endpoint prefix. Repeatable.
        #[arg(long = "allowed-endpoint")]
        allowed_endpoints: Vec<String>,
        /// Maximum accepted token lifetime in seconds.
        #[arg(long, default_value_t = 600)]
        max_token_ttl_secs: i64,
        /// Optional JSONL audit log. Defaults to stderr.
        #[arg(long)]
        audit_log: Option<PathBuf>,
        /// TLS certificate chain (PEM). Requires --tls-key.
        #[arg(long)]
        tls_cert: Option<PathBuf>,
        /// TLS private key (PEM). Requires --tls-cert.
        #[arg(long)]
        tls_key: Option<PathBuf>,
        /// Client CA bundle (PEM). Enables mTLS when set.
        #[arg(long)]
        client_ca: Option<PathBuf>,
    },

    /// Start the persistent Aegis OS HTTP MCP Daemon & Egress Proxy Server
    #[command(hide = true)]
    Daemon {
        #[arg(long, default_value = "127.0.0.1:7080")]
        listen: String,
        #[arg(long, default_value = "127.0.0.1:18080")]
        egress_listen: String,
        /// Disable authentication: identity comes from `X-Aegis-*` headers and every endpoint
        /// (including approvals) is open to anything that can reach the port. Local debugging only.
        #[arg(long, default_value_t = false)]
        insecure_no_auth: bool,
    },

    /// Start the authenticated local Control Daemon for Aegis Desktop (`human_token` Bearer auth)
    #[command(name = "desktop-daemon", hide = true)]
    DesktopDaemon {
        #[arg(long, default_value = "127.0.0.1:0")]
        listen: String,
    },

    /// Run the Quantitative Paper Benchmark Suite (RQ1 - RQ5) and output Markdown & LaTeX tables
    #[command(hide = true)]
    Bench {
        /// Optional path to write the publication-ready Markdown + LaTeX benchmark report
        #[arg(long, default_value = "BENCHMARK_REPORT.md")]
        report_out: PathBuf,
    },

    /// Run a complete end-to-end simulation of heterogeneous Agents (`agy` + `claude` + `codex`) collaborating
    #[command(hide = true)]
    Demo,

    /// [Internal] Linux in-sandbox egress & preview shim: relays loopback proxy/preview ports over
    /// Unix sockets between host and sandbox netns, then runs a command. Spawned by `aos-sandbox`
    /// or `aegis-os run`, not for direct use.
    #[command(hide = true)]
    EgressShim {
        /// Optional loopback `host:port` to listen on inside the sandbox network namespace
        #[arg(long)]
        listen: Option<String>,
        /// Optional Unix socket of the host-side egress bridge
        #[arg(long)]
        unix: Option<PathBuf>,
        /// Optional host->sandbox preview relays (`<port>:<unix_sock_path>`)
        #[arg(long = "preview")]
        preview: Vec<String>,
        /// Outward host loopback port forward (`<port>:<unix_sock>`, repeatable)
        #[arg(long = "host-port")]
        host_port: Vec<String>,
        /// Command (and arguments) to run once the relays are listening
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true)]
        cmd: Vec<String>,
    },
}

#[derive(Subcommand)]
pub(crate) enum MemoryAction {
    /// Import a Markdown directory into the local memory store
    Import {
        path: PathBuf,
        #[arg(long, default_value = "notes")]
        tag: String,
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// Add or update a memory item
    Add {
        key: String,
        /// Value string or JSON literal
        value: String,
        /// Tag(s) for this item (repeatable; defaults to `notes`)
        #[arg(long = "tag")]
        tags: Vec<String>,
        /// Sensitivity level (`low`, `medium`, `high`)
        #[arg(long, default_value = "low")]
        sensitivity: String,
        /// Optional human-readable description
        #[arg(long)]
        description: Option<String>,
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// Delete a memory item by key
    Delete {
        key: String,
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// Read one memory item by key
    #[command(hide = true)]
    Read {
        key: String,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// List memory items
    List {
        #[arg(long)]
        tag: Option<String>,
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// Search memory items by key, tag, description, or value
    Search {
        query: String,
        #[arg(long)]
        tag: Option<String>,
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// Show local memory store status
    Status {
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// Run an MCP stdio bridge with on-demand consent
    #[command(hide = true)]
    Mcp {
        #[arg(long)]
        store: Option<PathBuf>,
        #[arg(long)]
        public_key: Option<PathBuf>,
        #[arg(long)]
        token: Option<String>,
    },
    /// Start the local Aegis memory server
    #[command(hide = true)]
    Serve {
        #[arg(long, default_value = "127.0.0.1:9374")]
        listen: String,
        #[arg(long)]
        store: Option<PathBuf>,
        #[arg(long)]
        auth_db: Option<PathBuf>,
        #[arg(long)]
        secrets: Option<PathBuf>,
        #[arg(long)]
        admin_token: Option<String>,
        #[arg(long)]
        bridge_token: Option<String>,
        #[arg(long)]
        public_url: Option<String>,
    },
    /// Set up an MCP client with on-demand consent
    Setup {
        client: String,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long, default_value = "notes")]
        tag: String,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        listen: Option<String>,
        #[arg(long)]
        no_server: bool,
    },
    /// List pending consent requests
    #[command(hide = true)]
    Pending {
        #[arg(long, default_value = "http://127.0.0.1:9374")]
        url: String,
        #[arg(long)]
        admin_token: Option<String>,
    },
    /// Approve a pending consent request
    Approve {
        id: String,
        #[arg(long, default_value = "http://127.0.0.1:9374")]
        url: String,
        #[arg(long)]
        admin_token: Option<String>,
    },
    /// Deny a pending consent request
    #[command(hide = true)]
    Deny {
        id: String,
        #[arg(long, default_value = "http://127.0.0.1:9374")]
        url: String,
        #[arg(long)]
        admin_token: Option<String>,
    },
    /// Connect a client with a pre-authorized token
    Connect {
        client: String,
        #[arg(long)]
        scope: Vec<String>,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        listen: Option<String>,
        #[arg(long)]
        no_server: bool,
    },
    /// Remove a client config and revoke its session
    #[command(hide = true)]
    Disconnect {
        client: String,
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// List memory sessions
    #[command(hide = true)]
    Sessions {
        #[arg(long, default_value = "http://127.0.0.1:9374")]
        url: String,
        #[arg(long)]
        admin_token: Option<String>,
        /// Only show sessions bound to this A2A task
        #[arg(long)]
        task_id: Option<String>,
    },
    /// Revoke a memory session
    #[command(hide = true)]
    Revoke {
        id: String,
        #[arg(long, default_value = "http://127.0.0.1:9374")]
        url: String,
        #[arg(long)]
        admin_token: Option<String>,
    },
    /// Show the access audit log
    #[command(hide = true)]
    Audit {
        #[arg(long, default_value = "http://127.0.0.1:9374")]
        url: String,
        #[arg(long)]
        admin_token: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Alias for `pending`
    #[command(hide = true)]
    Approvals {
        #[arg(long, default_value = "http://127.0.0.1:9374")]
        url: String,
        #[arg(long)]
        admin_token: Option<String>,
    },
    /// Stop the background memory server
    #[command(hide = true)]
    Stop {
        #[arg(long)]
        pid_file: Option<PathBuf>,
    },
    /// Open the local consent approval UI
    Ui {
        #[arg(long, default_value = "127.0.0.1:9375")]
        listen: String,
        #[arg(long, default_value = "http://127.0.0.1:9374")]
        url: String,
        #[arg(long)]
        admin_token: Option<String>,
        #[arg(long)]
        no_open: bool,
    },
    /// Review staged Agent writes
    #[command(hide = true)]
    Staged {
        #[command(subcommand)]
        action: StagedAction,
    },
    /// Inspect encrypted Agent payloads
    #[command(hide = true)]
    Payload {
        #[command(subcommand)]
        action: PayloadAction,
    },
    /// Start the local Aegis Memory Gateway for remote UOMP Agents
    #[command(hide = true)]
    Gateway {
        /// Listen address (put a TLS 1.3 / mTLS terminator in front in production).
        #[arg(long, default_value = "127.0.0.1:9443")]
        listen: String,
        /// Local UOMP Memory Guard base URL.
        #[arg(long, default_value = "http://127.0.0.1:9374")]
        guard_url: String,
        /// Path to the UOMP Ed25519 public JWK.
        #[arg(long)]
        public_key: PathBuf,
        /// Expected UOMP token audience (Gateway public URL).
        #[arg(long)]
        audience: String,
        /// Allowed request endpoint prefix. Repeatable.
        #[arg(long = "allowed-endpoint")]
        allowed_endpoints: Vec<String>,
        /// Maximum accepted token lifetime in seconds.
        #[arg(long, default_value_t = 600)]
        max_token_ttl_secs: i64,
        /// Optional JSONL audit log. Defaults to stderr.
        #[arg(long)]
        audit_log: Option<PathBuf>,
        /// TLS certificate chain (PEM). Requires --tls-key.
        #[arg(long)]
        tls_cert: Option<PathBuf>,
        /// TLS private key (PEM). Requires --tls-cert.
        #[arg(long)]
        tls_key: Option<PathBuf>,
        /// Client CA bundle (PEM). Enables mTLS when set.
        #[arg(long)]
        client_ca: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
pub(crate) enum PayloadAction {
    /// List stored payloads
    List {
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// Fetch an encrypted payload envelope
    Get {
        id: String,
        #[arg(short, long)]
        output: Option<PathBuf>,
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// Delete a payload
    Delete {
        id: String,
        #[arg(long)]
        db: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
pub(crate) enum StagedAction {
    /// List staged writes
    List {
        #[arg(long)]
        status: Option<String>,
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// Approve and apply a staged write
    Approve {
        id: String,
        #[arg(long, default_value = "cli")]
        reviewed_by: String,
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// Deny a staged write without changing the store
    Deny {
        id: String,
        #[arg(long, default_value = "cli")]
        reviewed_by: String,
        #[arg(long)]
        db: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
pub(crate) enum WorkspaceAction {
    Status,
    Diff {
        #[arg(long)]
        snapshot: Option<String>,
    },
    Snapshot {
        #[arg(long, default_value = "cli-checkpoint")]
        label: String,
    },
    Rollback {
        #[arg(long)]
        snapshot_id: String,
    },
    /// Show or set the workspace domain profile (`code`, `docs`, `data`, `binary`, `mixed`, ...)
    Profile {
        /// Omit to inspect the current profile
        profile: Option<String>,
    },
    Commit,
}

#[derive(Subcommand)]
pub(crate) enum VaultAction {
    /// Inspect encrypted OrgVault status across organizations and check for recoverable dead-PID shadows
    Status {
        /// Output raw JSON status
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Unlock / mount the organization's encrypted OrgVault volume
    Unlock,
    /// Lock / unmount the organization's encrypted OrgVault volume
    Lock,
    /// Adopt an orphaned dead-PID shadow workspace from a previous agent session into the current agent
    Recover {
        /// Previous orphaned agent ID (as shown by `aegis-os vault status` or `workspace_status`)
        #[arg(long)]
        from_agent: String,
        /// Target organization ID override (defaults to `--org` / resolved org)
        #[arg(long)]
        org: Option<String>,
    },
}

#[derive(Subcommand)]
pub(crate) enum PolicyAction {
    Status,
    /// Inspect an escalation's metadata, changed files, and unified code diff before approving (aliases: show, inspect)
    #[command(visible_aliases = ["show", "inspect"])]
    Diff {
        /// Escalation ID (e.g., esc-1f88d046). If omitted, inspects the most recent pending escalation.
        escalation_id: Option<String>,
        /// Output raw JSON instead of human-readable colored diff
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    Approve {
        /// Escalation ID (defaults to the latest pending escalation when omitted)
        escalation_id: Option<String>,
        #[arg(long, alias = "ttl", default_value_t = 3600)]
        ttl_secs: i64,
    },
    Lease {
        #[arg(long, default_value = "workspace_commit")]
        action_pattern: String,
        #[arg(long, alias = "ttl", default_value_t = 3600)]
        ttl_secs: i64,
        /// Optional A2A task id; binds the lease to that task
        #[arg(long)]
        task_id: Option<String>,
    },
    /// Watch for new pending boundary escalations (run in a side terminal)
    Watch {
        #[arg(long, default_value_t = 2)]
        interval_secs: u64,
    },
}

#[derive(Subcommand)]
pub(crate) enum IpcAction {
    Peers {
        /// Only show peers in the current Organization (default shows both current Org and Global Workstation Peers)
        #[arg(long, default_value_t = false)]
        org_only: bool,
    },
    Inbox {
        #[arg(long, default_value_t = false)]
        all: bool,
    },
    Send {
        #[arg(long)]
        to: String,
        #[arg(long)]
        subject: String,
        #[arg(long)]
        message: String,
    },
    /// Send a stateful A2A task request
    Request {
        #[arg(long)]
        to: String,
        #[arg(long)]
        subject: String,
        #[arg(long)]
        message: String,
        #[arg(long)]
        timeout_secs: Option<u64>,
    },
}

#[derive(Subcommand)]
pub(crate) enum A2aAction {
    /// Show A2A tasks for the current organization
    Board {
        /// Include terminal tasks older than 24 hours
        #[arg(long, default_value_t = false)]
        all: bool,
        /// Machine-readable JSON
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Show one A2A task
    Show {
        id: String,
        /// Machine-readable JSON
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum SessionSort {
    Time,
    Size,
}

#[derive(Subcommand, Debug)]
pub(crate) enum SessionsAction {
    /// Show detailed metadata and disk breakdown for a single session
    Show {
        /// Session ID (e.g. `ses_...`)
        session_id: String,
        /// Machine-readable JSON output
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Compact session(s): remove CoW shadow & agent_home while preserving audit metadata
    Compact {
        /// Session IDs to compact (omit when using `--all-clean`)
        sessions: Vec<String>,
        /// Compact all finished, clean (no uncommitted diffs) sessions
        #[arg(long, default_value_t = false)]
        all_clean: bool,
        /// Restrict `--all-clean` to sessions belonging to this workspace path
        #[arg(long, visible_alias = "dir")]
        project: Option<PathBuf>,
        /// Restrict `--all-clean` to sessions belonging to the current workspace (`--workspace` / cwd)
        #[arg(long, default_value_t = false)]
        here: bool,
        /// Only compact sessions at least N days old (used with `--all-clean`)
        #[arg(long)]
        older_than_days: Option<u64>,
        /// Allow compacting dirty sessions with uncommitted shadow changes
        #[arg(long, default_value_t = false)]
        force: bool,
        /// Preview reclaimable space without deleting anything (default unless `--yes` is passed)
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        /// Apply compaction deletions
        #[arg(long, short = 'y', default_value_t = false, conflicts_with = "dry_run")]
        yes: bool,
        /// Machine-readable JSON output
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Permanently delete session(s) including audit logs and linked vault shadows
    Rm {
        /// Session IDs to remove
        #[arg(required = true)]
        sessions: Vec<String>,
        /// Allow deleting dirty sessions with uncommitted shadow changes
        #[arg(long, default_value_t = false)]
        force: bool,
        /// Preview deletions without removing anything (default unless `--yes` is passed)
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        /// Apply permanent deletions
        #[arg(long, short = 'y', default_value_t = false, conflicts_with = "dry_run")]
        yes: bool,
        /// Machine-readable JSON output
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_session_history_and_gc_subcommands() {
        // Top-level `Cli` holds ~40 `Commands` variants; run on an 8 MiB stack matching macOS main().
        std::thread::Builder::new()
            .stack_size(8 * 1024 * 1024)
            .spawn(|| {
                {
                    let cli = Cli::try_parse_from([
                        "aegis-os",
                        "sessions",
                        "--sort",
                        "size",
                        "--here",
                        "--dirty",
                        "--local-only",
                        "--all",
                        "--status",
                        "exited",
                    ])
                    .unwrap();
                    assert!(matches!(
                        cli.command,
                        Commands::Sessions {
                            sort: SessionSort::Size,
                            here: true,
                            dirty: true,
                            local_only: true,
                            all: true,
                            action: None,
                            ..
                        }
                    ));
                }

                {
                    let show = Cli::try_parse_from(["aegis-os", "sessions", "show", "ses_123", "--json"])
                        .unwrap();
                    assert!(matches!(
                        show.command,
                        Commands::Sessions {
                            action: Some(SessionsAction::Show { json: true, .. }),
                            ..
                        }
                    ));
                }

                {
                    let compact = Cli::try_parse_from([
                        "aegis-os",
                        "sessions",
                        "compact",
                        "--all-clean",
                        "--here",
                        "--older-than-days",
                        "3",
                        "--yes",
                    ])
                    .unwrap();
                    assert!(matches!(
                        compact.command,
                        Commands::Sessions {
                            action: Some(SessionsAction::Compact {
                                all_clean: true,
                                here: true,
                                older_than_days: Some(3),
                                yes: true,
                                ..
                            }),
                            ..
                        }
                    ));
                }

                {
                    let rm = Cli::try_parse_from([
                        "aegis-os",
                        "sessions",
                        "rm",
                        "ses_1",
                        "ses_2",
                        "--force",
                        "--yes",
                    ])
                    .unwrap();
                    assert!(matches!(
                        rm.command,
                        Commands::Sessions {
                            action: Some(SessionsAction::Rm {
                                force: true,
                                yes: true,
                                ..
                            }),
                            ..
                        }
                    ));
                }

                {
                    let status =
                        Cli::try_parse_from(["aegis-os", "status", "--session", "ses_1", "--json"])
                            .unwrap();
                    assert!(matches!(
                        status.command,
                        Commands::Status {
                            session_id: None,
                            session: Some(_),
                            json: true,
                        }
                    ));
                }

                {
                    let commit =
                        Cli::try_parse_from(["aegis-os", "commit", "--keep-shadow", "--yes"]).unwrap();
                    assert!(matches!(
                        commit.command,
                        Commands::Commit {
                            keep_shadow: true,
                            yes: true,
                            ..
                        }
                    ));
                }

                {
                    let gc = Cli::try_parse_from([
                        "aegis-os",
                        "gc",
                        "--keep-last",
                        "3",
                        "--max-gb",
                        "2.5",
                        "--compact-only",
                        "--yes",
                    ])
                    .unwrap();
                    assert!(matches!(
                        gc.command,
                        Commands::Gc {
                            keep_last: Some(3),
                            max_gb: Some(_),
                            compact_only: true,
                            yes: true,
                            ..
                        }
                    ));
                }

                {
                    let install_default = Cli::try_parse_from(["aegis-os", "install"]).unwrap();
                    assert!(matches!(
                        install_default.command,
                        Commands::Install {
                            enforce: false,
                            no_shim: false,
                            ..
                        }
                    ));

                    let install_no_shim =
                        Cli::try_parse_from(["aegis-os", "install", "--no-shim"]).unwrap();
                    assert!(matches!(
                        install_no_shim.command,
                        Commands::Install {
                            enforce: false,
                            no_shim: true,
                            ..
                        }
                    ));

                    let install_enforce =
                        Cli::try_parse_from(["aegis-os", "install", "--enforce"]).unwrap();
                    assert!(matches!(
                        install_enforce.command,
                        Commands::Install {
                            enforce: true,
                            no_shim: false,
                            ..
                        }
                    ));

                    assert!(
                        Cli::try_parse_from(["aegis-os", "install", "--enforce", "--no-shim"])
                            .is_err()
                    );

                    let install_all =
                        Cli::try_parse_from(["aegis-os", "install", "--all-clients"]).unwrap();
                    assert!(matches!(
                        install_all.command,
                        Commands::Install {
                            all_clients: true,
                            ..
                        }
                    ));

                    let install_clients = Cli::try_parse_from([
                        "aegis-os",
                        "install",
                        "--client",
                        "claude",
                        "--client",
                        "codex",
                    ])
                    .unwrap();
                    assert!(matches!(
                        install_clients.command,
                        Commands::Install {
                            all_clients: false,
                            ref client,
                            ..
                        } if client == &vec!["claude".to_string(), "codex".to_string()]
                    ));

                    assert!(
                        Cli::try_parse_from([
                            "aegis-os",
                            "install",
                            "--all-clients",
                            "--client",
                            "claude"
                        ])
                        .is_err()
                    );

                    let run_exit_changes = Cli::try_parse_from([
                        "aegis-os",
                        "run",
                        "--exit-code-on-changes",
                        "--",
                        "claude",
                    ])
                    .unwrap();
                    assert!(matches!(
                        run_exit_changes.command,
                        Commands::Run {
                            exit_code_on_changes: true,
                            ..
                        }
                    ));

                    let diff_names =
                        Cli::try_parse_from(["aegis-os", "diff", "--names-only"]).unwrap();
                    assert!(matches!(
                        diff_names.command,
                        Commands::Diff {
                            names_only: true,
                            ..
                        }
                    ));
                    let diff_stat =
                        Cli::try_parse_from(["aegis-os", "diff", "--stat"]).unwrap();
                    assert!(matches!(
                        diff_stat.command,
                        Commands::Diff {
                            names_only: true,
                            ..
                        }
                    ));

                    let commit_bin =
                        Cli::try_parse_from(["aegis-os", "commit", "--overwrite-binaries"])
                            .unwrap();
                    assert!(matches!(
                        commit_bin.command,
                        Commands::Commit {
                            overwrite_binaries: true,
                            ..
                        }
                    ));

                    let discard_yes =
                        Cli::try_parse_from(["aegis-os", "discard", "-y"]).unwrap();
                    assert!(matches!(
                        discard_yes.command,
                        Commands::Discard { yes: true, .. }
                    ));

                    let run_unsandboxed =
                        Cli::try_parse_from(["aegis-os", "run", "--unsandboxed", "--", "claude"])
                            .unwrap();
                    assert!(matches!(
                        run_unsandboxed.command,
                        Commands::Run {
                            unsandboxed: true,
                            ..
                        }
                    ));

                    let run_no_enforce =
                        Cli::try_parse_from(["aegis-os", "run", "--no-enforce", "--", "claude"])
                            .unwrap();
                    assert!(matches!(
                        run_no_enforce.command,
                        Commands::Run {
                            unsandboxed: true,
                            ..
                        }
                    ));

                    let run_via_opencode =
                        Cli::try_parse_from(["aegis-os", "run", "--via", "opencode", "--", "claude"])
                            .unwrap();
                    assert!(matches!(
                        run_via_opencode.command,
                        Commands::Run {
                            via: Some(ref v),
                            model: None,
                            ..
                        } if v == "opencode"
                    ));

                    let run_via_model = Cli::try_parse_from([
                        "aegis-os",
                        "run",
                        "--via",
                        "openrouter",
                        "--model",
                        "google/gemini-2.5-pro",
                        "--",
                        "claude",
                    ])
                    .unwrap();
                    assert!(matches!(
                        run_via_model.command,
                        Commands::Run {
                            via: Some(ref v),
                            model: Some(ref m),
                            ..
                        } if v == "openrouter" && m == "google/gemini-2.5-pro"
                    ));

                    // Batch 5B-2 CLI additions: init / setup-agy alias, config show, doctor --runtime-dir --json,
                    // commit -y, stats --fleet, approve --grant-lease=false, vault recover --org, memory add/delete/gateway.
                    let init_cmd = Cli::try_parse_from(["aegis-os", "init"]).unwrap();
                    assert!(matches!(init_cmd.command, Commands::Init { strict_cow: true }));
                    let setup_agy_alias = Cli::try_parse_from(["aegis-os", "setup-agy"]).unwrap();
                    assert!(matches!(setup_agy_alias.command, Commands::Init { strict_cow: true }));

                    let cfg_show = Cli::try_parse_from(["aegis-os", "config", "show", "--json"]).unwrap();
                    assert!(matches!(
                        cfg_show.command,
                        Commands::Config { action: ConfigAction::Show { json: true } }
                    ));

                    let commit_short_y = Cli::try_parse_from(["aegis-os", "commit", "-y"]).unwrap();
                    assert!(matches!(commit_short_y.command, Commands::Commit { yes: true, .. }));

                    let doc_flags = Cli::try_parse_from([
                        "aegis-os",
                        "doctor",
                        "--runtime-dir",
                        "/tmp/rt",
                        "--json",
                    ])
                    .unwrap();
                    assert_eq!(doc_flags.runtime_dir, PathBuf::from("/tmp/rt"));
                    assert!(matches!(doc_flags.command, Commands::Doctor { json: true, .. }));

                    let stats_fleet = Cli::try_parse_from(["aegis-os", "stats", "--fleet"]).unwrap();
                    assert!(matches!(stats_fleet.command, Commands::Stats { fleet: true, .. }));

                    let approve_oneshot = Cli::try_parse_from([
                        "aegis-os",
                        "approve",
                        "esc-1",
                        "--grant-lease=false",
                    ])
                    .unwrap();
                    assert!(matches!(
                        approve_oneshot.command,
                        Commands::Approve { grant_lease: false, .. }
                    ));

                    let cloud_approve_oneshot = Cli::try_parse_from([
                        "aegis-os",
                        "cloud",
                        "approve",
                        "esc-1",
                        "--grant-lease=false",
                    ])
                    .unwrap();
                    assert!(matches!(
                        cloud_approve_oneshot.command,
                        Commands::Cloud {
                            action: cloud::CloudAction::Approve { grant_lease: false, .. }
                        }
                    ));

                    let vault_rec = Cli::try_parse_from([
                        "aegis-os",
                        "vault",
                        "recover",
                        "--from-agent",
                        "agy-old",
                        "--org",
                        "acme",
                    ])
                    .unwrap();
                    assert!(matches!(
                        vault_rec.command,
                        Commands::Vault {
                            action: VaultAction::Recover { ref from_agent, ref org }
                        } if from_agent == "agy-old" && org.as_deref() == Some("acme")
                    ));

                    let mem_add = Cli::try_parse_from([
                        "aegis-os",
                        "memory",
                        "add",
                        "pref.theme",
                        "dark",
                        "--tag",
                        "prefs",
                        "--sensitivity",
                        "low",
                    ])
                    .unwrap();
                    assert!(matches!(
                        mem_add.command,
                        Commands::Memory {
                            action: MemoryAction::Add { ref key, .. }
                        } if key == "pref.theme"
                    ));

                    let mem_del =
                        Cli::try_parse_from(["aegis-os", "memory", "delete", "pref.theme"]).unwrap();
                    assert!(matches!(
                        mem_del.command,
                        Commands::Memory {
                            action: MemoryAction::Delete { ref key, .. }
                        } if key == "pref.theme"
                    ));

                    let mem_gw = Cli::try_parse_from([
                        "aegis-os",
                        "memory",
                        "gateway",
                        "--public-key",
                        "/tmp/pub.jwk",
                        "--audience",
                        "https://gw.example",
                    ])
                    .unwrap();
                    assert!(matches!(
                        mem_gw.command,
                        Commands::Memory {
                            action: MemoryAction::Gateway { .. }
                        }
                    ));
                }
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn cli_batch6_positional_session_console_approve_list_and_visible_counts() {
        std::thread::Builder::new()
            .stack_size(8 * 1024 * 1024)
            .spawn(|| {
                use clap::CommandFactory;

                // 1. Visible command counts: 23 top-level, 10 mcp, 10 memory.
                let cmd = Cli::command();
                let top_visible: Vec<&str> = cmd
                    .get_subcommands()
                    .filter(|s| !s.is_hide_set() && s.get_name() != "help")
                    .map(|s| s.get_name())
                    .collect();
                assert_eq!(
                    top_visible.len(),
                    23,
                    "expected 23 visible top-level commands, got {:?} (len={})",
                    top_visible,
                    top_visible.len()
                );

                // Collab subcommand parsing checks.
                assert!(matches!(
                    Cli::try_parse_from(["aegis-os", "collab", "status", "--all", "--json"])
                        .unwrap()
                        .command,
                    Commands::Collab {
                        action: collab::CollabAction::Status { all: true, json: true }
                    }
                ));
                assert!(matches!(
                    Cli::try_parse_from([
                        "aegis-os",
                        "collab",
                        "send",
                        "aegis-team/srv-1",
                        "sync contract",
                        "--task",
                    ])
                    .unwrap()
                    .command,
                    Commands::Collab {
                        action: collab::CollabAction::Send { task: true, .. }
                    }
                ));
                assert!(matches!(
                    Cli::try_parse_from([
                        "aegis-os",
                        "collab",
                        "spawn",
                        "--workspace",
                        "/tmp/repo-b",
                        "--task",
                        "build server",
                        "--allow-host-port",
                        "8080",
                        "--dry-run",
                        "--",
                        "claude",
                    ])
                    .unwrap()
                    .command,
                    Commands::Collab {
                        action: collab::CollabAction::Spawn {
                            dry_run: true,
                            ref allow_host_ports,
                            ..
                        }
                    } if allow_host_ports == &[8080]
                ));
                assert!(matches!(
                    Cli::try_parse_from([
                        "aegis-os",
                        "run",
                        "--allow-host-port",
                        "8080",
                        "--allow-host-port",
                        "3000",
                        "--",
                        "true",
                    ])
                    .unwrap()
                    .command,
                    Commands::Run {
                        ref allow_host_ports,
                        ..
                    } if allow_host_ports == &[8080, 3000]
                ));
                assert!(matches!(
                    Cli::try_parse_from([
                        "aegis-os",
                        "collab",
                        "diff",
                        "--sessions",
                        "ses_1,ses_2",
                    ])
                    .unwrap()
                    .command,
                    Commands::Collab {
                        action: collab::CollabAction::Diff { ref sessions, .. }
                    } if sessions.len() == 2
                ));
                assert!(matches!(
                    Cli::try_parse_from(["aegis-os", "collab", "commit", "-y"])
                        .unwrap()
                        .command,
                    Commands::Collab {
                        action: collab::CollabAction::Commit { yes: true, .. }
                    }
                ));

                // Team subcommand parsing checks.
                let team_join = Cli::try_parse_from([
                    "aegis-os",
                    "team",
                    "join",
                    "ati_live_123",
                    "--gateway",
                    "http://127.0.0.1:8080",
                ])
                .unwrap();
                assert!(matches!(
                    team_join.command,
                    Commands::Team {
                        action: team::TeamAction::Join {
                            ref invite_token,
                            ref gateway,
                            ..
                        }
                    } if invite_token == "ati_live_123" && gateway == "http://127.0.0.1:8080"
                ));
                assert!(matches!(
                    Cli::try_parse_from(["aegis-os", "team", "sync"]).unwrap().command,
                    Commands::Team { action: team::TeamAction::Sync { json: false } }
                ));
                assert!(matches!(
                    Cli::try_parse_from(["aegis-os", "team", "status", "--json"]).unwrap().command,
                    Commands::Team { action: team::TeamAction::Status { json: true } }
                ));
                assert!(matches!(
                    Cli::try_parse_from(["aegis-os", "team", "leave"]).unwrap().command,
                    Commands::Team { action: team::TeamAction::Leave { json: false } }
                ));

                let mcp_cmd = cmd.find_subcommand("mcp").expect("mcp subcommand");
                let mcp_visible: Vec<&str> = mcp_cmd
                    .get_subcommands()
                    .filter(|s| !s.is_hide_set() && s.get_name() != "help")
                    .map(|s| s.get_name())
                    .collect();
                assert_eq!(
                    mcp_visible.len(),
                    10,
                    "expected 10 visible mcp subcommands, got {:?} (len={})",
                    mcp_visible,
                    mcp_visible.len()
                );

                let memory_cmd = cmd.find_subcommand("memory").expect("memory subcommand");
                let memory_visible: Vec<&str> = memory_cmd
                    .get_subcommands()
                    .filter(|s| !s.is_hide_set() && s.get_name() != "help")
                    .map(|s| s.get_name())
                    .collect();
                assert_eq!(
                    memory_visible.len(),
                    10,
                    "expected 10 visible memory subcommands, got {:?} (len={})",
                    memory_visible,
                    memory_visible.len()
                );

                // 2. Positional `[session_id]` alongside `--session` on Status, Diff, Commit, Discard, Why, Verify.
                let st_pos = Cli::try_parse_from(["aegis-os", "status", "ses_123"]).unwrap();
                assert!(matches!(
                    st_pos.command,
                    Commands::Status {
                        session_id: Some(ref id),
                        session: None,
                        ..
                    } if id == "ses_123"
                ));
                assert!(Cli::try_parse_from([
                    "aegis-os",
                    "status",
                    "ses_1",
                    "--session",
                    "ses_2"
                ])
                .is_err());

                let diff_pos =
                    Cli::try_parse_from(["aegis-os", "diff", "ses_123", "--names-only"]).unwrap();
                assert!(matches!(
                    diff_pos.command,
                    Commands::Diff {
                        session_id: Some(ref id),
                        session: None,
                        names_only: true,
                        ..
                    } if id == "ses_123"
                ));

                let commit_pos = Cli::try_parse_from([
                    "aegis-os",
                    "commit",
                    "ses_123",
                    "--path",
                    "src/main.rs",
                    "-y",
                ])
                .unwrap();
                assert!(matches!(
                    commit_pos.command,
                    Commands::Commit {
                        session_id: Some(ref id),
                        session: None,
                        ref paths,
                        yes: true,
                        ..
                    } if id == "ses_123" && paths == &vec!["src/main.rs".to_string()]
                ));

                let discard_pos =
                    Cli::try_parse_from(["aegis-os", "discard", "ses_123", "-y"]).unwrap();
                assert!(matches!(
                    discard_pos.command,
                    Commands::Discard {
                        session_id: Some(ref id),
                        session: None,
                        yes: true,
                    } if id == "ses_123"
                ));

                let why_pos = Cli::try_parse_from(["aegis-os", "why", "ses_123"]).unwrap();
                assert!(matches!(
                    why_pos.command,
                    Commands::Why {
                        session_id: Some(ref id),
                        session: None,
                    } if id == "ses_123"
                ));

                let verify_pos =
                    Cli::try_parse_from(["aegis-os", "verify", "ses_123", "--cmd", "cargo test"])
                        .unwrap();
                assert!(matches!(
                    verify_pos.command,
                    Commands::Verify {
                        session_id: Some(ref id),
                        session: None,
                        cmd: Some(ref c),
                    } if id == "ses_123" && c == "cargo test"
                ));

                // 3. `console --tab approvals` and aliases (`ui`, `web`).
                let console_cmd =
                    Cli::try_parse_from(["aegis-os", "console", "--tab", "approvals"]).unwrap();
                assert!(matches!(
                    console_cmd.command,
                    Commands::Console {
                        port: 7819,
                        ref tab,
                        no_browser: false,
                        allow_local_http: false,
                    } if tab == "approvals"
                ));
                for alias in ["ui", "web"] {
                    let alias_cmd = Cli::try_parse_from(["aegis-os", alias]).unwrap();
                    assert!(matches!(
                        alias_cmd.command,
                        Commands::Console {
                            port: 7819,
                            ref tab,
                            ..
                        } if tab == "dashboard"
                    ));
                }

                // 4. `approve --list`.
                let approve_list = Cli::try_parse_from(["aegis-os", "approve", "--list"]).unwrap();
                assert!(matches!(
                    approve_list.command,
                    Commands::Approve {
                        escalation_id: None,
                        list: true,
                        ..
                    }
                ));

                // 5. Hidden legacy commands still parse cleanly.
                for hidden_args in [
                    vec!["aegis-os", "verify"],
                    vec!["aegis-os", "policy", "status"],
                    vec!["aegis-os", "approvals", "list"],
                    vec!["aegis-os", "top"],
                    vec!["aegis-os", "mcp", "audit"],
                    vec!["aegis-os", "memory", "read", "foo"],
                ] {
                    assert!(
                        Cli::try_parse_from(hidden_args.clone()).is_ok(),
                        "hidden command {:?} must still parse",
                        hidden_args
                    );
                }
            })
            .unwrap()
            .join()
            .unwrap();
    }
}
