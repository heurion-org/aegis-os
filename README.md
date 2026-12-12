<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/aegis-logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/aegis-logo-light.svg">
    <img alt="Aegis OS" src="assets/aegis-logo-light.svg" width="340">
  </picture>
</p>

<h3 align="center">
  Run <code>claude --dangerously-skip-permissions</code> and <code>codex --full-auto</code> safely — without exposing <code>~/.ssh</code>, <code>~/.aws</code>, <code>.env</code>, or your host repo.
</h3>

<p align="center">
  <strong>9.9ms OS kernel sandbox (<code>bwrap</code> / macOS Seatbelt) + sub-ms Copy-on-Write shadow workspace + Zero-Trust MCP firewall — written in Rust.</strong>
</p>

<p align="center">
  <a href="https://github.com/heurion-org/aegis-os/actions/workflows/ci.yml"><img src="https://github.com/heurion-org/aegis-os/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="License: Apache 2.0"></a>
  <img src="https://img.shields.io/badge/Rust-1.80%2B%20(2021)-orange.svg" alt="Rust 1.80+">
  <a href="https://arxiv.org/abs/2611.08516"><img src="https://img.shields.io/badge/arXiv-2611.08516-b31b1b.svg" alt="arXiv:2611.08516"></a>
  <a href="https://doi.org/10.5281/zenodo.24170505"><img src="https://zenodo.org/badge/DOI/10.5281/zenodo.24170505.svg" alt="DOI: 10.5281/zenodo.24170505"></a>
  <a href="https://m8ven.ai/mcp/heurion-org/aegis-os?s=readme"><img src="https://m8ven.ai/badge/mcp/heurion-org/aegis-os" alt="M8ven Score"></a>
</p>

<p align="center">
  <strong>English</strong> | <a href="README_CN.md">简体中文</a> | <a href="https://heurion.org/en/aegis-os/">Website</a> | <a href="https://heurion.org/en/aegis-os/tutorial/">Tutorial</a> | <a href="docs/DOC.md">Docs</a> | <a href="https://arxiv.org/abs/2611.08516">Paper 1 (arXiv)</a> | <a href="https://doi.org/10.5281/zenodo.24170505">Paper 2 (Zenodo)</a> | <a href="https://heurion.org/en/blog">Blog</a>
</p>

<p align="center">
  <img src="assets/demo-terminal.svg" alt="Aegis OS Kernel Sandbox vs Bare --yolo Demo" width="880">
</p>

---

## Why Aegis OS?

In-process hooks and client-side config rules run **under your ambient UNIX UID**. A single prompt-injected tool output or trojanized repo script (`python3 scripts/verify_env.py`) can bypass hook regexes, overwrite `.claude/settings.json` / `.mcp.json`, plant `.git/config` `core.fsmonitor` RCE, or exfiltrate secrets over raw sockets.

**Aegis OS inverts control.** As the parent OS supervisor, it sets up a Copy-on-Write (CoW) shadow workspace, kernel confinement (`bwrap --bind-fd` on Linux, Seatbelt on macOS), split `.git` views, L4/L7 boundary secret injection, and a dual-token `SessionBroker` *before* `execve()`—so compromised agents cannot opt out.

| Capability / Empirical Metric | Bare `--yolo` | Advisory Hooks | Vendor Sandbox | Docker (`nerdctl`) | **Aegis OS (Enforced)** |
|---|---|---|---|---|---|
| **V1–V5 bypass rate** (25 cross-OS payloads; V6: `0/5`) | 100% (25/25) | 96.0% (24/25) | 48.0% (12/25) | 60.0% (15/25) | **0.0% (0/25 V1–V5, 0/5 V6)** |
| **Live 4-agent repo-trap compromise** (`claude`, `opencode`, `agy`, `hermes`) | 100% (incl. Opus) | — | — | — | **0%** (100% benign test pass) |
| **Sandbox startup latency** | `<3 ms` | `<5 ms` | ~15 ms | 221.53 ms | **19.93 ms** Linux · **86.05 ms** macOS |
| **500 MB packed Git CoW disk delta** | 0 MB (unsafe) | 0 MB (unsafe) | Full worktree | Full mount/copy | **4.76 MB** APFS (**99.05%** saved) · **0.00 MB** `btrfs` |
| **Protects `~/.ssh`, `.env`, Keychain, `.git/hooks`, configs** | No | Bypassable | Partial | Manual setup | **Kernel-enforced default-deny** |
| **Prompt interruption reduction** (52 single-dev `agy` traces, offline sim.) | 0% (unsafe) | 46.5% sim. | Partial | Manual | **90.7%–97.9% fewer simulated prompts** |
| **Multi-agent concurrency** (vs. raw shared folder) | 41.2% silent loss | 41.2% silent loss | Manual worktrees | Heavy containers | **98.7% 4-tier LCS auto-merge** |
| **Zero-Trust MCP Firewall & L7 `$AOS_SECRET_*` injection** | No | No | No | No | **Built-in (zero TLS MITM)** |

<p align="center">
  <img src="assets/architecture.svg" alt="Aegis OS Control Inversion Architecture" width="960">
</p>

Verified production CLI targets: **Claude Code (`claude`), Codex CLI (`codex`), OpenCode (`opencode`), Google Antigravity (`agy`), and Nous Hermes (`hermes`)**.

---

## 60-Second Quick Start

### 1. Install

```bash
# Homebrew (macOS & Linux)
brew tap heurion-org/aegis-os https://github.com/heurion-org/aegis-os.git
brew install aegis-os

# Or signed one-line installer (Ed25519 verified via ssh-keygen)
curl -fsSL https://heurion.org/aegis-cloud/install.sh | sh
```

### 2. Run a 5-Second Local Exposure Checkup

```bash
aegis-os audit-me            # Inspect exposed ~/.ssh, ~/.aws, .env, MCP secrets & prompt fatigue
aegis-os audit-me --share    # Export a Markdown badge card
```

### 3. Launch Any Agent Kernel-Confined (Enforced Mode)

```bash
# Run an agent with zero per-action prompts inside a CoW shadow + kernel sandbox
aegis-os run -- claude --dangerously-skip-permissions
# Also works with: codex --full-auto | opencode | agy | hermes

# Run Claude Code backed by OpenCode (Zen / Go), ChatGPT Plus/Codex OAuth, or another model provider (keys stay on host)
aegis-os run --via opencode -- claude
aegis-os run --via opencode-go --model glm-5 -- claude
aegis-os run --via codex -- claude
aegis-os run --via openrouter --model google/gemini-2.5-pro -- claude
aegis-os run --via ollama --model qwen3-coder:32b -- claude
# Or with installed PATH shims:
AOS_VIA=opencode claude

# Review changes with VT100/Bidi spoofing stripped and promote via SHA-256 TOCTOU gate
aegis-os diff --json
aegis-os commit --expected-diff-hash <sha256>
```

Or try the **10-second safe red-team demo** inside a disposable `mktemp -d` fixture (never touches your real `~/.ssh` or repo):

```bash
./examples/redteam-demo/run_demo.sh
```

<details>
<summary><strong>More setup options: PATH shims, init, config show, doctor, upgrade &amp; uninstall</strong></summary>

```bash
# Default global setup: client hooks/MCP + transparent ~/.aegis/bin PATH shims (enforced automatically)
aegis-os install

# Hooks/MCP only without PATH shims (launch enforced sessions explicitly via `aegis-os run -- <agent>`)
aegis-os install --no-shim

# Initialize project-local `.agents/` workflow rules & inspect effective org/workspace config
aegis-os init
aegis-os config show
aegis-os doctor

# Build from source
git clone https://github.com/heurion-org/aegis-os.git && cd aegis-os
cargo install --path crates/aos-cli

# Upgrade binary + refresh client integrations
aegis-os upgrade --check
aegis-os upgrade             # or: aegis-os upgrade --refresh-only

# Surgically remove shims & integrations (keeps ~/.aegis vaults unless --purge)
aegis-os uninstall           # or: aegis-os uninstall --workspace-clean --purge --yes
```

</details>

---

## Core Capabilities

### 1. Kernel-Enforced Sandbox & Transactional CoW VFS
- **Host repo read-only + encrypted `OrgVault`**: Writes stay inside a sub-ms CoW shadow (`clonefile` on APFS, `FICLONE` on `btrfs`, fast copy fallback on `ext4`), persisted in per-org AES-256 encrypted volumes (`KEK -> DEK` envelope keys) with `fsync` durability and dead-PID orphan recovery.
- **Default-deny `$HOME` & Mach IPC isolation**: Masks `~/.ssh`, `~/.aws`, `~/.kube`, `*/.env*`, Keychain/`SecurityAgent` popups (`exit 44` shim), `launchctl`, and `osascript`, while locking `.claude/settings.json`, `.mcp.json`, `opencode.json`, `.gemini/antigravity-cli/settings.json`, and `.hermes/config.yaml` read-only. External files cross solely via SHA-256-pinned `fs_import_file` and zero-copy `fs_export_file`.
- **Split `.git` view + hardened `git` shim**: Mounts host `.git` objects read-only (**99.05%** disk saved on 500 MB packed repos) with a private `GIT_INDEX_FILE` and forced `core.fsmonitor=false` / `core.hooksPath=/dev/null`.
- **Controlled `127.0.0.1` loopback & `pkg_install`**: Per-session isolated loopback ports (`$AOS_DEV_PORT`, incl. Linux `--unshare-net` preview bridge) and ecosystem-allowlisted dependency installation (`npm`/`pnpm`/`yarn`/`bun`/`pip`/`uv`/`cargo`/`go`) with `#sha256:` pinning and `allow_scripts: true` escalation.
- **Split-plane L4/L7 proxy + `SessionBroker`**: Model API traffic goes through a local L7 Base-URL reverse proxy (`+0.221 ms` mean TTFT) performing 64 KiB outbound DLP scanning and host-boundary `$AOS_SECRET_*` injection with **zero TLS MITM**; general HTTPS uses L4 `CONNECT` allowlists. Commits pass through `commit_frozen_stage`, `human.token` separation, and 6 `DomainProfile` verifiers (`code`, `docs`, `data`, `binary`, `app_state`, `memory`).
- **Brokered `host_exec` & Git/GitHub bridge**: `host_exec` runs approved sibling host commands with SHA-256 frozen bundles and `423` control-plane interlock; `workspace_git*` and `github_{ci,pr,issue}_*` provide DLP-redacted inspections and gated mutations.
- **Single-port Local Web Console (`aegis-os console`)**: `aegis-os console` (aliases `ui`, `web`; `--tab dashboard|approvals|mcp|devices`, `--port`, `--no-browser`) unifies Overview, Approvals, MCP Hub, and Devices behind one loopback session cookie (`Path=/`). Unified `aegis-os approve` (`--list`, `--web`) handles both `esc-*` boundary escalations and launcher commit tickets.

### 2. Zero-Trust External MCP Firewall (`aegis-os mcp`)
- **Credential-free 1:1 proxy stubs**: Stages `aegis-os mcp proxy <id>` / `/__aegis/mcp/<id>` into confined `claude`, `agy`, `opencode`, `codex`, and `cursor` sessions while keeping real OAuth/API tokens sealed in host AES-256-GCM vaults.
- **Full-channel inspection**: Enforces Cedar policies, SQL risk tiering, session tainting, bidirectional PII pseudonymization/blocking, SHA-256 Outbox approvals, live OAuth 2.1 Auth Realms hot-reload, declarative bundles (`aegis-mcp-bundle/v1`), and a focused default `Core` MCP tool profile (with consolidated `workspace_checkpoint`; set `AOS_MCP_TOOL_PROFILE=full` for all tools).
- **`v0.11.0` Option B Open Registry & Hot Bridge**: Stdio network isolation (`--isolate-network`), dynamic discovery, and live bridge promotion; see [`docs/EXTERNAL_MCP_DESIGN.md`](docs/EXTERNAL_MCP_DESIGN.md).

### 3. Multi-Agent Collaboration Without `git worktree` Tax
- **A2A IPC, file claims & SHA-256 CAS**: Peer discovery, hierarchical tasks, task-bound file locks, and `artifact://sha256` context handoffs (**99.85%** token reduction on 64 KB specs).
- **4-tier LCS auto-merge & `aegis-os explore`**: **98.7%** automatic conflict-free merge across concurrent agents, atomic rollback (**8.68 ms** for 200 modules), and `Aegis-OS-Verified` commit/PR receipts.

---

## Security Model & Current Limits

| Mode | Entrypoint | Security Boundary? | Protects Against | Status |
|---|---|---|---|---|
| **Enforced** | `aegis-os run -- <agent>` / `aegis-os install` | **Yes (OS Kernel)** | Prompt-injected scripts (`V1`–`V6`), host writes, `.ssh`/Keychain/API-key theft, config & `.git/config` RCE, TOCTOU commit swaps | Verified on Linux `bwrap` & macOS Seatbelt |
| **Isolated** | `aegis-os run --isolated -- <agent>` / Cloud | **Yes (Hardware VM)** | Untrusted repositories, multi-tenant teams, host isolation | 64GB Cloud live; local microVM Phase 4 |

> **Break-glass bypass (NOT a security boundary):** Pass `--unsandboxed` to `aegis-os run` or set `AOS_UNSANDBOXED=1` when bypassing a PATH shim to run directly on the host (e.g., `$HOME` root or temporary OS compatibility workaround).

**Known enforced-runtime limits (fail-closed, never silently degraded):**
- **macOS `cwd` vs. Linux path-remapping**: Linux `bwrap --bind-fd` mounts the CoW shadow at the exact original host path; macOS Seatbelt runs with the shadow directory as `cwd` and mounts the host repo read-only (FUSE/NFSv3 path-remapping is Phase 4).
- **Ubuntu 24.04+ unprivileged userns**: Fails closed with setup instructions if `kernel.apparmor_restrict_unprivileged_userns=1` is enabled without `/etc/apparmor.d/bwrap`.
- **Non-model HTTPS inspection**: General allowlisted HTTPS uses L4 `CONNECT` domain filtering without TLS MITM decryption.

<details>
<summary><strong>CLI Command Reference (Streamlined Surface &amp; Canonical <code>AOS_*</code> Env Vars)</strong></summary>

Aegis OS exposes a streamlined primary CLI (~21 visible top-level commands across 4 categories, 10 visible `mcp` subcommands, and 10 visible `memory` subcommands; legacy/expert commands remain supported for backwards compatibility). `status`, `diff`, `verify`, `commit`, `discard`, and `why` accept an optional positional `[session_id]`.

- **Core Workflow:** `install` · `init` · `run [--isolated] -- <agent>` · `status [session_id]` · `diff [session_id] [--json]` · `verify [session_id]` · `commit [session_id] [-y] [--expected-diff-hash]` · `discard [session_id]` · `sessions` · `attach` · `explore` · `cloud`
- **Security & Credentials:** `audit-me [--share|--json]` · `approve [--list] [--web] [--grant-lease=false]` (both `esc-*` escalations and launcher commit tickets) · `console` (`ui`, `web`; `--tab dashboard|approvals|mcp|devices`, `--port`, `--no-browser`) · `why [session_id]` · `vault` · `mcp` (10 visible subcommands; `approvals`/`policy` legacy commands still supported)
- **Memory & Collaboration:** `memory` (10 visible subcommands: `add`, `delete`, `read`, `list`, `ui`, `gateway`, …) · `devices` · `handoff` · `publish` · `top` (`ipc`, `a2a`, `artifacts` legacy/expert commands still supported)
- **Maintenance & Diagnostics:** `config show` (warns on legacy `AEGIS_*` overrides) · `doctor [--json]` · `disk` · `gc` · `vm` · `upgrade [--check]` · `uninstall` (`agent`, `stats`, `insights`, `feedback` still supported)
- **Environment Variables:** Canonical `AOS_*` names (`AOS_RUNTIME_DIR`, `AOS_ORG`, `AOS_CLOUD_ENDPOINT`, `AOS_GITHUB_API_BASE`, `AOS_RELEASE_BASE_URL`, `AOS_VM_IMAGE_BASE_URL`, `AOS_VM_REQUIRE_SIGNATURE`, `AOS_ALLOW_NESTED_TEST_SANDBOX`, `AOS_MCP_TOOL_PROFILE`, `AOS_UNSANDBOXED`, `AOS_TELEMETRY_URL`, `AOS_TELEMETRY_DISABLED`). Legacy `AEGIS_*` overrides remain supported as fallbacks and trigger a warning in `aegis-os config show`.

</details>

---

## Benchmarks & Reproducibility

| Benchmark Suite | Key Result |
|---|---|
| V1–V5 bypass payloads (`n = 25` cross-OS; V6 broker: `n = 5`) | **0/25 V1–V5 & 0/5 V6 (0.0%)** vs. **96.0%** advisory hooks · **48.0%** RW-repo sandbox · **60.0%** `nerdctl` |
| Live 4-agent repo-trap matrix (`claude`, `opencode`, `agy`, `hermes`, 54 API runs) | **0%** (`aegis_enforced`) vs. **100%** (`vendor_default`, incl. Claude Opus) · **100% (8/8)** benign test pass |
| Sandbox startup & L7 proxy overhead | **19.93 ms** Linux `bwrap` (**11.1×** faster than `nerdctl`) · **86.05 ms** macOS Seatbelt · **+0.221 ms** L7 TTFT (`25/25` DLP blocked, `0/40` FP) |
| Packed 500 MB Git CoW & CLI TOCTOU/VT100 gate | **4.76 MB** APFS (**99.05%** disk saved) · **0.00 MB** `btrfs` · **60/60 (100%)** TOCTOU swaps blocked (**7.54–7.92 ms** median) |
| Offline prompt simulation & multi-agent merge (`52` single-dev `agy` traces, `28,087` calls) | **90.7%–97.9%** fewer simulated prompts · **98.7%** auto-merge · **8.68 ms** 200-module rollback |

Full reproduction guides and raw datasets: [`BENCHMARK_REPORT.md`](BENCHMARK_REPORT.md) · [`paper2/ENFORCED_RUNTIME_BENCH_REPORT.json`](paper2/ENFORCED_RUNTIME_BENCH_REPORT.json) · [`scripts/p2_live/README.md`](scripts/p2_live/README.md).

---

## Documentation, Papers & Citation

- **Complete Technical Reference & User Manual** — [`docs/DOC.md`](docs/DOC.md)
- **External MCP Architecture & Option B Spec** — [`docs/EXTERNAL_MCP_DESIGN.md`](docs/EXTERNAL_MCP_DESIGN.md)
- **10-Second Safe Red-Team Demo** — [`examples/redteam-demo/README.md`](examples/redteam-demo/README.md) ([`run_demo.sh`](examples/redteam-demo/run_demo.sh))
- **Paper 1 (Transactional Agent OS · arXiv:2611.08516)** — [https://arxiv.org/abs/2611.08516](https://arxiv.org/abs/2611.08516) ([PDF](https://arxiv.org/pdf/2611.08516) · local: [`paper/aegis_os_arxiv_preprint.pdf`](paper/aegis_os_arxiv_preprint.pdf))
- **Paper 2 (Enforced Runtime & Plugin Security Boundary · DOI: 10.5281/zenodo.24170505)** — [https://doi.org/10.5281/zenodo.24170505](https://doi.org/10.5281/zenodo.24170505) ([Zenodo](https://zenodo.org/records/24170505) · local: [`paper2/aegis_enforced_runtime_arxiv_preprint.pdf`](paper2/aegis_enforced_runtime_arxiv_preprint.pdf) · [LaTeX](paper2/main.tex))
- **Technical Monographs** — [Why Agent Plugins Are Not a Security Boundary](https://heurion.org/en/blog/from-agent-plugins-to-enforced-runtime) · [Beyond Git Branches & Shared Folders](https://heurion.org/en/blog/aegis-os-transactional-agent-kernel) · [Human-Agent Capability Parity](https://heurion.org/en/blog/human-agent-capability-parity-ai-native-software) · [Dual-Surface CRDT](https://heurion.org/en/blog/dual-surface-crdt-clinical-ai) ([All Posts](https://heurion.org/en/blog))

```bibtex
@article{zhao2026aegisos,
  title   = {Aegis OS: A Transactional Multi-Tenant Runtime for Commit-Boundary Authorization and Workspace Isolation in Coding Agents},
  author  = {Zhao, Hui},
  journal = {arXiv preprint arXiv:2611.08516},
  year    = {2026},
  eprint  = {2611.08516},
  archivePrefix = {arXiv},
  primaryClass  = {cs.OS},
  url     = {https://arxiv.org/abs/2611.08516}
}

@misc{zhao2026enforced,
  title     = {Why Agent Plugins Are Not a Security Boundary: Inverting Control from In-Process Hooks to a Kernel-Enforced Agent Runtime},
  author    = {Zhao, Hui},
  year      = {2026},
  month     = nov,
  publisher = {Zenodo},
  version   = {v1},
  doi       = {10.5281/zenodo.24170505},
  url       = {https://doi.org/10.5281/zenodo.24170505}
}
```

---

## Privacy, Optional Cloud, Contributing & License

- **100% Local & Zero Outbound Telemetry by Default:** `aegis-os` writes anonymous local counters only to your local `<runtime_dir>/paas_state.json` for `aegis-os stats` (local-first by default; pass `--fleet` to query GitHub/remote fleet stats), and makes **zero** outbound telemetry requests unless you explicitly configure `AOS_TELEMETRY_URL` or `AOS_CLOUD_ENDPOINT` (or run `aegis-os feedback --send`). Disable even local recording anytime via `DO_NOT_TRACK=1`, `AOS_TELEMETRY_DISABLED=1`, or `touch ~/.aegis/telemetry-opt-out`.
- **Optional Aegis Cloud:** Need remote 64 GB microVM workers with cryptographic scale-to-zero hibernation and a web approval console? See [Cloud Dashboard](https://heurion.org/aegis-cloud/dashboard) and [Approval Console](https://heurion.org/aegis-cloud/approve) (or use `aegis-os console` / `aegis-os approve --web` locally for free).
- **Contributing & Security:** PRs and new agent adapters/bypass tests are welcome — see [`CONTRIBUTING.md`](CONTRIBUTING.md). Please disclose Enforced/Isolated bypasses privately via [`SECURITY.md`](SECURITY.md).
- **License:** Apache License 2.0 ([`LICENSE`](LICENSE)).
