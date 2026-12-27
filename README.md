<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/aegis-logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/aegis-logo-light.svg">
    <img alt="Aegis OS" src="assets/aegis-logo-light.svg" width="340">
  </picture>
</p>

<h3 align="center">
  Run <code>claude --dangerously-skip-permissions</code> and <code>codex --full-auto</code> safely — without exposing <code>~/.ssh</code>, <code>.env</code>, or your host repo.
</h3>

<p align="center">
  <strong>Free &amp; Open Source (100% Local):</strong> OS kernel sandbox + instant CoW rollback · <strong>Team Gateway:</strong> Centralized LLM keys &amp; remote MCPs with zero plaintext on laptops, instant revocation, and live budget caps.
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

In-process hooks and client-side rules run under your own UNIX UID — a single prompt-injected tool response or untrusted repo script can steal `~/.ssh` / `.env` or tamper with agent configs. **Aegis OS** confines the agent at the OS kernel level (Linux `bwrap` / macOS Seatbelt) inside a Copy-on-Write (CoW) shadow workspace *before* process launch, so compromised agents cannot escape or touch real credentials.

| Comparison | Bare `--yolo` | Advisory Hooks | Docker | **Aegis OS** |
|---|---|---|---|---|
| Credential & config protection (`~/.ssh`, `.env`, Keychain, configs) | None | Bypassable (96% rate) | Manual setup | **Kernel default-deny (0/25 bypasses)** |
| Startup overhead & prompt fatigue | `<3 ms` (unsafe) | `<5 ms` (bypassable) | 221.5 ms | **19.9 ms Linux · 86 ms macOS · 90%+ fewer prompts** |
| Rollback & repo isolation | None | None | Full mount/copy | **Sub-ms CoW shadow (4.76 MB on 500 MB repo)** |
| MCP firewall & zero-plaintext secret injection | None | None | None | **Built-in (zero TLS MITM)** |

<p align="center">
  <img src="assets/architecture.svg" alt="Aegis OS Control Inversion Architecture" width="960">
</p>

Verified CLI targets: **Claude Code (`claude`), Codex CLI (`codex`), OpenCode (`opencode`), Google Antigravity (`agy`), and Nous Hermes (`hermes`)**.

---

## 60-Second Quick Start

### 1. Install

```bash
# Homebrew (macOS & Linux)
brew tap heurion-org/aegis-os https://github.com/heurion-org/aegis-os.git
brew install aegis-os

# Or signed one-line installer (Ed25519 verified)
curl -fsSL https://heurion.org/aegis-cloud/install.sh | sh
```

### 2. Run a 5-Second Local Exposure Checkup

```bash
aegis-os audit-me            # Scan exposed ~/.ssh, ~/.aws, .env, plaintext MCP tokens & prompt fatigue
aegis-os audit-me --share    # Export a shareable Markdown scorecard
```

### 3. Launch Safely with Zero Popups

```bash
aegis-os run -- claude --dangerously-skip-permissions
# Also works with: codex --full-auto | opencode | agy | hermes

# Review changes and promote to host repo (or discard cleanly)
aegis-os diff
aegis-os commit
aegis-os discard
```

<details>
<summary><strong>Advanced usage: <code>--via</code> routing, PATH shims, source build &amp; red-team demo</strong></summary>

```bash
# Run Claude Code backed by OpenCode, Codex OAuth, OpenRouter, or Ollama (keys stay on host)
aegis-os run --via opencode -- claude
aegis-os run --via opencode-go --model glm-5 -- claude
aegis-os run --via codex -- claude
aegis-os run --via openrouter --model google/gemini-2.5-pro -- claude
aegis-os run --via ollama --model qwen3-coder:32b -- claude

# Global PATH shims (enforced automatically) or hooks/MCP only
aegis-os install
aegis-os install --no-shim

# Build from source, upgrade, and uninstall
cargo install --path crates/aos-cli
aegis-os upgrade --check
aegis-os uninstall           # Full cleanup: --workspace-clean --purge --yes

# 10-second safe red-team demo (uses fake canary files in a temp dir, never real keys)
./examples/redteam-demo/run_demo.sh
```

</details>

---

## Core Capabilities

### 1. Local Kernel Sandbox & Instant CoW Rollback
Linux `bwrap` and macOS Seatbelt isolate `~/.ssh`, `~/.aws`, `~/.kube`, `.env`, Keychain, and agent config files by default; writes stay in a CoW shadow workspace until you `commit` (or cleanly `discard`).

### 2. Zero-Plaintext MCP Firewall (`aegis-os mcp`)
Replaces plaintext client MCP configs with credential-free proxy stubs while keeping real tokens in the vault; enforces tool risk controls, bidirectional PII redaction/pseudonymization, and prompt-injection stripping.

### 3. Team Gateway for Engineering Teams
Admins centrally manage company LLM keys, remote HTTP/SSE MCPs, guardrails, and per-member/team budgets; developers join with one command (`aegis-os team join`), keeping **zero real secrets on laptops**, enabling **instant offboarding revocation**, and logging **metadata-only audit trails** (source code and prompts never leave the machine for audit logs).

<details>
<summary><strong>Security boundaries, known limits &amp; full reference</strong></summary>

- **Break-glass bypass (NOT a security boundary):** Pass `--unsandboxed` to `aegis-os run` or set `AOS_UNSANDBOXED=1` when running directly on the host (e.g., `$HOME` root or troubleshooting).
- **Known enforced limits (fail-closed):** macOS Seatbelt currently uses the shadow directory as `cwd` with the host repo mounted read-only (Linux `bwrap` remaps in place); Ubuntu 24.04+ with `kernel.apparmor_restrict_unprivileged_userns=1` and no `/etc/apparmor.d/bwrap` fails closed with setup instructions; general third-party HTTPS uses domain allowlisting without TLS MITM.
- **More built-in capabilities:** Parallel exploration (`aegis-os explore`), local Web console (`aegis-os console`), unified approvals (`aegis-os approve`), long-term memory (`aegis-os memory`), and A2A collaboration are documented in [`docs/DOC.md`](docs/DOC.md) and [`docs/EXTERNAL_MCP_DESIGN.md`](docs/EXTERNAL_MCP_DESIGN.md).

</details>

---

## Open Source vs. Team

| Tier | Pricing | What's Included |
|---|---|---|
| **Free** (Open Source · Apache-2.0) | **`$0`** | Full local kernel sandbox, CoW rollback, local MCP firewall, `audit-me` (100% offline, never requires login) |
| **Team** (Team Gateway) | **`$25/seat/mo`** *(Early Access: `$99/team/mo` for up to 5 seats)* | Centralized LLM & remote MCP gateway, zero plaintext on laptops, instant revocation, live budget & loop circuit breakers, 4-toggle guardrails, 30-day metadata audit dashboard (SaaS or single-container Docker self-hosted) |
| **Enterprise** | Custom annual | SSO/OIDC, SIEM export, custom Cedar policies, compliance reporting & SLA |

Early access & team onboarding: [https://heurion.org/en/aegis-os/](https://heurion.org/en/aegis-os/)

---

## Benchmarks, Papers & Citation

| Benchmark | Result |
|---|---|
| Bypass payloads & live repo traps | **0/25** `V1–V5` & **0/5** `V6` bypasses; **0%** compromise across 4 live CLI agents (vs. **100%** default) |
| Startup latency & proxy overhead | **19.93 ms** Linux `bwrap` · **86.05 ms** macOS Seatbelt · **+0.221 ms** L7 TTFT |
| CoW disk delta & prompt reduction | **4.76 MB** APFS / **0.00 MB** `btrfs` on 500 MB repo; **90.7%–97.9%** fewer simulated prompts |
| Commit gate & multi-agent merge | **60/60 (100%)** TOCTOU swaps blocked · **98.7%** auto-merge · **8.68 ms** 200-module rollback |

Full reports & raw data: [`BENCHMARK_REPORT.md`](BENCHMARK_REPORT.md) · [`paper2/ENFORCED_RUNTIME_BENCH_REPORT.json`](paper2/ENFORCED_RUNTIME_BENCH_REPORT.json) · [Docs `docs/DOC.md`](docs/DOC.md) · [External MCP Spec `docs/EXTERNAL_MCP_DESIGN.md`](docs/EXTERNAL_MCP_DESIGN.md)

- **Paper 1 (arXiv:2611.08516)** — [Transactional Multi-Tenant Agent OS](https://arxiv.org/abs/2611.08516) ([`PDF`](paper/aegis_os_arxiv_preprint.pdf))
- **Paper 2 (DOI: 10.5281/zenodo.24170505)** — [Enforced Runtime & Plugin Security Boundary](https://doi.org/10.5281/zenodo.24170505) ([`PDF`](paper2/aegis_enforced_runtime_arxiv_preprint.pdf))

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

## Privacy, Contributing & License

- **100% local & zero outbound telemetry by default:** Only anonymous local counters are recorded in `<runtime_dir>/paas_state.json` for `aegis-os stats`. **Zero** outbound telemetry requests are sent unless you explicitly set `AOS_TELEMETRY_URL` or `AOS_CLOUD_ENDPOINT`. Disable even local counters with `DO_NOT_TRACK=1` or `AOS_TELEMETRY_DISABLED=1`.
- **Contributing & Security:** PRs, new agent adapters, and bypass tests are welcome — see [`CONTRIBUTING.md`](CONTRIBUTING.md). Please disclose security issues privately via [`SECURITY.md`](SECURITY.md).
- **License:** Apache License 2.0 ([`LICENSE`](LICENSE)).
