<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/aegis-logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/aegis-logo-light.svg">
    <img alt="Aegis OS" src="assets/aegis-logo-light.svg" width="340">
  </picture>
</p>

<h3 align="center">
  放心运行 <code>claude --dangerously-skip-permissions</code> 与 <code>codex --full-auto</code> —— 不暴露 <code>~/.ssh</code>、<code>.env</code> 与宿主机仓库。
</h3>

<p align="center">
  <strong>个人开源免费（纯本地）</strong>：OS 内核沙箱 + CoW 影子区一键回滚 · <strong>团队版（Team Gateway）</strong>：统一托管 LLM Key 与远程 MCP，本地零明文、离职秒吊销、实时预算熔断。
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
  <a href="README.md">English</a> | <strong>简体中文</strong> | <a href="https://heurion.org/aegis-os/">官网</a> | <a href="https://heurion.org/aegis-os/tutorial/">教程</a> | <a href="docs/DOC.md">技术文档</a> | <a href="https://arxiv.org/abs/2611.08516">论文一 (arXiv)</a> | <a href="https://doi.org/10.5281/zenodo.24170505">论文二 (Zenodo)</a> | <a href="https://heurion.org/blog">技术博客</a>
</p>

<p align="center">
  <img src="assets/demo-terminal.svg" alt="Aegis OS 内核沙箱对比裸跑 --yolo 演示" width="880">
</p>

---

## 为什么需要 Aegis OS？

客户端自带的 Hook 和配置规则都运行在你自己的用户权限下：一条提示词注入，或仓库里看似无害的构建脚本，就足以窃取 `~/.ssh` / `.env` 或篡改客户端配置。**Aegis OS** 在进程启动**之前**就完成 OS 内核级隔离（Linux `bwrap` / macOS Seatbelt）与写时复制（CoW）影子工作区装配，让被攻陷的 Agent 无法越界、无法外泄真实密钥。

| 对比项 | 裸跑 `--yolo` | Advisory Hook | Docker | **Aegis OS** |
|---|---|---|---|---|
| 密钥与配置防护（`~/.ssh`、`.env`、Keychain、配置） | 无 | 可绕过（96% 失守） | 需手配隔离 | **内核级默认拒绝（0/25 绕过）** |
| 启动开销与弹窗体验 | `<3 ms`（裸奔） | `<5 ms`（易绕过） | 221.5 ms | **19.9 ms Linux · 86 ms macOS · 少 90%+ 弹窗** |
| 回滚与仓库隔离 | 无 | 无 | 全量挂载/拷贝 | **亚毫秒 CoW 影子区（500 MB 仅 4.76 MB）** |
| MCP 防火墙与零明文密钥注入 | 无 | 无 | 无 | **原生内置（零 TLS MITM）** |

<p align="center">
  <img src="assets/architecture.svg" alt="Aegis OS 控制反转架构图" width="960">
</p>

已实测验证的 CLI 客户端：**Claude Code (`claude`)、Codex CLI (`codex`)、OpenCode (`opencode`)、Google Antigravity (`agy`) 与 Nous Hermes (`hermes`)**。

---

## 60 秒快速开始

### 1. 安装

```bash
# Homebrew（macOS & Linux）
brew tap heurion-org/aegis-os https://github.com/heurion-org/aegis-os.git
brew install aegis-os

# 或使用 Ed25519 签名校验的一键安装脚本
curl -fsSL https://heurion.org/aegis-cloud/install.sh | sh
```

### 2. 5 秒本地暴露体检

```bash
aegis-os audit-me            # 扫描本机暴露的 ~/.ssh、~/.aws、.env、明文 MCP 密钥与弹窗疲劳
aegis-os audit-me --share    # 导出可分享的 Markdown 评分卡
```

### 3. 零弹窗安全启动任意 Agent

```bash
aegis-os run -- claude --dangerously-skip-permissions
# 同样适用于: codex --full-auto | opencode | agy | hermes

# 查看改动并落盘到宿主机（或一键干净丢弃）
aegis-os diff
aegis-os commit
aegis-os discard
```

<details>
<summary><strong>进阶用法：<code>--via</code> 跨模型路由、全局 PATH 垫片、源码编译与红队演示</strong></summary>

```bash
# 让 Claude Code 复用 OpenCode / Codex OAuth / OpenRouter / Ollama（密钥留在宿主机）
aegis-os run --via opencode -- claude
aegis-os run --via opencode-go --model glm-5 -- claude
aegis-os run --via codex -- claude
aegis-os run --via openrouter --model google/gemini-2.5-pro -- claude
aegis-os run --via ollama --model qwen3-coder:32b -- claude

# 全局安装透明 PATH 垫片（默认自动进入内核沙箱）或仅装 Hook/MCP
aegis-os install
aegis-os install --no-shim

# 源码编译、升级与卸载
cargo install --path crates/aos-cli
aegis-os upgrade --check
aegis-os uninstall           # 彻底清理加: --workspace-clean --purge --yes

# 10 秒安全红队对比演示（在临时目录使用假 Canary 文件，不触碰真实密钥）
./examples/redteam-demo/run_demo.sh
```

</details>

---

## 核心能力

### 1. 本地内核沙箱与 CoW 一键回滚
Linux `bwrap` 与 macOS Seatbelt 默认隔离 `~/.ssh`、`~/.aws`、`~/.kube`、`.env`、Keychain 以及各 Agent 配置文件；所有写入落在独立的 CoW 影子工作区，确认后再 `commit` 落盘，改坏随时 `discard`。

### 2. 零明文 MCP 防火墙（`aegis-os mcp`）
将客户端配置里的明文 MCP 替换为无凭证代理桩，真实 Token 全程留在 Vault；统一执行工具风险拦截、双向 PII 脱敏/假名化与 Prompt 注入清洗。

### 3. 团队统一网关（Aegis Team Gateway）
管理员在后台集中配置公司 LLM Key、远程 HTTP/SSE MCP、安全护栏与预算上限；成员执行 `aegis-os team join` 即可接入，**本机磁盘零真实密钥**、离职**秒级吊销**、触发预算上限自动熔断，且审计仅记录元数据摘要（**源码与 Prompt 正文不进审计库**）。

<details>
<summary><strong>安全边界、已知限制与完整高阶能力</strong></summary>

- **Break-glass 逃生开关（非安全边界）：** 排障或位于 `$HOME` 根目录需要直跑宿主机时，传入 `--unsandboxed` 或设置 `AOS_UNSANDBOXED=1`。
- **已知 Enforced 限制（fail-closed）：** macOS Seatbelt 当前以影子目录作为 `cwd` 并将宿主仓库只读挂载（Linux `bwrap` 支持原位重映射）；Ubuntu 24.04+ 开启 `kernel.apparmor_restrict_unprivileged_userns=1` 且缺少 `/etc/apparmor.d/bwrap` 时会主动拒绝启动并给出指引；常规第三方 HTTPS 仅做域名白名单（无 TLS MITM）。
- **更多内建能力与完整命令：** 多 Agent 并行探索（`aegis-os explore`）、本地控制台（`aegis-os console`）、统一审批（`aegis-os approve`）、长期记忆（`aegis-os memory`）与 A2A 协作详见 [`docs/DOC.md`](docs/DOC.md) 与 [`docs/EXTERNAL_MCP_DESIGN.md`](docs/EXTERNAL_MCP_DESIGN.md)。

</details>

---

## 个人开源 vs 团队版

| 档位 | 定价 | 核心包含 |
|---|---|---|
| **Free**（开源 · Apache-2.0） | **`$0`** | 全套本地内核沙箱、CoW 一键回滚、本地 MCP 防火墙、`audit-me`（100% 离线，永不强制登录） |
| **Team**（Team Gateway） | **`$25/人/月`** *(早鸟 `$99/团队/月` 含 5 人)* | 团队 LLM 与远程 MCP 网关、本地零明文密钥、离职秒吊销、预算与死循环熔断、4 开关安全护栏、30 天元数据审计看板（支持 SaaS 或单容器 Docker 自托管） |
| **Enterprise** | 按年定制 | SSO/OIDC、SIEM 导出、自定义 Cedar 策略、合规报告与 SLA |

团队版早鸟试用与接入指引：[https://heurion.org/aegis-os/](https://heurion.org/aegis-os/)

---

## 基准评测、论文与引用

| 评测项 | 实测结果 |
|---|---|
| 绕过载荷与真实木马仓库 | `V1–V5` **0/25**、`V6` **0/5** 失守；4 款真实 CLI Agent 木马矩阵 **0%** 沦陷（对比默认 **100%**） |
| 启动延迟与代理开销 | Linux `bwrap` **19.93 ms** · macOS Seatbelt **86.05 ms** · L7 TTFT **+0.221 ms** |
| CoW 空间与弹窗削减 | 500 MB 打包 Git 增量 **4.76 MB**（APFS）/ **0.00 MB**（`btrfs`）；离线模拟减少 **90.7%–97.9%** 弹窗 |
| 提交门禁与并发归并 | TOCTOU 掉包阻断 **60/60 (100%)** · 自动归并 **98.7%** · 200 模块回滚 **8.68 ms** |

完整报告与原始数据：[`BENCHMARK_REPORT.md`](BENCHMARK_REPORT.md) · [`paper2/ENFORCED_RUNTIME_BENCH_REPORT.json`](paper2/ENFORCED_RUNTIME_BENCH_REPORT.json) · [技术文档 `docs/DOC.md`](docs/DOC.md) · [外部 MCP 设计 `docs/EXTERNAL_MCP_DESIGN.md`](docs/EXTERNAL_MCP_DESIGN.md)

- **论文一（arXiv:2611.08516）** — [事务型多租户 Agent OS](https://arxiv.org/abs/2611.08516)（[`PDF`](paper/aegis_os_arxiv_preprint.pdf)）
- **论文二（DOI: 10.5281/zenodo.24170505）** — [Enforced 内核运行时与插件安全边界](https://doi.org/10.5281/zenodo.24170505)（[`PDF`](paper2/aegis_enforced_runtime_arxiv_preprint.pdf)）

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

## 隐私、参与贡献与许可证

- **默认 100% 本地运行，零外传遥测**：仅在本地 `<runtime_dir>/paas_state.json` 记录匿名统计以支持 `aegis-os stats`，**除非用户显式配置 `AOS_TELEMETRY_URL` 或 `AOS_CLOUD_ENDPOINT`，绝不发送任何网络遥测**。可通过 `DO_NOT_TRACK=1` 或 `AOS_TELEMETRY_DISABLED=1` 彻底禁用。
- **参与贡献与安全披露**：欢迎 PR、新 Agent 适配器与绕过测试，详见 [`CONTRIBUTING.md`](CONTRIBUTING.md)；安全漏洞请通过 [`SECURITY.md`](SECURITY.md) 私密披露。
- **许可证**：Apache License 2.0，见 [`LICENSE`](LICENSE)。
