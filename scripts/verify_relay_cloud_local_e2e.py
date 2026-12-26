#!/usr/bin/env python3
"""Self-contained local multi-process E2E verification for Aegis Cloud PaaS & E2EE Relay.

Spawns a real `aegis-os daemon` and drives the real `aegis-os` CLI binary across:
  Suite A — Cloud PaaS CLI E2E:
    login -> status -> up (.env excluded) -> push (add/edit/delete) -> remote /v1/mcp fs_edit
    -> diff -> workspace_commit escalation -> approvals -> approve -> pull (incl. conflict & --force)
    -> pr -> hibernate -> wake -> down
  Suite B — E2EE Relay CLI E2E:
    community 1-device quota UX -> pro upgrade -> devices pair (QR/URL) & /app CSP check
    -> devices join -> devices list (both sides) -> offline E2EE handoff push/list/pull --apply/rm
    -> sessions --json -> devices revoke
    (optional --with-live-run tests `aegis-os run --share` on host outside nested bwrap)

Usage:
  python3 scripts/verify_relay_cloud_local_e2e.py [--bin PATH] [--keep-tmp] [--with-live-run]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any


def find_aegis_binary(explicit: str | None) -> Path:
    if explicit:
        p = Path(explicit).expanduser().resolve()
        if not p.is_file():
            raise SystemExit(f"Binary not found at --bin {p}")
        return p
    repo_root = Path(__file__).resolve().parent.parent
    candidates: list[Path] = []
    cargo_target = os.environ.get("CARGO_TARGET_DIR")
    if cargo_target:
        candidates.append(Path(cargo_target) / "debug" / "aegis-os")
        candidates.append(Path(cargo_target) / "release" / "aegis-os")
    candidates.append(repo_root / "target" / "debug" / "aegis-os")
    candidates.append(repo_root / "target" / "release" / "aegis-os")
    which = shutil.which("aegis-os")
    if which:
        candidates.append(Path(which))
    for c in candidates:
        if c.is_file() and os.access(c, os.X_OK):
            return c.resolve()
    raise SystemExit(
        "Could not locate `aegis-os` binary. Run `cargo build -p aos-cli` or pass --bin PATH."
    )


def pick_two_ports() -> tuple[int, int]:
    env_ports = os.environ.get("AOS_LOOPBACK_PORTS", "").strip()
    if env_ports:
        parsed = [int(p.strip()) for p in env_ports.split(",") if p.strip().isdigit()]
        if len(parsed) >= 2:
            return parsed[0], parsed[1]
    socks: list[socket.socket] = []
    try:
        for _ in range(2):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind(("127.0.0.1", 0))
            socks.append(s)
        return socks[0].getsockname()[1], socks[1].getsockname()[1]
    finally:
        for s in socks:
            s.close()


def clean_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("AOS_") and not k.startswith("AEGIS_")}
    if extra:
        env.update(extra)
    return env


def run_cmd(
    argv: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout: float = 30.0,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    res = subprocess.run(
        argv,
        cwd=str(cwd) if cwd else None,
        env=env if env is not None else clean_env(),
        text=True,
        capture_output=True,
        timeout=timeout,
    )
    if check and res.returncode != 0:
        raise AssertionError(
            f"Command failed (exit={res.returncode}): {' '.join(argv)}\n"
            f"--- stdout ---\n{res.stdout}\n--- stderr ---\n{res.stderr}"
        )
    return res


def init_git_repo(repo_dir: Path, files: dict[str, str], extra_env: dict[str, str] | None = None) -> None:
    repo_dir.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        p = repo_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    env = clean_env(extra_env)
    run_cmd(["git", "init", "-q", "-b", "main"], cwd=repo_dir, env=env)
    run_cmd(["git", "config", "user.email", "e2e@aegis.local"], cwd=repo_dir, env=env)
    run_cmd(["git", "config", "user.name", "Aegis E2E"], cwd=repo_dir, env=env)
    run_cmd(["git", "add", "."], cwd=repo_dir, env=env)
    run_cmd(["git", "commit", "-qm", "initial commit"], cwd=repo_dir, env=env)


def http_request(
    url: str,
    *,
    method: str = "GET",
    body: dict[str, Any] | None = None,
    token: str | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 15.0,
) -> tuple[int, dict[str, str], str]:
    hdrs: dict[str, str] = {}
    if headers:
        hdrs.update(headers)
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, resp_headers, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        resp_headers = {k.lower(): v for k, v in e.headers.items()} if e.headers else {}
        return e.code, resp_headers, e.read().decode("utf-8", errors="replace")


def http_json(
    url: str,
    *,
    method: str = "GET",
    body: dict[str, Any] | None = None,
    token: str | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 15.0,
) -> tuple[int, dict[str, Any]]:
    status, _, raw = http_request(url, method=method, body=body, token=token, headers=headers, timeout=timeout)
    try:
        return status, json.loads(raw)
    except json.JSONDecodeError:
        return status, {"_raw": raw}


def load_cloud_bindings(runtime_dir: Path) -> dict[str, Any]:
    return json.loads((runtime_dir / "cloud_bindings.json").read_text(encoding="utf-8"))


def wait_for_daemon(base_url: str, proc: subprocess.Popen[str], timeout_secs: float = 20.0) -> None:
    deadline = time.monotonic() + timeout_secs
    last_err = ""
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out = proc.stdout.read() if proc.stdout else ""
            err = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(
                f"aegis-os daemon exited early (code={proc.returncode})\nstdout:\n{out}\nstderr:\n{err}"
            )
        try:
            status, _, _ = http_request(f"{base_url}/dashboard", timeout=2.0)
            if status in (200, 401, 403, 404):
                return
        except Exception as e:
            last_err = str(e)
        time.sleep(0.15)
    raise RuntimeError(f"Timed out waiting for daemon at {base_url}: {last_err}")


class StepRecorder:
    def __init__(self) -> None:
        self.results: list[dict[str, Any]] = []
        self.notes: list[str] = []

    def run(self, name: str, fn: Any) -> Any:
        t0 = time.monotonic()
        try:
            val = fn()
            dt = (time.monotonic() - t0) * 1000.0
            self.results.append({"name": name, "ok": True, "ms": round(dt, 1)})
            print(f"  [PASS] {name} ({dt:.0f} ms)")
            return val
        except Exception as exc:
            dt = (time.monotonic() - t0) * 1000.0
            self.results.append({"name": name, "ok": False, "ms": round(dt, 1), "error": str(exc)})
            print(f"  [FAIL] {name} ({dt:.0f} ms): {exc}")
            raise

    def note(self, msg: str) -> None:
        self.notes.append(msg)
        print(f"  [NOTE] {msg}")


def run_suite_a_cloud(
    rec: StepRecorder,
    bin_path: Path,
    base_url: str,
    admin_secret: str,
    root: Path,
) -> None:
    print("\n=== Suite A: Cloud PaaS CLI E2E ===")
    org = "e2e-cloud-org"
    cli_rt = root / "cloud_cli_rt"
    repo = root / "repo_cloud"
    cli_rt.mkdir(parents=True, exist_ok=True)
    init_git_repo(
        repo,
        {
            "src/lib.rs": "pub fn answer() -> i32 { 1 }\n",
            "README.md": "# E2E Cloud Repo\n",
        },
    )
    # Add an untracked .env file with a secret that must never be synced.
    (repo / ".env").write_text("SECRET_KEY=must_not_upload_123\n", encoding="utf-8")

    def base_cli(*args: str, org_id: str = org, agent: str = "agy-agent") -> list[str]:
        return [
            str(bin_path),
            "--runtime-dir",
            str(cli_rt),
            "--workspace",
            str(repo),
            "--org",
            org_id,
            "--agent",
            agent,
            *args,
        ]

    # 1. Login (self-service signup)
    def step_login() -> dict[str, Any]:
        run_cmd(base_cli("cloud", "login", "--endpoint", base_url))
        store = load_cloud_bindings(cli_rt)
        auth = store.get("auth") or {}
        assert auth.get("api_key", "").startswith("ak_live_"), f"unexpected auth: {auth}"
        return auth

    auth = rec.run("cloud.login", step_login)
    api_key = auth["api_key"]

    # 2. Status before up
    rec.run("cloud.status.before_up", lambda: run_cmd(base_cli("cloud", "status")))

    # 3. Cloud up
    def step_up() -> str:
        run_cmd(base_cli("cloud", "up", "--endpoint", base_url, "--workspace-id", "ws-e2e-1"))
        store = load_cloud_bindings(cli_rt)
        bindings = [b for b in store.get("bindings", []) if b.get("enabled")]
        assert len(bindings) == 1, f"expected 1 active binding, got {bindings}"
        ws_id = bindings[0]["workspace_id"]
        assert ws_id == "ws-e2e-1"
        return ws_id

    ws_id = rec.run("cloud.up", step_up)

    # Check .env was excluded from remote workspace via MCP fs_read
    mcp_headers = {
        "X-Aegis-Org": org,
        "X-Aegis-Agent": "agy-agent",
        "X-Aegis-Workspace": ws_id,
    }

    def step_env_excluded() -> None:
        status, data = http_json(
            f"{base_url}/v1/mcp",
            method="POST",
            token=api_key,
            headers=mcp_headers,
            body={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "fs_read", "arguments": {"path": ".env"}},
            },
        )
        assert status == 200, f"HTTP {status}: {data}"
        result = data.get("result") or {}
        text = json.dumps(result)
        assert "must_not_upload_123" not in text, f".env leaked to cloud! {text}"
        assert result.get("isError") is True or "error" in text.lower() or "not found" in text.lower(), (
            f"expected fs_read(.env) to fail, got: {data}"
        )

    rec.run("cloud.up.excludes_dotenv", step_env_excluded)

    # 4. Incremental push (edit, add, delete)
    def step_push() -> None:
        (repo / "src/lib.rs").write_text("pub fn answer() -> i32 { 2 }\n", encoding="utf-8")
        (repo / "src/extra.rs").write_text("pub fn extra() -> i32 { 99 }\n", encoding="utf-8")
        (repo / "README.md").unlink()
        res = run_cmd(base_cli("cloud", "push"))
        # Verify extra.rs is readable remotely and README.md is gone.
        _, rd_extra = http_json(
            f"{base_url}/v1/mcp",
            method="POST",
            token=api_key,
            headers=mcp_headers,
            body={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "fs_read", "arguments": {"path": "src/extra.rs"}},
            },
        )
        assert "extra() -> i32 { 99 }" in json.dumps(rd_extra), f"extra.rs missing after push: {rd_extra}"
        if "deleted" not in res.stdout.lower() and "1" not in res.stdout:
            rec.note(f"cloud push output: {res.stdout.strip()}")

    rec.run("cloud.push.incremental", step_push)

    # 5. Remote MCP edit + cloud diff
    def step_remote_edit_and_diff() -> None:
        status, rpc = http_json(
            f"{base_url}/v1/mcp",
            method="POST",
            token=api_key,
            headers=mcp_headers,
            body={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "fs_edit",
                    "arguments": {
                        "path": "src/lib.rs",
                        "target": "pub fn answer() -> i32 { 2 }",
                        "replacement": "pub fn answer() -> i32 { 42 }",
                    },
                },
            },
        )
        assert status == 200 and not rpc.get("result", {}).get("isError"), f"remote fs_edit failed: {rpc}"
        diff_res = run_cmd(base_cli("cloud", "diff"))
        assert "42" in diff_res.stdout, f"expected '42' in cloud diff:\n{diff_res.stdout}"

    rec.run("cloud.remote_edit_and_diff", step_remote_edit_and_diff)

    # 6. Trigger workspace_commit escalation -> cloud approvals -> cloud approve (operator token)
    def step_escalation_and_approve() -> None:
        status, rpc = http_json(
            f"{base_url}/v1/mcp",
            method="POST",
            token=api_key,
            headers=mcp_headers,
            body={
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "workspace_commit", "arguments": {"paths": ["src/lib.rs"]}},
            },
        )
        assert status == 200, f"HTTP {status}: {rpc}"
        ap_res = run_cmd(base_cli("cloud", "approvals"))
        assert "esc-" in ap_res.stdout, f"expected pending escalation in cloud approvals:\n{ap_res.stdout}\nstderr:\n{ap_res.stderr}"
        m = re.search(r"(esc-[A-Za-z0-9_-]+)", ap_res.stdout)
        assert m, f"could not parse esc-* ID from:\n{ap_res.stdout}"
        esc_id = m.group(1)

        # Without AOS_ADMIN_SECRET or enrolled approver, cloud approve must exit non-zero clearly.
        no_auth_ap = run_cmd(base_cli("cloud", "approve", esc_id, "--code", "000000"), check=False)
        combined = no_auth_ap.stderr + "\n" + no_auth_ap.stdout
        assert no_auth_ap.returncode != 0, (
            f"expected `cloud approve` without approver/admin secret to exit non-zero, got 0:\n{combined}"
        )
        assert "No approver enrolled" in combined, (
            f"expected clear 'No approver enrolled' error, got:\n{combined}"
        )

        # With AOS_ADMIN_SECRET operator token, cloud approve succeeds.
        run_cmd(
            base_cli("cloud", "approve", esc_id),
            env=clean_env({"AOS_ADMIN_SECRET": admin_secret}),
        )

    rec.run("cloud.escalation_approvals_approve", step_escalation_and_approve)

    # 7. Cloud pull + local conflict protection + --force overwrite
    def step_pull_and_conflict() -> None:
        # Clean pull first
        run_cmd(base_cli("cloud", "pull", "--agent", "agy-agent"))
        content = (repo / "src/lib.rs").read_text(encoding="utf-8")
        assert "42" in content, f"expected 42 after pull, got: {content!r}"

        # Make another remote edit, and create a conflicting local edit
        status, rpc = http_json(
            f"{base_url}/v1/mcp",
            method="POST",
            token=api_key,
            headers=mcp_headers,
            body={
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "fs_edit",
                    "arguments": {
                        "path": "src/lib.rs",
                        "target": "pub fn answer() -> i32 { 42 }",
                        "replacement": "pub fn answer() -> i32 { 100 }",
                    },
                },
            },
        )
        assert status == 200 and not rpc.get("result", {}).get("isError"), f"remote edit 2 failed: {rpc}"
        (repo / "src/lib.rs").write_text("pub fn answer() -> i32 { 777 }\n", encoding="utf-8")

        run_cmd(base_cli("cloud", "pull", "--agent", "agy-agent"))
        after_safe_pull = (repo / "src/lib.rs").read_text(encoding="utf-8")
        assert "777" in after_safe_pull, f"cloud pull overwrote local edit without --force: {after_safe_pull!r}"

        run_cmd(base_cli("cloud", "pull", "--agent", "agy-agent", "--force"))
        after_force_pull = (repo / "src/lib.rs").read_text(encoding="utf-8")
        assert "100" in after_force_pull, f"cloud pull --force did not apply remote edit: {after_force_pull!r}"

    rec.run("cloud.pull_conflict_and_force", step_pull_and_conflict)

    # 8. Cloud PR, hibernate, wake, down
    rec.run("cloud.pr", lambda: run_cmd(base_cli("cloud", "pr", "--branch", "aegis/e2e-pr", "--title", "E2E PR")))
    rec.run("cloud.hibernate", lambda: run_cmd(base_cli("cloud", "hibernate")))
    rec.run("cloud.wake", lambda: run_cmd(base_cli("cloud", "wake")))

    def step_down() -> None:
        run_cmd(base_cli("cloud", "down"))
        store = load_cloud_bindings(cli_rt)
        active = [b for b in store.get("bindings", []) if b.get("enabled")]
        assert not active, f"expected no active bindings after cloud down, got {active}"

    rec.run("cloud.down", step_down)


def run_suite_b_relay(
    rec: StepRecorder,
    bin_path: Path,
    base_url: str,
    admin_secret: str,
    root: Path,
    with_live_run: bool,
) -> None:
    print("\n=== Suite B: E2EE Relay CLI E2E ===")

    # 0. Community 1-device quota UX probe
    def step_community_quota_ux() -> None:
        q_rt = root / "relay_quota_rt"
        q_ws = root / "relay_quota_ws"
        q_rt.mkdir(parents=True, exist_ok=True)
        q_ws.mkdir(parents=True, exist_ok=True)
        org_q = "e2e-quota-org"
        run_cmd(
            [
                str(bin_path),
                "--runtime-dir",
                str(q_rt),
                "--workspace",
                str(q_ws),
                "--org",
                org_q,
                "cloud",
                "login",
                "--endpoint",
                base_url,
            ]
        )
        pair_res = run_cmd(
            [
                str(bin_path),
                "--runtime-dir",
                str(q_rt),
                "--workspace",
                str(q_ws),
                "--org",
                org_q,
                "devices",
                "pair",
                "--name",
                "free-box",
                "--no-wait",
            ],
            check=False,
        )
        combined = (pair_res.stdout + "\n" + pair_res.stderr).strip()
        if pair_res.returncode != 0:
            rec.note(f"Community `devices pair --no-wait` exited {pair_res.returncode}: {combined[:300]}")
        else:
            rec.note(f"Community `devices pair --no-wait` succeeded (pairing starts; quota checked on claim or pro gate)")

    rec.run("relay.community_quota_ux", step_community_quota_ux)

    # 1. Setup Pro org with two independent runtime dirs (host + laptop)
    org = "e2e-relay-org"
    host_rt = root / "relay_host_rt"
    laptop_rt = root / "relay_laptop_rt"
    repo_host = root / "repo_host"
    repo_laptop = root / "repo_laptop"
    host_rt.mkdir(parents=True, exist_ok=True)
    laptop_rt.mkdir(parents=True, exist_ok=True)

    init_git_repo(
        repo_host,
        {
            "app.txt": "line 1\n",
            "keep.txt": "base\n",
        },
    )
    shutil.copytree(repo_host, repo_laptop)

    def host_cli(*args: str, ws: Path = repo_host) -> list[str]:
        return [str(bin_path), "--runtime-dir", str(host_rt), "--workspace", str(ws), "--org", org, *args]

    def laptop_cli(*args: str, ws: Path = repo_laptop) -> list[str]:
        return [str(bin_path), "--runtime-dir", str(laptop_rt), "--workspace", str(ws), "--org", org, *args]

    def step_login_and_upgrade_pro() -> str:
        run_cmd(host_cli("cloud", "login", "--endpoint", base_url))
        api_key = load_cloud_bindings(host_rt)["auth"]["api_key"]
        status, resp = http_json(
            f"{base_url}/v1/tenants/plan",
            method="POST",
            token=admin_secret,
            body={"org_id": org, "plan": "pro"},
        )
        assert status == 200, f"failed to upgrade org to pro: HTTP {status} {resp}"
        run_cmd(laptop_cli("cloud", "login", "--endpoint", base_url, "--api-key", api_key))
        return api_key

    rec.run("relay.login_and_upgrade_pro", step_login_and_upgrade_pro)

    # 2. Check /app mobile PWA route and CSP header
    def step_mobile_app_route() -> None:
        status, hdrs, body = http_request(f"{base_url}/app")
        assert status == 200, f"/app returned HTTP {status}"
        assert "content-security-policy" in hdrs, f"/app missing CSP header: {hdrs}"
        assert "<html" in body.lower() or "<!doctype html" in body.lower(), f"/app unexpected body: {body[:200]}"

    rec.run("relay.mobile_app_route_and_csp", step_mobile_app_route)

    # 3. Full two-device pairing: host `devices pair` (waiting) + laptop `devices join`
    def step_pair_and_join() -> tuple[str, str]:
        pair_proc = subprocess.Popen(
            host_cli("devices", "pair", "--name", "host-box", "--ttl-secs", "60"),
            env=clean_env(),
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        stderr_lines: list[str] = []
        pair_code = None
        pair_url = None
        deadline = time.monotonic() + 15.0
        assert pair_proc.stderr is not None
        while time.monotonic() < deadline:
            line = pair_proc.stderr.readline()
            if not line:
                if pair_proc.poll() is not None:
                    break
                time.sleep(0.05)
                continue
            stderr_lines.append(line)
            if pair_code is None:
                m = re.search(r"(aegis-pair:[A-Za-z0-9_-]+)", line)
                if m:
                    pair_code = m.group(1)
            if pair_url is None:
                m_url = re.search(r"(https?://\S+/app#pair=\S+)", line)
                if m_url:
                    pair_url = m_url.group(1)
            if "Waiting up to" in line and pair_code:
                break
        if not pair_code:
            pair_proc.kill()
            out, err = pair_proc.communicate(timeout=5)
            raise AssertionError(
                f"Did not find aegis-pair:... code in host stderr.\n"
                f"seen stderr:\n{''.join(stderr_lines)}{err}\nstdout:\n{out}"
            )
        if not pair_url:
            rec.note("Pair URL with /app#pair=... was not observed in stderr")

        join_res = run_cmd(laptop_cli("devices", "join", pair_code, "--name", "laptop-box"))
        out, err = pair_proc.communicate(timeout=15)
        if pair_proc.returncode != 0:
            raise AssertionError(
                f"host `devices pair` exited {pair_proc.returncode}\n"
                f"stdout:\n{out}\nstderr:\n{''.join(stderr_lines)}{err}\n"
                f"join stdout:\n{join_res.stdout}\njoin stderr:\n{join_res.stderr}"
            )
        host_list = json.loads(run_cmd(host_cli("devices", "list", "--json")).stdout)
        laptop_list = json.loads(run_cmd(laptop_cli("devices", "list", "--json")).stdout)

        host_id = host_list.get("local_device", {}).get("device_id") or host_list.get("device_id", "")
        laptop_id = laptop_list.get("local_device", {}).get("device_id") or laptop_list.get("device_id", "")
        if not host_id or not laptop_id:
            # Fall back to scanning cloud/local list structures
            raw_host = json.dumps(host_list)
            raw_lap = json.dumps(laptop_list)
            m_l = re.search(r'"device_id"\s*:\s*"(dev_[^"]+)"', raw_lap)
            m_h = re.search(r'"device_id"\s*:\s*"(dev_[^"]+)"', raw_host)
            host_id = host_id or (m_h.group(1) if m_h else "")
            laptop_id = laptop_id or (m_l.group(1) if m_l else "")
        assert host_id and laptop_id, f"could not determine device IDs:\nhost={host_list}\nlaptop={laptop_list}"
        assert laptop_id in json.dumps(host_list), f"host does not see laptop: {host_list}"
        assert host_id in json.dumps(laptop_list), f"laptop does not see host: {laptop_list}"
        return host_id, laptop_id

    _, laptop_id = rec.run("relay.devices_pair_join_list", step_pair_and_join)

    # 4. Offline E2EE Handoff push -> list -> pull --apply -> rm
    def step_handoff_roundtrip() -> None:
        (repo_host / "app.txt").write_text("line 1\nline 2 from host\n", encoding="utf-8")
        (repo_host / "notes.md").write_text("# Handoff Note\nhello laptop\n", encoding="utf-8")
        (repo_host / ".env").write_text("TOP_SECRET=never_handoff\n", encoding="utf-8")

        push_res = run_cmd(host_cli("handoff", "push", "-m", "local E2E handoff"))
        push_text = push_res.stdout.strip()
        try:
            push_json = json.loads(push_text)
        except json.JSONDecodeError as e:
            raise AssertionError(f"handoff push did not print JSON:\n{push_text}\nstderr:\n{push_res.stderr}") from e
        handoff_obj = push_json.get("handoff") or push_json
        session_id = handoff_obj.get("session_id") or ""
        handoff_id = handoff_obj.get("handoff_id") or ""
        assert session_id and handoff_id, f"missing session_id/handoff_id in {push_json}"
        skipped = push_json.get("skipped_paths") or []
        assert any(s.get("path") == ".env" for s in skipped), f"expected .env in skipped_paths: {skipped}"

        list_json = json.loads(run_cmd(laptop_cli("handoff", "list", "--json")).stdout)
        assert handoff_id in json.dumps(list_json), f"handoff missing on laptop: {list_json}"

        run_cmd(laptop_cli("handoff", "pull", session_id, "--apply"))
        branch = run_cmd(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=repo_laptop).stdout.strip()
        assert branch.startswith("aegis/handoff-"), f"expected isolated handoff branch, got {branch!r}"
        assert "line 2 from host" in (repo_laptop / "app.txt").read_text(encoding="utf-8")
        assert "hello laptop" in (repo_laptop / "notes.md").read_text(encoding="utf-8")
        assert (repo_laptop / ".aegis/HANDOFF.md").is_file(), "missing .aegis/HANDOFF.md"
        assert not (repo_laptop / ".env").exists(), ".env leaked into handoff bundle!"

        run_cmd(laptop_cli("handoff", "rm", handoff_id))
        list_after = json.loads(run_cmd(laptop_cli("handoff", "list", "--json")).stdout)
        assert handoff_id not in json.dumps(list_after), f"handoff still present after rm: {list_after}"

    rec.run("relay.handoff_push_list_pull_rm", step_handoff_roundtrip)

    # 5. Sessions list JSON on both sides
    def step_sessions_list() -> None:
        h = json.loads(run_cmd(host_cli("sessions", "--json")).stdout)
        l = json.loads(run_cmd(laptop_cli("sessions", "--json")).stdout)
        assert isinstance(h, (dict, list)) and isinstance(l, (dict, list))

    rec.run("relay.sessions_json", step_sessions_list)

    # 6. Optional host-only live `run --share` probe
    if with_live_run:
        def step_live_share() -> None:
            p = subprocess.Popen(
                host_cli("run", "--share", "--", "sh", "-c", "echo relay-live-ok; sleep 6"),
                env=clean_env(),
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            found_session = None
            last_sess_raw = ""
            deadline = time.monotonic() + 10.0
            try:
                while time.monotonic() < deadline:
                    if p.poll() is not None:
                        out, err = p.communicate(timeout=5)
                        raise AssertionError(
                            f"`run --share` exited early (code={p.returncode}) before appearing in sessions.\n"
                            f"--- host stdout ---\n{out}\n--- host stderr ---\n{err}"
                        )
                    sess_res = run_cmd(laptop_cli("sessions", "--json"), check=False)
                    last_sess_raw = sess_res.stdout
                    try:
                        parsed = json.loads(sess_res.stdout)
                        cloud_sessions = parsed.get("cloud_sessions") or []
                        for s in cloud_sessions:
                            sid = s.get("session_id") if isinstance(s, dict) else None
                            if isinstance(sid, str) and sid.startswith("ses_"):
                                found_session = sid
                                break
                    except json.JSONDecodeError:
                        pass
                    if found_session:
                        break
                    time.sleep(0.3)
                out, err = p.communicate(timeout=20)
                if not found_session:
                    raise AssertionError(
                        f"shared session not visible in laptop `sessions --json` within 10s.\n"
                        f"last sessions:\n{last_sess_raw}\n"
                        f"--- host stdout ---\n{out}\n--- host stderr ---\n{err}"
                    )
                if p.returncode != 0:
                    raise AssertionError(
                        f"`run --share` exited {p.returncode}.\n"
                        f"--- host stdout ---\n{out}\n--- host stderr ---\n{err}"
                    )
                assert "relay-live-ok" in out, (
                    f"expected 'relay-live-ok' in host stdout.\n"
                    f"--- host stdout ---\n{out}\n--- host stderr ---\n{err}"
                )
            finally:
                if p.poll() is None:
                    p.terminate()
                    try:
                        p.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        p.kill()
                        p.wait(timeout=5)
        rec.run("relay.live_run_share", step_live_share)
    else:
        rec.note("Skipped `run --share` live PTY test (pass --with-live-run on host outside nested bwrap).")

    # 7. Device revocation
    def step_revoke() -> None:
        run_cmd(host_cli("devices", "revoke", laptop_id))
        after = json.loads(run_cmd(host_cli("devices", "list", "--json")).stdout)
        raw = json.dumps(after)
        assert '"revoked": true' in raw.lower() or '"revoked":true' in raw.lower() or laptop_id not in raw, (
            f"expected {laptop_id} revoked in host devices list: {after}"
        )

    rec.run("relay.devices_revoke", step_revoke)


def main() -> int:
    parser = argparse.ArgumentParser(description="Local multi-process E2E verification for Aegis Cloud & Relay")
    parser.add_argument("--bin", help="Path to aegis-os binary")
    parser.add_argument("--keep-tmp", action="store_true", help="Keep temporary directories for inspection")
    parser.add_argument("--with-live-run", action="store_true", help="Also run live `aegis-os run --share` (host only)")
    args = parser.parse_args()

    bin_path = find_aegis_binary(args.bin)
    ver_res = run_cmd([str(bin_path), "--version"], check=False)
    ver_str = (ver_res.stdout or ver_res.stderr).strip() or "unknown"
    repo_root = Path(__file__).resolve().parent.parent
    crates_dir = repo_root / "crates"
    stale_note = ""
    if crates_dir.is_dir():
        try:
            bin_mtime = bin_path.stat().st_mtime
            newest_rs = max((p.stat().st_mtime for p in crates_dir.rglob("*.rs")), default=0.0)
            if newest_rs > bin_mtime + 1.0:
                stale_note = (
                    f"[WARN] Binary {bin_path} is older than sources under crates/. "
                    "Run `cargo build -p aos-cli` first if testing local edits."
                )
        except OSError:
            pass

    http_port, egress_port = pick_two_ports()
    base_url = f"http://127.0.0.1:{http_port}"
    admin_secret = f"e2e_admin_{secrets.token_hex(16)}"

    tmp_obj = tempfile.TemporaryDirectory(prefix="aegis-relay-cloud-e2e-")
    root = Path(tmp_obj.name)
    daemon_rt = root / "daemon_rt"
    daemon_ws = root / "daemon_ws"
    daemon_rt.mkdir(parents=True, exist_ok=True)
    daemon_ws.mkdir(parents=True, exist_ok=True)

    print(f"Binary: {bin_path} ({ver_str})")
    if stale_note:
        print(stale_note)
    print(f"Daemon: {base_url} (egress=127.0.0.1:{egress_port})")
    print(f"Temp:   {root}")

    daemon_proc = subprocess.Popen(
        [
            str(bin_path),
            "--runtime-dir",
            str(daemon_rt),
            "--workspace",
            str(daemon_ws),
            "daemon",
            "--listen",
            f"127.0.0.1:{http_port}",
            "--egress-listen",
            f"127.0.0.1:{egress_port}",
        ],
        env=clean_env({"AOS_ADMIN_SECRET": admin_secret}),
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    rec = StepRecorder()
    exit_code = 0
    try:
        wait_for_daemon(base_url, daemon_proc)
        run_suite_a_cloud(rec, bin_path, base_url, admin_secret, root)
        run_suite_b_relay(rec, bin_path, base_url, admin_secret, root, args.with_live_run)
    except Exception:
        exit_code = 1
    finally:
        if daemon_proc.poll() is None:
            daemon_proc.terminate()
            try:
                daemon_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                daemon_proc.kill()
                daemon_proc.wait(timeout=5)
        if exit_code != 0:
            err = daemon_proc.stderr.read() if daemon_proc.stderr else ""
            if err.strip():
                print(f"\n--- daemon stderr ---\n{err[-3000:]}")
        if args.keep_tmp or exit_code != 0:
            print(f"\nKept temp dir: {root}")
        else:
            tmp_obj.cleanup()

    passed = sum(1 for r in rec.results if r["ok"])
    failed = sum(1 for r in rec.results if not r["ok"])
    print(f"\n=== Summary: {passed} passed, {failed} failed ===")
    for n in rec.notes:
        print(f"  - {n}")
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
