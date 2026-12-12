"""Opt-in live smoke check via the same launcher used by an MCP client.

Run only when the owner wants to authorize YNAB and perform a live read.
Budget payloads and OAuth tokens are never printed or saved by this script.
"""
from __future__ import annotations

import json
import argparse
import os
from pathlib import Path
import queue
import re
import shutil
import subprocess
import threading
import time


ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backend", choices=["direct", "local-api", "official"], default="direct")
    parser.add_argument("--registered", action="store_true", help="Use and verify Codex's saved home MCP registration.")
    options = parser.parse_args()
    backend = options.backend
    environment = os.environ.copy()
    environment.update({
        "HOME_MCP_YNAB_BACKEND": backend,
        "HOME_MCP_PROFILE": "owner",
        "HOME_MCP_YNAB_ACCESS": "read-only",
        "HOME_MCP_YNAB_TIMEOUT_SECONDS": "600",
        "HOME_MCP_YNAB_BRIDGE_COMMAND": json.dumps([
            shutil.which("node") or "node",
            str(ROOT / "node_modules/mcp-remote/dist/proxy.js"),
            "https://api.ynab.com/mcp", "--transport", "http-only",
            "--bind-host", "127.0.0.1", "--auth-timeout", "600",
        ]),
    })
    if backend in {"local-api", "direct"}:
        environment.pop("HOME_MCP_YNAB_BRIDGE_COMMAND", None)
    command = ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(ROOT / "run.ps1")]
    if options.registered:
        registered = subprocess.run(
            [shutil.which("codex") or "codex", "mcp", "get", "home", "--json"],
            capture_output=True, text=True, encoding="utf-8", timeout=15,
        )
        if registered.returncode:
            raise RuntimeError("Codex's saved home MCP registration could not be read.")
        entry = json.loads(registered.stdout)
        transport = entry.get("transport", {})
        saved_environment = transport.get("env", {})
        if not entry.get("enabled") or saved_environment.get("HOME_MCP_YNAB_BACKEND") not in {"local-api", "direct"} or saved_environment.get("HOME_MCP_YNAB_ACCESS") != "read-only":
            raise RuntimeError("Saved Codex registration must enable the direct read-only backend (local-api alias accepted).")
        saved_command = [transport.get("command"), *transport.get("args", [])]
        if saved_command != command:
            raise RuntimeError("Saved home MCP launcher does not match this project's expected launcher.")
        environment.update(saved_environment)
        command = saved_command
        backend = "local-api"
        print("Using verified saved Codex MCP registration: home (direct, read-only; legacy alias accepted).", flush=True)
    environment.pop("DEBUG", None)
    process = subprocess.Popen(
        command,
        cwd=ROOT, env=environment, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, text=True, encoding="utf-8",
    )
    messages: queue.Queue = queue.Queue()

    def read_output():
        for line in process.stdout:
            messages.put(json.loads(line))
        messages.put(None)

    def read_status():
        for line in process.stderr:
            # Emit only the sign-in URL and fixed status messages, not arbitrary logs.
            stripped = line.strip()
            if stripped.startswith("https://app.ynab.com/oauth/authorize?"):
                print("Authorize with READ-ONLY access in YNAB:\n" + stripped, flush=True)
            elif "Browser opened automatically" in line:
                print("YNAB sign-in opened in your browser. Choose read-only access.", flush=True)
            elif "Could not open a browser automatically" in line:
                print("Open the authorization link above in your browser.", flush=True)
            else:
                diagnostics = re.findall(
                    r"ENOTFOUND|ECONNREFUSED|ECONNRESET|ETIMEDOUT|ENETUNREACH|EACCES|EPERM|"
                    r"CERT_[A-Z_]+|UNABLE_TO_[A-Z_]+|fetch failed|issuer mismatch|"
                    r"invalid_client|invalid_scope|invalid_redirect_uri|HTTP \d{3}|"
                    r"ERR_[A-Z_]+|[A-Za-z]+Error", line, re.IGNORECASE)
                if diagnostics:
                    print("Bridge diagnostic: " + ", ".join(sorted(set(diagnostics))), flush=True)
                if "Redirect URI is not an allowed MCP client" in line:
                    print("YNAB rejected registration: Redirect URI is not an allowed MCP client.", flush=True)

    threading.Thread(target=read_output, daemon=True).start()
    threading.Thread(target=read_status, daemon=True).start()

    def request(request_id, method, params=None):
        process.stdin.write(json.dumps({"jsonrpc": "2.0", "id": request_id,
                                        "method": method, "params": params or {}}) + "\n")
        process.stdin.flush()
        deadline = time.monotonic() + 615
        while True:
            message = messages.get(timeout=max(0, deadline - time.monotonic()))
            if message is None:
                raise RuntimeError("Home MCP exited before completing the live check.")
            if message.get("id") == request_id:
                if "error" in message:
                    raise RuntimeError("Home MCP could not complete " + method + ": " + message["error"]["message"])
                return message["result"]

    try:
        initialized = request(1, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                                "clientInfo": {"name": "live-readonly-check", "version": "1"}})
        print("Home MCP initialized: " + initialized["serverInfo"]["version"], flush=True)
        process.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
        process.stdin.flush()
        tools = request(2, "tools/list")["tools"]
        tools = [tool for tool in tools if tool["name"].startswith("ynab_")]
        if not tools or any(tool.get("annotations", {}).get("readOnlyHint") is not True for tool in tools):
            raise RuntimeError("Read-only tool discovery check failed.")
        print("Read-only tool discovery passed: " + ", ".join(tool["name"] for tool in tools), flush=True)
        if backend in {"local-api", "direct"} and {tool["name"] for tool in tools} != {
            "ynab_list_plans", "ynab_list_categories", "ynab_get_month_summary"
        }:
            raise RuntimeError("Unexpected local API tool catalog.")
        plans = request(3, "tools/call", {"name": "ynab_list_plans", "arguments": {}})
        if plans.get("isError"):
            raise RuntimeError("YNAB list_plans returned a tool error; budget/error content suppressed.")
        print("PASS: Live YNAB list_plans succeeded through run.ps1; financial payload omitted.", flush=True)
        if backend in {"local-api", "direct"}:
            plan_list = plans.get("structuredContent", {}).get("plans")
            if not isinstance(plan_list, list) or not plan_list or not plan_list[0].get("id"):
                raise RuntimeError("No accessible plan returned for the category/month checks.")
            scope_path = Path(environment.get("HOME_MCP_YNAB_SCOPE_FILE", str(ROOT / "ynab-scope.json")))
            locked_id = json.loads(scope_path.read_text(encoding="utf-8"))["plan_id"]
            if len(plan_list) != 1 or plan_list[0]["id"] != locked_id:
                raise RuntimeError("Plan list did not contain exactly the locked plan.")
            print("PASS: Only the configured My Budget plan is exposed.", flush=True)
            plan_id = plan_list[0]["id"]
            categories = request(4, "tools/call", {"name": "ynab_list_categories", "arguments": {"plan_id": plan_id}})
            if categories.get("isError") or not isinstance(categories.get("structuredContent", {}).get("category_groups"), list):
                raise RuntimeError("Live category read failed; financial/error payload omitted.")
            print("PASS: Live category groups/categories read through Home MCP; payload omitted.", flush=True)
            month = request(5, "tools/call", {"name": "ynab_get_month_summary", "arguments": {"plan_id": plan_id, "month": "current"}})
            if month.get("isError") or not isinstance(month.get("structuredContent", {}).get("categories"), list):
                raise RuntimeError("Live month summary read failed; financial/error payload omitted.")
            amounts = month["structuredContent"]["categories"]
            checked = 0
            for category in amounts:
                value = category.get("available_milliunits")
                if isinstance(value, int) and not isinstance(value, bool):
                    expected = ("-" if value < 0 else "") + f"{abs(value) // 1000}.{abs(value) % 1000:03d}"
                    if category.get("available_units") != expected:
                        raise RuntimeError("Live Available amount formatting did not preserve the signed value.")
                    checked += 1
            if not checked:
                raise RuntimeError("Month summary contained no numeric Available values to verify.")
            print("PASS: Live current-month summary and signed Available formatting; payload omitted.", flush=True)
            blocked = request(6, "tools/call", {"name": "ynab_create_transaction", "arguments": {}})
            if blocked.get("isError") is not True:
                raise RuntimeError("Unregistered write tool was not rejected locally.")
            print("PASS: Unregistered write-tool call rejected locally; no write route requested.", flush=True)
            for request_id, name, arguments in (
                (8, "ynab_list_categories", {"plan_id": "00000000-0000-0000-0000-000000000000"}),
                (9, "ynab_get_month_summary", {"plan_id": "00000000-0000-0000-0000-000000000000", "month": "current"}),
            ):
                denied = request(request_id, "tools/call", {"name": name, "arguments": arguments})
                if denied.get("isError") is not True or "locked to My Budget" not in str(denied.get("content")):
                    raise RuntimeError("Cross-plan request was not rejected by the MCP policy.")
            print("PASS: Category and month requests for another plan rejected locally.", flush=True)
        print("PASS: Local ping after live reads: " + str(request(7, "ping") == {}), flush=True)
    finally:
        process.stdin.close()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.terminate()
            process.wait(timeout=5)
        process.stdout.close()
        process.stderr.close()


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, queue.Empty) as exc:
        print("Live check failed: " + (str(exc) or "Timed out waiting for Home MCP."), flush=True)
        raise SystemExit(1) from None
