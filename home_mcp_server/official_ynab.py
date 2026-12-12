"""Personal YNAB MCP integration over an OAuth-capable stdio bridge."""
from __future__ import annotations

import json
import os
from pathlib import Path
import queue
import shutil
import subprocess
import threading
import time
from typing import Any

from .tool_errors import ToolError


READ_TOOLS = frozenset({
    "list_plans", "list_accounts", "list_current_month", "list_category_details",
    "list_months", "list_transactions", "list_scheduled_transactions",
    "search_payees", "list_payee_activity", "get_ynab_skill",
})
WRITE_TOOLS = frozenset({
    "update_month_categories", "create_category", "update_categories",
    "update_category_group", "create_transaction", "update_transactions",
    "create_scheduled_transaction", "update_scheduled_transaction",
})


class BridgeError(ToolError):
    pass


class OfficialYnab:
    def __init__(self) -> None:
        self.access = os.getenv("HOME_MCP_YNAB_ACCESS", "read-only")
        if self.access not in {"read-only", "read-write"}:
            raise ValueError("HOME_MCP_YNAB_ACCESS must be read-only or read-write.")
        self.timeout = float(os.getenv("HOME_MCP_YNAB_TIMEOUT_SECONDS", "180"))
        if not 0 < self.timeout <= 600:
            raise ValueError("HOME_MCP_YNAB_TIMEOUT_SECONDS must be between 0 and 600.")
        self.process: subprocess.Popen[str] | None = None
        self.messages: queue.Queue[Any] = queue.Queue()
        self.next_id = 0
        self.catalog: dict[str, dict[str, Any]] | None = None

    def _command(self) -> list[str]:
        # Trusted local configuration; also lets tests use a synthetic MCP peer.
        override = os.getenv("HOME_MCP_YNAB_BRIDGE_COMMAND")
        if override:
            command = json.loads(override)
            if not isinstance(command, list) or not command or not all(isinstance(v, str) and v for v in command):
                raise ValueError("HOME_MCP_YNAB_BRIDGE_COMMAND must be a JSON array of command arguments.")
            return command
        script = Path(__file__).resolve().parents[1] / "node_modules/mcp-remote/dist/proxy.js"
        if not script.is_file():
            raise BridgeError("Run npm ci in the Home MCP Server project to install the pinned OAuth bridge.")
        node = shutil.which("node")
        if not node:
            raise BridgeError("Node.js is required for the official YNAB OAuth bridge.")
        return [node, str(script), "https://api.ynab.com/mcp", "--transport", "http-only",
                "--bind-host", "127.0.0.1", "--auth-timeout", "120"]

    def _start(self) -> None:
        if self.process is not None:
            return
        try:
            self.process = subprocess.Popen(
                self._command(), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=None, text=True, encoding="utf-8", bufsize=1,
            )
        except OSError as exc:
            raise BridgeError("Unable to start the YNAB OAuth bridge.") from exc
        threading.Thread(target=self._read, daemon=True).start()
        try:
            initialized = self._request("initialize", {
                "protocolVersion": "2025-06-18", "capabilities": {},
                "clientInfo": {"name": "home-mcp-server", "version": "0.2.0"},
            })
            if not isinstance(initialized.get("protocolVersion"), str):
                raise BridgeError("YNAB bridge returned an invalid initialization response.")
            self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        except Exception:
            self.close()
            raise

    def _read(self) -> None:
        assert self.process is not None and self.process.stdout is not None
        try:
            for line in self.process.stdout:
                self.messages.put(json.loads(line))
        except (ValueError, OSError):
            self.messages.put(BridgeError("Invalid response from the YNAB bridge."))
        finally:
            self.messages.put(BridgeError("YNAB bridge disconnected. Restart Home MCP to reconnect."))

    def _send(self, message: dict[str, Any]) -> None:
        assert self.process is not None and self.process.stdin is not None
        try:
            self.process.stdin.write(json.dumps(message, ensure_ascii=True) + "\n")
            self.process.stdin.flush()
        except (OSError, ValueError) as exc:
            raise BridgeError("YNAB bridge disconnected. Restart Home MCP to reconnect.") from exc

    def _request(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        self.next_id += 1
        request_id = self.next_id
        self._send({"jsonrpc": "2.0", "id": request_id, "method": method, "params": params})
        deadline = time.monotonic() + self.timeout
        while True:
            try:
                message = self.messages.get(timeout=max(0, deadline - time.monotonic()))
            except queue.Empty as exc:
                raise BridgeError("YNAB request timed out. Outcome may be unknown; do not retry a write automatically.") from exc
            if isinstance(message, Exception):
                raise message
            if not isinstance(message, dict):
                raise BridgeError("Invalid YNAB bridge response.")
            if "method" in message:
                if "id" in message:
                    self._send({"jsonrpc": "2.0", "id": message["id"], "error": {
                        "code": -32601, "message": "Home MCP does not support server-initiated requests."}})
                continue
            if message.get("id") != request_id:
                continue
            if "error" in message:
                raise BridgeError("YNAB MCP rejected the request. Check the connection authorization and arguments.")
            result = message.get("result")
            if not isinstance(result, dict):
                raise BridgeError("Invalid YNAB MCP result.")
            return result

    def list_tools(self) -> list[dict[str, Any]]:
        self._start()
        allowed = READ_TOOLS | (WRITE_TOOLS if self.access == "read-write" else frozenset())
        catalog: dict[str, dict[str, Any]] = {}
        params: dict[str, Any] = {}
        seen: set[str] = set()
        for _ in range(100):
            result = self._request("tools/list", params)
            tools = result.get("tools")
            if not isinstance(tools, list):
                raise BridgeError("YNAB MCP returned an invalid tool catalog.")
            for tool in tools:
                if not isinstance(tool, dict) or tool.get("name") not in allowed:
                    continue
                name = tool["name"]
                if not isinstance(tool.get("inputSchema"), dict):
                    raise BridgeError("YNAB MCP returned an invalid tool schema.")
                exported = {**tool, "name": "ynab_" + name}
                annotations = tool.get("annotations") or {}
                if not isinstance(annotations, dict):
                    raise BridgeError("YNAB MCP returned invalid tool annotations.")
                exported["annotations"] = {**annotations, "readOnlyHint": name in READ_TOOLS}
                catalog[exported["name"]] = exported
            cursor = result.get("nextCursor")
            if cursor is None:
                self.catalog = catalog
                return list(catalog.values())
            if not isinstance(cursor, str) or cursor in seen:
                raise BridgeError("YNAB MCP returned an invalid pagination cursor.")
            seen.add(cursor)
            params = {"cursor": cursor}
        raise BridgeError("YNAB MCP tool catalog exceeded the pagination limit.")

    def call_tool(self, name: str, arguments: Any) -> dict[str, Any]:
        if not isinstance(arguments, dict):
            raise ValueError("Tool arguments must be a JSON object.")
        original = name.removeprefix("ynab_") if name.startswith("ynab_") else ""
        allowed = READ_TOOLS | (WRITE_TOOLS if self.access == "read-write" else frozenset())
        if original not in allowed:
            raise ValueError("Unknown tool or write access is disabled locally.")
        if self.catalog is None:
            self.list_tools()
        if name not in (self.catalog or {}):
            raise ValueError("Tool is unavailable under your current YNAB authorization.")
        # Forward exactly once. No automatic retries of financial mutations.
        return self._request("tools/call", {"name": original, "arguments": arguments})

    def close(self) -> None:
        if self.process is None:
            return
        process = self.process
        if process.stdin:
            try:
                process.stdin.close()
            except OSError:
                pass
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.terminate()
            process.wait(timeout=3)
        if process.stdout:
            process.stdout.close()
