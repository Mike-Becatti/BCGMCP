from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import stat
from typing import Any


REQUEST_CONTEXT_META_KEY = "com.becatti.bcgmcp/request-context"
PROPOSAL_META_KEY = "com.becatti.bcgmcp/proposal"


_FAMILY_CHILD_ENVIRONMENT = frozenset(
    {
        # Minimal process/runtime state required by Python on Linux and Windows.
        "COMSPEC",
        "LANG",
        "LC_ALL",
        "PATH",
        "PATHEXT",
        "PYTHONDONTWRITEBYTECODE",
        "PYTHONHOME",
        "PYTHONPATH",
        "PYTHONUNBUFFERED",
        "SYSTEMROOT",
        "TEMP",
        "TMP",
        "TZ",
        "WINDIR",
        # Canonical family dispatcher inputs.
        "HOME_MCP_SECURITY_CONTEXT_KEY_FILE",
        "HOME_MCP_SECURITY_CONTEXT_TTL_SECONDS",
        "HOME_MCP_SECURITY_DATABASE",
        "HOME_MCP_SECURITY_FACTORY",
        "HOME_MCP_SECURITY_IDLE_DAYS",
        "HOME_MCP_SECURITY_POLICY_FILE",
        "HOME_MCP_SECURITY_SESSION_DAYS",
        # Explicitly supported non-financial family connectors.
        "HOME_MCP_TODOIST_ACCESS",
        "HOME_MCP_TODOIST_PROJECT_ID",
        "HOME_MCP_TODOIST_PROJECT_NAME",
        "HOME_MCP_TODOIST_TIMEOUT_SECONDS",
        "HOME_MCP_TODOIST_TOKEN",
        "HOME_MCP_TRELLO_ACCESS",
        "HOME_MCP_TRELLO_API_KEY",
        "HOME_MCP_TRELLO_BOARD_SHORT_LINK",
        "HOME_MCP_TRELLO_TIMEOUT_SECONDS",
        "HOME_MCP_TRELLO_TOKEN",
    }
)


class McpError(RuntimeError):
    def __init__(self, message: str, *, ambiguous: bool = False) -> None:
        super().__init__(message)
        self.ambiguous = ambiguous


def family_child_environment(source: dict[str, str] | None = None) -> dict[str, str]:
    parent = source if source is not None else os.environ
    environment = {
        name: value
        for name, value in parent.items()
        if name in _FAMILY_CHILD_ENVIRONMENT
    }
    environment["HOME_MCP_PROFILE"] = "family"
    for setting, destination, label in (
        ('HOME_MCP_TODOIST_TOKEN_FILE', 'HOME_MCP_TODOIST_TOKEN', 'Todoist token'),
        ('HOME_MCP_TRELLO_API_KEY_FILE', 'HOME_MCP_TRELLO_API_KEY', 'Trello key'),
        ('HOME_MCP_TRELLO_TOKEN_FILE', 'HOME_MCP_TRELLO_TOKEN', 'Trello token'),
    ):
        secret_path = parent.get(setting)
        if not secret_path:
            continue
        path = Path(secret_path)
        if not path.is_absolute() or path.is_symlink() or not path.is_file() or path.stat().st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH):
            raise ValueError(f"{label} file must be absolute, regular and read-only.")
        token = path.read_text(encoding="utf-8").strip()
        if not token:
            raise ValueError(f"{label} file is empty.")
        environment[destination] = token
    return environment


class StdioMcpClient:
    """Small serialized JSON-RPC client for the existing line-oriented MCP entry point."""

    def __init__(self, command: tuple[str, ...]) -> None:
        self._command = command
        self._process: asyncio.subprocess.Process | None = None
        self._lock = asyncio.Lock()
        self._request_id = 0
        self._stderr_task: asyncio.Task[None] | None = None

    async def close(self) -> None:
        process = self._process
        self._process = None
        if process and process.returncode is None:
            process.terminate()
            try:
                await asyncio.wait_for(process.wait(), timeout=5)
            except asyncio.TimeoutError:
                process.kill()
                await process.wait()
        if self._stderr_task:
            self._stderr_task.cancel()
            self._stderr_task = None

    async def _ensure_started(self) -> None:
        if self._process and self._process.returncode is None:
            return
        # This client is family-only. Never inherit an owner profile or financial
        # configuration from the host, even if the core also promises not to read it.
        environment = family_child_environment()
        self._process = await asyncio.create_subprocess_exec(
            *self._command,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=environment,
        )
        self._stderr_task = asyncio.create_task(self._drain_stderr(self._process))
        await self._request(
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "home-family-pwa", "version": "0.1.0"},
            },
            already_locked=True,
        )

    async def _drain_stderr(self, process: asyncio.subprocess.Process) -> None:
        if process.stderr is None:
            return
        while await process.stderr.readline():
            pass

    async def _request(self, method: str, params: dict[str, Any] | None = None, *, already_locked: bool = False) -> Any:
        if not already_locked:
            async with self._lock:
                await self._ensure_started()
                return await self._request(method, params, already_locked=True)
        process = self._process
        if process is None or process.stdin is None or process.stdout is None:
            raise McpError("MCP process is unavailable.")
        self._request_id += 1
        request_id = self._request_id
        message: dict[str, Any] = {"jsonrpc": "2.0", "id": request_id, "method": method}
        if params is not None:
            message["params"] = params
        try:
            process.stdin.write((json.dumps(message, separators=(",", ":")) + "\n").encode("utf-8"))
            await process.stdin.drain()
        except (BrokenPipeError, ConnectionError) as exc:
            raise McpError("MCP process disconnected while sending a request.", ambiguous=True) from exc
        try:
            line = await asyncio.wait_for(process.stdout.readline(), timeout=30)
        except asyncio.TimeoutError as exc:
            raise McpError("MCP request timed out; outcome is unknown.", ambiguous=True) from exc
        if not line:
            raise McpError("MCP process disconnected; outcome is unknown.", ambiguous=True)
        try:
            response = json.loads(line)
        except json.JSONDecodeError as exc:
            raise McpError("MCP process returned invalid JSON; outcome is unknown.", ambiguous=True) from exc
        if response.get("id") != request_id:
            raise McpError("MCP process returned an unexpected response ID; outcome is unknown.", ambiguous=True)
        if "error" in response:
            raise McpError(str(response["error"].get("message", "MCP request failed.")))
        return response.get("result")

    async def ping(self) -> None:
        await self._request("ping")

    async def task_request(self, method: str, arguments: dict[str, Any], context_envelope: str) -> dict[str, Any]:
        if method not in {"home/tasks/list", "home/tasks/options", "home/proposals/create", "home/proposals/preview", "home/proposals/status"}:
            raise McpError("Unsupported family task method.")
        if "_meta" in arguments:
            raise McpError("Task arguments cannot supply security metadata.")
        result = await self._request(method, {**arguments, **self._metadata_params(context_envelope)})
        if not isinstance(result, dict) or result.get("isError") is True:
            raise McpError("Family task request failed.")
        return result

    @staticmethod
    def _metadata_params(
        context_envelope: str, proposal_evidence: str | None = None
    ) -> dict[str, Any]:
        if not isinstance(context_envelope, str) or not context_envelope.strip():
            raise McpError("Canonical request context must be a non-empty opaque string.")
        metadata = {REQUEST_CONTEXT_META_KEY: context_envelope}
        if proposal_evidence is not None:
            if not isinstance(proposal_evidence, str) or not proposal_evidence.strip():
                raise McpError("Canonical proposal evidence must be a non-empty opaque string.")
            metadata[PROPOSAL_META_KEY] = proposal_evidence
        return {"_meta": metadata}

    async def list_tools(self, context_envelope: str) -> list[dict[str, Any]]:
        result = await self._request("tools/list", self._metadata_params(context_envelope))
        tools = result.get("tools") if isinstance(result, dict) else None
        if not isinstance(tools, list):
            raise McpError("MCP tool catalog is invalid.")
        return [tool for tool in tools if isinstance(tool, dict) and not str(tool.get("name", "")).startswith("ynab_")]

    async def call_tool(
        self,
        name: str,
        arguments: dict[str, Any],
        context_envelope: str,
        proposal_evidence: str | None = None,
    ) -> dict[str, Any]:
        if name.startswith("ynab_"):
            raise McpError("YNAB is not available to family users.")
        params = {
            "name": name,
            "arguments": arguments,
            **self._metadata_params(context_envelope, proposal_evidence),
        }
        result = await self._request("tools/call", params)
        if not isinstance(result, dict):
            raise McpError("MCP tool returned an invalid result; outcome is unknown.", ambiguous=True)
        return result
