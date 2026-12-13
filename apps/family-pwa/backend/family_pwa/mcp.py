from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import stat
from typing import Any


REQUEST_CONTEXT_META_KEY = "com.becatti.bcgmcp/request-context"
PROPOSAL_META_KEY = "com.becatti.bcgmcp/proposal"
REQUEST_TIMEOUT_SECONDS = 30.0
RETIREMENT_TIMEOUT_SECONDS = 3.0
# Maximum encoded JSON-RPC response frame, INCLUDING its terminating LF.
# This is independent of the much smaller model input budget.
MAX_RESPONSE_FRAME_BYTES = 8 * 1024 * 1024
_SOURCE_READ_METHODS = frozenset({
    "home/sources/google/view", "home/sources/google/read_freebusy",
    "home/sources/google/read_summary", "home/sources/google/read_details",
    "home/sources/home_assistant/view", "home/sources/home_assistant/read_state",
})
_SOURCE_READ_ERROR_KINDS = frozenset({"invalid_request", "forbidden", "unavailable", "timeout"})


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


class McpCancelledError(asyncio.CancelledError):
    """Cancellation retaining whether this request's frame may have been sent."""

    def __init__(self, *, ambiguous: bool) -> None:
        super().__init__("MCP request cancelled.")
        self.ambiguous = ambiguous


class _StreamError(McpError):
    """The child stream cannot safely service another request."""


class SourceReadRpcError(RuntimeError):
    """Only a closed, public category; never retains a child error or response."""

    def __init__(self, kind: str) -> None:
        self.kind = kind if kind in _SOURCE_READ_ERROR_KINDS else "unavailable"
        super().__init__(f"Source read failed: {self.kind}.")


class _SourceDeadlineError(McpError):
    """Private classification for the source-only transport boundary."""


def _source_error_kind(error: dict[str, Any]) -> str:
    # JSON-RPC messages are untrusted diagnostics, including permission claims.
    if not {"code", "message"} <= error.keys() or error.keys() - {"code", "message", "data"}:
        return "unavailable"
    if type(error["code"]) is not int or not isinstance(error["message"], str):
        return "unavailable"
    if error["code"] == -32602:
        return "invalid_request"
    if error["code"] == -32601:
        return "unavailable"
    data = error.get("data")
    if error["code"] == -32000 and type(data) is dict and set(data) == {"source_read_error"}:
        kind = data["source_read_error"]
        if type(kind) is str and kind in _SOURCE_READ_ERROR_KINDS:
            return kind
    return "unavailable"


def family_child_environment(source: dict[str, str] | None = None) -> dict[str, str]:
    parent = source if source is not None else os.environ
    environment = {
        name: value
        for name, value in parent.items()
        if name in _FAMILY_CHILD_ENVIRONMENT
    }
    environment["HOME_MCP_PROFILE"] = "family"
    source_modes = {name: parent.get(name, "off") for name in (
        "HOME_MCP_GOOGLE_READS", "HOME_MCP_HA_READS",
    )}
    if any(mode not in {"off", "read-only"} for mode in source_modes.values()):
        raise ValueError("Source read modes must be off or read-only.")
    if "read-only" in source_modes.values():
        source_inputs = {name: parent.get(name) for name in (
            "HOME_MCP_SOURCE_READ_SPEC_FILE", "HOME_MCP_MOUNTED_SECRET_ROOT",
        )}
        if any(not isinstance(value, str) or not value or not Path(value).is_absolute()
               for value in source_inputs.values()):
            raise ValueError("Source reads require fixed absolute configuration paths.")
        environment.update(source_inputs)
        environment.update({name: mode for name, mode in source_modes.items() if mode == "read-only"})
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
        self._spawn_task: asyncio.Task[asyncio.subprocess.Process] | None = None
        self._retirement: asyncio.Task[None] | None = None

    async def close(self) -> None:
        await asyncio.wait_for(self._lock.acquire(), REQUEST_TIMEOUT_SECONDS)
        try:
            await self._retire_locked()
        finally:
            self._lock.release()

    async def _retire_locked(self) -> None:
        # Detach before awaiting anything. Even repeated cancellation cannot make
        # another caller consume these pipes or start a second live child.
        if self._process is not None or self._spawn_task is not None:
            process, spawn, stderr = self._process, self._spawn_task, self._stderr_task
            self._process = self._spawn_task = self._stderr_task = None
            self._retirement = asyncio.create_task(self._dispose(process, spawn, stderr))
        if self._retirement is not None:
            try:
                await asyncio.wait_for(asyncio.shield(self._retirement), RETIREMENT_TIMEOUT_SECONDS)
            except (asyncio.TimeoutError, McpError):
                # A pending/failed retirement remains a barrier for future calls.
                # Never retry the uncertain operation or start alongside it.
                pass

    @staticmethod
    async def _dispose(
        process: asyncio.subprocess.Process | None,
        spawn: asyncio.Task[asyncio.subprocess.Process] | None,
        stderr: asyncio.Task[None] | None,
    ) -> None:
        try:
            if process is None and spawn is not None:
                try:
                    process = await spawn
                except Exception:
                    return  # Spawn failed; no child exists to retire.
            if process is not None and process.returncode is None:
                try:
                    process.terminate()
                except ProcessLookupError:
                    pass
                try:
                    await asyncio.wait_for(process.wait(), 1.0)
                except asyncio.TimeoutError:
                    try:
                        process.kill()
                    except ProcessLookupError:
                        pass
                    try:
                        await asyncio.wait_for(process.wait(), 2.0)
                    except asyncio.TimeoutError as exc:
                        raise McpError("MCP child could not be reaped; transport is unavailable.") from exc
        except OSError as exc:
            raise McpError("MCP child retirement failed; transport is unavailable.") from exc
        finally:
            if process is not None and process.stdin is not None:
                process.stdin.close()
            if stderr is not None:
                stderr.cancel()
                await asyncio.gather(stderr, return_exceptions=True)

    async def _ensure_started(self) -> None:
        if self._retirement is not None:
            try:
                await asyncio.shield(self._retirement)
            except Exception as exc:
                raise McpError("MCP transport is unavailable after child retirement failure.") from exc
            self._retirement = None
        if self._process and self._process.returncode is None:
            return
        if self._process is not None:
            await self._retire_locked()
            if self._retirement is not None:
                await asyncio.shield(self._retirement)
                self._retirement = None
        # This client is family-only. Never inherit an owner profile or financial
        # configuration from the host, even if the core also promises not to read it.
        environment = family_child_environment()
        self._spawn_task = asyncio.create_task(asyncio.create_subprocess_exec(
            *self._command,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            limit=MAX_RESPONSE_FRAME_BYTES,
            env=environment,
        ))
        self._process = await asyncio.shield(self._spawn_task)
        self._spawn_task = None
        self._stderr_task = asyncio.create_task(self._drain_stderr(self._process))
        await self._exchange(
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "home-family-pwa", "version": "0.1.0"},
            },
            state={"sent": False},
        )

    async def _drain_stderr(self, process: asyncio.subprocess.Process) -> None:
        if process.stderr is None:
            return
        # Diagnostics are discarded in fixed chunks, never accumulated into an
        # arbitrarily long line or exposed to the client/logs.
        while await process.stderr.read(4096):
            pass

    async def _request(self, method: str, params: dict[str, Any] | None = None, *, _source_read: bool = False) -> Any:
        deadline = asyncio.get_running_loop().time() + REQUEST_TIMEOUT_SECONDS
        try:
            await asyncio.wait_for(self._lock.acquire(), REQUEST_TIMEOUT_SECONDS)
        except asyncio.TimeoutError as exc:
            if _source_read:
                raise _SourceDeadlineError("Source request deadline expired.") from exc
            raise McpError("MCP request timed out in queue; request was not sent.") from exc
        except asyncio.CancelledError as exc:
            raise McpCancelledError(ambiguous=False) from exc
        state = {"sent": False}
        try:
            remaining = deadline - asyncio.get_running_loop().time()
            if remaining <= 0:
                if _source_read:
                    raise _SourceDeadlineError("Source request deadline expired.")
                raise McpError("MCP request timed out in queue; request was not sent.")
            try:
                exchange = (self._start_and_exchange(method, params, state, _source_read=True)
                            if _source_read else self._start_and_exchange(method, params, state))
                return await asyncio.wait_for(exchange, remaining)
            except asyncio.TimeoutError as exc:
                await self._retire_after_failure(state)
                if _source_read:
                    raise _SourceDeadlineError("Source request deadline expired.") from exc
                raise McpError("MCP request timed out; check canonical status before any further change.", ambiguous=state["sent"]) from exc
            except asyncio.CancelledError as exc:
                await self._retire_after_failure(state)
                raise McpCancelledError(ambiguous=state["sent"]) from exc
            except _StreamError:
                await self._retire_after_failure(state)
                raise
        finally:
            self._lock.release()

    async def _retire_after_failure(self, state: dict[str, bool]) -> None:
        try:
            await self._retire_locked()
        except asyncio.CancelledError as exc:
            # A second cancellation may interrupt the cleanup wait, but not the
            # shielded retirement barrier or the possibly-sent classification.
            raise McpCancelledError(ambiguous=state['sent']) from exc

    async def _start_and_exchange(self, method: str, params: dict[str, Any] | None, state: dict[str, bool], *, _source_read: bool = False) -> Any:
        try:
            await self._ensure_started()
        except (McpError, OSError) as exc:
            # Initialization may have been sent, but the caller's frame wasn't.
            raise _StreamError("MCP startup is unavailable; request was not sent.") from exc
        if _source_read:
            return await self._exchange(method, params, state=state, _source_read=True)
        return await self._exchange(method, params, state=state)

    async def _exchange(self, method: str, params: dict[str, Any] | None, *, state: dict[str, bool], _source_read: bool = False) -> Any:
        process = self._process
        if process is None or process.stdin is None or process.stdout is None:
            raise McpError("MCP process is unavailable.")
        self._request_id += 1
        request_id = self._request_id
        message: dict[str, Any] = {"jsonrpc": "2.0", "id": request_id, "method": method}
        if params is not None:
            message["params"] = params
        payload = (json.dumps(message, separators=(",", ":")) + "\n").encode("utf-8")
        try:
            state["sent"] = True  # write() can fail after partial delivery.
            process.stdin.write(payload)
            await process.stdin.drain()
        except OSError as exc:
            raise _StreamError("MCP process disconnected while sending a request.", ambiguous=True) from exc
        try:
            line = await process.stdout.readline()
        except (ValueError, OSError) as exc:
            raise _StreamError("MCP response stream failed; outcome is unknown.", ambiguous=True) from exc
        if not line:
            raise _StreamError("MCP process disconnected; outcome is unknown.", ambiguous=True)
        if len(line) > MAX_RESPONSE_FRAME_BYTES or not line.endswith(b'\n'):
            raise _StreamError("MCP response frame exceeded its limit or was incomplete; outcome is unknown.", ambiguous=True)
        try:
            response = json.loads(line)
        except (json.JSONDecodeError, UnicodeError) as exc:
            raise _StreamError("MCP process returned invalid JSON; outcome is unknown.", ambiguous=True) from exc
        if not isinstance(response, dict) or response.get("jsonrpc") != "2.0" or type(response.get("id")) is not int or response["id"] != request_id or ("result" in response) == ("error" in response):
            raise _StreamError("MCP process returned an invalid response frame; outcome is unknown.", ambiguous=True)
        if "error" in response:
            if not isinstance(response["error"], dict):
                raise _StreamError("MCP process returned an invalid error frame; outcome is unknown.", ambiguous=True)
            if _source_read:
                raise SourceReadRpcError(_source_error_kind(response["error"]))
            # Aligned error frames do not require retiring the stream, but they
            # cannot establish that a canonical mutation had no effect.
            raise McpError("MCP request failed; check canonical status.", ambiguous=True)
        return response.get("result")

    async def ping(self) -> None:
        await self._request("ping")

    async def source_read_request(self, method: str, arguments: dict[str, Any], context_envelope: str) -> dict[str, Any]:
        """Transport only: caller supplies a canonical opaque context, not authority."""
        if (type(method) is not str or method not in _SOURCE_READ_METHODS or type(arguments) is not dict
                or any(key in arguments for key in (
                    "_meta", REQUEST_CONTEXT_META_KEY, PROPOSAL_META_KEY,
                    "context", "context_envelope", "request_context",
                ))):
            raise SourceReadRpcError("invalid_request")
        kind = "unavailable"
        cancelled = False
        ambiguous = False
        try:
            params = {**arguments, **self._metadata_params(context_envelope)}
        except McpError:
            kind = "invalid_request"
        else:
            try:
                result = await self._request(method, params, _source_read=True)
                # This RPC returns the structured object itself, never tools/call
                # content, structuredContent or an isError wrapper.
                if type(result) is dict and not {"content", "structuredContent", "isError"}.intersection(result):
                    return result
                # The new public exception retains this frame. Do not leave a
                # rejected child reply in its traceback locals either.
                del result
            except SourceReadRpcError as exc:
                kind = exc.kind
            except _SourceDeadlineError:
                kind = "timeout"
            except asyncio.CancelledError as exc:
                cancelled = True
                ambiguous = bool(getattr(exc, "ambiguous", False))
            except Exception:
                pass
        # Raise outside every handler: neither cause nor context can retain child
        # diagnostics, raw frames, private paths or exception objects.
        if cancelled:
            raise McpCancelledError(ambiguous=ambiguous)
        raise SourceReadRpcError(kind)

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
