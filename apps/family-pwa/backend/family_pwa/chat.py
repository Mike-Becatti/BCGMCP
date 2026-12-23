from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import asyncio
import json
from pathlib import Path
import sqlite3
import time
from typing import Any, Protocol

from openai import AsyncOpenAI

from .database import Database, PendingAction, canonical_json, utc_now
from .mcp import McpError
from .security import Actor, SecuredTool, SecurityGateway


SYSTEM_INSTRUCTIONS = """You are the private BCG family home assistant.
Use only the tools supplied for this user. Never claim an action succeeded until its tool result confirms success.
Financial and YNAB information is unavailable. Never ask for or infer financial data.
Home handles calendar questions separately, with per-person privacy. Calendar answers are never in task history.
Never invent events, infer availability, request calendar data, or claim Home lacks calendar access.
If a schedule request reaches task chat, ask for the intended date and refer to Home's Calendar tab.
Use plain text without Markdown markup. Keep responses concise, friendly, and clear about proposed changes.
"""


class McpPeer(Protocol):
    async def list_tools(self, context_envelope: str) -> list[dict[str, Any]]: ...
    async def call_tool(
        self,
        name: str,
        arguments: dict[str, Any],
        context_envelope: str,
        proposal_evidence: str | None = None,
    ) -> dict[str, Any]: ...


class ModelPeer(Protocol):
    async def respond(self, *, input_items: list[dict[str, Any]], tools: list[dict[str, Any]]) -> dict[str, Any]: ...


class OpenAIResponses:
    def __init__(
        self, *, api_key: str, model: str, max_output_tokens: int = 1024,
        max_input_bytes: int = 32000, timeout_seconds: int = 30,
        request_limit: int = 12, usage_path: Path | None = None,
    ) -> None:
        self._client = AsyncOpenAI(api_key=api_key, max_retries=0, timeout=timeout_seconds)
        self._model = model
        self._max_output_tokens = max_output_tokens
        self._max_input_bytes = max_input_bytes
        self._timeout_seconds = timeout_seconds
        self._request_limit = request_limit
        self._usage_path = usage_path
        self._recent: list[float] = []

    def _reserve(self) -> None:
        # One reservation per attempted model call, shared by task and calendar chat.
        # Store timestamps only. BEGIN IMMEDIATE serializes independent workers.
        error = ModelBudgetExceeded("Home reached the family's hourly Chat limit. Try later or open Calendar.")
        now = time.time()
        if self._usage_path is None:
            self._recent = [stamp for stamp in self._recent if stamp > now - 3600]
            if len(self._recent) >= self._request_limit:
                raise error
            self._recent.append(now)
            return
        db = sqlite3.connect(self._usage_path, timeout=2)
        try:
            with db:
                db.execute("BEGIN IMMEDIATE")
                db.execute("CREATE TABLE IF NOT EXISTS calls (stamp REAL NOT NULL)")
                db.execute("DELETE FROM calls WHERE stamp <= ?", (now - 3600,))
                if db.execute("SELECT count(*) FROM calls").fetchone()[0] >= self._request_limit:
                    raise error
                db.execute("INSERT INTO calls VALUES (?)", (now,))
        finally:
            db.close()

    async def respond(self, *, input_items: list[dict[str, Any]], tools: list[dict[str, Any]]) -> dict[str, Any]:
        payload = dict(
            model=self._model,
            instructions=SYSTEM_INSTRUCTIONS,
            input=input_items,
            tools=tools,
            parallel_tool_calls=False,
            store=False,
            max_output_tokens=self._max_output_tokens,
        )
        return await self._request(payload)

    async def calendar_text(self, instructions: str, data: dict, schema=None) -> str:
        # No task tools, tool results, conversation history or provider credentials.
        payload = dict(model=self._model, instructions=instructions, store=False,
                       input=canonical_json(data), max_output_tokens=self._max_output_tokens)
        if schema:
            payload["text"] = {"format": {"type": "json_schema", "name": "calendar_plan",
                                         "strict": True, "schema": schema}}
        result = await self._request(payload)
        parts = [p["text"] for m in result["output"] if m["type"] == "message"
                 for p in m["content"] if p["type"] == "output_text"]
        if len(parts) != 1 or not parts[0].strip():
            raise RuntimeError("No calendar answer.")
        return parts[0].strip()

    async def _request(self, payload):
        if len(canonical_json(payload).encode("utf-8")) > self._max_input_bytes:
            raise ValueError("This conversation exceeds the model input limit; start a shorter conversation.")
        self._reserve()
        async with asyncio.timeout(self._timeout_seconds):
            response = await self._client.responses.create(**payload)
        if response.status != "completed":
            raise RuntimeError("The model response was incomplete; no tool was executed from it.")
        return response.model_dump(mode="json", exclude_none=True)


@dataclass(frozen=True)
class ChatResult:
    conversation_id: str
    message: str
    pending_action: dict[str, Any] | None = None
    action_status: dict[str, Any] | None = None


class ActionConflict(RuntimeError):
    pass


class ModelBudgetExceeded(RuntimeError):
    pass


class ToolExecutionFailed(RuntimeError):
    pass


class ToolOutcomeAmbiguous(RuntimeError):
    pass


class ChatService:
    def __init__(
        self,
        *,
        database: Database,
        mcp: McpPeer,
        model: ModelPeer,
        security: SecurityGateway,
        confirmation_ttl_seconds: int = 600,
        max_tool_rounds: int = 8,
        tool_access: str = "canonical",
    ) -> None:
        self._database = database
        self._mcp = mcp
        self._model = model
        self._security = security
        self._confirmation_ttl_seconds = confirmation_ttl_seconds
        self._max_tool_rounds = max_tool_rounds
        self._tool_access = tool_access

    async def send(self, actor: Actor, conversation_id: str | None, message: str) -> ChatResult:
        if conversation_id is None:
            conversation_id = self._database.create_conversation(actor.subject_id, message)
        else:
            self._database.require_conversation(conversation_id, actor.subject_id)
        self._database.add_message(conversation_id, "user", message)
        history = self._database.messages(conversation_id, actor.subject_id)
        input_items = [{"role": item["role"], "content": item["content"]} for item in history]
        tools, catalog = await self._tools_for(actor)
        return await self._run_loop(actor, conversation_id, input_items, tools, catalog)

    async def confirm(self, actor: Actor, action_id: str, binding_sha256: str | None = None) -> ChatResult:
        try:
            return await self._confirm(actor, action_id, binding_sha256)
        except asyncio.CancelledError:
            try:
                # The conditional submitted-only update cannot overwrite an
                # executed result if cancellation occurs in a later model wait.
                if self._database.pending_action(action_id, actor.subject_id).status == 'submitted':
                    self._database.finish_submission(action_id, 'ambiguous', {'reason': 'confirmation_cancelled'})
            except Exception:
                pass
            raise

    async def _confirm(self, actor: Actor, action_id: str, binding_sha256: str | None = None) -> ChatResult:
        action = self._database.pending_action(action_id, actor.subject_id)
        self._validate_pending(actor, action)
        if action.continuation.get('prepared') is True:
            from .tasks import TaskActions
            if binding_sha256 is None or binding_sha256 != action.continuation['preview']['binding_sha256']:
                raise ActionConflict('Confirm the exact canonical review binding.')
            try:
                self._database.submit_action(action.id, actor.subject_id)
            except RuntimeError as exc:
                raise ActionConflict('This chat action was already submitted.') from exc
            try:
                result = await TaskActions(self._database, self._mcp, self._security).confirm(actor, action.id, binding_sha256)
            except ToolOutcomeAmbiguous:
                self._finish_local_outcome(action.id, 'ambiguous', {'reason': 'prepared_outcome_unknown'})
                raise
            except Exception:
                self._finish_local_outcome(action.id, 'failed', {'reason': 'prepared_confirmation_failed'})
                raise
            state = result['state']
            local = {'succeeded': 'executed', 'failed_before_effect': 'failed', 'cancelled': 'rejected', 'expired': 'expired'}.get(state, 'ambiguous')
            # Submitted local rows use outcome states; canonical claim is still
            # exclusively inside the MCP dispatcher.
            self._finish_local_outcome(action.id, local if local in {'executed', 'failed', 'ambiguous'} else 'failed', {'canonical_state': state})
            message = 'The confirmed change succeeded.' if state == 'succeeded' else 'The change did not complete. Check the task action status before making another change.'
            self._database.add_message(action.conversation_id, 'assistant', message)
            return ChatResult(action.conversation_id, message, action_status=result)
        if datetime.fromisoformat(action.expires_at) <= datetime.now(timezone.utc):
            await self._security.cancel_proposal(actor, action.id, "expired")
            self._database.resolve_pending(action.id, "expired")
            await self._security.audit(actor, "failure", action.id, {"tool": action.tool_name, "reason": "expired"})
            raise ValueError("This confirmation has expired.")
        _, catalog = await self._tools_for(actor)
        secured_tool = catalog.get(action.tool_name)
        if secured_tool is None or secured_tool.read_only:
            await self._security.audit(actor, "denial", action.id, {"tool": action.tool_name})
            raise PermissionError("This action is no longer authorized as a write.")
        self._security.authorize_tool(actor, secured_tool, action.arguments)
        try:
            action = self._database.submit_action(action.id, actor.subject_id)
        except RuntimeError as exc:
            raise ActionConflict(str(exc)) from exc
        try:
            confirmation = await self._security.confirm_proposal(actor, action.id)
        except Exception as exc:
            self._finish_local_outcome(
                action.id,
                "ambiguous",
                {"reason": "canonical_confirmation_unknown", "error": str(exc)},
            )
            await self._security.audit(
                actor,
                "failure",
                action.id,
                {"tool": action.tool_name, "outcome": "ambiguous"},
            )
            raise ToolOutcomeAmbiguous(
                "The canonical confirmation outcome is unknown; do not retry automatically."
            ) from exc
        if (
            confirmation.tool_name != action.tool_name
            or confirmation.action != secured_tool.action
            or confirmation.arguments_sha256 != action.arguments_sha256
            or not isinstance(confirmation.evidence, str)
            or not confirmation.evidence.strip()
        ):
            self._finish_local_outcome(
                action.id, "failed", {"reason": "proposal_binding_mismatch"}
            )
            await self._security.audit(actor, "denial", action.id, {"tool": action.tool_name})
            raise PermissionError("Canonical proposal binding does not match the displayed action.")
        try:
            await self._security.audit(
                actor,
                "approval",
                action.id,
                {
                    "tool": action.tool_name,
                    "action": secured_tool.action,
                    "arguments_sha256": action.arguments_sha256,
                },
            )
        except Exception:
            self._finish_local_outcome(action.id, "failed", {"reason": "approval_audit_failed"})
            raise
        try:
            result = await self._mcp.call_tool(
                action.tool_name,
                action.arguments,
                actor.context_envelope,
                confirmation.evidence,
            )
        except McpError as exc:
            outcome = "ambiguous" if exc.ambiguous else "failed"
            self._finish_local_outcome(action.id, outcome, {"error": str(exc)})
            await self._security.audit(
                actor, "failure", action.id, {"tool": action.tool_name, "outcome": outcome}
            )
            if exc.ambiguous:
                raise ToolOutcomeAmbiguous("The change may have run; inspect the destination before retrying.") from exc
            raise ToolExecutionFailed(str(exc)) from exc
        except Exception as exc:
            self._finish_local_outcome(action.id, "ambiguous", {"error": str(exc)})
            await self._security.audit(
                actor, "failure", action.id, {"tool": action.tool_name, "outcome": "ambiguous"}
            )
            raise ToolOutcomeAmbiguous("The change may have run; inspect the destination before retrying.") from exc
        if result.get("isError") is True:
            self._finish_local_outcome(action.id, "failed", result)
            await self._security.audit(
                actor, "failure", action.id, {"tool": action.tool_name, "outcome": "failed"}
            )
            raise ToolExecutionFailed(_tool_error_text(result))
        try:
            self._finish_local_outcome(action.id, "executed", result)
        except Exception as exc:
            await self._security.audit(
                actor, "failure", action.id, {"tool": action.tool_name, "outcome": "ambiguous"}
            )
            raise ToolOutcomeAmbiguous(
                "The tool reported success but the result could not be durably recorded; do not retry automatically."
            ) from exc
        await self._security.audit(
            actor,
            "execution",
            action.id,
            {"tool": action.tool_name, "action": secured_tool.action},
        )

        continuation = action.continuation
        input_items = continuation["input_items"]
        input_items.append(
            {
                "type": "function_call_output",
                "call_id": action.call_id,
                "output": canonical_json(result),
            }
        )
        try:
            response = await self._model.respond(input_items=input_items, tools=continuation["tools"])
            message = _response_text(response) or f"{action.tool_name} completed successfully."
        except Exception:
            message = f"{action.tool_name} completed successfully, but the assistant could not summarize the result."
        self._database.add_message(action.conversation_id, "assistant", message)
        return ChatResult(action.conversation_id, message)

    async def reject(self, actor: Actor, action_id: str) -> ChatResult:
        action = self._database.pending_action(action_id, actor.subject_id)
        if action.continuation.get('prepared') is True:
            from .tasks import TaskActions
            # Recovery is allowed only through TaskActions' cancellation
            # tombstone. Submitted/executed mutation rows never reopen here.
            if action.status not in {'pending', 'failed', 'ambiguous', 'rejected'}:
                raise ActionConflict('Check this action status before taking another action.')
            self._validate_action_integrity(actor, action)
            result = await TaskActions(self._database, self._mcp, self._security).cancel(actor, action.id)
            state = result['state']
            terminal = {'rejected': 'rejected', 'expired': 'expired', 'succeeded': 'executed', 'failed_before_effect': 'failed', 'ambiguous_after_dispatch': 'ambiguous'}
            if state not in terminal:
                # Status-only: do not resend cached private preview/arguments
                # or enable confirmation after a cancellation request.
                return ChatResult(action.conversation_id,
                    'Cancellation is not confirmed. Check action status before taking another action.',
                    {'id': action.id, 'tool_name': action.tool_name, 'expires_at': result['expires_at'],
                     'binding_sha256': action.continuation['preview']['binding_sha256'],
                     'state': state, 'local_state': result['local_state'],
                     'retry_allowed': False, 'cancellation_requested': True},
                    action_status=result)
            local = terminal[state]
            with self._database.connect() as db:
                db.execute('BEGIN IMMEDIATE')
                current = db.execute('SELECT status FROM pending_actions WHERE id=? AND principal_id=?', (action.id, actor.subject_id)).fetchone()
                if current is None or (current['status'] in {'executed', 'rejected', 'expired'} and current['status'] != local):
                    raise ToolOutcomeAmbiguous('Canonical and local action history disagree. Check status; do not repeat the change.')
                db.execute('UPDATE pending_actions SET status=?,resolved_at=?,result_json=? WHERE id=? AND principal_id=?', (local, utc_now(), canonical_json({'canonical_state': state}), action.id, actor.subject_id))
            message = {
                'rejected': 'The proposed change was canceled.',
                'expired': 'The proposed change expired.',
                'succeeded': 'The change already succeeded; it was not canceled.',
                'failed_before_effect': 'The change failed before taking effect.',
                'ambiguous_after_dispatch': 'The change outcome is uncertain. Check status; do not repeat it.',
            }[state]
            if current['status'] != local:
                self._database.add_message(action.conversation_id, 'assistant', message)
            # Canonical cancellation/status already audits the actual outcome.
            return ChatResult(action.conversation_id, message, action_status=result)
        self._validate_pending(actor, action)
        await self._security.cancel_proposal(actor, action.id, "rejected")
        self._database.resolve_pending(action.id, "rejected")
        await self._security.audit(actor, "rejection", action.id, {"tool": action.tool_name})
        message = "Okay — I did not make that change."
        self._database.add_message(action.conversation_id, "assistant", message)
        return ChatResult(action.conversation_id, message)

    async def _tools_for(self, actor: Actor) -> tuple[list[dict[str, Any]], dict[str, SecuredTool]]:
        catalog: dict[str, SecuredTool] = {}
        functions: list[dict[str, Any]] = []
        raw_tools = [
            tool
            for tool in await self._mcp.list_tools(actor.context_envelope)
            if not str(tool.get("name", "")).startswith("ynab_")
        ]
        for secured_tool in self._security.secure_catalog(actor, raw_tools):
            tool = secured_tool.tool
            name = tool.get("name")
            if self._tool_access == "todoist-view-only" and (
                secured_tool.action != "view"
                or name != "todoist_list_daily_routines"
            ):
                continue
            schema = tool.get("inputSchema")
            if (
                not isinstance(name, str)
                or not isinstance(schema, dict)
                or name.startswith("ynab_")
                or secured_tool.action
                not in {"view", "create", "update", "delete", "complete", "control", "administer"}
                or name in catalog
            ):
                continue
            catalog[name] = secured_tool
            functions.append(
                {
                    "type": "function",
                    "name": name,
                    "description": str(tool.get("description", "")),
                    "parameters": schema,
                    "strict": False,
                }
            )
        return functions, catalog

    async def _run_loop(
        self,
        actor: Actor,
        conversation_id: str,
        input_items: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        catalog: dict[str, SecuredTool],
    ) -> ChatResult:
        for _ in range(self._max_tool_rounds):
            response = await self._model.respond(input_items=input_items, tools=tools)
            output = response.get("output")
            if not isinstance(output, list):
                raise RuntimeError("Model response output is invalid.")
            calls = [item for item in output if isinstance(item, dict) and item.get("type") == "function_call"]
            if not calls:
                message = _response_text(response)
                if not message:
                    raise RuntimeError("Model response did not contain a message.")
                self._database.add_message(conversation_id, "assistant", message)
                return ChatResult(conversation_id, message)
            if len(calls) != 1:
                raise RuntimeError("Only one tool call is permitted per model round.")
            call = calls[0]
            name = call.get("name")
            call_id = call.get("call_id")
            if not isinstance(name, str) or not isinstance(call_id, str):
                raise RuntimeError("Model tool call is invalid.")
            if name.startswith("ynab_") or name not in catalog:
                await self._security.audit(actor, "denial", conversation_id, {"tool": name})
                raise PermissionError("Model requested an unauthorized tool.")
            try:
                arguments = json.loads(call.get("arguments", "{}"))
            except json.JSONDecodeError as exc:
                raise RuntimeError("Model tool arguments are invalid JSON.") from exc
            if not isinstance(arguments, dict):
                raise RuntimeError("Model tool arguments must be an object.")
            input_items.extend(output)
            secured_tool = catalog[name]
            if getattr(secured_tool.descriptor, 'requires_prepared_mutation', False) is True:
                from .tasks import TaskActions
                preview = await TaskActions(self._database, self._mcp, self._security).propose(actor, name, arguments)
                action = self._database.create_pending_action(
                    action_id=preview['proposal_id'], conversation_id=conversation_id,
                    principal_id=actor.subject_id, tool_name=name, arguments=arguments,
                    call_id=call_id, continuation={'prepared': True, 'preview': preview},
                    expires_at=preview['expires_at'],
                )
                message = preview['preview']['summary']
                self._database.add_message(conversation_id, 'assistant', message)
                return ChatResult(conversation_id, message, {
                    'id': action.id, 'tool_name': name, 'expires_at': action.expires_at,
                    'canonical_preview': preview['preview'], 'binding_sha256': preview['binding_sha256'],
                })
            try:
                self._security.authorize_tool(actor, secured_tool, arguments)
            except PermissionError:
                await self._security.audit(actor, "denial", conversation_id, {"tool": name})
                raise
            if not secured_tool.read_only:
                expires = datetime.now(timezone.utc) + timedelta(seconds=self._confirmation_ttl_seconds)
                proposal = await self._security.propose_action(
                    actor,
                    secured_tool,
                    arguments,
                    expires_at=expires.isoformat(),
                )
                action = self._database.create_pending_action(
                    action_id=proposal.id,
                    conversation_id=conversation_id,
                    principal_id=actor.subject_id,
                    tool_name=name,
                    arguments=arguments,
                    call_id=call_id,
                    continuation={"input_items": input_items, "tools": tools},
                    expires_at=proposal.expires_at,
                )
                if proposal.arguments_sha256 != action.arguments_sha256:
                    await self._security.cancel_proposal(actor, proposal.id, "rejected")
                    self._database.resolve_pending(action.id, "rejected")
                    raise RuntimeError("Canonical proposal digest does not match the local confirmation cache.")
                await self._security.audit(
                    actor,
                    "proposal",
                    action.id,
                    {
                        "tool": name,
                        "action": secured_tool.action,
                        "arguments_sha256": action.arguments_sha256,
                    },
                )
                message = f"Please confirm before I run {name}."
                self._database.add_message(conversation_id, "assistant", message)
                return ChatResult(
                    conversation_id,
                    message,
                    {
                        "id": action.id,
                        "tool_name": action.tool_name,
                        "arguments": action.arguments,
                        "expires_at": action.expires_at,
                    },
                )
            result = await self._mcp.call_tool(name, arguments, actor.context_envelope, None)
            if result.get("isError") is True:
                await self._security.audit(
                    actor, "failure", conversation_id, {"tool": name, "outcome": "failed"}
                )
                raise ToolExecutionFailed(_tool_error_text(result))
            await self._security.audit(
                actor,
                "execution",
                conversation_id,
                {"tool": name, "action": secured_tool.action},
            )
            input_items.append({"type": "function_call_output", "call_id": call_id, "output": canonical_json(result)})
        raise RuntimeError("Tool-call round limit exceeded.")

    def _finish_local_outcome(
        self, action_id: str, outcome: str, details: dict[str, Any]
    ) -> None:
        try:
            self._database.finish_submission(action_id, outcome, details)
        except Exception as exc:
            raise ToolOutcomeAmbiguous(
                "The dispatcher outcome could not be recorded locally; do not retry automatically."
            ) from exc

    @staticmethod
    def _validate_pending(actor: Actor, action: PendingAction) -> None:
        if action.status != "pending":
            raise ActionConflict(f"This action cannot be confirmed from state: {action.status}.")
        ChatService._validate_action_integrity(actor, action)

    @staticmethod
    def _validate_action_integrity(actor: Actor, action: PendingAction) -> None:
        if action.principal_id != actor.subject_id or action.tool_name.startswith("ynab_"):
            raise PermissionError("This action is no longer authorized.")
        digest = __import__("hashlib").sha256(canonical_json(action.arguments).encode("utf-8")).hexdigest()
        if digest != action.arguments_sha256:
            raise RuntimeError("Pending action integrity check failed.")


def _response_text(response: dict[str, Any]) -> str:
    direct = response.get("output_text")
    if isinstance(direct, str) and direct.strip():
        return direct.strip()
    parts: list[str] = []
    output = response.get("output")
    if isinstance(output, list):
        for item in output:
            if not isinstance(item, dict) or item.get("type") != "message":
                continue
            content = item.get("content")
            if not isinstance(content, list):
                continue
            for block in content:
                if isinstance(block, dict) and block.get("type") == "output_text" and isinstance(block.get("text"), str):
                    parts.append(block["text"])
    return "\n".join(parts).strip()


def _tool_error_text(result: dict[str, Any]) -> str:
    content = result.get("content")
    if isinstance(content, list):
        for item in content:
            if isinstance(item, dict) and item.get("type") == "text" and isinstance(item.get("text"), str):
                return item["text"]
    return "The tool reported that the operation failed."
