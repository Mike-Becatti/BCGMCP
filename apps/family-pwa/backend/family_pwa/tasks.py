"""Direct task UI adapter. Canonical proposals/dispatch remain the authority."""
from __future__ import annotations

import hashlib
import asyncio
import json
import re
from typing import Any

from starlette.exceptions import HTTPException

from .chat import ActionConflict, ToolOutcomeAmbiguous
from .database import Database, canonical_json, utc_now
from .security import Actor, SecurityGateway


def _json(value: Any) -> dict[str, Any]:
    if hasattr(value, 'to_json'):
        value = value.to_json()
    if not isinstance(value, dict):
        raise ValueError('Canonical task response is unavailable.')
    return value


def validate_preview(value: dict[str, Any]) -> dict[str, Any]:
    required = {'proposal_id', 'tool_name', 'action', 'operation', 'state', 'expires_at', 'binding_sha256', 'arguments_sha256', 'preview'}
    if set(value) != required or any(not isinstance(value[key], str) or not value[key] for key in required - {'preview'}):
        raise ValueError('Canonical proposal preview is invalid.')
    if any(re.fullmatch(r'[a-f0-9]{64}', value[key]) is None for key in ('binding_sha256', 'arguments_sha256')):
        raise ValueError('Canonical proposal binding is invalid.')
    view = value['preview']
    if not isinstance(view, dict) or set(view) != {'schema_version', 'summary', 'changes'} or view['schema_version'] != 1 or not isinstance(view['summary'], str) or not view['summary'].strip() or not isinstance(view['changes'], dict):
        raise ValueError('Canonical human review is invalid.')
    if value['tool_name'].startswith('ynab_') or value['action'] == 'view':
        raise PermissionError('This is not an available task change.')
    return value


class TaskActions:
    def __init__(self, database: Database, mcp: Any, security: SecurityGateway) -> None:
        self.database, self.mcp, self.security = database, mcp, security

    async def list(
        self, actor: Actor, connector: str, cursor: str | None = None,
        *, calendar_timezone: str | None = None,
    ) -> dict[str, Any]:
        if connector not in {'todoist', 'trello'}:
            raise ValueError('Unknown task collection.')
        params = {'connector': connector, **({'cursor': cursor} if cursor else {})}
        if connector == 'todoist' and calendar_timezone is not None:
            params['calendar_timezone'] = calendar_timezone
        result = await self.mcp.task_request('home/tasks/list', params, actor.context_envelope)
        if result.get('schema_version') != 1 or not isinstance(result.get('items'), list):
            raise ValueError('Task collection is unavailable.')
        return result

    async def options(self, actor: Actor, tool_name: str, target_id: str | None = None) -> dict[str, Any]:
        if tool_name.startswith('ynab_'):
            raise PermissionError('Task operation unavailable.')
        params = {'tool_name': tool_name, **({'target_id': target_id} if target_id else {})}
        result = await self.mcp.task_request('home/tasks/options', params, actor.context_envelope)
        if result.get('schema_version') != 1 or not isinstance(result.get('operations'), list):
            raise ValueError('Task options are unavailable.')
        return result

    async def propose(self, actor: Actor, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if tool_name.startswith('ynab_'):
            raise PermissionError('Task operation unavailable.')
        intent = canonical_json(arguments)
        preview = validate_preview(await self.mcp.task_request('home/proposals/create', {'tool_name': tool_name, 'arguments': json.loads(intent)}, actor.context_envelope))
        if preview['tool_name'] != tool_name or preview['arguments_sha256'] != hashlib.sha256(intent.encode()).hexdigest():
            raise ValueError('Canonical intent binding differs from the requested change.')
        with self.database.connect() as db:
            db.execute('INSERT INTO task_action_ui VALUES(?,?,?,?,?,?,?,?)', (preview['proposal_id'], actor.subject_id, tool_name, intent, canonical_json(preview), 'pending', utc_now(), utc_now()))
        return preview

    def _owned(self, actor: Actor, proposal_id: str) -> dict[str, Any]:
        with self.database.connect() as db:
            row = db.execute('SELECT * FROM task_action_ui WHERE proposal_id=? AND principal_id=?', (proposal_id, actor.subject_id)).fetchone()
        if row is None:
            raise KeyError('Task action not found.')
        return dict(row)

    async def preview(self, actor: Actor, proposal_id: str) -> dict[str, Any]:
        self._owned(actor, proposal_id)
        return validate_preview(_json(await self.security.preview_prepared(actor, proposal_id)))

    async def recent(self, actor: Actor) -> dict[str, Any]:
        with self.database.connect() as db:
            rows = db.execute('SELECT proposal_id,tool_name FROM task_action_ui WHERE principal_id=? ORDER BY created_at DESC LIMIT 10', (actor.subject_id,)).fetchall()
        items = []
        for row in rows:
            try:
                current = await self.status(actor, row['proposal_id'])
            except (PermissionError, ValueError, KeyError):
                continue
            # Only canonical status plus opaque local routing identifiers; never
            # return a cached task title/preview after authority may have changed.
            items.append({**current, 'tool_name': row['tool_name']})
        return {'items': items}

    def _finish(self, actor: Actor, proposal_id: str, state: str) -> None:
        with self.database.connect() as db:
            db.execute('UPDATE task_action_ui SET local_state=?,updated_at=? WHERE proposal_id=? AND principal_id=?', (state, utc_now(), proposal_id, actor.subject_id))

    async def status(self, actor: Actor, proposal_id: str) -> dict[str, Any]:
        self._owned(actor, proposal_id)
        status = _json(await self.security.status_prepared(actor, proposal_id))
        states = {'proposed', 'confirmed', 'claimed', 'executing', 'succeeded', 'failed_before_effect', 'ambiguous_after_dispatch', 'rejected', 'expired'}
        if status.get('proposal_id') != proposal_id or status.get('retry_allowed') is not False or status.get('state') not in states:
            raise ValueError('Canonical task status is invalid.')
        if status.get('state') in {'succeeded', 'failed_before_effect', 'ambiguous_after_dispatch', 'rejected', 'expired'}:
            self._finish(actor, proposal_id, 'cancelled' if status['state'] == 'rejected' else status['state'])
        # Re-read after the await: a concurrent cancel may have placed its
        # durable tombstone. That tombstone blocks dispatch, but is not proof
        # that canonical cancellation committed.
        local = self._owned(actor, proposal_id)['local_state']
        cancellation_requested = local == 'cancelled'
        if cancellation_requested and status['state'] in {'proposed', 'confirmed', 'claimed', 'executing'}:
            local = 'cancellation_pending'  # Derived wire state, no DB migration.
        return {**status, 'local_state': local, 'cancellation_requested': cancellation_requested}

    async def confirm(self, actor: Actor, proposal_id: str, binding_sha256: str) -> dict[str, Any]:
        try:
            return await self._confirm(actor, proposal_id, binding_sha256)
        except asyncio.CancelledError:
            # Confirmation/dispatch may already have happened. This is only a
            # local duplicate guard; status later reconciles canonical truth.
            try:
                with self.database.connect() as db:
                    db.execute("UPDATE task_action_ui SET local_state='ambiguous_after_dispatch',updated_at=? WHERE proposal_id=? AND principal_id=? AND local_state='submitted'", (utc_now(), proposal_id, actor.subject_id))
            except Exception:
                pass  # Durable submitted state still blocks duplicate dispatch.
            raise

    async def _confirm(self, actor: Actor, proposal_id: str, binding_sha256: str) -> dict[str, Any]:
        local = self._owned(actor, proposal_id)
        saved = validate_preview(json.loads(local['preview_json']))
        if hashlib.sha256(local['intent_json'].encode()).hexdigest() != saved['arguments_sha256']:
            raise ActionConflict('The saved intent does not match the displayed review.')
        if binding_sha256 != saved['binding_sha256']:
            raise ActionConflict('The confirmation does not match the displayed review.')
        # This is a UI duplicate guard only. The dispatcher claims the canonical
        # proposal after independently resolving/authorizing its fresh plan.
        with self.database.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            changed = db.execute("UPDATE task_action_ui SET local_state='submitted',updated_at=? WHERE proposal_id=? AND principal_id=? AND local_state='pending'", (utc_now(), proposal_id, actor.subject_id)).rowcount
            if changed != 1:
                raise ActionConflict('This change was already submitted. Check its status; do not retry.')
        try:
            confirmation = await self.security.confirm_prepared(actor, proposal_id, binding_sha256)
            if any(getattr(confirmation, key, None) != expected for key, expected in {'id': proposal_id, 'tool_name': local['tool_name'], 'action': saved['action'], 'arguments_sha256': saved['arguments_sha256'], 'binding_sha256': binding_sha256}.items()) or not isinstance(getattr(confirmation, 'evidence', None), str) or not confirmation.evidence:
                raise ValueError('Canonical confirmation binding is invalid.')
        except Exception:
            self._finish(actor, proposal_id, 'failed_before_effect')
            raise
        try:
            result = await self.mcp.call_tool(local['tool_name'], json.loads(local['intent_json']), actor.context_envelope, confirmation.evidence)
            status = _json(await self.security.status_prepared(actor, proposal_id))
            state = status.get('state')
            if status.get('proposal_id') != proposal_id or status.get('retry_allowed') is not False or state not in {'succeeded', 'failed_before_effect', 'ambiguous_after_dispatch', 'rejected', 'expired'} or (result.get('isError') is True and state == 'succeeded'):
                raise ToolOutcomeAmbiguous('The task outcome is unresolved. Check status; do not repeat the change.')
            local_state = 'cancelled' if state == 'rejected' else state
            self._finish(actor, proposal_id, local_state)
            # No arbitrary MCP/provider body or opaque confirmation evidence is
            # ever returned to a browser. Canonical status is the receipt.
            return {**status, 'retry_allowed': False, 'local_state': local_state, 'cancellation_requested': False}
        except Exception as exc:
            try:
                self._finish(actor, proposal_id, 'ambiguous_after_dispatch')
            except Exception:
                pass
            raise ToolOutcomeAmbiguous('The task outcome could not be recorded. Check status; do not repeat the change.') from exc

    async def cancel(self, actor: Actor, proposal_id: str) -> dict[str, Any]:
        self._owned(actor, proposal_id)
        with self.database.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            # Repeated cancellation can recover its own tombstone, but can
            # never reopen a submitted/ambiguous/terminal action for dispatch.
            changed = db.execute("UPDATE task_action_ui SET local_state='cancelled',updated_at=? WHERE proposal_id=? AND principal_id=? AND local_state IN ('pending','cancelled')", (utc_now(), proposal_id, actor.subject_id)).rowcount
            if changed != 1:
                raise ActionConflict('A submitted change cannot be cancelled from this screen.')
        current = await self._cancellation_status(actor, proposal_id)
        if current['state'] not in {'proposed', 'confirmed'}:
            return current
        try:
            # Exactly one canonical cancellation attempt per explicit request.
            # Cancellation never calls a connector or the MCP execution path.
            await self.security.cancel_prepared(actor, proposal_id)
        except Exception as exc:
            current = await self._cancellation_status(actor, proposal_id)
            if current['state'] in {'proposed', 'confirmed'} and isinstance(exc, (PermissionError, ValueError, KeyError, HTTPException)):
                raise  # Preserve canonical denial/validation, never weaken it.
            return current
        return await self._cancellation_status(actor, proposal_id)

    async def _cancellation_status(self, actor: Actor, proposal_id: str) -> dict[str, Any]:
        try:
            return await self.status(actor, proposal_id)
        except (PermissionError, ValueError, KeyError, HTTPException):
            raise
        except Exception as exc:
            raise ActionConflict('Cancellation is not confirmed. Check action status; do not confirm or repeat the change.') from exc
