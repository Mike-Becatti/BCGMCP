import asyncio
import copy
from datetime import datetime, timedelta, timezone
import hashlib
import os
from pathlib import Path
import stat
import sqlite3
from types import SimpleNamespace
from uuid import uuid4

import pytest

from family_pwa.chat import ActionConflict, ChatService, ToolOutcomeAmbiguous
from family_pwa.database import Database, canonical_json
from family_pwa.mcp import McpError, REQUEST_CONTEXT_META_KEY, StdioMcpClient, family_child_environment
from family_pwa.tasks import TaskActions, validate_preview
from family_pwa.security import SecuredTool
from test_chat import RequestedToolModel, actor


class PreparedPeer:
    """Synthetic canonical boundary. Claim/executing are never PWA operations."""
    def __init__(self):
        self.requests, self.calls = [], []
        self.previews, self.states = {}, {}
        self.is_error = False
        self.final_state = 'succeeded'
        self.block = None
        self.broken_status = False
        self.bad_confirmation = False

    async def task_request(self, method, arguments, context_envelope):
        assert context_envelope == 'opaque-context-1'
        self.requests.append((method, copy.deepcopy(arguments)))
        if method == 'home/proposals/create':
            intent = arguments['arguments']
            proposal_id = str(uuid4())
            preview = {'proposal_id': proposal_id, 'tool_name': arguments['tool_name'], 'action': 'update', 'operation': 'synthetic.task.update', 'state': 'proposed', 'expires_at': (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat(), 'binding_sha256': 'a' * 64, 'arguments_sha256': hashlib.sha256(canonical_json(intent).encode()).hexdigest(), 'preview': {'schema_version': 1, 'summary': 'Update a synthetic task', 'changes': {'Target': 'Public fixture task', 'Title': intent.get('content', 'Public new title')}}}
            self.previews[proposal_id] = preview
            self.states[proposal_id] = 'proposed'
            return copy.deepcopy(preview)
        raise AssertionError('Unexpected synthetic method')

    async def preview_prepared(self, actor, proposal_id):
        return copy.deepcopy(self.previews[proposal_id])

    async def confirm_prepared(self, actor, proposal_id, binding):
        preview = self.previews[proposal_id]
        assert binding == preview['binding_sha256']
        self.states[proposal_id] = 'confirmed'
        if self.block: await self.block.wait()
        return SimpleNamespace(id=proposal_id, tool_name=preview['tool_name'], action=preview['action'], arguments_sha256=preview['arguments_sha256'], binding_sha256='wrong' if self.bad_confirmation else binding, evidence=proposal_id)

    async def call_tool(self, tool_name, arguments, context_envelope, proposal_evidence):
        assert context_envelope == 'opaque-context-1'
        self.calls.append((tool_name, copy.deepcopy(arguments), proposal_evidence))
        self.states[proposal_evidence] = self.final_state
        return {'isError': self.is_error, 'structuredContent': {'provider_private': 'must never reach UI'}}

    async def status_prepared(self, actor, proposal_id):
        if self.broken_status: raise McpError('Synthetic lost status')
        return {'proposal_id': proposal_id, 'state': self.states[proposal_id], 'updated_at': '2026-12-12T00:00:00Z', 'expires_at': self.previews[proposal_id]['expires_at'], 'retry_allowed': False}

    async def cancel_prepared(self, actor, proposal_id):
        self.states[proposal_id] = 'rejected'


def setup(tmp_path):
    database = Database(tmp_path / 'pwa.sqlite3')
    peer = PreparedPeer()
    return database, peer, TaskActions(database, peer, peer)


async def setup_prepared_chat(tmp_path):
    database, peer, tasks = setup(tmp_path)
    tool = {'name': 'todoist_update_daily_routine', 'inputSchema': {'type': 'object', 'properties': {}, 'additionalProperties': False}}
    async def list_tools(envelope): return [tool]
    peer.list_tools = list_tools
    peer.secure_catalog = lambda _actor, _tools: [SecuredTool(tool, 'update', SimpleNamespace(requires_prepared_mutation=True))]
    class OneCallModel(RequestedToolModel):
        calls = 0
        async def respond(self, **kwargs):
            self.calls += 1
            assert self.calls == 1, 'Cancellation/status must not call the model'
            return await super().respond(**kwargs)
    model = OneCallModel(tool['name'])
    service = ChatService(database=database, mcp=peer, model=model, security=peer)
    proposed = await service.send(actor(), None, 'Change the public fixture task')
    return database, peer, tasks, service, proposed, model


@pytest.mark.asyncio
async def test_original_intent_forwarded_exactly_and_private_result_never_returned(tmp_path):
    database, peer, service = setup(tmp_path)
    intent = {'task_id': 'opaque-task', 'content': 'Public proposed title'}
    preview = await service.propose(actor(), 'todoist_update_daily_routine', intent)
    assert peer.calls == []
    result = await service.confirm(actor(), preview['proposal_id'], preview['binding_sha256'])
    assert peer.calls == [('todoist_update_daily_routine', intent, preview['proposal_id'])]
    assert result['state'] == 'succeeded' and result['retry_allowed'] is False
    assert result['cancellation_requested'] is False
    assert 'provider_private' not in str(result)
    with pytest.raises(ActionConflict): await service.confirm(actor(), preview['proposal_id'], preview['binding_sha256'])
    assert len(peer.calls) == 1


@pytest.mark.asyncio
async def test_concurrent_confirm_claims_only_local_ui_once(tmp_path):
    database, peer, service = setup(tmp_path)
    preview = await service.propose(actor(), 'todoist_update_daily_routine', {'task_id': 'opaque-task'})
    peer.block = asyncio.Event()
    first = asyncio.create_task(service.confirm(actor(), preview['proposal_id'], preview['binding_sha256']))
    await asyncio.sleep(0)
    with pytest.raises(ActionConflict): await service.confirm(actor(), preview['proposal_id'], preview['binding_sha256'])
    peer.block.set()
    await first
    assert len(peer.calls) == 1
    assert not any('claim' in method for method, _ in peer.requests)


@pytest.mark.asyncio
async def test_foreign_user_and_changed_review_cannot_confirm_or_inspect(tmp_path):
    database, peer, service = setup(tmp_path)
    preview = await service.propose(actor(), 'todoist_update_daily_routine', {'task_id': 'opaque-task'})
    for method in (service.preview, service.status, service.cancel):
        with pytest.raises(KeyError): await method(actor(subject='different'), preview['proposal_id'])
    with pytest.raises(KeyError): await service.confirm(actor(subject='different'), preview['proposal_id'], preview['binding_sha256'])
    with pytest.raises(ActionConflict): await service.confirm(actor(), preview['proposal_id'], 'b' * 64)
    assert peer.calls == []


@pytest.mark.asyncio
@pytest.mark.parametrize('outcome', ['failed_before_effect', 'ambiguous_after_dispatch'])
async def test_upstream_iserror_never_reports_success(tmp_path, outcome):
    database, peer, service = setup(tmp_path)
    peer.is_error, peer.final_state = True, outcome
    preview = await service.propose(actor(), 'todoist_update_daily_routine', {'task_id': 'opaque-task'})
    result = await service.confirm(actor(), preview['proposal_id'], preview['binding_sha256'])
    assert result['state'] == result['local_state'] == outcome
    with pytest.raises(ActionConflict): await service.confirm(actor(), preview['proposal_id'], preview['binding_sha256'])
    assert len(peer.calls) == 1


@pytest.mark.asyncio
async def test_success_iserror_contradiction_is_ambiguous(tmp_path):
    database, peer, service = setup(tmp_path)
    peer.is_error = True
    preview = await service.propose(actor(), 'todoist_update_daily_routine', {})
    with pytest.raises(ToolOutcomeAmbiguous): await service.confirm(actor(), preview['proposal_id'], preview['binding_sha256'])
    assert service._owned(actor(), preview['proposal_id'])['local_state'] == 'ambiguous_after_dispatch'


@pytest.mark.asyncio
async def test_post_dispatch_status_failure_restart_cannot_duplicate(tmp_path):
    database, peer, service = setup(tmp_path)
    peer.broken_status = True
    preview = await service.propose(actor(), 'todoist_update_daily_routine', {})
    with pytest.raises(ToolOutcomeAmbiguous): await service.confirm(actor(), preview['proposal_id'], preview['binding_sha256'])
    restarted = TaskActions(Database(database.path), peer, peer)
    with pytest.raises(ActionConflict): await restarted.confirm(actor(), preview['proposal_id'], preview['binding_sha256'])
    peer.broken_status = False
    assert (await restarted.status(actor(), preview['proposal_id']))['state'] == 'succeeded'
    assert len(peer.calls) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize('phase', ['confirmation', 'after_write'])
async def test_cancelled_confirmation_blocks_duplicate_and_status_recovers_truth(tmp_path, phase):
    database, peer, service = setup(tmp_path)
    preview = await service.propose(actor(), 'todoist_update_daily_routine', {})
    reached, release = asyncio.Event(), asyncio.Event()
    original = peer.confirm_prepared if phase == 'confirmation' else peer.status_prepared
    async def blocked(*args):
        result = await original(*args)
        reached.set()
        await release.wait()
        return result
    if phase == 'confirmation': peer.confirm_prepared = blocked
    else: peer.status_prepared = blocked
    task = asyncio.create_task(service.confirm(actor(), preview['proposal_id'], preview['binding_sha256']))
    await asyncio.wait_for(reached.wait(), 2)
    task.cancel()
    with pytest.raises(asyncio.CancelledError): await task
    assert service._owned(actor(), preview['proposal_id'])['local_state'] == 'ambiguous_after_dispatch'
    with pytest.raises(ActionConflict): await service.confirm(actor(), preview['proposal_id'], preview['binding_sha256'])
    if phase == 'after_write':
        peer.status_prepared = original
        assert (await service.status(actor(), preview['proposal_id']))['local_state'] == 'succeeded'
        assert len(peer.calls) == 1
    else:
        assert peer.states[preview['proposal_id']] == 'confirmed'
        assert peer.calls == []


@pytest.mark.asyncio
async def test_post_effect_local_database_failure_reconciles_without_reexecution(tmp_path, monkeypatch):
    database, peer, service = setup(tmp_path)
    preview = await service.propose(actor(), 'todoist_update_daily_routine', {})
    def disk_failure(*args): raise OSError('synthetic post-effect local write failure')
    monkeypatch.setattr(service, '_finish', disk_failure)
    with pytest.raises(ToolOutcomeAmbiguous): await service.confirm(actor(), preview['proposal_id'], preview['binding_sha256'])
    restarted = TaskActions(Database(database.path), peer, peer)
    assert restarted._owned(actor(), preview['proposal_id'])['local_state'] == 'ambiguous_after_dispatch'
    with pytest.raises(ActionConflict): await restarted.confirm(actor(), preview['proposal_id'], preview['binding_sha256'])
    assert (await restarted.status(actor(), preview['proposal_id']))['state'] == 'succeeded'
    assert len(peer.calls) == 1


@pytest.mark.asyncio
async def test_tampered_local_intent_and_bad_canonical_binding_deny(tmp_path):
    database, peer, service = setup(tmp_path)
    preview = await service.propose(actor(), 'todoist_update_daily_routine', {})
    with database.connect() as db: db.execute("UPDATE task_action_ui SET intent_json='{} '")
    with pytest.raises(ActionConflict): await service.confirm(actor(), preview['proposal_id'], preview['binding_sha256'])
    second = await service.propose(actor(), 'todoist_update_daily_routine', {})
    peer.bad_confirmation = True
    with pytest.raises(ValueError): await service.confirm(actor(), second['proposal_id'], second['binding_sha256'])
    assert peer.calls == []


@pytest.mark.asyncio
async def test_cancel_never_dispatches_and_cannot_later_confirm(tmp_path):
    database, peer, service = setup(tmp_path)
    preview = await service.propose(actor(), 'todoist_update_daily_routine', {})
    assert (await service.cancel(actor(), preview['proposal_id']))['state'] == 'rejected'
    with pytest.raises(ActionConflict): await service.confirm(actor(), preview['proposal_id'], preview['binding_sha256'])
    assert peer.calls == []
    assert (await service.recent(actor()))['items'][0]['state'] == 'rejected'
    assert (await service.recent(actor(subject='different')))['items'] == []


@pytest.mark.asyncio
@pytest.mark.parametrize('committed', [False, True])
async def test_cancel_response_loss_recovers_canonical_truth_without_reopening_dispatch(tmp_path, committed):
    database, peer, service = setup(tmp_path)
    preview = await service.propose(actor(), 'todoist_update_daily_routine', {})
    attempts = []
    async def failed_cancel(_actor, proposal_id):
        attempts.append(proposal_id)
        if committed: peer.states[proposal_id] = 'rejected'
        raise OSError('Synthetic cancellation response lost')
    peer.cancel_prepared = failed_cancel
    result = await service.cancel(actor(), preview['proposal_id'])
    assert result['state'] == ('rejected' if committed else 'proposed')
    assert result['local_state'] == ('cancelled' if committed else 'cancellation_pending')
    assert result['cancellation_requested'] is True and result['retry_allowed'] is False
    assert len(attempts) == 1 and peer.calls == []
    with pytest.raises(ActionConflict): await service.confirm(actor(), preview['proposal_id'], preview['binding_sha256'])
    restarted = TaskActions(Database(database.path), peer, peer)
    assert (await restarted.status(actor(), preview['proposal_id']))['state'] == result['state']
    if committed:
        assert (await restarted.cancel(actor(), preview['proposal_id']))['state'] == 'rejected'
        assert len(attempts) == 1
    else:
        async def recovered_cancel(_actor, proposal_id):
            attempts.append(proposal_id)
            peer.states[proposal_id] = 'rejected'
        peer.cancel_prepared = recovered_cancel
        assert (await restarted.cancel(actor(), preview['proposal_id']))['state'] == 'rejected'
        assert len(attempts) == 2
    assert peer.calls == []


@pytest.mark.asyncio
@pytest.mark.parametrize('committed', [False, True])
async def test_cancel_unreadable_outcome_retains_tombstone_across_restart(tmp_path, committed):
    database, peer, service = setup(tmp_path)
    preview = await service.propose(actor(), 'todoist_update_daily_routine', {})
    attempts = []
    async def lose_status(_actor, proposal_id):
        attempts.append(proposal_id)
        if committed: peer.states[proposal_id] = 'rejected'
        peer.broken_status = True
        raise OSError('Synthetic lost cancel and status')
    peer.cancel_prepared = lose_status
    with pytest.raises(ActionConflict, match='Cancellation is not confirmed'):
        await service.cancel(actor(), preview['proposal_id'])
    restarted = TaskActions(Database(database.path), peer, peer)
    with pytest.raises(ActionConflict): await restarted.confirm(actor(), preview['proposal_id'], preview['binding_sha256'])
    peer.broken_status = False
    status = await restarted.status(actor(), preview['proposal_id'])
    assert status['state'] == ('rejected' if committed else 'proposed')
    assert status['local_state'] == ('cancelled' if committed else 'cancellation_pending')
    assert status['cancellation_requested'] is True
    assert len(attempts) == 1 and peer.calls == []


@pytest.mark.asyncio
async def test_cancel_unavailable_initial_status_does_not_dispatch_or_reopen(tmp_path):
    database, peer, service = setup(tmp_path)
    preview = await service.propose(actor(), 'todoist_update_daily_routine', {})
    peer.broken_status = True
    with pytest.raises(ActionConflict): await service.cancel(actor(), preview['proposal_id'])
    peer.broken_status = False
    restarted = TaskActions(Database(database.path), peer, peer)
    status = await restarted.status(actor(), preview['proposal_id'])
    assert status['state'] == 'proposed' and status['local_state'] == 'cancellation_pending'
    with pytest.raises(ActionConflict): await restarted.confirm(actor(), preview['proposal_id'], preview['binding_sha256'])
    assert peer.calls == []


@pytest.mark.asyncio
@pytest.mark.parametrize('committed', [False, True])
async def test_cancel_task_interruption_never_reopens_confirmation(tmp_path, committed):
    database, peer, service = setup(tmp_path)
    preview = await service.propose(actor(), 'todoist_update_daily_routine', {})
    reached = asyncio.Event()
    async def interrupted(_actor, proposal_id):
        if committed: peer.states[proposal_id] = 'rejected'
        reached.set()
        await asyncio.Event().wait()
    peer.cancel_prepared = interrupted
    task = asyncio.create_task(service.cancel(actor(), preview['proposal_id']))
    await asyncio.wait_for(reached.wait(), 2)
    task.cancel()
    with pytest.raises(asyncio.CancelledError): await task
    restarted = TaskActions(Database(database.path), peer, peer)
    with pytest.raises(ActionConflict): await restarted.confirm(actor(), preview['proposal_id'], preview['binding_sha256'])
    status = await restarted.status(actor(), preview['proposal_id'])
    assert status['state'] == ('rejected' if committed else 'proposed')
    assert status['cancellation_requested'] is True and peer.calls == []


@pytest.mark.asyncio
@pytest.mark.parametrize('winner', ['confirm', 'cancel'])
async def test_confirm_cancel_race_has_one_local_winner(tmp_path, winner):
    database, peer, service = setup(tmp_path)
    preview = await service.propose(actor(), 'todoist_update_daily_routine', {})
    if winner == 'confirm':
        peer.block = asyncio.Event()
        first = asyncio.create_task(service.confirm(actor(), preview['proposal_id'], preview['binding_sha256']))
        await asyncio.sleep(0)
        with pytest.raises(ActionConflict): await service.cancel(actor(), preview['proposal_id'])
        peer.block.set()
        assert (await first)['state'] == 'succeeded' and len(peer.calls) == 1
    else:
        reached, release = asyncio.Event(), asyncio.Event()
        async def blocked_cancel(_actor, proposal_id):
            reached.set()
            await release.wait()
            peer.states[proposal_id] = 'rejected'
        peer.cancel_prepared = blocked_cancel
        first = asyncio.create_task(service.cancel(actor(), preview['proposal_id']))
        await asyncio.wait_for(reached.wait(), 2)
        with pytest.raises(ActionConflict): await service.confirm(actor(), preview['proposal_id'], preview['binding_sha256'])
        release.set()
        assert (await first)['state'] == 'rejected' and peer.calls == []


@pytest.mark.asyncio
async def test_concurrent_cancel_commit_once_and_returns_truth_to_both_callers(tmp_path):
    database, peer, service = setup(tmp_path)
    preview = await service.propose(actor(), 'todoist_update_daily_routine', {})
    reached, release, lock = asyncio.Event(), asyncio.Event(), asyncio.Lock()
    attempts, commits = [], []
    async def canonical_cancel(_actor, proposal_id):
        attempts.append(proposal_id)
        if len(attempts) == 2: reached.set()
        await release.wait()
        async with lock:
            if peer.states[proposal_id] != 'proposed': raise ValueError('proposal.not_cancellable')
            peer.states[proposal_id] = 'rejected'
            commits.append(proposal_id)
    peer.cancel_prepared = canonical_cancel
    tasks = [asyncio.create_task(service.cancel(actor(), preview['proposal_id'])) for _ in range(2)]
    await asyncio.wait_for(reached.wait(), 2)
    release.set()
    results = await asyncio.gather(*tasks)
    assert all(result['state'] == 'rejected' and result['retry_allowed'] is False for result in results)
    assert len(attempts) == 2 and len(commits) == 1 and peer.calls == []


@pytest.mark.asyncio
@pytest.mark.parametrize('state', ['submitted', 'ambiguous_after_dispatch', 'succeeded', 'failed_before_effect', 'expired'])
async def test_cancel_never_reopens_submitted_ambiguous_or_terminal_row(tmp_path, state):
    database, peer, service = setup(tmp_path)
    preview = await service.propose(actor(), 'todoist_update_daily_routine', {})
    with database.connect() as db: db.execute('UPDATE task_action_ui SET local_state=?', (state,))
    with pytest.raises(ActionConflict): await service.cancel(actor(), preview['proposal_id'])
    assert service._owned(actor(), preview['proposal_id'])['local_state'] == state
    assert peer.states[preview['proposal_id']] == 'proposed' and peer.calls == []


@pytest.mark.asyncio
async def test_cancel_preserves_canonical_denial_and_reports_request_not_success(tmp_path):
    database, peer, service = setup(tmp_path)
    preview = await service.propose(actor(), 'todoist_update_daily_routine', {})
    async def denied(*args): raise PermissionError('Synthetic canonical denial')
    peer.cancel_prepared = denied
    with pytest.raises(PermissionError): await service.cancel(actor(), preview['proposal_id'])
    status = await service.status(actor(), preview['proposal_id'])
    assert status['state'] == 'proposed' and status['local_state'] == 'cancellation_pending'
    assert status['cancellation_requested'] is True and peer.calls == []


@pytest.mark.asyncio
@pytest.mark.parametrize('committed', [False, True])
async def test_prepared_chat_cancel_uses_canonical_truth_and_never_reconfirms(tmp_path, committed):
    database, peer, tasks, service, proposed, model = await setup_prepared_chat(tmp_path)
    action = proposed.pending_action
    attempts = []
    async def failed_cancel(_actor, proposal_id):
        attempts.append(proposal_id)
        if committed: peer.states[proposal_id] = 'rejected'
        raise OSError('Synthetic cancellation response lost')
    peer.cancel_prepared = failed_cancel
    result = await service.reject(actor(), action['id'])
    assert result.action_status['state'] == ('rejected' if committed else 'proposed')
    if committed:
        assert result.pending_action is None
        assert database.pending_action(action['id'], actor().subject_id).status == 'rejected'
    else:
        assert result.pending_action['cancellation_requested'] is True
        assert result.pending_action['local_state'] == 'cancellation_pending'
        assert result.pending_action['binding_sha256'] == action['binding_sha256']
        assert 'canonical_preview' not in result.pending_action and 'arguments' not in result.pending_action
        assert database.pending_action(action['id'], actor().subject_id).status == 'pending'
        assert 'not confirmed' in result.message
        with pytest.raises(ActionConflict): await service.confirm(actor(), action['id'], action['binding_sha256'])
        async def recover(_actor, proposal_id):
            attempts.append(proposal_id)
            peer.states[proposal_id] = 'rejected'
        peer.cancel_prepared = recover
        result = await service.reject(actor(), action['id'])
        assert result.pending_action is None and result.action_status['state'] == 'rejected'
    prior_messages = database.messages(proposed.conversation_id, actor().subject_id)
    assert (await service.reject(actor(), action['id'])).action_status['state'] == 'rejected'
    assert database.messages(proposed.conversation_id, actor().subject_id) == prior_messages
    assert len(attempts) == (1 if committed else 2) and peer.calls == [] and model.calls == 1


@pytest.mark.asyncio
@pytest.mark.parametrize('state,local', [('succeeded','executed'),('failed_before_effect','failed'),('ambiguous_after_dispatch','ambiguous'),('expired','expired')])
async def test_prepared_chat_cancel_surfaces_other_canonical_terminal_truth(tmp_path, state, local):
    database, peer, tasks, service, proposed, model = await setup_prepared_chat(tmp_path)
    action = proposed.pending_action
    peer.states[action['id']] = state
    result = await service.reject(actor(), action['id'])
    assert result.action_status['state'] == state and result.pending_action is None
    assert database.pending_action(action['id'], actor().subject_id).status == local
    assert result.message != 'The proposed change was canceled.'
    assert peer.calls == [] and model.calls == 1


@pytest.mark.asyncio
async def test_prepared_chat_cancel_race_with_stale_confirmation_recovers_rejected_truth(tmp_path):
    database, peer, tasks, service, proposed, model = await setup_prepared_chat(tmp_path)
    action = proposed.pending_action
    reached, release = asyncio.Event(), asyncio.Event()
    async def blocked(_actor, proposal_id):
        reached.set()
        await release.wait()
        peer.states[proposal_id] = 'rejected'
    peer.cancel_prepared = blocked
    cancel = asyncio.create_task(service.reject(actor(), action['id']))
    await asyncio.wait_for(reached.wait(), 2)
    with pytest.raises(ActionConflict): await service.confirm(actor(), action['id'], action['binding_sha256'])
    release.set()
    result = await cancel
    assert result.action_status['state'] == 'rejected'
    assert database.pending_action(action['id'], actor().subject_id).status == 'rejected'
    assert peer.calls == [] and model.calls == 1


@pytest.mark.asyncio
async def test_prepared_chat_cancel_unknown_status_does_not_announce_rejection(tmp_path):
    database, peer, tasks, service, proposed, model = await setup_prepared_chat(tmp_path)
    action = proposed.pending_action
    async def lost(_actor, proposal_id):
        peer.states[proposal_id] = 'rejected'
        peer.broken_status = True
        raise OSError('Synthetic response lost')
    peer.cancel_prepared = lost
    with pytest.raises(ActionConflict, match='Cancellation is not confirmed'):
        await service.reject(actor(), action['id'])
    assert database.pending_action(action['id'], actor().subject_id).status == 'pending'
    assert not any(message['content'] == 'The proposed change was canceled.' for message in database.messages(proposed.conversation_id, actor().subject_id))
    peer.broken_status = False
    assert (await tasks.status(actor(), action['id']))['state'] == 'rejected'
    assert (await service.reject(actor(), action['id'])).action_status['state'] == 'rejected'
    assert peer.calls == [] and model.calls == 1


@pytest.mark.asyncio
async def test_prepared_chat_cancel_commit_survives_local_history_failure(tmp_path):
    database, peer, tasks, service, proposed, model = await setup_prepared_chat(tmp_path)
    action = proposed.pending_action
    attempts = []
    async def canonical_cancel(_actor, proposal_id):
        attempts.append(proposal_id)
        peer.states[proposal_id] = 'rejected'
    peer.cancel_prepared = canonical_cancel
    with database.connect() as db:
        db.execute("CREATE TRIGGER fail_chat_cancel BEFORE UPDATE OF status ON pending_actions WHEN NEW.status='rejected' BEGIN SELECT RAISE(FAIL,'synthetic chat history failure'); END")
    with pytest.raises(sqlite3.Error): await service.reject(actor(), action['id'])
    assert (await tasks.status(actor(), action['id']))['state'] == 'rejected'
    assert database.pending_action(action['id'], actor().subject_id).status == 'pending'
    with database.connect() as db: db.execute('DROP TRIGGER fail_chat_cancel')
    result = await service.reject(actor(), action['id'])
    assert result.action_status['state'] == 'rejected' and result.pending_action is None
    assert len(attempts) == 1 and peer.calls == [] and model.calls == 1


@pytest.mark.asyncio
async def test_rpc_context_is_opaque_metadata_and_caller_cannot_override():
    client = StdioMcpClient(('unused',))
    requests = []
    async def request(method, params): requests.append((method, params)); return {'schema_version': 1, 'items': []}
    client._request = request
    await client.task_request('home/tasks/list', {'connector': 'todoist'}, 'opaque-context')
    assert requests == [('home/tasks/list', {'connector': 'todoist', '_meta': {REQUEST_CONTEXT_META_KEY: 'opaque-context'}})]
    with pytest.raises(McpError): await client.task_request('tools/call', {}, 'opaque-context')
    with pytest.raises(McpError): await client.task_request('home/tasks/list', {'_meta': {}}, 'opaque-context')
    with pytest.raises(McpError): await client.task_request('home/tasks/list', {}, {})


def test_legacy_preview_shape_denied_and_schema2_history_migrates(tmp_path):
    database = Database(tmp_path / 'pwa.sqlite3')
    conversation = database.create_conversation('synthetic-principal', 'Preserve fixture')
    database.add_message(conversation, 'user', 'Public retained message')
    with database.connect() as db:
        db.execute('DROP TABLE task_action_ui')
        db.execute('PRAGMA user_version=2')
    migrated = Database(database.path)
    assert migrated.messages(conversation, 'synthetic-principal')[0]['content'] == 'Public retained message'
    with migrated.connect() as db: assert db.execute('PRAGMA user_version').fetchone()[0] == 3
    peer = PreparedPeer()
    preview = asyncio.run(peer.task_request('home/proposals/create', {'tool_name': 'synthetic', 'arguments': {}}, 'opaque-context-1'))
    preview['preview'] = {'version': 1, 'summary': 'stale', 'changes': []}
    with pytest.raises(ValueError): validate_preview(preview)


@pytest.mark.asyncio
@pytest.mark.parametrize('cancel_status', [False, True])
async def test_chat_flagged_mutation_uses_prepared_review_and_explicit_binding(tmp_path, cancel_status):
    database, peer, tasks = setup(tmp_path)
    tool = {'name': 'todoist_update_daily_routine', 'inputSchema': {'type': 'object', 'properties': {}, 'additionalProperties': False}}
    async def list_tools(envelope): return [tool]
    peer.list_tools = list_tools
    peer.secure_catalog = lambda _actor, _tools: [SecuredTool(tool, 'update', SimpleNamespace(requires_prepared_mutation=True))]
    def static_forbidden(*args, **kwargs): raise AssertionError('Prepared tools must never use the static authority path')
    peer.authorize_tool = peer.propose_action = static_forbidden
    class OneCallModel(RequestedToolModel):
        calls = 0
        async def respond(self, **kwargs):
            self.calls += 1
            assert self.calls == 1, 'Prepared confirmation must not continue a model turn'
            return await super().respond(**kwargs)
    model = OneCallModel(tool['name'])
    service = ChatService(database=database, mcp=peer, model=model, security=peer)
    proposed = await service.send(actor(), None, 'Change the synthetic task')
    assert proposed.pending_action['canonical_preview']['changes']['Target'] == 'Public fixture task'
    with pytest.raises(ActionConflict): await service.confirm(actor(), proposed.pending_action['id'])
    assert peer.calls == []
    if cancel_status:
        reached = asyncio.Event()
        original = peer.status_prepared
        async def blocked_status(*args):
            status = await original(*args)
            reached.set()
            await asyncio.Event().wait()
            return status
        peer.status_prepared = blocked_status
        task = asyncio.create_task(service.confirm(actor(), proposed.pending_action['id'], proposed.pending_action['binding_sha256']))
        await asyncio.wait_for(reached.wait(), 2)
        task.cancel()
        with pytest.raises(asyncio.CancelledError): await task
        assert database.pending_action(proposed.pending_action['id'], actor().subject_id).status == 'ambiguous'
        with pytest.raises(ActionConflict): await service.confirm(actor(), proposed.pending_action['id'], proposed.pending_action['binding_sha256'])
        peer.status_prepared = original
        assert (await tasks.status(actor(), proposed.pending_action['id']))['local_state'] == 'succeeded'
    else:
        result = await service.confirm(actor(), proposed.pending_action['id'], proposed.pending_action['binding_sha256'])
        assert result.message == 'The confirmed change succeeded.'
        assert result.action_status['state'] == 'succeeded'
        assert result.action_status['cancellation_requested'] is False
        assert database.pending_action(proposed.pending_action['id'], actor().subject_id).status == 'executed'
    assert len(peer.calls) == 1
    assert model.calls == 1


def test_trello_file_credentials_stay_server_side_and_mail_inputs_are_absent(tmp_path):
    key = tmp_path / 'trello-key'
    token = tmp_path / 'trello-token'
    key.write_text('public-synthetic-trello-key')
    token.write_text('public-synthetic-trello-token')
    for path in (key, token): path.chmod(stat.S_IREAD)
    try:
        result = family_child_environment({'HOME_MCP_TRELLO_API_KEY_FILE': str(key), 'HOME_MCP_TRELLO_TOKEN_FILE': str(token), 'HOME_MCP_AGENTMAIL_API_KEY_FILE': '/unmounted/mail.key', 'HOME_MCP_SECURITY_EMAIL_PROVIDER': 'forbidden:factory', 'YNAB_PAT': 'forbidden'})
        assert result == {'HOME_MCP_PROFILE': 'family', 'HOME_MCP_TRELLO_API_KEY': 'public-synthetic-trello-key', 'HOME_MCP_TRELLO_TOKEN': 'public-synthetic-trello-token'}
        token.chmod(stat.S_IWRITE)
        with pytest.raises(ValueError, match='read-only'): family_child_environment({'HOME_MCP_TRELLO_TOKEN_FILE': str(token)})
    finally:
        key.chmod(stat.S_IWRITE)
        token.chmod(stat.S_IWRITE)


def test_tasks_overlay_keeps_commands_and_secret_mounts_role_specific():
    import yaml
    path = Path(__file__).resolve().parents[2] / 'deploy/compose.tasks.yaml'
    compose = yaml.safe_load(path.read_text())
    app = compose['services']['app']
    assert app['environment']['HOME_PWA_TOOL_ACCESS'] == 'canonical'
    assert 'HOME_MCP_TRELLO_BOARD_ID:?' in app['environment']['HOME_MCP_TRELLO_BOARD_SHORT_LINK']
    assert app['secrets'] == ['trello_api_key', 'trello_api_token']
    assert compose['services']['ingress-proxy']['command'] == ['python', '-m', 'family_pwa.ingress_proxy']
    for role in ('email-worker', 'delivery-reconciler'):
        assert set(compose['services'][role]) == {'image'}
    assert all('ports' not in service for service in compose['services'].values())
