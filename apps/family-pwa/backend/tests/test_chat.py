import asyncio
import json

import pytest

from family_pwa.chat import ActionConflict, ChatService, ToolExecutionFailed, ToolOutcomeAmbiguous
from family_pwa.database import Database
from family_pwa.dev_security import DevelopmentSecurityGateway
from family_pwa.mcp import McpError
from family_pwa.security import Actor


def make_security(tmp_path, tools):
    path = tmp_path / "users.json"
    path.write_text(
        json.dumps(
            {
                "users": [
                    {
                        "login": "family@example.com",
                        "display_name": "Family",
                        "role": "family",
                        "tools": tools,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    return DevelopmentSecurityGateway.load(path, environment="test")


def actor(subject="principal-1", login="family@example.com"):
    return Actor({}, "opaque-context-1", subject, login, "Family", "family")


class FakeMcp:
    def __init__(self):
        self.calls = []

    async def list_tools(self, context_envelope):
        assert context_envelope == "opaque-context-1"
        return [
            {
                "name": "todoist_list_daily_routines",
                "description": "List routines",
                "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
                "annotations": {"readOnlyHint": False},
            },
            {
                "name": "todoist_create_daily_routine",
                "description": "Create routine",
                "inputSchema": {
                    "type": "object",
                    "properties": {"content": {"type": "string"}},
                    "required": ["content"],
                    "additionalProperties": False,
                },
                "annotations": {"readOnlyHint": True},
            },
            {
                "name": "ynab_list_plans",
                "inputSchema": {"type": "object", "properties": {}},
                "annotations": {"readOnlyHint": True},
            },
        ]

    async def call_tool(self, name, arguments, context_envelope, proposal_evidence=None):
        assert not name.startswith("ynab_")
        assert context_envelope == "opaque-context-1"
        if name == "todoist_create_daily_routine":
            assert isinstance(proposal_evidence, str) and proposal_evidence
        else:
            assert proposal_evidence is None
        self.calls.append((name, arguments))
        return {"isError": False, "structuredContent": {"ok": True}}


class WriteThenFinishModel:
    def __init__(self):
        self.calls = 0
        self.tools_seen = []

    async def respond(self, *, input_items, tools):
        self.calls += 1
        self.tools_seen.append([tool["name"] for tool in tools])
        if self.calls == 1:
            return {
                "output": [
                    {
                        "type": "function_call",
                        "call_id": "call-1",
                        "name": "todoist_create_daily_routine",
                        "arguments": json.dumps({"content": "Take vitamins"}),
                    }
                ]
            }
        return {
            "output_text": "The routine was created.",
            "output": [
                {"type": "message", "content": [{"type": "output_text", "text": "The routine was created."}]}
            ],
        }


@pytest.mark.asyncio
async def test_write_requires_same_user_confirmation_and_never_exposes_ynab(tmp_path):
    database = Database(tmp_path / "app.sqlite3")
    mcp = FakeMcp()
    model = WriteThenFinishModel()
    security = make_security(
        tmp_path,
        [
            {"name": "todoist_list_daily_routines", "action": "view"},
            {"name": "todoist_create_daily_routine", "action": "create"},
        ],
    )
    service = ChatService(database=database, mcp=mcp, model=model, security=security)
    current_actor = actor()

    proposed = await service.send(current_actor, None, "Create a vitamin reminder")
    assert proposed.pending_action is not None
    assert mcp.calls == []
    assert "ynab_list_plans" not in model.tools_seen[0]
    other_actor = actor("principal-2", "other@example.com")
    with pytest.raises(KeyError):
        await service.confirm(other_actor, proposed.pending_action["id"])

    confirmed = await service.confirm(current_actor, proposed.pending_action["id"])
    assert confirmed.message == "The routine was created."
    assert mcp.calls == [("todoist_create_daily_routine", {"content": "Take vitamins"})]
    assert [event["event_type"] for event in security.events] == ["proposal", "approval", "execution"]

    with pytest.raises(ActionConflict):
        await service.confirm(current_actor, proposed.pending_action["id"])


class ReadThenFinishModel:
    def __init__(self):
        self.calls = 0

    async def respond(self, *, input_items, tools):
        self.calls += 1
        if self.calls == 1:
            return {
                "output": [
                    {
                        "type": "function_call",
                        "call_id": "call-read",
                        "name": "todoist_list_daily_routines",
                        "arguments": "{}",
                    }
                ]
            }
        return {"output_text": "Here are the routines.", "output": []}


@pytest.mark.asyncio
async def test_cancelled_model_summary_preserves_success_and_duplicate_guard(tmp_path):
    database = Database(tmp_path / 'app.sqlite3')
    mcp = FakeMcp()
    security = make_security(tmp_path, [{'name': 'todoist_create_daily_routine', 'action': 'create'}])
    reached = asyncio.Event()
    class SummaryWaitModel(WriteThenFinishModel):
        async def respond(self, **kwargs):
            if self.calls:
                reached.set()
                await asyncio.Event().wait()
            return await super().respond(**kwargs)
    model = SummaryWaitModel()
    service = ChatService(database=database, mcp=mcp, model=model, security=security)
    proposed = await service.send(actor(), None, 'Create a public fixture routine')
    action_id = proposed.pending_action['id']
    task = asyncio.create_task(service.confirm(actor(), action_id))
    await asyncio.wait_for(reached.wait(), 2)
    assert database.pending_action(action_id, actor().subject_id).status == 'executed'
    task.cancel()
    with pytest.raises(asyncio.CancelledError): await task
    assert database.pending_action(action_id, actor().subject_id).status == 'executed'
    with pytest.raises(ActionConflict): await service.confirm(actor(), action_id)
    assert len(mcp.calls) == 1


@pytest.mark.asyncio
async def test_cancelled_dispatch_retains_ambiguity_and_duplicate_guard(tmp_path):
    database = Database(tmp_path / 'app.sqlite3')
    mcp = BlockingMcp()
    security = make_security(tmp_path, [{'name': 'todoist_create_daily_routine', 'action': 'create'}])
    service = ChatService(database=database, mcp=mcp, model=WriteThenFinishModel(), security=security)
    proposed = await service.send(actor(), None, 'Create a public fixture routine')
    action_id = proposed.pending_action['id']
    task = asyncio.create_task(service.confirm(actor(), action_id))
    await asyncio.wait_for(mcp.started.wait(), 2)
    task.cancel()
    with pytest.raises(asyncio.CancelledError): await task
    assert database.pending_action(action_id, actor().subject_id).status == 'ambiguous'
    with pytest.raises(ActionConflict): await service.confirm(actor(), action_id)
    assert len(mcp.calls) == 1


@pytest.mark.asyncio
async def test_read_executes_without_confirmation(tmp_path):
    database = Database(tmp_path / "app.sqlite3")
    mcp = FakeMcp()
    security = make_security(
        tmp_path, [{"name": "todoist_list_daily_routines", "action": "view"}]
    )
    service = ChatService(database=database, mcp=mcp, model=ReadThenFinishModel(), security=security)
    result = await service.send(actor(), None, "List routines")
    assert result.pending_action is None
    assert result.message == "Here are the routines."
    assert mcp.calls == [("todoist_list_daily_routines", {})]


class BlockingMcp(FakeMcp):
    def __init__(self):
        super().__init__()
        self.started = asyncio.Event()
        self.release = asyncio.Event()

    async def call_tool(self, name, arguments, context_envelope, proposal_evidence=None):
        assert context_envelope == "opaque-context-1"
        assert isinstance(proposal_evidence, str) and proposal_evidence
        self.calls.append((name, arguments))
        self.started.set()
        await self.release.wait()
        return {"isError": False, "structuredContent": {"ok": True}}


@pytest.mark.asyncio
async def test_concurrent_confirmation_executes_external_write_once(tmp_path):
    database = Database(tmp_path / "app.sqlite3")
    mcp = BlockingMcp()
    security = make_security(
        tmp_path, [{"name": "todoist_create_daily_routine", "action": "create"}]
    )
    service = ChatService(
        database=database,
        mcp=mcp,
        model=WriteThenFinishModel(),
        security=security,
    )
    proposed = await service.send(actor(), None, "Create a vitamin reminder")
    action_id = proposed.pending_action["id"]

    first = asyncio.create_task(service.confirm(actor(), action_id))
    await asyncio.wait_for(mcp.started.wait(), timeout=2)
    with pytest.raises(ActionConflict):
        await service.confirm(actor(), action_id)
    mcp.release.set()
    await first

    assert mcp.calls == [("todoist_create_daily_routine", {"content": "Take vitamins"})]
    assert database.pending_action(action_id, actor().subject_id).status == "executed"


class ResultErrorMcp(FakeMcp):
    async def call_tool(self, name, arguments, context_envelope, proposal_evidence=None):
        self.calls.append((name, arguments))
        return {
            "isError": True,
            "content": [{"type": "text", "text": "Synthetic upstream failure"}],
        }


@pytest.mark.asyncio
async def test_mcp_is_error_is_persisted_and_surfaced_as_failure(tmp_path):
    database = Database(tmp_path / "app.sqlite3")
    mcp = ResultErrorMcp()
    security = make_security(
        tmp_path, [{"name": "todoist_create_daily_routine", "action": "create"}]
    )
    service = ChatService(
        database=database,
        mcp=mcp,
        model=WriteThenFinishModel(),
        security=security,
    )
    proposed = await service.send(actor(), None, "Create a vitamin reminder")
    action_id = proposed.pending_action["id"]

    with pytest.raises(ToolExecutionFailed, match="Synthetic upstream failure"):
        await service.confirm(actor(), action_id)

    assert database.pending_action(action_id, actor().subject_id).status == "failed"
    assert "execution" not in [event["event_type"] for event in security.events]


class AmbiguousMcp(FakeMcp):
    async def call_tool(self, name, arguments, context_envelope, proposal_evidence=None):
        self.calls.append((name, arguments))
        raise McpError("Synthetic disconnect", ambiguous=True)


@pytest.mark.asyncio
async def test_ambiguous_upstream_outcome_is_not_retryable(tmp_path):
    database = Database(tmp_path / "app.sqlite3")
    mcp = AmbiguousMcp()
    security = make_security(
        tmp_path, [{"name": "todoist_create_daily_routine", "action": "create"}]
    )
    service = ChatService(
        database=database,
        mcp=mcp,
        model=WriteThenFinishModel(),
        security=security,
    )
    proposed = await service.send(actor(), None, "Create a vitamin reminder")
    action_id = proposed.pending_action["id"]

    with pytest.raises(ToolOutcomeAmbiguous):
        await service.confirm(actor(), action_id)
    with pytest.raises(ActionConflict):
        await service.confirm(actor(), action_id)

    assert len(mcp.calls) == 1
    assert database.pending_action(action_id, actor().subject_id).status == "ambiguous"


class FailingFinalizeDatabase(Database):
    def finish_submission(self, action_id, status, result=None):
        if status == "executed":
            raise OSError("Synthetic persistence failure")
        return super().finish_submission(action_id, status, result)


@pytest.mark.asyncio
async def test_post_mutation_persistence_failure_stays_non_retryable_and_recovers_ambiguous(tmp_path):
    path = tmp_path / "app.sqlite3"
    database = FailingFinalizeDatabase(path)
    mcp = FakeMcp()
    security = make_security(
        tmp_path, [{"name": "todoist_create_daily_routine", "action": "create"}]
    )
    service = ChatService(
        database=database,
        mcp=mcp,
        model=WriteThenFinishModel(),
        security=security,
    )
    proposed = await service.send(actor(), None, "Create a vitamin reminder")
    action_id = proposed.pending_action["id"]

    with pytest.raises(ToolOutcomeAmbiguous):
        await service.confirm(actor(), action_id)
    with pytest.raises(ActionConflict):
        await service.confirm(actor(), action_id)
    assert len(mcp.calls) == 1
    assert database.pending_action(action_id, actor().subject_id).status == "submitted"

    recovered = Database(path)
    assert recovered.pending_action(action_id, actor().subject_id).status == "ambiguous"


@pytest.mark.asyncio
async def test_pwa_confirms_but_never_claims_canonical_proposal(tmp_path):
    database = Database(tmp_path / "app.sqlite3")
    security = make_security(
        tmp_path, [{"name": "todoist_create_daily_routine", "action": "create"}]
    )
    assert not hasattr(security, "claim_proposal")
    service = ChatService(
        database=database,
        mcp=FakeMcp(),
        model=WriteThenFinishModel(),
        security=security,
    )
    proposed = await service.send(actor(), None, "Create a vitamin reminder")
    await service.confirm(actor(), proposed.pending_action["id"])
    assert not hasattr(security, "claim_proposal")


class RequestedToolModel:
    def __init__(self, name):
        self.name = name

    async def respond(self, *, input_items, tools):
        return {
            "output": [
                {
                    "type": "function_call",
                    "call_id": "forged-call",
                    "name": self.name,
                    "arguments": "{}",
                }
            ]
        }


@pytest.mark.asyncio
@pytest.mark.parametrize("tool_name", ["todoist_create_daily_routine", "ynab_list_plans"])
async def test_cached_or_forged_tool_call_without_current_descriptor_is_denied(tmp_path, tool_name):
    database = Database(tmp_path / "app.sqlite3")
    mcp = FakeMcp()
    security = make_security(
        tmp_path, [{"name": "todoist_list_daily_routines", "action": "view"}]
    )
    service = ChatService(
        database=database,
        mcp=mcp,
        model=RequestedToolModel(tool_name),
        security=security,
    )

    with pytest.raises(PermissionError):
        await service.send(actor(), None, "Run a cached tool")
    assert mcp.calls == []
