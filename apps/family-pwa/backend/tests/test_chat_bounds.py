import asyncio
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
import yaml

from family_pwa.chat import ChatService, ModelBudgetExceeded, OpenAIResponses
from family_pwa.main import create_app
from family_pwa.mcp import family_child_environment
from test_api import build_client
from test_chat import FakeMcp, RequestedToolModel, actor, make_security
from family_pwa.database import Database


@pytest.mark.asyncio
async def test_model_budget_and_payload_controls_are_applied_before_network(monkeypatch):
    calls = []
    created = []

    async def respond(**kwargs):
        calls.append(kwargs)
        return SimpleNamespace(status="completed", model_dump=lambda **_: {"output": []})

    def client(**kwargs):
        created.append(kwargs)
        return SimpleNamespace(responses=SimpleNamespace(create=respond))

    monkeypatch.setattr("family_pwa.chat.AsyncOpenAI", client)
    model = OpenAIResponses(api_key="synthetic", model="synthetic-model", request_limit=1, max_input_bytes=4000, max_output_tokens=512)
    with pytest.raises(ValueError, match="input limit"):
        await model.respond(input_items=[{"role": "user", "content": "x" * 4001}], tools=[])
    assert calls == []
    await model.respond(input_items=[{"role": "user", "content": "hello"}], tools=[])
    with pytest.raises(ModelBudgetExceeded):
        await model.respond(input_items=[], tools=[])
    assert len(calls) == 1
    assert calls[0]["max_output_tokens"] == 512
    assert calls[0]["parallel_tool_calls"] is False
    assert calls[0]["store"] is False
    assert created == [{"api_key": "synthetic", "max_retries": 0, "timeout": 30}]


@pytest.mark.asyncio
async def test_timeout_and_incomplete_response_never_return_a_tool_call(monkeypatch):
    async def slow(**_):
        await asyncio.sleep(1)
    monkeypatch.setattr("family_pwa.chat.AsyncOpenAI", lambda **_: SimpleNamespace(responses=SimpleNamespace(create=slow)))
    model = OpenAIResponses(api_key="synthetic", model="synthetic", timeout_seconds=0.001, request_limit=1)
    with pytest.raises(TimeoutError):
        await model.respond(input_items=[], tools=[])
    with pytest.raises(ModelBudgetExceeded):
        await model.respond(input_items=[], tools=[])
    async def incomplete(**_):
        return SimpleNamespace(status="incomplete")
    monkeypatch.setattr("family_pwa.chat.AsyncOpenAI", lambda **_: SimpleNamespace(responses=SimpleNamespace(create=incomplete)))
    with pytest.raises(RuntimeError, match="incomplete"):
        await OpenAIResponses(api_key="synthetic", model="synthetic").respond(input_items=[], tools=[])


@pytest.mark.asyncio
async def test_overlapping_http_chat_is_rejected_and_slot_is_released(tmp_path):
    fixture = build_client(tmp_path)
    security = fixture.app.state.security
    security.active = True
    entered, release = asyncio.Event(), asyncio.Event()

    class BlockingModel:
        async def respond(self, **_):
            entered.set()
            await release.wait()
            return {"output_text": "hello", "output": []}

    app = create_app(fixture.app.state.settings, database=fixture.app.state.database, security=security, mcp=fixture.app.state.mcp, model=BlockingModel())
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://testserver", cookies={"home_mcp_session": security.token}, headers={"X-Home-PWA-CSRF": "1"}) as client:
        first = asyncio.create_task(client.post("/api/chat", json={"message": "hello"}))
        await asyncio.wait_for(entered.wait(), timeout=3)
        assert (await client.post("/api/chat", json={"message": "overlap"})).status_code == 429
        release.set()
        assert (await first).status_code == 200
        assert (await client.post("/api/chat", json={"message": "next"})).status_code == 200


@pytest.mark.asyncio
async def test_readonly_rollout_blocks_forged_write_even_if_canonical_policy_allows(tmp_path):
    security = make_security(tmp_path, [{"name": "todoist_create_daily_routine", "action": "create"}, {"name": "todoist_list_daily_routines", "action": "view"}])
    mcp = FakeMcp()
    service = ChatService(database=Database(tmp_path / "app.sqlite3"), mcp=mcp, model=RequestedToolModel("todoist_create_daily_routine"), security=security, tool_access="todoist-view-only")
    functions, catalog = await service._tools_for(actor())
    assert list(catalog) == ["todoist_list_daily_routines"]
    assert [f["name"] for f in functions] == ["todoist_list_daily_routines"]
    with pytest.raises(PermissionError):
        await service.send(actor(), None, "create a task")
    assert mcp.calls == []


@pytest.mark.asyncio
async def test_repeated_tool_requests_stop_at_configured_round_limit(tmp_path):
    security = make_security(tmp_path, [{"name": "todoist_list_daily_routines", "action": "view"}])
    mcp = FakeMcp()
    service = ChatService(database=Database(tmp_path / "app.sqlite3"), mcp=mcp, model=RequestedToolModel("todoist_list_daily_routines"), security=security, max_tool_rounds=3, tool_access="todoist-view-only")
    with pytest.raises(RuntimeError, match="round limit"):
        await service.send(actor(), None, "list tasks")
    assert len(mcp.calls) == 3


def test_readonly_overlay_has_hard_limits_and_no_other_integrations():
    path = Path(__file__).resolve().parents[2] / "deploy/compose.chat-readonly.yaml"
    config = yaml.safe_load(path.read_text())
    assert set(config["services"]) == {"app"}
    app = config["services"]["app"]
    env = app["environment"]
    assert env["HOME_PWA_MODE"] == "chat"
    assert env["HOME_MCP_TODOIST_ACCESS"] == "read-only"
    assert env["HOME_PWA_TOOL_ACCESS"] == "todoist-view-only"
    assert env["HOME_PWA_MAX_TOOL_ROUNDS"] == "3"
    assert env["HOME_PWA_MODEL_REQUEST_LIMIT"] == "12"
    assert env["HOME_PWA_MODEL_MAX_OUTPUT_TOKENS"] == "1024"
    assert env["HOME_PWA_CHAT_CONCURRENCY"] == "1"
    assert "ports" not in app
    assert not any(any(term in name for term in ("TRELLO", "YNAB", "AGENTMAIL")) for name in env)


def test_readonly_token_file_is_loaded_only_for_child_and_must_be_readonly(tmp_path):
    path = tmp_path / "token"
    path.write_text("synthetic-token")
    source = {"HOME_MCP_TODOIST_TOKEN_FILE": str(path), "OPENAI_API_KEY": "never-to-child"}
    with pytest.raises(ValueError, match="read-only"):
        family_child_environment(source)
    path.chmod(0o400)
    child = family_child_environment(source)
    assert child["HOME_MCP_TODOIST_TOKEN"] == "synthetic-token"
    assert "HOME_MCP_TODOIST_TOKEN_FILE" not in child
    assert "OPENAI_API_KEY" not in child
    assert source == {"HOME_MCP_TODOIST_TOKEN_FILE": str(path), "OPENAI_API_KEY": "never-to-child"}


def test_settings_reject_unbounded_values(tmp_path):
    settings = build_client(tmp_path).app.state.settings
    for values in ({"model_request_limit": 0}, {"model_max_output_tokens": 100000}, {"model_max_input_bytes": 0}, {"model_timeout_seconds": 0}, {"chat_concurrency": 0}, {"tool_access": "all-writes"}):
        with pytest.raises(ValueError):
            replace(settings, **values).validate()
