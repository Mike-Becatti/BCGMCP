from __future__ import annotations

import asyncio
import base64
import json
import os
import sqlite3
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import stat
from types import SimpleNamespace
import sys
import threading
from unittest.mock import patch
from uuid import uuid4

from fastapi import HTTPException
from fastapi.testclient import TestClient
import pytest

from family_pwa.config import Settings
from family_pwa.chat import ChatService
from family_pwa.database import Database
from family_pwa.main import create_app
from family_pwa.mcp import McpError, StdioMcpClient
from family_pwa.security import load_security_gateway
from home_mcp_server.runtime import load_family_runtime
from home_mcp_server.security.email_worker import create_email_delivery_worker
from home_mcp_server.security.ingress import create_ingress_proxy_signer


MCP_FACTORY = "home_mcp_server.security.factories:create_mcp_security_runtime"
PWA_FACTORY = "home_mcp_server.security.factories:create_pwa_security_gateway"
PROJECT_ID = "project123456"
ALLOWED_LOGIN = "allowed@example.com"
DENIED_LOGIN = "denied@example.com"
ALLOWED_TAILSCALE_LOGIN = "allowed@tailnet.example"
DENIED_TAILSCALE_LOGIN = "denied@tailnet.example"
ALLOWED_TAILSCALE_SUBJECT = "user:allowed-synthetic"
DENIED_TAILSCALE_SUBJECT = "user:denied-synthetic"
REPOSITORY_ROOT = Path(__file__).resolve().parents[4]
WRAPPER = Path(__file__).with_name("synthetic_family_mcp.py")
EMAIL_PROVIDER = "synthetic_email_provider:create_provider"


class _SyntheticTodoistHandler(BaseHTTPRequestHandler):
    requests: list[tuple[str, str]] = []
    drift = False

    @classmethod
    def tasks(cls):
        return [
            {'id': identifier, 'project_id': PROJECT_ID, 'content': title, 'labels': labels,
             'parent_id': None, 'is_completed': False, 'description': '',
             'due': {'date': '2026-12-12', 'is_recurring': True, 'string': 'every day'}}
            for identifier, title, labels in (
                ('task123456', 'Synthetic changed target' if cls.drift else 'Synthetic read-only routine', ['Person Alpha']),
                ('task223456', 'Synthetic foreign routine', ['Person Beta']),
                ('task323456', 'Synthetic non-app routine', ['Person Gamma']),
                ('task423456', 'Synthetic mixed routine', ['Person Alpha', 'Person Gamma']),
                ('task523456', 'Synthetic unknown routine', ['Unknown Person']),
            )
        ]

    def do_GET(self):
        type(self).requests.append(("GET", self.path))
        path = self.path.split("?", 1)[0]
        if path == f"/api/v1/projects/{PROJECT_ID}":
            self._json({"id": PROJECT_ID, "name": "BCG Daily Routines"})
        elif path == "/api/v1/tasks":
            self._json({'results': self.tasks(), 'next_cursor': None})
        elif path.startswith('/api/v1/tasks/'):
            task = next((item for item in self.tasks() if item['id'] == path.rsplit('/', 1)[1]), None)
            self._json(task) if task else self.send_error(404)
        elif path.startswith('/api/v1/labels/'):
            label_id = path.rsplit('/', 1)[1]
            label = {'labelAlpha123': 'Person Alpha', 'labelBeta123': 'Person Beta', 'labelGamma123': 'Person Gamma'}.get(label_id)
            self._json({'id': label_id, 'name': label}) if label else self.send_error(404)
        else:
            self.send_error(404)

    def do_POST(self):
        type(self).requests.append(("POST", self.path))
        self.send_error(500, "Synthetic test forbids writes")

    def _json(self, value):
        body = json.dumps(value).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class _ApiMcp:
    async def ping(self):
        return None

    async def close(self):
        return None


class _ApiModel:
    async def respond(self, *, input_items, tools):
        del input_items, tools
        return {"output_text": "unused", "output": []}


def _descriptor(name, action, operation, resource_type):
    return {
        "descriptor_id": f"home-mcp.{name}",
        "descriptor_version": 1,
        "tool_name": name,
        "action": action,
        "operation": operation,
        "resource_type": resource_type,
        "resource_id": PROJECT_ID,
        "connector_audience": "todoist",
        "risk_class": "standard",
        "requires_prepared_mutation": action != 'view',
    }


def _write_policy(path: Path):
    household_id = uuid4()
    allowed_principal = uuid4()
    denied_principal = uuid4()
    descriptors = [
        _descriptor(
            "todoist_get_daily_routines_snapshot",
            "view",
            "todoist.project.snapshot",
            "todoist.project",
        ),
        _descriptor(
            "todoist_list_daily_routines",
            "view",
            "todoist.task.list",
            "todoist.task",
        ),
        _descriptor(
            "todoist_create_daily_routine",
            "create",
            "todoist.task.create",
            "todoist.task",
        ),
        _descriptor(
            "todoist_update_daily_routine",
            "update",
            "todoist.task.update",
            "todoist.task",
        ),
        _descriptor(
            "todoist_complete_daily_routine",
            "complete",
            "todoist.task.complete",
            "todoist.task",
        ),
        _descriptor(
            "todoist_reopen_daily_routine",
            "update",
            "todoist.task.reopen",
            "todoist.task",
        ),
    ]
    # Snapshot is registered but ungranted; options is internal/non-model VIEW.
    descriptors.append(_descriptor('home_todoist_task_options', 'view', 'todoist.options.view', 'todoist.option'))
    for item in descriptors:
        if item['tool_name'] != 'todoist_get_daily_routines_snapshot':
            item.update(collection_id=PROJECT_ID, resource_id=f'collection:{PROJECT_ID}')
            if item['action'] == 'view':
                item['target_scope'] = 'self_collection'
    allowed = [item for item in descriptors if item['tool_name'] in {'todoist_list_daily_routines', 'todoist_create_daily_routine', 'todoist_update_daily_routine', 'home_todoist_task_options'}]
    policy = {
        "household": {
            "id": str(household_id),
            "name": "Synthetic Household",
            "policy_version": 1,
        },
        "members": [
            {
                "principal_id": str(allowed_principal),
                "membership_id": str(uuid4()),
                "login": ALLOWED_LOGIN,
                "display_name": "Allowed Family Member",
                "role": "adult_member",
                "session_version": 1,
                "active": True,
                "tailscale_subject": ALLOWED_TAILSCALE_SUBJECT,
                "tailscale_login": ALLOWED_TAILSCALE_LOGIN,
            },
            {
                "principal_id": str(denied_principal),
                "membership_id": str(uuid4()),
                "login": DENIED_LOGIN,
                "display_name": "Denied Family Member",
                "role": "teen_member",
                "session_version": 1,
                "active": True,
                "tailscale_subject": DENIED_TAILSCALE_SUBJECT,
                "tailscale_login": DENIED_TAILSCALE_LOGIN,
            },
        ],
        "descriptors": descriptors,
        "person_labels": [
            {"label": "Person Alpha", "principal_id": str(allowed_principal)},
            {"label": "Person Beta", "principal_id": str(denied_principal)},
            {"label": "Person Gamma", "principal_id": None},
        ],
        'connector_directories': [{
            'connector_audience': 'todoist', 'collection_id': PROJECT_ID,
            'people': [
                {'kind': 'assignment_label', 'external_id': identifier, 'principal_id': owner}
                for identifier, owner in [('labelAlpha123', str(allowed_principal)), ('labelBeta123', str(denied_principal)), ('labelGamma123', None)]
            ], 'visibility': [], 'categories': [],
        }],
        "rules": [
            {
                "id": str(uuid4()),
                "effect": "allow",
                "action": item["action"],
                "operation": item["operation"],
                "resource_type": item["resource_type"],
                "principal_id": str(allowed_principal),
                'collection_id': PROJECT_ID, 'ownership_scope': 'self',
            }
            for item in allowed
        ],
    }
    for rule in policy["rules"]:
        rule.update(collection_id=PROJECT_ID, ownership_scope="self")
    path.write_text(json.dumps(policy), encoding="utf-8")


def _settings(tmp_path: Path) -> Settings:
    return Settings(
        environment="test",
        data_directory=tmp_path / "pwa-data",
        users_file=None,
        security_factory=PWA_FACTORY,
        security_database=(tmp_path / "security.sqlite3").resolve(),
        static_directory=None,
        openai_api_key="synthetic",
        openai_model="synthetic-model",
        mcp_command=(sys.executable, str(WRAPPER)),
        confirmation_ttl_seconds=600,
        max_tool_rounds=8,
    )


@pytest.fixture
def canonical_environment(tmp_path, monkeypatch):
    policy = (tmp_path / "policy.json").resolve()
    key = (tmp_path / "context.key").resolve()
    delivery_key = (tmp_path / "delivery.key").resolve()
    delivery_recipients = (tmp_path / "delivery-recipients.json").resolve()
    ingress_keyring = (tmp_path / "ingress-keyring.json").resolve()
    _write_policy(policy)
    key.write_bytes(b"synthetic-context-key-material-32-bytes-minimum")
    delivery_key.write_bytes(b"synthetic-delivery-key-material-32-bytes-minimum")
    delivery_recipients.write_text(
        json.dumps({"recipients": [ALLOWED_LOGIN, DENIED_LOGIN]}),
        encoding="utf-8",
    )
    encode = lambda value: base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")
    ingress_keyring.write_text(
        json.dumps(
            {
                "active_key_id": "synthetic-v1",
                "binding_key": encode(
                    b"synthetic-ingress-binding-key-material-32-bytes"
                ),
                "keys": {
                    "synthetic-v1": encode(
                        b"synthetic-ingress-signing-key-material-32-bytes"
                    )
                },
            }
        ),
        encoding="utf-8",
    )
    delivery_key.chmod(stat.S_IREAD)
    delivery_recipients.chmod(stat.S_IREAD)
    ingress_keyring.chmod(stat.S_IREAD)
    server = ThreadingHTTPServer(("127.0.0.1", 0), _SyntheticTodoistHandler)
    _SyntheticTodoistHandler.requests = []
    _SyntheticTodoistHandler.drift = False
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setenv("HOME_MCP_SECURITY_FACTORY", MCP_FACTORY)
    monkeypatch.setenv("HOME_PWA_SECURITY_FACTORY", PWA_FACTORY)
    monkeypatch.setenv("HOME_MCP_SECURITY_DATABASE", str((tmp_path / "security.sqlite3").resolve()))
    monkeypatch.setenv("HOME_MCP_SECURITY_POLICY_FILE", str(policy))
    monkeypatch.setenv("HOME_MCP_SECURITY_CONTEXT_KEY_FILE", str(key))
    monkeypatch.setenv(
        "HOME_MCP_SECURITY_DELIVERY_DATABASE",
        str((tmp_path / "delivery.sqlite3").resolve()),
    )
    monkeypatch.setenv("HOME_MCP_SECURITY_DELIVERY_KEY_FILE", str(delivery_key))
    monkeypatch.setenv(
        "HOME_MCP_SECURITY_DELIVERY_RECIPIENTS_FILE",
        str(delivery_recipients),
    )
    monkeypatch.setenv("HOME_MCP_SECURITY_EMAIL_PROVIDER", EMAIL_PROVIDER)
    monkeypatch.setenv("HOME_MCP_SECURITY_INGRESS_KEYRING_FILE", str(ingress_keyring))
    monkeypatch.setenv("HOME_MCP_SECURITY_DEPLOYMENT_ID", "synthetic-deployment")
    monkeypatch.setenv("HOME_MCP_SECURITY_INGRESS_ISSUER", "synthetic-ingress")
    monkeypatch.setenv("HOME_MCP_SECURITY_INGRESS_ORIGIN", "synthetic-sidecar")
    monkeypatch.setenv("HOME_MCP_TODOIST_TOKEN", "syntheticTodoistToken1234567890")
    monkeypatch.setenv("HOME_MCP_TODOIST_PROJECT_ID", PROJECT_ID)
    monkeypatch.setenv("HOME_MCP_TODOIST_PROJECT_NAME", "BCG Daily Routines")
    monkeypatch.setenv("HOME_MCP_TODOIST_ACCESS", "read-write")
    monkeypatch.setenv(
        "PYTHONPATH",
        os.pathsep.join((str(REPOSITORY_ROOT), str(REPOSITORY_ROOT / "apps/family-pwa/backend"))),
    )
    try:
        yield replace(
            _settings(tmp_path),
            mcp_command=(
                sys.executable,
                str(WRAPPER),
                f"http://127.0.0.1:{server.server_port}/api/v1",
            ),
        )
    finally:
        delivery_key.chmod(stat.S_IWRITE)
        delivery_recipients.chmod(stat.S_IWRITE)
        ingress_keyring.chmod(stat.S_IWRITE)
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _request(
    *,
    token=None,
    tailscale_login=ALLOWED_TAILSCALE_LOGIN,
    tailscale_subject=ALLOWED_TAILSCALE_SUBJECT,
    method="POST",
    path="/synthetic-gateway-operation",
    query=b"",
    host="family.synthetic",
):
    signer = create_ingress_proxy_signer(SimpleNamespace(environment="test"))
    header, assertion = signer.sign_request(
        method=method,
        path=path,
        raw_query=query,
        host=host,
        tailscale_subject=tailscale_subject,
        tailscale_login=tailscale_login,
        tailscale_name="Synthetic Family Member",
        now=datetime.now(timezone.utc),
    )
    headers = {"host": host, header: assertion}
    cookies = {"home_mcp_session": token} if token is not None else {}
    return SimpleNamespace(
        method=method,
        url=SimpleNamespace(path=path),
        scope={"query_string": query},
        headers=headers,
        cookies=cookies,
        client=SimpleNamespace(host="100.64.0.10"),
    )


async def _login(gateway, settings, email):
    del settings
    identity = (
        {
            "tailscale_login": DENIED_TAILSCALE_LOGIN,
            "tailscale_subject": DENIED_TAILSCALE_SUBJECT,
        }
        if email == DENIED_LOGIN
        else {}
    )
    receipt = await gateway.begin_login(_request(**identity), email)
    worker = _delivery_worker()
    outcomes = await worker.process_once()
    assert len(outcomes) == 1
    import synthetic_email_provider

    assert synthetic_email_provider.provider is not None
    code = synthetic_email_provider.provider.last_code_for(email)
    session = await gateway.complete_login(
        _request(**identity), receipt.challenge_id, code
    )
    assert isinstance(session.token, str) and session.token
    return session.token


def _delivery_worker():
    delivery_database = Path(os.environ["HOME_MCP_SECURITY_DELIVERY_DATABASE"])
    worker_environment = {
        "HOME_MCP_SECURITY_DELIVERY_DATABASE": str(delivery_database),
        "HOME_MCP_SECURITY_DELIVERY_KEY_FILE": os.environ[
            "HOME_MCP_SECURITY_DELIVERY_KEY_FILE"
        ],
        "HOME_MCP_SECURITY_DELIVERY_RECIPIENTS_FILE": os.environ[
            "HOME_MCP_SECURITY_DELIVERY_RECIPIENTS_FILE"
        ],
        "HOME_MCP_SECURITY_EMAIL_PROVIDER": os.environ[
            "HOME_MCP_SECURITY_EMAIL_PROVIDER"
        ],
    }
    with patch.dict(os.environ, worker_environment, clear=True):
        return create_email_delivery_worker(
            SimpleNamespace(
                delivery_database=delivery_database,
                environment="test",
            )
        )


@pytest.mark.asyncio
async def test_canonical_login_read_flow_and_denials(canonical_environment):
    settings = canonical_environment
    gateway = load_security_gateway(settings)
    with pytest.raises(HTTPException) as missing_session:
        gateway.authenticate(_request())
    assert missing_session.value.status_code == 401

    allowed_token = await _login(gateway, settings, ALLOWED_LOGIN)
    allowed = gateway.authenticate(
        _request(token=allowed_token)
    )
    assert allowed.login == ALLOWED_LOGIN
    assert isinstance(allowed.context_envelope, str) and allowed.context_envelope
    assert ALLOWED_LOGIN not in allowed.context_envelope

    with pytest.raises(HTTPException) as cross_user:
        gateway.authenticate(
            _request(
                token=allowed_token,
                tailscale_login=DENIED_TAILSCALE_LOGIN,
                tailscale_subject=DENIED_TAILSCALE_SUBJECT,
            )
        )
    assert cross_user.value.status_code == 401

    denied_token = await _login(gateway, settings, DENIED_LOGIN)
    denied = gateway.authenticate(
        _request(
            token=denied_token,
            tailscale_login=DENIED_TAILSCALE_LOGIN,
            tailscale_subject=DENIED_TAILSCALE_SUBJECT,
        )
    )

    unknown_receipt = await gateway.begin_login(_request(), "unknown@example.com")
    assert unknown_receipt.challenge_id
    import synthetic_email_provider

    with pytest.raises(KeyError):
        synthetic_email_provider.provider.last_code_for("unknown@example.com")

    client = StdioMcpClient(settings.mcp_command)
    try:
        tools = await client.list_tools(allowed.context_envelope)
        names = [tool["name"] for tool in tools]
        assert "todoist_list_daily_routines" in names
        assert "todoist_create_daily_routine" in names
        assert not any(name.startswith("ynab_") for name in names)
        result = await client.call_tool(
            "todoist_list_daily_routines", {}, allowed.context_envelope
        )
        assert result["isError"] is False
        assert result["structuredContent"]["tasks"][0]["title"] == "Synthetic read-only routine"
        assert await client.list_tools(denied.context_envelope) == []
        with pytest.raises(McpError):
            await client.list_tools("forged-context-envelope")
        with pytest.raises(McpError, match="YNAB is not available"):
            await client.call_tool("ynab_list_plans", {}, allowed.context_envelope)
    finally:
        await client.close()
    assert all(method == "GET" for method, _ in _SyntheticTodoistHandler.requests)


@pytest.mark.asyncio
async def test_real_readonly_subprocess_filters_both_users_before_model_and_hides_metadata(canonical_environment, monkeypatch):
    policy_path = Path(os.environ["HOME_MCP_SECURITY_POLICY_FILE"])
    policy = json.loads(policy_path.read_text())
    policy["descriptors"] = [item for item in policy["descriptors"] if item['tool_name'] in {'todoist_get_daily_routines_snapshot', 'todoist_list_daily_routines', 'home_todoist_task_options'}]
    policy["rules"] = [
        {"id": str(uuid4()), "effect": "allow", "action": "view", "operation": "todoist.task.list", "resource_type": "todoist.task", "principal_id": member["principal_id"], "collection_id": PROJECT_ID, "ownership_scope": "self"}
        for member in policy["members"]
    ]
    policy['rules'] += [dict(rule, id=str(uuid4()), operation='todoist.options.view', resource_type='todoist.option') for rule in policy['rules']]
    policy_path.write_text(json.dumps(policy))
    monkeypatch.setenv("HOME_MCP_TODOIST_ACCESS", "read-only")
    gateway = load_security_gateway(canonical_environment)
    client = StdioMcpClient(canonical_environment.mcp_command)
    try:
        for login, expected_id, foreign_id, identity in (
            (ALLOWED_LOGIN, "task123456", "task223456", {}),
            (DENIED_LOGIN, "task223456", "task123456", {"tailscale_login": DENIED_TAILSCALE_LOGIN, "tailscale_subject": DENIED_TAILSCALE_SUBJECT}),
        ):
            token = await _login(gateway, canonical_environment, login)
            actor = gateway.authenticate(_request(token=token, **identity))
            assert [t["name"] for t in await client.list_tools(actor.context_envelope)] == ["todoist_list_daily_routines"]
            result = await client.call_tool("todoist_list_daily_routines", {}, actor.context_envelope)
            assert result["isError"] is False
            assert set(result["structuredContent"]) == {"tasks", 'next_cursor'}
            assert [task["id"] for task in result["structuredContent"]["tasks"]] == [expected_id]
            text_payload = json.loads(result["content"][0]["text"])
            assert text_payload == result["structuredContent"]
            serialized = json.dumps(result)
            assert foreign_id not in serialized
            assert all(hidden not in serialized for hidden in ("task323456", "task423456", "task523456", '"project":', '"collaborators":'))

            class InspectingModel:
                calls = 0

                async def respond(self, *, input_items, tools):
                    self.calls += 1
                    assert [tool["name"] for tool in tools] == ["todoist_list_daily_routines"]
                    if self.calls == 1:
                        return {"output": [{"type": "function_call", "name": "todoist_list_daily_routines", "call_id": "synthetic-list", "arguments": "{}"}]}
                    model_input = json.dumps(input_items)
                    assert expected_id in model_input
                    assert all(hidden not in model_input for hidden in (foreign_id, "task323456", "task423456", "task523456", "collaborators"))
                    return {"output_text": "Your permitted task is available.", "output": []}

            model = InspectingModel()
            service = ChatService(database=Database(canonical_environment.data_directory / "app.sqlite3"), mcp=client, model=model, security=gateway, max_tool_rounds=3, tool_access="todoist-view-only")
            response = await service.send(actor, None, "List my own routines")
            assert response.message == "Your permitted task is available."
            assert model.calls == 2
            before = len(_SyntheticTodoistHandler.requests)
            denied_snapshot = await client.call_tool("todoist_get_daily_routines_snapshot", {}, actor.context_envelope)
            assert denied_snapshot["isError"] is True
            assert len(_SyntheticTodoistHandler.requests) == before
    finally:
        await client.close()
    assert all(method == "GET" for method, _ in _SyntheticTodoistHandler.requests)


@pytest.mark.asyncio
async def test_valid_code_cannot_cross_ingress_subject_or_bypass_ingress(
    canonical_environment,
):
    gateway = load_security_gateway(canonical_environment)
    receipt = await gateway.begin_login(_request(), ALLOWED_LOGIN)
    worker = _delivery_worker()
    assert await worker.process_once()
    import synthetic_email_provider

    code = synthetic_email_provider.provider.last_code_for(ALLOWED_LOGIN)
    with pytest.raises(PermissionError, match="invalid or expired"):
        await gateway.complete_login(
            _request(
                tailscale_login=DENIED_TAILSCALE_LOGIN,
                tailscale_subject=DENIED_TAILSCALE_SUBJECT,
            ),
            receipt.challenge_id,
            code,
        )

    unsigned = SimpleNamespace(
        method="POST",
        url=SimpleNamespace(path="/synthetic-gateway-operation"),
        scope={"query_string": b""},
        headers={"host": "family.synthetic"},
        cookies={},
        client=SimpleNamespace(host="127.0.0.1"),
    )
    with pytest.raises(HTTPException) as missing_ingress:
        await gateway.complete_login(unsigned, receipt.challenge_id, code)
    assert missing_ingress.value.status_code == 401


def test_canonical_ingress_cache_rejects_at_exact_expiration(canonical_environment, monkeypatch):
    gateway = load_security_gateway(canonical_environment)
    request = _request()
    verified = gateway.verify_ingress(request)
    assert gateway.verify_ingress(request) is verified

    class AtExpiration(datetime):
        @classmethod
        def now(cls, tz=None):
            return verified.expires_at

    monkeypatch.setattr("home_mcp_server.security.factories.datetime", AtExpiration)
    with pytest.raises(HTTPException) as denied:
        gateway.verify_ingress(request)
    assert denied.value.status_code == 401


@pytest.mark.asyncio
async def test_production_login_only_preserves_canonical_auth_and_never_constructs_clients(canonical_environment, monkeypatch):
    settings = replace(canonical_environment, environment="production", mode="login-only")
    gateway = load_security_gateway(settings)
    token = await _login(gateway, settings, ALLOWED_LOGIN)

    def forbidden_client(*args, **kwargs):
        raise AssertionError("Login-only must never construct model or MCP clients")

    monkeypatch.setattr("family_pwa.main.StdioMcpClient", forbidden_client)
    monkeypatch.setattr("family_pwa.main.OpenAIResponses", forbidden_client)
    app = create_app(settings, security=gateway)
    assert app.state.mcp is None and app.state.model is None

    def signed(method, path, csrf=False):
        headers = _request(method=method, path=path, host="testserver").headers
        if csrf:
            headers["X-Home-PWA-CSRF"] = "1"
        return headers

    with TestClient(app, base_url="https://testserver") as client:
        assert client.get("/health/ready").status_code == 401
        assert client.get("/api/me", headers=signed("GET", "/api/me")).status_code == 401
        client.cookies.set("home_mcp_session", token)
        me = client.get("/api/me", headers=signed("GET", "/api/me"))
        assert me.status_code == 200
        assert me.json()["capabilities"] == {"chat": False, "tools": False}
        ready = client.get("/health/ready", headers=signed("GET", "/health/ready"))
        assert ready.status_code == 200
        assert ready.json()["checks"]["mcp"] == "disabled"
        assert ready.json()["checks"]["openai"] == "disabled"
        for path, body in (("/api/chat", {"message": "must not run"}), ("/api/actions/forged/confirm", {}), ("/api/actions/forged/reject", {})):
            assert client.post(path, headers=signed("POST", path, True), json=body).status_code == 503
        path = "/api/conversations/forged/messages"
        assert client.get(path, headers=signed("GET", path)).status_code == 503


def test_login_only_config_never_reads_model_credentials(canonical_environment, monkeypatch):
    monkeypatch.setenv("HOME_PWA_MODE", "login-only")
    monkeypatch.setenv("OPENAI_API_KEY_FILE", "missing-model-key")
    settings = Settings.from_env()
    assert settings.mode == "login-only" and settings.openai_api_key is None
    monkeypatch.setenv("HOME_PWA_MODE", "unknown")
    with pytest.raises(ValueError, match="HOME_PWA_MODE"):
        Settings.from_env()


@pytest.mark.asyncio
async def test_canonical_proposal_evidence_reaches_dispatcher_without_external_write(
    canonical_environment,
):
    settings = canonical_environment
    gateway = load_security_gateway(settings)
    token = await _login(gateway, settings, ALLOWED_LOGIN)
    actor = gateway.authenticate(
        _request(token=token)
    )
    client = StdioMcpClient(settings.mcp_command)
    try:
        raw_tools = await client.list_tools(actor.context_envelope)
        secured = {tool.name: tool for tool in gateway.secure_catalog(actor, raw_tools)}
        selected = secured['todoist_update_daily_routine']
        assert selected.descriptor.requires_prepared_mutation is True
        before = len(_SyntheticTodoistHandler.requests)
        from home_mcp_server.security.proposals import ProposalError
        with pytest.raises(ProposalError, match='proposal.prepared_required'):
            await gateway.propose_action(actor, selected, {'task_id': 'task123456', 'content': 'Public title'}, expires_at=(datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat())
        with pytest.raises(McpError):
            await client.task_request('home/proposals/create', {'tool_name': 'todoist_create_daily_routine', 'arguments': {'content': '   ', 'due_string': 'tomorrow'}}, actor.context_envelope)
        assert len(_SyntheticTodoistHandler.requests) == before
        arguments = {'task_id': 'task123456', 'content': 'Public proposed title'}
        proposal = await client.task_request('home/proposals/create', {'tool_name': selected.name, 'arguments': arguments}, actor.context_envelope)
        assert proposal['preview']['schema_version'] == 1
        assert proposal['preview']['changes']
        confirmation = await gateway.confirm_prepared(actor, proposal['proposal_id'], proposal['binding_sha256'])
        assert isinstance(confirmation.evidence, str) and confirmation.evidence
        # The immutable preview was valid. A changed provider target must now
        # cancel before dispatch, rather than executing a stale confirmation.
        _SyntheticTodoistHandler.drift = True
        result = await client.call_tool(
            selected.name,
            arguments,
            actor.context_envelope,
            confirmation.evidence,
        )
    finally:
        await client.close()
    assert result["isError"] is True
    assert 'changed' in result['content'][0]['text'].lower()
    assert not any(method == "POST" for method, _ in _SyntheticTodoistHandler.requests)


def test_canonical_api_cookie_logout_and_replay_denial(
    canonical_environment, monkeypatch
):
    settings = replace(canonical_environment, environment="production", mode="login-only")
    gateway = load_security_gateway(settings)
    app = create_app(
        settings,
        database=Database(settings.data_directory / "family-pwa.sqlite3"),
        security=gateway,
        mcp=_ApiMcp(),
        model=_ApiModel(),
    )
    csrf = {"X-Home-PWA-CSRF": "1"}

    def signed(method, path, *, denied=False, csrf_header=False):
        signer = create_ingress_proxy_signer(SimpleNamespace(environment="test"))
        header, assertion = signer.sign_request(
            method=method,
            path=path,
            raw_query=b"",
            host="testserver",
            tailscale_subject=(
                DENIED_TAILSCALE_SUBJECT if denied else ALLOWED_TAILSCALE_SUBJECT
            ),
            tailscale_login=(
                DENIED_TAILSCALE_LOGIN if denied else ALLOWED_TAILSCALE_LOGIN
            ),
            tailscale_name="Synthetic Family Member",
            now=datetime.now(timezone.utc),
        )
        result = {header: assertion}
        if csrf_header:
            result.update(csrf)
        return result

    with TestClient(app, base_url="https://testserver") as client:
        assert client.get(
            "/api/me",
            headers={"Tailscale-User-Login": ALLOWED_LOGIN},
        ).status_code == 401
        monkeypatch.setenv(
            "HOME_MCP_SECURITY_EMAIL_PROVIDER", "missing.provider:unavailable"
        )
        challenge_headers = signed("POST", "/api/auth/request-code", csrf_header=True)
        challenge = client.post(
            "/api/auth/request-code",
            headers=challenge_headers,
            json={"email": ALLOWED_LOGIN},
        )
        assert challenge.status_code == 200
        assert client.post("/api/auth/request-code", headers=challenge_headers, json={"email": ALLOWED_LOGIN}).status_code == 401
        unknown = client.post(
            "/api/auth/request-code",
            headers=signed("POST", "/api/auth/request-code", csrf_header=True),
            json={"email": "unknown@example.com"},
        )
        assert unknown.status_code == challenge.status_code == 200
        assert set(unknown.json()) == set(challenge.json()) == {
            "challenge_id",
            "expires_at",
        }
        monkeypatch.setenv("HOME_MCP_SECURITY_EMAIL_PROVIDER", EMAIL_PROVIDER)
        worker = _delivery_worker()
        assert asyncio.run(worker.process_once())
        import synthetic_email_provider

        code = synthetic_email_provider.provider.last_code_for(ALLOWED_LOGIN)
        verify_headers = signed("POST", "/api/auth/verify-code", csrf_header=True)
        verified = client.post(
            "/api/auth/verify-code",
            headers=verify_headers,
            json={"challenge_id": challenge.json()["challenge_id"], "code": code},
        )
        assert verified.status_code == 200
        assert client.post("/api/auth/verify-code", headers=verify_headers, json={"challenge_id": challenge.json()["challenge_id"], "code": code}).status_code == 401
        cookie = verified.headers["set-cookie"]
        assert all(value in cookie for value in ("HttpOnly", "Secure", "SameSite=strict", "Path=/"))
        token = client.cookies.get("home_mcp_session")
        assert token
        assert client.get(
            "/api/auth/session",
            headers=signed("GET", "/api/auth/session"),
        ).status_code == 200
        assert client.get(
            "/api/auth/session",
            headers=signed("GET", "/api/auth/session", denied=True),
        ).status_code == 401
        logout_headers = signed("POST", "/api/auth/logout", csrf_header=True)
        signed_out = client.post(
            "/api/auth/logout",
            headers=logout_headers,
            json={},
        )
        assert signed_out.status_code == 200
        assert client.post("/api/auth/logout", headers=logout_headers, json={}).status_code == 401
        assert client.get("/api/me", headers=signed("GET", "/api/me")).status_code == 401

    with pytest.raises(HTTPException) as replay:
        gateway.authenticate(_request(token=token))
    assert replay.value.status_code == 401


def test_production_request_expires_between_ingress_middleware_and_login_route(canonical_environment, monkeypatch):
    settings = replace(canonical_environment, environment="production", mode="login-only")
    gateway = load_security_gateway(settings)
    original = gateway.verify_ingress
    seen = []
    deadline = None

    class AtExpiration(datetime):
        @classmethod
        def now(cls, tz=None):
            return deadline

    def verify_with_boundary(request):
        nonlocal deadline
        seen.append(request)
        if len(seen) == 1:
            verified = original(request)
            deadline = verified.expires_at
            return verified
        with patch("home_mcp_server.security.factories.datetime", AtExpiration):
            return original(request)

    monkeypatch.setattr(gateway, "verify_ingress", verify_with_boundary)
    app = create_app(settings, security=gateway)
    headers = _request(method="POST", path="/api/auth/request-code", host="testserver").headers
    headers["X-Home-PWA-CSRF"] = "1"
    with TestClient(app, base_url="https://testserver") as client:
        result = client.post("/api/auth/request-code", headers=headers, json={"email": ALLOWED_LOGIN})
    assert result.status_code == 401
    assert len(seen) == 2 and seen[0] is seen[1]
    with sqlite3.connect(settings.security_database) as connection:
        assert connection.execute("SELECT COUNT(*) FROM login_challenges").fetchone()[0] == 0


def test_canonical_production_inputs_fail_closed_individually(tmp_path, monkeypatch):
    settings = replace(_settings(tmp_path), environment="production")
    settings.validate()
    monkeypatch.delenv("HOME_MCP_SECURITY_POLICY_FILE", raising=False)
    monkeypatch.delenv("HOME_MCP_SECURITY_CONTEXT_KEY_FILE", raising=False)
    with pytest.raises(ValueError, match="HOME_MCP_SECURITY_POLICY_FILE"):
        load_security_gateway(settings)

    policy = (tmp_path / "policy.json").resolve()
    _write_policy(policy)
    monkeypatch.setenv("HOME_MCP_SECURITY_POLICY_FILE", str(policy))
    with pytest.raises(ValueError, match="HOME_MCP_SECURITY_CONTEXT_KEY_FILE"):
        load_security_gateway(settings)

    key = (tmp_path / "context.key").resolve()
    key.write_bytes(b"short")
    monkeypatch.setenv("HOME_MCP_SECURITY_CONTEXT_KEY_FILE", str(key))
    with pytest.raises(ValueError, match="at least 32 bytes"):
        load_security_gateway(settings)

    key.write_bytes(b"synthetic-context-key-material-32-bytes-minimum")
    monkeypatch.setenv(
        "HOME_MCP_SECURITY_POLICY_FILE", str((tmp_path / "missing-policy.json").resolve())
    )
    with pytest.raises(ValueError, match="policy file is missing or invalid"):
        load_security_gateway(settings)

    monkeypatch.setenv("HOME_MCP_SECURITY_POLICY_FILE", str(policy))
    monkeypatch.setenv(
        "HOME_MCP_SECURITY_CONTEXT_KEY_FILE", str((tmp_path / "missing.key").resolve())
    )
    with pytest.raises(ValueError, match="key file is unavailable"):
        load_security_gateway(settings)

    monkeypatch.setenv("HOME_MCP_SECURITY_CONTEXT_KEY_FILE", str(key))
    monkeypatch.delenv("HOME_MCP_SECURITY_EMAIL_PROVIDER", raising=False)
    with pytest.raises(ValueError, match="HOME_MCP_SECURITY_DELIVERY_DATABASE"):
        load_security_gateway(settings)

    delivery_database = (tmp_path / "delivery.sqlite3").resolve()
    monkeypatch.setenv("HOME_MCP_SECURITY_DELIVERY_DATABASE", str(delivery_database))
    with pytest.raises(ValueError, match="HOME_MCP_SECURITY_DELIVERY_KEY_FILE"):
        load_security_gateway(settings)

    delivery_key = (tmp_path / "delivery.key").resolve()
    monkeypatch.setenv("HOME_MCP_SECURITY_DELIVERY_KEY_FILE", str(delivery_key))
    with pytest.raises(ValueError, match="unavailable|regular file"):
        load_security_gateway(settings)
    delivery_key.write_bytes(b"short")
    delivery_key.chmod(stat.S_IREAD)
    with pytest.raises(ValueError, match="at least 32 bytes"):
        load_security_gateway(settings)
    delivery_key.chmod(stat.S_IWRITE)
    delivery_key.write_bytes(b"synthetic-delivery-key-material-32-bytes-minimum")
    delivery_key.chmod(stat.S_IREAD)
    with pytest.raises(ValueError, match="INGRESS_KEYRING_FILE"):
        load_security_gateway(settings)

    ingress_keyring = (tmp_path / "ingress-keyring.json").resolve()
    monkeypatch.setenv("HOME_MCP_SECURITY_INGRESS_KEYRING_FILE", str(ingress_keyring))
    with pytest.raises(ValueError, match="regular file|missing or invalid"):
        load_security_gateway(settings)
    encode = lambda value: base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")
    ingress_keyring.write_text(
        json.dumps(
            {
                "active_key_id": "synthetic-v1",
                "binding_key": encode(
                    b"synthetic-ingress-binding-key-material-32-bytes"
                ),
                "keys": {
                    "synthetic-v1": encode(
                        b"synthetic-ingress-signing-key-material-32-bytes"
                    )
                },
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="read-only"):
        load_security_gateway(settings)
    ingress_keyring.chmod(stat.S_IREAD)
    with pytest.raises(ValueError, match="deployment, issuer, and origin"):
        load_security_gateway(settings)
    monkeypatch.setenv("HOME_MCP_SECURITY_DEPLOYMENT_ID", "synthetic-deployment")
    monkeypatch.setenv("HOME_MCP_SECURITY_INGRESS_ISSUER", "synthetic-ingress")
    monkeypatch.setenv("HOME_MCP_SECURITY_INGRESS_ORIGIN", "synthetic-sidecar")
    assert load_security_gateway(settings) is not None

    def write_ingress_keyring(binding_key, signing_key):
        ingress_keyring.chmod(stat.S_IWRITE)
        ingress_keyring.write_text(
            json.dumps(
                {
                    "active_key_id": "synthetic-v1",
                    "binding_key": encode(binding_key),
                    "keys": {"synthetic-v1": encode(signing_key)},
                }
            ),
            encoding="utf-8",
        )
        ingress_keyring.chmod(stat.S_IREAD)

    write_ingress_keyring(
        b"synthetic-ingress-binding-key-material-32-bytes",
        key.read_bytes().strip(),
    )
    with pytest.raises(ValueError, match="must be distinct"):
        load_security_gateway(settings)
    write_ingress_keyring(
        delivery_key.read_bytes().strip(),
        b"synthetic-ingress-signing-key-material-32-bytes",
    )
    with pytest.raises(ValueError, match="must be distinct"):
        load_security_gateway(settings)
    write_ingress_keyring(
        b"synthetic-ingress-binding-key-material-32-bytes",
        b"synthetic-ingress-signing-key-material-32-bytes",
    )
    assert load_security_gateway(settings) is not None
    monkeypatch.setenv(
        "HOME_MCP_SECURITY_EMAIL_PROVIDER", "missing.provider:unavailable"
    )
    assert load_security_gateway(settings) is not None
    delivery_key.chmod(stat.S_IWRITE)
    ingress_keyring.chmod(stat.S_IWRITE)

    with pytest.raises(ValueError, match="HOME_MCP_SECURITY_FACTORY"):
        load_family_runtime(None, str(settings.security_database))
    with pytest.raises(ValueError, match="HOME_MCP_SECURITY_DATABASE"):
        load_family_runtime(MCP_FACTORY, None)


def test_production_task_http_routes_require_session_context_csrf_and_binding(canonical_environment):
    settings = replace(canonical_environment, environment='production')
    gateway = load_security_gateway(settings)
    token = asyncio.run(_login(gateway, settings, ALLOWED_LOGIN))
    peer = StdioMcpClient(settings.mcp_command)

    class NoModel:
        calls = 0
        async def respond(self, **kwargs):
            self.calls += 1
            raise AssertionError('Direct task browsing/actions must not call the model')

    model = NoModel()
    app = create_app(settings, security=gateway, mcp=peer, model=model)

    def signed(method, path, query='', *, csrf=False, foreign=False):
        headers = _request(method=method, path=path, query=query.encode(), host='testserver', **({'tailscale_login': DENIED_TAILSCALE_LOGIN, 'tailscale_subject': DENIED_TAILSCALE_SUBJECT} if foreign else {})).headers
        if csrf: headers['X-Home-PWA-CSRF'] = '1'
        return headers

    with TestClient(app, base_url='https://testserver') as client:
        assert client.get('/api/tasks?connector=todoist', headers=signed('GET', '/api/tasks', 'connector=todoist')).status_code == 401
        client.cookies.set('home_mcp_session', token)
        assert client.get('/api/tasks?connector=todoist', headers={'Tailscale-User-Login': ALLOWED_TAILSCALE_LOGIN}).status_code == 401
        fresh = signed('GET', '/api/tasks', 'connector=todoist')
        tasks = client.get('/api/tasks?connector=todoist', headers=fresh)
        assert tasks.status_code == 200
        assert [item['id'] for item in tasks.json()['items']] == ['task123456']
        assert client.get('/api/tasks?connector=todoist', headers=fresh).status_code == 401
        assert client.get('/api/tasks?connector=todoist', headers=signed('GET', '/api/tasks', 'connector=todoist', foreign=True)).status_code == 401
        options_query = 'tool_name=todoist_update_daily_routine&target_id=task123456'
        options = client.get('/api/tasks/options?' + options_query, headers=signed('GET', '/api/tasks/options', options_query))
        assert options.status_code == 200 and options.json()['operations']
        assert all(option['label'] != 'Person Beta' for option in options.json()['assignees'])
        intent = {'tool_name': 'todoist_update_daily_routine', 'arguments': {'task_id': 'task123456', 'content': 'Public route proposed title'}}
        assert client.post('/api/task-proposals', headers=signed('POST', '/api/task-proposals'), json=intent).status_code == 403
        assert client.post('/api/task-proposals', headers=signed('POST', '/api/task-proposals', csrf=True), json={**intent, 'principal_id': 'forged'}).status_code == 422
        proposal = client.post('/api/task-proposals', headers=signed('POST', '/api/task-proposals', csrf=True), json=intent)
        assert proposal.status_code == 200
        review = proposal.json()
        assert review['preview']['changes']['Routine'] == 'Synthetic read-only routine'
        path = '/api/task-proposals/' + review['proposal_id']
        assert client.get(path, headers=signed('GET', path)).json() == review
        assert client.get(path + '/status', headers=signed('GET', path + '/status')).json()['state'] == 'proposed'
        assert client.post(path + '/confirm', headers=signed('POST', path + '/confirm', csrf=True), json={'binding_sha256': 'b' * 64}).status_code == 409
        assert not any(method == 'POST' for method, _ in _SyntheticTodoistHandler.requests)
        # Confirm a valid immutable review after provider drift: canonical denial,
        # zero write and a non-retryable status receipt instead of false success.
        _SyntheticTodoistHandler.drift = True
        outcome = client.post(path + '/confirm', headers=signed('POST', path + '/confirm', csrf=True), json={'binding_sha256': review['binding_sha256']})
        assert outcome.status_code == 200
        assert outcome.json()['state'] != 'succeeded' and outcome.json()['retry_allowed'] is False
        assert client.post(path + '/confirm', headers=signed('POST', path + '/confirm', csrf=True), json={'binding_sha256': review['binding_sha256']}).status_code == 409
        assert not any(method == 'POST' for method, _ in _SyntheticTodoistHandler.requests)
        _SyntheticTodoistHandler.drift = False
        second = client.post('/api/task-proposals', headers=signed('POST', '/api/task-proposals', csrf=True), json=intent).json()
        cancel_path = '/api/task-proposals/' + second['proposal_id'] + '/cancel'
        assert client.post(cancel_path, headers=signed('POST', cancel_path), json={}).status_code == 403
        assert client.post(cancel_path, headers=signed('POST', cancel_path, csrf=True), json={}).json()['state'] == 'rejected'
    assert model.calls == 0


@pytest.mark.parametrize('committed', [False, True])
def test_prepared_chat_http_cancellation_recovers_without_model_or_provider_write(canonical_environment, monkeypatch, committed):
    settings = replace(canonical_environment, environment='production')
    gateway = load_security_gateway(settings)
    token = asyncio.run(_login(gateway, settings, ALLOWED_LOGIN))
    peer = StdioMcpClient(settings.mcp_command)

    class ProposalOnlyModel:
        calls = 0
        async def respond(self, **kwargs):
            self.calls += 1
            assert self.calls == 1, 'Cancellation/status must not call the model'
            return {'output': [{'type': 'function_call', 'call_id': 'public-cancel-test',
                'name': 'todoist_update_daily_routine',
                'arguments': json.dumps({'task_id': 'task123456', 'content': 'Public cancellation fixture title'})}]}

    model = ProposalOnlyModel()
    app = create_app(settings, security=gateway, mcp=peer, model=model)
    def signed(method, path, csrf=False):
        headers = _request(method=method, path=path, host='testserver').headers
        if csrf: headers['X-Home-PWA-CSRF'] = '1'
        return headers

    original_cancel = gateway.cancel_prepared
    attempts = []
    async def lose_response(actor, proposal_id):
        attempts.append(proposal_id)
        if committed: await original_cancel(actor, proposal_id)
        raise OSError('Synthetic cancellation response lost')

    with TestClient(app, base_url='https://testserver') as client:
        client.cookies.set('home_mcp_session', token)
        path = '/api/chat'
        proposal = client.post(path, headers=signed('POST', path, csrf=True), json={'message': 'Prepare the public fixture edit'})
        assert proposal.status_code == 200
        pending = proposal.json()['pending_action']
        assert pending['canonical_preview']['schema_version'] == 1
        monkeypatch.setattr(gateway, 'cancel_prepared', lose_response)
        cancel_path = '/api/actions/' + pending['id'] + '/reject'
        assert client.post(cancel_path, headers=signed('POST', cancel_path), json={}).status_code == 403
        cancellation = client.post(cancel_path, headers=signed('POST', cancel_path, csrf=True), json={})
        assert cancellation.status_code == 200
        body = cancellation.json()
        assert body['action_status']['state'] == ('rejected' if committed else 'proposed')
        assert body['action_status']['retry_allowed'] is False
        assert body['action_status']['cancellation_requested'] is True
        if committed:
            assert body['pending_action'] is None
        else:
            assert body['pending_action']['local_state'] == 'cancellation_pending'
            assert body['pending_action']['cancellation_requested'] is True
            assert body['pending_action']['binding_sha256'] == pending['binding_sha256']
            assert 'canonical_preview' not in body['pending_action']
            confirm_path = '/api/actions/' + pending['id'] + '/confirm'
            blocked = client.post(confirm_path, headers=signed('POST', confirm_path, csrf=True), json={'binding_sha256': pending['binding_sha256']})
            assert blocked.status_code == 409
        status_path = '/api/task-proposals/' + pending['id'] + '/status'
        current = client.get(status_path, headers=signed('GET', status_path)).json()
        assert current['state'] == body['action_status']['state']
        monkeypatch.setattr(gateway, 'cancel_prepared', original_cancel)
        resolved = client.post(cancel_path, headers=signed('POST', cancel_path, csrf=True), json={})
        assert resolved.status_code == 200
        assert resolved.json()['action_status']['state'] == 'rejected'
        assert resolved.json()['pending_action'] is None
    assert len(attempts) == 1 and model.calls == 1
    assert not any(method == 'POST' for method, _ in _SyntheticTodoistHandler.requests)
