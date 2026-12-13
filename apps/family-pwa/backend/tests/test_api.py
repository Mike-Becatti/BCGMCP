import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from family_pwa.config import Settings
from family_pwa.database import Database
from family_pwa.dev_security import DevelopmentSecurityGateway
from family_pwa.main import create_app


class FakeMcp:
    async def ping(self):
        return None

    async def list_tools(self, context_envelope):
        assert context_envelope is not None
        return []

    async def call_tool(self, name, arguments, context_envelope, proposal_evidence=None):
        raise AssertionError("No tools should be called")

    async def close(self):
        return None


class FakeModel:
    async def respond(self, *, input_items, tools):
        return {"output_text": "Hello from home.", "output": []}


class SessionSecurityGateway:
    def __init__(self, delegate):
        self.delegate = delegate
        self.challenge_id = "challenge-1"
        self.token = "opaque-test-session"
        self.active = False

    def authenticate(self, request):
        if not self.active or request.cookies.get("home_mcp_session") != self.token:
            raise HTTPException(status_code=401, detail="Application session is required.")
        return self.delegate.authenticate(
            SimpleNamespace(headers={"X-Dev-User": "family@example.com"})
        )

    async def begin_login(self, request, email):
        del request, email
        return SimpleNamespace(
            challenge_id=self.challenge_id,
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=10),
        )

    async def complete_login(self, request, challenge_id, code):
        del request
        if challenge_id != self.challenge_id or code != "123456":
            raise PermissionError("Email code is invalid or expired.")
        self.active = True
        return SimpleNamespace(
            token=self.token,
            expires_at=datetime.now(timezone.utc) + timedelta(days=1),
        )

    def write_session_cookie(self, response, session):
        response.set_cookie(
            "home_mcp_session",
            session.token,
            secure=True,
            httponly=True,
            samesite="strict",
            path="/",
        )

    async def logout(self, request, response):
        del request
        self.active = False
        response.delete_cookie(
            "home_mcp_session",
            secure=True,
            httponly=True,
            samesite="strict",
            path="/",
        )

    def __getattr__(self, name):
        return getattr(self.delegate, name)


class ProductionIngressSecurityGateway(SessionSecurityGateway):
    def __init__(self, delegate):
        super().__init__(delegate)
        self.assertions = set()

    def verify_ingress(self, request):
        assertion = request.headers.get("X-BCGMCP-Ingress-Assertion")
        if not assertion or assertion in self.assertions:
            raise HTTPException(status_code=401, detail="Trusted ingress required.")
        self.assertions.add(assertion)
        return SimpleNamespace(tailscale_subject="user:synthetic")


def build_client(tmp_path, *, environment="test", security_type=SessionSecurityGateway, mcp=None, model=None):
    users = tmp_path / "users.json"
    users.write_text(
        json.dumps(
            {
                "users": [
                    {
                        "login": "family@example.com",
                        "display_name": "Family",
                        "role": "family",
                        "tools": [{"name": "todoist_list_daily_routines", "action": "view"}],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    settings = Settings(
        environment=environment,
        data_directory=tmp_path,
        users_file=users,
        security_factory=None,
        security_database=None,
        static_directory=None,
        openai_api_key="synthetic",
        openai_model="synthetic-model",
        mcp_command=("synthetic",),
        confirmation_ttl_seconds=600,
        max_tool_rounds=8,
    )
    session_security = security_type(
        DevelopmentSecurityGateway.load(users, environment="test")
    )
    app = create_app(
        settings,
        database=Database(tmp_path / "app.sqlite3"),
        security=session_security,
        mcp=mcp or FakeMcp(),
        model=model or FakeModel(),
    )
    return TestClient(app, base_url="https://testserver")


def login(client):
    headers = {"X-Home-PWA-CSRF": "1"}
    challenge = client.post(
        "/api/auth/request-code",
        headers=headers,
        json={"email": "family@example.com"},
    )
    assert challenge.status_code == 200
    response = client.post(
        "/api/auth/verify-code",
        headers=headers,
        json={"challenge_id": challenge.json()["challenge_id"], "code": "123456"},
    )
    assert response.status_code == 200
    assert "HttpOnly" in response.headers["set-cookie"]
    assert "Secure" in response.headers["set-cookie"]
    assert "SameSite=strict" in response.headers["set-cookie"]


class TaskListPeer(FakeMcp):
    def __init__(self, result):
        self.result, self.requests = result, []

    async def task_request(self, method, arguments, context_envelope):
        assert isinstance(context_envelope, str) and context_envelope
        self.requests.append((method, arguments))
        return self.result


class NoReadModel:
    async def respond(self, **kwargs):
        raise AssertionError("Direct task browsing must not call the model")


@pytest.mark.parametrize("state", ["completed", "not_completed", "unknown"])
def test_task_today_read_preserves_canonical_evidence_and_only_forwards_zone(tmp_path, state):
    today = {
        "date": "2026-12-12", "timezone": "America/New_York", "state": state,
        "as_of": "2026-12-12T18:00:00Z",
        "completed_at": "2026-12-12T17:00:00Z" if state == "completed" else None,
        "reason": "history_unavailable" if state == "unknown" else None,
    }
    result = {"schema_version": 1, "items": [{
        "id": "opaque-routine", "complete": False,
        "due": {"date": "2026-12-13", "datetime": None, "display": "Tomorrow", "recurring": True},
        "today": today, "can_complete_today": False,
    }], "next_cursor": None}
    peer = TaskListPeer(result)
    with build_client(tmp_path, mcp=peer, model=NoReadModel()) as client:
        login(client)
        response = client.get("/api/tasks", params={
            "connector": "todoist", "cursor": "opaque-next-page",
            "calendar_timezone": "America/New_York",
            "date": "1999-01-01", "principal_id": "caller-cannot-select-identity",
        })
    assert response.status_code == 200
    assert response.json() == result
    assert peer.requests == [("home/tasks/list", {
        "connector": "todoist", "cursor": "opaque-next-page",
        "calendar_timezone": "America/New_York",
    })]


@pytest.mark.parametrize("connector,zone", [("todoist", None), ("trello", "America/New_York")])
def test_task_calendar_is_optional_and_does_not_change_other_connector(tmp_path, connector, zone):
    result = {"schema_version": 1, "items": [{"id": "opaque-task", "today": None, "can_complete_today": False}], "next_cursor": None}
    peer = TaskListPeer(result)
    with build_client(tmp_path, mcp=peer, model=NoReadModel()) as client:
        login(client)
        response = client.get("/api/tasks", params={
            "connector": connector, **({"calendar_timezone": zone} if zone is not None else {}),
        })
    assert response.status_code == 200
    assert response.json() == result
    assert peer.requests == [("home/tasks/list", {"connector": connector})]


def test_task_calendar_still_requires_session_and_bounds_query_before_rpc(tmp_path):
    peer = TaskListPeer({"schema_version": 1, "items": []})
    with build_client(tmp_path, mcp=peer, model=NoReadModel()) as client:
        params = {"connector": "todoist", "calendar_timezone": "America/New_York"}
        assert client.get("/api/tasks", params=params).status_code == 401
        assert peer.requests == []
        login(client)
        params["calendar_timezone"] = "a" * 129
        assert client.get("/api/tasks", params=params).status_code == 422
        assert peer.requests == []


def test_identity_and_csrf_are_required(tmp_path):
    with build_client(tmp_path) as client:
        assert client.get("/api/me").status_code == 401
        assert client.get(
            "/api/me",
            headers={"Tailscale-User-Login": "family@example.com"},
        ).status_code == 401
        assert client.post(
            "/api/auth/request-code",
            json={"email": "family@example.com"},
        ).status_code == 403
        login(client)
        assert client.post(
            "/api/chat",
            json={"message": "Hello"},
        ).status_code == 403


def test_chat_and_health(tmp_path):
    with build_client(tmp_path) as client:
        login(client)
        headers = {"X-Home-PWA-CSRF": "1"}
        response = client.post("/api/chat", headers=headers, json={"message": "Hello"})
        assert response.status_code == 200
        assert response.json()["message"] == "Hello from home."
        assert client.get("/health/live").status_code == 200
        assert client.get("/health/ready").status_code == 200

        signed_out = client.post("/api/auth/logout", headers=headers, json={})
        assert signed_out.status_code == 200
        assert client.get("/api/me").status_code == 401

        client.cookies.set("home_mcp_session", "opaque-test-session", domain="testserver.local")
        assert client.get("/api/me").status_code == 401


def test_readiness_fails_when_configured_activation_marker_is_missing(
    tmp_path, monkeypatch
):
    monkeypatch.setenv(
        "HOME_PWA_ACTIVATION_MARKER",
        str((tmp_path / "activation" / "current.json").resolve()),
    )
    monkeypatch.setenv(
        "HOME_PWA_PUBLICATION_BASE_DATABASE",
        str((tmp_path / "app.sqlite3").resolve()),
    )
    monkeypatch.setenv(
        "HOME_MCP_PUBLICATION_BASE_SECURITY_DATABASE",
        str((tmp_path / "security.sqlite3").resolve()),
    )
    monkeypatch.setenv(
        "HOME_MCP_PUBLICATION_BASE_DELIVERY_DATABASE",
        str((tmp_path / "delivery.sqlite3").resolve()),
    )

    with build_client(tmp_path) as client:
        response = client.get("/health/ready")

    assert response.status_code == 503
    assert response.json()["checks"]["activation"] == "failed"


def test_production_requires_fresh_ingress_even_for_health(tmp_path):
    with build_client(
        tmp_path,
        environment="production",
        security_type=ProductionIngressSecurityGateway,
    ) as client:
        assert client.get("/health/live").status_code == 401
        assert client.get(
            "/health/live",
            headers={"Tailscale-User-Login": "family@example.com"},
        ).status_code == 401
        assert client.get(
            "/health/live",
            headers={"X-BCGMCP-Ingress-Assertion": "fresh-1"},
        ).status_code == 200
        assert client.get(
            "/health/live",
            headers={"X-BCGMCP-Ingress-Assertion": "fresh-1"},
        ).status_code == 401
        assert client.get(
            "/health/ready",
            headers={"X-BCGMCP-Ingress-Assertion": "fresh-2"},
        ).status_code == 200
