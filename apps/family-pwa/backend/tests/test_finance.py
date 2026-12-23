"""Synthetic parity from the HTTP boundary to the same broker and real ledger."""
import asyncio
from dataclasses import replace
from types import SimpleNamespace
from uuid import uuid4

from fastapi import HTTPException
from fastapi.testclient import TestClient
import pytest

from family_pwa.config import Settings
from family_pwa.main import create_app
from family_pwa.security import Actor
from tests.integrations.finance.test_broker import Household
from tests.integrations.finance.test_ledger import NOW

BASE = "/api/finance/"
CSRF = {"X-Home-PWA-CSRF": "1"}
PURCHASE = {"revision": 2, "amount": 100000, "currency": "USD"}


def make_app(tmp_path, home, peer, **options):
    settings = Settings("test", tmp_path, None, None, None, None, None, "test", ("unused",), 600, 1, **options)
    home.actor = home.adults[0]

    def authenticate(request):
        actor = home.actor
        if not actor:
            raise HTTPException(401)
        return Actor(actor, home.sign(actor), str(actor.principal_id), "private@example.test", "Test", "adult")

    async def logout(request, response):
        home.actor = None

    return create_app(settings, security=SimpleNamespace(authenticate=authenticate, logout=logout),
                      mcp=object(), finance_mcp=peer)


@pytest.fixture
def household(tmp_path):
    home = Household(tmp_path)
    home.start()
    return home


@pytest.mark.parametrize("index", [0, 1])
def test_parity(tmp_path, household, index):
    home = household
    with TestClient(make_app(tmp_path, home, home.broker)) as client:
        home.actor = home.adults[index]
        assert client.get("/api/me").json()["capabilities"]["finance"]
        paths = client.get("/openapi.json").json()["paths"]
        for tool, method, path, args in [
            ("finance_dashboard", "GET", "dashboard", {}),
            ("finance_explain", "GET", "explain", {"revision": 2}),
            ("finance_preview_purchase", "POST", "preview", PURCHASE),
        ]:
            assert paths[BASE + path][method.lower()]["security"]
            direct = asyncio.run(home.broker.call_tool(tool, args, home.sign(home.actor)))
            response = (client.get(BASE + path, params=args) if method == "GET"
                        else client.post(BASE + path, headers=CSRF, json=args))
            assert response.status_code == 200
            assert response.json() == direct["structuredContent"]
            assert "no-store" in response.headers["cache-control"]
        assert home.ledger.revision == 2
        home.pending()
        assert client.get(BASE + "explain?revision=3").json()["pending_total"] == 80000
        assert client.post(BASE + "preview", headers=CSRF, json=PURCHASE).status_code == 409
        home.ledger.mark_stale(now=NOW)
        assert client.get(BASE + "dashboard").json()["remainder"] is None
        assert client.post(BASE + "preview", headers=CSRF,
                           json=dict(PURCHASE, revision=home.ledger.revision)).json()["after"] is None


def test_private_errors_and_logout(tmp_path, household):
    home = household
    with TestClient(make_app(tmp_path, home, home.broker)) as client:
        assert client.post(BASE + "preview", json=PURCHASE).status_code == 403
        for bad in (dict(amount=True), dict(amount=10.5), dict(principal="private"), dict(currency="private")):
            response = client.post(BASE + "preview", headers=CSRF, json={**PURCHASE, **bad})
            assert response.status_code == 422 and "private" not in response.text
            assert "no-store" in response.headers["cache-control"]
        assert client.get(BASE + "dashboard?actor=other").status_code == 422
        assert client.get(BASE + "explain?revision=1&revision=2").status_code == 422
        home.rules.clear()
        assert "finance" not in client.get("/api/auth/session").json()["capabilities"]
        assert client.get(BASE + "dashboard").status_code == 403
        assert client.post("/api/auth/logout", headers=CSRF).status_code == 200
        response = client.get(BASE + "dashboard")
        assert response.status_code == 401 and "no-store" in response.headers["cache-control"]


@pytest.mark.parametrize("options", [{}, {"mode": "login-only"}, {"tool_access": "todoist-view-only"}])
def test_off(tmp_path, household, options):
    peer = household.broker if options else None
    with TestClient(make_app(tmp_path, household, peer, **options)) as client:
        assert "finance" not in client.get("/api/me").json()["capabilities"]
        assert client.get(BASE + "dashboard").status_code == 403


def test_session_swap_and_untrusted_output(tmp_path, household):
    home = household

    async def changed(*args):
        result = await home.broker.call_tool(*args)
        home.actor = replace(home.actor, session_id=uuid4())
        return result

    async def extra(*args):
        result = await home.broker.call_tool(*args)
        result["structuredContent"]["memo"] = "private"
        return result

    peer = SimpleNamespace(call_tool=changed)
    with TestClient(make_app(tmp_path, home, peer)) as client:
        response = client.get(BASE + "dashboard")
        assert response.status_code == 401 and "250000" not in response.text
        peer.call_tool = extra
        response = client.get(BASE + "dashboard")
        assert response.status_code == 503 and "private" not in response.text
