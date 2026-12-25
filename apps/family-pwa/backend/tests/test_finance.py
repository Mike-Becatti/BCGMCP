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
from tests.integrations.finance.test_ledger import NOW, TODAY
from home_mcp_server.finance.reconcile import Batch, Entry
from tests.integrations.finance.workflow_probe import enable, reference, PENDING, DEFER
from home_mcp_server.finance import workflow_contract as flow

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
                      mcp=object(), finance_mcp=peer, finance_approver=getattr(home, "approvals", None))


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


def test_only_settlement_totals_reach_both_clients(tmp_path, household):
    home = household
    with TestClient(make_app(tmp_path, home, home.broker)) as client:
        before = client.get(BASE + "dashboard").json()
        credits = (Entry("private-repayment", TODAY, "repayment", 23000),
                   Entry("private-contribution", TODAY, "contribution", 500000))
        home.ledger.import_batch(Batch(*home.ledger.scope, 2, credits, previous=1), now=NOW)
        after = client.get(BASE + "dashboard").json()
        assert before["remainder"] == after["remainder"] and before["breakdown"] == after["breakdown"]
        direct = asyncio.run(home.broker.call_tool("finance_explain", {"revision": 3}, home.sign(home.actor)))
        response = client.get(BASE + "explain?revision=3")
        assert response.json() == direct["structuredContent"]
        assert "private-" not in response.text
        assert response.json()["repayment_total"] == 23000
        assert response.json()["contribution_total"] == 500000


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


def test_shared_review_cross_client_and_replay(tmp_path, household):
    home = household
    enable(home)
    with TestClient(make_app(tmp_path, home, home.broker)) as client:
        def post(route, data):
            response = client.post(BASE + route, json=data, headers=CSRF)
            assert response.status_code == 200, (route, response.text)
            assert "no-store" in response.headers["cache-control"]
            return response.json()

        def mcp(name, args, **options):
            result = asyncio.run(home.broker.call_tool(name, args, home.sign(home.actor), **options))
            return result["structuredContent"]

        assert flow.CONFIRM in client.get("/api/me").json()["capabilities"]["finance_tools"]
        assert post("plan", {}) == mcp(flow.PLAN, {})
        args = dict(revision=2, currency="USD", change=PENDING)
        review = mcp(flow.PREPARE, args)
        ref = reference(review)
        home.actor = replace(home.actor, session_id=uuid4())
        assert post("review", ref) == review
        body = dict(ref, review_sha256=review["review_sha256"])
        assert client.post(BASE + "confirm", json=body).status_code == 403
        assert client.post(BASE + "confirm", json=dict(ref, review_sha256="a"*64), headers=CSRF).status_code == 403
        actor = home.actor
        home.actor = home.adults[1]
        assert client.post(BASE + "confirm", json=body, headers=CSRF).status_code == 403
        home.actor = actor
        assert home.ledger.revision == 2
        receipt = post("confirm", body)
        assert receipt == post("confirm", body) == mcp(flow.RECEIPT, ref)
        assert receipt["remainder"] == 170000
        review = post("prepare", dict(args, revision=3, change=DEFER))
        proof = home.approvals.sign(home.actor, review["review_sha256"])
        ref = reference(review)
        assert mcp(flow.CONFIRM, ref, approval=proof) == post("receipt", ref)
        assert post("plan", {}) == mcp(flow.PLAN, {})
        assert home.ledger.revision == 4
        ref = reference(post("prepare", dict(args, revision=4, change=DEFER)))
        assert post("cancel", ref)["status"] == "cancelled"
        assert home.ledger.revision == 4


def test_closed_workflow_requests_and_read_only_grants(tmp_path, household):
    home = household
    with TestClient(make_app(tmp_path, home, home.broker)) as client:
        assert client.post(BASE + "plan", json={}, headers=CSRF).status_code == 403
        enable(home)
    with TestClient(make_app(tmp_path, home, home.broker)) as client:
        for change in (dict(PENDING, approved=True), dict(PENDING, amount=True), dict(kind="ynab_update"),
                       dict(PENDING, actor="secret")):
            response = client.post(BASE + "prepare", headers=CSRF, json=dict(revision=2, currency="USD", change=change))
            assert response.status_code == 422 and "secret" not in response.text
        home.rules[:] = [r for r in home.rules if r.operation != flow.CONFIRM]
        assert flow.CONFIRM not in client.get("/api/me").json()["capabilities"]["finance_tools"]


def test_mcp_and_pwa_period_lifecycle(tmp_path, household):
    from datetime import timedelta
    from tests.integrations.finance.test_ledger import Batch, REPAIR, NEXT_PAY

    home = household
    enable(home)
    with TestClient(make_app(tmp_path, home, home.broker)) as client:
        def post(path, body):
            result = client.post(BASE + path, json=body, headers=CSRF)
            assert result.status_code == 200, (path, result.text)
            return result.json()

        def direct(tool, args):
            result = asyncio.run(home.broker.call_tool(tool, args, home.sign(home.actor)))
            return result["structuredContent"]

        def compare():
            plan = post("plan", {})
            assert plan == direct(flow.PLAN, {})
            return plan

        def apply(change):
            current = home.ledger.revision
            review = post("prepare", dict(currency="USD", revision=current, change=change))
            assert review == direct(flow.REVIEW, reference(review))
            assert home.ledger.revision == current
            receipt = post("confirm", dict(reference(review), review_sha256=review["review_sha256"]))
            assert receipt == direct(flow.RECEIPT, reference(review))
            assert receipt["revision"] == current + 1
            return compare()

        apply(dict(kind="set_obligation", key="phone", amount=20000))
        apply(dict(kind="set_estimate", key="fuel", amount=180000))
        apply(dict(kind="transfer", source="leisure", target="dining", amount=10000))
        apply(DEFER)
        apply(PENDING)
        posted = replace(REPAIR, key="private", amount=-80000, coverage=())
        home.ledger.import_batch(Batch(*home.ledger.scope, 2, (posted,), previous=1), now=NOW)
        purchase = compare()["pending"][0]
        plan = apply(dict(kind="match_pending", pending_id=purchase["pending_id"],
                          candidate=purchase["candidates"][0]["candidate"]))
        assert not plan["pending"]
        home.now += timedelta(days=5)
        home.ledger.import_batch(Batch(*home.ledger.scope, 3, (NEXT_PAY,), previous=2), now=home.now)
        plan = apply(dict(kind="close", goals=[dict(key="trip", amount=170000)]))
        args = dict(payday=plan["history"][0]["payday"])
        statement = post("statement", args)
        assert statement == direct(flow.STATEMENT, args)
        assert statement["remainder"] == statement["allocated"] == 170000
        plan = apply(dict(kind="open_period", **plan["payroll"][0], next_payday="2026-05-29",
                          **plan["template"], adjustments=0, opening_reserves=[]))
        assert plan["reserves"] and plan["goals"] == [dict(key="trip", amount=170000)]
        assert not apply(dict(kind="resolve_deferred", item_id=plan["deferred"][0]["item_id"]))["deferred"]
