"""Explicit SDK probe. Use the isolated environment in docs/finance/mcp-contract.md."""
from __future__ import annotations

from contextlib import asynccontextmanager
from dataclasses import replace
from datetime import timedelta
import json
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
import unittest
from uuid import uuid4

import httpx
from jsonschema import Draft202012Validator
from mcp import ClientSession, types
from mcp.client.streamable_http import streamable_http_client
from mcp.server.lowlevel import Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from starlette.requests import Request
from starlette.responses import Response

from home_mcp_server.finance.broker import mcp_server
from home_mcp_server.finance.contract import EXPLAIN
from home_mcp_server.finance.peer import FinancePeer
from .test_broker import Household

from .contract_probe import (
    CONFIRM, DASHBOARD, DESCRIPTIONS, INPUTS, NOW, OUTPUTS, PREPARE, PREVIEW,
    REVIEW_REASONS, SyntheticLedger,
)


EXAMPLES = json.loads((Path(__file__).resolve().parents[3] / "docs/finance/examples-v1.json")
                      .read_text(encoding="utf-8"))
ARGS = {example["name"]: example["arguments"] for example in EXAMPLES}
URL = "https://finance.invalid/mcp"


class ProbeEndpoint:
    """In-process Streamable HTTP with synthetic bearer sessions and no socket."""

    def __init__(self, ledger, *, server=None):
        self.sessions = {}
        if server is not None:
            self.manager = StreamableHTTPSessionManager(server, json_response=True, stateless=True)
            return
        server = Server("finance-synthetic")
        self.manager = StreamableHTTPSessionManager(server, json_response=True, stateless=True)

        @server.list_tools()
        async def catalog():
            actor = server.request_context.request.scope["actor"]
            return [
                types.Tool(name=name, description=DESCRIPTIONS[name], inputSchema=INPUTS[name],
                           outputSchema=OUTPUTS[name], annotations=types.ToolAnnotations(
                               readOnlyHint=name in (DASHBOARD, PREVIEW),
                               destructiveHint=False, openWorldHint=False, idempotentHint=name != PREPARE))
                for name in INPUTS if ledger.allowed(actor, name)
            ]

        # Own validation to avoid echoing rejected payloads in SDK validation errors.
        @server.call_tool(validate_input=False)
        async def dispatch(name, arguments):
            actor = server.request_context.request.scope["actor"]
            result = ledger.call(actor, name, arguments)
            if "error" in result:
                return types.CallToolResult(isError=True, content=[
                    types.TextContent(type="text", text=json.dumps(result))])
            return result

    async def __call__(self, scope, receive, send):
        request = Request(scope)
        actor = self.sessions.get(request.headers.get("authorization"))
        if actor is None:
            return await Response(status_code=401, headers={"WWW-Authenticate": "Bearer"})(scope, receive, send)
        await self.manager.handle_request(dict(scope, actor=actor), receive, send)

    @asynccontextmanager
    async def client(self, actor):
        token = "Bearer " + secrets.token_urlsafe(32)
        self.sessions[token] = actor
        try:
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=self), trust_env=False,
                                         headers={"Authorization": token}) as http:
                async with streamable_http_client(URL, http_client=http) as (rx, tx, _):
                    async with ClientSession(rx, tx) as session:
                        await session.initialize()
                        yield session
        finally:
            del self.sessions[token]


class TransportTests(unittest.IsolatedAsyncioTestCase):
    async def test_private_peer_review_and_approval(self):
        from home_mcp_server.finance import workflow_contract as flow
        from .workflow_probe import enable, reference, PENDING
        with TemporaryDirectory() as tmp:
            home = Household(tmp)
            home.start()
            enable(home)
            server = mcp_server(home.broker, lambda ctx: ctx.request.scope["actor"],
                                approval_for_request=lambda ctx: ctx.request.headers.get("x-finance-approval"))
            endpoint = ProbeEndpoint(None, server=server)
            peer = FinancePeer(URL, transport=httpx.ASGITransport(app=endpoint))
            token = home.sign(home.adults[0])
            endpoint.sessions["Bearer " + token] = token
            async with endpoint.manager.run():
                async with endpoint.client(token) as client:
                    tools = {tool.name: tool for tool in (await client.list_tools()).tools}
                    self.assertFalse(tools[flow.CONFIRM].annotations.readOnlyHint)
                    for name in flow.TOOLS:
                        Draft202012Validator.check_schema(tools[name].inputSchema)
                        Draft202012Validator.check_schema(tools[name].outputSchema)
                    plan = (await client.call_tool(flow.PLAN, {})).structuredContent
                    args = dict(currency="USD", revision=plan["revision"], change=PENDING)
                    review = (await client.call_tool(flow.PREPARE, args)).structuredContent
                    ref = reference(review)
                    denied = await client.call_tool(flow.CONFIRM, ref)
                    self.assertEqual(json.loads(denied.content[0].text), {"error": "approval_required"})
                reopened = await peer.call_tool(flow.REVIEW, ref, token)
                self.assertEqual(reopened["structuredContent"], review)
                proof = home.approvals.sign(home.adults[0], review["review_sha256"])
                receipt = await peer.call_tool(flow.CONFIRM, ref, token, approval=proof)
                self.assertEqual(receipt["structuredContent"]["remainder"], 170000)
                self.assertEqual(home.ledger.revision, 3)

    async def test_real_ledger_over_streamable_http(self):
        with TemporaryDirectory() as tmp:
            home = Household(tmp)
            home.start()
            server = mcp_server(home.broker, lambda ctx: ctx.request.scope["actor"])
            endpoint = ProbeEndpoint(None, server=server)
            peer = FinancePeer(URL, transport=httpx.ASGITransport(app=endpoint))
            async with endpoint.manager.run():
                for adult in home.adults:
                    envelope = home.sign(adult)
                    endpoint.sessions["Bearer " + envelope] = envelope
                    self.assertEqual({t["name"] for t in await peer.list_tools(envelope)},
                                     {DASHBOARD, EXPLAIN, PREVIEW})
                    async with endpoint.client(envelope) as client:
                        tools = (await client.list_tools()).tools
                        self.assertEqual({t.name for t in tools}, {DASHBOARD, EXPLAIN, PREVIEW})
                        for tool in tools:
                            self.assertTrue(tool.annotations.readOnlyHint)
                            args = {} if tool.name == DASHBOARD else {"revision": 2}
                            if tool.name == PREVIEW:
                                args.update(currency="USD", amount=100000)
                            response = await client.call_tool(tool.name, args)
                            self.assertFalse(response.isError)
                            Draft202012Validator(tool.outputSchema).validate(response.structuredContent)
                            expected = await home.broker.call_tool(tool.name, args, home.sign(adult))
                            self.assertEqual(response.structuredContent, expected["structuredContent"])
                            via_peer = await peer.call_tool(tool.name, args, envelope)
                            self.assertEqual(via_peer["structuredContent"], expected["structuredContent"])
                        denied = await client.call_tool(DASHBOARD, {"actor": "untrusted"})
                        self.assertEqual(json.loads(denied.content[0].text), {"error": "invalid_input"})
                async with endpoint.client("invalid") as client:
                    self.assertEqual((await client.list_tools()).tools, [])
                    self.assertTrue((await client.call_tool(DASHBOARD, {})).isError)
            self.assertEqual(home.ledger.revision, 2)

    async def test_discover_read_preview_prepare_confirm_reconnect(self):
        for schema in (*INPUTS.values(), *OUTPUTS.values()):
            Draft202012Validator.check_schema(schema)
        for who in ("alice", "bob"):
            ledger = SyntheticLedger()
            actor = getattr(ledger, who)
            endpoint = ProbeEndpoint(ledger)
            async with endpoint.manager.run():
                async with endpoint.client(actor) as client:
                    tools = (await client.list_tools()).tools
                    self.assertEqual({t.name for t in tools}, set(INPUTS))
                    self.assertEqual({t.name for t in tools if t.annotations.readOnlyHint}, {DASHBOARD, PREVIEW})
                    for example in EXAMPLES:
                        name, arguments = example["name"], example["arguments"]
                        if name == CONFIRM:
                            unapproved = await client.call_tool(name, arguments)
                            self.assertTrue(unapproved.isError)
                            self.assertEqual(json.loads(unapproved.content[0].text), {"error": "approval_required"})
                            self.assertEqual(ledger.revision, 1)
                            ledger.approve_for_test(actor, review)
                        response = await client.call_tool(name, arguments)
                        self.assertFalse(response.isError, response.content)
                        self.assertEqual(response.structuredContent, example["result"])
                        if name == PREPARE:
                            review = response.structuredContent
                    self.assertEqual(len(ledger.receipts), 1)
                async with endpoint.client(replace(actor, session_id=uuid4())) as fresh:
                    replay = await fresh.call_tool(CONFIRM, ARGS[CONFIRM])
                    self.assertEqual(replay.structuredContent, EXAMPLES[-1]["result"])
                    self.assertEqual(ledger.revision, 2)
                    dashboard = (await fresh.call_tool(DASHBOARD, {})).structuredContent
                    self.assertEqual(dashboard["breakdown"]["uncovered_pending"], 80000)
                    self.assertEqual(dashboard["remainder"], 170000)

    async def test_missing_credentials_and_denied_subject(self):
        ledger = SyntheticLedger()
        endpoint = ProbeEndpoint(ledger)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=endpoint), trust_env=False) as http:
            self.assertEqual((await http.post(URL)).status_code, 401)
            self.assertEqual((await http.post(URL, headers={"Authorization": "Bearer invalid"})).status_code, 401)
        async with endpoint.manager.run():
            async with endpoint.client(ledger.other) as denied:
                self.assertEqual((await denied.list_tools()).tools, [])
                for name in INPUTS:
                    result = await denied.call_tool(name, ARGS[name])
                    self.assertTrue(result.isError)
                    self.assertIsNone(result.structuredContent)
                    self.assertEqual(json.loads(result.content[0].text), {"error": "access_denied"})
            async with endpoint.client(ledger.alice) as client:
                result = await client.call_tool(PREPARE, dict(ARGS[PREPARE], actor="private-canary"))
                self.assertTrue(result.isError)
                self.assertEqual(json.loads(result.content[0].text), {"error": "invalid_input"})
        self.assertEqual(ledger.proposals, {})


class ContractTests(unittest.TestCase):
    def setUp(self):
        self.ledger = SyntheticLedger()
        self.actor = self.ledger.alice

    def call(self, name, actor=None, /, **changes):
        return self.ledger.call(actor or self.actor, name, dict(ARGS[name], **changes))

    def test_separate_sessions_require_same_subject_and_fresh_review(self):
        review = self.call(PREPARE)
        self.assertEqual(self.call(CONFIRM, self.ledger.bob), {"error": "access_denied"})
        with self.assertRaises(PermissionError):
            self.ledger.approve_for_test(self.ledger.bob, review)
        pwa = replace(self.actor, client_id="synthetic-pwa", session_id=uuid4())
        with self.assertRaises(PermissionError):
            self.ledger.approve_for_test(pwa, dict(review, amount=1))
        self.ledger.approve_for_test(pwa, review)
        self.assertEqual(self.call(CONFIRM), {"error": "approval_required"})
        self.assertEqual(self.call(CONFIRM, pwa), EXAMPLES[-1]["result"])
        self.assertEqual(self.call(CONFIRM, self.ledger.bob), {"error": "access_denied"})
        self.assertEqual(self.call(DASHBOARD, self.ledger.bob)["remainder"], 170000)

    def test_reauthorize_on_every_call_including_replay(self):
        review = self.call(PREPARE)
        self.ledger.approve_for_test(self.actor, review)
        for actor in (replace(self.actor, session_expires_at=NOW), replace(self.actor, membership_active=False),
                      replace(self.actor, membership_session_version=2), replace(self.actor, policy_version=2),
                      replace(self.actor, household_id=uuid4()), self.ledger.other):
            for name in INPUTS:
                self.assertEqual(self.call(name, actor), {"error": "access_denied"})
        grants = self.ledger.grants[self.actor.principal_id]
        grants.remove(CONFIRM)
        self.assertEqual(self.call(CONFIRM), {"error": "access_denied"})
        self.assertEqual(self.ledger.revision, 1)
        grants.add(CONFIRM)
        self.assertEqual(self.call(CONFIRM)["status"], "applied")
        grants.remove(DASHBOARD)
        self.assertEqual(self.call(CONFIRM), {"error": "access_denied"})
        self.assertEqual(len(self.ledger.receipts), 1)

    def test_read_only_grant_cannot_prepare_or_confirm(self):
        self.ledger.grants[self.actor.principal_id] = {DASHBOARD, PREVIEW}
        self.assertEqual(self.call(DASHBOARD), EXAMPLES[0]["result"])
        self.assertEqual(self.call(PREVIEW), EXAMPLES[1]["result"])
        for name in (PREPARE, CONFIRM):
            self.assertEqual(self.call(name), {"error": "access_denied"})
        self.assertFalse(self.ledger.proposals)
        self.assertFalse(self.ledger.receipts)

    def test_competing_reviews_do_not_spend_twice(self):
        first = self.call(PREPARE)
        second = self.call(PREPARE, self.ledger.bob, amount=90000)
        self.ledger.approve_for_test(self.actor, first)
        self.ledger.approve_for_test(self.ledger.bob, second)
        self.assertEqual(self.call(DASHBOARD), EXAMPLES[0]["result"])
        self.assertEqual(self.call(CONFIRM), EXAMPLES[3]["result"])
        result = self.call(CONFIRM, self.ledger.bob, proposal_id=second["proposal_id"])
        self.assertEqual(result, {"error": "revision_changed"})
        self.assertEqual(len(self.ledger.receipts), 1)
        self.assertEqual(self.call(DASHBOARD)["remainder"], 170000)

    def test_closed_inputs_and_untrusted_arguments(self):
        for name in INPUTS:
            for field in ("actor", "household", "approved", "provider_url", "sql"):
                self.assertEqual(self.call(name, **{field: "x"}), {"error": "invalid_input"})
            for field in ARGS[name]:
                args = ARGS[name].copy()
                del args[field]
                self.assertEqual(self.ledger.call(self.actor, name, args), {"error": "invalid_input"})
        for amount in (True, 1.0, -1, 0, 2**53, "1000"):
            self.assertEqual(self.call(PREPARE, amount=amount), {"error": "invalid_input"})
        for change in ({"currency": "EUR"}, {"kind": "pay"}, {"label": " "}, {"label": "x" * 81}):
            self.assertEqual(self.call(PREPARE, **change), {"error": "invalid_input"})
        self.assertEqual(self.ledger.call(self.actor, "finance_unknown", {}), {"error": "access_denied"})
        self.assertEqual(self.ledger.proposals, {})

    def test_expiry_and_stale_revision(self):
        review = self.call(PREPARE)
        self.ledger.approve_for_test(self.actor, review)
        self.ledger.now += timedelta(minutes=5)
        self.assertEqual(self.call(CONFIRM), {"error": "proposal_expired"})
        self.assertEqual(self.ledger.receipts, {})
        second = self.call(PREPARE)
        self.ledger.approve_for_test(self.actor, second)
        self.ledger.revision += 1
        for name in (PREVIEW, PREPARE, CONFIRM):
            args = {"proposal_id": second["proposal_id"]} if name == CONFIRM else {}
            self.assertEqual(self.call(name, **args), {"error": "revision_changed"})
        self.assertEqual(self.ledger.receipts, {})

    def test_review_blocks_changes_and_suppresses_figures(self):
        review = self.call(PREPARE)
        self.ledger.approve_for_test(self.actor, review)
        self.ledger.period = replace(self.ledger.period, stale=True, incomplete=True, net_pay=None,
                                     ambiguous_match=True, unresolved_expense=True,
                                     as_of=self.ledger.period.next_payday)
        for name in (DASHBOARD, PREVIEW):
            result = self.call(name)
            Draft202012Validator(OUTPUTS[name]).validate(result)
            self.assertEqual(result["reasons"], list(REVIEW_REASONS))
            self.assertEqual(result["status"], "review")
            for field in ("before", "after", "remainder"):
                self.assertIsNone(result.get(field))
        for name in (PREPARE, CONFIRM):
            self.assertEqual(self.call(name), {"error": "review_required"})
        self.assertEqual(self.ledger.revision, 1)
