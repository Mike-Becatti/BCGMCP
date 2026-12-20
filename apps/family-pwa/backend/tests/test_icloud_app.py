"""Offline app through the real MCP dispatcher, with simulated identity and CalDAV."""
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

from tests import test_icloud_broker as fixtures
from home_mcp_server.security.factories import CanonicalPwaSecurityGateway


class OwnerApp(unittest.TestCase):
    def test_calendar_review_and_confirmation(self):
        from fastapi.testclient import TestClient
        from family_pwa.config import Settings
        from family_pwa.main import create_app
        from family_pwa.security import Actor

        h = fixtures.OwnerEvents()
        h.setUp()
        self.addCleanup(h.doCleanups)
        current = h.actor

        class Peer:
            async def task_request(self, method, params, context_envelope):
                return h.rpc(method, params, current)["result"]

            async def call_tool(self, name, arguments, context_envelope, proposal_evidence=None):
                proof = SimpleNamespace(evidence=proposal_evidence) if proposal_evidence else None
                return h.rpc("tools/call", {"name": name, "arguments": arguments}, current, proof)["result"]

        gateway = object.__new__(CanonicalPwaSecurityGateway)
        gateway._kernel = h.runtime.security.kernel
        gateway._proposals = h.proposals
        gateway._actor_context = lambda actor: actor.request_context
        gateway.authenticate = lambda request: Actor(current, "valid-context", str(current.principal_id),
                                                     "test@example.test", "Test", "kid")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        settings = Settings("test", Path(tmp.name), None, None, None, None, None, "test", ("unused",), 600, 1)
        app = create_app(settings, security=gateway, mcp=Peer())
        with TestClient(app, base_url="https://synthetic.test") as client:
            url = "/api/icloud/events"
            op = client.get("/openapi.json").json()["paths"][url]["get"]
            self.assertTrue(op["security"])
            shared = "/api/icloud/shared"
            self.assertTrue(client.get("/openapi.json").json()["paths"][shared]["get"]["security"])
            self.assertTrue(any(p["name"] == "day" and p["required"] for p in op["parameters"]))
            self.assertTrue(client.get("/api/me").json()["capabilities"]["icloud"])
            day = url + "?day=2026-03-07"
            self.assertEqual(client.get(day + "&owner=other").status_code, 422)
            read = client.get(day)
            self.assertEqual(read.json()["events"], [])
            self.assertIn("no-store", read.headers["Cache-Control"])
            base = "/api/task-proposals"
            csrf = {"X-Home-PWA-CSRF": "1"}
            body = {"tool_name": fixtures.CREATE, "arguments": {
                "title": "Game", "start": "2026-03-07", "end": "2026-03-08"}}
            self.assertEqual(client.post(base, json=body).status_code, 403)
            response = client.post(base, headers=csrf, json=body)
            self.assertEqual(response.status_code, 200, response.text)
            review = response.json()
            confirm = base + "/" + review["proposal_id"] + "/confirm"
            data = {"binding_sha256": review["binding_sha256"]}
            self.assertEqual(client.post(confirm, json=data).status_code, 403)
            current = h.other
            self.assertEqual(client.get(day).status_code, 403)
            self.assertIn(client.post(confirm, headers=csrf, json=data).status_code, (403, 404))
            self.assertFalse(h.apple.calls)
            current = h.actor
            saved = client.post(confirm, headers=csrf, json=data)
            self.assertEqual(saved.status_code, 200, saved.text)
            self.assertEqual(saved.json()["state"], "succeeded")
            self.assertEqual(client.get(day).json()["events"][0]["title"], "Game")
            self.assertEqual(len(h.apple.calls), 1)
            current = h.other
            current = h.parent
            self.assertNotIn("icloud", client.get("/api/me").json()["capabilities"])
            self.assertEqual(client.get(day).status_code, 403)
            h.apple.seed("protected", "SUMMARY:AW")
            h.apple.seed("secret", "SUMMARY:Hidden\nCLASS:PRIVATE")
            result = client.get(shared + "?day=2026-03-07")
            self.assertEqual(result.status_code, 200)
            entry, = result.json()["events"]
            self.assertEqual(entry["title"], "Game")
            self.assertNotIn("event_id", entry)
            self.assertFalse(entry["mine"])
            self.assertIn("no-store", result.headers["Cache-Control"])
