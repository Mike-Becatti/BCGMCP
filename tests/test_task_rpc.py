from dataclasses import replace
from uuid import uuid4
import unittest

from tests.test_runtime_security import RuntimeFixture


class RecordingBroker:
    def __init__(self):
        self.calls = []

    def invoke(self, method, context, params, *, now):
        self.calls.append((method, context, params))
        return {"items": []}


class TaskRpcTests(unittest.TestCase):
    def fixture(self):
        fixture = RuntimeFixture()
        broker = RecordingBroker()
        fixture.runtime = replace(fixture.runtime, task_broker=broker)
        return fixture, broker

    def test_private_methods_require_verified_context_before_broker_access(self):
        for method, params in (
            ("home/tasks/list", {"connector": "todoist"}),
            ("home/tasks/options", {"tool_name": "todoist_update_daily_routine"}),
            ("home/proposals/create", {"tool_name": "todoist_update_daily_routine", "arguments": {}}),
            ("home/proposals/preview", {"proposal_id": str(uuid4())}),
            ("home/proposals/status", {"proposal_id": str(uuid4())}),
        ):
            with self.subTest(method=method):
                fixture, broker = self.fixture()
                self.assertEqual(fixture.request(method, params)["error"]["code"], -32602)
                self.assertEqual(broker.calls, [])

    def test_closed_inputs_reject_identity_payload_preview_and_unknown_fields(self):
        for key in ("principal_id", "owner_principal_id", "effective_payload", "preview", "is_write"):
            fixture, broker = self.fixture()
            result = fixture.request("home/proposals/create", {
                "tool_name": "todoist_update_daily_routine", "arguments": {},
                key: "forged", **fixture.meta(),
            })
            self.assertEqual(result["error"]["code"], -32602)
            self.assertEqual(broker.calls, [])

    def test_verified_model_free_request_passes_context_and_original_intent_only(self):
        fixture, broker = self.fixture()
        intent = {"task_id": "task123456", "content": "Original intent"}
        result = fixture.request("home/proposals/create", {
            "tool_name": "todoist_update_daily_routine", "arguments": intent,
            **fixture.meta(),
        })
        self.assertEqual(result["result"], {"items": []})
        self.assertIs(broker.calls[0][1], fixture.context)
        self.assertEqual(broker.calls[0][2], {
            "tool_name": "todoist_update_daily_routine", "arguments": intent,
        })
        self.assertNotIn("_meta", broker.calls[0][2])

    def test_unavailable_broker_fails_closed(self):
        fixture = RuntimeFixture()
        result = fixture.request("home/tasks/list", {"connector": "todoist", **fixture.meta()})
        self.assertEqual(result["error"]["code"], -32603)
        self.assertEqual(fixture.calls, [])

    def test_calendar_timezone_is_bounded_and_context_verified(self):
        for zone in ("../UTC", "/UTC", "America//New_York", "UTC\n", " UTC", "x" * 129, 5, None):
            with self.subTest(zone=zone):
                fixture, broker = self.fixture()
                result = fixture.request("home/tasks/list", {
                    "connector": "todoist", "calendar_timezone": zone, **fixture.meta(),
                })
                self.assertEqual(result["error"]["code"], -32602)
                self.assertEqual(broker.calls, [])
        fixture, broker = self.fixture()
        response = fixture.request("home/tasks/list", {
            "connector": "todoist", "calendar_timezone": "America/New_York", **fixture.meta(),
        })
        self.assertIn("result", response)
        self.assertEqual(broker.calls[0][2]["calendar_timezone"], "America/New_York")
        fixture, broker = self.fixture()
        self.assertIn("error", fixture.request("home/tasks/list", {
            "connector": "todoist", "calendar_timezone": "UTC",
        }))
        self.assertEqual(broker.calls, [])

    def test_rpc_methods_are_not_model_visible_tools(self):
        fixture, _ = self.fixture()
        tools = fixture.request("tools/list", fixture.meta())["result"]["tools"]
        self.assertFalse(any(tool["name"].startswith("home/") for tool in tools))

    def test_bad_proposal_ids_and_unknown_connectors_do_not_reach_broker(self):
        fixture, broker = self.fixture()
        for method, params in (
            ("home/proposals/status", {"proposal_id": "../forged"}),
            ("home/tasks/list", {"connector": "ynab"}),
            ("home/tasks/options", {"tool_name": ""}),
        ):
            self.assertEqual(fixture.request(method, {**params, **fixture.meta()})["error"]["code"], -32602)
        self.assertEqual(broker.calls, [])

    def test_broker_exception_does_not_expose_private_details(self):
        fixture, broker = self.fixture()
        def fail(*args, **kwargs):
            raise RuntimeError("PRIVATE provider facts")
        broker.invoke = fail
        result = fixture.request("home/tasks/list", {"connector": "todoist", **fixture.meta()})
        self.assertEqual(result["error"]["message"], "Task request failed.")

    def test_client_cannot_expand_or_disable_confirmation_expiry(self):
        for expiry in (0, -1, 601, True, None):
            fixture, broker = self.fixture()
            response = fixture.request("home/proposals/create", {
                "tool_name": "todoist_create_daily_routine", "arguments": {"content": "Synthetic"},
                "requested_ttl_seconds": expiry, **fixture.meta(),
            })
            self.assertEqual(response["error"]["code"], -32602)
            self.assertEqual(broker.calls, [])


if __name__ == "__main__":
    unittest.main()
