from __future__ import annotations

import json
import unittest
from unittest.mock import patch

from home_mcp_server.todoist import TodoistClient, TodoistSettings, call_todoist_tool


class FakeResponse:
    def __init__(self, payload=None):
        self.payload = payload

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        return False

    def read(self):
        if self.payload is None:
            return b""
        return json.dumps(self.payload).encode("utf-8")


class TodoistClientTests(unittest.TestCase):
    def setUp(self):
        self.settings = TodoistSettings(
            token="syntheticTodoistToken1234567890",
            project_id="project123456",
            project_name="BCG Daily Routines",
            timeout_seconds=2,
            access="read-write",
        )
        self.client = TodoistClient(self.settings)

    def test_snapshot_uses_fixed_project_and_bearer_header(self):
        payloads = [
            {"id": "project123456", "name": "BCG Daily Routines"},
            {
                "results": [{"id": "user123456", "name": "BCG MCP"}],
                "next_cursor": None,
            },
        ]
        requests = []

        def fake_urlopen(request, timeout):
            requests.append((request, timeout))
            return FakeResponse(payloads[len(requests) - 1])

        with patch("home_mcp_server.todoist.urlopen", side_effect=fake_urlopen):
            result = self.client.project_snapshot()

        self.assertEqual(result["project"]["name"], "BCG Daily Routines")
        self.assertEqual(result["collaborators"][0]["name"], "BCG MCP")
        self.assertEqual([request.method for request, _ in requests], ["GET", "GET"])
        for request, timeout in requests:
            self.assertEqual(timeout, 2)
            self.assertTrue(request.full_url.startswith("https://api.todoist.com/api/v1/"))
            self.assertNotIn("syntheticTodoistToken", request.full_url)
            self.assertEqual(
                request.get_header("Authorization"),
                "Bearer syntheticTodoistToken1234567890",
            )

    def test_task_listing_paginates_inside_fixed_project_and_filters_label(self):
        payloads = [
            {"id": "project123456", "name": "BCG Daily Routines"},
            {
                "results": [{"id": "task123456", "content": "Feed chickens"}],
                "next_cursor": "cursor.part",
            },
            {
                "results": [{"id": "task234567", "content": "Take medicine"}],
                "next_cursor": None,
            },
        ]
        requests = []

        def fake_urlopen(request, timeout):
            requests.append(request)
            return FakeResponse(payloads[len(requests) - 1])

        with patch("home_mcp_server.todoist.urlopen", side_effect=fake_urlopen):
            result = self.client.list_tasks("Mike chores")

        self.assertEqual(len(result["tasks"]), 2)
        self.assertIn("project_id=project123456", requests[1].full_url)
        self.assertIn("label=Mike+chores", requests[1].full_url)
        self.assertIn("limit=200", requests[1].full_url)
        self.assertIn("cursor=cursor.part", requests[2].full_url)

    def test_create_task_verifies_project_and_forces_project_id(self):
        payloads = [
            {"id": "project123456", "name": "BCG Daily Routines"},
            {
                "id": "task123456",
                "project_id": "project123456",
                "content": "Feed chickens",
            },
        ]
        requests = []

        def fake_urlopen(request, timeout):
            requests.append(request)
            return FakeResponse(payloads[len(requests) - 1])

        with patch("home_mcp_server.todoist.urlopen", side_effect=fake_urlopen):
            result = self.client.create_task(
                "Feed chickens", "", ["Mike", "animals"], "every day at 7am", 1
            )

        self.assertEqual(result["task"]["id"], "task123456")
        self.assertEqual([request.method for request in requests], ["GET", "POST"])
        body = json.loads(requests[-1].data.decode("utf-8"))
        self.assertEqual(body["project_id"], "project123456")
        self.assertEqual(body["labels"], ["Mike", "animals"])
        self.assertEqual(body["due_string"], "every day at 7am")

    def test_other_project_task_is_rejected_before_mutation(self):
        payloads = [
            {"id": "project123456", "name": "BCG Daily Routines"},
            {"id": "task123456", "project_id": "otherproject123"},
        ]
        requests = []

        def fake_urlopen(request, timeout):
            requests.append(request)
            return FakeResponse(payloads[len(requests) - 1])

        with patch("home_mcp_server.todoist.urlopen", side_effect=fake_urlopen):
            result = call_todoist_tool(
                self.client,
                "todoist_complete_daily_routine",
                {"task_id": "task123456"},
            )

        self.assertTrue(result["isError"])
        self.assertIn("not in the configured", result["content"][0]["text"])
        self.assertEqual([request.method for request in requests], ["GET", "GET"])

    def test_complete_uses_close_so_recurring_task_advances(self):
        payloads = [
            {"id": "project123456", "name": "BCG Daily Routines"},
            {
                "id": "task123456",
                "project_id": "project123456",
                "content": "Feed chickens",
                "due": {"is_recurring": True, "string": "every day"},
            },
            None,
        ]
        requests = []

        def fake_urlopen(request, timeout):
            requests.append(request)
            return FakeResponse(payloads[len(requests) - 1])

        with patch("home_mcp_server.todoist.urlopen", side_effect=fake_urlopen):
            result = self.client.complete_task("task123456")

        self.assertTrue(result["completed"])
        self.assertEqual(requests[-1].method, "POST")
        self.assertTrue(requests[-1].full_url.endswith("/tasks/task123456/close"))

    def test_read_only_configuration_rejects_writes_before_network(self):
        client = TodoistClient(
            TodoistSettings(
                "syntheticTodoistToken1234567890",
                "project123456",
                "BCG Daily Routines",
                2,
                "read-only",
            )
        )
        with patch("home_mcp_server.todoist.urlopen") as mocked:
            result = call_todoist_tool(
                client,
                "todoist_create_daily_routine",
                {"content": "Denied", "due_string": "every day"},
            )
        self.assertTrue(result["isError"])
        mocked.assert_not_called()

    def test_invalid_configuration_and_tmp_ids_are_rejected(self):
        with self.assertRaises(ValueError):
            TodoistSettings("token\r\nInjected", "project123456").validate()
        with self.assertRaises(ValueError):
            TodoistSettings("syntheticTodoistToken1234567890", "tmp-project123").validate()
        result = call_todoist_tool(
            self.client,
            "todoist_complete_daily_routine",
            {"task_id": "tmp-task123456"},
        )
        self.assertTrue(result["isError"])


if __name__ == "__main__":
    unittest.main()
