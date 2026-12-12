from __future__ import annotations

import json
from io import BytesIO
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading
import unittest
from unittest.mock import patch
from urllib.error import HTTPError, URLError
from uuid import UUID

from home_mcp_server.security.person_labels import PersonLabelDirectory
from home_mcp_server.todoist import (
    TodoistClient, TodoistSettings, call_todoist_tool, classify_todoist_task_person_labels,
)


class TodoistOwnershipTests(unittest.TestCase):
    person_alpha = UUID("00000000-0000-0000-0000-000000000001")
    person_beta = UUID("00000000-0000-0000-0000-000000000002")

    def setUp(self):
        self.directory = PersonLabelDirectory([
            ("PersonAlpha", self.person_alpha), ("PersonBeta", self.person_beta), ("PersonGamma", None),
        ])

    def test_one_known_person_returns_normalized_fact_without_network(self):
        task = {"labels": ["  PERSONBETA  "]}
        with patch("home_mcp_server.todoist.urlopen") as network:
            facts = classify_todoist_task_person_labels(task, self.directory.known_labels)
        self.assertEqual(facts, ("personbeta",))
        self.assertEqual(self.directory.owner_for_person_labels(facts), self.person_beta)
        network.assert_not_called()

    def test_canonical_unicode_normalization_is_used(self):
        directory = PersonLabelDirectory([("PersonCafé", self.person_beta)])
        self.assertEqual(
            classify_todoist_task_person_labels({"labels": [" PERSONCAFE\u0301 "]}, directory.known_labels),
            ("personcafé",),
        )

    def test_missing_unknown_mixed_and_category_labels_deny(self):
        for labels in ([], ["unknown"], ["morning"], ["PersonAlpha", "unknown person"],
                       ["PersonAlpha", "morning"],
                       ["PersonAlpha", "PersonBeta"], ["PersonBeta", "PersonGamma"],
                       ["PersonBeta", "personbeta"], ["PersonAlpha", "PersonAlpha"]):
            with self.subTest(labels=labels):
                self.assertIsNone(classify_todoist_task_person_labels({"labels": labels}, self.directory.known_labels))

    def test_known_person_without_app_principal_is_classified_but_has_no_owner(self):
        facts = classify_todoist_task_person_labels({"labels": ["PersonGamma"]}, self.directory.known_labels)
        self.assertEqual(facts, ("persongamma",))
        self.assertIsNone(self.directory.owner_for_person_labels(facts))

    def test_malformed_facts_deny(self):
        for task in (None, {}, {"labels": None}, {"labels": "PersonBeta"},
                     {"labels": ["PersonBeta", None]}, {"labels": ["PersonBeta", ""]},
                     {"labels": ["PersonBeta", "private\nlabel"]}):
            with self.subTest(task=task):
                self.assertIsNone(classify_todoist_task_person_labels(task, self.directory.known_labels))

    def test_category_never_establishes_owner_and_directory_is_not_mutated(self):
        before = dict(self.directory.owner_by_label)
        self.assertIsNone(classify_todoist_task_person_labels({"labels": ["chores"]}, self.directory.known_labels))
        self.assertEqual(dict(self.directory.owner_by_label), before)

    def test_unmapped_person_denies_with_empty_directory(self):
        self.assertIsNone(classify_todoist_task_person_labels({"labels": ["PersonAlpha"]}, frozenset()))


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
                "results": [
                    {
                        "id": "task123456",
                        "project_id": "project123456",
                        "content": "Feed chickens",
                        "labels": ["PersonAlpha chores"],
                    }
                ],
                "next_cursor": "cursor.part",
            },
            {
                "results": [
                    {
                        "id": "task234567",
                        "project_id": "project123456",
                        "content": "Take medicine",
                        "labels": ["PersonAlpha chores"],
                    }
                ],
                "next_cursor": None,
            },
        ]
        requests = []

        def fake_urlopen(request, timeout):
            requests.append(request)
            return FakeResponse(payloads[len(requests) - 1])

        with patch("home_mcp_server.todoist.urlopen", side_effect=fake_urlopen):
            result = self.client.list_tasks("PersonAlpha chores")

        self.assertEqual(len(result["tasks"]), 2)
        self.assertIn("project_id=project123456", requests[1].full_url)
        self.assertIn("label=PersonAlpha+chores", requests[1].full_url)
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
                "Feed chickens", "", ["PersonAlpha", "animals"], "every day at 7am", 1
            )

        self.assertEqual(result["task"]["id"], "task123456")
        self.assertEqual([request.method for request in requests], ["GET", "POST"])
        body = json.loads(requests[-1].data.decode("utf-8"))
        self.assertEqual(body["project_id"], "project123456")
        self.assertEqual(body["labels"], ["PersonAlpha", "animals"])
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

    def test_label_filter_is_enforced_when_upstream_returns_other_people(self):
        tasks = [
            {"id": "task123456", "project_id": "project123456", "labels": ["PersonBeta", "morning"]},
            {"id": "task234567", "project_id": "project123456", "labels": ["PersonAlpha"]},
            {"id": "task345678", "project_id": "project123456", "labels": []},
            {"id": "task456789", "project_id": "project123456", "labels": ["personbeta"]},
        ]
        responses = [
            FakeResponse({"id": "project123456", "name": "BCG Daily Routines"}),
            FakeResponse({"results": tasks, "next_cursor": None}),
        ]
        with patch("home_mcp_server.todoist.urlopen", side_effect=responses) as network:
            result = call_todoist_tool(
                self.client, "todoist_list_daily_routines", {"label": "PersonBeta"}
            )
        self.assertFalse(result["isError"])
        self.assertEqual([task["id"] for task in result["structuredContent"]["tasks"]], ["task123456"])
        self.assertNotIn("task234567", json.dumps(result))
        self.assertTrue(all(call.args[0].method == "GET" for call in network.call_args_list))

    def test_list_rejects_missing_or_duplicate_task_identity(self):
        valid = {"id": "task123456", "project_id": "project123456"}
        for tasks in ([{**valid, "id": ""}], [valid, valid], [{"project_id": "project123456"}]):
            with self.subTest(tasks=tasks):
                responses = [
                    FakeResponse({"id": "project123456", "name": "BCG Daily Routines"}),
                    FakeResponse({"results": tasks, "next_cursor": None}),
                ]
                with patch("home_mcp_server.todoist.urlopen", side_effect=responses):
                    result = call_todoist_tool(self.client, "todoist_list_daily_routines", {})
                self.assertTrue(result["isError"])
                self.assertNotIn("structuredContent", result)

    def test_filtered_list_rejects_malformed_labels(self):
        for labels in (None, "PersonBeta", ["PersonBeta", 7]):
            with self.subTest(labels=labels):
                responses = [
                    FakeResponse({"id": "project123456", "name": "BCG Daily Routines"}),
                    FakeResponse({"results": [{
                        "id": "task123456", "project_id": "project123456", "labels": labels,
                    }], "next_cursor": None}),
                ]
                with patch("home_mcp_server.todoist.urlopen", side_effect=responses):
                    result = call_todoist_tool(
                        self.client, "todoist_list_daily_routines", {"label": "PersonBeta"}
                    )
                self.assertEqual(result["content"][0]["text"], "todoist.invalid_task_labels")

    def test_list_rejects_repeated_pagination_cursor_without_retry(self):
        responses = [
            FakeResponse({"id": "project123456", "name": "BCG Daily Routines"}),
            FakeResponse({"results": [], "next_cursor": "same-cursor"}),
            FakeResponse({"results": [], "next_cursor": "same-cursor"}),
        ]
        with patch("home_mcp_server.todoist.urlopen", side_effect=responses) as network:
            result = call_todoist_tool(self.client, "todoist_list_daily_routines", {})
        self.assertEqual(result["content"][0]["text"], "todoist.invalid_pagination_cursor")
        self.assertEqual(network.call_count, 3)

    def test_redirect_does_not_forward_credentials_or_fetch_destination(self):
        requests = []

        class RedirectHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                requests.append(self.path)
                self.send_response(302)
                self.send_header("Location", "/private?token=do-not-follow")
                self.end_headers()

            def log_message(self, format, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), RedirectHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with patch("home_mcp_server.todoist.TODOIST_API_URL", f"http://127.0.0.1:{server.server_port}"):
                result = call_todoist_tool(self.client, "todoist_list_daily_routines", {})
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)
        self.assertEqual(requests, ["/projects/project123456"])
        self.assertEqual(result["content"][0]["text"], "todoist.upstream_http_error status=302")
        self.assertNotIn("do-not-follow", json.dumps(result))

    def test_network_timeout_is_sanitized(self):
        with patch("home_mcp_server.todoist.urlopen", side_effect=TimeoutError("Private token=secret")):
            result = call_todoist_tool(self.client, "todoist_list_daily_routines", {})
        self.assertEqual(result["content"][0]["text"], "todoist.upstream_unavailable")

    def test_list_rejects_task_from_another_project(self):
        payloads = [
            {"id": "project123456", "name": "BCG Daily Routines"},
            {
                "results": [
                    {"id": "task123456", "project_id": "otherproject123", "content": "Private"}
                ],
                "next_cursor": None,
            },
        ]
        requests = []

        def fake_urlopen(request, timeout):
            requests.append(request)
            return FakeResponse(payloads[len(requests) - 1])

        with patch("home_mcp_server.todoist.urlopen", side_effect=fake_urlopen):
            result = call_todoist_tool(self.client, "todoist_list_daily_routines", {})

        self.assertTrue(result["isError"])
        self.assertEqual(result["content"][0]["text"], "todoist.scope_mismatch reason=task_project")
        self.assertEqual([request.method for request in requests], ["GET", "GET"])

    def test_create_rejects_wrong_project_response(self):
        payloads = [
            {"id": "project123456", "name": "BCG Daily Routines"},
            {"id": "task123456", "project_id": "otherproject123", "content": "Private"},
        ]
        requests = []

        def fake_urlopen(request, timeout):
            requests.append(request)
            return FakeResponse(payloads[len(requests) - 1])

        with patch("home_mcp_server.todoist.urlopen", side_effect=fake_urlopen):
            result = call_todoist_tool(
                self.client,
                "todoist_create_daily_routine",
                {"content": "Private", "due_string": "every day"},
            )

        self.assertTrue(result["isError"])
        self.assertEqual(
            result["content"][0]["text"],
            "todoist.scope_mismatch reason=created_task_project",
        )
        self.assertEqual([request.method for request in requests], ["GET", "POST"])

    def test_reopen_rejects_other_project_before_post(self):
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
                "todoist_reopen_daily_routine",
                {"task_id": "task123456"},
            )

        self.assertTrue(result["isError"])
        self.assertIn("not in the configured", result["content"][0]["text"])
        self.assertEqual([request.method for request in requests], ["GET", "GET"])

    def test_reopen_verifies_project_before_post(self):
        payloads = [
            {"id": "project123456", "name": "BCG Daily Routines"},
            {"id": "task123456", "project_id": "project123456"},
            None,
        ]
        requests = []

        def fake_urlopen(request, timeout):
            requests.append(request)
            return FakeResponse(payloads[len(requests) - 1])

        with patch("home_mcp_server.todoist.urlopen", side_effect=fake_urlopen):
            result = call_todoist_tool(
                self.client,
                "todoist_reopen_daily_routine",
                {"task_id": "task123456"},
            )

        self.assertFalse(result["isError"])
        self.assertEqual(
            [request.method for request in requests],
            ["GET", "GET", "POST"],
        )

    def test_http_and_url_errors_are_redacted(self):
        raw_body = b'<html>token=syntheticTodoistToken1234567890&name=Private Person</html>'
        http_error = HTTPError(
            "https://api.todoist.com/private?token=syntheticTodoistToken1234567890",
            503,
            "private upstream message",
            None,
            BytesIO(raw_body),
        )
        with patch("home_mcp_server.todoist.urlopen", side_effect=http_error):
            result = call_todoist_tool(self.client, "todoist_get_daily_routines_snapshot", {})

        message = result["content"][0]["text"]
        self.assertEqual(message, "todoist.upstream_http_error status=503")
        for secret in (
            "syntheticTodoistToken1234567890",
            "Private Person",
            "<html>",
            "private upstream",
        ):
            self.assertNotIn(secret, message)

        with patch(
            "home_mcp_server.todoist.urlopen",
            side_effect=URLError(
                "https://private.invalid/?token=syntheticTodoistToken1234567890 Private Person"
            ),
        ):
            result = call_todoist_tool(self.client, "todoist_get_daily_routines_snapshot", {})
        self.assertEqual(result["content"][0]["text"], "todoist.upstream_unavailable")


if __name__ == "__main__":
    unittest.main()
