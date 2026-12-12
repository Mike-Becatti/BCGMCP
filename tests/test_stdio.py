from __future__ import annotations

import json
import os
import socket
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any


PROJECT_ROOT = Path(__file__).resolve().parents[1]


class SyntheticYnabHandler(BaseHTTPRequestHandler):
    requests: list[tuple[str, str]] = []

    def do_GET(self) -> None:
        type(self).requests.append(("GET", self.path))
        responses: dict[str, dict[str, Any]] = {
            "/plans/plan-1": {"data": {"plan": {"id": "plan-1", "name": "Synthetic plan"}}},
            "/plans": {
                "data": {
                    "plans": [{"id": "plan-1", "name": "Synthetic plan"}],
                    "default_plan": {"id": "plan-1", "name": "Synthetic plan"},
                }
            },
            "/plans/plan-1/categories": {
                "data": {
                    "category_groups": [
                        {
                            "id": "group-1",
                            "name": "Synthetic group",
                            "categories": [{"id": "cat-1", "name": "Rent"}],
                        }
                    ],
                    "server_knowledge": 7,
                }
            },
            "/plans/plan-1/months/2026-12-01": {
                "data": {
                    "month": {
                        "month": "2026-12-01",
                        "note": "Synthetic only",
                        "income": 2500000,
                        "budgeted": 2000000,
                        "activity": -2012500,
                        "to_be_budgeted": 500000,
                        "age_of_money": 42,
                        "categories": [
                            {
                                "id": "cat-1",
                                "category_group_name": "Synthetic group",
                                "name": "Rent",
                                "budgeted": 2000000,
                                "activity": -2012500,
                                "balance": -12500,
                                "hidden": False,
                                "deleted": False,
                            }
                        ],
                    },
                    "server_knowledge": 8,
                }
            },
        }
        payload = responses.get(self.path)
        if payload is None:
            self.send_error(404)
            return
        body = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        type(self).requests.append(("POST", self.path))
        self.send_error(405)

    def log_message(self, format: str, *args: Any) -> None:
        pass


class McpProcess:
    def __init__(
        self,
        upstream_url: str,
        extra_environment: dict[str, str] | None = None,
        gateway_alias: bool = False,
        omit_profile: bool = False,
    ) -> None:
        environment = os.environ.copy()
        environment["HOME_MCP_YNAB_BACKEND"] = "local-api"
        if omit_profile:
            environment.pop("HOME_MCP_PROFILE", None)
        else:
            environment["HOME_MCP_PROFILE"] = "owner"
        environment["HOME_MCP_YNAB_SCOPE_FILE"] = str(PROJECT_ROOT / "tests/fixtures/ynab-scope.json")
        environment["HOME_MCP_YNAB_SYNTHETIC"] = "1"
        environment["HOME_MCP_YNAB_TEST_URL"] = upstream_url
        environment["YNAB_PAT"] = "synthetic-ynab-only"
        environment["YNAB_TIMEOUT_SECONDS"] = "0.25"
        # Keep this YNAB-only integration test independent from any ignored
        # developer credentials in the workspace's local .env file.
        environment["HOME_MCP_SKIP_LOCAL_ENV_FILE"] = "1"
        if extra_environment:
            environment.update(extra_environment)
        self.process = subprocess.Popen(
            [
                "powershell.exe",
                "-NoLogo",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(PROJECT_ROOT / "run.ps1"),
                *(["-Gateway"] if gateway_alias else []),
            ],
            cwd=PROJECT_ROOT,
            env=environment,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

    def request(self, request_id: int, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        assert self.process.stdin is not None
        assert self.process.stdout is not None
        message: dict[str, Any] = {"jsonrpc": "2.0", "id": request_id, "method": method}
        if params is not None:
            message["params"] = params
        self.process.stdin.write(json.dumps(message) + "\n")
        self.process.stdin.flush()
        line = self.process.stdout.readline()
        if not line:
            stderr = self.process.stderr.read() if self.process.stderr else ""
            raise AssertionError(f"MCP server exited without a response: {stderr}")
        return json.loads(line)

    def close(self) -> None:
        if self.process.stdin:
            self.process.stdin.close()
        try:
            self.process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            self.process.terminate()
            self.process.wait(timeout=2)
        if self.process.stdout:
            self.process.stdout.close()
        if self.process.stderr:
            self.process.stderr.close()


class McpStdioTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        SyntheticYnabHandler.requests = []
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), SyntheticYnabHandler)
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()
        host, port = cls.httpd.server_address
        cls.upstream_url = f"http://{host}:{port}"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.thread.join(timeout=2)

    def setUp(self) -> None:
        SyntheticYnabHandler.requests.clear()
        self.mcp = McpProcess(self.upstream_url)

    def tearDown(self) -> None:
        self.mcp.close()

    def call_tool(self, request_id: int, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        response = self.mcp.request(
            request_id,
            "tools/call",
            {"name": name, "arguments": arguments},
        )
        return response["result"]

    def test_entry_point_initializes_and_lists_only_three_read_only_tools(self) -> None:
        initialized = self.mcp.request(
            1,
            "initialize",
            {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}},
        )
        self.assertEqual(initialized["result"]["serverInfo"]["name"], "home-mcp-server")

        listed = self.mcp.request(2, "tools/list")
        tools = listed["result"]["tools"]
        self.assertEqual(
            [tool["name"] for tool in tools],
            ["ynab_list_plans", "ynab_list_categories", "ynab_get_month_summary"],
        )
        self.assertTrue(all(tool["annotations"]["readOnlyHint"] for tool in tools))
        self.assertTrue(all(not tool["annotations"]["destructiveHint"] for tool in tools))

    def test_tools_use_only_fixed_get_routes_and_preserve_signed_available(self) -> None:
        plans = self.call_tool(1, "ynab_list_plans", {})
        self.assertFalse(plans["isError"])
        self.assertEqual(plans["structuredContent"]["plans"][0]["name"], "Synthetic plan")

        categories = self.call_tool(2, "ynab_list_categories", {"plan_id": "plan-1"})
        self.assertFalse(categories["isError"])
        self.assertEqual(categories["structuredContent"]["category_groups"][0]["name"], "Synthetic group")

        summary = self.call_tool(
            3,
            "ynab_get_month_summary",
            {"plan_id": "plan-1", "month": "2026-12-01"},
        )
        self.assertFalse(summary["isError"])
        rent = summary["structuredContent"]["categories"][0]
        self.assertEqual(rent["available_milliunits"], -12500)
        self.assertEqual(rent["available_units"], "-12.500")
        self.assertEqual(
            SyntheticYnabHandler.requests,
            [
                ("GET", "/plans/plan-1"),
                ("GET", "/plans/plan-1/categories"),
                ("GET", "/plans/plan-1/months/2026-12-01"),
            ],
        )

    def test_unavailable_upstream_is_a_tool_error_and_server_stays_alive(self) -> None:
        self.mcp.close()
        with socket.socket() as unused:
            unused.bind(("127.0.0.1", 0))
            port = unused.getsockname()[1]
        self.mcp = McpProcess(f"http://127.0.0.1:{port}")

        result = self.call_tool(1, "ynab_list_plans", {})
        self.assertTrue(result["isError"])
        self.assertIn("YNAB API is unavailable", result["content"][0]["text"])
        self.assertEqual(self.mcp.request(2, "ping")["result"], {})

    def test_path_shaping_arguments_are_rejected_before_any_upstream_call(self) -> None:
        result = self.call_tool(
            1,
            "ynab_get_month_summary",
            {"plan_id": "../../write-route", "month": "2026-12-01"},
        )
        self.assertTrue(result["isError"])
        self.assertEqual(SyntheticYnabHandler.requests, [])

    def test_other_plan_is_rejected_before_any_upstream_request(self):
        for index, plan in enumerate(("other-plan", "plan-1%2f..%2fother-plan")):
            result = self.call_tool(index + 1, "ynab_list_categories", {"plan_id": plan})
            self.assertTrue(result["isError"])
        result = self.call_tool(3, "ynab_get_month_summary", {"plan_id": "other-plan", "month": "current"})
        self.assertTrue(result["isError"])
        self.assertEqual(SyntheticYnabHandler.requests, [])

    def test_sentinels_and_omitted_plan_resolve_to_the_locked_id(self):
        for index, arguments in enumerate(({}, {"plan_id": "last-used"}, {"plan_id": "default"})):
            result = self.call_tool(index + 1, "ynab_list_categories", arguments)
            self.assertFalse(result["isError"])
        self.assertEqual(SyntheticYnabHandler.requests, [("GET", "/plans/plan-1/categories")] * 3)

    def test_tool_schema_advertises_only_the_locked_id(self):
        tools = self.mcp.request(1, "tools/list")["result"]["tools"]
        for tool in tools[1:]:
            field = tool["inputSchema"]["properties"]["plan_id"]
            self.assertEqual(field["enum"], ["plan-1"])
            self.assertEqual(field["default"], "plan-1")

    def test_family_launcher_requires_canonical_security_factory_before_stdio(self):
        self.mcp.close()
        self.mcp = McpProcess(self.upstream_url, {
            "HOME_MCP_PROFILE": "family", "YNAB_PAT": "",
            "HOME_MCP_YNAB_SCOPE_FILE": "missing-synthetic-scope.json",
        })
        with self.assertRaisesRegex(AssertionError, "HOME_MCP_SECURITY_FACTORY is required"):
            self.mcp.request(1, "tools/list")
        self.assertEqual(SyntheticYnabHandler.requests, [])

    def test_family_stdio_verifies_context_and_never_registers_or_dispatches_ynab(self):
        self.mcp.close()
        with tempfile.TemporaryDirectory() as directory:
            self.mcp = McpProcess(self.upstream_url, {
                "HOME_MCP_PROFILE": "family",
                "HOME_MCP_SECURITY_FACTORY": (
                    "tests.runtime_security_factory:create_family_security"
                ),
                "HOME_MCP_SECURITY_DATABASE": str(Path(directory) / "security.sqlite3"),
                "HOME_MCP_TODOIST_TOKEN": "syntheticTodoistToken1234567890",
                "HOME_MCP_TODOIST_PROJECT_ID": "project123456",
                "HOME_MCP_TODOIST_PROJECT_NAME": "BCG Daily Routines",
                "HOME_MCP_TODOIST_ACCESS": "read-only",
            })
            denied = self.mcp.request(1, "tools/list")
            self.assertEqual(denied["error"]["code"], -32602)
            metadata = {
                "_meta": {
                    "com.becatti.bcgmcp/request-context": "synthetic-context-envelope"
                }
            }
            tools = self.mcp.request(2, "tools/list", metadata)["result"]["tools"]
            names = [tool["name"] for tool in tools]
            self.assertTrue(names)
            self.assertTrue(all(name.startswith("todoist_") for name in names))
            self.assertFalse(any(name.startswith("ynab_") for name in names))
            forged = self.mcp.request(3, "tools/call", {
                "name": "ynab_list_plans", "arguments": {}, **metadata,
            })["result"]
            self.assertTrue(forged["isError"])
            self.assertEqual(SyntheticYnabHandler.requests, [])

    def test_deprecated_gateway_flag_runs_same_stdio_server(self):
        self.mcp.close()
        self.mcp = McpProcess(self.upstream_url, gateway_alias=True)
        self.assertFalse(self.call_tool(1, "ynab_list_plans", {})["isError"])
        self.assertEqual(SyntheticYnabHandler.requests, [("GET", "/plans/plan-1")])

    def test_run_script_preserves_owner_default_when_profile_is_omitted(self):
        self.mcp.close()
        self.mcp = McpProcess(self.upstream_url, omit_profile=True)
        result = self.call_tool(1, "ynab_list_plans", {})
        self.assertFalse(result["isError"])
        self.assertEqual(SyntheticYnabHandler.requests, [("GET", "/plans/plan-1")])

    def test_todoist_catalog_is_registered_only_when_explicitly_configured(self):
        self.mcp.close()
        self.mcp = McpProcess(
            self.upstream_url,
            {
                "HOME_MCP_TODOIST_TOKEN": "syntheticTodoistToken1234567890",
                "HOME_MCP_TODOIST_PROJECT_ID": "project123456",
                "HOME_MCP_TODOIST_PROJECT_NAME": "BCG Daily Routines",
                "HOME_MCP_TODOIST_ACCESS": "read-write",
            },
        )
        tools = self.mcp.request(1, "tools/list")["result"]["tools"]
        todoist_tools = [tool for tool in tools if tool["name"].startswith("todoist_")]
        self.assertEqual(
            [tool["name"] for tool in todoist_tools],
            [
                "todoist_get_daily_routines_snapshot",
                "todoist_list_daily_routines",
                "todoist_create_daily_routine",
                "todoist_update_daily_routine",
                "todoist_complete_daily_routine",
                "todoist_reopen_daily_routine",
            ],
        )
        self.assertTrue(todoist_tools[0]["annotations"]["readOnlyHint"])
        self.assertFalse(todoist_tools[-1]["annotations"]["readOnlyHint"])


if __name__ == "__main__":
    unittest.main()
