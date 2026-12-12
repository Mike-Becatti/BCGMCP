import json
import os
import subprocess
import sys
import shutil
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from tests.test_stdio import McpProcess, PROJECT_ROOT


class OfficialStdioTests(unittest.TestCase):
    def start(self, access="read-only", upstream_access="read-write", broken=False, command=None, timeout_seconds=2):
        environment = os.environ.copy()
        environment.update({
            "HOME_MCP_YNAB_BACKEND": "official", "HOME_MCP_YNAB_ACCESS": access,
            "SYNTHETIC_ACCESS": upstream_access, "HOME_MCP_YNAB_TIMEOUT_SECONDS": str(timeout_seconds),
            "HOME_MCP_YNAB_BRIDGE_COMMAND": json.dumps(command or (
                [sys.executable, "-c", "raise SystemExit(1)"] if broken else
                [sys.executable, str(Path(__file__).with_name("synthetic_mcp.py"))])),
        })
        peer = McpProcess.__new__(McpProcess)
        peer.process = subprocess.Popen(
            [sys.executable, "-m", "tests.official_entry"],
            cwd=PROJECT_ROOT, env=environment, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True, encoding="utf-8",
        )
        self.addCleanup(peer.close)
        return peer

    def test_installed_isolated_bridge_with_synthetic_http_mcp(self):
        node = shutil.which("node")
        bridge = PROJECT_ROOT / "node_modules/mcp-remote/dist/proxy.js"
        if not node or not bridge.is_file():
            self.skipTest("npm ci and Node.js required for bridge transport test")
        requests = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                requests.append(request)
                if "id" not in request:
                    self.send_response(202)
                    self.end_headers()
                    return
                method = request["method"]
                if method == "initialize":
                    result = {"protocolVersion": request["params"]["protocolVersion"],
                              "capabilities": {"tools": {}}, "serverInfo": {"name": "synthetic-http", "version": "1"}}
                elif method == "tools/list":
                    result = {"tools": [{"name": "create_transaction", "inputSchema": {"type": "object"}}]}
                else:
                    result = {"content": [{"type": "text", "text": "Synthetic mutation"}],
                              "structuredContent": request["params"]["arguments"], "isError": False}
                body = json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": result}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                self.send_response(405)
                self.end_headers()

            def log_message(self, *args):
                pass

        httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(lambda: (httpd.shutdown(), httpd.server_close(), thread.join(timeout=2)))
        peer = self.start("read-write", command=[node, str(bridge),
                          f"http://127.0.0.1:{httpd.server_port}/mcp", "--allow-http",
                          "--no-oauth", "--transport", "http-only", "--silent"],
                          # Include Node/module startup time on a busy development host.
                          timeout_seconds=10)
        arguments = {"memo": "Offline test only", "amount": -12.5}
        result = peer.request(1, "tools/call", {"name": "ynab_create_transaction", "arguments": arguments})["result"]
        self.assertFalse(result.get("isError", False), result)
        self.assertEqual(result.get("structuredContent"), arguments)
        mutations = [r for r in requests if r.get("method") == "tools/call"]
        self.assertEqual(len(mutations), 1)
        self.assertEqual(mutations[0]["params"]["name"], "create_transaction")

    def test_read_only_filters_and_blocks_write_even_if_upstream_offers_it(self):
        peer = self.start()
        peer.request(1, "initialize", {"protocolVersion": "2025-06-18"})
        tools = peer.request(2, "tools/list")["result"]["tools"]
        self.assertEqual([t["name"] for t in tools], ["ynab_list_plans", "ynab_list_current_month"])
        self.assertTrue(all(t["annotations"]["readOnlyHint"] for t in tools))
        result = peer.request(3, "tools/call", {"name": "ynab_create_transaction", "arguments": {}})["result"]
        self.assertTrue(result["isError"])
        read = peer.request(4, "tools/call", {"name": "ynab_list_current_month", "arguments": {}})["result"]
        self.assertEqual(read["structuredContent"]["available"], -12.5)

    def test_read_write_preserves_schema_arguments_and_result(self):
        peer = self.start("read-write")
        tools = peer.request(1, "tools/list")["result"]["tools"]
        self.assertEqual(len(tools), 3)
        write = next(t for t in tools if t["name"] == "ynab_create_transaction")
        self.assertFalse(write["annotations"]["readOnlyHint"])
        self.assertEqual(write["inputSchema"]["properties"], {"memo": {"type": "string"}})
        arguments = {"memo": "Synthetic cafe", "amount": -12.5}
        result = peer.request(2, "tools/call", {"name": write["name"], "arguments": arguments})["result"]
        self.assertEqual(result["structuredContent"]["forwarded"], {"name": "create_transaction", "arguments": arguments})
        denied = peer.request(3, "tools/call", {"name": write["name"], "arguments": {"memo": "error"}})["result"]
        self.assertEqual(denied, {"isError": True, "content": [{"type": "text", "text": "Synthetic denied"}]})
        unknown = peer.request(4, "tools/call", {"name": "ynab_delete_everything", "arguments": {}})["result"]
        self.assertTrue(unknown["isError"])

    def test_local_write_setting_cannot_expand_upstream_grant(self):
        peer = self.start("read-write", "read-only")
        result = peer.request(1, "tools/call", {"name": "ynab_create_transaction", "arguments": {}})["result"]
        self.assertTrue(result["isError"])
        self.assertIn("authorization", result["content"][0]["text"])

    def test_disconnected_upstream_is_error_and_local_server_stays_alive(self):
        peer = self.start(broken=True)
        result = peer.request(1, "tools/call", {"name": "ynab_list_plans", "arguments": {}})["result"]
        self.assertTrue(result["isError"])
        self.assertEqual(peer.request(2, "ping")["result"], {})


if __name__ == "__main__":
    unittest.main()
