"""Loopback-only manual PWA harness with synthetic model and connector peers."""
from __future__ import annotations

import asyncio
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import threading
from types import SimpleNamespace
from unittest.mock import patch

from family_pwa.main import create_app
from family_pwa.config import Settings
from home_mcp_server.security.email_worker import create_email_delivery_worker


if os.environ.get("HOME_PWA_ENV") != "test":
    raise RuntimeError("The manual browser harness is test-only.")

_project_id = os.environ["HOME_MCP_TODOIST_PROJECT_ID"]
_connector_port = int(os.environ.get("HOME_PWA_TEST_CONNECTOR_PORT", "18081"))


class _SyntheticTodoistHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == f"/api/v1/projects/{_project_id}":
            self._json({"id": _project_id, "name": "BCG Daily Routines"})
        elif path == "/api/v1/tasks":
            self._json(
                {
                    "results": [
                        {
                            "id": "manual-task-1",
                            "project_id": _project_id,
                            "content": "Synthetic browser-test routine",
                        }
                    ],
                    "next_cursor": None,
                }
            )
        else:
            self.send_error(404)

    def do_POST(self) -> None:
        self.send_error(500, "Synthetic manual test forbids connector writes")

    def _json(self, payload: object) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        del format, args


_connector = ThreadingHTTPServer(("127.0.0.1", _connector_port), _SyntheticTodoistHandler)
threading.Thread(target=_connector.serve_forever, daemon=True).start()


class _SyntheticModel:
    async def respond(self, *, input_items: list[object], tools: list[object]) -> dict[str, object]:
        del input_items
        names = [str(tool.get("name")) for tool in tools if isinstance(tool, dict)]
        return {
            "output_text": (
                "Synthetic local test response. The canonical family MCP catalog is active "
                f"with {len(names)} permitted tool(s). No external service was called."
            ),
            "output": [],
        }


def _run_email_worker() -> None:
    delivery_database = Path(os.environ["HOME_MCP_SECURITY_DELIVERY_DATABASE"])
    worker_environment = {
        name: os.environ[name]
        for name in (
            "HOME_MCP_SECURITY_DELIVERY_DATABASE",
            "HOME_MCP_SECURITY_DELIVERY_KEY_FILE",
            "HOME_MCP_SECURITY_DELIVERY_RECIPIENTS_FILE",
            "HOME_MCP_SECURITY_EMAIL_PROVIDER",
        )
    }
    with patch.dict(os.environ, worker_environment, clear=True):
        worker = create_email_delivery_worker(
            SimpleNamespace(delivery_database=delivery_database, environment="test")
        )
    asyncio.run(worker.run_forever())


threading.Thread(target=_run_email_worker, daemon=True).start()
app = create_app(model=_SyntheticModel())
