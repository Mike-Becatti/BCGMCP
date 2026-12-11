"""Run the existing PAT gateway on loopback with all writes disabled."""
from __future__ import annotations

from dataclasses import replace
from http.server import ThreadingHTTPServer
import os
from pathlib import Path
import sys
from urllib.parse import urlsplit

from .plan_scope import locked_plan_id, resolve_plan_id, plan_summary


DEFAULT_API_DIRECTORY = Path(r"C:\Users\mbeca\Documents\Personal Project\ynab-local-api")


def api_directory() -> Path:
    return Path(os.getenv("YNAB_LOCAL_API_DIRECTORY", str(DEFAULT_API_DIRECTORY)))


def local_api_key() -> str | None:
    """Load only the gateway key, never parse or expose the PAT to MCP."""
    if "YNAB_LOCAL_API_KEY" in os.environ:
        return os.environ["YNAB_LOCAL_API_KEY"] or None
    if os.getenv("LOCAL_API_KEY"):
        return os.environ["LOCAL_API_KEY"]
    config = api_directory() / ".env"
    if not config.is_file():
        return None
    with config.open(encoding="utf-8") as stream:
        for line in stream:
            key, separator, value = line.strip().partition("=")
            if separator and key.strip() == "LOCAL_API_KEY":
                return value.strip().strip('"').strip("'") or None
    return None


def read_only_handler(base):
    class ReadOnlyHandler(base):
        def do_GET(self) -> None:
            try:
                parsed = urlsplit(self.path)
                if parsed.path == "/health":
                    return super().do_GET()
                locked = locked_plan_id()
                if parsed.query or parsed.fragment:
                    raise ValueError("Queries are not allowed by the single-plan gateway.")
                if parsed.path == "/ynab/plans" or len(parsed.path.split("/")) == 4 and parsed.path.startswith("/ynab/plans/"):
                    if parsed.path != "/ynab/plans":
                        resolve_plan_id(parsed.path.split("/")[3])
                    try:
                        self._require_local_key()
                    except Exception:
                        self._send_json(401, {"error": "Missing or invalid local API key."})
                        return
                    try:
                        payload = self.ynab.read(f"/plans/{locked}")
                    except Exception:
                        self._send_json(502, {"error": "Locked plan read failed."})
                        return
                    plan = plan_summary(payload.get("data", {}).get("plan"))
                    data = {"plans": [plan], "default_plan": plan} if parsed.path == "/ynab/plans" else {"plan": plan}
                    self._send_json(200, {"data": data})
                    return
                parts = parsed.path.split("/")
                if len(parts) not in {4, 5, 6} or parts[:3] != ["", "ynab", "plans"]:
                    raise ValueError("Route is not allowed by the single-plan gateway.")
                plan = resolve_plan_id(parts[3])
                if len(parts) == 5 and parts[4] != "categories":
                    raise ValueError("Route is not allowed by the single-plan gateway.")
                if len(parts) == 6:
                    import re
                    if parts[4] != "months" or not re.fullmatch(r"current|\d{4}-\d{2}-01", parts[5]):
                        raise ValueError("Route is not allowed by the single-plan gateway.")
                parts[3] = plan
                self.path = "/".join(parts)
                return super().do_GET()
            except ValueError:
                self._send_json(403, {"error": "Access denied: gateway is locked to My Budget only."})

        def do_POST(self) -> None:
            self._method_not_allowed()

        def do_PUT(self) -> None:
            self._method_not_allowed()

        def do_PATCH(self) -> None:
            self._method_not_allowed()

        def do_DELETE(self) -> None:
            self._method_not_allowed()

        def log_message(self, format: str, *args) -> None:
            pass

    return ReadOnlyHandler


def main() -> None:
    # Imported existing source remains unchanged, including its bytecode cache.
    sys.dont_write_bytecode = True
    directory = api_directory()
    if not (directory / "ynab_local_api/server.py").is_file():
        raise SystemExit("Existing ynab-local-api source directory was not found.")
    sys.path.insert(0, str(directory))
    from ynab_local_api.server import Settings, make_handler

    os.chdir(directory)
    try:
        settings = replace(Settings.from_env(), host="127.0.0.1", port=8765, ynab_plan_id=locked_plan_id())
    except (RuntimeError, ValueError):
        raise SystemExit("Local gateway configuration is missing or invalid; details suppressed.") from None
    if settings.ynab_base_url != "https://api.ynab.com/v1":
        raise SystemExit("The live gateway must use the official https://api.ynab.com/v1 endpoint.")

    with ThreadingHTTPServer((settings.host, settings.port), read_only_handler(make_handler(settings))) as server:
        print("YNAB gateway ready: http://127.0.0.1:8765; read-only; PAT retained in gateway process.", flush=True)
        server.serve_forever()


if __name__ == "__main__":
    main()
