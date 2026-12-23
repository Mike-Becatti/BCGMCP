"""Direct GET-only YNAB transport. No listener, subprocess or external checkout."""
from __future__ import annotations

from dataclasses import dataclass, field
from http.client import HTTPException
import json
import math
import os
from pathlib import Path
import re
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .scope import locked_plan_id, plan_summary, resolve_plan_id
from ...tool_errors import ToolError


API_URL = "https://api.ynab.com/v1"
PROJECT_ROOT = Path(__file__).resolve().parents[3]


def _finite_float(value: str) -> float:
    result = float(value)
    if not math.isfinite(result):
        raise ValueError("Non-finite JSON number.")
    return result


def _reject_constant(value: str) -> None:
    raise ValueError("Non-finite JSON constant.")


def _decode_response(body: bytes, *, object_pairs_hook=None) -> dict[str, Any]:
    try:
        payload = json.loads(body.decode("utf-8"), parse_float=_finite_float,
                             parse_constant=_reject_constant, object_pairs_hook=object_pairs_hook)
    except (ValueError, RecursionError):
        raise UpstreamError("YNAB API returned invalid JSON.") from None
    if not isinstance(payload, dict):
        raise UpstreamError("YNAB API returned a non-object JSON response.")
    return payload


def configured_pat() -> str:
    if "YNAB_PAT" in os.environ:
        return os.environ["YNAB_PAT"].strip()
    if os.getenv("HOME_MCP_SKIP_LOCAL_ENV_FILE") != "1":
        path = PROJECT_ROOT / "config/ynab/.env"
        if path.is_file():
            with path.open(encoding="utf-8") as source:
                for line in source:
                    key, separator, value = line.strip().partition("=")
                    if separator and key.strip() == "YNAB_PAT":
                        return value.strip().strip('"').strip("'")
    return ""


@dataclass(frozen=True)
class Settings:
    pat: str = field(repr=False)
    upstream_url: str = API_URL
    timeout_seconds: float = 30.0
    synthetic: bool = False

    @classmethod
    def from_env(cls) -> "Settings":
        synthetic = os.getenv("HOME_MCP_YNAB_SYNTHETIC") == "1"
        test_url = os.getenv("HOME_MCP_YNAB_TEST_URL")
        if test_url and not synthetic:
            raise ValueError("A YNAB test endpoint requires synthetic mode.")
        settings = cls(
            pat=configured_pat(),
            upstream_url=(test_url if synthetic else API_URL) or API_URL,
            timeout_seconds=float(os.getenv("YNAB_TIMEOUT_SECONDS", "30")),
            synthetic=synthetic,
        )
        settings.validate()
        locked_plan_id()  # Fail closed before serving any tool when scope is invalid.
        return settings

    def validate(self) -> None:
        if not self.pat or any(character.isspace() for character in self.pat):
            raise ValueError("YNAB_PAT is required and must not contain whitespace.")
        if not math.isfinite(self.timeout_seconds) or not 0 < self.timeout_seconds <= 120:
            raise ValueError("YNAB_TIMEOUT_SECONDS must be between 0 and 120.")
        if self.synthetic:
            parsed = urlsplit(self.upstream_url)
            if (self.pat != "synthetic-ynab-only" or parsed.scheme != "http"
                    or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}
                    or parsed.path not in {"", "/v1"} or parsed.query or parsed.fragment
                    or parsed.username or parsed.password):
                raise ValueError("Synthetic YNAB mode requires a loopback fixture and the synthetic-only token.")
        elif self.upstream_url != API_URL:
            raise ValueError("YNAB requests must use the official HTTPS endpoint.")


class UpstreamError(ToolError):
    pass


class NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, new_url):
        return None


class YnabReadClient:
    def __init__(self, settings: Settings) -> None:
        settings.validate()
        self._settings = settings
        self._opener = build_opener(NoRedirects())

    def list_plans(self) -> dict[str, Any]:
        payload = self._get(f"/plans/{locked_plan_id()}")
        plan = plan_summary(self._data(payload).get("plan"))
        return {"data": {"plans": [plan], "default_plan": plan}}

    def list_categories(self, plan_id: str) -> dict[str, Any]:
        return self._get(f"/plans/{resolve_plan_id(plan_id)}/categories")

    def get_month(self, plan_id: str, month: str) -> dict[str, Any]:
        if not re.fullmatch(r"current|\d{4}-(?:0[1-9]|1[0-2])-01", month):
            raise ValueError("month must be 'current' or YYYY-MM-01.")
        return self._get(f"/plans/{resolve_plan_id(plan_id)}/months/{month}")

    def _get(self, path: str) -> dict[str, Any]:
        allowed = rf"/plans/{re.escape(locked_plan_id())}(?:/categories|/months/(?:current|\d{{4}}-(?:0[1-9]|1[0-2])-01))?"
        if not re.fullmatch(allowed, path):
            raise ValueError("Access denied: request is outside the read-only My Budget routes.")
        request = Request(
            self._settings.upstream_url + path,
            headers={"Accept": "application/json", "Authorization": "Bearer " + self._settings.pat},
            method="GET",
        )
        try:
            with self._opener.open(request, timeout=self._settings.timeout_seconds) as response:
                return _decode_response(response.read())
        except HTTPError as exc:
            exc.close()
            raise UpstreamError(f"YNAB API returned HTTP {exc.code}; response details suppressed.") from None
        except (URLError, TimeoutError, OSError, HTTPException):
            raise UpstreamError("YNAB API is unavailable; request details suppressed.") from None
        except (ValueError, UnicodeDecodeError):
            raise UpstreamError("YNAB API returned invalid JSON.") from None

    @staticmethod
    def _data(payload: dict[str, Any]) -> dict[str, Any]:
        data = payload.get("data")
        if not isinstance(data, dict):
            raise UpstreamError("YNAB API response is missing a data object.")
        return data
