"""Fail-closed, single-plan policy shared by MCP and the gateway."""
import json
import os
from pathlib import Path
import re


def locked_plan_id() -> str:
    path = Path(os.getenv("HOME_MCP_YNAB_SCOPE_FILE", str(Path(__file__).resolve().parents[1] / "ynab-scope.json")))
    try:
        value = json.loads(path.read_text(encoding="utf-8"))["plan_id"]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise ValueError("YNAB plan lock is missing or invalid; access denied.") from exc
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9-]{1,100}", value) or value in {"last-used", "default"}:
        raise ValueError("YNAB plan lock must contain a concrete plan ID; access denied.")
    return value


def resolve_plan_id(requested: str | None) -> str:
    locked = locked_plan_id()
    if requested not in {None, "last-used", "default", locked}:
        raise ValueError("Access denied: Home MCP is locked to My Budget only.")
    return locked


def plan_summary(plan: object) -> dict:
    if not isinstance(plan, dict) or plan.get("id") != locked_plan_id():
        raise ValueError("Upstream did not return the locked plan; access denied.")
    # The single-plan endpoint contains a full plan. Never expose that whole
    # payload from a plan-list tool.
    fields = {"id", "name", "last_modified_on", "first_month", "last_month", "date_format", "currency_format"}
    return {key: value for key, value in plan.items() if key in fields}
