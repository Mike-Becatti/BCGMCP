"""Opt-in private finance ASGI application. No public listener or owner imports."""
from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager, closing
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
import sqlite3
from uuid import UUID

from ..security.factories import DurableContextVerifier
from ..security.policy import PolicySnapshot, RuleEffect
from .broker import FinanceBroker, mcp_server
from .ledger import Ledger
from .reconcile import digest
from .storage import APPLICATION_ID, MIGRATIONS


@dataclass(frozen=True, repr=False)
class PilotConfig:
    mode: str
    host: str
    household: UUID
    adults: frozenset[UUID]
    max_age_minutes: int
    scope_digest: str
    policy_version: int


def _unique(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError
    return dict(pairs)


def load_config(path: Path) -> PilotConfig | None:
    """A missing switch is off. A malformed switch is never treated as enabled."""
    try:
        if not path.exists():
            return None
        raw = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique)
        if raw == {"mode": "off"}:
            return None
        if (set(raw) != set(PilotConfig.__annotations__) or raw["mode"] not in ("read-only", "workflows")
                or not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,251}[a-z0-9]", raw["host"])
                or not re.fullmatch("[a-f0-9]{64}", raw["scope_digest"])
                or type(raw["adults"]) is not list or len(raw["adults"]) != 2
                or type(raw["max_age_minutes"]) is not int or raw["max_age_minutes"] <= 0
                or type(raw["policy_version"]) is not int or raw["policy_version"] < 1):
            raise ValueError
        raw["adults"] = frozenset(UUID(key) for key in raw["adults"])
        raw["household"] = UUID(raw["household"])
        if len(raw["adults"]) != 2 or UUID(int=0) in raw["adults"] or raw["household"].int == 0:
            raise ValueError
        return PilotConfig(**raw)
    except (OSError, ValueError, AttributeError, TypeError, KeyError):
        raise ValueError("invalid_pilot_configuration") from None


def _synced_ledger(path: Path, config: PilotConfig) -> Ledger:
    """Bind an existing, successfully imported ledger without loading owner settings."""
    if not path.is_absolute() or path.is_symlink() or not path.is_file():
        raise ValueError("missing_sync_ledger")
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        if (db.execute("PRAGMA application_id").fetchone()[0] != APPLICATION_ID or
                db.execute("PRAGMA user_version").fetchone()[0] != len(MIGRATIONS)):
            raise ValueError("unsupported_sync_ledger")
        rows = db.execute("""SELECT household,source,plan,currency FROM source_state
                             WHERE checkpoint IS NOT NULL AND last_success IS NOT NULL""").fetchall()
    if len(rows) != 1 or digest(rows[0]) != config.scope_digest:
        raise ValueError("pilot_binding_mismatch")
    household, source, plan, currency = rows[0]
    if (household != str(config.household) or currency != "USD"
            or not re.fullmatch(r"ynab-live:[a-f0-9]{64}", source)):
        raise ValueError("pilot_binding_mismatch")
    return Ledger(path, household=household, source=source, plan=plan, currency=currency)


def create_pilot(config_path: Path, *, ledger: Ledger | Path, verifier, policy, approvals=None,
                 clock=lambda: datetime.now(timezone.utc)):
    """Mount only behind a private HTTPS ingress that strips client identity headers.

    The host supplies the existing ledger, durable context verifier and current
    policy callback. Configuration can restrict canonical authority, never add it.
    """
    config = load_config(config_path)
    if not config:
        return None
    if isinstance(ledger, Path):
        ledger = _synced_ledger(ledger, config)

    from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
    from starlette.applications import Starlette
    from starlette.datastructures import Headers
    from starlette.responses import Response
    from starlette.routing import Route

    changes = config.mode == "workflows"
    if (not isinstance(verifier, DurableContextVerifier)
            or str(config.household) != ledger.household or digest(ledger.scope) != config.scope_digest
            or changes != (approvals is not None)):
        raise ValueError("pilot_binding_mismatch")

    def restricted():
        if load_config(config_path) != config:
            raise PermissionError
        current = policy()
        if current.version != config.policy_version:
            raise PermissionError
        return PolicySnapshot.create(current.version, (
            rule for rule in current.rules if rule.effect is RuleEffect.DENY or
            (rule.principal_id in config.adults and rule.resource_id == ledger.household
             and rule.resource_type == "finance_ledger")
        ))

    restricted()
    broker = FinanceBroker(ledger, verifier, restricted, max_age=timedelta(minutes=config.max_age_minutes),
                           clock=clock, workflows=changes, approvals=approvals)
    server = mcp_server(broker, lambda ctx: ctx.request.scope["finance.envelope"],
                        approval_for_request=lambda ctx: ctx.request.scope["finance.approval"])
    manager = StreamableHTTPSessionManager(server, stateless=True, json_response=True,
                                            max_request_body_size=128 * 1024)

    class Endpoint:
        async def __call__(self, scope, receive, send):
            headers = Headers(scope=scope)
            auth = headers.getlist("authorization")
            proof = headers.getlist("x-finance-approval")
            if (scope["scheme"] != "https" or headers.getlist("host") != [config.host]
                    or "origin" in headers or scope.get("query_string") or "cookie" in headers
                    or len(auth) != 1 or not auth[0].startswith("Bearer ") or len(proof) > 1
                    or (proof and (not changes or not re.fullmatch("[a-f0-9]{64}", proof[0])))):
                return await Response(status_code=403, headers={"Cache-Control": "no-store"})(scope, receive, send)
            envelope = auth[0][7:]
            _, allowed = await asyncio.to_thread(broker._authorize, envelope, clock())
            if not allowed:
                return await Response(status_code=403, headers={"Cache-Control": "no-store"})(scope, receive, send)

            async def private(message):
                if message["type"] == "http.response.start":
                    message = dict(message, headers=[
                        (k, v) for k, v in message.get("headers", []) if k.lower() != b"cache-control"
                    ] + [(b"cache-control", b"private, no-store")])
                await send(message)

            bound = {**scope, "finance.envelope": envelope, "finance.approval": proof[0] if proof else None}
            await manager.handle_request(bound, receive, private)

    @asynccontextmanager
    async def lifespan(app):
        async with manager.run():
            yield

    return Starlette(routes=[Route("/mcp", Endpoint(), methods=["POST"])], lifespan=lifespan)
