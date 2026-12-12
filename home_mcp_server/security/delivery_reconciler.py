"""Canonical-side reconciliation of delivery-only outcomes.

This process has no outbound email credential. Delivery outcomes can only retain
or remove login authority; they cannot mint sessions or contexts.
"""
from __future__ import annotations

import argparse
import asyncio
from datetime import datetime, timezone
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable

from .delivery_store import SqliteEmailDeliveryStore
from .factories import _delivery_inputs, _factory_inputs
from .sqlite_store import SqliteSecurityStore


class CanonicalDeliveryOutcomeReconciler:
    def __init__(
        self,
        canonical: SqliteSecurityStore,
        delivery: SqliteEmailDeliveryStore,
        *,
        poll_seconds: float = 1.0,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if not 0.1 <= poll_seconds <= 60:
            raise ValueError("Delivery reconciler poll interval is invalid.")
        self._canonical = canonical
        self._delivery = delivery
        self._poll_seconds = poll_seconds
        self._clock = clock or (lambda: datetime.now(timezone.utc))

    def process_once(self, *, limit: int = 100) -> int:
        now = self._clock()
        count = 0
        for outcome in self._delivery.unacknowledged_outcomes(limit=limit):
            self._canonical.record_email_delivery_outcome(
                outcome.delivery_id,
                outcome.challenge_id,
                outcome.state,
                now=now,
            )
            self._delivery.acknowledge_outcome(outcome, now=now)
            count += 1
        return count

    async def run_forever(self) -> None:
        while True:
            if self.process_once() == 0:
                await asyncio.sleep(self._poll_seconds)


def create_delivery_outcome_reconciler(
    settings: Any,
) -> CanonicalDeliveryOutcomeReconciler:
    forbidden = ("HOME_MCP_SECURITY_EMAIL_PROVIDER", "HOME_MCP_AGENTMAIL_API_KEY_FILE")
    if any(os.getenv(name, "").strip() for name in forbidden):
        raise ValueError("Canonical delivery reconciler cannot receive outbound credentials.")
    database_path = getattr(settings, "security_database", None)
    if not isinstance(database_path, Path) or not database_path.is_absolute():
        raise ValueError("HOME_MCP_SECURITY_DATABASE must be an absolute path.")
    config, context_key, _, session_lifetime, idle_lifetime = _factory_inputs()
    delivery_path, delivery_key = _delivery_inputs()
    if delivery_path.resolve() == database_path.resolve():
        raise ValueError("Canonical and delivery databases must be separate files.")
    if delivery_key == context_key:
        raise ValueError("Canonical context and delivery keys must be distinct.")
    canonical = SqliteSecurityStore(
        database_path,
        config,
        context_key,
        session_lifetime=session_lifetime,
        idle_lifetime=idle_lifetime,
    )
    delivery = SqliteEmailDeliveryStore(delivery_path, delivery_key)
    try:
        poll_seconds = float(
            os.getenv("HOME_MCP_SECURITY_DELIVERY_RECONCILER_POLL_SECONDS", "1")
        )
    except ValueError as exc:
        raise ValueError("Delivery reconciler poll interval must be numeric.") from exc
    return CanonicalDeliveryOutcomeReconciler(
        canonical,
        delivery,
        poll_seconds=poll_seconds,
    )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Reconcile login-code delivery outcomes into canonical security state."
    )
    parser.add_argument("--once", action="store_true")
    arguments = parser.parse_args()
    database_value = os.getenv("HOME_MCP_SECURITY_DATABASE", "").strip()
    if not database_value:
        raise SystemExit("HOME_MCP_SECURITY_DATABASE is required.")
    reconciler = create_delivery_outcome_reconciler(
        SimpleNamespace(security_database=Path(database_value))
    )
    if arguments.once:
        reconciler.process_once()
    else:
        asyncio.run(reconciler.run_forever())


if __name__ == "__main__":
    main()
