"""Credential-isolated worker for durable passwordless-code delivery."""
from __future__ import annotations

import argparse
import asyncio
from datetime import datetime, timedelta, timezone
import importlib
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable

from .email_codes import (
    EmailCodeDelivery,
    EmailDeliveryFailure,
    EmailDeliveryLease,
    EmailDeliveryState,
)
from .delivery_store import (
    SqliteEmailDeliveryStore,
    load_delivery_key,
    load_delivery_recipient_directory,
)


class CanonicalEmailDeliveryWorker:
    """Claims each queued delivery once and never automatically retries it."""

    def __init__(
        self,
        store: SqliteEmailDeliveryStore,
        provider: EmailCodeDelivery,
        *,
        concurrency: int,
        poll_seconds: float,
        stale_after: timedelta,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if not 1 <= concurrency <= 4:
            raise ValueError("Email worker concurrency must be between 1 and 4.")
        if not 0.1 <= poll_seconds <= 60:
            raise ValueError("Email worker poll interval must be between 0.1 and 60 seconds.")
        if not timedelta(seconds=30) <= stale_after <= timedelta(minutes=5):
            raise ValueError("Email worker stale interval must be between 30 and 300 seconds.")
        self._store = store
        self._provider = provider
        self._concurrency = concurrency
        self._poll_seconds = poll_seconds
        self._stale_after = stale_after
        self._clock = clock or (lambda: datetime.now(timezone.utc))

    async def process_once(self) -> tuple[EmailDeliveryState, ...]:
        leases: list[EmailDeliveryLease] = []
        for _ in range(self._concurrency):
            lease = self._store.claim(
                now=self._clock(),
                stale_after=self._stale_after,
            )
            if lease is None:
                break
            leases.append(lease)
        if not leases:
            return ()
        return tuple(await asyncio.gather(*(self._deliver(lease) for lease in leases)))

    async def run_forever(self) -> None:
        while True:
            outcomes = await self.process_once()
            if not outcomes:
                await asyncio.sleep(self._poll_seconds)

    async def _deliver(self, lease: EmailDeliveryLease) -> EmailDeliveryState:
        self._store.mark_executing(lease, now=self._clock())
        try:
            await self._provider.send_code(
                lease.recipient,
                lease.code,
                expires_at=lease.expires_at,
                idempotency_key=lease.idempotency_key,
            )
        except EmailDeliveryFailure as exc:
            state = (
                EmailDeliveryState.AMBIGUOUS_AFTER_DISPATCH
                if exc.ambiguous_after_dispatch
                else EmailDeliveryState.FAILED_BEFORE_EFFECT
            )
        except Exception:
            # Unknown provider exceptions are conservatively assumed to follow a
            # possible dispatch.  The challenge is invalidated and never retried.
            state = EmailDeliveryState.AMBIGUOUS_AFTER_DISPATCH
        else:
            state = EmailDeliveryState.SUCCEEDED
        self._store.finish(lease, state, now=self._clock())
        return state


def create_email_delivery_worker(settings: Any) -> CanonicalEmailDeliveryWorker:
    """Factory for the separate credential-bearing email worker process."""
    forbidden = (
        "HOME_MCP_SECURITY_DATABASE",
        "HOME_MCP_SECURITY_CONTEXT_KEY_FILE",
        "HOME_MCP_SECURITY_POLICY_FILE",
    )
    if any(os.getenv(name, "").strip() for name in forbidden):
        raise ValueError("Email worker environment contains canonical security authority.")
    database_path = getattr(settings, "delivery_database", None)
    if not isinstance(database_path, Path) or not database_path.is_absolute():
        raise ValueError("HOME_MCP_SECURITY_DELIVERY_DATABASE must be an absolute path.")
    key_value = os.getenv("HOME_MCP_SECURITY_DELIVERY_KEY_FILE", "").strip()
    recipients_value = os.getenv(
        "HOME_MCP_SECURITY_DELIVERY_RECIPIENTS_FILE", ""
    ).strip()
    if not key_value or not recipients_value:
        raise ValueError("Email worker requires delivery key and recipients files.")
    key = load_delivery_key(Path(key_value))
    recipients = load_delivery_recipient_directory(Path(recipients_value), key)
    provider = _load_email_delivery_provider(settings, recipients.recipients)
    store = SqliteEmailDeliveryStore(
        database_path,
        key,
        recipients=recipients,
    )
    concurrency = _bounded_int(
        "HOME_MCP_SECURITY_EMAIL_WORKER_CONCURRENCY", 1, 1, 4
    )
    stale_seconds = _bounded_int(
        "HOME_MCP_SECURITY_EMAIL_WORKER_STALE_SECONDS", 120, 30, 300
    )
    try:
        poll_seconds = float(
            os.getenv("HOME_MCP_SECURITY_EMAIL_WORKER_POLL_SECONDS", "1")
        )
    except ValueError as exc:
        raise ValueError(
            "HOME_MCP_SECURITY_EMAIL_WORKER_POLL_SECONDS must be numeric."
        ) from exc
    return CanonicalEmailDeliveryWorker(
        store,
        provider,
        concurrency=concurrency,
        poll_seconds=poll_seconds,
        stale_after=timedelta(seconds=stale_seconds),
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Process canonical login-code deliveries.")
    parser.add_argument("--once", action="store_true", help="Process one bounded batch.")
    arguments = parser.parse_args()
    database_value = os.getenv("HOME_MCP_SECURITY_DELIVERY_DATABASE", "").strip()
    if not database_value:
        raise SystemExit("HOME_MCP_SECURITY_DELIVERY_DATABASE is required.")
    settings = SimpleNamespace(
        delivery_database=Path(database_value),
        environment=os.getenv(
            "HOME_MCP_SECURITY_EMAIL_WORKER_ENVIRONMENT", "production"
        ).strip().casefold(),
    )
    worker = create_email_delivery_worker(settings)
    if arguments.once:
        asyncio.run(worker.process_once())
    else:
        asyncio.run(worker.run_forever())


def _load_email_delivery_provider(
    settings: Any,
    allowed_recipients: frozenset[str],
) -> EmailCodeDelivery:
    value = os.getenv("HOME_MCP_SECURITY_EMAIL_PROVIDER")
    if not value or not value.strip():
        raise ValueError("Production authentication requires HOME_MCP_SECURITY_EMAIL_PROVIDER.")
    module_name, separator, attribute = value.strip().partition(":")
    if not separator or not module_name or not attribute:
        raise ValueError("HOME_MCP_SECURITY_EMAIL_PROVIDER must use module:function syntax.")
    try:
        factory = getattr(importlib.import_module(module_name), attribute)
        provider = factory(settings, allowed_recipients=allowed_recipients)
    except (ImportError, AttributeError, TypeError) as exc:
        raise ValueError("Unable to load HOME_MCP_SECURITY_EMAIL_PROVIDER.") from exc
    if not callable(getattr(provider, "send_code", None)):
        raise ValueError("Email-code provider does not implement send_code.")
    environment = str(getattr(settings, "environment", "production")).strip().casefold()
    if environment == "production" and getattr(provider, "production_ready", False) is not True:
        raise ValueError("Production requires a production-ready email-code provider.")
    return provider


def _bounded_int(name: str, default: int, minimum: int, maximum: int) -> int:
    try:
        value = int(os.getenv(name, str(default)))
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer.") from exc
    if not minimum <= value <= maximum:
        raise ValueError(f"{name} is outside the allowed range.")
    return value


if __name__ == "__main__":
    main()
