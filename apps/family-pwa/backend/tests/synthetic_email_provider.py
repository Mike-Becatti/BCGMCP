from __future__ import annotations

from datetime import datetime
import sys
from typing import Any


class SyntheticEmailProvider:
    production_ready = False

    def __init__(self, allowed_recipients: tuple[str, ...]) -> None:
        self.allowed_recipients = frozenset(
            recipient.strip().casefold() for recipient in allowed_recipients
        )
        self.deliveries: list[tuple[str, str, datetime, str]] = []

    async def send_code(
        self,
        recipient: str,
        code: str,
        *,
        expires_at: datetime,
        idempotency_key: str,
    ) -> None:
        if recipient.strip().casefold() not in self.allowed_recipients:
            raise PermissionError("Synthetic recipient is not preapproved.")
        self.deliveries.append((recipient, code, expires_at, idempotency_key))
        print(
            f"SYNTHETIC_EMAIL_CODE code={code} expires_at={expires_at.isoformat()}",
            file=sys.stderr,
            flush=True,
        )

    def last_code_for(self, recipient: str) -> str:
        normalized = recipient.strip().casefold()
        for delivered_to, code, _, _ in reversed(self.deliveries):
            if delivered_to == normalized:
                return code
        raise KeyError(recipient)


provider: SyntheticEmailProvider | None = None


def create_provider(
    settings: Any,
    *,
    allowed_recipients: tuple[str, ...],
) -> SyntheticEmailProvider:
    if str(settings.environment).casefold() not in {"development", "test"}:
        raise ValueError("Synthetic email delivery is test-only.")
    global provider
    provider = SyntheticEmailProvider(allowed_recipients)
    return provider
