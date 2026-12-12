"""Restricted AgentMail delivery adapter for household login codes."""
from __future__ import annotations

import asyncio
from dataclasses import dataclass
from datetime import datetime
import json
import os
from pathlib import Path
import re
import stat
from typing import Any, Mapping, Protocol
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .email_codes import EmailDeliveryFailure


AGENTMAIL_API_ORIGIN = "https://api.agentmail.to"
LOGIN_SUBJECT = "Your Home MCP access code"
MAX_RESPONSE_BYTES = 64 * 1024


class AgentMailDeliveryError(EmailDeliveryFailure):
    pass


@dataclass(frozen=True, slots=True)
class HttpResponse:
    status: int
    headers: Mapping[str, str]
    body: bytes


class HttpTransport(Protocol):
    def post(
        self,
        url: str,
        *,
        headers: Mapping[str, str],
        body: bytes,
        timeout_seconds: float,
        max_response_bytes: int,
    ) -> HttpResponse: ...


class _RejectRedirects(HTTPRedirectHandler):
    def redirect_request(self, request, file_pointer, code, message, headers, new_url):
        del request, file_pointer, code, message, headers, new_url
        return None


class UrllibHttpTransport:
    """Small synchronous HTTPS transport with redirects disabled and bounded reads."""

    def post(
        self,
        url: str,
        *,
        headers: Mapping[str, str],
        body: bytes,
        timeout_seconds: float,
        max_response_bytes: int,
    ) -> HttpResponse:
        request = Request(url, data=body, headers=dict(headers), method="POST")
        try:
            # Build TLS state only when delivery is attempted.  Startup can then
            # validate fail-closed configuration without contacting or depending
            # on the network trust store.
            opener = build_opener(_RejectRedirects())
            with opener.open(request, timeout=timeout_seconds) as response:
                payload = response.read(max_response_bytes + 1)
                return HttpResponse(response.status, dict(response.headers.items()), payload)
        except HTTPError as exc:
            try:
                payload = exc.read(max_response_bytes + 1)
            except Exception:
                payload = b""
            return HttpResponse(exc.code, dict(exc.headers.items()) if exc.headers else {}, payload)
        except (TimeoutError, URLError, OSError) as exc:
            del exc
            raise AgentMailDeliveryError(ambiguous_after_dispatch=True) from None


class AgentMailEmailCodeDelivery:
    production_ready = True

    def __init__(
        self,
        *,
        api_key: bytes,
        inbox_id: str,
        allowed_recipients: frozenset[str],
        timeout_seconds: float,
        transport: HttpTransport | None = None,
    ) -> None:
        if not isinstance(inbox_id, str) or not re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9._+@-]{0,253}", inbox_id
        ):
            raise ValueError("AgentMail inbox ID is invalid.")
        if not api_key.startswith(b"am_") or len(api_key) < 16:
            raise ValueError("AgentMail API key is invalid.")
        try:
            api_key.decode("ascii")
        except UnicodeDecodeError as exc:
            raise ValueError("AgentMail API key is invalid.") from exc
        normalized = frozenset(item.strip().casefold() for item in allowed_recipients)
        if not normalized or any("@" not in item for item in normalized):
            raise ValueError("AgentMail allowed recipients are invalid.")
        if not 1 <= timeout_seconds <= 15:
            raise ValueError("AgentMail timeout must be between 1 and 15 seconds.")
        self._api_key = bytes(api_key)
        self._inbox_id = inbox_id
        self._allowed_recipients = normalized
        self._timeout_seconds = float(timeout_seconds)
        self._transport = transport or UrllibHttpTransport()

    async def send_code(
        self,
        recipient: str,
        code: str,
        *,
        expires_at: datetime,
        idempotency_key: str,
    ) -> None:
        normalized_recipient = recipient.strip().casefold()
        if normalized_recipient not in self._allowed_recipients:
            raise AgentMailDeliveryError(ambiguous_after_dispatch=False)
        if len(code) != 6 or not code.isascii() or not code.isdigit():
            raise AgentMailDeliveryError(ambiguous_after_dispatch=False)
        if expires_at.tzinfo is None or expires_at.utcoffset() is None:
            raise AgentMailDeliveryError(ambiguous_after_dispatch=False)
        if (
            not 1 <= len(idempotency_key) <= 256
            or any(
                character
                not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
                for character in idempotency_key
            )
        ):
            raise AgentMailDeliveryError(ambiguous_after_dispatch=False)
        body_text = (
            f"Your Home MCP access code is: {code}\n\n"
            "This code expires in 10 minutes. If you did not request it, ignore this email."
        )
        payload = json.dumps(
            {
                "to": normalized_recipient,
                "subject": LOGIN_SUBJECT,
                "text": body_text,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        url = (
            f"{AGENTMAIL_API_ORIGIN}/v0/inboxes/"
            f"{quote(self._inbox_id, safe='')}/messages/send"
        )
        headers = {
            "Authorization": "Bearer " + self._api_key.decode("ascii"),
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Idempotency-Key": idempotency_key,
            "User-Agent": "BCGMCP-Home/1",
        }
        try:
            response = await asyncio.to_thread(
                self._transport.post,
                url,
                headers=headers,
                body=payload,
                timeout_seconds=self._timeout_seconds,
                max_response_bytes=MAX_RESPONSE_BYTES,
            )
            if response.status != 200:
                raise AgentMailDeliveryError(
                    ambiguous_after_dispatch=(
                        response.status == 409 or response.status >= 500
                    )
                )
            if len(response.body) > MAX_RESPONSE_BYTES:
                raise AgentMailDeliveryError(ambiguous_after_dispatch=True)
            parsed = json.loads(response.body)
            if (
                not isinstance(parsed, dict)
                or not isinstance(parsed.get("message_id"), str)
                or not parsed["message_id"].strip()
                or not isinstance(parsed.get("thread_id"), str)
                or not parsed["thread_id"].strip()
            ):
                raise AgentMailDeliveryError(ambiguous_after_dispatch=True)
        except AgentMailDeliveryError:
            raise
        except Exception as exc:
            del exc
            raise AgentMailDeliveryError(ambiguous_after_dispatch=True) from None


def create_agentmail_email_provider(
    settings: Any,
    *,
    allowed_recipients: frozenset[str],
) -> AgentMailEmailCodeDelivery:
    del settings
    inbox_id = os.getenv("HOME_MCP_AGENTMAIL_INBOX_ID", "").strip().casefold()
    key_file_value = os.getenv("HOME_MCP_AGENTMAIL_API_KEY_FILE", "").strip()
    if not inbox_id or not key_file_value:
        raise ValueError(
            "AgentMail requires HOME_MCP_AGENTMAIL_INBOX_ID and "
            "HOME_MCP_AGENTMAIL_API_KEY_FILE."
        )
    key_path = Path(key_file_value)
    if not key_path.is_absolute() or not key_path.is_file():
        raise ValueError("AgentMail API key file must be an absolute regular file.")
    mode = key_path.stat().st_mode
    if mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH):
        raise ValueError("AgentMail API key file must be mounted read-only.")
    try:
        api_key = key_path.read_bytes().strip()
    except OSError as exc:
        raise ValueError("AgentMail API key file is unavailable.") from exc
    try:
        timeout_seconds = float(os.getenv("HOME_MCP_AGENTMAIL_TIMEOUT_SECONDS", "10"))
    except ValueError as exc:
        raise ValueError("HOME_MCP_AGENTMAIL_TIMEOUT_SECONDS must be numeric.") from exc
    return AgentMailEmailCodeDelivery(
        api_key=api_key,
        inbox_id=inbox_id,
        allowed_recipients=allowed_recipients,
        timeout_seconds=timeout_seconds,
    )
