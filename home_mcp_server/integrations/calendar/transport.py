"""Account-bound read transport contract. No default network implementation."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Mapping, Protocol
from urllib.parse import urlsplit

from .models import CalendarError


@dataclass(frozen=True, slots=True, repr=False)
class ReadResponse:
    status: int
    url: str
    body: bytes = field(repr=False)
    etag: str | None = None


class ReadTransport(Protocol):
    """Factory must bind one authorized account's secret out of band.

    No redirects, retries, raw errors or logging. Cap wire and decompressed bytes
    at 1 MiB and request time at 10 seconds before returning to the adapter.
    CalDAV REPORT/PROPFIND are read methods despite their request bodies.
    """

    def request(self, method: str, url: str, *, headers: Mapping[str, str],
                body: bytes | None = None) -> ReadResponse: ...


def validate_https(url: str, hosts: frozenset[str]) -> str:
    try:
        parsed = urlsplit(url)
        if (parsed.scheme != "https" or parsed.hostname not in hosts
                or parsed.port not in {None, 443} or parsed.username or parsed.password
                or parsed.fragment or any(ord(c) < 33 or ord(c) == 127 for c in url)
                or "\\" in url or len(url) > 16384):
            raise ValueError
    except (ValueError, TypeError):
        raise CalendarError("calendar.invalid_provider_url") from None
    return url


def checked_read(transport: ReadTransport, method: str, url: str, *,
                 headers: Mapping[str, str], body: bytes | None = None) -> ReadResponse:
    if method not in {"GET", "PROPFIND", "REPORT"}:
        raise CalendarError("calendar.read_only")
    if body is not None and (not isinstance(body, bytes) or len(body) > 1048576):
        raise CalendarError("calendar.request_budget_exhausted")
    try:
        result = transport.request(method, url, headers=headers, body=body)
    except Exception:
        raise CalendarError("calendar.transport_unavailable") from None
    if (not isinstance(result, ReadResponse) or result.url != url
            or not isinstance(result.body, bytes) or len(result.body) > 1048576
            or type(result.status) is not int or 300 <= result.status < 400 and result.status != 304):
        raise CalendarError("calendar.invalid_provider_response")
    return result
