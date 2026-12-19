"""Dormant, fixed-source Google HTTPS GET transport; no credential resolution."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from http.client import HTTPSConnection
import math
import re
import ssl
import time
from typing import Callable, Mapping
from urllib.parse import parse_qsl, quote, urlsplit
from urllib.error import HTTPError

from ...security.contracts import SecretValue
from .models import CalendarError, CalendarSource, Provider, QueryWindow, opaque
from .transport import ReadResponse


_HOST = "www.googleapis.com"
_TOKEN = re.compile(rb"[A-Za-z0-9._~+/\-]+=*")
_INSTANT = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:Z|[+-][0-9]{2}:[0-9]{2})")
SERIES_FIELDS = "kind,accessRole,nextPageToken,items(id,summary,status,visibility,recurrence,recurringEventId)"
_REQUIRED = frozenset({"singleEvents", "timeMin", "timeMax", "orderBy", "showDeleted", "timeZone", "maxResults"})


class _Failure(Exception):
    """Internal stable code only; never upstream exception text."""


def _connect(timeout: float):
    context = ssl.create_default_context()
    context.set_alpn_protocols(["http/1.1"])
    # Direct HTTPSConnection does not discover proxies, follow redirects, store
    # cookies, resolve credentials, or retry. No alternate connection injection API.
    connection = HTTPSConnection(_HOST, port=443, timeout=timeout, context=context)
    connection.set_debuglevel(0)
    return connection


@dataclass(frozen=True, slots=True, repr=False)
class GoogleHttpsReadTransport:
    source: CalendarSource = field(repr=False)
    bearer: SecretValue = field(repr=False)
    enabled: bool = False
    clock: Callable[[], float] = field(default=time.monotonic, repr=False)

    def __post_init__(self):
        if (not isinstance(self.source, CalendarSource) or self.source.account.provider is not Provider.GOOGLE
                or self.source.provider_calendar_id.lower() in {"primary", "default", "last-used"}
                or not isinstance(self.bearer, SecretValue) or type(self.enabled) is not bool
                or not callable(self.clock)):
            raise CalendarError("calendar.invalid_https_transport")

    def _target(self, method, url, headers, body, timeout, cap):
        # Every local request-policy denial precedes both reveal and connection.
        valid = False
        target = None
        try:
            if (self.enabled is not True or type(method) is not str or method != "GET" or body is not None
                    or not isinstance(headers, Mapping) or dict(headers) != {"Accept": "application/json"}
                    or type(timeout) not in {int, float} or not math.isfinite(timeout) or not 0 < timeout <= 2
                    or type(cap) is not int or not 1 <= cap <= 1048576
                    or type(url) is not str or not 1 <= len(url) <= 16384
                    or any(ord(c) < 33 or ord(c) > 126 for c in url)
                    or "\\" in url or re.search(r"%(?![0-9A-Fa-f]{2})", url)):
                raise ValueError
            parsed = urlsplit(url)
            path = "/calendar/v3/calendars/" + quote(self.source.provider_calendar_id, safe="") + "/events"
            if (parsed.scheme != "https" or parsed.netloc != _HOST or parsed.path != path or parsed.fragment
                    or "#" in url or not parsed.query):
                raise ValueError
            pairs = parse_qsl(parsed.query, keep_blank_values=True, strict_parsing=True,
                              encoding="utf-8", errors="strict", max_num_fields=8)
            params = dict(pairs)
            # Only the two closed query shapes used by the agenda are allowed.
            if params.get("singleEvents") == "false" and params.get("fields") == SERIES_FIELDS:
                required = (_REQUIRED - {"orderBy"}) | {"fields"}
            elif params.get("singleEvents") == "true" and params.get("orderBy") == "startTime":
                required = _REQUIRED
            else:
                raise ValueError
            if (len(params) != len(pairs) or not required <= params.keys()
                    or params.keys() - required - {"pageToken"}
                    or params["showDeleted"] != "false" or params["timeZone"] != self.source.timezone_name
                    or not re.fullmatch(r"[1-9][0-9]{0,2}", params["maxResults"])
                    or int(params["maxResults"]) > 250):
                raise ValueError
            for name in ("timeMin", "timeMax"):
                if not _INSTANT.fullmatch(params[name]):
                    raise ValueError
            # Python 3.10 accepts +00:00, but not terminal Z. Normalize only
            # after the strict RFC3339 shape check above, preserving instants.
            bounds = [params[name][:-1] + "+00:00" if params[name].endswith("Z") else params[name]
                      for name in ("timeMin", "timeMax")]
            QueryWindow(datetime.fromisoformat(bounds[0]), datetime.fromisoformat(bounds[1]))
            if "pageToken" in params:
                opaque(params["pageToken"], maximum=4096)
            target = path + "?" + parsed.query
            valid = True
        except Exception:
            pass
        if not valid:
            raise CalendarError("calendar.https_request_denied") from None
        return target

    def request(self, method: str, url: str, *, headers: Mapping[str, str], body: bytes | None,
                timeout_seconds: float, max_response_bytes: int) -> ReadResponse:
        target = self._target(method, url, headers, body, timeout_seconds, max_response_bytes)
        connection = response = result = None
        failure = None
        last = None
        deadline = None

        def remaining():
            nonlocal last, deadline
            now = self.clock()
            if type(now) not in {int, float} or not math.isfinite(now) or last is not None and now < last:
                raise _Failure("calendar.invalid_https_clock")
            last = now
            if deadline is None:
                deadline = now + timeout_seconds
            value = deadline - now
            if value <= 0:
                raise _Failure("calendar.https_deadline_exhausted")
            return value

        try:
            remaining()
            token = self.bearer.reveal()
            if type(token) is not bytes or not 1 <= len(token) <= 8192 or not _TOKEN.fullmatch(token):
                raise _Failure("calendar.invalid_https_bearer")
            connection = _connect(remaining())
            connection.timeout = remaining()
            connection.request("GET", target, body=None, headers={
                "Accept": "application/json", "Accept-Encoding": "identity",
                "Authorization": "Bearer " + token.decode("ascii"), "Connection": "close"})
            remaining()
            response = connection.getresponse()
            remaining()
            status = response.status
            if type(status) is not int or not 200 <= status <= 599:
                raise _Failure("calendar.invalid_https_response")
            if 300 <= status < 400:
                raise _Failure("calendar.https_redirect_denied")
            # Do not read or expose provider error bodies/headers.
            if status != 200:
                result = ReadResponse(status, url, b"")
            else:
                facts = {}
                for name, value in response.getheaders():
                    key = name.lower()
                    if key in {"content-length", "content-encoding", "transfer-encoding", "etag"}:
                        if key in facts or not isinstance(value, str):
                            raise _Failure("calendar.invalid_https_response")
                        facts[key] = value
                if (facts.get("content-encoding", "identity").lower() != "identity"
                        or facts.get("transfer-encoding", "chunked").lower() != "chunked"
                        or "content-length" in facts and "transfer-encoding" in facts):
                    raise _Failure("calendar.invalid_https_response")
                length = facts.get("content-length")
                if length is not None:
                    if not re.fullmatch(r"[0-9]{1,20}", length):
                        raise _Failure("calendar.invalid_https_response")
                    length = int(length)
                    if length > max_response_bytes:
                        raise _Failure("calendar.https_response_too_large")
                etag = facts.get("etag")
                if etag is not None:
                    opaque(etag)
                chunks, size = [], 0
                while True:
                    remaining()
                    chunk = response.read1(min(65536, max_response_bytes - size + 1))
                    remaining()
                    if type(chunk) is not bytes:
                        raise _Failure("calendar.invalid_https_response")
                    size += len(chunk)
                    if size > max_response_bytes:
                        raise _Failure("calendar.https_response_too_large")
                    if not chunk:
                        break
                    chunks.append(chunk)
                if length is not None and length != size:
                    raise _Failure("calendar.invalid_https_response")
                result = ReadResponse(status, url, b"".join(chunks), etag)
        except HTTPError as error:
            # HTTPSConnection itself does not raise urllib HTTPError; safely
            # dispose of one from a trusted instrumentation wrapper as well.
            response = error
            failure = "calendar.https_unavailable"
        except _Failure as error:
            failure = error.args[0]
        except Exception:
            failure = "calendar.https_unavailable"
        finally:
            for item in (response, connection):
                if item is not None:
                    try:
                        item.close()
                    except Exception:
                        failure = "calendar.https_unavailable"
        # Raise outside upstream handlers so even __context__ contains no secret,
        # provider body, URL or raw networking/cleanup exception.
        if failure is not None:
            raise CalendarError(failure) from None
        return result
