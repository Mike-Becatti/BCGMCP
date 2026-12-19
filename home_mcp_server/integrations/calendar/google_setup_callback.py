"""One-shot private operator callback receiver. No storage, launcher or authority."""
from __future__ import annotations

from enum import Enum
import logging
import socket
import sys
import threading
import time
from urllib.parse import parse_qsl, urlsplit

from .google_oauth_contracts import OAuthClientProfile, OAuthFlow
from .google_setup_flow import GoogleSetupFlow
from .models import CalendarError


class CallbackMode(str, Enum):
    HOST_LOOPBACK = "host_loopback"
    DOCKER_HOST_LOOPBACK = "docker_host_loopback"


MAX_HEADERS = 12288
MAX_QUERY = 8192
MAX_FIELDS = 32
_ACCEPTED = b"<!doctype html><title>Calendar setup</title><p>Google account verified. Return to PowerShell to choose the family calendar. Setup is not yet complete.</p>"
_REJECTED = b"<!doctype html><title>Calendar setup</title><p>Home could not complete the Google connection. Check PowerShell for the setup code. Do not reload this page.</p>"

# Only these constant codes cross the local operator boundary. Never pass
# exception text, callback fields or the provider response through to the CLI.
_CODES = {
    "invalid_callback", "consent_denied", "incomplete_grant", "missing_refresh",
    "missing_identity", "invalid_identity", "invalid_transport", "credential_expired",
    "unavailable", "invalid_clock",
} | {stage + "_" + suffix for stage in ("exchange", "identity", "calendars")
     for suffix in ("rejected", "response", "unavailable", "limit", "format", "validation")}
_FLOW_CODES = {"calendar.flow_" + code: code for code in _CODES}
LOCAL_CODES = {"calendar.callback_" + code: code.upper()
               for code in _CODES | {"listener", "request", "failed", "bind_failed", "begin_failed"}}


def _private():
    if logging.root.manager.disable < sys.maxsize:
        raise CalendarError("calendar.callback_private_process_required")


def _error(code):
    return CalendarError("calendar.callback_" + code)


class LocalGoogleSetupCallback:
    """The trusted caller supplies the same fixed profile and actual Flow.

    Docker mode REQUIRES the trusted launcher to publish this container port on
    HOST 127.0.0.1 only. This class cannot prove that external mapping.
    """

    def __init__(self, profile, flow, *, mode=CallbackMode.HOST_LOOPBACK,
                 enabled=False, wait_seconds=300, request_timeout_seconds=5):
        _private()
        if (type(profile) is not OAuthClientProfile or type(flow) is not GoogleSetupFlow
                or profile.flow is not OAuthFlow.DESKTOP_LOOPBACK
                or type(mode) is not CallbackMode or enabled is not True
                or type(wait_seconds) not in {int, float} or not 0 < wait_seconds <= 300
                or type(request_timeout_seconds) not in {int, float}
                or not 0 < request_timeout_seconds <= 5):
            raise _error("invalid_configuration")
        target = urlsplit(profile.redirect_uri)
        if target.hostname != "127.0.0.1" or target.scheme != "http":
            raise _error("invalid_configuration")
        self._profile, self._flow, self._target, self._mode = profile, flow, target, mode
        self._wait, self._read_timeout = wait_seconds, request_timeout_seconds
        self._listener = None
        self._deadline = None
        self._begun = self._used = self._closed = False
        self._lock = threading.Lock()

    def __enter__(self):
        self.bind()
        return self

    def __exit__(self, *args):
        self.close()

    def bind(self):
        _private()
        failure = None
        with self._lock:
            if self._closed or self._listener is not None:
                raise _error("invalid_state")
            listener = None
            try:
                listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                # Windows exclusive bind; never SO_REUSEADDR or an alternate port.
                if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                    listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                host = "127.0.0.1" if self._mode is CallbackMode.HOST_LOOPBACK else "0.0.0.0"
                listener.bind((host, self._target.port))
                if listener.getsockname() != (host, self._target.port):
                    raise ValueError
                listener.listen(1)
                self._deadline = time.monotonic() + self._wait
                self._listener = listener
            except Exception:
                failure = "bind_failed"
                if listener is not None:
                    try: listener.close()
                    except Exception: pass
                self._closed = True
        if failure:
            raise _error(failure) from None

    def begin(self):
        _private()
        failure = False
        with self._lock:
            if self._closed or self._listener is None or self._begun or self._used:
                raise _error("invalid_state")
            self._begun = True
            try:
                if time.monotonic() >= self._deadline:
                    raise ValueError
                launch = self._flow.begin()
                pairs = parse_qsl(urlsplit(launch.url).query)
                redirects = [v for k, v in pairs if k == "redirect_uri"]
                clients = [v for k, v in pairs if k == "client_id"]
                if redirects != [self._profile.redirect_uri] or clients != [self._profile.client_id]:
                    raise ValueError
                return launch  # private local operator only; never logged here
            except Exception:
                failure = True
        if failure:
            self.close()
            raise _error("begin_failed") from None

    def _read(self, connection):
        deadline = min(self._deadline, time.monotonic() + self._read_timeout)
        raw = bytearray()
        while b"\r\n\r\n" not in raw:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ValueError
            connection.settimeout(remaining)
            chunk = connection.recv(min(1024, MAX_HEADERS + 1 - len(raw)))
            if not chunk:
                raise ValueError
            raw.extend(chunk)
            if len(raw) > MAX_HEADERS:
                raise ValueError
        header, tail = bytes(raw).split(b"\r\n\r\n", 1)
        if tail or any(c > 126 or c < 32 and c not in {10, 13} for c in header):
            raise ValueError
        lines = header.split(b"\r\n")
        if len(lines) - 1 > MAX_FIELDS or not lines:
            raise ValueError
        parts = lines[0].split(b" ")
        if len(parts) != 3 or parts[0] != b"GET" or parts[2] != b"HTTP/1.1":
            raise ValueError
        path, separator, query = parts[1].partition(b"?")
        if (path != self._target.path.encode("ascii") or not separator
                or not 1 <= len(query) <= MAX_QUERY or b"#" in query):
            raise ValueError
        headers = {}
        for line in lines[1:]:
            if any(c < 32 or c > 126 for c in line):
                raise ValueError
            key, colon, value = line.partition(b":")
            if (not colon or not key or any(c not in b"!#$%&'*+-.^_`|~0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ" for c in key)):
                raise ValueError
            key = key.lower()
            if key in headers:
                raise ValueError
            headers[key] = value.strip(b" ")
        if (headers.get(b"host") != self._target.netloc.encode("ascii")
                or headers.get(b"content-length", b"0") != b"0"
                or any(k in headers for k in (b"transfer-encoding", b"expect", b"upgrade"))):
            raise ValueError
        # Reject already queued body/pipeline bytes. Later bytes are never served:
        # exactly one request is processed and the connection always closes.
        connection.setblocking(False)
        try:
            extra = connection.recv(1, socket.MSG_PEEK)
        except BlockingIOError:
            extra = b""
        if extra:
            raise ValueError
        return query

    @staticmethod
    def _reply(connection, success):
        status = b"200 OK" if success else b"400 Bad Request"
        page = _ACCEPTED if success else _REJECTED
        reply = (b"HTTP/1.1 " + status + b"\r\nConnection: close\r\nContent-Type: text/html; charset=utf-8\r\n"
                 b"Cache-Control: no-store\r\nPragma: no-cache\r\nReferrer-Policy: no-referrer\r\n"
                 b"Content-Security-Policy: default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'\r\n"
                 b"X-Content-Type-Options: nosniff\r\nContent-Length: " + str(len(page)).encode() + b"\r\n\r\n" + page)
        try:
            connection.settimeout(1)
            connection.sendall(reply)
        except Exception:
            pass  # response loss never retries the exchange or discards its result

    def receive(self):
        _private()
        with self._lock:
            if self._closed or self._listener is None or not self._begun or self._used:
                raise _error("invalid_state")
            self._used = True  # atomic before accept / callback / provider work
            listener = self._listener
        connection = None
        result = None
        failure = None
        try:
            stage = "listener"
            remaining = self._deadline - time.monotonic()
            if remaining <= 0:
                raise ValueError
            listener.settimeout(remaining)
            connection, peer = listener.accept()
            if self._mode is CallbackMode.HOST_LOOPBACK and peer[0] != "127.0.0.1":
                raise ValueError
            stage = "request"
            query = self._read(connection)
            stage = "failed"
            result = self._flow.finish_callback(method="GET", host=self._target.netloc,
                                                path=self._target.path, query=query)
        except CalendarError as error:
            key = error.args[0] if len(error.args) == 1 and type(error.args[0]) is str else None
            failure = _FLOW_CODES.get(key, stage)
        except Exception:
            failure = stage
        finally:
            if connection is not None:
                self._reply(connection, failure is None)
                try: connection.close()
                except Exception: pass
            self.close()
        if failure:
            raise _error(failure) from None
        return result

    def close(self):
        with self._lock:
            listener, self._listener = self._listener, None
            self._closed = True
        if listener is not None:
            try: listener.close()
            except Exception: pass
