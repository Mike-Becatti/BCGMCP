"""Explicitly enrolled iCloud calendars. No discovery, redirects or ambient credentials."""
from __future__ import annotations

from base64 import b64encode
from contextlib import closing
from http.client import HTTPSConnection
import re
import ssl
import time
from urllib.parse import urlsplit

from ...security.contracts import SecretValue
from ...security.models import SharingScope
from .caldav import CaldavReadAdapter, icloud_url
from .models import CalendarError, CalendarSource
from .transport import ReadResponse


_LIMIT = 1_048_576


class EnrolledCalendar:
    """Bind a credential to one exact collection. Secrets are supplied out of band."""

    def __init__(self, source: CalendarSource, login: SecretValue, password: SecretValue):
        self.reader = CaldavReadAdapter(source, self)
        url = urlsplit(self.reader.collection)
        if (self.reader.collection != source.provider_calendar_id or url.netloc != url.hostname
                or not re.fullmatch(r"/[0-9]+/calendars/[A-Za-z0-9._-]+/", url.path)
                or not source.owner_principal_id or source.sharing_scope is not SharingScope.HOUSEHOLD
                or source.account.credential.service_account_id is None
                or not isinstance(login, SecretValue) or not isinstance(password, SecretValue)):
            raise CalendarError("calendar.invalid_enrollment")
        self._login, self._password = login, password

    def _resource(self, url):
        base = self.reader.collection
        if (not url.startswith(base) or not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9._-]*\.ics", url[len(base):])
                or icloud_url(url) != url):
            raise CalendarError("calendar.invalid_resource")

    def request(self, method, url, *, headers, body=None):
        if method == "GET" and body is None:
            self._resource(url)
            fixed = {"Accept": "text/calendar"}
        elif (method == "REPORT" and url == self.reader.collection and isinstance(body, bytes)
              and 0 < len(body) <= 8192 and body.startswith(b"<c:calendar-query ")):
            fixed = {"Content-Type": "application/xml; charset=utf-8", "Depth": "1", "Accept": "application/xml"}
        else:
            raise CalendarError("calendar.invalid_read")
        return self._exchange(method, url, fixed, body)

    def send_once(self, *, url, method, condition, body):
        self._resource(url)
        matching = set(condition) == {"If-Match"} and re.fullmatch(r'"[!#-~]{1,1024}"', condition["If-Match"])
        if (not self.reader.source.provider_can_write or
                not (matching or method == "PUT" and condition == {"If-None-Match": "*"})):
            raise CalendarError("calendar.invalid_condition")
        headers = dict(condition)
        if method == "PUT" and isinstance(body, bytes) and 0 < len(body) <= _LIMIT:
            headers["Content-Type"] = "text/calendar; charset=utf-8"
        elif method != "DELETE" or body is not None:
            raise CalendarError("calendar.invalid_write")
        return self._exchange(method, url, headers, body).status

    def _exchange(self, method, url, headers, body):
        target = urlsplit(url)
        deadline = time.monotonic() + 10
        try:
            login, password = self._login.reveal(), self._password.reveal()
            if b":" in login or len(login) + len(password) > 2048:
                raise ValueError
            auth = b64encode(login + b":" + password).decode("ascii")
            with closing(HTTPSConnection(target.hostname, timeout=10, context=ssl.create_default_context())) as connection:
                connection.set_debuglevel(0)
                connection.request(method, target.path, body=body, headers={
                    **headers, "Authorization": "Basic " + auth, "Accept-Encoding": "identity", "Connection": "close"})
                with connection.getresponse() as response:
                    status = response.status
                    if 300 <= status < 400 or time.monotonic() >= deadline:
                        raise ValueError
                    if method in ("PUT", "DELETE") or status not in (200, 207):
                        return ReadResponse(status, url, b"")
                    if response.getheader("Content-Encoding", "identity").lower() != "identity":
                        raise ValueError
                    data = bytearray()
                    while True:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0 or len(data) > _LIMIT:
                            raise ValueError
                        if connection.sock:
                            connection.sock.settimeout(remaining)
                        chunk = response.read1(min(65536, _LIMIT + 1 - len(data)))
                        if not chunk:
                            break
                        data.extend(chunk)
                    if response.length or time.monotonic() >= deadline:
                        raise ValueError
                    return ReadResponse(status, url, bytes(data), response.getheader("ETag"))
        except Exception:
            pass
        raise CalendarError("calendar.icloud_unavailable")


def enrolled_resolver(calendars):
    """Reject ambiguous owner mappings, including two owners of the same collection."""
    owners, sources, urls = {}, set(), set()
    for calendar in calendars:
        source = calendar.reader.source
        key = (source.account.household_id, source.owner_principal_id)
        url = urlsplit(calendar.reader.collection).path
        if key in owners or source.source_id in sources or url in urls:
            raise CalendarError("calendar.duplicate_enrollment")
        owners[key] = calendar
        sources.add(source.source_id)
        urls.add(url)

    class Directory:
        def __call__(self, household, principal):
            return owners[(household, principal)]

        def household_calendars(self, household):
            return tuple(calendar for (home, _), calendar in owners.items() if home == household)

    return Directory()
