"""Private, dormant fixed Google setup wire. No OAuth, identity or grant authority."""
from __future__ import annotations

import base64
from dataclasses import dataclass
from enum import Enum
from http.client import HTTPSConnection, IncompleteRead
import json
import math
import re
import ssl
import threading
import time
from types import MappingProxyType
import unicodedata
from urllib.error import HTTPError
from urllib.parse import urlencode

from ...security.contracts import SecretValue
from .google_oauth_contracts import (CalendarChoice, CalendarChoiceBatch, GoogleAccountMetadata,
                                     GoogleCalendarRole, GoogleReadScope, OAuthClientProfile, OAuthFlow)
from .models import CalendarError


class _Failure(Exception):
    pass


def _fail(code="invalid_request"):
    raise _Failure("calendar.setup_" + code)


def _safe(call):
    failure = None
    try:
        return call()
    except _Failure as error:
        failure = error.args[0]
    except Exception:
        failure = "calendar.setup_unavailable"
    raise CalendarError(failure) from None


class SetupOperation(str, Enum):
    INITIAL = "initial"
    REFRESH = "refresh"


@dataclass(frozen=True, slots=True)
class SetupLimits:
    request_seconds: float = 10.0
    aggregate_seconds: float = 60.0
    token_bytes: int = 32768
    certificate_bytes: int = 65536
    list_page_bytes: int = 524288
    list_total_bytes: int = 1048576
    total_bytes: int = 2097152
    list_pages: int = 4
    calendar_rows: int = 64

    def __post_init__(self):
        for name, cap in (("request_seconds",10),("aggregate_seconds",60)):
            value = getattr(self,name)
            if type(value) not in {int,float} or not math.isfinite(value) or not 0 < value <= cap:
                raise CalendarError("calendar.setup_invalid_limits")
        for name, cap in (("token_bytes",32768),("certificate_bytes",65536),("list_page_bytes",524288),
                          ("list_total_bytes",1048576),("total_bytes",2097152),("list_pages",4),("calendar_rows",64)):
            value = getattr(self,name)
            if type(value) is not int or not 1 <= value <= cap:
                raise CalendarError("calendar.setup_invalid_limits")


@dataclass(frozen=True, slots=True)
class SetupUsage:
    requests: int
    token_posts: int
    certificate_gets: int
    list_pages: int
    calendar_rows: int
    body_bytes: int
    list_bytes: int


class SetupBudget:
    """Serializes each wire request; shared counters never reset between pages."""
    def __init__(self, operation=SetupOperation.INITIAL, limits=SetupLimits(), *, clock=time.monotonic):
        if type(operation) is not SetupOperation or type(limits) is not SetupLimits or not callable(clock):
            raise CalendarError("calendar.setup_invalid_limits")
        self.operation, self.limits, self._clock = operation, limits, clock
        self._lock = threading.RLock()
        self._last = self._deadline = None
        self._requests = self._posts = self._certs = self._pages = self._rows = self._bytes = self._list_bytes = 0
        _safe(self._remaining)

    def _remaining(self):
        now = self._clock()
        if type(now) not in {int,float} or not math.isfinite(now) or self._last is not None and now < self._last:
            _fail("invalid_clock")
        self._last = now
        if self._deadline is None:
            self._deadline = now + self.limits.aggregate_seconds
        remaining = self._deadline - now
        if remaining <= 0:
            _fail("budget_exhausted")
        return min(remaining,self.limits.request_seconds)

    def _admit(self, kind):
        timeout = self._remaining()
        if self._rows > self.limits.calendar_rows or self._bytes >= self.limits.total_bytes:
            _fail("budget_exhausted")
        if kind in {"code","refresh"}:
            if (self._posts or (kind == "code") != (self.operation is SetupOperation.INITIAL)):
                _fail("budget_exhausted")
            cap = self.limits.token_bytes
            self._posts += 1
        elif kind == "certs":
            if self._certs:
                _fail("budget_exhausted")
            cap = self.limits.certificate_bytes
            self._certs += 1
        else:
            if (self.operation is not SetupOperation.INITIAL or self._pages >= self.limits.list_pages
                    or self._rows >= self.limits.calendar_rows or self._list_bytes >= self.limits.list_total_bytes):
                _fail("budget_exhausted")
            cap = min(self.limits.list_page_bytes,self.limits.list_total_bytes-self._list_bytes)
            self._pages += 1
        self._requests += 1
        return timeout,min(cap,self.limits.total_bytes-self._bytes)

    def _charge_bytes(self, kind, size):
        self._bytes += size
        if kind == "list":
            self._list_bytes += size
        self._remaining()
        if self._bytes > self.limits.total_bytes or self._list_bytes > self.limits.list_total_bytes:
            _fail("budget_exhausted")

    def _charge_rows(self, size):
        with self._lock:
            self._rows += size  # observed work survives quota/clock rejection
            self._remaining()
            if self._rows > self.limits.calendar_rows:
                _fail("budget_exhausted")

    def _complete(self):
        with self._lock:
            self._remaining()
            if self._rows > self.limits.calendar_rows or self._bytes > self.limits.total_bytes:
                _fail("budget_exhausted")

    @property
    def usage(self):
        with self._lock:
            return SetupUsage(self._requests,self._posts,self._certs,self._pages,self._rows,self._bytes,self._list_bytes)


def _connect(host, timeout):
    context = ssl.create_default_context()
    context.set_alpn_protocols(["http/1.1"])
    connection = HTTPSConnection(host,port=443,timeout=timeout,context=context)
    connection.set_debuglevel(0)
    return connection


def _secret(value, maximum=8192, pattern=None):
    raw = value.reveal()
    if (type(raw) is not bytes or not 1 <= len(raw) <= maximum
            or any(c < 33 or c > 126 for c in raw) or pattern is not None and not re.fullmatch(pattern,raw)):
        _fail("invalid_secret")
    return raw.decode("ascii")


def _identifier(value, maximum=1024):
    if (type(value) is not str or not 1 <= len(value) <= maximum or value != value.strip()
            or unicodedata.normalize("NFC",value) != value
            or any(unicodedata.category(c) in {"Cc","Cf","Cs"} for c in value)):
        _fail("invalid_response")
    return value


def _pairs(pairs):
    result = {}
    for key,value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def _constant(value):
    raise ValueError


def _json(body):
    failed = False
    result = None
    try:
        result = json.loads(body.decode("utf-8"),object_pairs_hook=_pairs,parse_constant=_constant)
        if type(result) is not dict:
            raise ValueError
    except Exception:
        failed = True
    if failed:
        _fail("invalid_response")
    return result


class _TokenResponse:
    """Internal only; no dict/dataclass/JSON export and no claim of a valid grant."""
    __slots__ = ("access_token","refresh_token","id_token","expires_in","scopes","refresh_token_expires_in")

    def __init__(self,value):
        allowed = {"access_token","refresh_token","id_token","token_type","expires_in","scope","refresh_token_expires_in"}
        if (value.keys()-allowed or value.get("token_type") != "Bearer"
                or type(value.get("expires_in")) is not int or not 1 <= value["expires_in"] <= 86400):
            _fail("invalid_response")
        for name in ("access_token","refresh_token","id_token"):
            raw = value.get(name)
            if name == "access_token" or name in value:
                if (type(raw) is not str or not 1 <= len(raw) <= (16384 if name == "id_token" else 8192)
                        or any(ord(c)<33 or ord(c)>126 for c in raw)):
                    _fail("invalid_response")
                if name == "access_token" and not re.fullmatch(r"[A-Za-z0-9._~+/\-]+=*",raw):
                    _fail("invalid_response")
                raw = SecretValue(raw.encode("ascii"))
            setattr(self,name,raw)
        scopes = None
        if "scope" in value:
            raw = value["scope"]
            if type(raw) is not str or not raw or raw != raw.strip() or len(raw) > 512:
                _fail("invalid_response")
            words = raw.split(" ")
            if len(words) > 3 or len(set(words)) != len(words) or any(word not in {s.value for s in GoogleReadScope} for word in words):
                _fail("invalid_response")
            scopes = tuple(GoogleReadScope(word) for word in words)
        refresh_expiry = value.get("refresh_token_expires_in")
        if "refresh_token_expires_in" in value and (type(refresh_expiry) is not int or not 1 <= refresh_expiry <= (1<<63)-1):
            _fail("invalid_response")
        self.expires_in,self.scopes,self.refresh_token_expires_in = value["expires_in"],scopes,refresh_expiry

    def __repr__(self):
        return "<GoogleSetupTokenResponse redacted>"


class FixedGoogleSetupHttp:
    __slots__ = ("_enabled",)

    def __init__(self, *, enabled=False):
        if type(enabled) is not bool:
            raise CalendarError("calendar.setup_invalid_configuration")
        self._enabled = enabled

    def _local(self,budget,*secrets):
        if not self._enabled or type(budget) is not SetupBudget or any(type(s) is not SecretValue for s in secrets):
            _fail("invalid_request")

    def _profile(self,profile):
        if type(profile) is not OAuthClientProfile or profile.flow is not OAuthFlow.DESKTOP_LOOPBACK:
            _fail("invalid_request")

    def _wire(self,kind,budget,prepare):
        with budget._lock:
            timeout,cap = budget._admit(kind)
            request_deadline = budget._last + timeout
            def remaining():
                aggregate = budget._remaining()
                request = request_deadline - budget._last
                if request <= 0:
                    _fail("budget_exhausted")
                return min(aggregate,request)
            host = "oauth2.googleapis.com" if kind in {"code","refresh"} else "www.googleapis.com"
            target,headers,body = prepare()  # after all local checks/admission
            method = "POST" if kind in {"code","refresh"} else "GET"
            connection = response = extra_response = None
            try:
                connection = _connect(host,remaining())
                connection.timeout = remaining()
                connection.request(method,target,body=body,headers=headers)
                remaining()
                response = connection.getresponse()
                remaining()
                status = response.status
                if type(status) is not int or status != 200:
                    _fail("provider_rejected")  # never read/echo error bodies or statuses
                framing = {}
                for name,value in response.getheaders():
                    key = name.lower()
                    if key in {"content-length","content-encoding","transfer-encoding"}:
                        if key in framing or type(value) is not str:
                            _fail("invalid_response")
                        framing[key] = value
                if (framing.get("content-encoding","identity").lower() != "identity"
                        or framing.get("transfer-encoding","chunked").lower() != "chunked"
                        or "content-length" in framing and "transfer-encoding" in framing):
                    _fail("invalid_response")
                length = framing.get("content-length")
                if length is not None:
                    if not re.fullmatch(r"[0-9]{1,20}",length):
                        _fail("invalid_response")
                    length = int(length)
                    if length > cap:
                        _fail("response_too_large")
                chunks,size = [],0
                while True:
                    remaining()
                    try:
                        chunk = response.read1(min(65536,cap-size+1))
                    except IncompleteRead as error:
                        if type(error.partial) is bytes:
                            budget._charge_bytes(kind,len(error.partial))
                        raise
                    if type(chunk) is not bytes:
                        _fail("invalid_response")
                    size += len(chunk)
                    budget._charge_bytes(kind,len(chunk))
                    remaining()
                    if size > cap:
                        _fail("response_too_large")
                    if not chunk:
                        break
                    chunks.append(chunk)
                if length is not None and length != size:
                    _fail("invalid_response")
                return b"".join(chunks)
            except HTTPError as error:
                extra_response = error  # instrumentation wrapper only; preserve acquired response too
                raise
            finally:
                cleanup_failed = False
                for item in (extra_response,response,connection):
                    if item is not None:
                        try:
                            item.close()
                        except Exception:
                            cleanup_failed = True
                if cleanup_failed:
                    _fail("unavailable")

    @staticmethod
    def _headers():
        return {"Accept":"application/json","Accept-Encoding":"identity","Connection":"close"}

    @staticmethod
    def _form(form):
        body = urlencode(form).encode("ascii")
        if len(body) > 32768:
            _fail("invalid_request")
        return body

    def exchange_code(self,profile,*,client_secret,code,verifier,budget):
        def run():
            self._local(budget,client_secret,code,verifier)
            self._profile(profile)
            def prepare():
                form = {"grant_type":"authorization_code","client_id":profile.client_id,
                        "redirect_uri":profile.redirect_uri,"client_secret":_secret(client_secret),
                        "code":_secret(code),"code_verifier":_secret(verifier,128,rb"[A-Za-z0-9._~\-]{43,128}")}
                headers = self._headers()
                headers["Content-Type"] = "application/x-www-form-urlencoded"
                return "/token",headers,self._form(form)
            value = _json(self._wire("code",budget,prepare))
            result = _TokenResponse(value)
            budget._complete()
            return result
        return _safe(run)

    def refresh(self,profile,*,client_secret,refresh_token,budget):
        def run():
            self._local(budget,client_secret,refresh_token)
            self._profile(profile)
            def prepare():
                form = {"grant_type":"refresh_token","client_id":profile.client_id,
                        "client_secret":_secret(client_secret),"refresh_token":_secret(refresh_token)}
                headers = self._headers()
                headers["Content-Type"] = "application/x-www-form-urlencoded"
                return "/token",headers,self._form(form)
            value = _json(self._wire("refresh",budget,prepare))
            result = _TokenResponse(value)
            budget._complete()
            return result
        return _safe(run)

    def certificates(self,*,budget):
        def run():
            self._local(budget)
            value = _json(self._wire("certs",budget,lambda:("/oauth2/v1/certs",self._headers(),None)))
            if not 1 <= len(value) <= 16 or "keys" in value:
                _fail("invalid_response")
            for kid,pem in value.items():
                if (type(kid) is not str or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}",kid)
                        or type(pem) is not str or len(pem) > 16384):
                    _fail("invalid_response")
                match = re.fullmatch(r"-----BEGIN CERTIFICATE-----\r?\n([A-Za-z0-9+/=\r\n]+)\r?\n-----END CERTIFICATE-----\r?\n?",pem)
                decoded = None
                if match is not None:
                    try:
                        decoded = base64.b64decode(match[1].replace("\r","").replace("\n",""),validate=True)
                    except ValueError:
                        pass
                if not decoded:
                    _fail("invalid_response")
            budget._complete()
            return MappingProxyType(value)  # PEM envelope only; library verifies X509/signatures later
        return _safe(run)

    def calendar_choices(self,account,access_token,*,budget):
        def run():
            self._local(budget,access_token)
            if type(account) is not GoogleAccountMetadata:
                _fail("invalid_request")
            # Only request calendars eligible for this family connection. Read-only
            # subscriptions can have incomplete metadata and cannot show private events.
            params = {"maxResults":"64","showDeleted":"false","minAccessRole":"writer",
                      "fields":"kind,items(id,summary,timeZone,accessRole,deleted),nextPageToken"}
            choices,ids,cursors = [],set(),set()
            while True:
                def prepare():
                    headers = self._headers()
                    headers["Authorization"] = "Bearer " + _secret(access_token,8192,rb"[A-Za-z0-9._~+/\-]+=*")
                    return "/calendar/v3/users/me/calendarList?"+urlencode(params),headers,None
                value = _json(self._wire("list",budget,prepare))
                if type(value.get("items")) is list:
                    budget._charge_rows(len(value["items"]))
                if (value.keys()-{"kind","items","nextPageToken"} or value.get("kind") != "calendar#calendarList"
                        or type(value.get("items")) is not list or len(value["items"]) > 64):
                    _fail("invalid_response")
                for row in value["items"]:
                    if type(row) is not dict or row.keys()-{"id","summary","timeZone","accessRole","deleted"}:
                        _fail("invalid_response")
                    identifier = _identifier(row.get("id"))
                    if identifier.lower() in {"primary","default","last-used"} or identifier in ids:
                        _fail("invalid_response")
                    ids.add(identifier)
                    if "deleted" in row and type(row["deleted"]) is not bool:
                        _fail("invalid_response")
                    if row.get("deleted",False):
                        continue
                    failed = False
                    try:
                        item = CalendarChoice(account,identifier,row["summary"],row["timeZone"],GoogleCalendarRole(row["accessRole"]))
                    except Exception:
                        failed = True
                    if failed:
                        _fail("invalid_response")
                    choices.append(item)
                if "nextPageToken" not in value:
                    budget._complete()
                    return CalendarChoiceBatch(account,tuple(choices))
                cursor = _identifier(value["nextPageToken"],4096)
                if cursor in cursors:
                    _fail("invalid_response")
                cursors.add(cursor)
                params["pageToken"] = cursor
        return _safe(run)
