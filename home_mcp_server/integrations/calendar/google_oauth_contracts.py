"""Inert server metadata for future Google onboarding; never grants or secrets."""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import ipaddress
import re
import unicodedata
from urllib.parse import urlsplit
from uuid import UUID

from ...security.source_bindings import MAX_BINDING_VERSION
from .models import CalendarError


MAX_VERSION = MAX_BINDING_VERSION
MAX_CHOICES = 64


def _deny():
    raise CalendarError("calendar.invalid_oauth_metadata")


def _uuid(value):
    if type(value) is not UUID or value.int == 0:
        _deny()


def _version(value):
    if type(value) is not int or not 1 <= value <= MAX_VERSION:
        _deny()


def _text(value, maximum=1024):
    if (type(value) is not str or not 1 <= len(value) <= maximum or value != value.strip()
            or unicodedata.normalize("NFC", value) != value
            or any(unicodedata.category(c) in {"Cc", "Cf", "Cs"} for c in value)):
        _deny()


def _calendar_id(value):
    _text(value)
    if value.lower() in {"primary", "default", "last-used"}:
        _deny()


class OAuthFlow(str, Enum):
    UNSELECTED = "unselected"
    WEB_BACKEND = "web_backend"
    DESKTOP_LOOPBACK = "desktop_loopback"


class GoogleReadScope(str, Enum):
    EVENTS = "https://www.googleapis.com/auth/calendar.events.readonly"
    CALENDAR_LIST = "https://www.googleapis.com/auth/calendar.calendarlist.readonly"
    OPENID = "openid"


READ_SCOPES = (GoogleReadScope.EVENTS, GoogleReadScope.CALENDAR_LIST)


def _redirect(value, flow):
    valid = False
    try:
        _text(value, 2048)
        if (any(ord(c) > 126 for c in value) or any(c in value for c in "?#\\%")
                or not re.fullmatch(r"/[A-Za-z0-9_/-]*", urlsplit(value).path)
                or "//" in urlsplit(value).path):
            raise ValueError
        parsed = urlsplit(value)
        host = parsed.hostname
        if parsed.username is not None or parsed.password is not None or not host:
            raise ValueError
        if flow is OAuthFlow.WEB_BACKEND:
            if parsed.scheme != "https" or parsed.port not in {None, 443}:
                raise ValueError
            if parsed.netloc != host + (":443" if parsed.port == 443 else ""):
                raise ValueError
            try:
                ipaddress.ip_address(host)
                is_ip = True
            except ValueError:
                is_ip = False
            if is_ip or re.fullmatch(r"[0-9.]+", host):
                raise ValueError
            labels = host.split(".")
            if (len(host) > 253 or len(labels) < 2 or labels[-1] in {"localhost", "local", "internal"}
                    or not re.fullmatch(r"[a-z][a-z0-9-]{1,62}", labels[-1])
                    or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels)):
                raise ValueError
        else:
            if (parsed.scheme != "http" or host not in {"127.0.0.1", "::1"}
                    or parsed.port is None or not 1 <= parsed.port <= 65535
                    or parsed.netloc != ("[::1]" if host == "::1" else host) + ":" + str(parsed.port)):
                raise ValueError
        valid = True
    except Exception:
        pass
    if not valid:
        _deny()


@dataclass(frozen=True, slots=True, repr=False)
class OAuthClientProfile:
    flow: OAuthFlow = OAuthFlow.UNSELECTED
    client_id: str | None = None  # public client identifier, never client secret
    redirect_uri: str | None = None
    scopes: tuple[GoogleReadScope, ...] = READ_SCOPES

    def __post_init__(self):
        if (type(self.flow) is not OAuthFlow or type(self.scopes) is not tuple or not 2 <= len(self.scopes) <= 3
                or any(type(scope) is not GoogleReadScope for scope in self.scopes)
                or len(set(self.scopes)) != len(self.scopes) or not set(READ_SCOPES) <= set(self.scopes)):
            _deny()
        if self.flow is OAuthFlow.UNSELECTED:
            if self.client_id is not None or self.redirect_uri is not None:
                _deny()
        else:
            _text(self.client_id, 256)
            if not re.fullmatch(r"[A-Za-z0-9_-]+\.apps\.googleusercontent\.com", self.client_id):
                _deny()
            _redirect(self.redirect_uri, self.flow)


@dataclass(frozen=True, slots=True, repr=False)
class GoogleAccountMetadata:
    account_id: UUID
    household_id: UUID
    provider_account_key: str
    account_version: int

    def __post_init__(self):
        _uuid(self.account_id)
        _uuid(self.household_id)
        _text(self.provider_account_key)
        _version(self.account_version)


class GoogleCalendarRole(str, Enum):
    OWNER = "owner"
    WRITER = "writer"
    READER = "reader"
    FREE_BUSY_READER = "freeBusyReader"
    WRITER_WITHOUT_PRIVATE_ACCESS = "writerWithoutPrivateAccess"


@dataclass(frozen=True, slots=True, repr=False)
class CalendarChoice:
    account: GoogleAccountMetadata
    provider_calendar_id: str
    label: str
    timezone_name: str
    access_role: GoogleCalendarRole

    def __post_init__(self):
        if type(self.account) is not GoogleAccountMetadata or type(self.access_role) is not GoogleCalendarRole:
            _deny()
        _calendar_id(self.provider_calendar_id)
        _text(self.label, 128)
        _text(self.timezone_name, 128)
        if (not re.fullmatch(r"[A-Za-z0-9_+\-]+(?:/[A-Za-z0-9_+\-]+)*", self.timezone_name)
                or self.timezone_name in {"localtime", "posixrules"}):
            _deny()


@dataclass(frozen=True, slots=True, repr=False)
class CalendarChoiceBatch:
    account: GoogleAccountMetadata
    choices: tuple[CalendarChoice, ...]

    def __post_init__(self):
        if (type(self.account) is not GoogleAccountMetadata or type(self.choices) is not tuple
                or len(self.choices) > MAX_CHOICES
                or any(type(choice) is not CalendarChoice or choice.account != self.account for choice in self.choices)
                or len({choice.provider_calendar_id for choice in self.choices}) != len(self.choices)):
            _deny()


class FamilyCalendarAccess(str, Enum):
    HIDDEN = "hidden"
    BUSY = "busy"
    TITLES = "titles"
    DETAILS = "details"


@dataclass(frozen=True, slots=True, repr=False)
class FamilyCalendarAccessDraft:
    household_id: UUID
    account_id: UUID
    member_id: UUID
    provider_calendar_id: str
    level: FamilyCalendarAccess = FamilyCalendarAccess.HIDDEN

    def __post_init__(self):
        for value in (self.household_id, self.account_id, self.member_id):
            _uuid(value)
        _calendar_id(self.provider_calendar_id)
        if type(self.level) is not FamilyCalendarAccess:
            _deny()
