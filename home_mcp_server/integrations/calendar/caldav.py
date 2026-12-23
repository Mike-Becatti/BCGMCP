"""Read-only iCloud CalDAV discovery, raw resources and bounded day/week queries."""
from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import date
import re
from urllib.parse import unquote, urljoin, urlsplit
from xml.etree import ElementTree as ET
from xml.sax.saxutils import escape
from uuid import UUID

from .models import CalendarError, CalendarSource, EventFacts, Provider, SyncCursor, ZoneResolver, opaque
from .time_windows import WindowKind, civil_query_window
from .transport import ReadTransport, checked_read, validate_https


D = "{DAV:}"
C = "{urn:ietf:params:xml:ns:caldav}"
QUERY_VERSION = "icloud-collection-v1"


def icloud_url(value: str, *, base: str = "https://caldav.icloud.com/") -> str:
    url = urljoin(base, value)
    parsed = urlsplit(url)
    host = parsed.hostname or ""
    if host != "caldav.icloud.com" and not re.fullmatch(r"p[0-9]{1,3}-caldav\.icloud\.com", host):
        raise CalendarError("calendar.invalid_provider_url")
    validate_https(url, frozenset({host}))
    path = unquote(parsed.path)
    if parsed.query or "\\" in path or any(p in {".", ".."} for p in path.split("/")):
        raise CalendarError("calendar.invalid_provider_url")
    return url


@dataclass(frozen=True, slots=True, repr=False)
class DiscoveredCalendar:
    url: str
    supports_sync: bool
    # Only for local calendar selection. Identically named calendars are common.
    display_name: str | None = None


@dataclass(frozen=True, slots=True, repr=False)
class CaldavResource:
    url: str
    etag: str | None
    calendar_data: str | None
    deleted: bool = False


@dataclass(frozen=True, slots=True, repr=False)
class CaldavBatch:
    source_id: UUID
    resources: tuple[CaldavResource, ...]
    cursor: SyncCursor | None
    full_snapshot: bool


def _xml(body: bytes):
    # ElementTree must never process provider DTD/entity declarations.
    if b"<!" in body or b"\x00" in body:
        raise CalendarError("calendar.invalid_provider_xml")
    try:
        root = ET.fromstring(body)
        if root.tag != D + "multistatus" or sum(1 for _ in root.iter()) > 10000:
            raise ValueError
        return root
    except (ValueError, ET.ParseError):
        raise CalendarError("calendar.invalid_provider_xml") from None


def _status(text: str | None) -> int:
    if not isinstance(text, str) or not re.fullmatch(r"HTTP/1\.[01] [1-5][0-9]{2}(?: [^\r\n]*)?", text):
        raise CalendarError("calendar.invalid_provider_xml")
    return int(text.split(" ")[1])


def _properties(response):
    result = {}
    for propstat in response.findall(D + "propstat"):
        status = _status(propstat.findtext(D + "status"))
        if status != 200:
            continue
        prop = propstat.find(D + "prop")
        if prop is None:
            raise CalendarError("calendar.invalid_provider_xml")
        for child in prop:
            if child.tag in result:
                raise CalendarError("calendar.duplicate_provider_property")
            result[child.tag] = child
    return result


class CaldavReadAdapter:
    def __init__(self, source: CalendarSource, transport: ReadTransport):
        if source.account.provider is not Provider.ICLOUD:
            raise CalendarError("calendar.provider_mismatch")
        self.source, self._transport = source, transport
        self.collection = icloud_url(source.provider_calendar_id)
        if not self.collection.endswith("/"):
            raise CalendarError("calendar.invalid_collection_url")

    def _read(self, method, url, body=None, *, depth="0", etag=None):
        icloud_url(url)
        headers = {"Accept": "application/xml", "Depth": depth}
        if body is not None:
            headers["Content-Type"] = "application/xml; charset=utf-8"
        if etag is not None:
            headers["If-None-Match"] = opaque(etag)
        response = checked_read(self._transport, method, url, headers=headers, body=body)
        if response.status in {401, 403}:
            # Invalid sync-token is resolved separately below from DAV:error.
            if method == "REPORT" and b"valid-sync-token" in response.body:
                raise CalendarError("calendar.full_resync_required")
            raise CalendarError("calendar.provider_access_denied")
        if response.status == 410:
            raise CalendarError("calendar.full_resync_required")
        return response

    def _report(self, url, body, *, method="PROPFIND", depth="0"):
        response = self._read(method, url, body, depth=depth)
        if response.status != 207:
            raise CalendarError("calendar.provider_unavailable")
        return _xml(response.body)

    def discover(self) -> tuple[DiscoveredCalendar, ...]:
        """Discovery is inert metadata; caller must approve exact source bindings."""
        url = "https://caldav.icloud.com/"
        for tag in (D + "current-user-principal", C + "calendar-home-set"):
            body = ('<d:propfind xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><d:prop>'
                    + ('<d:current-user-principal/>' if tag.startswith(D) else '<c:calendar-home-set/>')
                    + '</d:prop></d:propfind>').encode()
            root = self._report(url, body)
            matches = []
            for response in root.findall(D + "response"):
                href = response.findtext(D + "href")
                if not href:
                    raise CalendarError("calendar.invalid_discovery")
                response_url = icloud_url(href, base=url)
                if response_url != url:
                    raise CalendarError("calendar.discovery_identity_mismatch")
                prop = _properties(response).get(tag)
                if prop is not None:
                    matches.extend(child.text for child in prop.findall(D + "href"))
            if len(matches) != 1 or not matches[0]:
                raise CalendarError("calendar.invalid_discovery")
            url = icloud_url(matches[0], base=url)
        body = b'<d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/><d:displayname/><d:supported-report-set/></d:prop></d:propfind>'
        root = self._report(url, body, depth="1")
        result, seen = [], set()
        for response in root.findall(D + "response"):
            href_text = response.findtext(D + "href")
            if not href_text:
                raise CalendarError("calendar.invalid_discovery")
            href = icloud_url(href_text, base=url)
            self._member(href, url, allow_collection=True)
            if href in seen:
                raise CalendarError("calendar.duplicate_provider_identity")
            seen.add(href)
            props = _properties(response)
            types = props.get(D + "resourcetype")
            if types is not None and types.find(C + "calendar") is not None:
                if not href.endswith("/"):
                    raise CalendarError("calendar.invalid_collection_url")
                reports = props.get(D + "supported-report-set")
                supports = reports is not None and reports.find(".//" + D + "sync-collection") is not None
                name = props.get(D + "displayname")
                label = name.text.strip() if name is not None and name.text else None
                result.append(DiscoveredCalendar(href, supports, opaque(label, maximum=256) if label else None))
        if len(result) > 100:
            raise CalendarError("calendar.discovery_budget_exhausted")
        return tuple(result)

    @staticmethod
    def _member(url, collection, *, allow_collection=False):
        parsed, base = urlsplit(url), urlsplit(collection)
        if (parsed.netloc != base.netloc or not parsed.path.startswith(base.path)
                or not allow_collection and parsed.path == base.path
                or "/" in unquote(parsed.path[len(base.path):]).rstrip("/")):
            raise CalendarError("calendar.resource_outside_collection")

    def get_resource(self, url: str, *, etag: str | None = None) -> CaldavResource | None:
        url = icloud_url(url, base=self.collection)
        self._member(url, self.collection)
        response = self._read("GET", url, etag=etag)
        if response.status == 304 and etag is not None:
            return None
        if response.status != 200 or response.etag is None:
            raise CalendarError("calendar.invalid_provider_resource")
        try:
            text = response.body.decode("utf-8")
        except UnicodeError:
            raise CalendarError("calendar.invalid_provider_resource") from None
        return CaldavResource(url, opaque(response.etag), text)

    def read_window(self, *, chosen_date: date, kind: WindowKind, week_start: int,
                    resolve_zone: ZoneResolver) -> tuple[EventFacts, ...]:
        """One collection, one day or week. Internal facts still require per-viewer authorization."""
        from .ics import parse_ics
        from .recurrence import expand_document
        from .window_read import _protected_title

        window = civil_query_window(chosen_date=chosen_date, kind=kind, week_start=week_start,
                                    timezone_name=self.source.timezone_name, resolve_zone=resolve_zone)
        # Request entire matching resources. Server-expanded instances can lose the
        # original series title and privacy classification when an exception is renamed.
        body = ('<c:calendar-query xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">'
                '<d:prop><d:getetag/><c:calendar-data/></d:prop><c:filter>'
                '<c:comp-filter name="VCALENDAR"><c:comp-filter name="VEVENT">'
                f'<c:time-range start="{window.start:%Y%m%dT%H%M%SZ}" end="{window.end:%Y%m%dT%H%M%SZ}"/>'
                '</c:comp-filter></c:comp-filter></c:filter></c:calendar-query>').encode()
        root = self._report(self.collection, body, method="REPORT", depth="1")
        if len(root) > 250 or any(child.tag != D + "response" for child in root):
            raise CalendarError("calendar.invalid_window_page")
        events, resources, uids, identities = [], set(), set(), set()
        for response in root:
            hrefs = response.findall(D + "href")
            if (len(hrefs) != 1 or not hrefs[0].text or response.find(D + "status") is not None
                    or response.find(D + "error") is not None
                    or any(_status(p.findtext(D + "status")) != 200 for p in response.findall(D + "propstat"))):
                raise CalendarError("calendar.invalid_provider_resource")
            href = icloud_url(hrefs[0].text, base=self.collection)
            self._member(href, self.collection)
            if href in resources:
                raise CalendarError("calendar.duplicate_provider_identity")
            resources.add(href)
            props = _properties(response)
            etag, data = props.get(D + "getetag"), props.get(C + "calendar-data")
            if etag is None or not etag.text or data is None or not data.text or len(data):
                raise CalendarError("calendar.invalid_provider_resource")
            doc = parse_ics(self.source, href, etag.text, data.text.encode(), resolve_zone)
            master = next(e.facts for e in doc.events if e.facts.identity.series_id is None)
            if master.identity.uid in uids:
                raise CalendarError("calendar.duplicate_provider_identity")
            uids.add(master.identity.uid)
            protected = master.provider_private or _protected_title(master.title)
            for occurrence in expand_document(doc, self.source, window, resolve_zone):
                facts = occurrence.facts
                if len(events) >= 2000 or facts.identity.event_id in identities:
                    raise CalendarError("calendar.invalid_window_event_set")
                identities.add(facts.identity.event_id)
                events.append(replace(facts, description=None, location=None,
                                      provider_private=protected or facts.provider_private
                                      or _protected_title(facts.title)))
        return tuple(events)

    def sync(self, *, supports_sync: bool, cursor: SyncCursor | None = None) -> CaldavBatch:
        if type(supports_sync) is not bool or cursor is not None and not supports_sync:
            raise CalendarError("calendar.invalid_sync_mode")
        if cursor is not None:
            cursor.validate(self.source, QUERY_VERSION)
        if supports_sync:
            token = escape(cursor.token) if cursor else ""
            body = (f'<d:sync-collection xmlns:d="DAV:"><d:sync-token>{token}</d:sync-token>'
                    '<d:sync-level>1</d:sync-level><d:prop><d:getetag/></d:prop></d:sync-collection>').encode()
            root = self._report(self.collection, body, method="REPORT")
            tokens = root.findall(D + "sync-token")
            if len(tokens) != 1:
                raise CalendarError("calendar.invalid_sync_cursor")
            next_cursor = SyncCursor(self.source.source_id, self.source.binding_version,
                                     self.source.account.credential_version, QUERY_VERSION,
                                     opaque(tokens[0].text, maximum=4096))
        else:
            body = b'<d:propfind xmlns:d="DAV:"><d:prop><d:getetag/><d:resourcetype/></d:prop></d:propfind>'
            root = self._report(self.collection, body, depth="1")
            next_cursor = None
        listed, deleted, seen = {}, [], set()
        for response in root.findall(D + "response"):
            href_text = response.findtext(D + "href")
            if not href_text:
                raise CalendarError("calendar.invalid_provider_xml")
            href = icloud_url(href_text, base=self.collection)
            if href == self.collection and not supports_sync:
                continue
            self._member(href, self.collection)
            if href in seen or len(seen) >= 1000:
                raise CalendarError("calendar.sync_budget_exhausted")
            seen.add(href)
            status = response.findtext(D + "status")
            if status is not None:
                if _status(status) == 404 and cursor is not None:
                    deleted.append(CaldavResource(href, None, None, True))
                    continue
                raise CalendarError("calendar.invalid_provider_resource")
            prop = _properties(response).get(D + "getetag")
            if prop is None:
                raise CalendarError("calendar.invalid_provider_resource")
            listed[href] = opaque(prop.text)
        resources = list(deleted)
        urls = list(listed)
        for offset in range(0, len(urls), 100):
            batch = urls[offset:offset + 100]
            hrefs = "".join(f"<d:href>{escape(urlsplit(url).path)}</d:href>" for url in batch)
            body = ('<c:calendar-multiget xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">'
                    '<d:prop><d:getetag/><c:calendar-data/></d:prop>' + hrefs + '</c:calendar-multiget>').encode()
            response_root = self._report(self.collection, body, method="REPORT")
            fetched = set()
            for response in response_root.findall(D + "response"):
                href_text = response.findtext(D + "href")
                if not href_text:
                    raise CalendarError("calendar.invalid_provider_xml")
                href = icloud_url(href_text, base=self.collection)
                if href not in batch or href in fetched or response.find(D + "status") is not None:
                    raise CalendarError("calendar.invalid_provider_resource")
                fetched.add(href)
                props = _properties(response)
                etag, data = props.get(D + "getetag"), props.get(C + "calendar-data")
                if etag is None or data is None or etag.text != listed[href] or data.text is None:
                    raise CalendarError("calendar.resource_changed_during_sync")
                resources.append(CaldavResource(href, etag.text, data.text))
            if fetched != set(batch):
                raise CalendarError("calendar.incomplete_sync")
        return CaldavBatch(self.source.source_id, tuple(resources), next_cursor, cursor is None)
