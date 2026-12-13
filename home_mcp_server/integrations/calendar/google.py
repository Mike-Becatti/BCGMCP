"""Google REST read adapter. Complete batches only; caller commits cursor atomically."""
from __future__ import annotations

from datetime import date, datetime, timezone, tzinfo
import json
from typing import Any
from urllib.parse import quote, urlencode

from .models import (
    AllDaySpan, CalendarError, CalendarSource, EventFacts, EventIdentity, Provider,
    SyncBatch, SyncCursor, TimedSpan, ZoneResolver, opaque,
)
from .transport import ReadTransport, checked_read, validate_https


QUERY_VERSION = "google-masters-v1"  # no moving time window in a sync cursor
HOSTS = frozenset({"www.googleapis.com"})


def resolve_calendar_zone(resolve_zone: ZoneResolver, name: str):
    """Adapt an owner-supplied loader; do not discover/install timezone data here."""
    try:
        opaque(name, maximum=128)
        zone = resolve_zone(name)
        if not isinstance(zone, tzinfo):
            raise ValueError
        return zone
    except CalendarError as exc:
        if str(exc) in {"calendar.invalid_timezone", "calendar.timezone_unavailable"}:
            raise
        raise CalendarError("calendar.invalid_timezone") from None
    except KeyError:
        raise CalendarError("calendar.timezone_unavailable") from None
    except Exception:
        raise CalendarError("calendar.invalid_timezone") from None


def _time(value: Any, fallback_zone: str, resolve_zone: ZoneResolver):
    if not isinstance(value, dict):
        raise CalendarError("calendar.invalid_provider_event")
    if "date" in value and "dateTime" not in value:
        return date.fromisoformat(value["date"])
    if "dateTime" not in value or "date" in value:
        raise CalendarError("calendar.invalid_provider_event")
    zone_name = value.get("timeZone", fallback_zone)
    zone = resolve_calendar_zone(resolve_zone, zone_name)
    moment = datetime.fromisoformat(value["dateTime"].replace("Z", "+00:00"))
    if moment.tzinfo is None or moment.utcoffset() is None:
        # Offsetless times require explicit zone and must be unambiguous.
        if "timeZone" not in value:
            raise CalendarError("calendar.ambiguous_local_time")
        candidates = []
        for fold in (0, 1):
            candidate = moment.replace(tzinfo=zone, fold=fold)
            utc = candidate.astimezone(timezone.utc)
            if utc.astimezone(zone).replace(tzinfo=None) == moment and utc not in candidates:
                candidates.append(utc)
        if len(candidates) != 1:
            raise CalendarError("calendar.ambiguous_local_time")
        return candidates[0]
    return moment.astimezone(timezone.utc)


def normalize_event(source: CalendarSource, value: Any, resolve_zone: ZoneResolver) -> EventFacts:
    try:
        if not isinstance(value, dict):
            raise ValueError
        status = value.get("status", "confirmed")
        original = _time(value["originalStartTime"], source.timezone_name, resolve_zone) if "originalStartTime" in value else None
        identity = EventIdentity(source.source_id, value["id"], value.get("iCalUID"),
                                 value.get("recurringEventId"), original)
        span = None
        if "start" in value or "end" in value:
            start = _time(value["start"], source.timezone_name, resolve_zone)
            end = _time(value["end"], source.timezone_name, resolve_zone)
            if type(start) is date and type(end) is date:
                span = AllDaySpan(start, end)
            elif isinstance(start, datetime) and isinstance(end, datetime):
                zone_name = value["start"].get("timeZone", source.timezone_name)
                span = TimedSpan(start, end, zone_name)
            else:
                raise ValueError
        recurrence = value.get("recurrence", [])
        if not isinstance(recurrence, list):
            raise ValueError
        visibility = value.get("visibility", "default")
        if not isinstance(visibility, str) or visibility not in {"default", "public", "private", "confidential"}:
            raise CalendarError("calendar.invalid_provider_visibility")
        return EventFacts(identity, value.get("etag"), span, status, value.get("summary"),
                          value.get("description"), value.get("location"), tuple(recurrence),
                          value.get("transparency", "opaque") != "transparent",
                          visibility in {"private", "confidential"})
    except CalendarError as exc:
        if str(exc) in {"calendar.invalid_timezone", "calendar.timezone_unavailable"}:
            raise
        raise CalendarError("calendar.invalid_provider_event") from None
    except Exception:
        raise CalendarError("calendar.invalid_provider_event") from None


class GoogleReadAdapter:
    def __init__(self, source: CalendarSource, transport: ReadTransport, resolve_zone: ZoneResolver):
        if source.account.provider is not Provider.GOOGLE:
            raise CalendarError("calendar.provider_mismatch")
        resolve_calendar_zone(resolve_zone, source.timezone_name)
        self.source, self._transport, self._zone = source, transport, resolve_zone
        self._base = "https://www.googleapis.com/calendar/v3/calendars/" + quote(source.provider_calendar_id, safe="") + "/events"

    def _get(self, url: str, etag: str | None = None):
        validate_https(url, HOSTS)
        headers = {"Accept": "application/json"}
        if etag is not None:
            headers["If-None-Match"] = opaque(etag)
        response = checked_read(self._transport, "GET", url, headers=headers)
        if response.status == 304 and etag is not None:
            return None
        if response.status == 410:
            raise CalendarError("calendar.full_resync_required")
        if response.status in {401, 403}:
            raise CalendarError("calendar.provider_access_denied")
        if response.status != 200:
            raise CalendarError("calendar.provider_unavailable")
        try:
            payload = json.loads(response.body)
            if not isinstance(payload, dict):
                raise ValueError
        except (ValueError, UnicodeError):
            raise CalendarError("calendar.invalid_provider_response") from None
        return payload

    def get_event(self, event_id: str, *, etag: str | None = None) -> EventFacts | None:
        result = self._get(self._base + "/" + quote(opaque(event_id), safe=""), etag)
        if result is None:
            return None
        event = normalize_event(self.source, result, self._zone)
        if event.identity.provider_event_id != event_id:
            raise CalendarError("calendar.provider_identity_mismatch")
        return event

    def sync(self, cursor: SyncCursor | None = None) -> SyncBatch:
        if cursor is not None:
            cursor.validate(self.source, QUERY_VERSION)
        params = {"singleEvents": "false", "showDeleted": "true", "maxResults": "250"}
        if cursor is not None:
            params["syncToken"] = cursor.token
        events, ids, pages = [], set(), set()
        for _ in range(8):
            result = self._get(self._base + "?" + urlencode(params))
            items = result.get("items")
            if not isinstance(items, list) or len(items) > 250:
                raise CalendarError("calendar.invalid_provider_response")
            for item in items:
                event = normalize_event(self.source, item, self._zone)
                if event.identity.provider_event_id in ids:
                    raise CalendarError("calendar.duplicate_provider_identity")
                ids.add(event.identity.provider_event_id)
                events.append(event)
            page, token = result.get("nextPageToken"), result.get("nextSyncToken")
            if page is not None:
                opaque(page, maximum=4096)
                if token is not None or page in pages:
                    raise CalendarError("calendar.invalid_pagination")
                pages.add(page)
                params["pageToken"] = page
                continue
            token = opaque(token, maximum=4096)
            return SyncBatch(self.source.source_id, tuple(events), SyncCursor(
                self.source.source_id, self.source.binding_version,
                self.source.account.credential_version, QUERY_VERSION, token), cursor is None)
        raise CalendarError("calendar.sync_budget_exhausted")
