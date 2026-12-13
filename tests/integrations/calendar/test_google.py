from dataclasses import replace
from datetime import date, datetime, timedelta, timezone
import json
import unittest
from urllib.parse import parse_qs, urlsplit
from uuid import UUID
from zoneinfo import ZoneInfo

from home_mcp_server.security.contracts import SecretReference
from home_mcp_server.security.models import SharingScope
from home_mcp_server.integrations.calendar.models import (
    AllDaySpan, CalendarAccount, CalendarError, CalendarSource, EventIdentity,
    Provider, QueryWindow, TimedSpan,
)
from home_mcp_server.integrations.calendar.google import GoogleReadAdapter, normalize_event
from home_mcp_server.integrations.calendar.transport import ReadResponse, validate_https


def source():
    owner = UUID(int=1)
    account = CalendarAccount(UUID(int=2), UUID(int=3), Provider.GOOGLE,
                              SecretReference("fixture", "synthetic-reference", 1, owner), 1)
    return CalendarSource(UUID(int=4), account, "calendar@example.invalid", "America/New_York",
                          owner, SharingScope.PRIVATE, 1)


def event(**updates):
    value = {"id": "event-a", "etag": '"v1"', "summary": "PRIVATE TITLE",
             "start": {"dateTime": "2026-03-08T09:00:00-04:00", "timeZone": "America/New_York"},
             "end": {"dateTime": "2026-03-08T10:00:00-04:00", "timeZone": "America/New_York"}}
    value.update(updates)
    return value


class FakeTransport:
    def __init__(self, *responses):
        self.responses, self.calls = list(responses), []

    def request(self, method, url, *, headers, body=None):
        self.calls.append((method, url, dict(headers), body))
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        if isinstance(response, ReadResponse):
            return response
        status, payload = response
        return ReadResponse(status, url, json.dumps(payload).encode())


class GoogleTests(unittest.TestCase):
    def test_paginated_full_sync_commits_only_final_token(self):
        fake = FakeTransport((200, {"items": [event()], "nextPageToken": "page-b"}),
                             (200, {"items": [{"id": "gone", "status": "cancelled"}], "nextSyncToken": "sync-b"}))
        result = GoogleReadAdapter(source(), fake, ZoneInfo).sync()
        self.assertEqual(len(result.events), 2)
        self.assertIsNone(result.events[1].version)
        self.assertIsNone(result.events[1].span)
        self.assertTrue(result.full_snapshot)
        self.assertEqual(result.cursor.token, "sync-b")
        self.assertEqual(parse_qs(urlsplit(fake.calls[1][1]).query)["pageToken"], ["page-b"])
        self.assertTrue(all(call[0] == "GET" for call in fake.calls))

    def test_incremental_sync_preserves_cursor_on_each_page(self):
        fake = FakeTransport((200, {"items": [], "nextSyncToken": "old"}),
                             (200, {"items": [], "nextPageToken": "page"}),
                             (200, {"items": [], "nextSyncToken": "new"}))
        adapter = GoogleReadAdapter(source(), fake, ZoneInfo)
        previous = adapter.sync().cursor
        result = adapter.sync(previous)
        self.assertEqual(previous.token, "old")
        self.assertEqual(result.cursor.token, "new")
        self.assertFalse(result.full_snapshot)
        for call in fake.calls[1:]:
            query = parse_qs(urlsplit(call[1]).query)
            self.assertEqual(query["syncToken"], ["old"])
            self.assertNotIn("timeMin", query)
            self.assertNotIn("timeMax", query)

    def test_cursor_rebinding_denied_before_io(self):
        fake = FakeTransport((200, {"items": [], "nextSyncToken": "old"}))
        adapter = GoogleReadAdapter(source(), fake, ZoneInfo)
        cursor = adapter.sync().cursor
        for changed in (replace(cursor, source_id=UUID(int=9)),
                        replace(cursor, credential_version=2), replace(cursor, binding_version=2),
                        replace(cursor, query_version="other")):
            with self.assertRaisesRegex(CalendarError, "cursor_scope_changed"):
                adapter.sync(changed)
        self.assertEqual(len(fake.calls), 1)

    def test_invalidated_cursor_requires_source_resync(self):
        fake = FakeTransport((410, {"private": "DO NOT ECHO"}))
        with self.assertRaisesRegex(CalendarError, "full_resync_required"):
            GoogleReadAdapter(source(), fake, ZoneInfo).sync()
        self.assertEqual(len(fake.calls), 1)

    def test_pagination_loop_and_missing_final_token_fail(self):
        cases = [((200, {"items": [], "nextPageToken": "loop"}),
                  (200, {"items": [], "nextPageToken": "loop"})),
                 ((200, {"items": []}),),
                 ((200, {"items": [], "nextPageToken": "p", "nextSyncToken": "s"}),)]
        for responses in cases:
            with self.subTest(responses=responses), self.assertRaises(CalendarError):
                GoogleReadAdapter(source(), FakeTransport(*responses), ZoneInfo).sync()

    def test_page_budget_and_duplicates_fail_without_partial_batch(self):
        fake = FakeTransport(*[(200, {"items": [], "nextPageToken": f"page{i}"}) for i in range(8)])
        with self.assertRaisesRegex(CalendarError, "sync_budget_exhausted"):
            GoogleReadAdapter(source(), fake, ZoneInfo).sync()
        self.assertEqual(len(fake.calls), 8)
        with self.assertRaisesRegex(CalendarError, "duplicate_provider_identity"):
            GoogleReadAdapter(source(), FakeTransport((200, {"items": [event(), event()], "nextSyncToken": "x"})), ZoneInfo).sync()

    def test_conditional_get_and_identity_verification(self):
        fake = FakeTransport((304, {}))
        adapter = GoogleReadAdapter(source(), fake, ZoneInfo)
        self.assertIsNone(adapter.get_event("event-a", etag='"v1"'))
        self.assertEqual(fake.calls[0][2]["If-None-Match"], '"v1"')
        with self.assertRaisesRegex(CalendarError, "identity_mismatch"):
            GoogleReadAdapter(source(), FakeTransport((200, event(id="different"))), ZoneInfo).get_event("event-a")

    def test_urls_headers_and_transport_failures_are_bounded_and_redacted(self):
        for url in ("http://www.googleapis.com/x", "https://user@www.googleapis.com/x",
                    "https://www.googleapis.com.evil.invalid/x", "https://www.googleapis.com:444/x",
                    "https://www.googleapis.com/x#token", "https://www.googleapis.com/x\r\nInjected"):
            with self.assertRaises(CalendarError):
                validate_https(url, frozenset({"www.googleapis.com"}))
        fake = FakeTransport(RuntimeError("SECRET TOKEN PRIVATE TITLE"))
        with self.assertRaisesRegex(CalendarError, "^calendar.transport_unavailable$"):
            GoogleReadAdapter(source(), fake, ZoneInfo).sync()
        with self.assertRaises(CalendarError):
            GoogleReadAdapter(source(), FakeTransport(ReadResponse(200, "https://evil.invalid", b"{}")), ZoneInfo).sync()
        fake = FakeTransport()
        with self.assertRaises(CalendarError):
            GoogleReadAdapter(source(), fake, ZoneInfo).get_event("x", etag="bad\r\nsecret")
        self.assertEqual(fake.calls, [])

    def test_all_day_dates_and_timed_utc_are_distinct(self):
        all_day = normalize_event(source(), event(start={"date": "2026-03-08"}, end={"date": "2026-03-09"}), ZoneInfo)
        self.assertEqual(all_day.span, AllDaySpan(date(2026, 3, 8), date(2026, 3, 9)))
        timed = normalize_event(source(), event(), ZoneInfo)
        self.assertEqual(timed.span.start, datetime(2026, 3, 8, 13, tzinfo=timezone.utc))
        self.assertEqual(timed.span.timezone_name, "America/New_York")
        self.assertNotIn("PRIVATE TITLE", repr(timed))

    def test_moved_occurrence_uses_original_identity(self):
        facts = normalize_event(source(), event(recurringEventId="series", originalStartTime={
            "dateTime": "2026-03-07T09:00:00-05:00"}), ZoneInfo)
        self.assertNotEqual(facts.identity.original_start, facts.span.start)
        self.assertEqual(facts.identity.original_start, datetime(2026, 3, 7, 14, tzinfo=timezone.utc))
        self.assertNotEqual(facts.identity.event_id, replace(facts.identity, source_id=UUID(int=8)).event_id)

    def test_dst_gaps_folds_and_mixed_dates_fail(self):
        for start in ({"dateTime": "2026-03-08T02:30:00", "timeZone": "America/New_York"},
                      {"dateTime": "2026-11-01T01:30:00", "timeZone": "America/New_York"},
                      {"dateTime": "2026-03-08T09:00:00"}, {"date": "2026-03-08"}):
            with self.subTest(start=start), self.assertRaises(CalendarError):
                normalize_event(source(), event(start=start), ZoneInfo)

    def test_model_bounds_and_canonical_resource_binding(self):
        with self.assertRaises(ValueError):
            QueryWindow(datetime(2026, 1, 1), datetime(2026, 1, 2))
        with self.assertRaises(CalendarError):
            QueryWindow(datetime(2026, 1, 1, tzinfo=timezone.utc), datetime(2028, 1, 1, tzinfo=timezone.utc))
        with self.assertRaises(CalendarError):
            EventIdentity(source().source_id, "event", series_id="series")
        resource = source().resource("calendar.event", "opaque-internal-event")
        self.assertEqual(resource.household_id, source().account.household_id)
        self.assertEqual(resource.collection_id, str(source().source_id))
        self.assertEqual(resource.sharing_scope, SharingScope.PRIVATE)

    def test_missing_timezone_data_and_invalid_zone_have_distinct_errors(self):
        def missing(name):
            raise KeyError("SOURCE CONTENT MUST NOT ESCAPE")

        def invalid(name):
            raise ValueError("SOURCE CONTENT MUST NOT ESCAPE")

        for resolver, code in ((missing, "timezone_unavailable"), (invalid, "invalid_timezone")):
            with self.assertRaisesRegex(CalendarError, "^calendar." + code + "$"):
                GoogleReadAdapter(source(), FakeTransport(), resolver)

    def test_response_size_and_time_identifier_bounds_before_io(self):
        adapter = GoogleReadAdapter(source(), FakeTransport(ReadResponse(200,
            "https://www.googleapis.com/calendar/v3/calendars/calendar%40example.invalid/events/event-a",
            b"x" * (1048576 + 1))), ZoneInfo)
        with self.assertRaisesRegex(CalendarError, "invalid_provider_response"):
            adapter.get_event("event-a")
        fake = FakeTransport()
        with self.assertRaises(CalendarError):
            GoogleReadAdapter(source(), fake, ZoneInfo).get_event("x" * 1025)
        self.assertEqual(fake.calls, [])

    def test_visibility_confidential_is_private_and_unknown_values_fail_closed(self):
        for visibility in ("private", "confidential"):
            self.assertTrue(normalize_event(source(), event(visibility=visibility), ZoneInfo).provider_private)
        for visibility in ("public", "default"):
            self.assertFalse(normalize_event(source(), event(visibility=visibility), ZoneInfo).provider_private)
        self.assertFalse(normalize_event(source(), event(), ZoneInfo).provider_private)
        for visibility in ("unknown", "PRIVATE", "", None, False, 0, [], {}):
            with self.subTest(visibility=visibility), self.assertRaisesRegex(CalendarError, '^calendar.invalid_provider_event$'):
                normalize_event(source(), event(visibility=visibility), ZoneInfo)


if __name__ == "__main__":
    unittest.main()
