from dataclasses import replace
import unittest

from home_mcp_server.integrations.calendar.caldav import CaldavReadAdapter, icloud_url
from home_mcp_server.integrations.calendar.models import CalendarError, Provider
from home_mcp_server.integrations.calendar.transport import ReadResponse
from .test_google import source


COLLECTION = "https://p42-caldav.icloud.com/123/calendars/family/"
RESOURCE = COLLECTION + "a.ics"


def xml(responses="", token=""):
    return ('<d:multistatus xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">'
            + responses + (f"<d:sync-token>{token}</d:sync-token>" if token else "")
            + '</d:multistatus>').encode()


def response(href, props="", status=None):
    return (f"<d:response><d:href>{href}</d:href>" + (f"<d:status>HTTP/1.1 {status}</d:status>" if status else
            '<d:propstat><d:prop>' + props + '</d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat>') + '</d:response>')


class Fake:
    def __init__(self, *bodies):
        self.bodies, self.calls = list(bodies), []

    def request(self, method, url, *, headers, body=None):
        self.calls.append((method, url, dict(headers), body))
        value = self.bodies.pop(0)
        return value if isinstance(value, ReadResponse) else ReadResponse(207, url, value)


def adapter(fake):
    value = source()
    value = replace(value, account=replace(value.account, provider=Provider.ICLOUD), provider_calendar_id=COLLECTION)
    return CaldavReadAdapter(value, fake)


class CaldavTests(unittest.TestCase):
    def test_discovery_shards_and_collection_capabilities(self):
        principal = "https://p42-caldav.icloud.com/123/"
        home = "https://p42-caldav.icloud.com/123/calendars/"
        fake = Fake(xml(response("/", '<d:current-user-principal><d:href>' + principal + '</d:href></d:current-user-principal>')),
                    xml(response(principal, '<c:calendar-home-set><d:href>' + home + '</d:href></c:calendar-home-set>')),
                    xml(response(COLLECTION, '<d:displayname>Example shared calendar</d:displayname><d:resourcetype><d:collection/><c:calendar/></d:resourcetype>'
                                 '<d:supported-report-set><d:supported-report><d:report><d:sync-collection/></d:report></d:supported-report></d:supported-report-set>')))
        result = adapter(fake).discover()
        self.assertEqual(result[0].url, COLLECTION)
        self.assertTrue(result[0].supports_sync)
        self.assertIn(b"<d:displayname/>", fake.calls[-1][3])
        self.assertEqual(result[0].display_name, "Example shared calendar")
        self.assertNotIn("Example shared calendar", repr(result[0]))
        self.assertEqual([c[0] for c in fake.calls], ["PROPFIND"] * 3)
        self.assertEqual(fake.calls[-1][2]["Depth"], "1")

    def test_full_and_incremental_sync_include_tombstones(self):
        listing = response(RESOURCE, '<d:getetag>"v1"</d:getetag>')
        content = response(RESOURCE, '<d:getetag>"v1"</d:getetag><c:calendar-data>BEGIN:VCALENDAR\nPRIVATE TITLE\nEND:VCALENDAR</c:calendar-data>')
        fake = Fake(xml(listing, "https://sync.invalid/t1"), xml(content),
                    xml(response(RESOURCE, status="404 Not Found"), "https://sync.invalid/t2"))
        reader = adapter(fake)
        full = reader.sync(supports_sync=True)
        self.assertTrue(full.full_snapshot)
        self.assertIn("PRIVATE TITLE", full.resources[0].calendar_data)
        self.assertNotIn("PRIVATE TITLE", repr(full))
        incremental = reader.sync(supports_sync=True, cursor=full.cursor)
        self.assertFalse(incremental.full_snapshot)
        self.assertTrue(incremental.resources[0].deleted)
        self.assertIn(b"https://sync.invalid/t1", fake.calls[2][3])
        self.assertTrue(all(c[0] == "REPORT" for c in fake.calls))

    def test_fallback_enumerates_then_multigets_without_opaque_cursor(self):
        fake = Fake(xml(response(COLLECTION, '<d:resourcetype><d:collection/></d:resourcetype>') +
                        response(RESOURCE, '<d:getetag>"v1"</d:getetag>')),
                    xml(response(RESOURCE, '<d:getetag>"v1"</d:getetag><c:calendar-data>calendar-data</c:calendar-data>')))
        batch = adapter(fake).sync(supports_sync=False)
        self.assertIsNone(batch.cursor)
        self.assertTrue(batch.full_snapshot)
        self.assertEqual(fake.calls[0][0], "PROPFIND")
        self.assertEqual(fake.calls[1][0], "REPORT")

    def test_version_race_and_incomplete_results_do_not_return_cursor(self):
        listing = xml(response(RESOURCE, '<d:getetag>"v1"</d:getetag>'), "cursor")
        for body in (xml(), xml(response(RESOURCE, '<d:getetag>"v2"</d:getetag><c:calendar-data>data</c:calendar-data>'))):
            with self.assertRaises(CalendarError):
                adapter(Fake(listing, body)).sync(supports_sync=True)

    def test_url_and_member_bounds_before_network(self):
        for url in ("http://caldav.icloud.com/", "https://evil.icloud.com/", "https://caldav.icloud.com.evil.invalid/",
                    "https://p42-caldav.icloud.com/x?secret=1", "https://user:pass@caldav.icloud.com/"):
            with self.subTest(url=url), self.assertRaises(CalendarError):
                icloud_url(url)
        fake = Fake()
        for url in ("../other/a.ics", "nested/a.ics", "https://p43-caldav.icloud.com/123/calendars/family/a.ics"):
            with self.subTest(url=url), self.assertRaises(CalendarError):
                adapter(fake).get_resource(url)
        self.assertEqual(fake.calls, [])

    def test_entity_injection_and_cross_collection_results_rejected(self):
        for body in (b'<!DOCTYPE a [<!ENTITY x "SECRET">]><a/>',
                     xml(response("https://evil.invalid/a.ics", '<d:getetag>x</d:getetag>'), "cursor"),
                     xml(response(COLLECTION + "a.ics", '<d:getetag>x</d:getetag>') * 2, "cursor")):
            with self.subTest(body=body), self.assertRaises(CalendarError):
                adapter(Fake(body)).sync(supports_sync=True)

    def test_invalid_sync_token_requests_resync(self):
        fake = Fake(ReadResponse(403, COLLECTION, b'<d:error xmlns:d="DAV:"><d:valid-sync-token/></d:error>'))
        with self.assertRaisesRegex(CalendarError, "full_resync_required"):
            adapter(fake).sync(supports_sync=True)

    def test_conditional_get_and_redirect_rejection(self):
        fake = Fake(ReadResponse(304, RESOURCE, b""))
        self.assertIsNone(adapter(fake).get_resource(RESOURCE, etag='"v1"'))
        self.assertEqual(fake.calls[0][2]["If-None-Match"], '"v1"')
        fake = Fake(ReadResponse(200, RESOURCE, b"BEGIN:VCALENDAR", '"v2"'))
        self.assertEqual(adapter(fake).get_resource(RESOURCE).etag, '"v2"')
        with self.assertRaises(CalendarError):
            adapter(Fake(ReadResponse(301, RESOURCE, b""))).get_resource(RESOURCE)


if __name__ == "__main__":
    unittest.main()
