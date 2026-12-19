"""Read-only iCloud agenda tests. All accounts, calendars and events are synthetic."""
from datetime import date
from html import escape
import unittest
from zoneinfo import ZoneInfo

from home_mcp_server.integrations.calendar.models import AllDaySpan, CalendarError
from home_mcp_server.integrations.calendar.time_windows import WindowKind
from .test_caldav import COLLECTION, RESOURCE, Fake, adapter, response, xml
from .test_ics import document, vevent


def resource(*entries, path=RESOURCE, uid="synthetic-uid"):
    text = document(*entries).decode().replace("synthetic-uid", uid)
    return response(path, '<d:getetag>"v1"</d:getetag><c:calendar-data>'
                    + escape(text) + '</c:calendar-data>')


def read(fake, kind=WindowKind.WEEK):
    return adapter(fake).read_window(chosen_date=date(2026, 3, 8), kind=kind, week_start=0, resolve_zone=ZoneInfo)


class ICloudAgenda(unittest.TestCase):
    def test_dst_day_read_only_with_all_day_and_exclusive_end(self):
        fake = Fake(xml(resource(vevent("DTSTART;VALUE=DATE:20260308\nSUMMARY:Away game\n"
                                        "LOCATION:Test\nDESCRIPTION:Private notes")) +
                        resource(vevent("DTSTART;VALUE=DATE:20260309\nSUMMARY:Outside"),
                                 path=COLLECTION+"b.ics", uid="two")))
        event, = read(fake, WindowKind.DAY)
        self.assertEqual(event.span, AllDaySpan(date(2026, 3, 8), date(2026, 3, 9)))
        self.assertEqual((event.title, event.provider_private, event.location, event.description),
                         ("Away game", False, None, None))
        (method, url, headers, body), = fake.calls
        self.assertEqual((method, url, headers["Depth"]), ("REPORT", COLLECTION, "1"))
        self.assertIn(b'start="20260308T050000Z" end="20260309T040000Z"', body)
        self.assertNotIn(b"expand", body)

    def test_renamed_occurrence_cannot_downgrade_a_protected_master(self):
        for marker in ("SUMMARY:aW - appointment", "SUMMARY:Test\nCLASS:PRIVATE",
                       "SUMMARY:Test\nCLASS:CONFIDENTIAL", "DESCRIPTION:No title"):
            with self.subTest(marker=marker):
                master = vevent("DTSTART;VALUE=DATE:20260307\nRRULE:FREQ=DAILY;COUNT=2\n"+marker)
                override = vevent("RECURRENCE-ID;VALUE=DATE:20260308\nDTSTART;VALUE=DATE:20260308\n"
                                  "SUMMARY:Changed\nCLASS:PUBLIC")
                result = read(Fake(xml(resource(master, override))))
                self.assertEqual(len(result), 2)
                self.assertTrue(all(e.provider_private for e in result))

    def test_protected_occurrence_does_not_hide_ordinary_sibling(self):
        master = vevent("DTSTART;VALUE=DATE:20260307\nRRULE:FREQ=DAILY;COUNT=2\nSUMMARY:Practice")
        exception = vevent("RECURRENCE-ID;VALUE=DATE:20260308\nDTSTART;VALUE=DATE:20260308\nSUMMARY:AW")
        self.assertEqual([e.provider_private for e in read(Fake(xml(resource(master, exception))))],
                         [False, True])

    def test_partial_or_ambiguous_results_fail_the_entire_read(self):
        event = vevent("DTSTART;VALUE=DATE:20260307\nSUMMARY:Test")
        good = resource(event)
        for bad in (response(RESOURCE, status="507 Insufficient Storage"),
                    resource(event, path=COLLECTION+"b.ics"), resource(event, path="/other/c.ics"),
                    response(COLLECTION+"c.ics", "<d:getetag>v1</d:getetag>"), good):
            with self.assertRaises(CalendarError):
                read(Fake(xml(good + bad)))
        self.assertEqual(read(Fake(xml())), ())
