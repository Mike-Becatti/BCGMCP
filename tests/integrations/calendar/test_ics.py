from dataclasses import replace
from datetime import date, datetime, timezone
import unittest
from unittest.mock import patch
from uuid import UUID
from zoneinfo import ZoneInfo

from home_mcp_server.integrations.calendar.ics import parse_ics
from home_mcp_server.integrations.calendar.models import AllDaySpan, CalendarError, QueryWindow
from home_mcp_server.integrations.calendar.recurrence import ExpansionLimits, expand_document
from home_mcp_server.integrations.calendar.deduplication import CorrelationCandidate, duplicate_groups
from .test_google import source


def vevent(properties):
    return 'BEGIN:VEVENT\r\nUID:synthetic-uid\r\n' + properties.replace('\n', '\r\n') + '\r\nEND:VEVENT\r\n'


def document(*events, extra=""):
    return ('BEGIN:VCALENDAR\r\nVERSION:2.0\r\n' + extra + ''.join(events) + 'END:VCALENDAR\r\n').encode()


def timed(rule="", start="20260307T090000", end="20260307T100000", extra=""):
    return vevent(f'DTSTART;TZID=America/New_York:{start}\nDTEND;TZID=America/New_York:{end}\n'
                  + (f'RRULE:{rule}\n' if rule else '') + 'SUMMARY:PRIVATE CONTENT\n' + extra)


def window(start="2026-03-07", end="2026-03-12"):
    return QueryWindow(datetime.fromisoformat(start).replace(tzinfo=timezone.utc),
                       datetime.fromisoformat(end).replace(tzinfo=timezone.utc))


class IcsTests(unittest.TestCase):
    def parse(self, raw, bound=None):
        return parse_ics(source() if bound is None else bound, "synthetic-resource.ics", '"etag-v1"', raw, ZoneInfo)

    def expand(self, raw, query=None, limits=ExpansionLimits()):
        return expand_document(self.parse(raw), source(), window() if query is None else query, ZoneInfo, limits)

    def test_real_parser_preserves_raw_unknown_properties_and_alarms(self):
        raw = document(timed(extra='X-SYNTHETIC-EXT;VALUE=TEXT:opaque-value\nATTACH:https://attachment.example.invalid/file\n'
                             'BEGIN:VALARM\nACTION:DISPLAY\nTRIGGER:-PT5M\nDESCRIPTION:DO NOT EXECUTE\nEND:VALARM\n'))
        parsed = self.parse(raw)
        self.assertEqual(parsed.roundtrip_bytes(), raw)
        self.assertIn(b'X-SYNTHETIC-EXT', parsed.events[0].raw_component)
        self.assertEqual(parsed.etag, '"etag-v1"')
        self.assertNotIn('PRIVATE CONTENT', repr(parsed))
        self.assertEqual(parsed.events[0].start_wall, datetime(2026, 3, 7, 9))
        self.assertEqual(parsed.events[0].facts.span.start.hour, 14)

    def test_daily_spring_and_fall_preserve_wall_time(self):
        spring = self.expand(document(timed('FREQ=DAILY;COUNT=3')))
        self.assertEqual([e.facts.span.start.hour for e in spring], [14, 13, 13])
        self.assertEqual([e.start_wall.hour for e in spring], [9, 9, 9])
        fall = self.expand(document(timed('FREQ=DAILY;COUNT=3', '20261031T090000', '20261031T100000')),
                           window('2026-10-31', '2026-11-04'))
        self.assertEqual([e.facts.span.start.hour for e in fall], [13, 14, 14])

    def test_generated_dst_gap_is_skipped_without_consuming_count(self):
        values = self.expand(document(timed('FREQ=DAILY;COUNT=3', '20260307T023000', '20260307T033000')))
        self.assertEqual([e.start_wall.date() for e in values], [date(2026,3,7), date(2026,3,9), date(2026,3,10)])
        with self.assertRaisesRegex(CalendarError, 'nonexistent_local_time'):
            self.parse(document(timed(start='20260308T023000', end='20260308T033000')))

    def test_all_day_dates_exclusive_end_do_not_shift_with_dst(self):
        raw = document(vevent('DTSTART;VALUE=DATE:20260307\nDTEND;VALUE=DATE:20260309\nRRULE:FREQ=DAILY;COUNT=3'))
        values = self.expand(raw)
        self.assertEqual([e.facts.span for e in values], [AllDaySpan(date(2026,3,7),date(2026,3,9)),
                         AllDaySpan(date(2026,3,8),date(2026,3,10)), AllDaySpan(date(2026,3,9),date(2026,3,11))])

    def test_moved_and_cancelled_instances_keep_original_identity(self):
        moved = vevent('RECURRENCE-ID;TZID=America/New_York:20260308T090000\n'
                       'DTSTART;TZID=America/New_York:20260310T150000\nDTEND;TZID=America/New_York:20260310T160000')
        cancelled = vevent('RECURRENCE-ID;TZID=America/New_York:20260309T090000\nSTATUS:CANCELLED')
        raw = document(timed('FREQ=DAILY;COUNT=3', extra='CLASS:PRIVATE\n'), moved, cancelled)
        parsed = self.parse(raw)
        self.assertEqual(parsed.events[2].facts.identity.original_start.hour, 13)
        values = self.expand(raw)
        self.assertEqual(len(values), 2)
        override = next(e for e in values if e.start_wall.day == 10)
        self.assertEqual(override.facts.identity.original_start.day, 8)
        self.assertTrue(override.facts.provider_private)
        self.assertEqual(override.facts.title, 'PRIVATE CONTENT')
        only_moved = self.expand(raw, window('2026-03-10', '2026-03-11'))
        self.assertEqual(len(only_moved), 1)
        self.assertEqual(only_moved[0].facts.identity.event_id, override.facts.identity.event_id)
        before = self.expand(document(timed('FREQ=DAILY;COUNT=3')))
        self.assertEqual(before[1].facts.identity.event_id, override.facts.identity.event_id)

    def test_rdate_exdate_union_and_duration(self):
        raw = document(vevent('DTSTART;TZID=America/New_York:20260307T090000\nDURATION:PT1H\n'
                             'RRULE:FREQ=DAILY;COUNT=3\nEXDATE;TZID=America/New_York:20260308T090000\n'
                             'RDATE;TZID=America/New_York:20260311T090000'))
        values = self.expand(raw)
        self.assertEqual([e.start_wall.day for e in values], [7, 9, 11])

    def test_duration_crossing_gap_uses_elapsed_hours_and_unsupported_days_fail(self):
        raw = document(vevent('DTSTART;TZID=America/New_York:20260308T013000\nDURATION:PT1H'))
        event = self.parse(raw).events[0]
        self.assertEqual(event.start_wall.hour, 1)
        self.assertEqual(event.end_wall.hour, 3)
        self.assertEqual((event.facts.span.end - event.facts.span.start).total_seconds(), 3600)
        with self.assertRaisesRegex(CalendarError, 'unsupported_nominal_duration'):
            self.parse(document(vevent('DTSTART;TZID=America/New_York:20260308T013000\nDURATION:P1D')))

    def test_unknown_privacy_classification_fails_instead_of_becoming_public(self):
        with self.assertRaisesRegex(CalendarError, 'invalid_event_classification'):
            self.parse(document(timed(extra='CLASS:UNKNOWN-PRIVATE-MARKER\n')))

    def test_floating_time_requires_trusted_source_zone_and_utc_is_explicit(self):
        raw = document(vevent('DTSTART:20260308T090000\nDTEND:20260308T100000'))
        self.assertEqual(self.parse(raw).events[0].facts.span.start.hour, 13)
        with self.assertRaisesRegex(CalendarError, 'invalid_timezone'):
            self.parse(raw, replace(source(), timezone_name='../invalid'))
        utc = document(vevent('DTSTART:20260308T090000Z\nDTEND:20260308T100000Z'))
        self.assertEqual(self.parse(utc).events[0].facts.span.timezone_name, 'UTC')

    def test_known_embedded_timezone_is_preserved_but_not_interpreted(self):
        zone = ('BEGIN:VTIMEZONE\r\nTZID:America/New_York\r\nTZURL:https://timezone.example.invalid/no-fetch\r\n'
                'BEGIN:STANDARD\r\nDTSTART:20260101T000000\r\nTZOFFSETFROM:+1400\r\nTZOFFSETTO:+1400\r\n'
                'RRULE:FREQ=SECONDLY\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\n')
        raw = document(timed(), extra=zone)
        parsed = self.parse(raw)
        self.assertEqual(parsed.roundtrip_bytes(), raw)
        self.assertEqual(parsed.embedded_tzids, ('America/New_York',))
        self.assertEqual(parsed.events[0].facts.span.start.hour, 14)
        with self.assertRaisesRegex(CalendarError, 'timezone_unavailable'):
            self.parse(document(timed(), extra=zone.replace('America/New_York','Custom/Unsupported')))

    def test_uid_collisions_and_duplicate_originals_fail(self):
        for raw in (document(timed(), timed().replace('synthetic-uid','other-uid')),
                    document(timed(), timed()),
                    document(timed(), vevent('RECURRENCE-ID;RANGE=THISANDFUTURE;TZID=America/New_York:20260308T090000\nSTATUS:CANCELLED'))):
            with self.assertRaises(CalendarError):
                self.parse(raw)

    def test_all_day_occurrence_id_cannot_change_to_timed_type(self):
        raw = document(vevent('DTSTART;VALUE=DATE:20260307\nRRULE:FREQ=DAILY;COUNT=2'),
                       vevent('RECURRENCE-ID:20260308T090000Z\nDTSTART:20260308T090000Z\nDTEND:20260308T100000Z'))
        with self.assertRaisesRegex(CalendarError, 'mixed_date_types'):
            self.parse(raw)

    def test_unbounded_rules_are_clipped_but_high_frequency_rejected(self):
        values = self.expand(document(timed('FREQ=DAILY')))
        self.assertEqual(len(values), 5)
        for rule in ('FREQ=SECONDLY', 'FREQ=MINUTELY;COUNT=2', 'FREQ=DAILY;COUNT=2001',
                     'FREQ=MONTHLY;BYMONTHDAY=0', 'FREQ=DAILY;INTERVAL=999999999999',
                     'FREQ=WEEKLY;BYDAY=1MO', 'FREQ=DAILY;COUNT=2;UNTIL=20260310T000000Z'):
            with self.subTest(rule=rule), self.assertRaises(CalendarError):
                self.expand(document(timed(rule)))

    def test_rules_yielding_nothing_and_ancient_anchors_have_bounded_work(self):
        # Unsafe selectors are rejected before entering dateutil, including when
        # no candidate could ever reach its UNTIL check. Never run that scan.
        for rule in ('FREQ=DAILY;BYMONTH=2;BYMONTHDAY=30',
                     'FREQ=MONTHLY;BYMONTH=2;BYMONTHDAY=30',
                     'FREQ=SECONDLY;BYMONTH=2;BYMONTHDAY=30'):
            with patch('dateutil.rrule.rrulestr') as factory:
                with self.subTest(rule=rule), self.assertRaisesRegex(CalendarError, 'unsupported_recurrence_rule'):
                    self.expand(document(timed(rule)), window('2026-03-07', '2026-03-08'),
                                ExpansionLimits(max_work=2))
                factory.assert_not_called()
        with self.assertRaisesRegex(CalendarError, 'work_budget'):
            self.expand(document(timed('FREQ=DAILY')), limits=ExpansionLimits(max_work=2))
        with self.assertRaisesRegex(CalendarError, 'work_budget'):
            self.expand(document(timed('FREQ=DAILY', '19000101T090000', '19000101T100000')))

    def test_input_component_and_emission_limits(self):
        with self.assertRaisesRegex(CalendarError, 'input_budget'):
            self.parse(b'x' * (1048576 + 1))
        with self.assertRaises(CalendarError):
            self.parse(document(*[timed() for _ in range(1001)]))
        with self.assertRaisesRegex(CalendarError, 'instance_budget'):
            self.expand(document(timed('FREQ=DAILY')), limits=ExpansionLimits(max_instances=2))
        for raw in (b'not a calendar', document(vevent('DTSTART;VALUE=DATE:20260307\nDTEND:20260308T090000Z')),
                    document('BEGIN:VTODO\r\nUID:synthetic\r\nEND:VTODO\r\n')):
            with self.assertRaises(CalendarError):
                self.parse(raw)

    def test_authorized_cross_source_dedup_keeps_provider_provenance(self):
        raw = document(timed('FREQ=DAILY;COUNT=2'))
        first = self.expand(raw)
        other_source = replace(source(), source_id=UUID(int=99))
        second = expand_document(self.parse(raw, other_source), other_source, window(), ZoneInfo)
        group = duplicate_groups((CorrelationCandidate(first[0].facts.identity, 'synthetic-organizer'),
                                  CorrelationCandidate(second[0].facts.identity, 'synthetic-organizer')))
        self.assertEqual(len(group), 1)
        self.assertNotEqual(first[0].facts.identity.source_id, second[0].facts.identity.source_id)

    def test_weekly_monthly_yearly_and_inclusive_date_until(self):
        weekly = self.expand(document(vevent('DTSTART;VALUE=DATE:20260309\nRRULE:FREQ=WEEKLY;COUNT=3')),
                             window('2026-03-09', '2026-03-30'))
        self.assertEqual([e.start_wall.day for e in weekly], [9,16,23])
        monthly = self.expand(document(vevent('DTSTART;VALUE=DATE:20260115\nRRULE:FREQ=MONTHLY;UNTIL=20260315')),
                              window('2026-01-01', '2026-04-01'))
        self.assertEqual([e.start_wall.month for e in monthly], [1,2,3])
        yearly = self.expand(document(vevent('DTSTART;VALUE=DATE:20260307\nRRULE:FREQ=YEARLY')))
        self.assertEqual(len(yearly), 1)

    def test_parser_never_uses_network_for_attachments_timezones_or_alarms(self):
        raw = document(timed(extra='ATTACH:https://attachment.example.invalid/no-fetch\n'
                             'BEGIN:VALARM\nACTION:DISPLAY\nTRIGGER:-PT5M\nDESCRIPTION:synthetic\nEND:VALARM\n'))
        with patch('socket.create_connection', side_effect=AssertionError('network forbidden')) as socket_call, \
             patch('urllib.request.urlopen', side_effect=AssertionError('network forbidden')) as http_call:
            self.parse(raw)
            socket_call.assert_not_called()
            http_call.assert_not_called()

    def test_week_start_default_does_not_depend_on_host_calendar_settings(self):
        raw = document(vevent('DTSTART;VALUE=DATE:20260104\nRRULE:FREQ=WEEKLY;INTERVAL=2;COUNT=5'))
        query = window('2026-01-01', '2026-02-15')
        baseline = self.expand(raw, query)
        with patch('calendar.firstweekday', return_value=6):
            changed_host = self.expand(raw, query)
        self.assertEqual([event.start_wall for event in baseline], [event.start_wall for event in changed_host])

    def test_actual_library_period_visits_stop_at_admitted_budget(self):
        from dateutil.rrule import _iterinfo

        # Test-only bounded instrumentation of the pinned real library. Production
        # does not patch or replace library internals. A fourth visit can never
        # run: the local guard fails this test before an unsafe scan continues.
        for frequency, method, query, periods in (
                ('DAILY', 'ddayset', window('2026-03-07', '2026-03-09'), 2),
                ('WEEKLY', 'wdayset', window('2026-03-07', '2026-03-23'), 3),
                ('MONTHLY', 'mdayset', window('2026-03-07', '2026-05-01'), 2),
                ('YEARLY', 'ydayset', window('2026-03-07', '2026-04-01'), 1)):
            visits = []
            original = getattr(_iterinfo, method)

            def measured(info, year, month, day):
                visits.append((year, month, day))
                if len(visits) > periods:
                    raise AssertionError('period traversal exceeded admitted bound')
                return original(info, year, month, day)

            with self.subTest(frequency=frequency), patch.object(_iterinfo, method, measured):
                self.expand(document(timed('FREQ=' + frequency)), query,
                            ExpansionLimits(max_work=periods))
            self.assertEqual(len(visits), periods)

    def test_sparse_monthly_and_leap_year_anchors_fail_before_library(self):
        for raw in (document(vevent('DTSTART;VALUE=DATE:20260131\nRRULE:FREQ=MONTHLY')),
                    document(vevent('DTSTART;VALUE=DATE:20240229\nRRULE:FREQ=YEARLY'))):
            with patch('dateutil.rrule.rrulestr') as factory:
                with self.assertRaisesRegex(CalendarError, 'unsupported_sparse_recurrence'):
                    self.expand(raw)
                factory.assert_not_called()

    def test_recurrence_work_rejection_precedes_any_library_traversal(self):
        with patch('dateutil.rrule.rrulestr') as factory:
            with self.assertRaisesRegex(CalendarError, 'work_budget'):
                self.expand(document(timed('FREQ=DAILY')), window('2026-03-07','2026-03-09'),
                            ExpansionLimits(max_work=1))
            factory.assert_not_called()

    def test_second_fold_window_end_includes_first_fold_instance_with_same_rid(self):
        from dateutil.rrule import _iterinfo

        raw = document(timed('FREQ=DAILY;COUNT=3', '20261031T013000', '20261031T023000'))
        query = QueryWindow(datetime(2026,11,1,5,tzinfo=timezone.utc),
                            datetime(2026,11,1,6,15,tzinfo=timezone.utc))
        self.assertEqual(query.end.astimezone(ZoneInfo('America/New_York')).fold, 1)
        original, visits = _iterinfo.ddayset, []

        def bounded(info, year, month, day):
            visits.append((year, month, day))
            if len(visits) > 2:
                raise AssertionError('fold regression exceeded two admitted periods')
            return original(info, year, month, day)

        with patch.object(_iterinfo, 'ddayset', bounded):
            result = self.expand(raw, query, ExpansionLimits(max_work=2))
        self.assertEqual(len(visits), 2)
        self.assertEqual(len(result), 1)
        expected = datetime(2026,11,1,5,30,tzinfo=timezone.utc)
        self.assertEqual(result[0].facts.span.start, expected)
        self.assertEqual(result[0].facts.identity.original_start, expected)
        wider = self.expand(raw, window('2026-10-31','2026-11-03'))
        same = next(event for event in wider if event.facts.span.start == expected)
        self.assertEqual(result[0].facts.identity.event_id, same.facts.identity.event_id)
        self.assertEqual(result[0].start_wall, datetime(2026,11,1,1,30))

    def test_utc_until_is_inclusive_across_second_fold_cutoff(self):
        query = QueryWindow(datetime(2026,11,1,5,tzinfo=timezone.utc),
                            datetime(2026,11,1,6,15,tzinfo=timezone.utc))
        for until, expected in (('20261101T052959Z',0), ('20261101T053000Z',1),
                                ('20261101T061500Z',1), ('20261101T063000Z',1)):
            raw = document(timed('FREQ=DAILY;UNTIL='+until, '20261031T013000', '20261031T023000'))
            with self.subTest(until=until):
                result = self.expand(raw, query)
                self.assertEqual(len(result), expected)
                if result:
                    self.assertEqual(result[0].facts.span.start, datetime(2026,11,1,5,30,tzinfo=timezone.utc))

    def test_fold_window_overlap_boundaries_compare_utc_instants(self):
        raw = document(timed('FREQ=DAILY;COUNT=3', '20261031T013000', '20261031T023000'))
        for start, end, expected in (('05:00:00','05:30:00',0),
                                     ('05:00:00','05:30:00.000001',1),
                                     ('05:30:00','05:31:00',1),
                                     ('06:00:00','06:15:00',1),
                                     ('06:30:00','07:00:00',0)):
            query = QueryWindow(datetime.fromisoformat('2026-11-01T'+start+'+00:00'),
                                datetime.fromisoformat('2026-11-01T'+end+'+00:00'))
            with self.subTest(start=start,end=end):
                self.assertEqual(len(self.expand(raw,query)), expected)

    def test_spring_cutoffs_keep_inclusive_until_and_exclusive_window_end(self):
        for until, end, expected in (('20260308T062959Z','07:15:00',0),
                                     ('20260308T063000Z','07:15:00',1),
                                     ('20260308T063000Z','06:30:00',0),
                                     ('20260308T063000Z','06:30:00.000001',1)):
            raw = document(timed('FREQ=DAILY;UNTIL='+until, '20260307T013000', '20260307T023000'))
            query = QueryWindow(datetime(2026,3,8,6,tzinfo=timezone.utc),
                                datetime.fromisoformat('2026-03-08T'+end+'+00:00'))
            with self.subTest(until=until,end=end):
                self.assertEqual(len(self.expand(raw,query)), expected)


if __name__ == '__main__':
    unittest.main()
