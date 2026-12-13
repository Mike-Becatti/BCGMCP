from datetime import date, datetime, timedelta, timezone, tzinfo
import socket
import unittest
from unittest.mock import Mock, patch
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from home_mcp_server.integrations.calendar.models import CalendarError, QueryWindow
from home_mcp_server.integrations.calendar.time_windows import WindowKind, civil_query_window


class TimeWindowTests(unittest.TestCase):
    def setUp(self):
        guard=patch.object(socket,"create_connection",side_effect=AssertionError("network forbidden"))
        guard.start()
        self.addCleanup(guard.stop)

    def window(self, day=date(2026,3,8), *, kind=WindowKind.DAY, zone="America/New_York", start=0, resolver=ZoneInfo):
        return civil_query_window(chosen_date=day,kind=kind,timezone_name=zone,week_start=start,resolve_zone=resolver)

    def test_spring_and_fall_days_use_local_midnights_not_24_hours(self):
        for day,hours,start,end in ((date(2026,3,8),23,datetime(2026,3,8,5,tzinfo=timezone.utc),datetime(2026,3,9,4,tzinfo=timezone.utc)),
                                    (date(2026,11,1),25,datetime(2026,11,1,4,tzinfo=timezone.utc),datetime(2026,11,2,5,tzinfo=timezone.utc))):
            with self.subTest(day=day):
                result=self.window(day)
                self.assertEqual(result,QueryWindow(start,end))
                self.assertEqual(result.end-result.start,timedelta(hours=hours))
                self.assertIs(result.start.tzinfo,timezone.utc)
                self.assertIs(result.end.tzinfo,timezone.utc)

    def test_spring_and_fall_weeks_are_167_and_169_hours(self):
        for day,hours,local_start,local_end in ((date(2026,3,8),167,date(2026,3,2),date(2026,3,9)),
                                               (date(2026,11,1),169,date(2026,10,26),date(2026,11,2))):
            result=self.window(day,kind=WindowKind.WEEK)
            self.assertEqual(result.end-result.start,timedelta(hours=hours))
            self.assertEqual(result.start.astimezone(ZoneInfo("America/New_York")).date(),local_start)
            self.assertEqual(result.end.astimezone(ZoneInfo("America/New_York")).date(),local_end)

    def test_every_configured_week_start_aligns_without_locale(self):
        chosen=date(2026,1,1)
        for start in range(7):
            result=self.window(chosen,kind=WindowKind.WEEK,start=start,zone="UTC")
            self.assertEqual(result.start.weekday(),start)
            self.assertEqual(result.start.date(),chosen-timedelta(days=(chosen.weekday()-start)%7))
            self.assertLessEqual(result.start.date(),chosen)
            self.assertGreater(result.end.date(),chosen)
            self.assertEqual(result.end-result.start,timedelta(days=7))

    def test_day_is_independent_of_configured_valid_week_start(self):
        self.assertEqual(self.window(start=0),self.window(start=6))

    def test_leap_month_and_year_boundaries_preserve_exclusive_end(self):
        for day,end in ((date(2024,2,28),date(2024,2,29)),(date(2024,2,29),date(2024,3,1)),
                        (date(2025,2,28),date(2025,3,1)),(date(2026,12,31),date(2027,1,1))):
            result=self.window(day,zone="UTC")
            self.assertEqual((result.start.date(),result.end.date()),(day,end))
            self.assertEqual(result.start.time().isoformat(),"00:00:00")
        result=self.window(date(2027,1,1),kind=WindowKind.WEEK,start=0,zone="UTC")
        self.assertEqual((result.start.date(),result.end.date()),(date(2026,12,28),date(2027,1,4)))

    def test_half_hour_dst_and_quarter_hour_zone_are_not_rounded(self):
        for day,hours in ((date(2026,10,4),23.5),(date(2026,4,5),24.5)):
            result=self.window(day,zone="Australia/Lord_Howe")
            self.assertEqual(result.end-result.start,timedelta(hours=hours))
        result=self.window(date(2026,1,1),zone="Asia/Kathmandu")
        self.assertEqual(result.start,datetime(2025,12,31,18,15,tzinfo=timezone.utc))

    def test_both_start_and_end_nonexistent_midnight_are_rejected(self):
        for day in (date(2018,11,3),date(2018,11,4)):
            with self.subTest(day=day),self.assertRaisesRegex(CalendarError,"nonexistent_window_midnight"):
                self.window(day,zone="America/Sao_Paulo")

    def test_both_start_and_end_ambiguous_midnight_are_rejected(self):
        for day in (date(2015,10,31),date(2015,11,1)):
            with self.subTest(day=day),self.assertRaisesRegex(CalendarError,"ambiguous_window_midnight"):
                self.window(day,zone="America/Havana")

    def test_skipped_civil_day_rejected_without_next_valid_date_fallback(self):
        with self.assertRaisesRegex(CalendarError,"nonexistent_window_midnight"):
            self.window(date(2011,12,30),zone="Pacific/Apia")

    def test_bad_input_types_rejected_before_resolver(self):
        resolver=Mock(return_value=ZoneInfo("UTC"))
        for day in (True,None,"2026-03-08",datetime(2026,3,8),datetime(2026,3,8,tzinfo=timezone.utc)):
            with self.subTest(day=day),self.assertRaisesRegex(CalendarError,"invalid_civil_window"):
                self.window(day,resolver=resolver)
        for kind in ("day","week",True,None):
            with self.assertRaisesRegex(CalendarError,"invalid_civil_window"):
                self.window(kind=kind,resolver=resolver)
        for start in (True,False,-1,7,1.0,"0",None):
            with self.assertRaisesRegex(CalendarError,"invalid_civil_window"):
                self.window(start=start,resolver=resolver)
        resolver.assert_not_called()

    def test_missing_required_fields_and_date_subclasses_rejected(self):
        class DateSubclass(date): pass
        with self.assertRaises(CalendarError):
            self.window(DateSubclass(2026,3,8))
        with self.assertRaises(TypeError):
            civil_query_window(chosen_date=date(2026,3,8),kind=WindowKind.DAY,timezone_name="UTC",resolve_zone=ZoneInfo)

    def test_invalid_timezone_keys_do_not_call_resolver(self):
        resolver=Mock()
        for key in (None,True,""," UTC","UTC ","/UTC","../UTC","America/../UTC","America//New_York", "UTC\n", "UTC+05:00", "ÜTC", "localtime", "posixrules", "a"*129):
            with self.subTest(key=key),self.assertRaisesRegex(CalendarError,"invalid_timezone"):
                self.window(zone=key,resolver=resolver)
        resolver.assert_not_called()

    def test_unknown_zone_or_unavailable_database_no_fallback(self):
        with self.assertRaisesRegex(CalendarError,"timezone_unavailable"):
            self.window(zone="Synthetic/Unknown")
        for error in (ZoneInfoNotFoundError("synthetic missing database"),CalendarError("calendar.timezone_unavailable")):
            with self.assertRaisesRegex(CalendarError,"timezone_unavailable"):
                self.window(resolver=Mock(side_effect=error))
        for error in (RuntimeError("synthetic resolver error"),CalendarError("calendar.invalid_timezone")):
            with self.assertRaisesRegex(CalendarError,"invalid_timezone"):
                self.window(resolver=Mock(side_effect=error))

    def test_wrong_key_fixed_offset_non_zone_and_naive_zone_rejected(self):
        class NaiveZone(tzinfo):
            key="America/New_York"
            def utcoffset(self,dt): return None
        for value in (ZoneInfo("UTC"),timezone.utc,object(),None,NaiveZone()):
            with self.subTest(zone=value),self.assertRaisesRegex(CalendarError,"invalid_timezone"):
                self.window(resolver=lambda _:value)
        with self.assertRaisesRegex(CalendarError,"invalid_timezone"):
            self.window(resolver=None)

    def test_date_arithmetic_and_utc_conversion_overflow_fail_closed(self):
        for day,kind,start,zone in ((date.max,WindowKind.DAY,0,"UTC"),
                                   (date.min,WindowKind.WEEK,6,"UTC"),
                                   (date.max,WindowKind.WEEK,0,"UTC"),
                                   (date.min,WindowKind.DAY,0,"Asia/Tokyo")):
            with self.subTest(day=day,kind=kind),self.assertRaisesRegex(CalendarError,"window_date_out_of_range"):
                self.window(day,kind=kind,start=start,zone=zone)

    def test_resolver_called_once_with_exact_key_and_no_current_clock(self):
        resolver=Mock(return_value=ZoneInfo("Etc/GMT+5"))
        result=self.window(date(2026,1,1),zone="Etc/GMT+5",resolver=resolver)
        resolver.assert_called_once_with("Etc/GMT+5")
        self.assertEqual(result.start,datetime(2026,1,1,5,tzinfo=timezone.utc))
        self.assertEqual(set(result.__dataclass_fields__),{"start","end"})

    def test_work_is_fixed_two_boundaries_times_two_fold_roundtrips(self):
        class CountingZone(ZoneInfo):
            def fromutc(self,dt):
                self.visits+=1
                return super().fromutc(dt)
        zone=CountingZone("UTC")
        zone.visits=0
        self.window(date(2026,1,1),kind=WindowKind.WEEK,zone="UTC",resolver=lambda _:zone)
        self.assertEqual(zone.visits,4)


if __name__ == "__main__":
    unittest.main()
