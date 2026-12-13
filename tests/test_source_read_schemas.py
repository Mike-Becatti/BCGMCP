"""Pure authorized output projection/bounds; no provider or policy simulation."""
from dataclasses import replace
from datetime import date, datetime, timedelta, timezone
import json
import unittest
from uuid import UUID

from home_mcp_server.integrations.calendar.models import AllDaySpan, QueryWindow, TimedSpan
from home_mcp_server.source_read_bindings import ReadSpecError
from home_mcp_server.source_read_schemas import (
    CalendarItem, CalendarRead, ConnectionStatus, DeviceRead, ManualGuide,
    NavigationEntry, Projection, ReadNavigation, encode_read_response,
    GoogleSourceChoice, GoogleSourceView,
    DeviceSourceChoice, DeviceSourceView,
)

NOW = datetime(2026, 1, 3, 10, tzinfo=timezone.utc)
SPAN = AllDaySpan(date(2026, 1, 3), date(2026, 1, 4))


def response(items=()):
    return CalendarRead(UUID(int=1), UUID(int=2), NOW, 'Asia/Tokyo',
                        QueryWindow(NOW, NOW + timedelta(days=1)), items)


class ReadSchemaTests(unittest.TestCase):
    def test_device_source_view_closed_sorted_pairs_and_exact_read_operation(self):
        first=DeviceSourceChoice(UUID(int=1),UUID(int=2),'Protected light')
        second=replace(first,source_id=UUID(int=3))
        view=DeviceSourceView(UUID(int=4),NOW,(first,second))
        result=json.loads(encode_read_response(view))
        self.assertEqual(set(result),{'schema_version','read_context','as_of','devices','page'})
        self.assertEqual(result['page'],{'state':'complete'})
        self.assertEqual(set(result['devices'][0]),{'source_id','id','label','allowed_operations'})
        self.assertEqual(result['devices'][0]['allowed_operations'],['entity.read_state'])
        for devices in ((first,first),(second,first),[first]):
            with self.assertRaises(ReadSpecError):replace(view,devices=devices)
        for operations in ([],('entity.read_state','light.turn_on'),('light.turn_on',),()):
            with self.assertRaises(ReadSpecError):replace(first,allowed_operations=operations)
        with self.assertRaises(TypeError):DeviceSourceChoice(UUID(int=1),UUID(int=2),'Light',status='on')

    def test_device_metadata_bounds_handles_labels_and_utc(self):
        choice=DeviceSourceChoice(UUID(int=1),UUID(int=2),'Light')
        view=DeviceSourceView(UUID(int=3),NOW,(choice,))
        for changes in ({'source_id':UUID(int=0)},{'id':'opaque'},{'label':' light'}, {'label':'x'*129}):
            with self.assertRaises(ReadSpecError):replace(choice,**changes)
        with self.assertRaises(ReadSpecError):replace(view,as_of=NOW.astimezone(timezone(timedelta(hours=1))))
        choices=tuple(replace(choice,id=UUID(int=n)) for n in range(1,258))
        with self.assertRaises(ReadSpecError):replace(view,devices=choices)
        self.assertEqual(json.loads(encode_read_response(replace(view,devices=())))['devices'],[])
        raw=encode_read_response(view)
        self.assertEqual(encode_read_response(view,max_output_bytes=len(raw)),raw)
        with self.assertRaises(ReadSpecError):encode_read_response(view,max_output_bytes=len(raw)-1)

    def test_freebusy_omits_content_and_rejects_accidental_higher_projection(self):
        item = CalendarItem(UUID(int=3), Projection.FREEBUSY, SPAN, True)
        result = json.loads(encode_read_response(response((item,))))
        self.assertEqual(set(result['items'][0]), {'id', 'projection', 'busy', 'span'})
        for key in ('title', 'description', 'location'):
            with self.assertRaisesRegex(ReadSpecError, 'excess_projection'):
                replace(item, **{key: 'private content'})

    def test_summary_details_whitelist_no_provider_fields(self):
        item = CalendarItem(UUID(int=3), Projection.SUMMARY, SPAN, False, title=None)
        self.assertIn('title', item.to_json())
        self.assertNotIn('description', item.to_json())
        detailed = replace(item, projection=Projection.DETAILS, title='Event', description='Notes', location='Place')
        self.assertEqual(set(detailed.to_json()), {'id', 'projection', 'busy', 'span', 'title', 'description', 'location'})
        with self.assertRaises(TypeError):
            CalendarItem(UUID(int=3), Projection.FREEBUSY, SPAN, True, provider_event_id='hidden')

    def test_date_exclusive_and_timed_utc_zone_are_distinct(self):
        item = CalendarItem(UUID(int=3), Projection.FREEBUSY, SPAN, True)
        self.assertEqual(item.to_json()['span'], {'kind': 'date', 'start': '2026-01-03', 'end_exclusive': '2026-01-04'})
        offset = timezone(timedelta(hours=9))
        timed = replace(item, span=TimedSpan(NOW.astimezone(offset), (NOW + timedelta(hours=1)).astimezone(offset), 'Asia/Tokyo'))
        self.assertEqual(timed.to_json()['span']['start'], '2026-01-03T10:00:00Z')
        self.assertEqual(timed.to_json()['span']['event_timezone'], 'Asia/Tokyo')

    def test_complete_only_no_cursor_partial_or_fingerprint_input(self):
        result = json.loads(encode_read_response(response()))
        self.assertEqual(result['page'], {'state': 'complete'})
        self.assertNotIn('cursor', result)
        self.assertNotIn('fingerprint', json.dumps(result))
        with self.assertRaises(TypeError):
            CalendarRead(UUID(int=1), UUID(int=2), NOW, 'Asia/Tokyo',
                         QueryWindow(NOW, NOW + timedelta(days=1)), (), cursor='forged')

    def test_output_limit_counts_utf8_and_refuses_arbitrary_mapping(self):
        items = tuple(CalendarItem(UUID(int=i), Projection.DETAILS, SPAN, True,
                                   description='\u754c' * 20000) for i in range(10, 30))
        with self.assertRaisesRegex(ReadSpecError, 'output_limit'):
            encode_read_response(response(items))
        with self.assertRaises(ReadSpecError):
            encode_read_response({'raw': 'body'})
        self.assertLess(len(encode_read_response(response(items[:1]))), 1_048_576)

    def test_smaller_fingerprinted_output_cap_exact_boundary(self):
        value = response()
        raw = encode_read_response(value)
        self.assertEqual(encode_read_response(value, max_output_bytes=len(raw)), raw)
        with self.assertRaisesRegex(ReadSpecError, 'output_limit'):
            encode_read_response(value, max_output_bytes=len(raw)-1)
        for maximum in (True, 0, 1_048_577):
            with self.assertRaises(ReadSpecError):
                encode_read_response(value, max_output_bytes=maximum)

    def test_mutable_collections_duplicates_and_naive_time_rejected(self):
        item = CalendarItem(UUID(int=3), Projection.FREEBUSY, SPAN, True)
        for items in ([item], (item, item)):
            with self.assertRaises(ReadSpecError):
                response(items)
        with self.assertRaises(ReadSpecError):
            replace(response(), as_of=NOW.replace(tzinfo=None))
        with self.assertRaises(ReadSpecError):
            replace(response(), read_context='f' * 64)

    def test_device_reported_state_has_no_attributes_or_controls(self):
        value = DeviceRead(UUID(int=1), UUID(int=2), 'Example light', NOW, 'reported', NOW, 'on')
        result = json.loads(encode_read_response(value))
        self.assertEqual(result['allowed_operations'], ['entity.read_state'])
        self.assertEqual(set(result), {'schema_version', 'binding_id', 'read_context', 'label', 'as_of',
                                      'state', 'last_updated', 'reported_state', 'allowed_operations'})
        for state in ('unknown', 'unavailable'):
            with self.assertRaises(ReadSpecError):
                replace(value, state=state)
            self.assertIsNone(replace(value, state=state, last_updated=None, reported_state=None).to_json()['reported_state'])

    def test_navigation_is_explicit_input_not_role_catalog_or_flag_inference(self):
        self.assertEqual(ReadNavigation(NOW).to_json()['surfaces'], [])
        entry = NavigationEntry(UUID(int=1), 'Example calendar', ('calendar.read_freebusy',), 'Asia/Tokyo')
        result = json.loads(encode_read_response(ReadNavigation(NOW, calendars=(entry,))))
        self.assertEqual(result['surfaces'], ['calendars'])
        with self.assertRaises(ReadSpecError):
            ReadNavigation(NOW, devices=(entry,))
        for op in ('light.turn_on', 'finance.read', 'deployment.enabled', 'admin'):
            with self.assertRaises(ReadSpecError):
                replace(entry, operations=(op,))

    def test_status_and_manual_guide_are_separate_and_no_probe_fields(self):
        status = ConnectionStatus(UUID(int=1), 'Example source', NOW, 'configured')
        self.assertIsNone(status.to_json()['verified_at'])
        with self.assertRaises(ReadSpecError):
            replace(status, state='verified')
        verified = replace(status, state='verified', verified_at=NOW)
        self.assertEqual(verified.to_json()['state'], 'verified')
        with self.assertRaises(ReadSpecError):
            replace(verified, verified_at=NOW + timedelta(seconds=1))
        guide = ManualGuide(UUID(int=1), 'Example source', NOW, ('Use the external provider settings.',))
        self.assertEqual(set(json.loads(encode_read_response(guide))), {'schema_version', 'source_id', 'label', 'as_of', 'steps'})
        with self.assertRaises(TypeError):
            ManualGuide(UUID(int=1), 'Example source', NOW, ('Step',), credential='secret')

    def test_source_view_uniform_closed_metadata_today_at_as_of_not_event_grants(self):
        as_of=NOW.replace(hour=23,minute=30)
        choice=GoogleSourceChoice(UUID(int=1),'Example source','Asia/Tokyo',1,date(2026,1,4))
        value=GoogleSourceView(UUID(int=2),as_of,(choice,))
        result=json.loads(encode_read_response(value))
        self.assertEqual(set(result),{'schema_version','read_context','as_of','sources'})
        self.assertEqual(set(result['sources'][0]),{'id','label','calendar_timezone','week_start','today',
                                                  'supported_window_kinds','supported_ceilings'})
        self.assertEqual(result['sources'][0]['today'],'2026-01-04')
        self.assertEqual(result['sources'][0]['supported_ceilings'],['freebusy','summary','details'])
        self.assertNotIn('allowed_operations',json.dumps(result));self.assertNotIn('Connected',json.dumps(result))
        with self.assertRaises(ReadSpecError):GoogleSourceView(UUID(int=2),as_of,(replace(choice,today=date(2026,1,3)),))

    def test_source_view_strict_week_date_duplicates_mutable_and_support_enums(self):
        choice=GoogleSourceChoice(UUID(int=1),'Example source','UTC',7,date(2026,1,3))
        for changes in ({'week_start':True},{'week_start':0},{'today':NOW},
                        {'supported_window_kinds':['day']},{'supported_window_kinds':('day','day')},
                        {'supported_ceilings':('details',)}):
            with self.assertRaises(ReadSpecError):replace(choice,**changes)
        for sources in ([choice],(choice,choice),tuple(replace(choice,id=UUID(int=n)) for n in range(1,66))):
            with self.assertRaises(ReadSpecError):GoogleSourceView(UUID(int=99),NOW,sources)

    def test_source_metadata_output_cap_exact_encoded_bytes(self):
        value=GoogleSourceView(UUID(int=2),NOW,(GoogleSourceChoice(UUID(int=1),'Example source','UTC',1,NOW.date()),))
        raw=encode_read_response(value)
        self.assertEqual(encode_read_response(value,max_output_bytes=len(raw)),raw)
        with self.assertRaisesRegex(ReadSpecError,'output_limit'):encode_read_response(value,max_output_bytes=len(raw)-1)


if __name__ == '__main__':
    unittest.main()
