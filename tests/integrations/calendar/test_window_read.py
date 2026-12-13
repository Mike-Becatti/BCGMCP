from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import date, datetime, timezone
import json
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit
from uuid import UUID
from zoneinfo import ZoneInfo

from home_mcp_server.integrations.calendar.models import AllDaySpan, CalendarError, QueryWindow, SharingScope
from home_mcp_server.integrations.calendar.transport import ReadResponse
from home_mcp_server.integrations.calendar.window_read import GoogleWindowReadAdapter, WindowReadBudget, WindowReadLimits
from home_mcp_server.integrations.calendar.projection import CalendarProjection, classify_event_resource, project_event
from .test_google import event, source
from .test_projection import NOW, TOOLS, context, kernel
from home_mcp_server.integrations.calendar.projection import project_events


def window():
    return QueryWindow(datetime(2026,3,7,tzinfo=timezone.utc),datetime(2026,3,10,tzinfo=timezone.utc))


def row(identifier="a",day=8,**extra):
    return event(id=identifier,start={"dateTime":f"2026-03-{day:02}T09:00:00-04:00","timeZone":"America/New_York"},
                 end={"dateTime":f"2026-03-{day:02}T10:00:00-04:00","timeZone":"America/New_York"},**extra)


def page(*items,**extra):
    return {"kind":"calendar#events","items":list(items),**extra}


class Clock:
    now = 0.0

    def __call__(self):
        return self.now


class Fake:
    def __init__(self,*responses,sequence=None):
        self.responses,self.calls = list(responses),[]
        self.sequence = sequence

    def request(self,method,url,*,headers,body,timeout_seconds,max_response_bytes):
        if self.sequence is not None:
            self.sequence.append("get")
        self.calls.append((method,url,dict(headers),body,timeout_seconds,max_response_bytes))
        response = self.responses.pop(0)
        if isinstance(response,Exception):
            raise response
        if isinstance(response,ReadResponse):
            return response
        status,payload = response if isinstance(response,tuple) else (200,response)
        return ReadResponse(status,url,payload if isinstance(payload,bytes) else json.dumps(payload).encode())


class WindowReadTests(unittest.TestCase):
    def read(self,fake,*,budget=None,before_read=lambda:None,bound=None,query=None):
        adapter = GoogleWindowReadAdapter(source() if bound is None else bound,fake,ZoneInfo)
        return adapter.read_window(window() if query is None else query,
                                   budget=WindowReadBudget() if budget is None else budget,before_read=before_read)

    def test_complete_paginated_window_checks_authorization_before_every_get(self):
        sequence=[]
        fake=Fake(page(row(),nextPageToken="page-b"),page(row("b",9),nextSyncToken="ignored-final-hint"),sequence=sequence)
        result=self.read(fake,before_read=lambda:sequence.append("auth"))
        self.assertEqual(sequence,["auth","get","auth","get"])
        self.assertEqual(len(result.events),2)
        self.assertEqual((result.usage.gets,result.usage.pages,result.usage.events),(2,2,2))
        self.assertFalse(hasattr(result,"cursor"))
        for call in fake.calls:
            params=parse_qs(urlsplit(call[1]).query)
            self.assertEqual(params["singleEvents"],["true"])
            self.assertEqual(params["orderBy"],["startTime"])
            self.assertEqual(params["timeMin"],[window().start.isoformat()])
            self.assertEqual(params["timeMax"],[window().end.isoformat()])
            self.assertNotIn("syncToken",params)
            self.assertEqual(call[0],"GET")
        self.assertNotIn("PRIVATE TITLE",repr(result))

    def test_audit_or_authentication_exception_escapes_unchanged_without_partial_batch(self):
        failure=PermissionError("synthetic durable-audit denial")
        fake=Fake(page(row(),nextPageToken="p"),page(row("b",9)))
        calls=[]

        def gate():
            calls.append(1)
            if len(calls)==2:
                raise failure

        with self.assertRaises(PermissionError) as caught:
            self.read(fake,before_read=gate)
        self.assertIs(caught.exception,failure)
        self.assertEqual(len(fake.calls),1)

    def test_callback_is_mandatory_synchronous_and_none_returning(self):
        async def asynchronous():
            return None

        for callback in (None,asynchronous,lambda:False,lambda:asynchronous()):
            fake=Fake()
            with self.subTest(callback=callback),self.assertRaisesRegex(CalendarError,"before_read"):
                self.read(fake,before_read=callback)
            self.assertEqual(fake.calls,[])

    def test_remaining_timeout_is_remeasured_after_callback(self):
        clock=Clock()
        budget=WindowReadBudget(WindowReadLimits(total_seconds=1),clock=clock)
        fake=Fake(page())

        def gate():
            clock.now=0.75

        self.read(fake,budget=budget,before_read=gate)
        self.assertEqual(fake.calls[0][4],0.25)
        clock=Clock()
        budget=WindowReadBudget(WindowReadLimits(total_seconds=1),clock=clock)
        fake=Fake()

        def expired():
            clock.now=1.0

        with self.assertRaisesRegex(CalendarError,"budget_exhausted"):
            self.read(fake,budget=budget,before_read=expired)
        self.assertEqual(fake.calls,[])

    def test_budget_is_shared_across_complete_calls_and_sources(self):
        budget=WindowReadBudget(WindowReadLimits(max_gets=1))
        first=Fake(page())
        self.read(first,budget=budget)
        second=Fake(page())
        other=replace(source(),source_id=UUID(int=999),provider_calendar_id="second@example.invalid")
        with self.assertRaisesRegex(CalendarError,"budget_exhausted"):
            self.read(second,budget=budget,bound=other)
        self.assertEqual(second.calls,[])
        self.assertEqual(budget.usage.gets,1)

    def test_get_page_and_event_bounds_fail_the_entire_window(self):
        for limits in (WindowReadLimits(max_gets=1),WindowReadLimits(max_pages=1),WindowReadLimits(max_events=1)):
            fake=Fake(page(row(),nextPageToken="p"),page(row("b",9)))
            with self.subTest(limits=limits),self.assertRaisesRegex(CalendarError,"budget_exhausted"):
                self.read(fake,budget=WindowReadBudget(limits))
            self.assertEqual(len(fake.calls),1)
        fake=Fake(page(row(),row("b",9)))
        budget=WindowReadBudget(WindowReadLimits(max_events=1))
        with self.assertRaisesRegex(CalendarError,"budget_exhausted"):
            self.read(fake,budget=budget)
        self.assertEqual(budget.usage.events,2)  # failed input still consumes its work

    def test_page_and_aggregate_byte_caps_are_shared_and_sent_to_transport(self):
        first=page(row(),nextPageToken="p")
        second=page(row("b",9))
        length=len(json.dumps(first).encode())+len(json.dumps(second).encode())-1
        fake=Fake(first,second)
        with self.assertRaisesRegex(CalendarError,"budget_exhausted"):
            self.read(fake,budget=WindowReadBudget(WindowReadLimits(max_bytes=length)))
        self.assertLess(fake.calls[1][5],fake.calls[0][5])
        fake=Fake(page(row()))
        with self.assertRaisesRegex(CalendarError,"budget_exhausted"):
            self.read(fake,budget=WindowReadBudget(WindowReadLimits(max_page_bytes=64)))
        self.assertEqual(fake.calls[0][5],64)

    def test_oversized_page_charges_all_rows_and_blocks_budget_reuse(self):
        budget=WindowReadBudget(WindowReadLimits(page_size=1,max_events=1))
        fake=Fake(page(row(),row("b",9)))
        with self.assertRaises(CalendarError):
            self.read(fake,budget=budget)
        self.assertEqual(budget.usage.events,2)
        later=Fake(page())
        with self.assertRaisesRegex(CalendarError,"budget_exhausted"):
            self.read(later,budget=budget)
        self.assertEqual(later.calls,[])
        self.assertEqual(budget.usage.gets,1)

    def test_observable_items_charged_before_kind_cursor_or_size_rejection(self):
        invalids=[page(None,False,kind="wrong"),page(None,False,nextPageToken=""),page(None,False)]
        for payload in invalids:
            budget=WindowReadBudget(WindowReadLimits(page_size=1,max_events=2))
            with self.subTest(payload=payload),self.assertRaises(CalendarError):
                self.read(Fake(payload),budget=budget)
            self.assertEqual(budget.usage.events,2)
            later=Fake(page())
            with self.assertRaisesRegex(CalendarError,"budget_exhausted"):
                self.read(later,budget=budget)
            self.assertEqual(later.calls,[])
        for payload in ({"kind":"wrong","items":{}},b'{"items":['):
            budget=WindowReadBudget()
            with self.assertRaises(CalendarError):
                self.read(Fake(payload),budget=budget)
            self.assertEqual(budget.usage.events,0)
            self.assertGreater(budget.usage.bytes,0)

    def test_every_malformed_row_is_charged_before_normalization(self):
        for malformed in (None,{"kind":"calendar#not-event"},{"id":"bad","status":"unknown"}):
            budget=WindowReadBudget(WindowReadLimits(max_events=2))
            with self.subTest(row=malformed),self.assertRaises(CalendarError):
                self.read(Fake(page(row(),malformed)),budget=budget)
            self.assertEqual(budget.usage.events,2)

    def test_exact_event_quota_valid_completion_and_empty_completion(self):
        for payload,expected in ((page(row()),1),(page(),0)):
            budget=WindowReadBudget(WindowReadLimits(page_size=1,max_events=1))
            result=self.read(Fake(payload),budget=budget)
            self.assertEqual(len(result.events),expected)
            self.assertEqual(result.usage.events,expected)

    def test_concurrent_raw_row_charges_are_atomic_and_overquota_cannot_complete(self):
        budget=WindowReadBudget(WindowReadLimits(max_events=1),clock=Clock())
        def charge(_):
            try:
                budget.accept_rows(1)
                return True
            except CalendarError:
                return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sum(pool.map(charge,range(2))),1)
        self.assertEqual(budget.usage.events,2)
        with self.assertRaisesRegex(CalendarError,"budget_exhausted"):
            budget._complete_usage()
        with self.assertRaisesRegex(CalendarError,"budget_exhausted"):
            budget.claim_request()

    def test_observed_row_count_survives_deadline_or_invalid_clock_failure(self):
        for expired in (1.0,float("nan"),-1):
            clock=Clock()
            budget=WindowReadBudget(WindowReadLimits(total_seconds=1),clock=clock)
            clock.now=expired
            with self.subTest(expired=expired),self.assertRaises(CalendarError):
                budget.accept_rows(3)
            self.assertEqual(budget.usage.events,3)

    def test_inflight_shared_overrun_prevents_actual_empty_window_completion(self):
        from home_mcp_server.integrations.calendar import window_read as module
        budget=WindowReadBudget(WindowReadLimits(max_events=1),clock=Clock())
        original=module._page
        def parse_with_other_read(*args):
            parsed=original(*args)
            with ThreadPoolExecutor(max_workers=1) as pool:
                other=pool.submit(budget.accept_rows,2)
                with self.assertRaisesRegex(CalendarError,"budget_exhausted"):
                    other.result()
            return parsed
        fake=Fake(page())
        with patch.object(module,"_page",side_effect=parse_with_other_read):
            with self.assertRaisesRegex(CalendarError,"budget_exhausted"):
                self.read(fake,budget=budget)
        self.assertEqual(budget.usage.events,2)
        self.assertEqual(len(fake.calls),1)

    def test_atomic_shared_request_claim_never_exceeds_limit(self):
        budget=WindowReadBudget(WindowReadLimits(max_gets=1),clock=Clock())

        def claim(_):
            try:
                budget.claim_request()
                return True
            except CalendarError:
                return False

        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sum(pool.map(claim,range(2))),1)
        self.assertEqual(budget.usage.gets,1)

    def test_byte_reservations_prevent_concurrent_double_spend_and_refund_unused(self):
        budget=WindowReadBudget(WindowReadLimits(max_bytes=128,max_page_bytes=128),clock=Clock())
        timeout,cap,permit=budget.claim_request()
        self.assertEqual(cap,128)
        with self.assertRaisesRegex(CalendarError,"budget_exhausted"):
            budget.claim_request()
        budget.accept_response(64,permit)
        _,cap,second=budget.claim_request()
        self.assertEqual(cap,64)
        budget.fail_request(second)
        self.assertEqual(budget.usage.bytes,128)
        with self.assertRaisesRegex(CalendarError,"reservation"):
            budget.accept_response(1,permit)

    def test_budget_invalid_limits_and_negative_accounting_cannot_expand_quota(self):
        for limits in ({"max_gets":9},{"page_size":251},{"max_bytes":0},
                       {"total_seconds":float("nan")},{"request_timeout_seconds":True}):
            with self.subTest(limits=limits),self.assertRaises(CalendarError):
                WindowReadLimits(**limits)
        budget=WindowReadBudget(clock=Clock())
        _,_,permit=budget.claim_request()
        with self.assertRaises(CalendarError):
            budget.accept_response(-1,permit)
        with self.assertRaises(CalendarError):
            budget.accept_rows(-1)
        self.assertEqual(budget.usage.bytes,0)
        self.assertEqual(budget.usage.events,0)
        budget.accept_response(0,permit)

    def test_duplicate_identity_conflicting_occurrence_and_master_rejected(self):
        for responses in ((page(row(),nextPageToken="p"),page(row("a",9))),
                          (page(row("a",recurringEventId="series",originalStartTime={"dateTime":"2026-03-01T09:00:00-05:00"}),
                                row("b",recurringEventId="series",originalStartTime={"dateTime":"2026-03-01T09:00:00-05:00"})),),
                          (page(row(recurrence=["RRULE:FREQ=DAILY"])),)):
            with self.subTest(responses=responses),self.assertRaises(CalendarError):
                self.read(Fake(*responses))

    def test_repeated_tokens_malformed_truncated_and_duplicate_json_keys_rejected(self):
        for responses in ((page(nextPageToken="p"),page(nextPageToken="p")),
                          (page(nextPageToken="p"),page(nextPageToken="q"),page(nextPageToken="p")),
                          ({"kind":"calendar#events"},), (page(nextPageToken=None),),
                          (page(nextPageToken=""),),(page(nextPageToken="bad\r\ntoken"),),
                          ((200,b'{"kind":"calendar#events","items":['),),
                          ((200,b'{"kind":"calendar#events","items":[],"items":[]}'),),
                          ((200,b'{"kind":"calendar#events","items":[],"x":NaN}'),),
                          (page(nextPageToken="p",nextSyncToken="s"),),
                          ((206,page()),)):
            with self.subTest(responses=responses),self.assertRaises(CalendarError):
                self.read(Fake(*responses))

    def test_order_outside_window_and_malformed_rid_rejected(self):
        for items in ((row("b",9),row("a",8)),
                      (row("a",11),),
                      (row(recurringEventId="series"),),
                      (row(recurringEventId="series",originalStartTime={"date":"2026-03-01"}),)):
            with self.subTest(items=items),self.assertRaises(CalendarError):
                self.read(Fake(page(*items)))
        for value in (row(transparency=None),row(transparency="unknown"),{**row(),"kind":"calendar#not-event"}):
            with self.assertRaisesRegex(CalendarError,"event_schema"):
                self.read(Fake(page(value)))
        with self.assertRaisesRegex(CalendarError,"window_page"):
            self.read(Fake(page(row(),row("b",9))),budget=WindowReadBudget(WindowReadLimits(page_size=1)))

    def test_outside_window_on_later_page_does_not_salvage_first_page(self):
        fake=Fake(page(row(),nextPageToken="p"),page(row("b",11)))
        with self.assertRaisesRegex(CalendarError,"outside_window"):
            self.read(fake)
        self.assertEqual(len(fake.calls),2)

    def test_instances_date_events_confidential_and_cancellations_are_normalized(self):
        moved=row("moved",recurringEventId="series",originalStartTime={"dateTime":"2026-03-01T09:00:00-05:00"},visibility="confidential")
        dated=event(id="date",start={"date":"2026-03-09"},end={"date":"2026-03-10"},
                    recurringEventId="date-series",originalStartTime={"date":"2026-03-02"})
        result=self.read(Fake(page(moved,dated,{"id":"gone","status":"cancelled"})))
        self.assertEqual(len(result.events),2)
        self.assertEqual(result.events[0].identity.original_start.day,1)
        self.assertEqual(result.events[0].span.start.day,8)
        self.assertTrue(result.events[0].provider_private)
        self.assertEqual(result.events[1].span,AllDaySpan(date(2026,3,9),date(2026,3,10)))
        self.assertEqual(result.usage.events,3)

    def test_fixed_binding_window_and_encoded_token_never_follow_caller_url(self):
        fake=Fake(page(row(),nextPageToken="https://evil.invalid/path?a=b"),page(row("b",9)))
        adapter=GoogleWindowReadAdapter(source(),fake,ZoneInfo)
        original=source()

        def gate():
            adapter._source=replace(source(),source_id=UUID(int=99),provider_calendar_id="other@example.invalid")

        result=adapter.read_window(window(),budget=WindowReadBudget(),before_read=gate)
        self.assertEqual(result.source_id,original.source_id)
        for call in fake.calls:
            parsed=urlsplit(call[1])
            self.assertEqual(parsed.hostname,"www.googleapis.com")
            self.assertIn("calendar%40example.invalid",parsed.path)
        self.assertEqual(parse_qs(urlsplit(fake.calls[1][1]).query)["pageToken"],["https://evil.invalid/path?a=b"])

    def test_alias_precision_redirect_and_transport_errors_fail_without_retries(self):
        with self.assertRaisesRegex(CalendarError,"alias"):
            self.read(Fake(),bound=replace(source(),provider_calendar_id="primary"))
        fake=Fake()
        with self.assertRaisesRegex(CalendarError,"precision"):
            self.read(fake,query=QueryWindow(window().start.replace(microsecond=1),window().end))
        self.assertEqual(fake.calls,[])
        for response in (RuntimeError("synthetic private contents"),ReadResponse(200,"https://evil.invalid",b"{}"),(403,{"secret":"synthetic"})):
            fake=Fake(response)
            with self.assertRaises(CalendarError) as caught:
                self.read(fake)
            self.assertNotIn("synthetic",str(caught.exception))
            self.assertEqual(len(fake.calls),1)

    def test_no_real_sockets_are_needed(self):
        with patch('socket.create_connection',side_effect=AssertionError('network forbidden')) as connect:
            self.read(Fake(page(row())))
            connect.assert_not_called()

    def test_post_request_deadline_and_invalid_clock_fail_closed(self):
        clock=Clock()
        budget=WindowReadBudget(WindowReadLimits(total_seconds=1),clock=clock)
        fake=Fake(page())
        original=fake.request

        def delayed(*args,**kwargs):
            value=original(*args,**kwargs)
            clock.now=1.0
            return value

        fake.request=delayed
        with self.assertRaisesRegex(CalendarError,"budget_exhausted"):
            self.read(fake,budget=budget)
        self.assertEqual(len(fake.calls),1)
        for bad in (float("nan"),-1):
            clock=Clock()
            budget=WindowReadBudget(clock=clock)
            clock.now=bad
            with self.assertRaisesRegex(CalendarError,"invalid_window_clock"):
                budget.check_request()


class PureProjectionTests(unittest.TestCase):
    def setUp(self):
        self.event=GoogleWindowReadAdapter(source(),Fake(page(row(visibility="confidential"))),ZoneInfo).read_window(
            window(),budget=WindowReadBudget(),before_read=lambda:None).events[0]

    def test_resource_classification_is_public_scope_exact_and_not_authorization(self):
        resource=classify_event_resource(replace(source(),sharing_scope=SharingScope.HOUSEHOLD),self.event)
        self.assertEqual(resource.sharing_scope,SharingScope.PRIVATE)
        self.assertEqual(resource.owner_principal_id,source().owner_principal_id)
        self.assertEqual(resource.collection_id,str(source().source_id))
        with self.assertRaisesRegex(CalendarError,"source_mismatch"):
            classify_event_resource(replace(source(),source_id=UUID(int=99)),self.event)

    def test_projection_enum_whitelist_hides_all_ids_uid_version_and_protected_content(self):
        base={"projection","all_day","start","end","busy","timezone"}
        for level,extra in ((CalendarProjection.FREE_BUSY,set()),(CalendarProjection.SUMMARY,{"title"}),
                            (CalendarProjection.DETAILS,{"title","description","location"})):
            result=project_event(self.event,level)
            self.assertEqual(set(result),base|extra)
            self.assertNotIn("event_id",result)
            self.assertNotIn("source_id",result)
        with self.assertRaises(CalendarError):
            project_event(self.event,"details")
        self.assertIsNone(project_event(replace(self.event,status="cancelled",span=None),CalendarProjection.DETAILS))

    def test_legacy_projector_content_matches_pure_helper_at_every_level(self):
        for level in CalendarProjection:
            legacy=project_events(kernel(level.value),context(),source(),(self.event,),tools=TOOLS,now=NOW)[0]
            content={key:value for key,value in legacy.items() if key not in {"event_id","source_id"}}
            self.assertEqual(content,project_event(self.event,level))


if __name__=='__main__':
    unittest.main()
