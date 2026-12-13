"""Disposable Today fixtures only; no provider, session, config, or database IO."""
import copy
from dataclasses import asdict, replace
from datetime import datetime, timedelta, timezone
import json
import traceback
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlsplit
from io import BytesIO
from uuid import UUID
from zoneinfo import ZoneInfoNotFoundError

from home_mcp_server.todoist import (TodoistClient, TodoistSettings, TodoistError,
    TodoistActivityEventFacts, TodoistActivityPageFacts)
from home_mcp_server.integrations.tasks.domain import (TaskDomainAdapter, TaskDomainError,
    TaskResourceFacts, ProviderLabelFacts)
from home_mcp_server.integrations.tasks.routine_completion import (
    RoutineCalendarError, RoutineHistoryError, RoutineHistoryLimits, RoutineHistoryReadBudget,
    make_routine_day_window, reduce_today_activity,
)
from home_mcp_server.security.connector_directory import ConnectorResourceDirectory
from home_mcp_server.security.models import SharingScope
from home_mcp_server.security.proposals import canonical_task_digest


TASK = "task12345678"
PROJECT = "project123456"
OWNER = UUID("00000000-0000-4000-8000-000000000001")
NOW = datetime(2027, 1, 15, 12, tzinfo=timezone.utc)


def window():
    return make_routine_day_window(now=NOW, timezone_name="UTC")


def event(*, event_id=None, kind="completed", occurred=None, task=TASK, project=PROJECT):
    return TodoistActivityEventFacts(task, project, kind, occurred or NOW - timedelta(hours=1), event_id)


class Response:
    def __init__(self, payload): self.payload = payload
    def __enter__(self): return self
    def __exit__(self, *args): return False
    def read(self): return json.dumps(self.payload).encode()


class ActivityConnectorTests(unittest.TestCase):
    def setUp(self):
        self.client = TodoistClient(TodoistSettings("syntheticTokenValue1234567890", PROJECT, access="read-write"))
        self.start, self.end = NOW - timedelta(hours=12), NOW
        self.raw = {"object_type": "item", "object_id": TASK, "parent_project_id": PROJECT,
                    "event_type": "completed", "event_date": "2027-01-15T11:00:00Z", "id": None,
                    "initiator_id": "private-actor", "extra_data": {"content": "PRIVATE synthetic text"}}

    def read(self, payload, **kwargs):
        with patch("home_mcp_server.todoist.urlopen", return_value=Response(payload)) as transport:
            result = self.client.read_task_activity_page(TASK, start_utc=self.start, end_utc=self.end, **kwargs)
        return result, transport

    def test_exact_one_get_locked_scope_repeated_array_and_stripped_payload(self):
        page, transport = self.read({"results": [self.raw], "next_cursor": None}, timeout_seconds=0.75)
        transport.assert_called_once()
        request = transport.call_args.args[0]
        parsed = urlsplit(request.full_url)
        self.assertEqual((request.method, parsed.scheme, parsed.netloc, parsed.path),
                         ("GET", "https", "api.todoist.com", "/api/v1/activities"))
        query = parse_qs(parsed.query)
        self.assertEqual(query["object_id"], [TASK])
        self.assertEqual(query["parent_project_id"], [PROJECT])
        self.assertEqual(query["object_event_types"], ["item:completed", "item:uncompleted"])
        self.assertEqual(query["annotate_notes"], ["false"])
        self.assertEqual(transport.call_args.kwargs["timeout"], 0.75)
        self.assertIsNone(page.events[0].event_id)
        self.assertNotIn("PRIVATE", repr(page))
        self.assertNotIn("extra_data", asdict(page.events[0]))
        self.assertNotIn("syntheticToken", request.full_url)
        self.assertEqual(self.client._settings.timeout_seconds, 10)
        self.assertTrue(self.client.write_enabled)

    def test_read_only_clone_and_no_hidden_project_task_gets(self):
        with patch.object(TodoistClient, "_request", autospec=True,
                          return_value={"results": [], "next_cursor": None}) as dispatch:
            self.client.read_task_activity_page(TASK, start_utc=self.start, end_utc=self.end)
        dispatch.assert_called_once()
        bounded = dispatch.call_args.args[0]
        self.assertFalse(bounded.write_enabled)
        self.assertEqual(dispatch.call_args.args[1:3], ("GET", "/activities"))

    def test_empty_and_nullable_id_positive_are_documented_valid_shapes(self):
        page, _ = self.read({"results": [], "next_cursor": None})
        self.assertEqual(page.events, ())
        page, _ = self.read({"results": [self.raw], "next_cursor": "page.two"})
        self.assertEqual(page.next_cursor, "page.two")

    def test_malformed_foreign_and_outside_window_are_redacted(self):
        cases = [{"object_type": "note"}, {"object_id": "othertask001"},
            {"parent_project_id": "otherproject1"}, {"event_type": "updated"},
            {"event_date": "2027-01-15T11:00:00"}, {"event_date": "PRIVATE invalid date"},
            {"event_date": self.end.isoformat()}, {"event_date": (self.start - timedelta(seconds=1)).isoformat()},
            {"id": True}, {"id": -1}, {"id": "1"}]
        for changes in cases:
            with self.subTest(changes=changes):
                with self.assertRaises(TodoistError) as raised:
                    self.read({"results": [{**self.raw, **changes}], "next_cursor": None})
                self.assertEqual(str(raised.exception), "todoist.invalid_activity_response")
                self.assertNotIn("PRIVATE", ''.join(traceback.format_exception(raised.exception)))
        for payload in ({"results": []}, {"results": {}, "next_cursor": None},
                        {"results": [None], "next_cursor": None}, {"results": [], "next_cursor": "bad cursor"}):
            with self.assertRaises(TodoistError): self.read(payload)

    def test_invalid_query_fails_before_network(self):
        for kwargs in ({"limit": True}, {"limit": 201}, {"timeout_seconds": 0},
                       {"timeout_seconds": float('nan')}, {"cursor": "unsafe?cursor"}):
            with patch("home_mcp_server.todoist.urlopen") as transport:
                with self.assertRaises(TodoistError):
                    self.client.read_task_activity_page(TASK, start_utc=self.start, end_utc=self.end, **kwargs)
                transport.assert_not_called()
        with patch("home_mcp_server.todoist.urlopen") as transport:
            with self.assertRaises(TodoistError):
                self.client.read_task_activity_page(TASK, start_utc=self.start.replace(tzinfo=None), end_utc=self.end)
            transport.assert_not_called()
        with self.assertRaises(TodoistError):
            self.read({"results": [self.raw, self.raw], "next_cursor": None}, limit=1)

    def test_http_url_and_unexpected_failures_never_escape_raw_reason(self):
        errors = [HTTPError("https://private.invalid/token", 403, "PRIVATE", {}, BytesIO(b'PRIVATE body')),
                  URLError("PRIVATE URL reason"), TimeoutError("PRIVATE timeout")]
        for error in errors:
            with patch("home_mcp_server.todoist.urlopen", side_effect=error):
                with self.assertRaises(TodoistError) as raised:
                    self.client.read_task_activity_page(TASK, start_utc=self.start, end_utc=self.end)
            self.assertEqual(str(raised.exception), "todoist.activity_unavailable")
            self.assertNotIn("PRIVATE", ''.join(traceback.format_exception(raised.exception)))


class DayAndReducerTests(unittest.TestCase):
    def test_timezone_boundaries_and_dst_days_are_server_derived(self):
        for now, hours in ((datetime(2026, 3, 8, 16, tzinfo=timezone.utc), 23),
                           (datetime(2026, 11, 1, 16, tzinfo=timezone.utc), 25)):
            day = make_routine_day_window(now=now, timezone_name="America/New_York")
            self.assertEqual((day.end_utc - day.start_utc).total_seconds(), hours * 3600)
            self.assertEqual(day.observed_at_utc, now)
        day = make_routine_day_window(now=NOW, timezone_name="Pacific/Honolulu")
        self.assertEqual(day.local_date.isoformat(), "2027-01-15")

    def test_invalid_zone_and_missing_database_have_distinct_safe_errors(self):
        with self.assertRaises(RoutineCalendarError) as invalid:
            make_routine_day_window(now=NOW, timezone_name="../PRIVATE")
        self.assertEqual(invalid.exception.reason_code, "invalid_calendar_timezone")
        with patch("home_mcp_server.integrations.tasks.routine_completion.ZoneInfo", side_effect=ZoneInfoNotFoundError('PRIVATE')):
            with self.assertRaises(RoutineCalendarError) as missing:
                make_routine_day_window(now=NOW, timezone_name="UTC")
        self.assertEqual(missing.exception.reason_code, "calendar_timezone_unavailable")
        with self.assertRaisesRegex(ValueError, '^tasks.invalid_routine_day$'):
            make_routine_day_window(now=NOW.replace(tzinfo=None), timezone_name="UTC")

    def test_empty_exhausted_and_nullable_events_need_no_unlock_flag(self):
        day = window()
        self.assertEqual(reduce_today_activity(TASK, day, (), exhausted=True).state, "not_completed")
        positive = reduce_today_activity(TASK, day, (event(), event()), exhausted=True)
        self.assertEqual(positive.state, "completed")
        self.assertEqual(positive.completed_at_utc, NOW - timedelta(hours=1))
        self.assertEqual(positive.evidence_digest,
            reduce_today_activity(TASK, day, (event(),), exhausted=True).evidence_digest)

    def test_conflicting_id_reversal_and_incomplete_are_unknown(self):
        cases = [((event(event_id=1), event(event_id=1, occurred=NOW - timedelta(hours=2))), "invalid_history"),
                 ((event(), event(kind="uncompleted")), "reversal"),
                 ((event(task="othertask001"),), "invalid_history")]
        for events, reason in cases:
            result = reduce_today_activity(TASK, window(), events, exhausted=True)
            self.assertEqual((result.state, result.reason_code), ("unknown", reason))
        self.assertEqual(reduce_today_activity(TASK, window(), (), exhausted=False).reason_code, "incomplete_history")

    def test_midnight_included_observed_upper_bound_excluded(self):
        day = window()
        self.assertEqual(reduce_today_activity(TASK, day, (event(occurred=day.start_utc),), exhausted=True).state, "completed")
        self.assertEqual(reduce_today_activity(TASK, day, (event(occurred=day.query_end_utc),), exhausted=True).reason_code, "invalid_history")

    def test_shared_budget_reserves_32_total_and_two_per_task(self):
        clock = [0.0]
        budget = RoutineHistoryReadBudget(clock=lambda: clock[0])
        for index in range(32): self.assertEqual(budget.claim_page('task' + str(index)), 2)
        with self.assertRaises(RoutineHistoryError) as full: budget.claim_page('another')
        self.assertEqual(full.exception.reason_code, "budget_exhausted")
        budget = RoutineHistoryReadBudget(clock=lambda: clock[0])
        budget.claim_page(TASK); budget.claim_page(TASK)
        with self.assertRaises(RoutineHistoryError) as pages: budget.claim_page(TASK)
        self.assertEqual(pages.exception.reason_code, "incomplete_history")
        clock[0] = 4.75
        self.assertAlmostEqual(budget.remaining_timeout(), 0.25)
        clock[0] = 5
        with self.assertRaises(RoutineHistoryError): budget.remaining_timeout()

    def test_limits_cannot_expand_the_released_bounds(self):
        for values in ({'max_gets': 33}, {'max_pages_per_task': 3}, {'page_size': 201},
                       {'total_seconds': 6}, {'request_timeout_seconds': 3}, {'max_gets': True},
                       {'total_seconds': float('nan')}):
            with self.assertRaises(ValueError): RoutineHistoryLimits(**values)
        with self.assertRaises(ValueError): RoutineHistoryReadBudget(SimpleNamespace(max_gets=1000))

    def test_next_day_recomputes_empty_observed_status_without_a_reset_write(self):
        tomorrow = make_routine_day_window(now=NOW + timedelta(days=1), timezone_name='UTC')
        yesterday = reduce_today_activity(TASK, window(), (event(),), exhausted=True)
        today = reduce_today_activity(TASK, tomorrow, (), exhausted=True)
        self.assertEqual((yesterday.state, today.state), ('completed', 'not_completed'))
        self.assertNotEqual(yesterday.evidence_digest, today.evidence_digest)


class TodayFacadeTests(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.pages = [TodoistActivityPageFacts((), None)]
        def get_page(*args, **kwargs):
            self.calls.append('GET')
            return self.pages.pop(0)
        self.client = SimpleNamespace(project_id=PROJECT, read_task_activity_page=Mock(side_effect=get_page),
            read_task_facts=Mock(side_effect=AssertionError('No hidden task GET')),
            read_project_facts=Mock(side_effect=AssertionError('No hidden project GET')))
        self.directory = ConnectorResourceDirectory('todoist', PROJECT, {}, {'providerlabel01': OWNER}, {}, {})
        self.adapter = TaskDomainAdapter(todoist=self.client, trello=None, directory=self.directory,
                                         canonical_digest=canonical_task_digest)
        self.task = {'id': TASK, 'project_id': PROJECT, 'parent_id': None, 'labels': ['Synthetic PersonAlpha'],
                     'content': 'Synthetic routine', 'description': '', 'priority': 1, 'is_completed': False,
                     'due': {'date': '2027-01-16', 'is_recurring': True, 'string': 'every day'}}
        primary = TaskResourceFacts('todoist', PROJECT, 'todoist.task', TASK, OWNER, SharingScope.PRIVATE,
                                    ('providerlabel01',))
        self.facts = self.adapter._facts(primary, [(PROJECT, TASK)], {'task': self.task, 'project': {'id': PROJECT}},
            labels=[ProviderLabelFacts('providerlabel01', 'Synthetic PersonAlpha')])
        self.budget = RoutineHistoryReadBudget(clock=lambda: 0.0)

    def read(self, callback=None):
        return self.adapter.read_today_status(self.facts, window=window(), budget=self.budget,
            before_history_read=callback or (lambda facts: self.calls.append('AUTH')))

    def test_empty_log_is_not_completed_even_with_future_due_and_no_hidden_gets(self):
        result = self.read()
        self.assertEqual(result.state, 'not_completed')
        self.assertEqual(self.calls, ['AUTH', 'GET'])
        self.client.read_task_facts.assert_not_called(); self.client.read_project_facts.assert_not_called()

    def test_callback_before_every_page_and_second_page_external_completion_counts(self):
        self.pages = [TodoistActivityPageFacts((), 'page.two'), TodoistActivityPageFacts((event(),), None)]
        self.assertEqual(self.read().state, 'completed')
        self.assertEqual(self.calls, ['AUTH', 'GET', 'AUTH', 'GET'])

    def test_auth_audit_exceptions_propagate_including_provider_shaped_exception(self):
        for error in (PermissionError('deny'), TodoistError('todoist.activity_unavailable'), RuntimeError('audit')):
            self.client.read_task_activity_page.reset_mock()
            self.budget = RoutineHistoryReadBudget(clock=lambda: 0.0)
            def deny(facts): raise error
            with self.assertRaises(type(error)) as raised: self.read(deny)
            self.assertIs(raised.exception, error)
            self.client.read_task_activity_page.assert_not_called()

    def test_required_callback_omission_non_none_and_async_cannot_read(self):
        with self.assertRaises(TypeError):
            self.adapter.read_today_status(self.facts, window=window(), budget=self.budget)
        with self.assertRaises(TaskDomainError): self.read(lambda facts: True)
        async def async_gate(facts): pass
        with self.assertRaises(TaskDomainError): self.read(async_gate)
        self.client.read_task_activity_page.assert_not_called()

    def test_deadline_after_callback_or_slow_response_is_unknown_without_more_io(self):
        clock = [0.0]
        self.budget = RoutineHistoryReadBudget(clock=lambda: clock[0])
        self.assertEqual(self.read(lambda facts: clock.__setitem__(0, 6)).reason_code, 'budget_exhausted')
        self.client.read_task_activity_page.assert_not_called()
        clock[0] = 0; self.budget = RoutineHistoryReadBudget(clock=lambda: clock[0])
        def slow(*args, **kwargs):
            clock[0] = 6
            return TodoistActivityPageFacts((), None)
        self.client.read_task_activity_page.side_effect = slow
        self.assertEqual(self.read().reason_code, 'budget_exhausted')
        self.client.read_task_activity_page.assert_called_once()

    def test_repeated_cursor_and_two_page_bound_are_unknown(self):
        self.pages = [TodoistActivityPageFacts((), 'page.two'), TodoistActivityPageFacts((), 'page.two')]
        self.assertEqual(self.read().reason_code, 'invalid_history')
        self.budget = RoutineHistoryReadBudget(clock=lambda: 0.0)
        self.pages = [TodoistActivityPageFacts((), 'page.two'), TodoistActivityPageFacts((), 'page.three')]
        self.assertEqual(self.read().reason_code, 'incomplete_history')

    def test_foreign_history_or_provider_error_never_becomes_false_x(self):
        self.pages = [TodoistActivityPageFacts((event(project='otherproject1'),), None)]
        self.assertEqual(self.read().reason_code, 'invalid_history')
        for error, reason in ((TodoistError('todoist.invalid_activity_response'), 'invalid_history'),
                              (TimeoutError('PRIVATE reason'), 'history_unavailable')):
            self.budget = RoutineHistoryReadBudget(clock=lambda: 0.0)
            self.client.read_task_activity_page.side_effect = error
            result = self.read()
            self.assertEqual((result.state, result.reason_code), ('unknown', reason))
            self.assertNotIn('PRIVATE', repr(result))

    def test_changed_project_owner_or_fact_digest_stops_before_history(self):
        original = self.facts
        for facts in (replace(original, revision_digest='forged'),
                      replace(original, primary=replace(original.primary, collection_id='otherproject1')),
                      replace(original, primary=replace(original.primary,
                          owner_principal_id=UUID('00000000-0000-4000-8000-000000000002')))):
            self.facts = facts
            self.assertEqual(self.read().reason_code, 'resource_changed')
            self.client.read_task_activity_page.assert_not_called()

    def test_preview_adds_only_strict_date_and_keeps_close_payload(self):
        for value, expected in (('2027-01-16', True), ('2027-01-16T09:00:00Z', False),
                                ('2027-02-30', False), ('2027-W01-1', False)):
            task = copy.deepcopy(self.task); task['due']['date'] = value
            facts = self.adapter._facts(self.facts.primary, [(PROJECT, TASK)], {'task': task, 'project': {'id': PROJECT}},
                labels=[ProviderLabelFacts('providerlabel01', 'Synthetic PersonAlpha')])
            plan = self.adapter.prepare_mutation('todoist_complete_daily_routine', {'task_id': TASK}, facts)
            self.assertEqual('Occurrence due' in plan.confirmation_summary['changes'], expected)
            self.assertEqual(plan.effective_payload['body'], {})
            self.assertEqual(plan.effective_payload['path'], '/tasks/' + TASK + '/close')


if __name__ == '__main__': unittest.main()
