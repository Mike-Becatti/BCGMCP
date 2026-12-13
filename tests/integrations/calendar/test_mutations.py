from dataclasses import replace
from datetime import datetime, timezone
import unittest
from zoneinfo import ZoneInfo

from home_mcp_server.security.models import Action, ToolSecurityDescriptor
from home_mcp_server.integrations.calendar.google import normalize_event
from home_mcp_server.integrations.calendar.models import CalendarError
from home_mcp_server.integrations.calendar.mutations import prepare_google_existing
from .test_google import source, event


NOW = datetime(2026, 12, 12, tzinfo=timezone.utc)


def descriptor(action=Action.UPDATE):
    return ToolSecurityDescriptor("fixture-calendar-write", 1, "fixture_calendar_write", action,
                                  "calendar." + action.value, "calendar.event", "calendar",
                                  lambda context, arguments: None, requires_prepared_mutation=True)


class MutationPlanTests(unittest.TestCase):
    def plan(self, raw=None, intent=None, desc=None, bound=None):
        raw = event() if raw is None else raw
        if intent is None:
            intent = {"event_id": str(normalize_event(source(), raw, ZoneInfo).identity.event_id),
                      "scope": "single", "changes": {"summary": "NEW TITLE"}, "notification_mode": "none"}
        return prepare_google_existing(source=replace(source(), provider_can_write=True) if bound is None else bound,
                descriptor=descriptor() if desc is None else desc, raw_event=raw, intent=intent,
                resolve_zone=ZoneInfo, observed_at=NOW)

    def test_preserves_unknown_provider_fields_and_commits_to_etag(self):
        raw = event(futureProviderField={"preserve": [1, 2]}, attendees=[{"email": "guest@example.invalid"}])
        plan = self.plan(raw)
        self.assertEqual(plan.effective_payload["event"]["futureProviderField"]["preserve"], (1, 2))
        self.assertEqual(plan.effective_payload["event"]["summary"], "NEW TITLE")
        self.assertEqual(plan.effective_payload["if_match"], '"v1"')
        self.assertNotIn("guest@example.invalid", repr(plan))
        raw["futureProviderField"]["preserve"].append(3)
        self.assertEqual(plan.effective_payload["event"]["futureProviderField"]["preserve"], (1, 2))
        with self.assertRaises(TypeError):
            plan.effective_payload["event"]["summary"] = "changed"

    def test_provider_snapshot_and_binding_changes_require_a_new_plan(self):
        baseline = self.plan()
        for other in (self.plan(event(etag='"v2"')), self.plan(event(location="different")),
                      self.plan(bound=replace(source(), provider_can_write=True, binding_version=2))):
            self.assertNotEqual(baseline.revision_digest, other.revision_digest)

    def test_delete_has_explicit_scope_notifications_and_no_payload_changes(self):
        raw = event(recurrence=["RRULE:FREQ=WEEKLY;COUNT=2"])
        identity = normalize_event(source(), raw, ZoneInfo).identity.event_id
        intent = {"event_id": str(identity), "scope": "series", "changes": {}, "notification_mode": "all"}
        plan = self.plan(raw, intent, descriptor(Action.DELETE))
        self.assertEqual(plan.effective_payload["method"], "DELETE")
        self.assertEqual(plan.confirmation_summary["changes"]["scope"], "series")
        with self.assertRaisesRegex(CalendarError, "scope_changed"):
            self.plan(raw, {**intent, "scope": "single"}, descriptor(Action.DELETE))

    def test_rejects_unsupported_changes_unprepared_descriptors_and_readonly_sources(self):
        identity = str(normalize_event(source(), event(), ZoneInfo).identity.event_id)
        for changes in ({"attendees": []}, {"recurrence": []}, {"start": {}}, {}):
            intent = {"event_id": identity, "scope": "single", "changes": changes, "notification_mode": "none"}
            with self.assertRaises(CalendarError):
                self.plan(intent=intent)
        with self.assertRaises(CalendarError):
            self.plan(desc=replace(descriptor(), requires_prepared_mutation=False))
        with self.assertRaises(CalendarError):
            self.plan(bound=source())


if __name__ == "__main__":
    unittest.main()
