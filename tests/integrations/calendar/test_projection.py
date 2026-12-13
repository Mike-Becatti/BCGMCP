from dataclasses import replace
from datetime import datetime, timedelta, timezone
import unittest
from uuid import UUID, uuid4
from zoneinfo import ZoneInfo

from home_mcp_server.security.kernel import PolicySecurityKernel
from home_mcp_server.security.models import (
    Action, MembershipRole, PrincipalType, RequestContext, StartupProfile, ToolSecurityDescriptor,
)
from home_mcp_server.security.policy import (
    DescriptorRegistry, OwnershipScope, PolicyEngine, PolicyRule, PolicySnapshot, RuleEffect,
)
from home_mcp_server.integrations.calendar.google import normalize_event
from home_mcp_server.integrations.calendar.models import CalendarError, SharingScope
from home_mcp_server.integrations.calendar.projection import project_events
from .test_google import event, source


NOW = datetime(2026, 12, 12, tzinfo=timezone.utc)
TOOLS = {name: "fixture_calendar_" + name for name in ("free_busy", "summary", "details")}


def context():
    return RequestContext(StartupProfile.FAMILY, UUID(int=1), PrincipalType.HUMAN,
                          UUID(int=3), UUID(int=5), MembershipRole.ADULT_MEMBER,
                          UUID(int=6), "fixture-client", None, NOW, NOW + timedelta(hours=1),
                          1, 1, "synthetic-trace", 1)


def kernel(level=None, *, ownership=OwnershipScope.SELF):
    descriptors = [ToolSecurityDescriptor("fixture-" + name, 1, tool, Action.VIEW,
                   "calendar.read." + name, "calendar.event", "calendar",
                   lambda context, arguments: None) for name, tool in TOOLS.items()]
    rules = [] if level is None else [PolicyRule(uuid4(), RuleEffect.ALLOW, Action.VIEW,
             "calendar.read." + level, "calendar.event", principal_id=UUID(int=1),
             collection_id=str(source().source_id), ownership_scope=ownership)]
    return PolicySecurityKernel(DescriptorRegistry(descriptors), PolicyEngine(PolicySnapshot.create(1, rules)))


class ProjectionTests(unittest.TestCase):
    def setUp(self):
        self.facts = normalize_event(source(), event(description="PRIVATE DESCRIPTION", location="PRIVATE LOCATION"), ZoneInfo)

    def project(self, policy, **changes):
        args = dict(kernel=policy, context=context(), source=source(), events=(self.facts,), tools=TOOLS, now=NOW)
        args.update(changes)
        return project_events(**args)

    def test_each_projection_omits_protected_content_and_provider_ids(self):
        free = self.project(kernel("free_busy"))[0]
        self.assertNotIn("title", free)
        summary = self.project(kernel("summary"))[0]
        self.assertEqual(summary["title"], "PRIVATE TITLE")
        self.assertNotIn("description", summary)
        details = self.project(kernel("details"))[0]
        self.assertEqual(details["description"], "PRIVATE DESCRIPTION")
        self.assertNotIn("event-a", str(details))
        self.assertNotIn("etag", details)

    def test_role_name_and_catalog_presence_do_not_grant_visibility(self):
        self.assertEqual(self.project(kernel()), ())
        self.assertEqual(self.project(kernel(), context=replace(context(), role=MembershipRole.SUPER_ADMIN)), ())

    def test_revocation_stale_policy_and_cross_household_hide_everything(self):
        for ctx in (replace(context(), membership_session_version=2),
                    replace(context(), policy_version=2), replace(context(), household_id=UUID(int=9)),
                    replace(context(), session_expires_at=NOW)):
            self.assertEqual(self.project(kernel("details"), context=ctx), ())

    def test_provider_private_narrows_shared_scope(self):
        shared = replace(source(), sharing_scope=SharingScope.HOUSEHOLD)
        policy = kernel("summary", ownership=OwnershipScope.SHARED)
        self.assertEqual(len(self.project(policy, source=shared)), 1)
        self.assertEqual(self.project(policy, source=shared, events=(replace(self.facts, provider_private=True),)), ())

    def test_source_substitution_and_incomplete_permission_contract_fail(self):
        with self.assertRaisesRegex(CalendarError, "source_mismatch"):
            self.project(kernel("details"), events=(replace(self.facts, identity=replace(self.facts.identity, source_id=UUID(int=8))),))
        with self.assertRaisesRegex(CalendarError, "projection_contract"):
            self.project(kernel("details"), tools={"details": TOOLS["details"]})
        with self.assertRaisesRegex(CalendarError, "projection_contract"):
            self.project(PolicySecurityKernel(DescriptorRegistry(), PolicyEngine(PolicySnapshot.create(1, []))))

    def test_cancelled_records_never_appear_as_busy(self):
        self.assertEqual(self.project(kernel("details"), events=(replace(self.facts, status="cancelled", span=None),)), ())

    def test_normalized_provider_visibility_cannot_leak_shared_titles(self):
        shared = replace(source(), sharing_scope=SharingScope.HOUSEHOLD)
        policy = kernel("summary", ownership=OwnershipScope.SHARED)
        for visibility in ("private", "confidential"):
            facts = normalize_event(shared, event(visibility=visibility), ZoneInfo)
            self.assertEqual(self.project(policy, source=shared, events=(facts,)), ())
        for visibility in ("default", "public"):
            facts = normalize_event(shared, event(visibility=visibility), ZoneInfo)
            self.assertEqual(self.project(policy, source=shared, events=(facts,))[0]["title"], "PRIVATE TITLE")
        for visibility in ("unknown", None, False, []):
            with self.subTest(visibility=visibility), self.assertRaises(CalendarError):
                normalize_event(shared, event(visibility=visibility), ZoneInfo)


if __name__ == "__main__":
    unittest.main()
