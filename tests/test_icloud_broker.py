"""MCP dispatch and durable confirmations using isolated SQLite and synthetic CalDAV."""
from dataclasses import replace
from datetime import datetime, timezone
from html import escape
from io import StringIO
import json
from pathlib import Path
import tempfile
import unittest
from uuid import uuid4

from home_mcp_server.icloud_broker import CREATE, UPDATE, DELETE, LIST, SHARED, ICloudBroker, owner_bindings
from home_mcp_server.integrations.calendar.caldav import CaldavReadAdapter
from home_mcp_server.integrations.calendar.icloud_https import enrolled_resolver
from home_mcp_server.integrations.calendar.models import Provider
from home_mcp_server.integrations.calendar.transport import ReadResponse
from home_mcp_server.runtime import FamilySecurityDependencies, ServerRuntime
from home_mcp_server.security import (DescriptorRegistry, OwnershipScope, PolicyEngine, PolicyRule,
    PolicySecurityKernel, PolicySnapshot, RuleEffect, SharingScope, StartupProfile)
from home_mcp_server.security.models import MembershipRole
from home_mcp_server.security.factories import SqliteAuditAdapter, SqliteProposalCoordinator
from home_mcp_server.server import serve
from tests.integrations.calendar.test_caldav import COLLECTION, xml, response
from tests.integrations.calendar.test_google import source
from tests.integrations.calendar.test_ics import document, vevent
from tests.security.test_durable_security import make_config, make_store
from tests.test_runtime_security import FakeVerifier


class Apple:
    def __init__(self, calendar):
        self.reader = CaldavReadAdapter(calendar, self)
        self.records = {}
        self.calls = []
        self.next_status = None

    def seed(self, key, extra):
        self.records[COLLECTION + key + ".ics"] = ('"1"', document(vevent(
            "DTSTART:20260307T150000Z\nDTEND:20260307T153000Z\n" + extra)).replace(
                b"synthetic-uid", key.encode()))

    def request(self, method, url, *, headers, body=None):
        if method == "REPORT" and url == COLLECTION:
            records = "".join(response(path, f"<d:getetag>{tag}</d:getetag>"
                f"<c:calendar-data>{escape(value.decode())}</c:calendar-data>")
                for path,(tag,value) in self.records.items())
            return ReadResponse(207, url, xml(records))
        assert method == "GET"
        tag, raw = self.records[url]
        return ReadResponse(200, url, raw, tag)

    def send_once(self, *, url, method, condition, body):
        self.calls.append((method, condition))
        if self.next_status == "timeout":
            raise TimeoutError("Untrusted Apple error")
        if self.next_status:
            return self.next_status
        if "If-None-Match" in condition:
            assert condition == {"If-None-Match":"*"} and url not in self.records and method == "PUT"
            self.records[url] = ('"1"', body)
            return 201
        assert condition == {"If-Match": self.records[url][0]}
        if method == "DELETE":
            del self.records[url]
        else:
            self.records[url] = ('"2"', body)
        return 204


class OwnerEvents(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        bindings = owner_bindings()
        registry = DescriptorRegistry(b.descriptor for b in bindings.values())
        base = make_config(role=MembershipRole.CHILD_MEMBER)
        owner = base.members[0]
        other = replace(owner, principal_id=uuid4(), membership_id=uuid4(), login="other@example.test",
                        tailscale_subject="synthetic-other", tailscale_login="other@tailnet.test")
        parent = replace(owner, principal_id=uuid4(), membership_id=uuid4(), login="parent@example.test",
                         role=MembershipRole.HOUSEHOLD_MANAGER, tailscale_subject="synthetic-parent",
                         tailscale_login="parent@tailnet.test")
        template = source()
        self.source = replace(template, account=replace(template.account, household_id=base.household_id,
            provider=Provider.ICLOUD, credential=replace(template.account.credential, owner_principal_id=None,
            service_account_id=uuid4())), owner_principal_id=owner.principal_id, provider_calendar_id=COLLECTION,
            provider_can_write=True, sharing_scope=SharingScope.HOUSEHOLD)
        # Deliberately broad synthetic grants: even an authorized sibling cannot act as the owner.
        rules = tuple(PolicyRule(uuid4(), RuleEffect.ALLOW, d.action, d.operation, d.resource_type,
                    principal_id=member.principal_id, collection_id=str(self.source.source_id),
                    ownership_scope=OwnershipScope.ANY) for d in registry.list() for member in (owner, other))
        rules += tuple(PolicyRule(uuid4(), RuleEffect.ALLOW, d.action, d.operation, d.resource_type,
                       principal_id=parent.principal_id, collection_id=str(self.source.source_id),
                       ownership_scope=OwnershipScope.SHARED)
                       for d in registry.list() if d.operation.startswith("calendar.icloud.shared."))
        config = replace(base, members=(owner, other, parent), descriptors=registry, policy=PolicySnapshot.create(1,rules))
        store = make_store(Path(tmp.name) / "db.sqlite3", config)
        now = datetime.now(timezone.utc)
        self.actor = store.context_for_login(owner.login, now=now)
        self.other = store.context_for_login(other.login, now=now)
        self.parent = store.context_for_login(parent.login, now=now)
        kernel = PolicySecurityKernel(registry, PolicyEngine(config.policy))
        self.proposals = SqliteProposalCoordinator(store, kernel)
        security = FamilySecurityDependencies(FakeVerifier(self.actor), kernel,
                                               SqliteAuditAdapter(store, registry), self.proposals)
        runtime = ServerRuntime(StartupProfile.FAMILY, bindings, registry, security)
        self.apple = Apple(self.source)
        self.broker = ICloudBroker(runtime, enrolled_resolver([self.apple]))
        self.runtime = replace(runtime, icloud_broker=self.broker)

    def rpc(self, method, params, actor=None, proof=None):
        runtime = replace(self.runtime, security=replace(self.runtime.security, verifier=FakeVerifier(actor or self.actor)))
        meta = {"com.becatti.bcgmcp/request-context": "valid-context"}
        if proof:
            meta["com.becatti.bcgmcp/proposal"] = proof.evidence
        raw = json.dumps({"jsonrpc":"2.0","id":1,"method":method,"params":{**params,"_meta":meta}})
        out = StringIO()
        serve(StringIO(raw+"\n"), out, runtime)
        return json.loads(out.getvalue())

    def listing(self, actor=None):
        return self.rpc("tools/call", {"name":LIST,"arguments":{"date":"2026-03-07"}}, actor)

    def target(self):
        item, = self.listing()["result"]["structuredContent"]["events"]
        return {"event_id":item["event_id"], "version":item["version"], "date":"2026-03-07"}

    def propose(self, name, args, actor=None):
        return self.rpc("home/proposals/create", {"tool_name":name, "arguments":args}, actor)

    def confirm(self, name, args):
        proposal = self.propose(name,args)
        self.assertIn("result",proposal,proposal)
        preview = proposal["result"]
        self.assertNotIn(COLLECTION, json.dumps(preview))
        return self.proposals.confirm_prepared(self.actor,preview["proposal_id"],
            preview["binding_sha256"], now=datetime.now(timezone.utc))

    def call(self,name,args,proof=None,actor=None):
        return self.rpc("tools/call",{"name":name,"arguments":args},actor,proof)["result"]

    def test_create_edit_move_delete_and_replay(self):
        args = {"title":"Game, family","start":"2026-03-07T13:00","end":"2026-03-07T14:00"}
        self.assertTrue(self.call(CREATE,args)["isError"])
        proof = self.confirm(CREATE,args)
        self.assertFalse(self.apple.calls)
        self.assertFalse(self.call(CREATE,args,proof)["isError"])
        self.assertTrue(self.call(CREATE,args,proof)["isError"])
        item, = self.listing()["result"]["structuredContent"]["events"]
        self.assertEqual(item["title"],"Game, family")
        self.assertTrue(item["start"].startswith("2026-03-07T13:00:00-05:00"))
        move = dict(self.target(),title="New title",start="2026-03-07",end="2026-03-09")
        self.assertFalse(self.call(UPDATE,move,self.confirm(UPDATE,move))["isError"])
        changed, = self.listing()["result"]["structuredContent"]["events"]
        self.assertTrue(changed["all_day"])
        self.assertEqual(changed["end"],"2026-03-09")
        deletion = self.target()
        self.assertFalse(self.call(DELETE,deletion,self.confirm(DELETE,deletion))["isError"])
        self.assertEqual(self.apple.calls,[("PUT",{"If-None-Match":"*"}),("PUT",{"If-Match":'"1"'}),
                                           ("DELETE",{"If-Match":'"2"'})])
        self.assertFalse(self.apple.records)

    def test_parent_is_read_only_and_cannot_reuse_child_evidence(self):
        self.apple.seed("sample", "SUMMARY:Visible")
        names = {tool["name"] for tool in self.rpc("tools/list", {}, self.parent)["result"]["tools"]}
        self.assertEqual(names, {SHARED})
        self.assertFalse(self.call(SHARED, {"date":"2026-03-07"}, actor=self.parent)["isError"])
        args = self.target()
        self.assertIn("error", self.propose(DELETE, args, self.parent))
        self.assertTrue(self.call(DELETE, args, self.confirm(DELETE, args), self.parent)["isError"])
        self.assertFalse(self.apple.calls)

    def test_edit_preserves_notes_and_alarm_and_precondition_failure_is_terminal(self):
        self.apple.seed("safe", "SUMMARY:Old\nDESCRIPTION:Local notes\nBEGIN:VALARM\nACTION:DISPLAY"
                        "\nDESCRIPTION:Local alert\nTRIGGER:-PT10M\nEND:VALARM")
        args = dict(self.target(), title="Renamed")
        preview = self.propose(UPDATE, args)
        self.assertIn("result", preview)
        self.assertNotIn("Local notes", json.dumps(preview))
        self.assertFalse(self.call(UPDATE, args, self.confirm(UPDATE, args))["isError"])
        raw = next(iter(self.apple.records.values()))[1]
        self.assertIn(b"DESCRIPTION:Local notes", raw)
        self.assertIn(b"TRIGGER:-PT10M", raw)
        self.apple.next_status = 412
        target = self.target()
        proof = self.confirm(DELETE, target)
        self.assertTrue(self.call(DELETE, target, proof)["isError"])
        self.assertTrue(self.call(DELETE, target, proof)["isError"])
        self.assertEqual(len(self.apple.calls), 2)
        self.assertEqual(len(self.apple.records), 1)

    def test_non_owner_cannot_even_with_broad_grant_or_owner_evidence(self):
        self.apple.seed("sample","SUMMARY:Public event")
        args = self.target()
        self.assertTrue(self.listing(self.other)["result"]["isError"])
        for name, payload in [(CREATE,dict(title="New",start="2026-03-07",end="2026-03-08")),
                              (UPDATE,dict(args,title="Edited")), (DELETE,args)]:
            self.assertIn("error",self.propose(name,payload,self.other))
        proof = self.confirm(DELETE,args)
        self.assertTrue(self.call(DELETE,args,proof,self.other)["isError"])
        self.assertFalse(self.apple.calls)

    def test_changed_version_and_changed_owner_block_confirmed_deletion(self):
        self.apple.seed("sample","SUMMARY:Test")
        args = self.target()
        proof = self.confirm(DELETE,args)
        url, = self.apple.records
        self.apple.records[url] = ('"2"',self.apple.records[url][1])
        self.assertTrue(self.call(DELETE,args,proof)["isError"])
        args = self.target()
        proof = self.confirm(DELETE,args)
        self.apple.reader = CaldavReadAdapter(replace(self.source,owner_principal_id=self.other.principal_id),self.apple)
        self.assertTrue(self.call(DELETE,args,proof)["isError"])
        self.assertFalse(self.apple.calls)

    def test_family_view_hides_protected_events_and_write_identifiers(self):
        self.apple.seed("ordinary", "SUMMARY:Practice")
        self.apple.seed("protected", "SUMMARY:AW")
        self.apple.seed("private", "SUMMARY:Hidden\nCLASS:PRIVATE")
        self.apple.seed("secret", "SUMMARY:Hidden too\nCLASS:CONFIDENTIAL")
        result = self.call(SHARED, {"date":"2026-03-07"}, actor=self.other)
        item, = result["structuredContent"]["events"]
        self.assertEqual(item["title"], "Practice")
        self.assertFalse(item["mine"])
        self.assertEqual(set(item), {"title", "calendar", "start", "end", "timezone", "all_day", "mine"})
        self.assertNotIn("Hidden", json.dumps(result))
        self.assertNotIn(COLLECTION, json.dumps(result))
        self.assertTrue(self.listing(self.other)["result"]["isError"])
        self.assertEqual(self.apple.calls, [])

    def test_reserved_private_and_invitations(self):
        self.apple.seed("hidden","SUMMARY:Private test\nCLASS:PRIVATE")
        self.apple.seed("reserved","SUMMARY:AW")
        self.apple.seed("guest","SUMMARY:Visible\nATTENDEE:mailto:test@example.test")
        self.assertNotIn("Private test",json.dumps(self.listing()))
        self.assertIn("error",self.propose(DELETE,self.target()))
        self.assertFalse(self.apple.calls)

    def test_unsafe_fields_dates_and_no_automatic_retry(self):
        good = {"title":"Lunch","start":"2026-03-07","end":"2026-03-08"}
        for args in (dict(good,title="AW"),dict(good,title="a\nATTENDEE:test"),dict(good,url=COLLECTION),
                     dict(good,owner="other"),dict(good,start="2026-03-08T02:30",end="2026-03-08T04:00")):
            self.assertIn("error",self.propose(CREATE,args))
        proof = self.confirm(CREATE,good)
        self.apple.next_status = "timeout"
        self.assertTrue(self.call(CREATE,good,proof)["isError"])
        self.assertTrue(self.call(CREATE,good,proof)["isError"])
        self.assertEqual(len(self.apple.calls),1)
