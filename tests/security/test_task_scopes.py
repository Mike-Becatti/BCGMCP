from __future__ import annotations

from contextlib import closing
from dataclasses import replace
from datetime import timedelta
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from uuid import UUID, uuid4

from home_mcp_server.security import (
    Action, DescriptorRegistry, OwnershipScope, PersonLabelDirectory,
    PolicyEngine, PolicyRule, PolicySecurityKernel, PolicySnapshot, ResourceRef,
    RuleEffect,
)
from home_mcp_server.security.factory_config import load_factory_config
from home_mcp_server.security.proposals import ProposalError

from .helpers import NOW, make_context, make_descriptor
from .test_bootstrap import _write_policy
from .test_durable_security import make_config, make_store


class TaskScopeTests(unittest.TestCase):
    def test_directory_rejects_mixed_unknown_unbound_and_missing_people(self):
        principal = uuid4()
        directory = PersonLabelDirectory((
            (" Person Alpha ", principal), ("Person Beta", None),
            ("Person Gamma", None), ("Person Delta", None), ("Person Epsilon", None),
        ))
        self.assertEqual(directory.label_for_principal(principal), "person alpha")
        self.assertEqual(directory.owner_for_person_labels(["PERSON ALPHA"]), principal)
        for labels in ([], ["Person Beta"], ["Unknown Person"],
                       ["Person Alpha", "Person Beta"], ["Person Alpha", "Unknown Person"]):
            self.assertIsNone(directory.owner_for_person_labels(labels))
        self.assertEqual(len(directory.known_labels), 5)
        self.assertIsNone(PersonLabelDirectory().owner_for_person_labels(["Person Alpha"]))
        with self.assertRaises(TypeError):
            directory.owner_by_label["person beta"] = principal
        with self.assertRaises(ValueError):
            PersonLabelDirectory((("Person Alpha", principal), ("person alpha", None)))
        with self.assertRaises(ValueError):
            PersonLabelDirectory((("Person Alpha", principal), ("Person Beta", principal)))

    def test_self_rule_requires_principal_owner_and_locked_collection(self):
        context = make_context()
        descriptor = make_descriptor(action=Action.VIEW, resource_type="todoist.task")
        rule = PolicyRule(
            uuid4(), RuleEffect.ALLOW, Action.VIEW, descriptor.operation, "todoist.task",
            principal_id=context.principal_id, collection_id="locked-project",
            ownership_scope=OwnershipScope.SELF,
        )
        engine = PolicyEngine(PolicySnapshot.create(1, (rule,)))
        owned = ResourceRef(
            context.household_id, "todoist.task", "task-a",
            owner_principal_id=context.principal_id, collection_id="locked-project",
        )
        self.assertTrue(engine.authorize(context, descriptor, owned, NOW).allowed)
        for resource in (
            replace(owned, owner_principal_id=None),
            replace(owned, owner_principal_id=uuid4()),
            replace(owned, collection_id="another-project"),
            replace(owned, collection_id=None),
            replace(owned, household_id=uuid4()),
        ):
            self.assertFalse(engine.authorize(context, descriptor, resource, NOW).allowed)
        self.assertFalse(engine.authorize(
            replace(context, principal_id=uuid4()), descriptor, owned, NOW
        ).allowed)

    def test_virtual_collection_does_not_grant_returned_task_ownership(self):
        context = make_context()
        directory = PersonLabelDirectory((("Person Alpha", context.principal_id), ("Person Beta", None)))
        virtual = ResourceRef(
            context.household_id, "todoist.task", "collection:locked-project",
            owner_principal_id=context.principal_id, collection_id="locked-project",
        )
        descriptor = make_descriptor(action=Action.VIEW, resource_type="todoist.task", resource=virtual)
        rule = PolicyRule(
            uuid4(), RuleEffect.ALLOW, Action.VIEW, descriptor.operation, "todoist.task",
            principal_id=context.principal_id, collection_id="locked-project",
            ownership_scope=OwnershipScope.SELF,
        )
        kernel = PolicySecurityKernel(
            DescriptorRegistry((descriptor,)), PolicyEngine(PolicySnapshot.create(1, (rule,))),
            person_labels=directory,
        )
        self.assertTrue(kernel.authorize_tool(context, descriptor.tool_name, {}, NOW).decision.allowed)
        candidates = (
            replace(virtual, resource_id="own-task"),
            replace(virtual, resource_id="other-task", owner_principal_id=uuid4()),
            replace(virtual, resource_id="unowned-task", owner_principal_id=None),
        )
        self.assertEqual(kernel.list_authorized_resources(
            context, descriptor.tool_name, candidates, NOW
        ), (candidates[0],))
        self.assertIs(kernel.person_labels, directory)
        self.assertFalse(kernel.authorize_tool(context, "unregistered_snapshot", {}, NOW).decision.allowed)

    def test_household_read_requires_named_explicit_any_grant(self):
        context = make_context()
        descriptor = make_descriptor(action=Action.VIEW, resource_type="todoist.task")
        rule = PolicyRule(
            uuid4(), RuleEffect.ALLOW, Action.VIEW, descriptor.operation, "todoist.task",
            principal_id=context.principal_id, collection_id="locked-project",
            ownership_scope=OwnershipScope.ANY,
        )
        engine = PolicyEngine(PolicySnapshot.create(1, (rule,)))
        resource = ResourceRef(context.household_id, "todoist.task", "other-task",
                               owner_principal_id=uuid4(), collection_id="locked-project")
        self.assertTrue(engine.authorize(context, descriptor, resource, NOW).allowed)
        self.assertFalse(engine.authorize(replace(context, principal_id=uuid4()), descriptor, resource, NOW).allowed)
        self.assertFalse(engine.authorize(context, descriptor, replace(resource, collection_id="other"), NOW).allowed)
        self.assertFalse(engine.authorize(context, replace(descriptor, operation="todoist.project.snapshot"), resource, NOW).allowed)

    def test_person_metadata_is_not_a_permission_and_unknown_scope_is_invalid(self):
        context = make_context()
        descriptor = make_descriptor(action=Action.VIEW)
        kernel = PolicySecurityKernel(
            DescriptorRegistry((descriptor,)), PolicyEngine(PolicySnapshot.create(1, ())),
            person_labels=PersonLabelDirectory((("Person Alpha", context.principal_id),)),
        )
        self.assertFalse(kernel.authorize_tool(context, descriptor.tool_name, {}, NOW).decision.allowed)
        with self.assertRaises(ValueError):
            PolicyRule(uuid4(), RuleEffect.ALLOW, Action.VIEW, descriptor.operation,
                       descriptor.resource_type, principal_id=context.principal_id,
                       ownership_scope="self")

    def test_json_virtual_target_and_directory_are_strict(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "policy.json"
            _write_policy(path, policy_version=3)
            payload = json.loads(path.read_text(encoding="utf-8"))
            principal = payload["members"][0]["principal_id"]
            payload["person_labels"] = [
                {"label": "Person Alpha", "principal_id": principal},
                {"label": "Person Beta", "principal_id": None},
            ]
            descriptor = payload["descriptors"][0]
            descriptor.update(action="view", target_scope="self_collection",
                              collection_id="locked-project", resource_id="collection:locked-project")
            payload["rules"][0].update(action="view", ownership_scope="self", collection_id="locked-project")
            path.write_text(json.dumps(payload), encoding="utf-8")
            config = load_factory_config(path)
            context = make_context()
            target = config.descriptors.list()[0].target_resolver(context, {"owner_principal_id": str(uuid4())})
            self.assertEqual(target.owner_principal_id, context.principal_id)
            self.assertEqual(target.collection_id, "locked-project")
            self.assertEqual(config.policy.rules[0].ownership_scope, OwnershipScope.SELF)
            for bad_labels in (
                [{"label": "Person Alpha", "principal_id": str(uuid4())}],
                [{"label": "Person Alpha"}, {"label": "PERSON ALPHA"}],
            ):
                payload["person_labels"] = bad_labels
                path.write_text(json.dumps(payload), encoding="utf-8")
                with self.assertRaises(ValueError):
                    load_factory_config(path)

    def test_version_six_upgrade_and_metadata_policy_evolution(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "security.sqlite3"
            migrations = Path(__file__).resolve().parents[2] / "home_mcp_server/security/migrations"
            with closing(sqlite3.connect(path)) as database:
                for migration in sorted(migrations.glob("000[1-6]_*.sql")):
                    database.executescript(migration.read_text(encoding="utf-8"))
            base = make_config()
            first = make_store(path, base)
            context = first.context_for_login(base.members[0].login, now=NOW)
            directory_labels = PersonLabelDirectory((("Person Alpha", base.members[0].principal_id), ("Person Beta", None)))
            next_rule = replace(base.policy.rules[0], collection_id="locked-project", ownership_scope=OwnershipScope.SELF)
            changed = replace(base, person_labels=directory_labels,
                              policy=PolicySnapshot.create(2, (next_rule,)))
            # Same-version metadata/rule drift must roll back without partial rows.
            with self.assertRaisesRegex(ValueError, "version increment"):
                make_store(path, replace(base, person_labels=directory_labels))
            with self.assertRaisesRegex(ValueError, "version increment"):
                make_store(path, replace(changed, policy=PolicySnapshot.create(1, (next_rule,))))
            second = make_store(path, changed)
            make_store(path, changed)
            with closing(sqlite3.connect(path)) as database:
                self.assertEqual(database.execute("PRAGMA user_version").fetchone()[0], 8)
                self.assertEqual(database.execute("PRAGMA foreign_key_check").fetchall(), [])
                self.assertEqual(database.execute("SELECT COUNT(*) FROM policy_person_labels").fetchone()[0], 2)
                self.assertEqual(database.execute("SELECT ownership_scope,collection_id FROM role_permissions WHERE policy_version=2").fetchone(), ("self", "locked-project"))
                self.assertEqual(database.execute("SELECT revocation_reason FROM sessions WHERE id=?", (str(context.session_id),)).fetchone()[0], "policy_version_changed")
            with self.assertRaises(PermissionError):
                second.validate_context(context, now=NOW)
            removed = replace(changed, person_labels=PersonLabelDirectory(),
                              policy=PolicySnapshot.create(3, (next_rule,)))
            make_store(path, removed)
            with closing(sqlite3.connect(path)) as database:
                self.assertEqual(database.execute(
                    "SELECT COUNT(*) FROM policy_person_labels WHERE policy_version=2"
                ).fetchone()[0], 2)
                self.assertEqual(database.execute(
                    "SELECT COUNT(*) FROM policy_person_labels WHERE policy_version=3"
                ).fetchone()[0], 0)

    def test_durable_proposal_rejects_owner_or_collection_substitution(self):
        with tempfile.TemporaryDirectory() as directory:
            config = make_config()
            store = make_store(Path(directory) / "security.sqlite3", config)
            context = store.context_for_login(config.members[0].login, now=NOW)
            descriptor = config.descriptors.list()[0]
            resource = descriptor.target_resolver(context, {})
            resource = replace(resource, owner_principal_id=context.principal_id, collection_id="locked-project")
            proposal_id, _ = store.create_proposal(context, descriptor, resource, {}, expires_at=NOW + timedelta(minutes=1), now=NOW)
            evidence, _, _, _ = store.confirm_proposal(UUID(proposal_id), context, now=NOW)
            decision = PolicyEngine(config.policy).authorize(context, descriptor, resource, NOW)
            for changed in (replace(resource, collection_id="another-project"), replace(resource, owner_principal_id=uuid4())):
                with self.assertRaisesRegex(ProposalError, "binding_changed"):
                    store.claim_for_dispatch(evidence, context, descriptor, changed, {}, decision, now=NOW)


if __name__ == "__main__":
    unittest.main()
