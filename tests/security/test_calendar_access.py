"""Synthetic operator metadata; real PolicyEngine, no runtime/apply authority."""
from dataclasses import FrozenInstanceError, fields, replace
import unittest
from unittest.mock import patch
from uuid import UUID, uuid4

from home_mcp_server.security import calendar_access as ca
from home_mcp_server.security.contracts import SecretReference
from home_mcp_server.security.factory_config import MemberConfig, SecurityFactoryConfig
from home_mcp_server.security.models import Action, MembershipRole, ResourceRef, SharingScope
from home_mcp_server.security.policy import (DescriptorRegistry, OwnershipScope, PolicyEngine,
    PolicyRule, PolicySnapshot, RuleEffect)
from home_mcp_server.security.resource_resolution import reject_single_target_resolution
from home_mcp_server.security.source_bindings import AccountBinding, SourceBinding, SourceProvider
from .helpers import NOW, make_context, make_descriptor

HOUSE, PERSON, OTHER, SOURCE = (UUID(int=n) for n in (1, 10, 20, 100))
LEVELS = tuple(ca.CalendarAccessLevel)
CONTRACTS = (
    ('home_google_source_view', 'calendar.source.read', 'calendar.source'),
    ('home_google_read_freebusy', 'calendar.read.free_busy', 'calendar.event'),
    ('home_google_read_summary', 'calendar.read.summary', 'calendar.event'),
    ('home_google_read_details', 'calendar.read.details', 'calendar.event'),
)


def member(principal, role=MembershipRole.ADULT_MEMBER):
    return MemberConfig(principal, UUID(int=principal.int + 1000),
        'member' + str(principal.int) + '@example.invalid', 'Synthetic member', role, 1, True,
        'synthetic-subject-' + str(principal.int), 'member' + str(principal.int) + '@example.invalid')


def binding(sid=SOURCE, sharing=SharingScope.HOUSEHOLD):
    account = AccountBinding(UUID(int=90), HOUSE, 'calendar', SourceProvider.GOOGLE, 1,
        SecretReference('mounted-versioned', 'public-synthetic-reference', 1, owner_principal_id=PERSON),
        'public-synthetic-account', True)
    return SourceBinding(sid, account, 1, ResourceRef(HOUSE, 'calendar.source', str(sid), PERSON,
        sensitivity='calendar', collection_id=str(sid), sharing_scope=sharing),
        'calendar-' + str(sid.int) + '@example.invalid', 'google-calendar-read-v1', 1,
        '1' * 64, '2' * 64, True)


def fixture():
    task = make_descriptor(tool_name='existing_task', action=Action.VIEW,
        operation='todoist.task.list', resource_type='todoist.task')
    google = tuple(make_descriptor(tool_name=name, action=Action.VIEW, operation=op,
        resource_type=kind, audience='calendar', resolver=reject_single_target_resolution)
        for name, op, kind in CONTRACTS)
    registry = DescriptorRegistry((task, *google))
    unrelated = PolicyRule(uuid4(), RuleEffect.ALLOW, Action.VIEW, 'todoist.task.list',
        'todoist.task', principal_id=PERSON, collection_id='public-project')
    base = SecurityFactoryConfig(HOUSE, 'Synthetic household', PolicySnapshot.create(1, (unrelated,)),
        (member(PERSON), member(OTHER, MembershipRole.SUPER_ADMIN)), registry)
    return base, (binding(),), registry


def row(source, normal=ca.CalendarAccessLevel.TITLES, private=ca.CalendarAccessLevel.HIDDEN, person=PERSON):
    return ca.CalendarAccessRow(person, source.source_id, source.provider_source_key, normal, private)


def draft(base, sources, registry, rows=(), manifest=None):
    return ca.CalendarAccessDraft(base.household_id, base.policy.version, ca.calendar_base_digest(base),
        ca.calendar_descriptor_digest(registry), ca.calendar_member_digest(base),
        ca.calendar_catalog_digest(sources), rows, manifest.digest if manifest else None)


def compile_value(base, sources, registry, rows=(), manifest=None):
    return ca.compile_calendar_access(draft(base, sources, registry, rows, manifest),
        base=base, sources=sources, registry=registry, managed_manifest=manifest)


class CalendarAccessTests(unittest.TestCase):
    def setUp(self):
        self.base, self.sources, self.registry = fixture()
        self.socket = self.enterContext(patch('socket.socket.connect', side_effect=AssertionError('no network')))
        self.dns = self.enterContext(patch('socket.getaddrinfo', side_effect=AssertionError('no DNS')))

    def tearDown(self):
        self.socket.assert_not_called(); self.dns.assert_not_called()

    def allowed(self, result, source, private, person=PERSON):
        context = make_context(principal_id=person, household_id=HOUSE,
            role=MembershipRole.SUPER_ADMIN, policy_version=result.candidate_policy.version)
        resource = ResourceRef(HOUSE, 'calendar.event', 'synthetic-event', PERSON,
            sensitivity='calendar', collection_id=str(source.source_id),
            sharing_scope=SharingScope.PRIVATE if private else source.resource.sharing_scope)
        engine = PolicyEngine(result.candidate_policy)
        return tuple(engine.authorize(context, self.registry.require(name), resource, NOW).allowed
                     for name, _, _ in CONTRACTS[1:])

    def test_complete_four_by_four_matrix_and_request_caps_real_policy_engine(self):
        # Owner and super-admin role still cannot bypass a hidden private ceiling.
        for sharing in (SharingScope.HOUSEHOLD, SharingScope.PRIVATE):
            source = binding(sharing=sharing)
            for n, normal in enumerate(LEVELS):
                for p, private in enumerate(LEVELS):
                    with self.subTest(sharing=sharing, normal=normal, private=private):
                        if p > n or sharing is SharingScope.PRIVATE and p != n:
                            with self.assertRaises(ca.CalendarAccessError):
                                compile_value(self.base, (source,), self.registry, (row(source, normal, private),))
                            continue
                        result = compile_value(self.base, (source,), self.registry, (row(source, normal, private),))
                        for is_private, expected in ((False, n), (True, p)):
                            allowed = self.allowed(result, source, is_private)
                            self.assertEqual(allowed, tuple(i <= expected for i in (1, 2, 3)))
                            for cap in (1, 2, 3):
                                observed = max((i for i, yes in enumerate(allowed, 1) if yes and i <= cap), default=0)
                                self.assertEqual(observed, min(expected, cap))
                        self.assertEqual(self.allowed(result, source, False, OTHER), (False,) * 3)
                        self.assertEqual(self.allowed(result, source, True, OTHER), (False,) * 3)

    def test_missing_rows_all_hidden_and_other_source_denied(self):
        result = compile_value(self.base, self.sources, self.registry)
        self.assertEqual(result.candidate_policy.rules, self.base.policy.rules)
        self.assertTrue(all(r.normal_ceiling is ca.CalendarAccessLevel.HIDDEN for r in result.review))
        result = compile_value(self.base, self.sources, self.registry, (row(self.sources[0]),))
        self.assertEqual(self.allowed(result, binding(UUID(int=999)), False), (False,) * 3)
        context = make_context(principal_id=PERSON, household_id=HOUSE, policy_version=2)
        engine = PolicyEngine(result.candidate_policy)
        self.assertTrue(engine.authorize(context, self.registry.require(CONTRACTS[0][0]), self.sources[0].resource, NOW).allowed)
        self.assertFalse(engine.authorize(context, self.registry.require(CONTRACTS[0][0]), binding(UUID(int=999)).resource, NOW).allowed)

    def test_source_view_alone_never_implies_event_permission(self):
        result = compile_value(self.base, self.sources, self.registry, (row(self.sources[0]),))
        source_rule = next(r for r in result.candidate_policy.rules if r.operation == 'calendar.source.read')
        alone = replace(result, candidate_policy=PolicySnapshot.create(2, (source_rule,)))
        self.assertEqual(self.allowed(alone, self.sources[0], False), (False,) * 3)

    def test_actual_google_private_confidential_classification_blocks_titles_for_source_owner(self):
        # Stable existing domain modules only; not the new OAuth contracts.
        from home_mcp_server.integrations.calendar.google import normalize_event
        from home_mcp_server.integrations.calendar.projection import classify_event_resource
        from home_mcp_server.integrations.calendar.models import CalendarAccount, CalendarSource, Provider, CalendarError
        from datetime import timezone
        b = self.sources[0]
        account = CalendarAccount(b.account.account_id, HOUSE, Provider.GOOGLE, b.account.credential, 1)
        source = CalendarSource(SOURCE, account, b.provider_source_key, 'UTC', PERSON, SharingScope.HOUSEHOLD, 1)
        result = compile_value(self.base, self.sources, self.registry, (row(b, LEVELS[3], LEVELS[1]),))
        engine = PolicyEngine(result.candidate_policy)
        context = make_context(principal_id=PERSON, household_id=HOUSE, role=MembershipRole.SUPER_ADMIN, policy_version=2)
        event = {'id': 'public-event', 'etag': 'public-version', 'status': 'confirmed',
            'start': {'date': '2026-12-11'}, 'end': {'date': '2026-12-12'}, 'summary': 'Private title'}
        for visibility in ('default', 'public', 'private', 'confidential'):
            facts = normalize_event(source, dict(event, visibility=visibility), lambda _: timezone.utc)
            resource = classify_event_resource(source, facts)
            allowed = tuple(engine.authorize(context, self.registry.require(name), resource, NOW).allowed
                            for name, _, _ in CONTRACTS[1:])
            self.assertEqual(allowed, (True, False, False) if visibility in {'private', 'confidential'} else (True,) * 3)
        with self.assertRaises(CalendarError):
            normalize_event(source, dict(event, visibility='unrecognized'), lambda _: timezone.utc)

    def test_exact_principal_and_calendar_scopes_preserve_other_rules(self):
        source2 = binding(UUID(int=101))
        result = compile_value(self.base, (*self.sources, source2), self.registry,
            (row(self.sources[0], LEVELS[3], LEVELS[1]), row(source2, LEVELS[1], person=OTHER)))
        self.assertIs(result.candidate_policy.rules[0], self.base.policy.rules[0])
        for record in result.manifest.managed_rules:
            self.assertIsNone(record.rule.role); self.assertIsNotNone(record.rule.principal_id)
            self.assertIn(record.rule.collection_id, {str(SOURCE), str(source2.source_id)})
            self.assertNotIn(record.rule.ownership_scope, {OwnershipScope.SELF, OwnershipScope.ASSIGNED})
        self.assertEqual(self.allowed(result, source2, False), (False,) * 3)

    def test_removal_manifest_history_and_stable_rule_ids(self):
        first = compile_value(self.base, self.sources, self.registry, (row(self.sources[0]),))
        updated = replace(self.base, policy=first.candidate_policy, descriptors=DescriptorRegistry(first.descriptors))
        same = compile_value(updated, self.sources, updated.descriptors, (row(self.sources[0]),), first.manifest)
        self.assertEqual({r.rule.rule_id for r in first.manifest.managed_rules},
                         {r.rule.rule_id for r in same.manifest.managed_rules})
        removed = compile_value(updated, (), updated.descriptors, (), first.manifest)
        self.assertEqual(removed.candidate_policy.rules, self.base.policy.rules)
        self.assertEqual(first.candidate_policy.version, 2); self.assertEqual(removed.candidate_policy.version, 3)
        self.assertEqual(removed.manifest.managed_rules, ())

    def test_fresh_rotation_allowed_stale_catalog_and_identity_substitution_denied(self):
        first = compile_value(self.base, self.sources, self.registry, (row(self.sources[0]),))
        updated = replace(self.base, policy=first.candidate_policy, descriptors=DescriptorRegistry(first.descriptors))
        rotated = replace(self.sources[0], binding_version=2, account=replace(self.sources[0].account,
            account_version=2, credential=replace(self.sources[0].account.credential, version=2)))
        old = draft(updated, self.sources, updated.descriptors, (), first.manifest)
        with self.assertRaises(ca.CalendarAccessError):
            ca.compile_calendar_access(old, base=updated, sources=(rotated,), registry=updated.descriptors, managed_manifest=first.manifest)
        result = compile_value(updated, (rotated,), updated.descriptors, (row(rotated),), first.manifest)
        self.assertEqual(self.allowed(result, rotated, False), (True, True, False))
        substituted = replace(rotated, provider_source_key='another@example.invalid')
        with self.assertRaises(ca.CalendarAccessError):
            compile_value(updated, (substituted,), updated.descriptors, (row(substituted),), first.manifest)

    def test_forged_and_stale_manifest_fields_and_rule_hashes(self):
        first = compile_value(self.base, self.sources, self.registry, (row(self.sources[0]),))
        base = replace(self.base, policy=first.candidate_policy, descriptors=DescriptorRegistry(first.descriptors))
        for forged in (replace(first.manifest, digest='0' * 64), replace(first.manifest, policy_version=1),
                       replace(first.manifest, policy_digest='0' * 64), replace(first.manifest, descriptor_digest='0' * 64),
                       replace(first.manifest, catalog_pins=((SOURCE, '0' * 64),)),
                       replace(first.manifest, managed_rules=())):
            with self.subTest(forged=type(forged).__name__), self.assertRaises(ca.CalendarAccessError):
                compile_value(base, self.sources, base.descriptors, (), forged)
        with self.assertRaises(ca.CalendarAccessError):
            ca.CalendarManagedRule(first.manifest.managed_rules[0].rule, '0' * 64)
        with self.assertRaises(ca.CalendarAccessError):
            compile_value(base, self.sources, base.descriptors)
        # Even with self-consistent hashes, a manifest cannot claim a task rule.
        record = ca.CalendarManagedRule(self.base.policy.rules[0], ca.calendar_rule_digest(self.base.policy.rules[0]))
        forged = replace(first.manifest, managed_rules=(record,))
        forged = replace(forged, digest=ca._manifest_digest(forged.policy_version, forged.policy_digest,
            forged.descriptor_digest, forged.catalog_pins, forged.catalog_identity_pins, forged.managed_rules))
        with self.assertRaises(ca.CalendarAccessError):
            compile_value(base, self.sources, base.descriptors, (), forged)

    def test_identity_manifest_tamper_cannot_replace_reviewed_expected_digest(self):
        first = compile_value(self.base, self.sources, self.registry, (row(self.sources[0]),))
        base = replace(self.base, policy=first.candidate_policy, descriptors=DescriptorRegistry(first.descriptors))
        expected = draft(base, self.sources, base.descriptors, (), first.manifest)
        forged = replace(first.manifest, catalog_identity_pins=((SOURCE, '0' * 64),))
        forged = replace(forged, digest=ca._manifest_digest(forged.policy_version, forged.policy_digest,
            forged.descriptor_digest, forged.catalog_pins, forged.catalog_identity_pins, forged.managed_rules))
        with self.assertRaises(ca.CalendarAccessError):
            ca.compile_calendar_access(expected, base=base, sources=self.sources, registry=base.descriptors, managed_manifest=forged)
        # Even retaining version, changing baseline content invalidates prior ownership.
        changed = replace(base, policy=PolicySnapshot.create(2, base.policy.rules + (
            PolicyRule(uuid4(), RuleEffect.DENY, Action.VIEW, 'todoist.task.list', 'todoist.task', principal_id=OTHER),)))
        with self.assertRaises(ca.CalendarAccessError):
            compile_value(changed, self.sources, changed.descriptors, (), first.manifest)

    def test_rotation_account_identity_reuse_and_member_snapshot_change(self):
        first = compile_value(self.base, self.sources, self.registry, (row(self.sources[0]),))
        base = replace(self.base, policy=first.candidate_policy, descriptors=DescriptorRegistry(first.descriptors))
        for account in (replace(self.sources[0].account, account_id=UUID(int=999)),
                        replace(self.sources[0].account, provider_account_key='changed-public-account')):
            changed = replace(self.sources[0], account=account)
            with self.assertRaises(ca.CalendarAccessError):
                compile_value(base, (changed,), base.descriptors, (row(changed),), first.manifest)
        expected = draft(self.base, self.sources, self.registry)
        changed = replace(self.base, members=(replace(self.base.members[0], role=MembershipRole.CHILD_MEMBER), self.base.members[1]))
        with self.assertRaises(ca.CalendarAccessError):
            ca.compile_calendar_access(expected, base=changed, sources=self.sources, registry=self.registry)

    def test_closed_constructors_no_unknown_wire_or_secret_fields(self):
        with self.assertRaises(TypeError):
            ca.CalendarAccessRow(PERSON, SOURCE, 'calendar@example.invalid', LEVELS[1], token='not-accepted')
        with self.assertRaises(ca.CalendarAccessError):
            ca.compile_calendar_access({}, base=self.base, sources=self.sources, registry=self.registry)
        with self.assertRaises(ca.CalendarAccessError):
            replace(draft(self.base, self.sources, self.registry), rows=[])

    def test_registry_mutation_during_compile_aborts_instead_of_returning_new_descriptor(self):
        expected = draft(self.base, self.sources, self.registry, (row(self.sources[0]),))
        original = ca._owned_rule; changed = False
        def mutation(*args, **kwargs):
            nonlocal changed
            result = original(*args, **kwargs)
            if not changed:
                self.registry.register(make_descriptor(tool_name='unexpected_mutation'))
                changed = True
            return result
        with patch.object(ca, '_owned_rule', side_effect=mutation), self.assertRaises(ca.CalendarAccessError):
            ca.compile_calendar_access(expected, base=self.base, sources=self.sources, registry=self.registry)

    def test_noncanonical_unicode_cannot_collide_with_literal_policy_identifiers(self):
        literal = replace(self.base.policy.rules[0], resource_id='e\u0301')
        with self.assertRaises(ca.CalendarAccessError):
            ca.calendar_policy_digest(PolicySnapshot.create(1, (literal,)))
        with self.assertRaises(ca.CalendarAccessError):
            ca.calendar_member_digest(replace(self.base, members=(replace(self.base.members[0], display_name='e\u0301'),)))

    def test_nested_canonical_scope_version_and_catalog_alias_revalidated(self):
        # Defensive revalidation also rejects corrupted frozen objects, without I/O.
        broken = replace(self.sources[0], resource=replace(self.sources[0].resource))
        object.__setattr__(broken.resource, 'sharing_scope', 'household')
        with self.assertRaises(ca.CalendarAccessError):ca.calendar_catalog_digest((broken,))
        broken = replace(self.sources[0])
        object.__setattr__(broken, 'binding_version', True)
        with self.assertRaises(ca.CalendarAccessError):ca.calendar_catalog_digest((broken,))
        second = replace(binding(UUID(int=101)), provider_source_key=self.sources[0].provider_source_key)
        with self.assertRaises(ca.CalendarAccessError):ca.calendar_catalog_digest((*self.sources, second))
        cloud = replace(self.sources[0], account=replace(self.sources[0].account, provider_kind=SourceProvider.ICLOUD))
        with self.assertRaises(ca.CalendarAccessError):ca.calendar_catalog_digest((cloud,))

    def test_all_expected_digests_and_base_version_rechecked(self):
        value = draft(self.base, self.sources, self.registry)
        for field in ('expected_base_digest', 'expected_descriptor_digest', 'expected_member_digest', 'expected_catalog_digest'):
            with self.subTest(field=field), self.assertRaises(ca.CalendarAccessError):
                ca.compile_calendar_access(replace(value, **{field: '0' * 64}), base=self.base,
                    sources=self.sources, registry=self.registry)
        with self.assertRaises(ca.CalendarAccessError):
            ca.compile_calendar_access(replace(value, expected_policy_version=2), base=self.base, sources=self.sources, registry=self.registry)
        with self.assertRaises(ca.CalendarAccessError):
            ca.compile_calendar_access(replace(value, household_id=UUID(int=500)), base=self.base, sources=self.sources, registry=self.registry)

    def test_registry_clones_wrappers_contracts_and_extra_descriptors_denied(self):
        clone = DescriptorRegistry(replace(d) for d in self.registry.list())
        with self.assertRaises(ca.CalendarAccessError):
            compile_value(self.base, self.sources, clone)
        for change in (dict(action=Action.ADMINISTER), dict(operation='calendar.other'),
                       dict(resource_type='calendar.other'), dict(connector_audience='other'),
                       dict(requires_prepared_mutation=True), dict(target_resolver=lambda *args: None)):
            descriptors = tuple(replace(d, **change) if d.tool_name == CONTRACTS[0][0] else d for d in self.registry.list())
            registry = DescriptorRegistry(descriptors)
            with self.assertRaises(ca.CalendarAccessError):
                compile_value(replace(self.base, descriptors=registry), self.sources, registry)
        extra = make_descriptor(tool_name='unrelated_new_tool')
        with self.assertRaises(ca.CalendarAccessError):
            compile_value(self.base, self.sources, DescriptorRegistry((*self.registry.list(), extra)))
        partial = DescriptorRegistry(d for d in self.registry.list() if d.tool_name != CONTRACTS[3][0])
        with self.assertRaises(ca.CalendarAccessError):
            compile_value(replace(self.base, descriptors=partial), self.sources, partial)

    def test_complete_four_descriptor_addition_preserves_existing_object_identity(self):
        task = self.registry.require('existing_task')
        base = replace(self.base, descriptors=DescriptorRegistry((task,)))
        result = compile_value(base, self.sources, self.registry)
        self.assertIn(task, result.descriptors)
        self.assertEqual(len(result.descriptors), 5)

    def test_unknown_inactive_service_foreign_duplicate_alias_and_limits(self):
        good = row(self.sources[0])
        for bad in (replace(good, member_principal_id=UUID(int=999)), replace(good, source_id=UUID(int=999)),
                    replace(good, provider_calendar_id='unknown@example.invalid')):
            with self.assertRaises(ca.CalendarAccessError):compile_value(self.base, self.sources, self.registry, (bad,))
        for inactive in (replace(self.base.members[0], active=False), replace(self.base.members[0], role=MembershipRole.SERVICE_ACCOUNT)):
            base = replace(self.base, members=(inactive, self.base.members[1]))
            with self.assertRaises(ca.CalendarAccessError):compile_value(base, self.sources, self.registry, (good,))
        with self.assertRaises(ca.CalendarAccessError):
            compile_value(self.base, (replace(self.sources[0], active=False),), self.registry, (good,))
        foreign = replace(self.sources[0], account=replace(self.sources[0].account, household_id=UUID(int=700)),
            resource=replace(self.sources[0].resource, household_id=UUID(int=700)))
        with self.assertRaises(ca.CalendarAccessError):compile_value(self.base, (foreign,), self.registry)
        with self.assertRaises(ca.CalendarAccessError):draft(self.base, self.sources, self.registry, (good, good))
        with self.assertRaises(ca.CalendarAccessError):ca.calendar_catalog_digest((*self.sources, *self.sources))
        for alias in ('primary', 'default', '*'):
            with self.assertRaises(ca.CalendarAccessError):row(replace(self.sources[0], provider_source_key=alias))
        with self.assertRaises(ca.CalendarAccessError):ca.calendar_catalog_digest(self.sources * 65)
        with self.assertRaises(ca.CalendarAccessError):replace(draft(self.base, self.sources, self.registry), rows=(good,) * 4097)

    def test_unmanaged_calendar_role_global_any_allows_fail_without_deleting(self):
        for rule in (PolicyRule(uuid4(), RuleEffect.ALLOW, Action.VIEW, 'calendar.read.details', 'calendar.event',
                               role=MembershipRole.ADULT_MEMBER),
                     PolicyRule(uuid4(), RuleEffect.ALLOW, Action.VIEW, 'calendar.read.summary', 'calendar.event',
                               principal_id=OTHER, collection_id=str(SOURCE))):
            base = replace(self.base, policy=PolicySnapshot.create(1, (*self.base.policy.rules, rule)))
            with self.assertRaises(ca.CalendarAccessError):compile_value(base, self.sources, self.registry)
            self.assertIn(rule, base.policy.rules)

    def test_unmanaged_denies_are_preserved_and_remain_effective(self):
        deny = PolicyRule(uuid4(), RuleEffect.DENY, Action.VIEW, 'calendar.read.summary',
            'calendar.event', principal_id=PERSON, collection_id=str(SOURCE))
        base = replace(self.base, policy=PolicySnapshot.create(1, (*self.base.policy.rules, deny)))
        result = compile_value(base, self.sources, self.registry, (row(self.sources[0]),))
        self.assertIn(deny, result.candidate_policy.rules)
        self.assertEqual(self.allowed(result, self.sources[0], False), (True, False, False))

    def test_strict_types_versions_scopes_and_redacted_errors(self):
        good = row(self.sources[0])
        for value in ('details', True, 3, None):
            with self.assertRaises(ca.CalendarAccessError):replace(good, normal_ceiling=value)
        for value in (True, 0, -1, 1.0, '1', ca.MAX_VERSION + 1):
            with self.assertRaises(ca.CalendarAccessError):replace(draft(self.base, self.sources, self.registry), expected_policy_version=value)
        for value in ([], {}, None):
            with self.assertRaises(ca.CalendarAccessError):ca.calendar_catalog_digest(value)
        exhausted = replace(self.base, policy=PolicySnapshot.create(ca.MAX_VERSION, self.base.policy.rules))
        with self.assertRaises(ca.CalendarAccessError):compile_value(exhausted, self.sources, self.registry)
        with self.assertRaises(ca.CalendarAccessError) as got:
            compile_value(self.base, self.sources, self.registry, (replace(good, provider_calendar_id='PRIVATE_MARKER'),))
        self.assertNotIn('PRIVATE_MARKER', str(got.exception)); self.assertNotIn(str(PERSON), str(got.exception))

    def test_deep_immutable_draft_output_no_io_or_apply_secret_fields(self):
        value = draft(self.base, self.sources, self.registry, (row(self.sources[0]),))
        with patch('builtins.open', side_effect=AssertionError('no file I/O')), patch('os.getenv', side_effect=AssertionError('no environment')):
            result = ca.compile_calendar_access(value, base=self.base, sources=self.sources, registry=self.registry)
        with self.assertRaises(FrozenInstanceError):result.candidate_policy.version = 10
        with self.assertRaises(FrozenInstanceError):result.review[0].normal_ceiling = LEVELS[3]
        self.assertIsInstance(result.descriptors, tuple); self.assertIsInstance(result.manifest.managed_rules, tuple)
        self.assertEqual(result.candidate_digest, compile_value(self.base, self.sources, self.registry, value.rows).candidate_digest)
        for cls in (ca.CalendarAccessDraft, ca.CalendarAccessRow, ca.CalendarAccessCompilation, ca.CalendarRuleManifest):
            self.assertFalse({f.name for f in fields(cls)} & {'token', 'key', 'secret', 'credentials', 'apply', 'context'})
        self.assertNotIn('example.invalid', repr(result)); self.assertFalse(hasattr(ca, 'apply'))


if __name__ == '__main__':
    unittest.main()
