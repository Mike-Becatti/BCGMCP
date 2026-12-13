"""Synthetic parser inputs and real temporary durable actual-resource gates."""
from dataclasses import replace
from functools import wraps
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import uuid4

from home_mcp_server.security import (
    Action, DescriptorRegistry, OwnershipScope, PolicyEngine, PolicyRule,
    PolicySecurityKernel, PolicySnapshot, ResourceRef, RuleEffect,
)
from home_mcp_server.security.factories import SqliteProposalCoordinator, _validate_registry
from home_mcp_server.security.factory_config import _parse_descriptor, load_factory_config
from home_mcp_server.security.resource_resolution import reject_single_target_resolution
from .helpers import HOUSEHOLD_ID, NOW, make_context
from .test_durable_security import make_config, make_store


def specification(**changes):
    return {'descriptor_id': 'synthetic-calendar-read-details', 'descriptor_version': 1,
        'tool_name': 'synthetic_calendar_details', 'action': 'view',
        'operation': 'calendar.read.details', 'resource_type': 'calendar.event',
        'connector_audience': 'calendar', 'target_scope': 'server_resources',
        'requires_prepared_mutation': False} | changes


def parse(**changes):
    return _parse_descriptor(HOUSEHOLD_ID, specification(**changes))


class ServerResourcesResolutionTests(unittest.TestCase):
    def test_rejector_does_not_inspect_context_or_arguments(self):
        class Uninspectable:
            def __getattribute__(self, name): raise AssertionError('input inspected')
            def __repr__(self): raise AssertionError('input represented')
            def __iter__(self): raise AssertionError('input iterated')
        for context, arguments in ((None, None), (Uninspectable(), Uninspectable()), ({}, {})):
            with self.assertRaisesRegex(PermissionError, '^tool.actual_resources_required$'):
                reject_single_target_resolution(context, arguments)

    def test_server_parser_uses_canonical_helper_without_creating_target(self):
        with patch('home_mcp_server.security.factory_config.ResourceRef', side_effect=AssertionError('no dummy resource')):
            descriptor = parse()
        self.assertIs(descriptor.target_resolver, reject_single_target_resolution)
        self.assertIs(descriptor.action, Action.VIEW)
        self.assertIs(descriptor.requires_prepared_mutation, False)
        self.assertEqual(descriptor.operation, 'calendar.read.details')
        self.assertIs(parse().target_resolver, descriptor.target_resolver)

    def test_every_target_field_presence_rejects_even_null_or_empty(self):
        for key in ('resource_id', 'collection_id', 'sharing_scope', 'sensitivity'):
            for value in (None, '', False, 0, 'synthetic'):
                with self.subTest(field=key, value=value), self.assertRaises(ValueError):
                    parse(**{key: value})

    def test_only_view_and_exact_nonprepared_are_accepted(self):
        for action in Action:
            if action is not Action.VIEW:
                with self.subTest(action=action), self.assertRaises(ValueError): parse(action=action.value)
        for prepared in (True, None, 0, 1, 'false', {}):
            with self.subTest(prepared=prepared), self.assertRaises(ValueError):
                parse(requires_prepared_mutation=prepared)
        raw = specification(); del raw['requires_prepared_mutation']
        self.assertIs(_parse_descriptor(HOUSEHOLD_ID, raw).requires_prepared_mutation, False)

    def test_missing_or_invalid_tool_contract_rejects(self):
        for field in ('descriptor_id', 'tool_name', 'action', 'operation', 'resource_type', 'connector_audience'):
            for value in (None, '', False):
                with self.subTest(field=field, value=value), self.assertRaises(ValueError): parse(**{field:value})
            raw = specification(); del raw[field]
            with self.assertRaises(ValueError): _parse_descriptor(HOUSEHOLD_ID, raw)
        for scope in (None, True, 'server-resources', 'server_resources ', [], {}):
            with self.subTest(scope=scope), self.assertRaises(ValueError):
                parse(target_scope=scope, resource_id='synthetic-actual')

    def test_registry_identity_matches_in_both_directions(self):
        descriptor = parse()
        _validate_registry(DescriptorRegistry((descriptor,)), DescriptorRegistry((replace(descriptor),)))
        @wraps(reject_single_target_resolution)
        def wrapper(context, arguments): return reject_single_target_resolution(context, arguments)
        alternatives = (wrapper, lambda context, arguments: None,
                        _parse_descriptor(HOUSEHOLD_ID, specification(target_scope='static', resource_id='real-item')).target_resolver)
        for resolver in alternatives:
            changed = replace(descriptor, target_resolver=resolver)
            for configured, runtime in ((descriptor, changed), (changed, descriptor)):
                with self.subTest(resolver=resolver.__name__), self.assertRaisesRegex(ValueError, 'resolution mismatch'):
                    _validate_registry(DescriptorRegistry((configured,)), DescriptorRegistry((runtime,)))

    def test_manually_constructed_nonview_or_prepared_marker_denies(self):
        for descriptor in (replace(parse(), action=Action.CONTROL), replace(parse(), requires_prepared_mutation=True)):
            with self.assertRaisesRegex(ValueError, 'resolution mismatch'):
                _validate_registry(DescriptorRegistry((descriptor,)), DescriptorRegistry((descriptor,)))

    def test_legacy_static_and_default_targets_keep_existing_behavior(self):
        context = make_context()
        for scope in ('static', None):
            raw = specification(resource_id='locked-actual', collection_id='locked-source', sensitivity='household')
            if scope is None: del raw['target_scope']
            else: raw['target_scope'] = scope
            descriptor = _parse_descriptor(HOUSEHOLD_ID, raw)
            resource = descriptor.target_resolver(context, {'resource_id': 'forged', 'owner_principal_id': str(uuid4())})
            self.assertEqual(resource.resource_id, 'locked-actual')
            self.assertEqual(resource.collection_id, 'locked-source')
            self.assertIsNone(resource.owner_principal_id)
            self.assertIsNot(descriptor.target_resolver, reject_single_target_resolution)
            _validate_registry(DescriptorRegistry((descriptor,)), DescriptorRegistry((replace(descriptor),)))

    def test_self_collection_stays_self_and_rejects_invalid_shapes(self):
        raw = specification(target_scope='self_collection', resource_id='collection:locked-source', collection_id='locked-source')
        context = make_context()
        descriptor = _parse_descriptor(HOUSEHOLD_ID, raw)
        resource = descriptor.target_resolver(context, {'owner_principal_id': str(uuid4())})
        self.assertEqual(resource.owner_principal_id, context.principal_id)
        self.assertEqual(resource.resource_id, 'collection:locked-source')
        for changes in ({'action':'update'}, {'collection_id':None}, {'resource_id':'wrong'}):
            with self.assertRaises(ValueError): _parse_descriptor(HOUSEHOLD_ID, raw | changes)

    def test_public_policy_loader_accepts_no_target_and_adds_no_grant(self):
        base = make_config(); member = base.members[0]
        policy = {'household': {'id':str(base.household_id), 'name':'Example', 'policy_version':1},
            'members':[{'principal_id':str(member.principal_id), 'membership_id':str(member.membership_id),
                'login':member.login, 'display_name':member.display_name, 'role':member.role.value,
                'tailscale_subject':member.tailscale_subject, 'tailscale_login':member.tailscale_login}],
            'descriptors':[specification()], 'rules':[]}
        with TemporaryDirectory() as directory:
            path = Path(directory)/'synthetic-policy.json'; path.write_text(json.dumps(policy), encoding='utf-8')
            config = load_factory_config(path)
        self.assertIs(config.descriptors.list()[0].target_resolver, reject_single_target_resolution)
        self.assertEqual(config.policy.rules, ())

    def test_actual_resource_gates_still_use_real_policy_and_durable_context(self):
        base = make_config(); member = base.members[0]; descriptor = parse()
        rule = PolicyRule(uuid4(), RuleEffect.ALLOW, Action.VIEW, descriptor.operation, descriptor.resource_type,
            principal_id=member.principal_id, collection_id='locked-source', ownership_scope=OwnershipScope.SELF)
        config = replace(base, descriptors=DescriptorRegistry((descriptor,)), policy=PolicySnapshot.create(1, (rule,)))
        with TemporaryDirectory() as directory:
            store = make_store(Path(directory)/'synthetic.sqlite3', config)
            with store._connect() as database:
                self.assertIsNone(database.execute('SELECT static_resource_id FROM tool_descriptors WHERE tool_name=?',
                    (descriptor.tool_name,)).fetchone()[0])
            context = store.context_for_login(member.login, now=NOW)
            coordinator = SqliteProposalCoordinator(store)
            own = ResourceRef(base.household_id, 'calendar.event', 'actual-event',
                owner_principal_id=member.principal_id, collection_id='locked-source')
            foreign = replace(own, resource_id='other-actual-event', owner_principal_id=uuid4())
            call = coordinator.authorize_resource(context, descriptor.tool_name, own, now=NOW)
            self.assertIs(call.descriptor, descriptor); self.assertIs(call.resource, own)
            results = coordinator.authorize_resources(context, descriptor.tool_name, (own, foreign), now=NOW)
            self.assertTrue(results[0].decision.allowed); self.assertFalse(results[1].decision.allowed)
            self.assertIsNone(results[1].authorized_call)
            self.assertEqual(coordinator.authorize_resources(context, descriptor.tool_name, (), now=NOW), ())
            kernel = PolicySecurityKernel(config.descriptors, PolicyEngine(config.policy))
            denied = kernel.authorize_tool(context, descriptor.tool_name, {'resource_id':'actual-event'}, NOW)
            self.assertFalse(denied.decision.allowed); self.assertIsNone(denied.authorized_call)
            with store._connect() as database:
                database.execute('UPDATE sessions SET revoked_at=? WHERE id=?', (NOW.isoformat(), str(context.session_id)))
            with self.assertRaises(PermissionError):
                coordinator.authorize_resources(context, descriptor.tool_name, (own,), now=NOW)

    def test_existing_database_policy_upgrade_and_reseed_preserve_real_targets(self):
        base = make_config(); descriptor = parse()
        rules = base.policy.rules + (PolicyRule(uuid4(), RuleEffect.ALLOW, Action.VIEW,
            descriptor.operation, descriptor.resource_type, principal_id=base.members[0].principal_id,
            collection_id='locked-source', ownership_scope=OwnershipScope.SELF),)
        updated = replace(base, descriptors=DescriptorRegistry((*base.descriptors.list(), descriptor)),
                          policy=PolicySnapshot.create(2, rules))
        with TemporaryDirectory() as directory:
            path = Path(directory)/'synthetic.sqlite3'
            original = make_store(path, base)
            context = original.context_for_login(base.members[0].login, now=NOW)
            store = make_store(path, updated)
            make_store(path, updated)
            with store._connect() as database:
                rows = database.execute('SELECT tool_name,static_resource_id,active FROM tool_descriptors').fetchall()
                values = {row['tool_name']:(row['static_resource_id'],row['active']) for row in rows}
                self.assertEqual(values[descriptor.tool_name], (None, 1))
                self.assertEqual(values[base.descriptors.list()[0].tool_name], ('daily-routines', 1))
                self.assertEqual(database.execute('PRAGMA user_version').fetchone()[0], 8)
                self.assertEqual(database.execute('PRAGMA foreign_key_check').fetchall(), [])
            with self.assertRaises(PermissionError): store.validate_context(context, now=NOW)

    def test_invalid_canonical_helper_rolls_back_policy_and_metadata_upgrade(self):
        for descriptor in (replace(parse(), action=Action.UPDATE), replace(parse(), requires_prepared_mutation=True)):
            base = make_config()
            invalid = replace(base, descriptors=DescriptorRegistry((*base.descriptors.list(), descriptor)),
                              policy=PolicySnapshot.create(2, base.policy.rules))
            with TemporaryDirectory() as directory:
                path = Path(directory)/'synthetic.sqlite3'
                original = make_store(path, base)
                context = original.context_for_login(base.members[0].login, now=NOW)
                with self.assertRaisesRegex(ValueError, 'Server resource descriptors'):
                    make_store(path, invalid)
                with original._connect() as database:
                    self.assertEqual(database.execute('SELECT policy_version FROM households').fetchone()[0], 1)
                    rows = database.execute('SELECT tool_name,static_resource_id,active FROM tool_descriptors').fetchall()
                    self.assertEqual([(row['tool_name'],row['static_resource_id'],row['active']) for row in rows],
                        [(base.descriptors.list()[0].tool_name,'daily-routines',1)])
                    self.assertEqual(database.execute('SELECT count(*) FROM role_permissions WHERE policy_version=2').fetchone()[0], 0)
                    self.assertEqual(database.execute('SELECT count(*) FROM permission_overrides WHERE policy_version=2').fetchone()[0], 0)
                original.validate_context(context, now=NOW)

    def test_family_ynab_exclusion_is_unchanged(self):
        descriptor = replace(parse(), tool_name='ynab_forged_read', connector_audience='ynab')
        with self.assertRaisesRegex(ValueError, 'cannot contain YNAB'):
            _validate_registry(DescriptorRegistry((descriptor,)), DescriptorRegistry((descriptor,)))


if __name__ == '__main__':
    unittest.main()
