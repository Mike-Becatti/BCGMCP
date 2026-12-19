"""Pure operator-draft compilation. No authentication, publication or I/O."""
from __future__ import annotations

from dataclasses import dataclass, fields, replace
from collections.abc import Mapping
from datetime import datetime, timedelta
from enum import Enum
import re
import unicodedata
from uuid import UUID, uuid5

from .factory_config import MemberConfig, SecurityFactoryConfig
from .models import Action, MembershipRole, SharingScope, ToolSecurityDescriptor
from .policy import DescriptorRegistry, OwnershipScope, PolicyRule, PolicySnapshot, RuleEffect
from .proposals import canonical_task_digest
from .resource_resolution import reject_single_target_resolution
from .source_bindings import SourceBinding, SourceProvider, source_binding_fingerprint

MAX_VERSION = (1 << 63) - 1
MAX_SOURCES = 64
MAX_ROWS = 4096
MAX_RULES = 32768
_NAMESPACE = UUID('4cae8bc1-75f3-5aa2-9f28-50b258d79ab5')
_CONTRACTS = (
    ('home_google_source_view', 'calendar.source.read', 'calendar.source'),
    ('home_google_read_freebusy', 'calendar.read.free_busy', 'calendar.event'),
    ('home_google_read_summary', 'calendar.read.summary', 'calendar.event'),
    ('home_google_read_details', 'calendar.read.details', 'calendar.event'),
)


class CalendarAccessError(ValueError):
    """Stable, non-identifying failure codes only."""


class CalendarAccessLevel(str, Enum):
    HIDDEN = 'hidden'
    BUSY = 'busy'
    TITLES = 'titles'
    DETAILS = 'details'


def _fail(code='invalid_input'):
    raise CalendarAccessError('calendar_access.' + code)


def _uuid(value):
    if type(value) is not UUID or not value.int:
        _fail()


def _version(value):
    if type(value) is not int or not 1 <= value <= MAX_VERSION:
        _fail()


def _hex(value):
    if type(value) is not str or re.fullmatch('[0-9a-f]{64}', value) is None:
        _fail()


def _digest(purpose, value):
    # The shared normalizer canonicalizes NFC. Reject ambiguous input instead of
    # letting two distinct literal policy/resource strings acquire one digest.
    pending = [(value, 0)]; count = 0
    while pending:
        item, depth = pending.pop(); count += 1
        if depth > 64 or count > 1_000_000:
            _fail('metadata_limit')
        if isinstance(item, str):
            if len(item) > 65536 or unicodedata.normalize('NFC', item) != item:
                _fail('noncanonical_metadata')
        elif isinstance(item, Mapping):
            if any(type(k) is not str for k in item):
                _fail('invalid_metadata')
            pending.extend((part, depth + 1) for pair in item.items() for part in pair)
        elif isinstance(item, (tuple, list)):
            pending.extend((part, depth + 1) for part in item)
    try:
        return canonical_task_digest({'purpose': 'calendar-access-' + purpose + '-v1', 'value': value})
    except (ValueError, TypeError, OverflowError):
        pass
    _fail('invalid_metadata')


def _rule_json(rule):
    if type(rule) is not PolicyRule:
        _fail()
    _uuid(rule.rule_id)
    if (type(rule.effect) is not RuleEffect or type(rule.action) is not Action
            or type(rule.ownership_scope) is not OwnershipScope
            or (rule.principal_id is None) == (rule.role is None)
            or rule.role is not None and type(rule.role) is not MembershipRole):
        _fail()
    if rule.principal_id is not None:
        _uuid(rule.principal_id)
    for value in (rule.operation, rule.resource_type):
        if type(value) is not str or not value or len(value) > 256:
            _fail()
    for value in (rule.resource_id, rule.collection_id):
        if value is not None and (type(value) is not str or not value.strip() or len(value) > 4096):
            _fail()
    if rule.expires_at is not None and (type(rule.expires_at) is not datetime or rule.expires_at.utcoffset() is None):
        _fail()
    return {f.name: (str(value) if type(value) is UUID else value.value if isinstance(value, Enum)
                     else value.isoformat() if f.name == 'expires_at' and value is not None else value)
            for f in fields(rule) for value in (getattr(rule, f.name),)}


def calendar_rule_digest(rule: PolicyRule) -> str:
    return _digest('rule', _rule_json(rule))


def calendar_policy_digest(policy: PolicySnapshot) -> str:
    if type(policy) is not PolicySnapshot or type(policy.rules) is not tuple or len(policy.rules) > MAX_RULES:
        _fail()
    _version(policy.version)
    return _digest('policy', {'version': policy.version,
        'rules': [_rule_json(r) for r in sorted(policy.rules, key=lambda r: str(r.rule_id))]})


def calendar_descriptor_digest(registry: DescriptorRegistry) -> str:
    if type(registry) is not DescriptorRegistry or len(registry.list()) > 256:
        _fail()
    rows = []
    for d in registry.list():
        if (type(d) is not ToolSecurityDescriptor or type(d.action) is not Action
                or d.required_auth_freshness is not None and type(d.required_auth_freshness) is not timedelta):
            _fail()
        _version(d.descriptor_version)
        rows.append({name: getattr(d, name) for name in (
            'descriptor_id', 'descriptor_version', 'tool_name', 'operation', 'resource_type',
            'connector_audience', 'risk_class', 'annotations', 'requires_prepared_mutation')} | {
            'action': d.action.value,
            'freshness_seconds': d.required_auth_freshness.total_seconds() if d.required_auth_freshness else None,
            'resolver_contract': 'server_resources' if d.target_resolver is reject_single_target_resolution
                                 else 'existing-runtime-resolver'})
    return _digest('descriptors', rows)


def calendar_member_digest(base: SecurityFactoryConfig) -> str:
    if type(base) is not SecurityFactoryConfig or type(base.members) is not tuple or not 1 <= len(base.members) <= MAX_ROWS:
        _fail()
    ids, memberships = set(), set()
    rows = []
    for m in base.members:
        if type(m) is not MemberConfig or type(m.role) is not MembershipRole or type(m.active) is not bool:
            _fail()
        _uuid(m.principal_id); _uuid(m.membership_id); _version(m.session_version)
        if m.principal_id in ids or m.membership_id in memberships:
            _fail()
        ids.add(m.principal_id); memberships.add(m.membership_id)
        if any(type(getattr(m, k)) is not str for k in ('login', 'display_name', 'tailscale_subject', 'tailscale_login')):
            _fail()
        if any(len(getattr(m, k)) > 4096 for k in ('login', 'display_name', 'tailscale_subject', 'tailscale_login')):
            _fail()
        rows.append({f.name: (str(v) if type(v) is UUID else v.value if isinstance(v, Enum) else v)
                     for f in fields(m) for v in (getattr(m, f.name),)})
    return _digest('members', sorted(rows, key=lambda r: r['principal_id']))


def calendar_base_digest(base: SecurityFactoryConfig) -> str:
    if type(base) is not SecurityFactoryConfig:
        _fail()
    _uuid(base.household_id)
    if type(base.household_name) is not str or not 1 <= len(base.household_name) <= 256:
        _fail()
    labels = [{'label': label, 'owner': str(owner) if owner else None}
              for label in sorted(base.person_labels.known_labels)
              for owner in (base.person_labels.owner_for_person_labels((label,)),)]
    return _digest('base', {'household': str(base.household_id), 'name': base.household_name,
        'policy': calendar_policy_digest(base.policy), 'members': calendar_member_digest(base),
        'descriptors': calendar_descriptor_digest(base.descriptors), 'labels': labels,
        'directories': base.connector_directories.to_json()})


def _catalog_pins(sources):
    if type(sources) is not tuple or len(sources) > MAX_SOURCES:
        _fail()
    pins, identities = [], set()
    for source in sources:
        if type(source) is not SourceBinding:
            _fail()
        # Revalidate nested frozen canonical objects; no provider or resolver call.
        invalid = False
        try:
            replace(source.account); replace(source.resource); replace(source)
        except (ValueError, TypeError):
            invalid = True
        if invalid:
            _fail('invalid_source')
        if (source.account.provider_kind is not SourceProvider.GOOGLE
                or source.account.connector_audience != 'calendar'
                or source.provider_source_key.casefold() in {'primary', 'default', '*'}):
            _fail()
        key = (source.account.account_id, source.provider_source_key)
        if source.source_id in {p[0] for p in pins} or key in identities:
            _fail()
        identities.add(key); pins.append((source.source_id, source_binding_fingerprint(source)))
    return tuple(sorted(pins, key=lambda p: str(p[0])))


def _pins_digest(pins):
    if type(pins) is not tuple or len(pins) > MAX_SOURCES:
        _fail()
    previous = ''
    for pair in pins:
        if type(pair) is not tuple or len(pair) != 2:
            _fail()
        _uuid(pair[0]); _hex(pair[1])
        if str(pair[0]) <= previous:
            _fail()
        previous = str(pair[0])
    return _digest('catalog', [[str(a), b] for a, b in pins])


def calendar_catalog_digest(sources: tuple[SourceBinding, ...]) -> str:
    return _pins_digest(_catalog_pins(sources))


def _identity_pins(sources):
    return tuple(sorted(((s.source_id, _digest('source-identity', {
        'household': str(s.account.household_id), 'account': str(s.account.account_id),
        'provider': s.account.provider_kind.value, 'provider_account': s.account.provider_account_key,
        'calendar': s.provider_source_key})) for s in sources), key=lambda p: str(p[0])))


@dataclass(frozen=True, slots=True, repr=False)
class CalendarAccessRow:
    member_principal_id: UUID
    source_id: UUID
    provider_calendar_id: str
    normal_ceiling: CalendarAccessLevel
    private_ceiling: CalendarAccessLevel = CalendarAccessLevel.HIDDEN

    def __post_init__(self):
        _uuid(self.member_principal_id); _uuid(self.source_id)
        if (type(self.provider_calendar_id) is not str or not 1 <= len(self.provider_calendar_id) <= 4096
                or type(self.normal_ceiling) is not CalendarAccessLevel
                or type(self.private_ceiling) is not CalendarAccessLevel
                or self.provider_calendar_id.casefold() in {'primary', 'default', '*'}):
            _fail()
        if list(CalendarAccessLevel).index(self.private_ceiling) > list(CalendarAccessLevel).index(self.normal_ceiling):
            _fail('private_ceiling_exceeds_normal')


@dataclass(frozen=True, slots=True, repr=False)
class CalendarAccessDraft:
    household_id: UUID
    expected_policy_version: int
    expected_base_digest: str
    expected_descriptor_digest: str
    expected_member_digest: str
    expected_catalog_digest: str
    rows: tuple[CalendarAccessRow, ...] = ()
    expected_managed_manifest_digest: str | None = None

    def __post_init__(self):
        _uuid(self.household_id); _version(self.expected_policy_version)
        for value in (self.expected_base_digest, self.expected_descriptor_digest,
                      self.expected_member_digest, self.expected_catalog_digest):
            _hex(value)
        if self.expected_managed_manifest_digest is not None:
            _hex(self.expected_managed_manifest_digest)
        if type(self.rows) is not tuple or len(self.rows) > MAX_ROWS or any(type(r) is not CalendarAccessRow for r in self.rows):
            _fail()
        if len({(r.member_principal_id, r.source_id) for r in self.rows}) != len(self.rows):
            _fail('duplicate_row')


@dataclass(frozen=True, slots=True, repr=False)
class CalendarManagedRule:
    rule: PolicyRule
    sha256: str

    def __post_init__(self):
        _hex(self.sha256)
        if self.sha256 != calendar_rule_digest(self.rule):
            _fail('managed_rule_hash')


@dataclass(frozen=True, slots=True, repr=False)
class CalendarRuleManifest:
    policy_version: int
    policy_digest: str
    descriptor_digest: str
    catalog_pins: tuple[tuple[UUID, str], ...]
    catalog_identity_pins: tuple[tuple[UUID, str], ...]
    managed_rules: tuple[CalendarManagedRule, ...]
    digest: str


def _manifest_digest(version, policy, descriptors, pins, identities, records):
    _version(version); _hex(policy); _hex(descriptors); _pins_digest(pins); _pins_digest(identities)
    if tuple(p[0] for p in pins) != tuple(p[0] for p in identities):
        _fail('managed_catalog')
    if type(records) is not tuple or len(records) > MAX_RULES or any(type(r) is not CalendarManagedRule for r in records):
        _fail()
    return _digest('manifest', {'policy_version': version, 'policy': policy, 'descriptors': descriptors,
        'catalog': _pins_digest(pins), 'identities': _pins_digest(identities),
        'rules': [[str(r.rule.rule_id), r.sha256] for r in records]})


@dataclass(frozen=True, slots=True, repr=False)
class CalendarAccessCompilation:
    candidate_policy: PolicySnapshot
    descriptors: tuple[ToolSecurityDescriptor, ...]
    review: tuple[CalendarAccessRow, ...]
    manifest: CalendarRuleManifest
    base_digest: str
    candidate_digest: str


def _owned_rule(principal, source, operation, scope):
    index = next((n for n, (_, op, _) in enumerate(_CONTRACTS) if op == operation), None)
    if index is None or scope not in {OwnershipScope.ANY, OwnershipScope.SHARED}:
        _fail('managed_rule_shape')
    _uuid(principal); _uuid(source)
    if index == 0 and scope is not OwnershipScope.ANY:
        _fail('managed_rule_shape')
    identity = '|'.join((str(principal), str(source), operation, scope.value))
    return PolicyRule(uuid5(_NAMESPACE, identity), RuleEffect.ALLOW, Action.VIEW, operation,
        _CONTRACTS[index][2], principal_id=principal, resource_id=str(source) if index == 0 else None,
        collection_id=str(source), ownership_scope=scope)


def _managed_ids(manifest, draft, base):
    if manifest is None:
        if draft.expected_managed_manifest_digest is not None:
            _fail('managed_manifest_missing')
        return set()
    if type(manifest) is not CalendarRuleManifest or draft.expected_managed_manifest_digest != manifest.digest:
        _fail('managed_manifest_invalid')
    computed = _manifest_digest(manifest.policy_version, manifest.policy_digest,
        manifest.descriptor_digest, manifest.catalog_pins, manifest.catalog_identity_pins, manifest.managed_rules)
    if (computed != manifest.digest or manifest.policy_version != base.policy.version
            or manifest.policy_digest != calendar_policy_digest(base.policy)
            or manifest.descriptor_digest != calendar_descriptor_digest(base.descriptors)):
        _fail('managed_manifest_stale')
    base_rules = {r.rule_id: r for r in base.policy.rules}; ids = set()
    sources = {sid for sid, _ in manifest.catalog_pins}
    for record in manifest.managed_rules:
        if record.sha256 != calendar_rule_digest(record.rule):
            _fail('managed_rule_hash')
        rule = record.rule
        if rule.principal_id is None or type(rule.collection_id) is not str:
            _fail('managed_rule_shape')
        try:
            source = UUID(rule.collection_id)
        except ValueError:
            _fail('managed_rule_shape')
        expected = _owned_rule(rule.principal_id, source, rule.operation, rule.ownership_scope)
        if (rule != expected or source not in sources or base_rules.get(rule.rule_id) != rule
                or rule.rule_id in ids):
            _fail('managed_rule_invalid')
        ids.add(rule.rule_id)
    return ids


def compile_calendar_access(draft: CalendarAccessDraft, *, base: SecurityFactoryConfig,
                            sources: tuple[SourceBinding, ...], registry: DescriptorRegistry,
                            managed_manifest: CalendarRuleManifest | None = None) -> CalendarAccessCompilation:
    """Compile trusted operator metadata; never authenticate, activate or apply."""
    if type(draft) is not CalendarAccessDraft or type(base) is not SecurityFactoryConfig:
        _fail()
    replace(draft)
    if type(registry) is not DescriptorRegistry:
        _fail()
    descriptors = registry.list()
    base_digest = calendar_base_digest(base)
    pins = _catalog_pins(sources)
    if (draft.household_id != base.household_id or draft.expected_policy_version != base.policy.version
            or draft.expected_base_digest != base_digest or draft.expected_member_digest != calendar_member_digest(base)
            or draft.expected_catalog_digest != _pins_digest(pins)
            or draft.expected_descriptor_digest != calendar_descriptor_digest(registry)):
        _fail('stale_inputs')
    if base.policy.version >= MAX_VERSION:
        _fail('version_exhausted')
    for old in base.descriptors.list():
        if registry.get(old.tool_name) is not old:
            _fail('descriptor_identity')
    contract_names = {name for name, _, _ in _CONTRACTS}
    if {d.tool_name for d in registry.list()} - {d.tool_name for d in base.descriptors.list()} - contract_names:
        _fail('descriptor_extra')
    for name, operation, kind in _CONTRACTS:
        d = registry.get(name)
        if (type(d) is not ToolSecurityDescriptor or d.action is not Action.VIEW
                or d.operation != operation or d.resource_type != kind or d.connector_audience != 'calendar'
                or d.requires_prepared_mutation is not False or d.target_resolver is not reject_single_target_resolution):
            _fail('descriptor_contract')
    if any(s.account.household_id != base.household_id for s in sources):
        _fail('foreign_source')
    remove = _managed_ids(managed_manifest, draft, base)
    unmanaged = tuple(r for r in base.policy.rules if r.rule_id not in remove)
    if any(r.effect is RuleEffect.ALLOW and (r.resource_type.startswith('calendar.')
            or r.operation.startswith('calendar.')) for r in unmanaged):
        _fail('unmanaged_calendar_allow')
    members = {m.principal_id: m for m in base.members}; by_source = {s.source_id: s for s in sources}
    if managed_manifest is not None:
        old_identities = dict(managed_manifest.catalog_identity_pins)
        if any(sid in old_identities and old_identities[sid] != fp for sid, fp in _identity_pins(sources)):
            _fail('source_identity_reused')
    active = tuple(m for m in base.members if m.active and m.role is not MembershipRole.SERVICE_ACCOUNT)
    if len(active) * len(sources) > MAX_ROWS:
        _fail('review_limit')
    rows = {(r.member_principal_id, r.source_id): r for r in draft.rows}
    generated = {}
    for row in draft.rows:
        replace(row)
        member, source = members.get(row.member_principal_id), by_source.get(row.source_id)
        if (member is None or not member.active or member.role is MembershipRole.SERVICE_ACCOUNT
                or source is None or row.provider_calendar_id != source.provider_source_key):
            _fail('unknown_selection')
        n, p = list(CalendarAccessLevel).index(row.normal_ceiling), list(CalendarAccessLevel).index(row.private_ceiling)
        if source.resource.sharing_scope is SharingScope.PRIVATE and n != p:
            _fail('unsupported_privacy_separation')
        if n and (source.active is not True or source.account.active is not True):
            _fail('inactive_source')
        if n:
            rule = _owned_rule(member.principal_id, source.source_id, _CONTRACTS[0][1], OwnershipScope.ANY)
            generated[rule.rule_id] = rule
        for level in range(1, n + 1) if source.resource.sharing_scope is SharingScope.HOUSEHOLD else ():
            rule = _owned_rule(member.principal_id, source.source_id, _CONTRACTS[level][1], OwnershipScope.SHARED)
            generated[rule.rule_id] = rule
        for level in range(1, p + 1):
            rule = _owned_rule(member.principal_id, source.source_id, _CONTRACTS[level][1], OwnershipScope.ANY)
            generated[rule.rule_id] = rule
    if len(unmanaged) + len(generated) > MAX_RULES:
        _fail('rule_limit')
    if set(generated) & {r.rule_id for r in unmanaged}:
        _fail('rule_id_conflict')
    policy = PolicySnapshot.create(base.policy.version + 1, (*unmanaged, *sorted(generated.values(), key=lambda r: str(r.rule_id))))
    # Explicit Hidden review for missing rows; service/inactive members never receive grants.
    review = tuple(rows.get((m.principal_id, s.source_id), CalendarAccessRow(m.principal_id,
        s.source_id, s.provider_source_key, CalendarAccessLevel.HIDDEN))
        for m in sorted(base.members, key=lambda m: str(m.principal_id)) if m.active and m.role is not MembershipRole.SERVICE_ACCOUNT
        for s in sorted(sources, key=lambda s: str(s.source_id)))
    if len(review) > MAX_ROWS:
        _fail('review_limit')
    records = tuple(CalendarManagedRule(rule, calendar_rule_digest(rule))
                    for rule in sorted(generated.values(), key=lambda r: str(r.rule_id)))
    pd, dd = calendar_policy_digest(policy), calendar_descriptor_digest(registry)
    identities = _identity_pins(sources)
    manifest = CalendarRuleManifest(policy.version, pd, dd, pins, identities, records,
        _manifest_digest(policy.version, pd, dd, pins, identities, records))
    if (calendar_base_digest(base) != base_digest or dd != draft.expected_descriptor_digest
            or len(registry.list()) != len(descriptors)
            or any(registry.get(d.tool_name) is not d for d in descriptors)):
        _fail('inputs_changed')
    return CalendarAccessCompilation(policy, descriptors, review, manifest, base_digest,
        _digest('candidate', {'base': base_digest, 'policy': pd, 'manifest': manifest.digest}))
