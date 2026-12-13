"""Pure source metadata. No grants, credentials, filesystem, or current-state authority."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import Enum
import re
from types import MappingProxyType
from typing import Iterable, Mapping, Protocol
import unicodedata
from uuid import UUID

from .contracts import SecretReference
from .models import ResourceRef, ResourceTargetKind, SharingScope
from .mutation_plans import resource_json
from .proposals import canonical_task_digest


MAX_BINDING_VERSION = (1 << 63) - 1
MAX_SNAPSHOT_SOURCES = 10000


class SourceBindingError(ValueError):
    """Only stable codes; never echo a source, account, endpoint, or reference."""


class SourceProvider(str, Enum):
    GOOGLE = "google"
    ICLOUD = "icloud"
    HOME_ASSISTANT = "home_assistant"


def _uuid(value: object) -> None:
    if type(value) is not UUID or value.int == 0:
        raise SourceBindingError("source.invalid_identity")


def _version(value: object) -> None:
    if type(value) is not int or not 1 <= value <= MAX_BINDING_VERSION:
        raise SourceBindingError("source.invalid_version")


def _opaque(value: object, maximum: int = 4096) -> None:
    # Do not normalize opaque identities silently: the upstream may distinguish
    # their bytes, while canonical JSON normalizes text. Reject noncanonical input.
    if (type(value) is not str or not value or value != value.strip() or len(value) > maximum
            or any(unicodedata.category(c) in {"Cc", "Cf", "Cs"} for c in value)
            or unicodedata.normalize("NFC", value) != value):
        raise SourceBindingError("source.invalid_metadata")
    try:
        value.encode("utf-8")
    except UnicodeError:
        raise SourceBindingError("source.invalid_metadata") from None


@dataclass(frozen=True, slots=True, repr=False)
class AccountBinding:
    account_id: UUID
    household_id: UUID
    connector_audience: str
    provider_kind: SourceProvider
    account_version: int
    credential: SecretReference
    provider_account_key: str | None = None
    active: bool = False

    def __post_init__(self) -> None:
        _uuid(self.account_id)
        _uuid(self.household_id)
        _version(self.account_version)
        if type(self.provider_kind) is not SourceProvider or type(self.connector_audience) is not str:
            raise SourceBindingError("source.invalid_account")
        audience = "home_assistant" if self.provider_kind is SourceProvider.HOME_ASSISTANT else "calendar"
        if self.connector_audience != audience or type(self.active) is not bool:
            raise SourceBindingError("source.invalid_account")
        if type(self.credential) is not SecretReference:
            raise SourceBindingError("source.invalid_credential_reference")
        ref = self.credential
        _opaque(ref.provider, 64)
        _opaque(ref.opaque_id)
        _version(ref.version)
        if (ref.owner_principal_id is None) == (ref.service_account_id is None):
            raise SourceBindingError("source.invalid_credential_reference")
        _uuid(ref.owner_principal_id if ref.owner_principal_id is not None else ref.service_account_id)
        if self.provider_account_key is not None:
            _opaque(self.provider_account_key)
        elif self.active:
            raise SourceBindingError("source.unverified_account")


@dataclass(frozen=True, slots=True, repr=False)
class SourceBinding:
    source_id: UUID
    account: AccountBinding
    binding_version: int
    resource: ResourceRef
    provider_source_key: str
    endpoint_policy_id: str
    endpoint_policy_version: int
    transport_fingerprint: str
    interpretation_fingerprint: str
    active: bool = False

    def __post_init__(self) -> None:
        _uuid(self.source_id)
        _version(self.binding_version)
        _version(self.endpoint_policy_version)
        if type(self.account) is not AccountBinding or type(self.resource) is not ResourceRef:
            raise SourceBindingError("source.invalid_binding")
        if type(self.active) is not bool or self.active and not self.account.active:
            raise SourceBindingError("source.invalid_binding")
        _opaque(self.provider_source_key)
        if (type(self.endpoint_policy_id) is not str
                or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", self.endpoint_policy_id) is None
                or type(self.transport_fingerprint) is not str
                or re.fullmatch(r"[0-9a-f]{64}", self.transport_fingerprint) is None):
            raise SourceBindingError("source.invalid_transport_binding")
        if (type(self.interpretation_fingerprint) is not str
                or re.fullmatch(r"[0-9a-f]{64}", self.interpretation_fingerprint) is None):
            raise SourceBindingError("source.invalid_interpretation_binding")
        resource = self.resource
        _uuid(resource.household_id)
        if resource.owner_principal_id is not None:
            _uuid(resource.owner_principal_id)
        _opaque(resource.resource_type, 128)
        _opaque(resource.resource_id, 128)
        _opaque(resource.collection_id, 128)
        _opaque(resource.sensitivity, 128)
        kind = "home_assistant.instance" if self.account.connector_audience == "home_assistant" else "calendar.source"
        if (resource.household_id != self.account.household_id
                or resource.resource_type != kind or resource.resource_id != str(self.source_id)
                or resource.collection_id != str(self.source_id)
                or resource.target_kind is not ResourceTargetKind.EXISTING
                or type(resource.sharing_scope) is not SharingScope
                or resource.sharing_scope is SharingScope.PRIVATE and resource.owner_principal_id is None):
            raise SourceBindingError("source.invalid_resource_scope")


def source_binding_fingerprint(binding: SourceBinding) -> str:
    """Commit exact binding/interpretation metadata, never credential values."""
    if type(binding) is not SourceBinding:
        raise SourceBindingError("source.invalid_binding")
    account, ref = binding.account, binding.account.credential
    return canonical_task_digest({
        "schema_version": 2, "purpose": "connector-source-binding-v2",
        "source_id": str(binding.source_id), "binding_version": binding.binding_version,
        "resource": resource_json(binding.resource), "provider_source_key": binding.provider_source_key,
        "endpoint_policy_id": binding.endpoint_policy_id, "endpoint_policy_version": binding.endpoint_policy_version,
        "transport_fingerprint": binding.transport_fingerprint,
        "interpretation_fingerprint": binding.interpretation_fingerprint,
        "active": binding.active,
        "account": {
            "account_id": str(account.account_id), "household_id": str(account.household_id),
            "connector_audience": account.connector_audience, "provider_kind": account.provider_kind.value,
            "account_version": account.account_version, "provider_account_key": account.provider_account_key,
            "active": account.active,
            "credential": {"provider": ref.provider, "opaque_id": ref.opaque_id, "version": ref.version,
                "owner_principal_id": str(ref.owner_principal_id) if ref.owner_principal_id else None,
                "service_account_id": str(ref.service_account_id) if ref.service_account_id else None},
        },
    })


class SourceBindingRegistry(Protocol):
    """Trusted current lookup contract; implementing this shape proves no freshness."""
    def resolve_current(self, household_id: UUID, connector_audience: str, source_id: UUID,
                        *, now: datetime) -> SourceBinding: ...


@dataclass(frozen=True, slots=True, repr=False, init=False)
class SourceBindingSnapshot:
    """Immutable static lookup for trusted metadata/tests, NOT the current registry."""
    _bindings: Mapping[tuple[UUID, str, UUID], SourceBinding]

    def __init__(self, bindings: Iterable[SourceBinding] = ()) -> None:
        sources, accounts, upstream = {}, {}, set()
        try:
            values = iter(bindings)
        except TypeError:
            raise SourceBindingError("source.invalid_snapshot") from None
        for index, binding in enumerate(values):
            if index >= MAX_SNAPSHOT_SOURCES or type(binding) is not SourceBinding:
                raise SourceBindingError("source.invalid_snapshot")
            account = binding.account
            if binding.source_id in sources:
                raise SourceBindingError("source.ambiguous_snapshot")
            if account.account_id in accounts and accounts[account.account_id] != account:
                raise SourceBindingError("source.ambiguous_snapshot")
            target = (account.account_id, binding.provider_source_key)
            if target in upstream:
                raise SourceBindingError("source.ambiguous_snapshot")
            sources[binding.source_id] = binding
            accounts[account.account_id] = account
            upstream.add(target)
        object.__setattr__(self, "_bindings", MappingProxyType({
            (binding.account.household_id, binding.account.connector_audience, binding.source_id): binding
            for binding in sources.values()
        }))

    def require(self, household_id: UUID, connector_audience: str, source_id: UUID) -> SourceBinding:
        if (type(household_id) is not UUID or type(source_id) is not UUID
                or type(connector_audience) is not str):
            raise SourceBindingError("source.unavailable")
        binding = self._bindings.get((household_id, connector_audience, source_id))
        if binding is None or not binding.active or not binding.account.active:
            raise SourceBindingError("source.unavailable")
        return binding
