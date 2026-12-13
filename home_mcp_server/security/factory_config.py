from __future__ import annotations

from dataclasses import dataclass, field
from datetime import timedelta
import json
from pathlib import Path
from typing import Any, Mapping
from uuid import UUID

from .models import (
    Action,
    MembershipRole,
    RequestContext,
    ResourceRef,
    ToolSecurityDescriptor,
    SharingScope,
)
from .policy import DescriptorRegistry, OwnershipScope, PolicyRule, PolicySnapshot, RuleEffect
from .person_labels import PersonLabelDirectory
from .connector_directory import ConnectorDirectoryRegistry, parse_connector_directories
from .resource_resolution import reject_single_target_resolution


@dataclass(frozen=True, slots=True)
class MemberConfig:
    principal_id: UUID
    membership_id: UUID
    login: str
    display_name: str
    role: MembershipRole
    session_version: int
    active: bool
    tailscale_subject: str
    tailscale_login: str


@dataclass(frozen=True, slots=True)
class SecurityFactoryConfig:
    household_id: UUID
    household_name: str
    policy: PolicySnapshot
    members: tuple[MemberConfig, ...]
    descriptors: DescriptorRegistry
    person_labels: PersonLabelDirectory = field(default_factory=PersonLabelDirectory)
    connector_directories: ConnectorDirectoryRegistry = field(default_factory=ConnectorDirectoryRegistry)

    def member_for_login(self, login: str) -> MemberConfig | None:
        normalized = login.strip().casefold()
        return next((member for member in self.members if member.login == normalized), None)

    def member_for_tailscale(
        self,
        subject: str,
        login: str,
    ) -> MemberConfig | None:
        normalized_login = login.strip().casefold()
        return next(
            (
                member
                for member in self.members
                if member.tailscale_subject == subject
                and member.tailscale_login == normalized_login
                and member.active
            ),
            None,
        )


def load_factory_config(path: Path) -> SecurityFactoryConfig:
    try:
        payload: Any = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError("Canonical security policy file is missing or invalid.") from exc
    if not isinstance(payload, dict):
        raise ValueError("Canonical security policy must be an object.")
    household = payload.get("household")
    if not isinstance(household, dict):
        raise ValueError("Canonical security policy requires a household.")
    try:
        household_id = UUID(str(household["id"]))
        household_name = _required_text(household, "name")
        policy_version = int(household["policy_version"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError("Canonical household configuration is invalid.") from exc
    if policy_version < 1:
        raise ValueError("Canonical policy version must be positive.")

    members = tuple(_parse_member(value) for value in _required_list(payload, "members"))
    if not members or len({member.login for member in members}) != len(members):
        raise ValueError("Canonical members must be non-empty with unique logins.")
    if len({member.principal_id for member in members}) != len(members):
        raise ValueError("Canonical principal IDs must be unique.")
    subjects = [member.tailscale_subject for member in members if member.tailscale_subject]
    tailscale_logins = [member.tailscale_login for member in members if member.tailscale_login]
    if len(set(subjects)) != len(subjects):
        raise ValueError("Canonical Tailscale subjects must be unique.")
    if len(set(tailscale_logins)) != len(tailscale_logins):
        raise ValueError("Canonical Tailscale logins must be unique.")

    descriptors = DescriptorRegistry(
        _parse_descriptor(household_id, value)
        for value in _required_list(payload, "descriptors")
    )
    if any(descriptor.tool_name.startswith("ynab_") for descriptor in descriptors.list()):
        raise ValueError("Family canonical descriptors cannot contain YNAB tools.")

    rules = tuple(_parse_rule(value) for value in _required_list(payload, "rules"))
    configured_principals = {member.principal_id for member in members}
    for rule in rules:
        if rule.principal_id is not None and rule.principal_id not in configured_principals:
            raise ValueError("A canonical policy rule references an unknown principal.")
    raw_labels = payload.get("person_labels", [])
    if not isinstance(raw_labels, list):
        raise ValueError("Canonical person_labels must be a list.")
    entries: list[tuple[str, UUID | None]] = []
    for entry in raw_labels:
        if not isinstance(entry, dict):
            raise ValueError("Canonical person label entries must be objects.")
        label = _required_text(entry, "label")
        principal = entry.get("principal_id")
        principal_id = UUID(str(principal)) if principal is not None else None
        if principal_id is not None and principal_id not in configured_principals:
            raise ValueError("A person label references an unknown principal.")
        entries.append((label, principal_id))
    person_labels = PersonLabelDirectory(entries)
    return SecurityFactoryConfig(
        household_id,
        household_name,
        PolicySnapshot.create(policy_version, rules),
        members,
        descriptors,
        person_labels,
        parse_connector_directories(payload.get("connector_directories", []), configured_principals),
    )


def _parse_member(value: Any) -> MemberConfig:
    if not isinstance(value, dict):
        raise ValueError("Canonical members must be objects.")
    try:
        login = _required_text(value, "login").casefold()
        if "@" not in login:
            raise ValueError
        session_version = int(value.get("session_version", 1))
        if session_version < 1:
            raise ValueError
        return MemberConfig(
            UUID(str(value["principal_id"])),
            UUID(str(value["membership_id"])),
            login,
            _required_text(value, "display_name"),
            MembershipRole(_required_text(value, "role")),
            session_version,
            value.get("active", True) is True,
            _optional_text(value, "tailscale_subject"),
            _optional_text(value, "tailscale_login").casefold(),
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError("Canonical member configuration is invalid.") from exc


def _parse_descriptor(household_id: UUID, value: Any) -> ToolSecurityDescriptor:
    if not isinstance(value, dict):
        raise ValueError("Canonical descriptors must be objects.")
    try:
        resource_type = _required_text(value, "resource_type")
        if value.get("target_scope") == "server_resources":
            action = Action(_required_text(value, "action"))
            if (action is not Action.VIEW or value.get("requires_prepared_mutation", False) is not False
                    or any(key in value for key in ("resource_id", "collection_id", "sharing_scope", "sensitivity"))):
                raise ValueError("Server resources require VIEW without configured target fields.")
            resolver = reject_single_target_resolution
        else:
            resource_id = _required_text(value, "resource_id")
            sensitivity = _required_text(value, "sensitivity", default="household")
            collection = value.get("collection_id")
            if collection is not None and (not isinstance(collection, str) or not collection.strip()):
                raise ValueError("collection_id must be non-empty text.")
            action = Action(_required_text(value, "action"))
            target_scope = value.get("target_scope", "static")
            if target_scope not in {"static", "self_collection"}:
                raise ValueError("Unknown target scope.")
            if target_scope == "self_collection" and (
                action is not Action.VIEW or collection is None
                or resource_id != f"collection:{collection}"
            ):
                raise ValueError("Self collection targets require VIEW and an exact collection.")
            resource = ResourceRef(
                household_id, resource_type, resource_id, sensitivity=sensitivity,
                collection_id=collection,
                sharing_scope=SharingScope(value.get("sharing_scope", "private")),
            )

            def resolve_static(
                context: RequestContext,
                arguments: Mapping[str, Any],
                *,
                target: ResourceRef = resource,
            ) -> ResourceRef:
                del arguments
                if target_scope == "self_collection":
                    return ResourceRef(
                        target.household_id, target.resource_type, target.resource_id,
                        owner_principal_id=context.principal_id,
                        sensitivity=target.sensitivity, collection_id=target.collection_id,
                        sharing_scope=target.sharing_scope,
                    )
                return target

            resolver = resolve_static

        freshness = value.get("required_auth_freshness_seconds")
        return ToolSecurityDescriptor(
            descriptor_id=_required_text(value, "descriptor_id"),
            descriptor_version=int(value.get("descriptor_version", 1)),
            tool_name=_required_text(value, "tool_name"),
            action=action,
            operation=_required_text(value, "operation"),
            resource_type=resource_type,
            connector_audience=_required_text(value, "connector_audience"),
            target_resolver=resolver,
            risk_class=_required_text(value, "risk_class", default="standard"),
            required_auth_freshness=(timedelta(seconds=int(freshness)) if freshness is not None else None),
            requires_prepared_mutation=value.get("requires_prepared_mutation", False),
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError("Canonical descriptor configuration is invalid.") from exc


def _parse_rule(value: Any) -> PolicyRule:
    if not isinstance(value, dict):
        raise ValueError("Canonical policy rules must be objects.")
    try:
        principal = value.get("principal_id")
        role = value.get("role")
        return PolicyRule(
            rule_id=UUID(str(value["id"])),
            effect=RuleEffect(_required_text(value, "effect")),
            action=Action(_required_text(value, "action")),
            operation=_required_text(value, "operation"),
            resource_type=_required_text(value, "resource_type"),
            principal_id=UUID(str(principal)) if principal is not None else None,
            role=MembershipRole(str(role)) if role is not None else None,
            resource_id=(str(value["resource_id"]) if value.get("resource_id") is not None else None),
            collection_id=(str(value["collection_id"]) if value.get("collection_id") is not None else None),
            ownership_scope=OwnershipScope(value.get("ownership_scope", "any")),
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError("Canonical policy rule configuration is invalid.") from exc


def _required_list(value: Mapping[str, Any], key: str) -> list[Any]:
    result = value.get(key)
    if not isinstance(result, list):
        raise ValueError(f"Canonical security policy requires a {key} list.")
    return result


def _required_text(value: Mapping[str, Any], key: str, *, default: str | None = None) -> str:
    result = value.get(key, default)
    if not isinstance(result, str) or not result.strip():
        raise ValueError(f"{key} must be non-empty text.")
    return result.strip()


def _optional_text(value: Mapping[str, Any], key: str) -> str:
    result = value.get(key, "")
    if not isinstance(result, str):
        raise ValueError(f"{key} must be text.")
    return result.strip()
