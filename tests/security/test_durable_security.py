from __future__ import annotations

import asyncio
import base64
from contextlib import closing, contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import sqlite3
import stat
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import UUID, uuid4

from home_mcp_server.security import (
    Action,
    DescriptorRegistry,
    EmailDeliveryState,
    HmacContextEnvelopeCodec,
    MembershipRole,
    PolicyEngine,
    PolicyRule,
    PolicySecurityKernel,
    PolicySnapshot,
    RuleEffect,
    ResourceRef,
    StartupProfile,
)
from home_mcp_server.security.factories import (
    DISPATCHER_AUDIENCE,
    SESSION_COOKIE_NAME,
    DurableContextVerifier,
    create_mcp_security_runtime,
    create_pwa_security_gateway,
)
from home_mcp_server.security.factory_config import MemberConfig, SecurityFactoryConfig
from home_mcp_server.security.email_codes import SyntheticEmailCodeDelivery
from home_mcp_server.security.email_worker import create_email_delivery_worker
from home_mcp_server.security.ingress import create_ingress_proxy_signer
from home_mcp_server.security.proposals import MutationState, ProposalError
from home_mcp_server.security.sqlite_store import SqliteSecurityStore

from .helpers import HOUSEHOLD_ID, NOW, make_descriptor


KEY = b"test-only-canonical-key-material-32-bytes-minimum"
INGRESS_HASH = b"i" * 32


@contextmanager
def assert_authentication_denied(testcase: unittest.TestCase):
    """The HTTP adapter returns 401; the dependency-free adapter denies too."""
    try:
        from fastapi import HTTPException
    except ImportError:
        with testcase.assertRaises(PermissionError):
            yield
    else:
        with testcase.assertRaises(HTTPException) as raised:
            yield
        testcase.assertEqual(raised.exception.status_code, 401)


@dataclass(frozen=True)
class FakeActor:
    request_context: object
    context_envelope: str
    subject_id: str
    login: str
    display_name: str
    role: str


@dataclass(frozen=True)
class FakeSecuredTool:
    tool: dict
    action: str
    descriptor: object

    @property
    def name(self) -> str:
        return self.tool["name"]


@dataclass(frozen=True)
class FakeProposalReference:
    id: str
    expires_at: str
    arguments_sha256: str


@dataclass(frozen=True)
class FakeProposalConfirmation:
    id: str
    tool_name: str
    action: str
    arguments_sha256: str
    evidence: str


class FakeResponse:
    def __init__(self) -> None:
        self.set_calls: list[dict] = []
        self.delete_calls: list[tuple[tuple, dict]] = []

    def set_cookie(self, **kwargs) -> None:
        self.set_calls.append(kwargs)

    def delete_cookie(self, *args, **kwargs) -> None:
        self.delete_calls.append((args, kwargs))


def make_config(
    role: MembershipRole = MembershipRole.SUPER_ADMIN,
) -> SecurityFactoryConfig:
    member = MemberConfig(
        uuid4(),
        uuid4(),
        "admin@example.com",
        "Admin",
        role,
        1,
        True,
        "ts-user-admin",
        "admin@tailnet.test",
    )
    descriptor = make_descriptor(
        tool_name="todoist_update_daily_routine",
        action=Action.UPDATE,
        operation="todoist.task.update",
        resource_type="todoist.project",
        resource=ResourceRef(HOUSEHOLD_ID, "todoist.project", "daily-routines"),
        audience="todoist",
    )
    rule = PolicyRule(
        uuid4(),
        RuleEffect.ALLOW,
        Action.UPDATE,
        descriptor.operation,
        descriptor.resource_type,
        role=role,
        resource_id="daily-routines",
    )
    return SecurityFactoryConfig(
        HOUSEHOLD_ID,
        "Example Household",
        PolicySnapshot.create(1, (rule,)),
        (member,),
        DescriptorRegistry((descriptor,)),
    )


def make_store(path: Path, config: SecurityFactoryConfig) -> SqliteSecurityStore:
    return SqliteSecurityStore(
        path,
        config,
        KEY,
        session_lifetime=timedelta(days=30),
        idle_lifetime=timedelta(days=7),
    )


def config_with_role(
    config: SecurityFactoryConfig,
    role: MembershipRole,
) -> SecurityFactoryConfig:
    member = config.members[0]
    changed_member = MemberConfig(
        member.principal_id,
        member.membership_id,
        member.login,
        member.display_name,
        role,
        member.session_version,
        member.active,
        member.tailscale_subject,
        member.tailscale_login,
    )
    descriptor = config.descriptors.list()[0]
    rule = PolicyRule(
        uuid4(),
        RuleEffect.ALLOW,
        descriptor.action,
        descriptor.operation,
        descriptor.resource_type,
        role=role,
        resource_id="daily-routines",
    )
    return SecurityFactoryConfig(
        config.household_id,
        config.household_name,
        PolicySnapshot.create(config.policy.version + 1, (rule,)),
        (changed_member,),
        config.descriptors,
    )


class EnvelopeTests(unittest.TestCase):
    def test_envelope_is_opaque_audience_bound_expiring_and_durably_verified(self):
        config = make_config()
        with tempfile.TemporaryDirectory() as directory:
            store = make_store(Path(directory) / "security.sqlite3", config)
            context = store.context_for_login("admin@example.com", now=NOW)
            codec = HmacContextEnvelopeCodec(KEY)
            envelope = codec.mint(
                context,
                audience=DISPATCHER_AUDIENCE,
                now=NOW,
                lifetime=timedelta(minutes=5),
            )
            self.assertIsInstance(envelope, str)
            self.assertNotIn("admin@example.com", envelope)
            verifier = DurableContextVerifier(codec, store)
            verified = verifier.verify(
                envelope,
                expected_profile=StartupProfile.FAMILY,
                audience=DISPATCHER_AUDIENCE,
                now=NOW + timedelta(minutes=1),
            )
            self.assertEqual(verified.principal_id, context.principal_id)
            with self.assertRaises(PermissionError):
                verifier.verify(
                    envelope,
                    expected_profile=StartupProfile.FAMILY,
                    audience="wrong-audience",
                    now=NOW,
                )
            with self.assertRaises(ValueError):
                verifier.verify(
                    envelope,
                    expected_profile=StartupProfile.FAMILY,
                    audience=DISPATCHER_AUDIENCE,
                    now=NOW + timedelta(minutes=6),
                )
            tampered = envelope[:-1] + ("A" if envelope[-1] != "A" else "B")
            with self.assertRaises(ValueError):
                verifier.verify(
                    tampered,
                    expected_profile=StartupProfile.FAMILY,
                    audience=DISPATCHER_AUDIENCE,
                    now=NOW,
                )
            with closing(sqlite3.connect(store.path)) as connection:
                connection.execute(
                    "UPDATE sessions SET revoked_at=? WHERE id=?",
                    ((NOW + timedelta(minutes=2)).isoformat(), str(context.session_id)),
                )
                connection.commit()
            with self.assertRaises(PermissionError):
                verifier.verify(
                    envelope,
                    expected_profile=StartupProfile.FAMILY,
                    audience=DISPATCHER_AUDIENCE,
                    now=NOW + timedelta(minutes=2),
                )


class DurableProposalTests(unittest.TestCase):
    def test_email_code_is_rate_limited_attempt_bounded_and_single_use(self):
        config = make_config()
        with tempfile.TemporaryDirectory() as directory:
            store = make_store(Path(directory) / "security.sqlite3", config)
            challenge_id, _, code, _ = store.begin_email_challenge(
                "admin@example.com", "source-a", now=NOW,
                code_factory=store._login_code,
                ingress_principal_id=config.members[0].principal_id,
                ingress_subject_hash=INGRESS_HASH,
            )
            with self.assertRaisesRegex(PermissionError, "rate_limited"):
                store.begin_email_challenge(
                    "admin@example.com", "source-a", now=NOW + timedelta(seconds=30),
                    code_factory=store._login_code,
                    ingress_principal_id=config.members[0].principal_id,
                    ingress_subject_hash=INGRESS_HASH,
                )
            wrong = "000000" if code != "000000" else "111111"
            for attempt in range(5):
                with self.assertRaisesRegex(PermissionError, "authentication.failed"):
                    store.complete_email_challenge(
                        challenge_id,
                        wrong,
                        delivery_state=EmailDeliveryState.SUCCEEDED,
                        ingress_subject_hash=INGRESS_HASH,
                        now=NOW + timedelta(minutes=1, seconds=attempt),
                    )
            with self.assertRaisesRegex(PermissionError, "authentication.failed"):
                store.complete_email_challenge(
                    challenge_id,
                    code,
                    delivery_state=EmailDeliveryState.SUCCEEDED,
                    ingress_subject_hash=INGRESS_HASH,
                    now=NOW + timedelta(minutes=2),
                )

    def test_role_elevation_revokes_old_sessions_and_requires_fresh_code(self):
        for initial, elevated in (
            (MembershipRole.CHILD_MEMBER, MembershipRole.HOUSEHOLD_MANAGER),
            (MembershipRole.GUEST, MembershipRole.SUPER_ADMIN),
        ):
            with self.subTest(initial=initial, elevated=elevated), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "security.sqlite3"
                original = make_config(initial)
                first_store = make_store(path, original)
                old_context = first_store.context_for_login("admin@example.com", now=NOW)
                codec = HmacContextEnvelopeCodec(KEY)
                old_envelope = codec.mint(
                    old_context,
                    audience=DISPATCHER_AUDIENCE,
                    now=NOW,
                    lifetime=timedelta(minutes=5),
                )

                elevated_config = config_with_role(original, elevated)
                elevated_store = make_store(path, elevated_config)
                with closing(sqlite3.connect(path)) as connection:
                    membership = connection.execute(
                        "SELECT role,session_version FROM memberships WHERE id=?",
                        (str(original.members[0].membership_id),),
                    ).fetchone()
                    session = connection.execute(
                        "SELECT revoked_at,revocation_reason FROM sessions WHERE id=?",
                        (str(old_context.session_id),),
                    ).fetchone()
                self.assertEqual(membership, (elevated.value, 2))
                self.assertIsNotNone(session[0])
                self.assertEqual(session[1], "membership_role_changed")
                with self.assertRaises(PermissionError):
                    DurableContextVerifier(codec, elevated_store).verify(
                        old_envelope,
                        expected_profile=StartupProfile.FAMILY,
                        audience=DISPATCHER_AUDIENCE,
                        now=NOW + timedelta(minutes=1),
                    )

                challenge_id, _, code, recipient = elevated_store.begin_email_challenge(
                    "admin@example.com", "test-source", now=NOW + timedelta(minutes=1),
                    code_factory=elevated_store._login_code,
                    ingress_principal_id=elevated_config.members[0].principal_id,
                    ingress_subject_hash=INGRESS_HASH,
                )
                self.assertEqual(recipient, "admin@example.com")
                self.assertIsNotNone(code)
                _, fresh_context = elevated_store.complete_email_challenge(
                    challenge_id,
                    code,
                    delivery_state=EmailDeliveryState.SUCCEEDED,
                    ingress_subject_hash=INGRESS_HASH,
                    now=NOW + timedelta(minutes=2),
                )
                self.assertIs(fresh_context.role, elevated)
                self.assertEqual(fresh_context.session_version, 2)

    def test_audit_retention_purges_during_long_running_operation(self):
        config = make_config()
        with tempfile.TemporaryDirectory() as directory:
            store = make_store(Path(directory) / "security.sqlite3", config)
            now = datetime.now(timezone.utc)
            context = store.context_for_login("admin@example.com", now=now)
            store.append_audit(
                context,
                "retention.old",
                now=now - timedelta(days=31),
            )
            store.append_audit(
                context,
                "retention.current",
                now=now + timedelta(hours=2),
            )
            with closing(sqlite3.connect(store.path)) as connection:
                events = [
                    row[0]
                    for row in connection.execute(
                        "SELECT event_type FROM audit_events WHERE event_type LIKE 'retention.%'"
                    )
                ]
            self.assertEqual(events, ["retention.current"])

    def test_fresh_database_accepts_child_and_guest_memberships(self):
        for role in (MembershipRole.CHILD_MEMBER, MembershipRole.GUEST):
            with self.subTest(role=role), tempfile.TemporaryDirectory() as directory:
                config = make_config(role)
                store = make_store(Path(directory) / "security.sqlite3", config)
                context = store.context_for_login("admin@example.com", now=NOW)
                self.assertIs(context.role, role)

    def test_version_one_database_upgrades_roles_without_losing_session(self):
        config = make_config(MembershipRole.CHILD_MEMBER)
        member = config.members[0]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "security.sqlite3"
            migration = (
                Path(__file__).parents[2]
                / "home_mcp_server"
                / "security"
                / "migrations"
                / "0001_security.sql"
            )
            current_sql = migration.read_text(encoding="utf-8")
            legacy_sql = current_sql.replace(
                "'teen_member',\n        'child_member', 'guest', 'service_account'",
                "'teen_member', 'service_account'",
            )
            self.assertNotEqual(legacy_sql, current_sql)
            with closing(sqlite3.connect(path)) as connection:
                connection.executescript(legacy_sql)
                now = NOW.isoformat()
                connection.execute(
                    "INSERT INTO households VALUES(?,?,?,?,?)",
                    (str(config.household_id), config.household_name, "active", 1, now),
                )
                connection.execute(
                    "INSERT INTO principals(id,principal_type,display_name,status,created_at) VALUES(?,?,?,?,?)",
                    (str(member.principal_id), "human", member.display_name, "active", now),
                )
                connection.execute(
                    """
                    INSERT INTO login_identities(
                        id,principal_id,provider,provider_subject,normalized_email,verified_at,status
                    ) VALUES(?,?,?,?,?,?,?)
                    """,
                    (
                        str(uuid4()), str(member.principal_id), "tailscale", member.login,
                        member.login, now, "active",
                    ),
                )
                connection.execute(
                    "INSERT INTO memberships VALUES(?,?,?,?,?,?,?,?)",
                    (
                        str(member.membership_id), str(config.household_id),
                        str(member.principal_id), "teen_member", "active", 1, now, None,
                    ),
                )
                rule = config.policy.rules[0]
                connection.execute(
                    "INSERT INTO policy_versions(household_id,version,created_at) VALUES(?,?,?)",
                    (str(config.household_id), config.policy.version, now),
                )
                connection.execute(
                    """
                    INSERT INTO role_permissions(
                        id,household_id,policy_version,role,effect,action,exact_operation,
                        resource_type,resource_id,expires_at
                    ) VALUES(?,?,?,?,?,?,?,?,?,?)
                    """,
                    (
                        str(rule.rule_id), str(config.household_id), config.policy.version,
                        rule.role.value, rule.effect.value, rule.action.value, rule.operation,
                        rule.resource_type, rule.resource_id, None,
                    ),
                )
                legacy_session = uuid4()
                connection.execute(
                    """
                    INSERT INTO sessions(
                        id,principal_id,membership_id,token_hash,client_id,device_id,
                        authenticated_at,created_at,last_used_at,idle_expires_at,
                        absolute_expires_at,session_version
                    ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
                    """,
                    (
                        str(legacy_session), str(member.principal_id), str(member.membership_id),
                        b"legacy-session", "family-pwa", None, now, now, now,
                        (NOW + timedelta(days=1)).isoformat(),
                        (NOW + timedelta(days=2)).isoformat(), 1,
                    ),
                )
                connection.commit()

            make_store(path, config)
            with closing(sqlite3.connect(path)) as connection:
                self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 8)
                self.assertEqual(
                    connection.execute(
                        "SELECT role FROM memberships WHERE id=?", (str(member.membership_id),)
                    ).fetchone()[0],
                    "child_member",
                )
                self.assertEqual(
                    connection.execute(
                        "SELECT COUNT(*) FROM sessions WHERE id=?", (str(legacy_session),)
                    ).fetchone()[0],
                    1,
                )
                self.assertEqual(connection.execute("PRAGMA foreign_key_check").fetchall(), [])

    def test_concurrent_database_bootstrap_is_idempotent(self):
        config = make_config()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "security.sqlite3"
            stores: list[SqliteSecurityStore] = []
            failures: list[Exception] = []

            def open_store() -> None:
                try:
                    stores.append(make_store(path, config))
                except Exception as exc:
                    failures.append(exc)

            threads = [threading.Thread(target=open_store) for _ in range(3)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            self.assertEqual(failures, [])
            self.assertEqual(len(stores), 3)

    def test_policy_version_reuses_stable_rule_ids_and_preserves_durable_state(self):
        base = make_config()
        member = base.members[0]
        descriptor = base.descriptors.list()[0]
        stable_override_id = uuid4()
        removed_role_id = uuid4()
        v1 = SecurityFactoryConfig(
            base.household_id,
            base.household_name,
            PolicySnapshot.create(
                1,
                (
                    PolicyRule(
                        stable_override_id,
                        RuleEffect.ALLOW,
                        descriptor.action,
                        descriptor.operation,
                        descriptor.resource_type,
                        principal_id=member.principal_id,
                        resource_id="daily-routines",
                    ),
                    PolicyRule(
                        removed_role_id,
                        RuleEffect.ALLOW,
                        descriptor.action,
                        descriptor.operation,
                        descriptor.resource_type,
                        role=member.role,
                        resource_id="daily-routines",
                    ),
                ),
            ),
            base.members,
            base.descriptors,
        )
        now = datetime.now(timezone.utc)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "security.sqlite3"
            first = make_store(path, v1)
            challenge_id, _, code, recipient = first.begin_email_challenge(
                member.login, "policy-upgrade-test", now=now,
                code_factory=first._login_code,
                ingress_principal_id=member.principal_id,
                ingress_subject_hash=INGRESS_HASH,
            )
            self.assertEqual(recipient, member.login)
            token, context = first.complete_email_challenge(
                challenge_id, code,
                delivery_state=EmailDeliveryState.SUCCEEDED,
                ingress_subject_hash=INGRESS_HASH,
                now=now + timedelta(seconds=1)
            )
            resource = descriptor.target_resolver(context, {})
            proposal_id, _ = first.create_proposal(
                context,
                descriptor,
                resource,
                {"content": "preserve me"},
                expires_at=now + timedelta(minutes=10),
                now=now + timedelta(seconds=2),
            )
            first.append_auth_audit(
                "policy.upgrade.fixture",
                principal_id=member.principal_id,
                decision_code="test.fixture",
                now=now + timedelta(seconds=2),
            )

            v2 = SecurityFactoryConfig(
                v1.household_id,
                v1.household_name,
                PolicySnapshot.create(
                    2,
                    (
                        PolicyRule(
                            stable_override_id,
                            RuleEffect.DENY,
                            descriptor.action,
                            descriptor.operation,
                            descriptor.resource_type,
                            principal_id=member.principal_id,
                            resource_id="private-routines",
                        ),
                    ),
                ),
                v1.members,
                v1.descriptors,
            )
            upgraded = make_store(path, v2)
            with self.assertRaisesRegex(PermissionError, "authentication.failed"):
                upgraded.context_for_session_token(
                    token,
                    ingress_subject_hash=INGRESS_HASH,
                    now=now + timedelta(seconds=3),
                )

            with closing(sqlite3.connect(path)) as connection:
                self.assertEqual(
                    connection.execute(
                        "SELECT version FROM policy_versions ORDER BY version"
                    ).fetchall(),
                    [(1,), (2,)],
                )
                self.assertEqual(
                    connection.execute(
                        """
                        SELECT policy_version,effect,resource_id
                        FROM permission_overrides
                        WHERE id=? ORDER BY policy_version
                        """,
                        (str(stable_override_id),),
                    ).fetchall(),
                    [(1, "allow", "daily-routines"), (2, "deny", "private-routines")],
                )
                self.assertEqual(
                    connection.execute(
                        "SELECT COUNT(*) FROM role_permissions WHERE id=? AND policy_version=2",
                        (str(removed_role_id),),
                    ).fetchone()[0],
                    0,
                )
                session = connection.execute(
                    "SELECT revoked_at,revocation_reason FROM sessions WHERE id=?",
                    (str(context.session_id),),
                ).fetchone()
                self.assertIsNotNone(session[0])
                self.assertEqual(session[1], "policy_version_changed")
                self.assertEqual(
                    connection.execute(
                        "SELECT session_version FROM memberships WHERE id=?",
                        (str(member.membership_id),),
                    ).fetchone()[0],
                    2,
                )
                self.assertEqual(
                    connection.execute(
                        "SELECT COUNT(*) FROM mutation_proposals WHERE id=?",
                        (proposal_id,),
                    ).fetchone()[0],
                    1,
                )
                self.assertEqual(
                    connection.execute(
                        "SELECT COUNT(*) FROM audit_events WHERE event_type='policy.upgrade.fixture'"
                    ).fetchone()[0],
                    1,
                )
                self.assertEqual(connection.execute("PRAGMA foreign_key_check").fetchall(), [])

    def test_version_two_database_migrates_before_reusing_stable_override_id(self):
        base = make_config()
        member = base.members[0]
        descriptor = base.descriptors.list()[0]
        stable_id = uuid4()
        v2_rule = PolicyRule(
            stable_id,
            RuleEffect.DENY,
            descriptor.action,
            descriptor.operation,
            descriptor.resource_type,
            principal_id=member.principal_id,
            resource_id="private-routines",
        )
        v2 = SecurityFactoryConfig(
            base.household_id,
            base.household_name,
            PolicySnapshot.create(2, (v2_rule,)),
            base.members,
            base.descriptors,
        )
        migrations = Path(__file__).parents[2] / "home_mcp_server" / "security" / "migrations"
        now = NOW.isoformat()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "security.sqlite3"
            with closing(sqlite3.connect(path)) as connection:
                connection.executescript(
                    (migrations / "0001_security.sql").read_text(encoding="utf-8")
                )
                connection.executescript(
                    (migrations / "0002_membership_roles.sql").read_text(encoding="utf-8")
                )
                connection.execute(
                    "INSERT INTO households VALUES(?,?,?,?,?)",
                    (str(base.household_id), base.household_name, "active", 1, now),
                )
                connection.execute(
                    "INSERT INTO principals(id,principal_type,display_name,status,created_at) VALUES(?,?,?,?,?)",
                    (str(member.principal_id), "human", member.display_name, "active", now),
                )
                connection.execute(
                    "INSERT INTO memberships VALUES(?,?,?,?,?,?,?,?)",
                    (
                        str(member.membership_id), str(base.household_id),
                        str(member.principal_id), member.role.value, "active", 1, now, None,
                    ),
                )
                connection.execute(
                    "INSERT INTO policy_versions(household_id,version,created_at) VALUES(?,?,?)",
                    (str(base.household_id), 1, now),
                )
                connection.execute(
                    """
                    INSERT INTO permission_overrides(
                        id,household_id,policy_version,principal_id,effect,action,exact_operation,
                        resource_type,resource_id,expires_at,granted_by_principal_id,created_at
                    ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
                    """,
                    (
                        str(stable_id), str(base.household_id), 1, str(member.principal_id),
                        "allow", descriptor.action.value, descriptor.operation,
                        descriptor.resource_type, "daily-routines", None,
                        str(member.principal_id), now,
                    ),
                )
                connection.commit()
                self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 2)

            make_store(path, v2)
            with closing(sqlite3.connect(path)) as connection:
                self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 8)
                self.assertEqual(
                    connection.execute(
                        """
                        SELECT policy_version,effect,resource_id
                        FROM permission_overrides WHERE id=? ORDER BY policy_version
                        """,
                        (str(stable_id),),
                    ).fetchall(),
                    [(1, "allow", "daily-routines"), (2, "deny", "private-routines")],
                )
                self.assertEqual(connection.execute("PRAGMA foreign_key_check").fetchall(), [])

    def test_failed_policy_reseed_rolls_back_without_partial_version(self):
        base = make_config()
        member = base.members[0]
        descriptor = base.descriptors.list()[0]
        stable_id = uuid4()
        v1_rule = PolicyRule(
            stable_id,
            RuleEffect.ALLOW,
            descriptor.action,
            descriptor.operation,
            descriptor.resource_type,
            principal_id=member.principal_id,
            resource_id="daily-routines",
        )
        v1 = SecurityFactoryConfig(
            base.household_id,
            base.household_name,
            PolicySnapshot.create(1, (v1_rule,)),
            base.members,
            base.descriptors,
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "security.sqlite3"
            first = make_store(path, v1)
            context = first.context_for_login(member.login, now=NOW)
            invalid_v2 = SecurityFactoryConfig(
                v1.household_id,
                v1.household_name,
                PolicySnapshot.create(
                    2,
                    (
                        v1_rule,
                        PolicyRule(
                            uuid4(),
                            RuleEffect.ALLOW,
                            descriptor.action,
                            descriptor.operation,
                            descriptor.resource_type,
                            principal_id=uuid4(),
                            resource_id="daily-routines",
                        ),
                    ),
                ),
                v1.members,
                v1.descriptors,
            )
            with self.assertRaises(sqlite3.IntegrityError):
                make_store(path, invalid_v2)

            with closing(sqlite3.connect(path)) as connection:
                self.assertEqual(
                    connection.execute(
                        "SELECT policy_version FROM households WHERE id=?",
                        (str(v1.household_id),),
                    ).fetchone()[0],
                    1,
                )
                self.assertEqual(
                    connection.execute(
                        "SELECT version FROM policy_versions ORDER BY version"
                    ).fetchall(),
                    [(1,)],
                )
                self.assertEqual(
                    connection.execute(
                        "SELECT COUNT(*) FROM permission_overrides WHERE policy_version=2"
                    ).fetchone()[0],
                    0,
                )
                self.assertEqual(
                    connection.execute(
                        "SELECT revoked_at FROM sessions WHERE id=?",
                        (str(context.session_id),),
                    ).fetchone()[0],
                    None,
                )
                self.assertEqual(
                    connection.execute(
                        "SELECT session_version FROM memberships WHERE id=?",
                        (str(member.membership_id),),
                    ).fetchone()[0],
                    1,
                )
                self.assertEqual(connection.execute("PRAGMA foreign_key_check").fetchall(), [])

    def test_policy_versions_are_monotonic_and_same_version_is_immutable(self):
        base = make_config()
        member = base.members[0]
        descriptor = base.descriptors.list()[0]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "security.sqlite3"
            make_store(path, base)
            changed_same_version = SecurityFactoryConfig(
                base.household_id,
                base.household_name,
                PolicySnapshot.create(
                    base.policy.version,
                    (
                        PolicyRule(
                            base.policy.rules[0].rule_id,
                            RuleEffect.DENY,
                            descriptor.action,
                            descriptor.operation,
                            descriptor.resource_type,
                            principal_id=member.principal_id,
                            resource_id="daily-routines",
                        ),
                    ),
                ),
                base.members,
                base.descriptors,
            )
            with self.assertRaisesRegex(ValueError, "without a version increment"):
                make_store(path, changed_same_version)

            v2 = SecurityFactoryConfig(
                base.household_id,
                base.household_name,
                PolicySnapshot.create(2, base.policy.rules),
                base.members,
                base.descriptors,
            )
            make_store(path, v2)
            with self.assertRaisesRegex(ValueError, "cannot decrease"):
                make_store(path, base)

            with closing(sqlite3.connect(path)) as connection:
                self.assertEqual(
                    connection.execute(
                        "SELECT policy_version FROM households WHERE id=?",
                        (str(base.household_id),),
                    ).fetchone()[0],
                    2,
                )
                self.assertEqual(
                    connection.execute(
                        "SELECT effect FROM role_permissions WHERE policy_version=1"
                    ).fetchone()[0],
                    "allow",
                )
                self.assertEqual(connection.execute("PRAGMA foreign_key_check").fetchall(), [])

    def test_concurrent_policy_upgrade_is_idempotent(self):
        base = make_config()
        stable_rule = base.policy.rules[0]
        v2 = SecurityFactoryConfig(
            base.household_id,
            base.household_name,
            PolicySnapshot.create(2, (stable_rule,)),
            base.members,
            base.descriptors,
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "security.sqlite3"
            make_store(path, base).context_for_login("admin@example.com", now=NOW)
            stores: list[SqliteSecurityStore] = []
            failures: list[Exception] = []

            def upgrade() -> None:
                try:
                    stores.append(make_store(path, v2))
                except Exception as exc:
                    failures.append(exc)

            threads = [threading.Thread(target=upgrade) for _ in range(3)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()

            self.assertEqual(failures, [])
            self.assertEqual(len(stores), 3)
            with closing(sqlite3.connect(path)) as connection:
                self.assertEqual(
                    connection.execute(
                        "SELECT COUNT(*) FROM role_permissions WHERE policy_version=2 AND id=?",
                        (str(stable_rule.rule_id),),
                    ).fetchone()[0],
                    1,
                )
                self.assertEqual(
                    connection.execute(
                        "SELECT session_version FROM memberships"
                    ).fetchone()[0],
                    2,
                )
                self.assertEqual(
                    connection.execute(
                        "SELECT COUNT(*) FROM sessions WHERE revocation_reason='policy_version_changed'"
                    ).fetchone()[0],
                    1,
                )
                self.assertEqual(connection.execute("PRAGMA foreign_key_check").fetchall(), [])

    def test_confirmation_and_cross_connection_claim_are_single_use(self):
        config = make_config()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "security.sqlite3"
            pwa_store = make_store(path, config)
            dispatcher_store = make_store(path, config)
            context = pwa_store.context_for_login("admin@example.com", now=NOW)
            descriptor = config.descriptors.list()[0]
            arguments = {"content": "Take bins out"}
            resource = descriptor.target_resolver(context, arguments)
            kernel = PolicySecurityKernel(config.descriptors, PolicyEngine(config.policy))
            decision = kernel.authorize_tool(
                context, descriptor.tool_name, arguments, NOW
            ).decision
            proposal_id, digest = pwa_store.create_proposal(
                context,
                descriptor,
                resource,
                arguments,
                expires_at=NOW + timedelta(minutes=10),
                now=NOW,
            )
            evidence, tool, action, confirmed_digest = pwa_store.confirm_proposal(
                UUID(proposal_id), context, now=NOW + timedelta(seconds=1)
            )
            self.assertEqual((tool, action, confirmed_digest), (
                descriptor.tool_name,
                descriptor.action.value,
                digest,
            ))

            successes: list[UUID] = []
            failures: list[str] = []

            def claim(store: SqliteSecurityStore) -> None:
                try:
                    successes.append(
                        store.claim_for_dispatch(
                            evidence,
                            context,
                            descriptor,
                            resource,
                            arguments,
                            decision,
                            now=NOW + timedelta(seconds=2),
                        )
                    )
                except ProposalError as exc:
                    failures.append(exc.reason_code)

            first = threading.Thread(target=claim, args=(pwa_store,))
            second = threading.Thread(target=claim, args=(dispatcher_store,))
            first.start()
            second.start()
            first.join()
            second.join()
            self.assertEqual(len(successes), 1)
            self.assertEqual(failures, ["proposal.not_claimable"])

    def test_operation_substitution_expiry_and_audit_redaction_fail_closed(self):
        config = make_config()
        with tempfile.TemporaryDirectory() as directory:
            store = make_store(Path(directory) / "security.sqlite3", config)
            context = store.context_for_login("admin@example.com", now=NOW)
            descriptor = config.descriptors.list()[0]
            arguments = {"content": "Take bins out"}
            resource = descriptor.target_resolver(context, arguments)
            kernel = PolicySecurityKernel(config.descriptors, PolicyEngine(config.policy))
            decision = kernel.authorize_tool(
                context, descriptor.tool_name, arguments, NOW
            ).decision
            proposal_id, _ = store.create_proposal(
                context,
                descriptor,
                resource,
                arguments,
                expires_at=NOW + timedelta(minutes=1),
                now=NOW,
            )
            evidence, _, _, _ = store.confirm_proposal(
                UUID(proposal_id), context, now=NOW
            )
            changed = make_descriptor(
                tool_name=descriptor.tool_name,
                action=descriptor.action,
                operation="todoist.task.complete",
                resource_type=descriptor.resource_type,
                resource=resource,
                audience=descriptor.connector_audience,
            )
            with self.assertRaisesRegex(ProposalError, "proposal.binding_changed"):
                store.claim_for_dispatch(
                    evidence,
                    context,
                    changed,
                    resource,
                    arguments,
                    decision,
                    now=NOW + timedelta(seconds=1),
                )
            with self.assertRaisesRegex(ProposalError, "proposal.expired"):
                store.claim_for_dispatch(
                    evidence,
                    context,
                    descriptor,
                    resource,
                    arguments,
                    decision,
                    now=NOW + timedelta(minutes=2),
                )
            store.append_audit(
                context,
                "test",
                descriptor=descriptor,
                resource=resource,
                metadata={"secret": "do-not-store", "operation": descriptor.operation},
                now=NOW,
            )
            with closing(sqlite3.connect(store.path)) as connection:
                metadata = connection.execute(
                    "SELECT redacted_metadata_json FROM audit_events ORDER BY created_at DESC LIMIT 1"
                ).fetchone()[0]
            self.assertNotIn("do-not-store", metadata)
            self.assertEqual(json.loads(metadata), {"operation": descriptor.operation})


class FactoryTests(unittest.TestCase):
    def test_factories_have_no_implicit_development_fallback(self):
        settings = SimpleNamespace(security_database=Path("C:/security/security.sqlite3"))
        registry = make_config().descriptors
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(ValueError, "HOME_MCP_SECURITY_POLICY_FILE"):
                create_pwa_security_gateway(settings)
            with self.assertRaisesRegex(ValueError, "HOME_MCP_SECURITY_POLICY_FILE"):
                create_mcp_security_runtime(
                    expected_profile=StartupProfile.FAMILY,
                    registry=registry,
                    database_path=Path("C:/security/security.sqlite3"),
                )

    def test_pwa_and_mcp_factories_share_explicit_database_and_policy(self):
        # Import the runtime before this test clears the process environment.
        # Connector TLS construction can require the installed OpenSSL settings;
        # that import is not part of canonical policy/config validation.
        from home_mcp_server.runtime import FamilySecurityDependencies

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            policy_path = root / "policy.json"
            key_path = root / "context.key"
            database_path = root / "security.sqlite3"
            delivery_key_path = root / "delivery.key"
            delivery_database_path = root / "delivery.sqlite3"
            delivery_recipients_path = root / "delivery-recipients.json"
            ingress_keyring_path = root / "ingress-keyring.json"
            config = make_config()
            descriptor = config.descriptors.list()[0]
            member = config.members[0]
            rule = config.policy.rules[0]
            policy_path.write_text(
                json.dumps(
                    {
                        "household": {
                            "id": str(config.household_id),
                            "name": config.household_name,
                            "policy_version": config.policy.version,
                        },
                        "members": [
                            {
                                "principal_id": str(member.principal_id),
                                "membership_id": str(member.membership_id),
                                "login": member.login,
                                "tailscale_subject": member.tailscale_subject,
                                "tailscale_login": member.tailscale_login,
                                "display_name": member.display_name,
                                "role": member.role.value,
                                "session_version": member.session_version,
                                "active": True,
                            }
                        ],
                        "descriptors": [
                            {
                                "descriptor_id": descriptor.descriptor_id,
                                "descriptor_version": descriptor.descriptor_version,
                                "tool_name": descriptor.tool_name,
                                "action": descriptor.action.value,
                                "operation": descriptor.operation,
                                "resource_type": descriptor.resource_type,
                                "resource_id": "daily-routines",
                                "connector_audience": descriptor.connector_audience,
                                "risk_class": descriptor.risk_class,
                            }
                        ],
                        "rules": [
                            {
                                "id": str(rule.rule_id),
                                "effect": rule.effect.value,
                                "action": rule.action.value,
                                "operation": rule.operation,
                                "resource_type": rule.resource_type,
                                "resource_id": rule.resource_id,
                                "role": rule.role.value,
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            key_path.write_bytes(KEY)
            delivery_key_path.write_bytes(
                b"test-only-delivery-key-material-32-bytes-minimum"
            )
            delivery_recipients_path.write_text(
                json.dumps({"recipients": [member.login]}),
                encoding="utf-8",
            )
            encode_key = lambda value: base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")
            ingress_keyring_path.write_text(
                json.dumps(
                    {
                        "active_key_id": "test-ingress-key",
                        "binding_key": encode_key(b"test-ingress-binding-key-material-32-bytes"),
                        "keys": {
                            "test-ingress-key": encode_key(
                                b"test-ingress-signing-key-material-32-bytes"
                            )
                        },
                    }
                ),
                encoding="utf-8",
            )
            delivery_key_path.chmod(stat.S_IREAD)
            delivery_recipients_path.chmod(stat.S_IREAD)
            ingress_keyring_path.chmod(stat.S_IREAD)
            environment = {
                "HOME_MCP_SECURITY_POLICY_FILE": str(policy_path),
                "HOME_MCP_SECURITY_CONTEXT_KEY_FILE": str(key_path),
                "HOME_MCP_SECURITY_DELIVERY_DATABASE": str(delivery_database_path),
                "HOME_MCP_SECURITY_DELIVERY_KEY_FILE": str(delivery_key_path),
                "HOME_MCP_SECURITY_INGRESS_KEYRING_FILE": str(ingress_keyring_path),
                "HOME_MCP_SECURITY_DEPLOYMENT_ID": "test-deployment",
                "HOME_MCP_SECURITY_INGRESS_ISSUER": "test-ingress-proxy",
                "HOME_MCP_SECURITY_INGRESS_ORIGIN": "tailscale-sidecar",
            }
            with patch.dict(os.environ, environment, clear=True):
                gateway = create_pwa_security_gateway(
                    SimpleNamespace(security_database=database_path, environment="production")
                )
                dependencies = create_mcp_security_runtime(
                    expected_profile=StartupProfile.FAMILY,
                    registry=config.descriptors,
                    database_path=database_path,
                )
                self.assertIsInstance(dependencies, FamilySecurityDependencies)
                ingress_signer = create_ingress_proxy_signer(
                    SimpleNamespace(environment="test")
                )
            with patch.dict(
                os.environ,
                {
                    "HOME_MCP_SECURITY_DELIVERY_KEY_FILE": str(delivery_key_path),
                    "HOME_MCP_SECURITY_DELIVERY_RECIPIENTS_FILE": str(
                        delivery_recipients_path
                    ),
                    "HOME_MCP_SECURITY_EMAIL_PROVIDER": (
                        "home_mcp_server.security.email_codes:"
                        "create_synthetic_email_provider"
                    ),
                },
                clear=True,
            ):
                worker = create_email_delivery_worker(
                    SimpleNamespace(
                        delivery_database=delivery_database_path,
                        environment="test",
                    )
                )
            self.assertIsNotNone(gateway)
            self.assertIs(dependencies.kernel.registry, config.descriptors)
            self.assertTrue(database_path.exists())
            self.assertTrue(delivery_database_path.exists())

            def make_request(
                path: str,
                *,
                method: str = "POST",
                cookies: dict[str, str] | None = None,
                subject: str = member.tailscale_subject,
                login: str = member.tailscale_login,
            ) -> SimpleNamespace:
                header, assertion = ingress_signer.sign_request(
                    method=method,
                    path=path,
                    raw_query=b"",
                    host="family.test",
                    tailscale_subject=subject,
                    tailscale_login=login,
                    tailscale_name="Admin's device",
                    now=datetime.now(timezone.utc),
                )
                return SimpleNamespace(
                    method=method,
                    url=SimpleNamespace(path=path),
                    scope={"query_string": b""},
                    headers={"host": "family.test", header: assertion},
                    cookies=cookies or {},
                    client=SimpleNamespace(host="127.0.0.1"),
                )

            request = make_request("/api/session", method="GET")
            pwa_types = (
                FakeActor,
                FakeSecuredTool,
                FakeProposalReference,
                FakeProposalConfirmation,
            )
            with patch(
                "home_mcp_server.security.factories._pwa_types",
                return_value=pwa_types,
            ):
                with assert_authentication_denied(self):
                    gateway.authenticate(request)
                receipt = asyncio.run(
                    gateway.begin_login(
                        make_request("/api/auth/request-code"), member.login
                    )
                )
                self.assertFalse(hasattr(gateway, "_email_delivery"))
                provider = worker._provider
                self.assertIsInstance(provider, SyntheticEmailCodeDelivery)
                self.assertEqual(
                    asyncio.run(worker.process_once()),
                    (EmailDeliveryState.SUCCEEDED,),
                )
                code = provider.last_code_for(member.login)
                delivery_count = len(provider.deliveries)
                unknown = asyncio.run(
                    gateway.begin_login(
                        make_request("/api/auth/request-code"), "unknown@example.com"
                    )
                )
                self.assertIsNotNone(unknown.challenge_id)
                self.assertEqual(asyncio.run(worker.process_once()), ())
                self.assertEqual(len(provider.deliveries), delivery_count)
                login_session = asyncio.run(
                    gateway.complete_login(
                        make_request("/api/auth/verify-code"),
                        receipt.challenge_id,
                        code,
                    )
                )
                cookie_response = FakeResponse()
                gateway.write_session_cookie(cookie_response, login_session)
                self.assertEqual(
                    cookie_response.set_calls,
                    [
                        {
                            "key": SESSION_COOKIE_NAME,
                            "value": login_session.token,
                            "expires": login_session.expires_at,
                            "secure": True,
                            "httponly": True,
                            "samesite": "strict",
                            "path": "/",
                        }
                    ],
                )
                self.assertNotIn(login_session.token, repr(login_session))
                with closing(sqlite3.connect(database_path)) as connection:
                    code_hash = connection.execute(
                        "SELECT code_hash FROM login_challenges WHERE id=?",
                        (receipt.challenge_id,),
                    ).fetchone()[0]
                    token_hash = connection.execute(
                        "SELECT token_hash FROM sessions ORDER BY created_at DESC LIMIT 1"
                    ).fetchone()[0]
                self.assertNotEqual(code_hash, code.encode("utf-8"))
                self.assertNotEqual(token_hash, login_session.token.encode("utf-8"))
                with self.assertRaises(PermissionError):
                    asyncio.run(
                        gateway.complete_login(
                            make_request("/api/auth/verify-code"),
                            receipt.challenge_id,
                            code,
                        )
                    )
                authenticated_request = make_request(
                    "/api/session",
                    method="GET",
                    cookies={SESSION_COOKIE_NAME: login_session.token},
                )
                actor = gateway.authenticate(authenticated_request)
                forged_logout = make_request(
                    "/api/logout",
                    cookies={SESSION_COOKIE_NAME: "forged-session-token"},
                )
                forged_response = FakeResponse()
                asyncio.run(gateway.logout(forged_logout, forged_response))
                actor = gateway.authenticate(
                    make_request(
                        "/api/session",
                        method="GET",
                        cookies={SESSION_COOKIE_NAME: login_session.token},
                    )
                )
                forged_request = make_request(
                    "/api/session",
                    method="GET",
                    cookies={SESSION_COOKIE_NAME: login_session.token},
                    login="attacker@tailnet.test",
                )
                with assert_authentication_denied(self):
                    gateway.authenticate(forged_request)
                secured = gateway.secure_catalog(
                    actor,
                    [{"name": descriptor.tool_name, "inputSchema": {"type": "object"}}],
                )[0]
                arguments = {"content": "Take bins out"}
                gateway.authorize_tool(actor, secured, arguments)
                expiry = datetime.now(timezone.utc) + timedelta(minutes=5)
                proposal = asyncio.run(
                    gateway.propose_action(
                        actor,
                        secured,
                        arguments,
                        expires_at=expiry.isoformat(),
                    )
                )
                confirmation = asyncio.run(
                    gateway.confirm_proposal(actor, proposal.id)
                )

                dispatch_now = datetime.now(timezone.utc)
                verified = dependencies.verifier.verify(
                    actor.context_envelope,
                    expected_profile=StartupProfile.FAMILY,
                    audience=DISPATCHER_AUDIENCE,
                    now=dispatch_now,
                )
                authorization = dependencies.kernel.authorize_tool(
                    verified, descriptor.tool_name, arguments, dispatch_now
                )
                lease = dependencies.proposals.claim(
                    confirmation.evidence,
                    authorization.authorized_call,
                    now=dispatch_now,
                )
                dependencies.proposals.mark_executing(lease, now=dispatch_now)
                outcome = dependencies.proposals.record_result(
                    lease, {"isError": False}, now=dispatch_now
                )
                self.assertEqual(outcome, "succeeded")

                logout_response = FakeResponse()
                asyncio.run(
                    gateway.logout(
                        make_request(
                            "/api/logout",
                            cookies={SESSION_COOKIE_NAME: login_session.token},
                        ),
                        logout_response,
                    )
                )
                self.assertEqual(logout_response.delete_calls[0][0], (SESSION_COOKIE_NAME,))
                with assert_authentication_denied(self):
                    gateway.authenticate(
                        make_request(
                            "/api/session",
                            method="GET",
                            cookies={SESSION_COOKIE_NAME: login_session.token},
                        )
                    )
                asyncio.run(
                    gateway.logout(
                        make_request(
                            "/api/logout",
                            cookies={SESSION_COOKIE_NAME: login_session.token},
                        ),
                        FakeResponse(),
                    )
                )
                asyncio.run(
                    gateway.logout(
                        make_request("/api/logout"),
                        FakeResponse(),
                    )
                )

            with closing(sqlite3.connect(database_path)) as connection:
                logout_events = connection.execute(
                    "SELECT COUNT(*) FROM audit_events WHERE event_type='authentication.logout'"
                ).fetchone()[0]
            self.assertGreaterEqual(logout_events, 4)

            delivery_key_path.chmod(stat.S_IWRITE)
            delivery_key_path.write_bytes(KEY)
            delivery_key_path.chmod(stat.S_IREAD)
            with patch.dict(os.environ, environment, clear=True):
                with self.assertRaisesRegex(ValueError, "keys must be distinct"):
                    create_pwa_security_gateway(
                        SimpleNamespace(
                            security_database=database_path,
                            environment="production",
                        )
                    )

            now = datetime.now(timezone.utc)
            with self.assertRaises(PermissionError):
                dependencies.verifier.verify(
                    actor.context_envelope,
                    expected_profile=StartupProfile.FAMILY,
                    audience=DISPATCHER_AUDIENCE,
                    now=now,
                )


if __name__ == "__main__":
    unittest.main()
