from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
from pathlib import Path
import secrets
import sqlite3
import threading
import time
from typing import Any, Callable, Iterator, Mapping
from uuid import UUID, uuid4, uuid5, NAMESPACE_URL

from .email_codes import EmailDeliveryLease, EmailDeliveryState
from .factory_config import MemberConfig, SecurityFactoryConfig
from .migration_lock import migration_file_lock
from .models import (
    Action,
    AuthorizationDecision,
    MembershipRole,
    PrincipalType,
    RequestContext,
    ResourceRef,
    StartupProfile,
    ToolSecurityDescriptor,
    require_aware,
)
from .proposals import MutationState, ProposalError, arguments_digest
from .resource_resolution import reject_single_target_resolution


def _iso(value: datetime) -> str:
    require_aware(value, "datetime")
    return value.astimezone(timezone.utc).isoformat()


def _datetime(value: str) -> datetime:
    result = datetime.fromisoformat(value)
    require_aware(result, "stored datetime")
    return result


def _resource_digest(resource: ResourceRef) -> str:
    return arguments_digest({
        "household_id": str(resource.household_id),
        "resource_type": resource.resource_type,
        "resource_id": resource.resource_id,
        "owner_principal_id": str(resource.owner_principal_id) if resource.owner_principal_id else None,
        "sensitivity": resource.sensitivity,
        "collection_id": resource.collection_id,
        "sharing_scope": resource.sharing_scope.value,
        "target_kind": resource.target_kind.value,
    })


class SqliteSecurityStore:
    """Durable shared state for canonical sessions, proposals, and audit."""

    def __init__(
        self,
        path: Path,
        config: SecurityFactoryConfig,
        key: bytes,
        *,
        session_lifetime: timedelta,
        idle_lifetime: timedelta,
    ) -> None:
        self._configure(
            path,
            config,
            key,
            session_lifetime=session_lifetime,
            idle_lifetime=idle_lifetime,
        )
        self._initialize()
        self._seed_config()
        self._recover_incomplete_proposals(datetime.now(timezone.utc))
        self.purge_audit(datetime.now(timezone.utc))

    @classmethod
    def initialize_database(
        cls,
        path: Path,
        config: SecurityFactoryConfig,
        key: bytes,
    ) -> None:
        """Migrate and seed policy without constructing an operational store."""
        instance = cls.__new__(cls)
        instance._configure(
            path,
            config,
            key,
            session_lifetime=timedelta(days=30),
            idle_lifetime=timedelta(days=7),
        )
        instance._initialize()
        instance._seed_config()

    def _configure(
        self,
        path: Path,
        config: SecurityFactoryConfig,
        key: bytes,
        *,
        session_lifetime: timedelta,
        idle_lifetime: timedelta,
    ) -> None:
        if not path.is_absolute():
            raise ValueError("HOME_MCP_SECURITY_DATABASE must be an absolute path.")
        if len(key) < 32:
            raise ValueError("Canonical security key must contain at least 32 bytes.")
        if session_lifetime <= timedelta(0) or idle_lifetime <= timedelta(0):
            raise ValueError("Canonical session lifetimes must be positive.")
        self.path = path
        self.config = config
        self._key = bytes(key)
        self._session_lifetime = session_lifetime
        self._idle_lifetime = idle_lifetime
        self._lock = threading.RLock()
        self._last_audit_purge = datetime.min.replace(tzinfo=timezone.utc)
        path.parent.mkdir(parents=True, exist_ok=True)

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        try:
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute("PRAGMA busy_timeout = 10000")
            yield connection
        finally:
            connection.close()

    def _initialize(self) -> None:
        with migration_file_lock(self.path), self._connect() as connection:
            schema_exists = connection.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='security_schema_versions'"
            ).fetchone()
            version = connection.execute("PRAGMA user_version").fetchone()[0]
            existing_tables = connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            ).fetchall()
            if version == 0 and (schema_exists is not None or existing_tables):
                raise ValueError("Canonical security database has an incomplete schema version.")
            migrations = {
                int(path.name.split("_", 1)[0]): path
                for path in (Path(__file__).with_name("migrations")).glob("[0-9][0-9][0-9][0-9]_*.sql")
            }
            if not migrations or set(migrations) != set(range(1, max(migrations) + 1)):
                raise ValueError("Canonical security migrations are incomplete.")
            latest = max(migrations)
            if version > latest:
                raise ValueError(f"Unsupported canonical security database version: {version}")
            for target in range(version + 1, latest + 1):
                try:
                    connection.executescript(migrations[target].read_text(encoding="utf-8"))
                except sqlite3.OperationalError:
                    if connection.in_transaction:
                        connection.rollback()
                    # Another process may have completed the same migration while
                    # this connection waited for its BEGIN IMMEDIATE lock.
                    observed = connection.execute("PRAGMA user_version").fetchone()[0]
                    for _ in range(100):
                        if observed >= target:
                            break
                        time.sleep(0.05)
                        observed = connection.execute("PRAGMA user_version").fetchone()[0]
                    if observed >= target:
                        continue
                    raise
                observed = connection.execute("PRAGMA user_version").fetchone()[0]
                if observed != target:
                    raise ValueError(f"Canonical migration {target} did not set its schema version.")
                violations = connection.execute("PRAGMA foreign_key_check").fetchall()
                if violations:
                    raise ValueError(f"Canonical migration {target} violated foreign keys.")
            self._validate_schema(connection, latest)

    @staticmethod
    def _validate_schema(connection: sqlite3.Connection, latest: int) -> None:
        expected_tables = {
            "security_schema_versions",
            "households",
            "principals",
            "login_identities",
            "memberships",
            "policy_versions",
            "role_permissions",
            "permission_overrides",
            "sessions",
            "login_challenges",
            "invitations",
            "service_accounts",
            "connector_accounts",
            "secret_references",
            "tool_descriptors",
            "mutation_proposals",
            "audit_events",
            "email_delivery_outbox",
            "email_delivery_outcomes",
            "restore_sanitizations",
            "ingress_assertion_nonces",
            "policy_person_labels",
            "policy_connector_directories",
            "prepared_mutation_plans",
        }
        actual_tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        if not expected_tables.issubset(actual_tables):
            raise ValueError("Canonical security database schema is incomplete.")
        versions = [
            row[0]
            for row in connection.execute(
                "SELECT version FROM security_schema_versions ORDER BY version"
            )
        ]
        if versions != list(range(1, latest + 1)):
            raise ValueError("Canonical security migration history is incomplete.")
        if connection.execute("PRAGMA foreign_key_check").fetchall():
            raise ValueError("Canonical security database violates foreign keys.")
        integrity = connection.execute("PRAGMA quick_check").fetchone()
        if integrity is None or integrity[0] != "ok":
            raise ValueError("Canonical security database failed integrity validation.")

    def _seed_config(self) -> None:
        now = _iso(datetime.now(timezone.utc))
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                existing_household = connection.execute(
                    "SELECT policy_version FROM households WHERE id=?",
                    (str(self.config.household_id),),
                ).fetchone()
                policy_changed = (
                    existing_household is not None
                    and existing_household["policy_version"] != self.config.policy.version
                )
                if existing_household is not None:
                    current_version = existing_household["policy_version"]
                    if self.config.policy.version < current_version:
                        raise ValueError("Canonical policy version cannot decrease.")
                    if (
                        self.config.policy.version == current_version
                        and not self._stored_policy_matches(connection)
                    ):
                        raise ValueError(
                            "Canonical policy content changed without a version increment."
                        )
                connection.execute(
                    """
                    INSERT INTO households(id,name,status,policy_version,created_at)
                    VALUES(?,?,?,?,?)
                    ON CONFLICT(id) DO UPDATE SET
                        name=excluded.name,status='active',policy_version=excluded.policy_version
                    """,
                    (
                        str(self.config.household_id),
                        self.config.household_name,
                        "active",
                        self.config.policy.version,
                        now,
                    ),
                )
                connection.execute(
                    "INSERT OR IGNORE INTO policy_versions(household_id,version,created_at) VALUES(?,?,?)",
                    (str(self.config.household_id), self.config.policy.version, now),
                )
                membership_security_changes: set[str] = set()
                for member in self.config.members:
                    if self._seed_member(connection, member, now):
                        membership_security_changes.add(str(member.membership_id))
                connection.execute(
                    "DELETE FROM policy_person_labels WHERE household_id=? AND policy_version=?",
                    (str(self.config.household_id), self.config.policy.version),
                )
                for label, principal_id in self.config.person_labels.owner_by_label.items():
                    connection.execute(
                        "INSERT INTO policy_person_labels(household_id,policy_version,label,principal_id) "
                        "VALUES(?,?,?,?)",
                        (
                            str(self.config.household_id), self.config.policy.version,
                            label, str(principal_id) if principal_id is not None else None,
                        ),
                    )
                connection.execute(
                    "DELETE FROM policy_connector_directories WHERE household_id=? AND policy_version=?",
                    (str(self.config.household_id), self.config.policy.version),
                )
                for directory in self.config.connector_directories.to_json():
                    connection.execute(
                        "INSERT INTO policy_connector_directories VALUES(?,?,?,?,?)",
                        (str(self.config.household_id), self.config.policy.version,
                         directory["connector_audience"], directory["collection_id"],
                         json.dumps(directory, sort_keys=True, separators=(",", ":"))),
                    )
                if policy_changed:
                    if membership_security_changes:
                        placeholders = ",".join("?" for _ in membership_security_changes)
                        connection.execute(
                            f"""
                            UPDATE memberships
                            SET session_version=session_version+1
                            WHERE household_id=? AND status='active'
                              AND id NOT IN ({placeholders})
                            """,
                            (str(self.config.household_id), *sorted(membership_security_changes)),
                        )
                    else:
                        connection.execute(
                            """
                            UPDATE memberships
                            SET session_version=session_version+1
                            WHERE household_id=? AND status='active'
                            """,
                            (str(self.config.household_id),),
                        )
                    connection.execute(
                        """
                        UPDATE sessions
                        SET revoked_at=?,revocation_reason='policy_version_changed'
                        WHERE membership_id IN (
                            SELECT id FROM memberships WHERE household_id=?
                        ) AND revoked_at IS NULL
                        """,
                        (now, str(self.config.household_id)),
                    )
                connection.execute(
                    "DELETE FROM role_permissions WHERE household_id=? AND policy_version=?",
                    (str(self.config.household_id), self.config.policy.version),
                )
                connection.execute(
                    "DELETE FROM permission_overrides WHERE household_id=? AND policy_version=?",
                    (str(self.config.household_id), self.config.policy.version),
                )
                super_admin = next(
                    (
                        member.principal_id
                        for member in self.config.members
                        if member.role.value == "super_admin"
                    ),
                    self.config.members[0].principal_id,
                )
                for rule in self.config.policy.rules:
                    if rule.role is not None:
                        connection.execute(
                            """
                            INSERT INTO role_permissions(
                                id,household_id,policy_version,role,effect,action,exact_operation,
                                resource_type,resource_id,expires_at,collection_id,ownership_scope
                            ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
                            """,
                            (
                                str(rule.rule_id), str(self.config.household_id), self.config.policy.version,
                                rule.role.value, rule.effect.value, rule.action.value, rule.operation,
                                rule.resource_type, rule.resource_id,
                                _iso(rule.expires_at) if rule.expires_at else None,
                                rule.collection_id, rule.ownership_scope.value,
                            ),
                        )
                    else:
                        connection.execute(
                            """
                            INSERT INTO permission_overrides(
                                id,household_id,policy_version,principal_id,effect,action,exact_operation,
                                resource_type,resource_id,expires_at,granted_by_principal_id,created_at,
                                collection_id,ownership_scope
                            ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                            """,
                            (
                                str(rule.rule_id), str(self.config.household_id), self.config.policy.version,
                                str(rule.principal_id), rule.effect.value, rule.action.value, rule.operation,
                                rule.resource_type, rule.resource_id,
                                _iso(rule.expires_at) if rule.expires_at else None,
                                str(super_admin), now,
                                rule.collection_id, rule.ownership_scope.value,
                            ),
                        )
                connection.execute("UPDATE tool_descriptors SET active=0")
                for descriptor in self.config.descriptors.list():
                    if descriptor.target_resolver is reject_single_target_resolution:
                        if descriptor.action is not Action.VIEW or descriptor.requires_prepared_mutation is not False:
                            raise ValueError("Server resource descriptors require VIEW without prepared mutations.")
                        static_resource_id = None
                    else:
                        resource = descriptor.target_resolver(
                            self._seed_context(self.config.members[0]), {}
                        )
                        static_resource_id = resource.resource_id
                    connection.execute(
                        """
                        INSERT INTO tool_descriptors(
                            descriptor_id,descriptor_version,tool_name,action,exact_operation,risk_class,
                            resource_type,static_resource_id,connector_audience,active,updated_at
                        ) VALUES(?,?,?,?,?,?,?,?,?,?,?)
                        ON CONFLICT(descriptor_id) DO UPDATE SET
                            descriptor_version=excluded.descriptor_version,
                            tool_name=excluded.tool_name,action=excluded.action,
                            exact_operation=excluded.exact_operation,risk_class=excluded.risk_class,
                            resource_type=excluded.resource_type,static_resource_id=excluded.static_resource_id,
                            connector_audience=excluded.connector_audience,active=1,updated_at=excluded.updated_at
                        """,
                        (
                            descriptor.descriptor_id, descriptor.descriptor_version,
                            descriptor.tool_name, descriptor.action.value, descriptor.operation,
                            descriptor.risk_class, descriptor.resource_type, static_resource_id,
                            descriptor.connector_audience, 1, now,
                        ),
                    )
                connection.commit()
            except Exception:
                connection.rollback()
                raise

    def _stored_policy_matches(self, connection: sqlite3.Connection) -> bool:
        household_id = str(self.config.household_id)
        version = self.config.policy.version
        stored: set[tuple[str, ...]] = set()
        for row in connection.execute(
            """
            SELECT id,role,effect,action,exact_operation,resource_type,resource_id,expires_at,
                collection_id,ownership_scope
            FROM role_permissions WHERE household_id=? AND policy_version=?
            """,
            (household_id, version),
        ):
            stored.add(
                (
                    "role", row["id"], row["role"], row["effect"], row["action"],
                    row["exact_operation"], row["resource_type"], row["resource_id"] or "",
                    row["expires_at"] or "",
                    row["collection_id"] or "", row["ownership_scope"],
                )
            )
        for row in connection.execute(
            """
            SELECT id,principal_id,effect,action,exact_operation,resource_type,resource_id,expires_at,
                collection_id,ownership_scope
            FROM permission_overrides WHERE household_id=? AND policy_version=?
            """,
            (household_id, version),
        ):
            stored.add(
                (
                    "principal", row["id"], row["principal_id"], row["effect"], row["action"],
                    row["exact_operation"], row["resource_type"], row["resource_id"] or "",
                    row["expires_at"] or "",
                    row["collection_id"] or "", row["ownership_scope"],
                )
            )
        expected = {
            (
                "role" if rule.role is not None else "principal",
                str(rule.rule_id),
                rule.role.value if rule.role is not None else str(rule.principal_id),
                rule.effect.value,
                rule.action.value,
                rule.operation,
                rule.resource_type,
                rule.resource_id or "",
                _iso(rule.expires_at) if rule.expires_at else "",
                rule.collection_id or "", rule.ownership_scope.value,
            )
            for rule in self.config.policy.rules
        }
        stored_labels = {
            (row["label"], row["principal_id"])
            for row in connection.execute(
                "SELECT label,principal_id FROM policy_person_labels "
                "WHERE household_id=? AND policy_version=?",
                (household_id, version),
            )
        }
        expected_labels = {
            (label, str(principal) if principal is not None else None)
            for label, principal in self.config.person_labels.owner_by_label.items()
        }
        stored_directories = [json.loads(row[0]) for row in connection.execute(
            "SELECT directory_json FROM policy_connector_directories "
            "WHERE household_id=? AND policy_version=? ORDER BY connector_audience,collection_id",
            (household_id, version),
        )]
        return (stored == expected and stored_labels == expected_labels
                and stored_directories == self.config.connector_directories.to_json())

    def _seed_member(
        self,
        connection: sqlite3.Connection,
        member: MemberConfig,
        now: str,
    ) -> bool:
        status = "active" if member.active else "disabled"
        existing = connection.execute(
            "SELECT id,role,status,session_version FROM memberships WHERE household_id=? AND principal_id=?",
            (str(self.config.household_id), str(member.principal_id)),
        ).fetchone()
        role_changed = existing is not None and existing["role"] != member.role.value
        disabled_now = (
            existing is not None
            and not member.active
            and existing["status"] != "disabled"
        )
        configured_version_bump = (
            existing is not None and member.session_version > existing["session_version"]
        )
        effective_session_version = member.session_version
        if existing is not None:
            effective_session_version = max(
                member.session_version,
                existing["session_version"] + (1 if role_changed or disabled_now else 0),
            )
        connection.execute(
            """
            INSERT INTO principals(id,principal_type,display_name,status,created_at)
            VALUES(?,?,?,?,?)
            ON CONFLICT(id) DO UPDATE SET
                display_name=excluded.display_name,
                status=CASE WHEN excluded.status='disabled' THEN 'disabled' ELSE principals.status END
            """,
            (str(member.principal_id), "human", member.display_name, status, now),
        )
        identities = [("email", member.login, member.login)]
        if member.tailscale_subject and member.tailscale_login:
            identities.append(
                ("tailscale", member.tailscale_subject, member.tailscale_login)
            )
        for provider, provider_subject, normalized_email in identities:
            identity_id = uuid5(NAMESPACE_URL, f"bcgmcp:{provider}:{provider_subject}")
            connection.execute(
                """
                INSERT INTO login_identities(
                    id,principal_id,provider,provider_subject,normalized_email,verified_at,status
                ) VALUES(?,?,?,?,?,?,?)
                ON CONFLICT(provider,provider_subject) DO UPDATE SET
                    principal_id=excluded.principal_id,normalized_email=excluded.normalized_email,
                    status=CASE WHEN excluded.status='disabled' THEN 'disabled' ELSE login_identities.status END
                """,
                (
                    str(identity_id), str(member.principal_id), provider, provider_subject,
                    normalized_email, now, status,
                ),
            )
        connection.execute(
            """
            INSERT INTO memberships(
                id,household_id,principal_id,role,status,session_version,created_at,disabled_at
            ) VALUES(?,?,?,?,?,?,?,?)
            ON CONFLICT(household_id,principal_id) DO UPDATE SET
                role=excluded.role,
                status=CASE WHEN excluded.status='disabled' THEN 'disabled' ELSE memberships.status END,
                session_version=excluded.session_version,
                disabled_at=CASE
                    WHEN excluded.status='disabled' THEN excluded.disabled_at
                    ELSE memberships.disabled_at
                END
            """,
            (
                str(member.membership_id), str(self.config.household_id), str(member.principal_id),
                member.role.value, status, effective_session_version, now,
                None if member.active else now,
            ),
        )
        if existing is not None and (role_changed or disabled_now or configured_version_bump):
            reason = (
                "membership_role_changed"
                if role_changed
                else "membership_disabled"
                if disabled_now
                else "membership_session_version_changed"
            )
            connection.execute(
                """
                UPDATE sessions
                SET revoked_at=?,revocation_reason=?
                WHERE membership_id=? AND revoked_at IS NULL
                """,
                (now, reason, existing["id"]),
            )
        return existing is not None and (
            role_changed or disabled_now or configured_version_bump
        )

    def _seed_context(self, member: MemberConfig) -> RequestContext:
        now = datetime.now(timezone.utc)
        return RequestContext(
            StartupProfile.FAMILY, member.principal_id, PrincipalType.HUMAN,
            self.config.household_id, member.membership_id, member.role, uuid4(),
            "security-bootstrap", None, now, now + timedelta(minutes=1),
            member.session_version, member.session_version, "bootstrap",
            self.config.policy.version, member.active, member.active,
        )

    def begin_email_challenge(
        self,
        login: str,
        source: str,
        *,
        now: datetime,
        code_factory: Callable[[UUID], str],
        ingress_principal_id: UUID,
        ingress_subject_hash: bytes,
    ) -> tuple[UUID, datetime, str | None, str | None]:
        """Create a generic passwordless challenge without disclosing membership."""
        require_aware(now, "now")
        normalized = login.strip().casefold()
        if len(ingress_subject_hash) != 32:
            raise ValueError("Trusted ingress subject binding is invalid.")
        lookup_hash = self._keyed_hash(f"login:{normalized}")
        source_hash = self._keyed_hash(f"source:{source.strip() or 'unknown'}")
        challenge_id = uuid4()
        expires_at = now + timedelta(minutes=10)
        code = code_factory(challenge_id)
        if len(code) != 6 or not code.isascii() or not code.isdigit():
            raise ValueError("Email delivery code factory returned an invalid code.")
        code_hash = self._keyed_hash(f"login-code:{challenge_id}:{code}")
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                window = _iso(now - timedelta(hours=1))
                issued_for_identity = connection.execute(
                    "SELECT COUNT(*) FROM login_challenges WHERE lookup_hash=? AND issued_at>=?",
                    (lookup_hash, window),
                ).fetchone()[0]
                issued_for_source = connection.execute(
                    "SELECT COUNT(*) FROM login_challenges WHERE source_hash=? AND issued_at>=?",
                    (source_hash, window),
                ).fetchone()[0]
                latest = connection.execute(
                    "SELECT MAX(issued_at) FROM login_challenges WHERE lookup_hash=?",
                    (lookup_hash,),
                ).fetchone()[0]
                if (
                    issued_for_identity >= 5
                    or issued_for_source >= 20
                    or (
                        latest is not None
                        and _datetime(latest) > now - timedelta(seconds=60)
                    )
                ):
                    raise PermissionError("authentication.rate_limited")
                identity = connection.execute(
                    """
                    SELECT i.id,i.normalized_email,i.principal_id
                    FROM login_identities i
                    JOIN principals p ON p.id=i.principal_id
                    JOIN memberships m ON m.principal_id=p.id AND m.household_id=?
                    WHERE i.provider='email' AND i.provider_subject=?
                      AND i.principal_id=?
                      AND i.status='active' AND p.status='active' AND m.status='active'
                    """,
                    (
                        str(self.config.household_id), normalized,
                        str(ingress_principal_id),
                    ),
                ).fetchone()
                active_challenges = connection.execute(
                    """
                    SELECT id FROM login_challenges
                    WHERE lookup_hash=? AND consumed_at IS NULL AND invalidated_at IS NULL
                    """,
                    (lookup_hash,),
                ).fetchall()
                for active_challenge in active_challenges:
                    connection.execute(
                        """
                        UPDATE email_delivery_outbox
                        SET state=?,claim_token_hash=NULL,completed_at=?,updated_at=?,
                            record_version=record_version+1
                        WHERE challenge_id=? AND state IN (?,?)
                        """,
                        (
                            EmailDeliveryState.CANCELLED.value,
                            _iso(now),
                            _iso(now),
                            active_challenge["id"],
                            EmailDeliveryState.PENDING.value,
                            EmailDeliveryState.CLAIMED.value,
                        ),
                    )
                connection.execute(
                    """
                    UPDATE login_challenges SET invalidated_at=?
                    WHERE lookup_hash=? AND consumed_at IS NULL AND invalidated_at IS NULL
                    """,
                    (_iso(now), lookup_hash),
                )
                connection.execute(
                    """
                    INSERT INTO login_challenges(
                        id,login_identity_id,lookup_hash,code_hash,attempt_count,max_attempts,
                        issued_at,expires_at,source_hash,ingress_subject_hash
                    ) VALUES(?,?,?,?,0,5,?,?,?,?)
                    """,
                    (
                        str(challenge_id), identity["id"] if identity else None,
                        lookup_hash, code_hash, _iso(now), _iso(expires_at), source_hash,
                        bytes(ingress_subject_hash),
                    ),
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        recipient = identity["normalized_email"] if identity else None
        self.append_auth_audit(
            "authentication.challenge_issued",
            principal_id=UUID(identity["principal_id"]) if identity else None,
            decision_code="authentication.challenge_issued",
            now=now,
        )
        return challenge_id, expires_at, code if recipient else None, recipient

    def record_email_delivery_outcome(
        self,
        delivery_id: UUID,
        challenge_id: UUID,
        state: EmailDeliveryState,
        *,
        now: datetime,
    ) -> bool:
        """Apply one delivery-only outcome without granting authentication.

        Replays are idempotent. A non-success outcome can only remove authority by
        invalidating the associated challenge; it can never create a session.
        """
        require_aware(now, "now")
        terminal = {
            EmailDeliveryState.SUCCEEDED,
            EmailDeliveryState.FAILED_BEFORE_EFFECT,
            EmailDeliveryState.AMBIGUOUS_AFTER_DISPATCH,
            EmailDeliveryState.EXPIRED,
            EmailDeliveryState.CANCELLED,
        }
        if state not in terminal:
            raise ValueError("Email delivery outcome is not terminal.")
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                challenge = connection.execute(
                    "SELECT id FROM login_challenges WHERE id=?",
                    (str(challenge_id),),
                ).fetchone()
                if challenge is None:
                    connection.rollback()
                    return False
                inserted = connection.execute(
                    """
                    INSERT OR IGNORE INTO email_delivery_outcomes(
                        delivery_id,challenge_id,state,recorded_at
                    ) VALUES(?,?,?,?)
                    """,
                    (str(delivery_id), str(challenge_id), state.value, _iso(now)),
                ).rowcount
                if inserted == 0:
                    existing = connection.execute(
                        """
                        SELECT challenge_id,state FROM email_delivery_outcomes
                        WHERE delivery_id=?
                        """,
                        (str(delivery_id),),
                    ).fetchone()
                    if (
                        existing is None
                        or existing["challenge_id"] != str(challenge_id)
                        or existing["state"] != state.value
                    ):
                        raise ValueError("Email delivery outcome binding changed.")
                    connection.commit()
                    return False
                if state is not EmailDeliveryState.SUCCEEDED:
                    connection.execute(
                        """
                        UPDATE login_challenges SET invalidated_at=?
                        WHERE id=? AND consumed_at IS NULL AND invalidated_at IS NULL
                        """,
                        (_iso(now), str(challenge_id)),
                    )
                event_type = (
                    "authentication.delivery_succeeded"
                    if state is EmailDeliveryState.SUCCEEDED
                    else "authentication.delivery_failed"
                )
                connection.execute(
                    """
                    INSERT INTO audit_events(
                        id,household_id,principal_id,session_id,startup_profile,trace_id,
                        event_type,decision_code,policy_version,redacted_metadata_json,
                        created_at,purge_after
                    ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
                    """,
                    (
                        str(uuid4()), str(self.config.household_id), None, None,
                        StartupProfile.FAMILY.value, str(uuid4()), event_type, event_type,
                        self.config.policy.version, "{}", _iso(now),
                        _iso(now + timedelta(days=30)),
                    ),
                )
                connection.commit()
                return True
            except Exception:
                if connection.in_transaction:
                    connection.rollback()
                raise

    def invalidate_email_challenge(self, challenge_id: UUID, *, now: datetime) -> None:
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                connection.execute(
                    """
                    UPDATE email_delivery_outbox
                    SET state=?,claim_token_hash=NULL,completed_at=?,updated_at=?,
                        record_version=record_version+1
                    WHERE challenge_id=? AND state IN (?,?)
                    """,
                    (
                        EmailDeliveryState.CANCELLED.value,
                        _iso(now), _iso(now), str(challenge_id),
                        EmailDeliveryState.PENDING.value,
                        EmailDeliveryState.CLAIMED.value,
                    ),
                )
                connection.execute(
                    """
                    UPDATE login_challenges SET invalidated_at=?
                    WHERE id=? AND consumed_at IS NULL AND invalidated_at IS NULL
                    """,
                    (_iso(now), str(challenge_id)),
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise

    def claim_email_delivery(
        self,
        *,
        now: datetime,
        stale_after: timedelta = timedelta(minutes=2),
    ) -> EmailDeliveryLease | None:
        """Claim one delivery exactly once and recover its OTP from keyed derivation."""
        require_aware(now, "now")
        if stale_after <= timedelta(0):
            raise ValueError("Email delivery stale interval must be positive.")
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                self._reconcile_email_outbox(
                    connection,
                    now=now,
                    stale_before=now - stale_after,
                )
                row = connection.execute(
                    """
                    SELECT o.*,c.code_hash,c.consumed_at,c.invalidated_at,
                           i.normalized_email,i.status identity_status,
                           p.status principal_status,m.status membership_status
                    FROM email_delivery_outbox o
                    JOIN login_challenges c ON c.id=o.challenge_id
                    LEFT JOIN login_identities i ON i.id=c.login_identity_id
                    LEFT JOIN principals p ON p.id=i.principal_id
                    LEFT JOIN memberships m
                      ON m.principal_id=p.id AND m.household_id=?
                    WHERE o.state=? AND o.attempt_count=0 AND o.expires_at>?
                    ORDER BY o.created_at,o.id
                    LIMIT 1
                    """,
                    (
                        str(self.config.household_id),
                        EmailDeliveryState.PENDING.value,
                        _iso(now),
                    ),
                ).fetchone()
                if row is None:
                    connection.commit()
                    return None
                challenge_id = UUID(row["challenge_id"])
                code = self._login_code(challenge_id)
                expected_code_hash = self._keyed_hash(
                    f"login-code:{challenge_id}:{code}"
                )
                valid = (
                    row["consumed_at"] is None
                    and row["invalidated_at"] is None
                    and row["identity_status"] == "active"
                    and row["principal_status"] == "active"
                    and row["membership_status"] == "active"
                    and isinstance(row["normalized_email"], str)
                    and hmac.compare_digest(row["code_hash"], expected_code_hash)
                )
                if not valid:
                    self._finish_email_delivery_row(
                        connection,
                        row["id"],
                        challenge_id,
                        EmailDeliveryState.FAILED_BEFORE_EFFECT,
                        now,
                    )
                    connection.commit()
                    return None
                claim_token = secrets.token_urlsafe(32)
                claim_hash = self._keyed_hash(
                    f"email-delivery-claim:{claim_token}"
                )
                changed = connection.execute(
                    """
                    UPDATE email_delivery_outbox
                    SET state=?,attempt_count=1,claim_token_hash=?,claimed_at=?,updated_at=?,
                        record_version=record_version+1
                    WHERE id=? AND state=? AND attempt_count=0
                    """,
                    (
                        EmailDeliveryState.CLAIMED.value,
                        claim_hash,
                        _iso(now),
                        _iso(now),
                        row["id"],
                        EmailDeliveryState.PENDING.value,
                    ),
                ).rowcount
                if changed != 1:
                    raise RuntimeError("Email delivery claim failed.")
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        delivery_id = UUID(row["id"])
        idempotency_key = "home-mcp-login-" + hashlib.sha256(
            str(delivery_id).encode("ascii")
        ).hexdigest()
        return EmailDeliveryLease(
            delivery_id,
            challenge_id,
            claim_token,
            row["normalized_email"],
            code,
            _datetime(row["expires_at"]),
            idempotency_key,
        )

    def mark_email_delivery_executing(
        self,
        lease: EmailDeliveryLease,
        *,
        now: datetime,
    ) -> None:
        require_aware(now, "now")
        claim_hash = self._keyed_hash(
            f"email-delivery-claim:{lease.claim_token}"
        )
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            changed = connection.execute(
                """
                UPDATE email_delivery_outbox
                SET state=?,executing_at=?,updated_at=?,record_version=record_version+1
                WHERE id=? AND challenge_id=? AND state=? AND claim_token_hash=?
                """,
                (
                    EmailDeliveryState.EXECUTING.value,
                    _iso(now), _iso(now), str(lease.delivery_id),
                    str(lease.challenge_id), EmailDeliveryState.CLAIMED.value,
                    claim_hash,
                ),
            ).rowcount
            if changed != 1:
                connection.rollback()
                raise RuntimeError("Email delivery is not claimable for execution.")
            connection.commit()

    def finish_email_delivery(
        self,
        lease: EmailDeliveryLease,
        state: EmailDeliveryState,
        *,
        now: datetime,
    ) -> None:
        require_aware(now, "now")
        if state not in {
            EmailDeliveryState.SUCCEEDED,
            EmailDeliveryState.FAILED_BEFORE_EFFECT,
            EmailDeliveryState.AMBIGUOUS_AFTER_DISPATCH,
        }:
            raise ValueError("Email delivery outcome is not terminal.")
        claim_hash = self._keyed_hash(
            f"email-delivery-claim:{lease.claim_token}"
        )
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                """
                SELECT id FROM email_delivery_outbox
                WHERE id=? AND challenge_id=? AND state=? AND claim_token_hash=?
                """,
                (
                    str(lease.delivery_id), str(lease.challenge_id),
                    EmailDeliveryState.EXECUTING.value, claim_hash,
                ),
            ).fetchone()
            if row is None:
                connection.rollback()
                raise RuntimeError("Email delivery outcome is not recordable.")
            self._finish_email_delivery_row(
                connection,
                str(lease.delivery_id),
                lease.challenge_id,
                state,
                now,
            )
            connection.commit()

    def _reconcile_email_outbox(
        self,
        connection: sqlite3.Connection,
        *,
        now: datetime,
        stale_before: datetime,
    ) -> None:
        expired = connection.execute(
            """
            SELECT id,challenge_id FROM email_delivery_outbox
            WHERE state=? AND expires_at<=?
            """,
            (EmailDeliveryState.PENDING.value, _iso(now)),
        ).fetchall()
        for row in expired:
            self._finish_email_delivery_row(
                connection,
                row["id"],
                UUID(row["challenge_id"]),
                EmailDeliveryState.EXPIRED,
                now,
            )
        stale_claimed = connection.execute(
            """
            SELECT id,challenge_id FROM email_delivery_outbox
            WHERE state=? AND updated_at<=?
            """,
            (
                EmailDeliveryState.CLAIMED.value,
                _iso(stale_before),
            ),
        ).fetchall()
        for row in stale_claimed:
            self._finish_email_delivery_row(
                connection,
                row["id"],
                UUID(row["challenge_id"]),
                EmailDeliveryState.FAILED_BEFORE_EFFECT,
                now,
            )
        stale_executing = connection.execute(
            """
            SELECT id,challenge_id FROM email_delivery_outbox
            WHERE state=? AND updated_at<=?
            """,
            (EmailDeliveryState.EXECUTING.value, _iso(stale_before)),
        ).fetchall()
        for row in stale_executing:
            self._finish_email_delivery_row(
                connection,
                row["id"],
                UUID(row["challenge_id"]),
                EmailDeliveryState.AMBIGUOUS_AFTER_DISPATCH,
                now,
            )

    def _finish_email_delivery_row(
        self,
        connection: sqlite3.Connection,
        delivery_id: str,
        challenge_id: UUID,
        state: EmailDeliveryState,
        now: datetime,
    ) -> None:
        connection.execute(
            """
            UPDATE email_delivery_outbox
            SET state=?,claim_token_hash=NULL,completed_at=?,updated_at=?,
                record_version=record_version+1
            WHERE id=?
            """,
            (state.value, _iso(now), _iso(now), delivery_id),
        )
        if state is not EmailDeliveryState.SUCCEEDED:
            connection.execute(
                """
                UPDATE login_challenges SET invalidated_at=?
                WHERE id=? AND consumed_at IS NULL AND invalidated_at IS NULL
                """,
                (_iso(now), str(challenge_id)),
            )
        succeeded = state is EmailDeliveryState.SUCCEEDED
        event_type = (
            "authentication.delivery_succeeded"
            if succeeded
            else "authentication.delivery_failed"
        )
        connection.execute(
            """
            INSERT INTO audit_events(
                id,household_id,principal_id,session_id,startup_profile,trace_id,
                event_type,decision_code,policy_version,redacted_metadata_json,
                created_at,purge_after
            ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                str(uuid4()), str(self.config.household_id), None, None,
                StartupProfile.FAMILY.value, str(uuid4()), event_type, event_type,
                self.config.policy.version, "{}", _iso(now),
                _iso(now + timedelta(days=30)),
            ),
        )

    def complete_email_challenge(
        self,
        challenge_id: UUID,
        code: str,
        *,
        delivery_state: EmailDeliveryState,
        ingress_subject_hash: bytes,
        now: datetime,
    ) -> tuple[str, RequestContext]:
        """Consume one code and create a new opaque application session token."""
        require_aware(now, "now")
        if delivery_state is not EmailDeliveryState.SUCCEEDED:
            raise PermissionError("authentication.failed")
        if len(ingress_subject_hash) != 32:
            raise PermissionError("authentication.failed")
        supplied_hash = self._keyed_hash(f"login-code:{challenge_id}:{code.strip()}")
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                row = connection.execute(
                    """
                    SELECT c.*,i.principal_id,i.normalized_email,
                           p.principal_type,p.status principal_status,
                           m.id membership_id,m.role,m.status membership_status,
                           m.session_version,h.policy_version
                    FROM login_challenges c
                    LEFT JOIN login_identities i ON i.id=c.login_identity_id
                    LEFT JOIN principals p ON p.id=i.principal_id
                    LEFT JOIN memberships m ON m.principal_id=p.id AND m.household_id=?
                    LEFT JOIN households h ON h.id=m.household_id
                    WHERE c.id=?
                    """,
                    (str(self.config.household_id), str(challenge_id)),
                ).fetchone()
                invalid = (
                    row is None
                    or row["consumed_at"] is not None
                    or row["invalidated_at"] is not None
                    or row["attempt_count"] >= row["max_attempts"]
                    or now >= _datetime(row["expires_at"])
                    or row["ingress_subject_hash"] is None
                    or not hmac.compare_digest(
                        row["ingress_subject_hash"], ingress_subject_hash
                    )
                )
                if invalid:
                    raise PermissionError("authentication.failed")
                if not hmac.compare_digest(row["code_hash"], supplied_hash):
                    attempts = row["attempt_count"] + 1
                    connection.execute(
                        """
                        UPDATE login_challenges
                        SET attempt_count=?,invalidated_at=CASE WHEN ?>=max_attempts THEN ? ELSE invalidated_at END
                        WHERE id=?
                        """,
                        (attempts, attempts, _iso(now), str(challenge_id)),
                    )
                    connection.commit()
                    raise PermissionError("authentication.failed")
                if (
                    row["login_identity_id"] is None
                    or row["principal_status"] != "active"
                    or row["membership_status"] != "active"
                    or row["policy_version"] != self.config.policy.version
                ):
                    connection.execute(
                        "UPDATE login_challenges SET consumed_at=? WHERE id=?",
                        (_iso(now), str(challenge_id)),
                    )
                    connection.commit()
                    raise PermissionError("authentication.failed")
                token = secrets.token_urlsafe(32)
                session_id = uuid4()
                absolute = now + self._session_lifetime
                idle = min(absolute, now + self._idle_lifetime)
                connection.execute(
                    """
                    INSERT INTO sessions(
                        id,principal_id,membership_id,token_hash,client_id,device_id,
                        authenticated_at,created_at,last_used_at,idle_expires_at,
                        absolute_expires_at,session_version,ingress_subject_hash
                    ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
                    """,
                    (
                        str(session_id), row["principal_id"], row["membership_id"],
                        self._session_token_hash(token), "family-pwa", None,
                        _iso(now), _iso(now), _iso(now), _iso(idle), _iso(absolute),
                        row["session_version"], bytes(ingress_subject_hash),
                    ),
                )
                connection.execute(
                    "UPDATE login_challenges SET consumed_at=? WHERE id=?",
                    (_iso(now), str(challenge_id)),
                )
                connection.commit()
            except Exception:
                if connection.in_transaction:
                    connection.rollback()
                raise
        context = RequestContext(
            StartupProfile.FAMILY,
            UUID(row["principal_id"]),
            PrincipalType(row["principal_type"]),
            self.config.household_id,
            UUID(row["membership_id"]),
            MembershipRole(row["role"]),
            session_id,
            "family-pwa",
            None,
            now,
            idle,
            row["session_version"],
            row["session_version"],
            str(uuid4()),
            row["policy_version"],
            True,
            True,
        )
        return token, context

    def context_for_session_token(
        self,
        token: str,
        *,
        ingress_subject_hash: bytes,
        now: datetime,
    ) -> RequestContext:
        """Authenticate an opaque application session and optionally bind Tailscale."""
        require_aware(now, "now")
        token_hash = self._session_token_hash(token)
        if len(ingress_subject_hash) != 32:
            raise PermissionError("authentication.failed")
        now_text = _iso(now)
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                row = connection.execute(
                    """
                    SELECT s.*,p.principal_type,p.status principal_status,
                           m.household_id,m.role,m.status membership_status,
                           m.session_version membership_session_version,h.policy_version
                    FROM sessions s
                    JOIN principals p ON p.id=s.principal_id
                    JOIN memberships m ON m.id=s.membership_id AND m.principal_id=s.principal_id
                    JOIN households h ON h.id=m.household_id
                    WHERE s.token_hash=? AND m.household_id=?
                    """,
                    (token_hash, str(self.config.household_id)),
                ).fetchone()
                if (
                    row is None
                    or row["revoked_at"] is not None
                    or row["principal_status"] != "active"
                    or row["membership_status"] != "active"
                    or row["session_version"] != row["membership_session_version"]
                    or row["policy_version"] != self.config.policy.version
                    or row["ingress_subject_hash"] is None
                    or not hmac.compare_digest(
                        row["ingress_subject_hash"], ingress_subject_hash
                    )
                    or now >= _datetime(row["idle_expires_at"])
                    or now >= _datetime(row["absolute_expires_at"])
                ):
                    raise PermissionError("authentication.failed")
                if not any(
                    item.principal_id == UUID(row["principal_id"])
                    for item in self.config.members
                ):
                    raise PermissionError("authentication.failed")
                absolute = _datetime(row["absolute_expires_at"])
                idle = min(absolute, now + self._idle_lifetime)
                connection.execute(
                    "UPDATE sessions SET last_used_at=?,idle_expires_at=? WHERE id=?",
                    (now_text, _iso(idle), row["id"]),
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        return RequestContext(
            StartupProfile.FAMILY,
            UUID(row["principal_id"]),
            PrincipalType(row["principal_type"]),
            self.config.household_id,
            UUID(row["membership_id"]),
            MembershipRole(row["role"]),
            UUID(row["id"]),
            row["client_id"],
            row["device_id"],
            _datetime(row["authenticated_at"]),
            idle,
            row["session_version"],
            row["membership_session_version"],
            str(uuid4()),
            row["policy_version"],
            True,
            True,
        )

    def revoke_session_token(
        self,
        token: str,
        *,
        ingress_subject_hash: bytes,
        now: datetime,
        reason: str,
    ) -> bool:
        self._maybe_purge_audit(now)
        token_hash = self._session_token_hash(token)
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                """
                SELECT s.id,s.principal_id
                FROM sessions s
                JOIN memberships m ON m.id=s.membership_id
                WHERE s.token_hash=? AND m.household_id=? AND s.ingress_subject_hash=?
                """,
                (token_hash, str(self.config.household_id), bytes(ingress_subject_hash)),
            ).fetchone()
            if row is None:
                connection.rollback()
                return False
            connection.execute(
                """
                UPDATE sessions SET revoked_at=?,revocation_reason=?
                WHERE token_hash=? AND revoked_at IS NULL
                """,
                (_iso(now), reason, token_hash),
            )
            connection.execute(
                """
                INSERT INTO audit_events(
                    id,household_id,principal_id,session_id,startup_profile,trace_id,
                    event_type,decision_code,policy_version,redacted_metadata_json,
                    created_at,purge_after
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    str(uuid4()), str(self.config.household_id), row["principal_id"],
                    row["id"], StartupProfile.FAMILY.value, str(uuid4()),
                    "authentication.logout", "authentication.logout",
                    self.config.policy.version, "{}", _iso(now),
                    _iso(now + timedelta(days=30)),
                ),
            )
            connection.commit()
            return True

    def context_for_login(self, login: str, *, now: datetime) -> RequestContext:
        require_aware(now, "now")
        normalized = login.strip().casefold()
        member = self.config.member_for_login(normalized)
        if member is None:
            raise PermissionError("identity.not_preapproved")
        now_text = _iso(now)
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                row = connection.execute(
                    """
                    SELECT p.status principal_status,m.status membership_status,m.session_version,
                           h.policy_version
                    FROM login_identities i
                    JOIN principals p ON p.id=i.principal_id
                    JOIN memberships m ON m.principal_id=p.id AND m.household_id=?
                    JOIN households h ON h.id=m.household_id
                    WHERE i.provider=? AND i.provider_subject=? AND i.status='active'
                    """,
                    (
                        str(self.config.household_id),
                        "tailscale" if member.tailscale_subject else "email",
                        member.tailscale_subject or member.login,
                    ),
                ).fetchone()
                if row is None or row["principal_status"] != "active" or row["membership_status"] != "active":
                    raise PermissionError("membership.inactive")
                if row["policy_version"] != self.config.policy.version:
                    raise PermissionError("policy.version_stale")
                session = connection.execute(
                    """
                    SELECT * FROM sessions
                    WHERE membership_id=? AND revoked_at IS NULL AND session_version=?
                      AND idle_expires_at>? AND absolute_expires_at>?
                    ORDER BY created_at DESC LIMIT 1
                    """,
                    (str(member.membership_id), row["session_version"], now_text, now_text),
                ).fetchone()
                if session is None:
                    session_id = uuid4()
                    absolute = now + self._session_lifetime
                    idle = min(absolute, now + self._idle_lifetime)
                    token_hash = hmac.new(
                        self._key, f"session:{session_id}".encode("utf-8"), hashlib.sha256
                    ).digest()
                    connection.execute(
                        """
                        INSERT INTO sessions(
                            id,principal_id,membership_id,token_hash,client_id,device_id,
                            authenticated_at,created_at,last_used_at,idle_expires_at,
                            absolute_expires_at,session_version
                        ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
                        """,
                        (
                            str(session_id), str(member.principal_id), str(member.membership_id),
                            token_hash, "family-pwa", None, now_text, now_text, now_text,
                            _iso(idle), _iso(absolute), row["session_version"],
                        ),
                    )
                    authenticated_at = now
                    expires_at = idle
                else:
                    session_id = UUID(session["id"])
                    absolute = _datetime(session["absolute_expires_at"])
                    idle = min(absolute, now + self._idle_lifetime)
                    connection.execute(
                        "UPDATE sessions SET last_used_at=?,idle_expires_at=? WHERE id=?",
                        (now_text, _iso(idle), str(session_id)),
                    )
                    authenticated_at = _datetime(session["authenticated_at"])
                    expires_at = idle
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        return RequestContext(
            StartupProfile.FAMILY, member.principal_id, PrincipalType.HUMAN,
            self.config.household_id, member.membership_id, member.role, session_id,
            "family-pwa", None, authenticated_at, expires_at,
            row["session_version"], row["session_version"], str(uuid4()),
            self.config.policy.version, True, True,
        )

    def validate_context(self, context: RequestContext, *, now: datetime) -> None:
        """Recheck durable revocation and policy state for every verified envelope."""
        require_aware(now, "now")
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT s.principal_id,s.membership_id,s.session_version,s.revoked_at,
                       s.idle_expires_at,s.absolute_expires_at,s.authenticated_at,
                       p.status principal_status,p.principal_type,
                       m.status membership_status,m.role,
                       m.session_version membership_session_version,
                       m.household_id,h.policy_version
                FROM sessions s
                JOIN principals p ON p.id=s.principal_id
                JOIN memberships m ON m.id=s.membership_id AND m.principal_id=s.principal_id
                JOIN households h ON h.id=m.household_id
                WHERE s.id=?
                """,
                (str(context.session_id),),
            ).fetchone()
        expected = (
            str(context.principal_id), str(context.membership_id),
            context.session_version, str(context.household_id), context.policy_version,
            context.principal_type.value, context.role.value,
        )
        actual = None if row is None else (
            row["principal_id"], row["membership_id"], row["session_version"],
            row["household_id"], row["policy_version"],
            row["principal_type"], row["role"],
        )
        if actual != expected:
            raise PermissionError("context.durable_binding_invalid")
        # Context envelopes encode NumericDate seconds; DB sessions retain micros.
        if int(context.authenticated_at.timestamp()) != int(_datetime(row["authenticated_at"]).timestamp()):
            raise PermissionError("context.durable_binding_invalid")
        if row["revoked_at"] is not None or row["principal_status"] != "active":
            raise PermissionError("session.revoked")
        if row["membership_status"] != "active":
            raise PermissionError("membership.inactive")
        if row["membership_session_version"] != context.membership_session_version:
            raise PermissionError("session.revoked")
        if now >= _datetime(row["idle_expires_at"]) or now >= _datetime(row["absolute_expires_at"]):
            raise PermissionError("session.expired")

    def create_proposal(
        self,
        context: RequestContext,
        descriptor: ToolSecurityDescriptor,
        resource: ResourceRef,
        arguments: Mapping[str, Any],
        *,
        expires_at: datetime,
        now: datetime,
    ) -> tuple[str, str]:
        require_aware(expires_at, "expires_at")
        require_aware(now, "now")
        if descriptor.requires_prepared_mutation:
            raise ProposalError("proposal.prepared_required")
        if descriptor.action.value == "view":
            raise ProposalError("proposal.view_not_allowed")
        if context.startup_profile is not StartupProfile.FAMILY:
            raise ProposalError("proposal.profile_invalid")
        if context.household_id != resource.household_id:
            raise ProposalError("resource.cross_household")
        if descriptor.resource_type != resource.resource_type:
            raise ProposalError("tool.target_invalid")
        if not now < expires_at <= now + timedelta(hours=1):
            raise ProposalError("proposal.expiry_invalid")
        proposal_id = uuid4()
        nonce = self._proposal_nonce(proposal_id)
        nonce_hash = hashlib.sha256(nonce.encode("utf-8")).digest()
        digest = arguments_digest(arguments)
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO mutation_proposals(
                    id,household_id,principal_id,session_id,startup_profile,nonce_hash,
                    normalization_version,descriptor_id,descriptor_version,tool_name,action,
                    exact_operation,risk_class,resource_type,resource_id,
                    normalized_arguments_sha256,policy_version,state,issued_at,expires_at,
                    updated_at,resource_binding_sha256,record_version
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1)
                """,
                (
                    str(proposal_id), str(context.household_id), str(context.principal_id),
                    str(context.session_id), context.startup_profile.value, nonce_hash,
                    "bcgmcp-json-v1", descriptor.descriptor_id, descriptor.descriptor_version,
                    descriptor.tool_name, descriptor.action.value, descriptor.operation,
                    descriptor.risk_class, resource.resource_type, resource.resource_id,
                    digest, context.policy_version, MutationState.PROPOSED.value,
                    _iso(now), _iso(expires_at), _iso(now), _resource_digest(resource),
                ),
            )
        return str(proposal_id), digest

    def confirm_proposal(
        self,
        proposal_id: UUID,
        context: RequestContext,
        *,
        now: datetime,
    ) -> tuple[str, str, str, str]:
        """Confirm a displayed proposal and return opaque single-use evidence."""
        require_aware(now, "now")
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                row = connection.execute(
                    "SELECT * FROM mutation_proposals WHERE id=?", (str(proposal_id),)
                ).fetchone()
                if row is None or row["principal_id"] != str(context.principal_id):
                    raise ProposalError("proposal.not_found")
                if row["proposal_kind"] != "legacy":
                    raise ProposalError("proposal.prepared_required")
                binding = (
                    row["household_id"], row["session_id"], row["startup_profile"],
                    row["policy_version"],
                )
                expected = (
                    str(context.household_id), str(context.session_id),
                    context.startup_profile.value, context.policy_version,
                )
                if binding != expected:
                    raise ProposalError("proposal.binding_changed")
                if row["state"] != MutationState.PROPOSED.value:
                    raise ProposalError("proposal.not_confirmable")
                if now >= _datetime(row["expires_at"]):
                    connection.execute(
                        "UPDATE mutation_proposals SET state=?,updated_at=?,record_version=record_version+1 WHERE id=?",
                        (MutationState.EXPIRED.value, _iso(now), str(proposal_id)),
                    )
                    connection.commit()
                    raise ProposalError("proposal.expired")
                updated = connection.execute(
                    """
                    UPDATE mutation_proposals
                    SET state=?,updated_at=?,record_version=record_version+1
                    WHERE id=? AND state=? AND record_version=?
                    """,
                    (
                        MutationState.CONFIRMED.value, _iso(now), str(proposal_id),
                        MutationState.PROPOSED.value, row["record_version"],
                    ),
                )
                if updated.rowcount != 1:
                    raise ProposalError("proposal.not_confirmable")
                connection.commit()
            except Exception:
                if connection.in_transaction:
                    connection.rollback()
                raise
        evidence = f"{proposal_id}.{self._proposal_nonce(proposal_id)}"
        return evidence, row["tool_name"], row["action"], row["normalized_arguments_sha256"]

    def claim_for_dispatch(
        self,
        evidence: str,
        context: RequestContext,
        descriptor: ToolSecurityDescriptor,
        resource: ResourceRef,
        arguments: Mapping[str, Any],
        decision: AuthorizationDecision,
        *,
        now: datetime,
    ) -> UUID:
        proposal_id, nonce = self._parse_evidence(evidence)
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                row = connection.execute(
                    "SELECT * FROM mutation_proposals WHERE id=?", (str(proposal_id),)
                ).fetchone()
                if row is None:
                    raise ProposalError("proposal.not_found")
                if row["proposal_kind"] != "legacy" or descriptor.requires_prepared_mutation:
                    raise ProposalError("proposal.prepared_required")
                if row["state"] != MutationState.CONFIRMED.value:
                    raise ProposalError("proposal.not_claimable")
                if now >= _datetime(row["expires_at"]):
                    connection.execute(
                        "UPDATE mutation_proposals SET state=?,updated_at=?,record_version=record_version+1 WHERE id=?",
                        (MutationState.EXPIRED.value, _iso(now), str(proposal_id)),
                    )
                    connection.commit()
                    raise ProposalError("proposal.expired")
                expected_nonce = hashlib.sha256(nonce.encode("utf-8")).digest()
                if not hmac.compare_digest(row["nonce_hash"], expected_nonce):
                    raise ProposalError("proposal.nonce_invalid")
                expected = (
                    context.startup_profile.value, str(context.principal_id), str(context.session_id),
                    descriptor.descriptor_id, descriptor.descriptor_version, descriptor.tool_name,
                    descriptor.action.value, descriptor.operation, descriptor.risk_class,
                    resource.resource_type, resource.resource_id, arguments_digest(arguments),
                    context.policy_version,
                    _resource_digest(resource),
                )
                actual = (
                    row["startup_profile"], row["principal_id"], row["session_id"],
                    row["descriptor_id"], row["descriptor_version"], row["tool_name"],
                    row["action"], row["exact_operation"], row["risk_class"],
                    row["resource_type"], row["resource_id"], row["normalized_arguments_sha256"],
                    row["policy_version"],
                    row["resource_binding_sha256"],
                )
                if actual != expected:
                    raise ProposalError("proposal.binding_changed")
                if (
                    not decision.allowed
                    or decision.policy_version != context.policy_version
                    or decision.operation != descriptor.operation
                    or decision.risk_class != descriptor.risk_class
                ):
                    raise ProposalError("proposal.authorization_denied")
                updated = connection.execute(
                    """
                    UPDATE mutation_proposals
                    SET state=?,updated_at=?,record_version=record_version+1
                    WHERE id=? AND state=? AND record_version=?
                    """,
                    (
                        MutationState.CLAIMED.value, _iso(now), str(proposal_id),
                        MutationState.CONFIRMED.value, row["record_version"],
                    ),
                )
                if updated.rowcount != 1:
                    raise ProposalError("proposal.not_claimable")
                connection.commit()
                return proposal_id
            except Exception:
                if connection.in_transaction:
                    connection.rollback()
                raise

    def mark_executing(self, proposal_id: UUID, *, now: datetime) -> None:
        self._transition(proposal_id, MutationState.CLAIMED, MutationState.EXECUTING, now)

    def finish_proposal(self, proposal_id: UUID, state: MutationState, *, now: datetime) -> None:
        if state not in {
            MutationState.SUCCEEDED,
            MutationState.FAILED_BEFORE_EFFECT,
            MutationState.AMBIGUOUS_AFTER_DISPATCH,
        }:
            raise ValueError("Invalid dispatched proposal outcome.")
        with self._connect() as connection:
            updated = connection.execute(
                """
                UPDATE mutation_proposals SET state=?,updated_at=?,record_version=record_version+1
                WHERE id=? AND state=? AND proposal_kind='legacy'
                """,
                (state.value, _iso(now), str(proposal_id), MutationState.EXECUTING.value),
            )
            if updated.rowcount != 1:
                raise ProposalError("proposal.invalid_transition")

    def fail_before_effect(self, proposal_id: UUID, *, now: datetime) -> None:
        with self._connect() as connection:
            updated = connection.execute(
                """
                UPDATE mutation_proposals SET state=?,updated_at=?,record_version=record_version+1
                WHERE id=? AND state IN (?,?) AND proposal_kind='legacy'
                """,
                (
                    MutationState.FAILED_BEFORE_EFFECT.value, _iso(now), str(proposal_id),
                    MutationState.CLAIMED.value, MutationState.EXECUTING.value,
                ),
            )
            if updated.rowcount != 1:
                raise ProposalError("proposal.invalid_transition")

    def cancel_proposal(self, proposal_id: UUID, context: RequestContext, state: MutationState, *, now: datetime) -> None:
        if state not in {MutationState.REJECTED, MutationState.EXPIRED}:
            raise ValueError("Invalid proposal cancellation state.")
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM mutation_proposals WHERE id=?", (str(proposal_id),)
            ).fetchone()
            if (
                row is None
                or row["principal_id"] != str(context.principal_id)
                or row["session_id"] != str(context.session_id)
            ):
                raise ProposalError("proposal.not_found")
            if row["proposal_kind"] != "legacy":
                raise ProposalError("proposal.prepared_required")
            updated = connection.execute(
                """
                UPDATE mutation_proposals
                SET state=?,updated_at=?,record_version=record_version+1
                WHERE id=? AND state IN (?,?)
                """,
                (
                    state.value, _iso(now), str(proposal_id),
                    MutationState.PROPOSED.value, MutationState.CONFIRMED.value,
                ),
            )
            if updated.rowcount != 1:
                raise ProposalError("proposal.invalid_transition")

    def _transition(
        self,
        proposal_id: UUID,
        expected: MutationState,
        target: MutationState,
        now: datetime,
    ) -> None:
        with self._connect() as connection:
            updated = connection.execute(
                """
                UPDATE mutation_proposals SET state=?,updated_at=?,record_version=record_version+1
                WHERE id=? AND state=? AND proposal_kind='legacy'
                """,
                (target.value, _iso(now), str(proposal_id), expected.value),
            )
            if updated.rowcount != 1:
                raise ProposalError("proposal.invalid_transition")

    def append_audit(
        self,
        context: RequestContext,
        event_type: str,
        *,
        tool_name: str | None = None,
        descriptor: ToolSecurityDescriptor | None = None,
        resource: ResourceRef | None = None,
        decision_code: str | None = None,
        proposal_id: str | None = None,
        mutation_state: str | None = None,
        outcome: str | None = None,
        metadata: Mapping[str, Any] | None = None,
        now: datetime,
    ) -> None:
        self._maybe_purge_audit(now)
        safe_keys = {"tool", "action", "operation", "outcome", "reason", "arguments_sha256"}
        safe = {
            key: value
            for key, value in (metadata or {}).items()
            if key in safe_keys and isinstance(value, (str, int, float, bool, type(None)))
        }
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO audit_events(
                    id,household_id,principal_id,session_id,startup_profile,trace_id,event_type,
                    tool_name,action,exact_operation,risk_class,resource_type,resource_id,
                    decision_code,policy_version,proposal_id,mutation_state,outcome,
                    redacted_metadata_json,created_at,purge_after
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    str(uuid4()), str(context.household_id), str(context.principal_id),
                    str(context.session_id), context.startup_profile.value, context.trace_id,
                    event_type, tool_name,
                    descriptor.action.value if descriptor else None,
                    descriptor.operation if descriptor else None,
                    descriptor.risk_class if descriptor else None,
                    resource.resource_type if resource else None,
                    resource.resource_id if resource else None,
                    decision_code, context.policy_version, proposal_id, mutation_state, outcome,
                    json.dumps(safe, sort_keys=True, separators=(",", ":")),
                    _iso(now), _iso(now + timedelta(days=30)),
                ),
            )

    def append_auth_audit(
        self,
        event_type: str,
        *,
        principal_id: UUID | None,
        decision_code: str,
        now: datetime,
    ) -> None:
        self._maybe_purge_audit(now)
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO audit_events(
                    id,household_id,principal_id,session_id,startup_profile,trace_id,
                    event_type,decision_code,policy_version,redacted_metadata_json,
                    created_at,purge_after
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    str(uuid4()), str(self.config.household_id),
                    str(principal_id) if principal_id else None, None,
                    StartupProfile.FAMILY.value, str(uuid4()), event_type,
                    decision_code, self.config.policy.version, "{}",
                    _iso(now), _iso(now + timedelta(days=30)),
                ),
            )

    def purge_audit(self, now: datetime) -> None:
        require_aware(now, "now")
        with self._lock, self._connect() as connection:
            connection.execute("DELETE FROM audit_events WHERE purge_after<=?", (_iso(now),))
            self._last_audit_purge = now

    def _maybe_purge_audit(self, now: datetime) -> None:
        require_aware(now, "now")
        with self._lock:
            if now - self._last_audit_purge < timedelta(hours=1):
                return
            self.purge_audit(now)

    def _recover_incomplete_proposals(self, now: datetime) -> None:
        stale_before = _iso(now - timedelta(minutes=15))
        with self._connect() as connection:
            connection.execute(
                """
                UPDATE mutation_proposals
                SET state=?,updated_at=?,record_version=record_version+1
                WHERE state IN (?,?) AND expires_at<=?
                """,
                (
                    MutationState.EXPIRED.value, _iso(now),
                    MutationState.PROPOSED.value, MutationState.CONFIRMED.value,
                    _iso(now),
                ),
            )
            connection.execute(
                """
                UPDATE mutation_proposals
                SET state=?,updated_at=?,record_version=record_version+1
                WHERE state=? AND updated_at<=?
                """,
                (
                    MutationState.FAILED_BEFORE_EFFECT.value, _iso(now),
                    MutationState.CLAIMED.value,
                    stale_before,
                ),
            )
            connection.execute(
                """
                UPDATE mutation_proposals
                SET state=?,updated_at=?,record_version=record_version+1
                WHERE state=? AND updated_at<=?
                """,
                (
                    MutationState.AMBIGUOUS_AFTER_DISPATCH.value, _iso(now),
                    MutationState.EXECUTING.value,
                    stale_before,
                ),
            )

    @staticmethod
    def _parse_evidence(evidence: str) -> tuple[UUID, str]:
        try:
            raw_id, nonce = evidence.split(".", 1)
            proposal_id = UUID(raw_id)
        except (AttributeError, ValueError) as exc:
            raise ProposalError("proposal.evidence_invalid") from exc
        if not nonce:
            raise ProposalError("proposal.evidence_invalid")
        return proposal_id, nonce

    def _proposal_nonce(self, proposal_id: UUID) -> str:
        digest = hmac.new(
            self._key,
            f"canonical-proposal:{proposal_id}".encode("utf-8"),
            hashlib.sha256,
        ).digest()
        return digest.hex()

    def _login_code(self, challenge_id: UUID) -> str:
        digest = hmac.new(
            self._key,
            f"login-code-value:{challenge_id}".encode("utf-8"),
            hashlib.sha256,
        ).digest()
        return f"{int.from_bytes(digest[:8], 'big') % 1_000_000:06d}"

    def _keyed_hash(self, value: str) -> bytes:
        return hmac.new(self._key, value.encode("utf-8"), hashlib.sha256).digest()

    def _session_token_hash(self, token: str) -> bytes:
        if not isinstance(token, str) or not token.strip():
            raise PermissionError("authentication.failed")
        return self._keyed_hash(f"session-token:{token}")
