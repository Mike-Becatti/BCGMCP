from __future__ import annotations

from dataclasses import FrozenInstanceError
from pathlib import Path
import sqlite3
import unittest
from uuid import uuid4

import home_mcp_server.security as security
from home_mcp_server.security import SecretReference, SecretValue

from .helpers import make_context, make_descriptor


class ContractTests(unittest.TestCase):
    def test_request_context_and_annotations_are_immutable(self):
        context = make_context()
        with self.assertRaises(FrozenInstanceError):
            context.client_id = "forged"

        descriptor = make_descriptor(annotations={"readOnlyHint": True})
        with self.assertRaises(TypeError):
            descriptor.annotations["readOnlyHint"] = False

    def test_secret_value_is_redacted(self):
        secret = SecretValue(b"synthetic-secret")
        self.assertEqual(str(secret), "<redacted>")
        self.assertNotIn("synthetic", repr(secret))
        self.assertEqual(secret.reveal(), b"synthetic-secret")

    def test_secret_reference_has_one_owner(self):
        with self.assertRaisesRegex(ValueError, "one principal"):
            SecretReference("vault", "secret-1", 1, uuid4(), uuid4())


class MigrationTests(unittest.TestCase):
    def test_initial_sqlite_schema_is_complete_and_executable(self):
        package_directory = Path(security.__file__).resolve().parent
        migrations = sorted((package_directory / "migrations").glob("[0-9][0-9][0-9][0-9]_*.sql"))

        connection = sqlite3.connect(":memory:")
        self.addCleanup(connection.close)
        for migration in migrations:
            connection.executescript(migration.read_text(encoding="utf-8"))
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        required = {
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
        self.assertTrue(required.issubset(tables))
        self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 8)
        self.assertEqual(
            [row[0] for row in connection.execute("SELECT version FROM security_schema_versions ORDER BY version")],
            [1, 2, 3, 4, 5, 6, 7, 8],
        )
        self.assertEqual(connection.execute("PRAGMA foreign_keys").fetchone()[0], 1)
        role_pk = [
            row[1]
            for row in sorted(
                connection.execute("PRAGMA table_info(role_permissions)"),
                key=lambda row: row[5] or 99,
            )
            if row[5]
        ]
        override_pk = [
            row[1]
            for row in sorted(
                connection.execute("PRAGMA table_info(permission_overrides)"),
                key=lambda row: row[5] or 99,
            )
            if row[5]
        ]
        self.assertEqual(role_pk, ["household_id", "policy_version", "id"])
        self.assertEqual(override_pk, ["household_id", "policy_version", "id"])

        delivery = sqlite3.connect(":memory:")
        self.addCleanup(delivery.close)
        for migration in sorted(
            (package_directory / "delivery_migrations").glob("[0-9][0-9][0-9][0-9]_*.sql")
        ):
            delivery.executescript(migration.read_text(encoding="utf-8"))
        delivery_tables = {
            row[0]
            for row in delivery.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        self.assertEqual(
            delivery_tables,
            {
                "delivery_schema_versions",
                "email_deliveries",
                "delivery_restore_sanitizations",
            },
        )
        self.assertEqual(delivery.execute("PRAGMA user_version").fetchone()[0], 1)

    def test_schema_does_not_define_plaintext_code_token_or_secret_columns(self):
        package_directory = Path(security.__file__).resolve().parent
        sql = "\n".join(
            migration.read_text(encoding="utf-8")
            for migration in sorted(
                (package_directory / "migrations").glob("[0-9][0-9][0-9][0-9]_*.sql")
            )
        ).lower()
        forbidden = ("plaintext_code", "session_token text", "secret_value", "ynab_pat")
        for value in forbidden:
            self.assertNotIn(value, sql)


if __name__ == "__main__":
    unittest.main()
