from __future__ import annotations

from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from home_mcp_server.security.bootstrap import (
    initialize_security_stores,
    initialize_security_stores_from_environment,
)
from home_mcp_server.security.sqlite_store import SqliteSecurityStore

from .test_durable_security import KEY, make_config
from .test_email_outbox import DELIVERY_KEY


class SecurityStoreBootstrapTests(unittest.TestCase):
    def _inputs(self, root: Path, *, policy_version: int = 1) -> dict[str, Path]:
        policy = root / "policy.json"
        context_key = root / "context.key"
        delivery_key = root / "delivery.key"
        _write_policy(policy, policy_version=policy_version)
        context_key.write_bytes(KEY)
        delivery_key.write_bytes(DELIVERY_KEY)
        delivery_key.chmod(stat.S_IREAD)
        self.addCleanup(
            lambda: delivery_key.chmod(stat.S_IWRITE) if delivery_key.exists() else None
        )
        return {
            "canonical_database": (root / "canonical.sqlite3").resolve(),
            "delivery_database": (root / "delivery.sqlite3").resolve(),
            "policy_file": policy.resolve(),
            "context_key_file": context_key.resolve(),
            "delivery_key_file": delivery_key.resolve(),
        }

    def test_bootstrap_is_narrow_idempotent_and_seeds_policy(self):
        with tempfile.TemporaryDirectory() as directory:
            inputs = self._inputs(Path(directory))
            with (
                patch.object(
                    SqliteSecurityStore,
                    "_recover_incomplete_proposals",
                    side_effect=AssertionError("operational recovery must not run"),
                ),
                patch.object(
                    SqliteSecurityStore,
                    "purge_audit",
                    side_effect=AssertionError("operational audit work must not run"),
                ),
                patch(
                    "home_mcp_server.security.ingress.load_ingress_key_ring",
                    side_effect=AssertionError("ingress key must not load"),
                ),
                patch(
                    "socket.create_connection",
                    side_effect=AssertionError("network access is forbidden"),
                ),
                patch.dict(
                    os.environ,
                    {
                        "HOME_MCP_SECURITY_INGRESS_KEYRING_FILE": "missing-ingress-keyring",
                        "HOME_MCP_SECURITY_EMAIL_PROVIDER": "forbidden:provider",
                        "AGENTMAIL_API_KEY_FILE": "missing-agentmail-key",
                    },
                ),
            ):
                first = initialize_security_stores(**inputs)
                second = initialize_security_stores(**inputs)

            self.assertEqual(first, second)
            self.assertEqual(first.canonical_schema_version, 7)
            self.assertEqual(first.delivery_schema_version, 1)
            self.assertEqual(first.policy_version, 1)
            with closing(sqlite3.connect(inputs["canonical_database"])) as database:
                self.assertEqual(database.execute("SELECT COUNT(*) FROM principals").fetchone()[0], 1)
                self.assertEqual(database.execute("SELECT COUNT(*) FROM role_permissions").fetchone()[0], 1)
                for table in (
                    "sessions",
                    "login_challenges",
                    "mutation_proposals",
                    "audit_events",
                    "email_delivery_outbox",
                    "ingress_assertion_nonces",
                ):
                    self.assertEqual(
                        database.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0],
                        0,
                    )
            with closing(sqlite3.connect(inputs["delivery_database"])) as database:
                self.assertEqual(database.execute("SELECT COUNT(*) FROM email_deliveries").fetchone()[0], 0)

    def test_environment_adapter_requires_only_offline_inputs(self):
        with tempfile.TemporaryDirectory() as directory:
            inputs = self._inputs(Path(directory))
            environment = {
                "HOME_MCP_SECURITY_DATABASE": str(inputs["canonical_database"]),
                "HOME_MCP_SECURITY_DELIVERY_DATABASE": str(inputs["delivery_database"]),
                "HOME_MCP_SECURITY_POLICY_FILE": str(inputs["policy_file"]),
                "HOME_MCP_SECURITY_CONTEXT_KEY_FILE": str(inputs["context_key_file"]),
                "HOME_MCP_SECURITY_DELIVERY_KEY_FILE": str(inputs["delivery_key_file"]),
            }
            with patch.dict(os.environ, environment, clear=True):
                result = initialize_security_stores_from_environment()
            self.assertEqual((result.canonical_schema_version, result.delivery_schema_version), (7, 1))

    def test_distinct_databases_and_key_domains_are_required(self):
        with tempfile.TemporaryDirectory() as directory:
            inputs = self._inputs(Path(directory))
            same_database = dict(inputs)
            same_database["delivery_database"] = inputs["canonical_database"]
            with self.assertRaisesRegex(ValueError, "separate files"):
                initialize_security_stores(**same_database)

            inputs["delivery_key_file"].chmod(stat.S_IWRITE)
            inputs["delivery_key_file"].write_bytes(KEY)
            inputs["delivery_key_file"].chmod(stat.S_IREAD)
            with self.assertRaisesRegex(ValueError, "keys must be distinct"):
                initialize_security_stores(**inputs)

    def test_concurrent_bootstrap_is_idempotent(self):
        with tempfile.TemporaryDirectory() as directory:
            inputs = self._inputs(Path(directory))
            barrier = threading.Barrier(4)
            failures: list[BaseException] = []

            def run() -> None:
                try:
                    barrier.wait()
                    initialize_security_stores(**inputs)
                except BaseException as exc:  # pragma: no cover - asserted below
                    failures.append(exc)

            threads = [threading.Thread(target=run) for _ in range(4)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=20)
            self.assertFalse(any(thread.is_alive() for thread in threads))
            self.assertEqual(failures, [])

    def test_concurrent_cli_processes_share_migration_locks(self):
        with tempfile.TemporaryDirectory() as directory:
            inputs = self._inputs(Path(directory))
            environment = os.environ.copy()
            environment.update(
                {
                    "HOME_MCP_SECURITY_DATABASE": str(inputs["canonical_database"]),
                    "HOME_MCP_SECURITY_DELIVERY_DATABASE": str(inputs["delivery_database"]),
                    "HOME_MCP_SECURITY_POLICY_FILE": str(inputs["policy_file"]),
                    "HOME_MCP_SECURITY_CONTEXT_KEY_FILE": str(inputs["context_key_file"]),
                    "HOME_MCP_SECURITY_DELIVERY_KEY_FILE": str(inputs["delivery_key_file"]),
                }
            )
            root = Path(__file__).resolve().parents[2]
            processes = [
                subprocess.Popen(
                    [sys.executable, "-m", "home_mcp_server.security.bootstrap"],
                    cwd=root,
                    env=environment,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                for _ in range(2)
            ]
            results = [process.communicate(timeout=30) for process in processes]
            self.assertEqual(
                [process.returncode for process in processes],
                [0, 0],
                msg=repr(results),
            )
            self.assertTrue(
                all("Initialized security stores" in stdout for stdout, _ in results)
            )
            self.assertEqual([stderr for _, stderr in results], ["", ""])

    def test_policy_upgrade_reuses_stable_rule_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            inputs = self._inputs(root)
            initialize_security_stores(**inputs)
            payload = json.loads(inputs["policy_file"].read_text(encoding="utf-8"))
            payload["household"]["policy_version"] = 2
            inputs["policy_file"].write_text(json.dumps(payload), encoding="utf-8")
            result = initialize_security_stores(**inputs)
            self.assertEqual(result.policy_version, 2)
            with closing(sqlite3.connect(inputs["canonical_database"])) as database:
                versions = database.execute(
                    "SELECT version FROM policy_versions ORDER BY version"
                ).fetchall()
                rule_versions = database.execute(
                    "SELECT policy_version FROM role_permissions ORDER BY policy_version"
                ).fetchall()
            self.assertEqual(versions, [(1,), (2,)])
            self.assertEqual(rule_versions, [(1,), (2,)])

    def test_future_and_incomplete_schemas_fail_closed(self):
        scenarios = (
            ("canonical", 999, False, "Unsupported canonical"),
            ("canonical", 6, True, "incomplete schema"),
            ("delivery", 999, False, "Unsupported delivery"),
            ("delivery", 1, True, "incomplete schema"),
        )
        for database_name, version, create_version_table, message in scenarios:
            with self.subTest(database=database_name, version=version), tempfile.TemporaryDirectory() as directory:
                inputs = self._inputs(Path(directory))
                path = inputs[f"{database_name}_database"]
                with closing(sqlite3.connect(path)) as database:
                    if create_version_table:
                        table = (
                            "security_schema_versions"
                            if database_name == "canonical"
                            else "delivery_schema_versions"
                        )
                        database.execute(
                            f"CREATE TABLE {table}(version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)"
                        )
                        database.execute(
                            f"INSERT INTO {table}(version,applied_at) VALUES(?,?)",
                            (version, "synthetic"),
                        )
                    database.execute(f"PRAGMA user_version={version}")
                with self.assertRaisesRegex(ValueError, message):
                    initialize_security_stores(**inputs)

    def test_malformed_database_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            inputs = self._inputs(Path(directory))
            inputs["canonical_database"].write_bytes(b"not-a-sqlite-database")
            with self.assertRaises(sqlite3.DatabaseError):
                initialize_security_stores(**inputs)

    def test_unversioned_partial_databases_fail_closed(self):
        for database_name in ("canonical", "delivery"):
            with self.subTest(database=database_name), tempfile.TemporaryDirectory() as directory:
                inputs = self._inputs(Path(directory))
                path = inputs[f"{database_name}_database"]
                with closing(sqlite3.connect(path)) as database:
                    database.execute("CREATE TABLE orphaned_state(value TEXT)")
                with self.assertRaisesRegex(ValueError, "incomplete schema version"):
                    initialize_security_stores(**inputs)


def _write_policy(path: Path, *, policy_version: int) -> None:
    config = make_config()
    descriptor = config.descriptors.list()[0]
    member = config.members[0]
    rule = config.policy.rules[0]
    path.write_text(
        json.dumps(
            {
                "household": {
                    "id": str(config.household_id),
                    "name": config.household_name,
                    "policy_version": policy_version,
                },
                "members": [
                    {
                        "principal_id": str(member.principal_id),
                        "membership_id": str(member.membership_id),
                        "login": member.login,
                        "display_name": member.display_name,
                        "role": member.role.value,
                        "session_version": member.session_version,
                        "active": member.active,
                        "tailscale_subject": member.tailscale_subject,
                        "tailscale_login": member.tailscale_login,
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


if __name__ == "__main__":
    unittest.main()
