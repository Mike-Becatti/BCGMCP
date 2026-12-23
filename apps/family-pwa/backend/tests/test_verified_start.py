"""Current-schema source init: TEMP data, explicit OS boundaries, no providers."""
from contextlib import ExitStack, redirect_stdout, contextmanager, closing
import io
import os
from pathlib import Path
import sqlite3
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from family_pwa import verified_start as start
from family_pwa.publication import ActivePublication


FACTORY = "home_mcp_server.security.factories:create_mcp_security_runtime"


@contextmanager
def _database(path):
    with closing(sqlite3.connect(path)) as database:
        with database:
            yield database


class SourceReadInitTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.paths = {name: self.root / (name + ".sqlite3")
                      for name in ("family_pwa", "canonical_security", "email_delivery")}
        for name, version in (("family_pwa", 3), ("canonical_security", 8), ("email_delivery", 1)):
            with _database(self.paths[name]) as database:
                database.execute(f"PRAGMA user_version={version}")
                if name == "family_pwa":
                    for table in ("conversations", "messages", "pending_actions", "task_action_ui"):
                        database.execute(f"CREATE TABLE {table}(id TEXT, status TEXT, local_state TEXT)")
                else:
                    table = "security_schema_versions" if name == "canonical_security" else "delivery_schema_versions"
                    database.execute(f"CREATE TABLE {table}(version INTEGER PRIMARY KEY)")
                    database.executemany(f"INSERT INTO {table} VALUES(?)", ((v,) for v in range(1, version + 1)))
                    if name == "email_delivery":
                        database.execute("CREATE TABLE email_deliveries(id TEXT, state TEXT)")
                        database.execute("CREATE TABLE delivery_restore_sanitizations(id TEXT)")
                    else:
                        database.execute("CREATE TABLE mutation_proposals(id TEXT, state TEXT)")
        self.selected = ActivePublication("1" * 32, self.paths)
        self.stack.enter_context(patch.object(start, "sys", SimpleNamespace(platform="linux", argv=["verified_start", "source-read-init"])))
        self.stack.enter_context(patch("sys.argv", ["verified_start", "source-read-init"]))
        self.stack.enter_context(patch.object(start.os, "geteuid", return_value=10001, create=True))
        self.stack.enter_context(patch.object(start.os, "getegid", return_value=10001, create=True))
        self.stack.enter_context(patch.dict(os.environ, {
            "HOME_MCP_PROFILE": "family", "HOME_MCP_SECURITY_FACTORY": FACTORY,
            "HOME_MCP_GOOGLE_READS": "read-only", "HOME_MCP_HA_READS": "off",
        }, clear=True))

    def test_main_selects_app_before_public_runtime_and_stops(self):
        calls = []
        with patch.object(start, "apply_active_publication", side_effect=lambda role: calls.append(("guard", role)) or self.selected), \
                patch("home_mcp_server.runtime.load_family_runtime", side_effect=lambda *args: calls.append(("runtime", *args))), \
                redirect_stdout(io.StringIO()) as output:
            start.main()
        self.assertEqual(calls, [("guard", "app"), ("runtime", FACTORY, str(self.paths["canonical_security"]))])
        self.assertEqual(output.getvalue(), "source_runtime_initialized_NOT_ready\n")

    def test_publication_failure_never_enters_init(self):
        with patch.object(start, "apply_active_publication", side_effect=SystemExit("synthetic guard failure")) as guard, \
                patch.object(start, "_source_read_init") as initialize:
            with self.assertRaisesRegex(SystemExit, "guard failure"):
                start.main()
        guard.assert_called_once_with("app")
        initialize.assert_not_called()

    def test_read_only_check_accepts_old_off_profile_without_runtime_or_writes(self):
        for google in ("off", "read-only"):
            before = {name: path.read_bytes() for name, path in self.paths.items()}
            with self.subTest(google=google), patch.dict(os.environ, {"HOME_MCP_GOOGLE_READS": google}), \
                    patch("sys.argv", ["verified_start", "source-read-check"]), \
                    patch.object(start, "apply_active_publication", return_value=self.selected) as guard, \
                    patch("home_mcp_server.runtime.load_family_runtime") as runtime, redirect_stdout(io.StringIO()) as output:
                start.main()
                guard.assert_called_once_with("app")
                runtime.assert_not_called()
                self.assertEqual(output.getvalue(), "source_stores_checked_NOT_ready\n")
            self.assertEqual(before, {name: path.read_bytes() for name, path in self.paths.items()})

    def test_read_only_check_unknown_history_fails_before_any_runtime(self):
        with _database(self.paths["canonical_security"]) as database:
            database.execute("PRAGMA user_version=7")
        with patch.dict(os.environ, {"HOME_MCP_GOOGLE_READS": "off"}), \
                patch("sys.argv", ["verified_start", "source-read-check"]), \
                patch.object(start, "apply_active_publication", return_value=self.selected), \
                patch("home_mcp_server.runtime.load_family_runtime") as runtime, redirect_stdout(io.StringIO()) as output:
            with self.assertRaisesRegex(SystemExit, "current schemas"): start.main()
        runtime.assert_not_called()
        self.assertEqual(output.getvalue(), "")

    def test_read_only_check_blocks_each_inflight_state_without_dispatch(self):
        for name, table, column, value in (("canonical_security","mutation_proposals","state","claimed"),
                ("canonical_security","mutation_proposals","state","executing"),
                ("family_pwa","pending_actions","status","submitted"),
                ("family_pwa","task_action_ui","local_state","submitted"),
                ("email_delivery","email_deliveries","state","executing")):
            with self.subTest(table=table,value=value):
                with _database(self.paths[name]) as database: database.execute(f"INSERT INTO {table}({column}) VALUES(?)",(value,))
                with patch("home_mcp_server.runtime.load_family_runtime") as runtime, redirect_stdout(io.StringIO()) as output:
                    with self.assertRaisesRegex(SystemExit,"in flight"): start._source_read_check(self.selected)
                    runtime.assert_not_called()
                    self.assertEqual(output.getvalue(),"")
                with _database(self.paths[name]) as database: database.execute(f"DELETE FROM {table}")

    def test_invalid_source_cli_modifiers_never_select_publication(self):
        for arguments in (("source-read-init", "--once"), ("source-read-init", "app")):
            with self.subTest(arguments=arguments), patch("sys.argv", ["verified_start", *arguments]), \
                    patch.object(start, "apply_active_publication") as guard, patch("sys.stderr", io.StringIO()):
                with self.assertRaises(SystemExit): start.main()
                guard.assert_not_called()

    def test_missing_pwa_or_delivery_tables_never_seeds(self):
        for name, table in (("family_pwa", "task_action_ui"), ("email_delivery", "email_deliveries")):
            with self.subTest(name=name):
                with _database(self.paths[name]) as database: database.execute(f"DROP TABLE {table}")
                with patch("home_mcp_server.runtime.load_family_runtime") as runtime:
                    with self.assertRaisesRegex(SystemExit, "current schemas"): start._source_read_init(self.selected)
                    runtime.assert_not_called()
                with _database(self.paths[name]) as database: database.execute(f"CREATE TABLE {table}(id TEXT)")

    def test_unknown_current_versions_never_migrate_or_seed(self):
        for name, version in (("canonical_security", 7), ("canonical_security", 9), ("family_pwa", 2), ("email_delivery", 2)):
            with self.subTest(name=name, version=version):
                with _database(self.paths[name]) as database:
                    old = database.execute("PRAGMA user_version").fetchone()[0]
                    database.execute(f"PRAGMA user_version={version}")
                before = {key: path.read_bytes() for key, path in self.paths.items()}
                with patch("home_mcp_server.runtime.load_family_runtime") as runtime:
                    with self.assertRaisesRegex(SystemExit, "current schemas"):
                        start._source_read_init(self.selected)
                    runtime.assert_not_called()
                self.assertEqual(before, {key: path.read_bytes() for key, path in self.paths.items()})
                with _database(self.paths[name]) as database:
                    database.execute(f"PRAGMA user_version={old}")

    def test_incomplete_or_extra_history_never_seeds(self):
        for fault in ("gap", "extra", "missing"):
            with self.subTest(fault=fault):
                with _database(self.paths["canonical_security"]) as database:
                    database.execute("DROP TABLE security_schema_versions")
                    if fault != "missing":
                        database.execute("CREATE TABLE security_schema_versions(version INTEGER PRIMARY KEY)")
                        values = [v for v in range(1, 9) if fault != "gap" or v != 4]
                        if fault == "extra": values += list(range(9, 30))
                        database.executemany("INSERT INTO security_schema_versions VALUES(?)", ((v,) for v in values))
                with patch("home_mcp_server.runtime.load_family_runtime") as runtime:
                    with self.assertRaisesRegex(SystemExit, "current schemas"):
                        start._source_read_init(self.selected)
                    runtime.assert_not_called()
                if fault == "missing": break

    def test_unsigned_missing_and_duplicate_selection_rejects(self):
        for selected in (ActivePublication(None, self.paths),
                         ActivePublication("1" * 32, {"family_pwa": self.paths["family_pwa"]}),
                         ActivePublication("1" * 32, {**self.paths, "email_delivery": self.paths["canonical_security"]}),
                         ActivePublication("1" * 32, {**self.paths, "email_delivery": self.root / "absent.sqlite3"})):
            with self.subTest(selected=selected.generation), patch("home_mcp_server.runtime.load_family_runtime") as runtime:
                with self.assertRaises(SystemExit): start._source_read_init(selected)
                runtime.assert_not_called()
        self.assertFalse((self.root / "absent.sqlite3").exists())

    def test_normal_uid_gid_canonical_and_feature_gates(self):
        for fault in ("uid", "gid", "factory", "off", "profile", "ha"):
            with self.subTest(fault=fault), ExitStack() as stack:
                if fault in {"uid", "gid"}:
                    stack.enter_context(patch.object(start.os, "geteuid" if fault == "uid" else "getegid", return_value=0))
                else:
                    key = {"factory": "HOME_MCP_SECURITY_FACTORY", "off": "HOME_MCP_GOOGLE_READS", "profile": "HOME_MCP_PROFILE", "ha": "HOME_MCP_HA_READS"}[fault]
                    stack.enter_context(patch.dict(os.environ, {key: "off" if fault == "off" else "untrusted"}))
                runtime = stack.enter_context(patch("home_mcp_server.runtime.load_family_runtime"))
                with self.assertRaisesRegex(SystemExit, "normal-user"): start._source_read_init(self.selected)
                runtime.assert_not_called()

    def test_future_packaged_chain_rejects_before_factory(self):
        package = self.root / "future-public-package"
        for folder, count in (("migrations", 9), ("delivery_migrations", 1)):
            (package / folder).mkdir(parents=True)
            for number in range(1, count + 1):
                (package / folder / f"{number:04d}_public_dummy.sql").write_text("-- public fixture")
        with patch("importlib.resources.files", return_value=package), patch("home_mcp_server.runtime.load_family_runtime") as runtime:
            with self.assertRaisesRegex(SystemExit, "current migration chain"): start._source_read_init(self.selected)
            runtime.assert_not_called()

    def test_later_failure_does_not_announce_ready_or_retry(self):
        with patch("home_mcp_server.runtime.load_family_runtime", side_effect=ValueError("synthetic later failure")) as runtime, redirect_stdout(io.StringIO()) as output:
            with self.assertRaisesRegex(ValueError, "later failure"): start._source_read_init(self.selected)
        runtime.assert_called_once()
        self.assertEqual(output.getvalue(), "")

    def test_actual_canonical_27_factory_policy_seed_and_session_revocation(self):
        # Existing public Root fixture executes real factory/SQLite but substitutes
        # source file/wire boundaries. No old fixture test methods are rerun.
        from tests.test_source_read_runtime import SourceReadRuntimeTests
        fixture = SourceReadRuntimeTests("runTest")
        fixture.setUp()
        try:
            fixture.policy["household"]["policy_version"] = 2
            fixture.write_policy()
            selected = ActivePublication("1" * 32, {**self.paths, "canonical_security": fixture.database})
            # The fixture changes synthetic environment only; restore required
            # operation flags without substituting canonical authorization.
            with patch.dict(os.environ, {"HOME_MCP_PROFILE": "family", "HOME_MCP_SECURITY_FACTORY": FACTORY, "HOME_MCP_HA_READS": "off"}), redirect_stdout(io.StringIO()) as output:
                start._source_read_init(selected)
            self.assertEqual(output.getvalue(), "source_runtime_initialized_NOT_ready\n")
            with _database(fixture.database) as database:
                self.assertEqual(database.execute("SELECT COUNT(*) FROM tool_descriptors WHERE active=1").fetchone()[0], 27)
                self.assertEqual(database.execute("SELECT policy_version FROM households").fetchone()[0], 2)
                self.assertGreaterEqual(database.execute("SELECT COUNT(*) FROM sessions WHERE revoked_at IS NOT NULL").fetchone()[0], 1)
            self.assertEqual(fixture.fixture.reads, [])
            self.assertEqual(fixture.secret_reads, [])
            self.assertEqual(fixture.fixture.wire.calls, [])
        finally:
            fixture.doCleanups()


if __name__ == "__main__":
    unittest.main()
