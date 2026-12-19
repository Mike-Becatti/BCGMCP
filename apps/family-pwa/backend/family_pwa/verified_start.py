from __future__ import annotations

import argparse
from contextlib import closing
import os
from pathlib import Path
import sqlite3
import sys

from .publication import apply_active_publication


def _source_read_preflight(publication, *, require_google: bool) -> str:
    """Read-only current-schema check; the flag is internal, never a permit."""
    factory = "home_mcp_server.security.factories:create_mcp_security_runtime"
    if (sys.platform != "linux" or not hasattr(os, "geteuid")
            or os.geteuid() != 10001 or os.getegid() != 10001
            or os.getenv("HOME_MCP_PROFILE") != "family"
            or os.getenv("HOME_MCP_SECURITY_FACTORY") != factory
            or os.getenv("HOME_MCP_GOOGLE_READS", "off") not in {"off", "read-only"}
            or require_google and os.getenv("HOME_MCP_GOOGLE_READS", "off") != "read-only"
            or os.getenv("HOME_MCP_HA_READS", "off") not in {"off", "read-only"}):
        raise SystemExit("Source initialization requires the canonical normal-user family profile.")
    # Check the installed PUBLIC migration chain too: a future Root image must
    # not turn this current-schema-only operation into an implicit migration.
    from importlib.resources import files

    package = files("home_mcp_server.security")
    expected = {"family_pwa": 3, "canonical_security": 8, "email_delivery": 1}
    for directory, last in (("migrations", 8), ("delivery_migrations", 1)):
        names = [entry.name for entry in (package / directory).iterdir()
                 if entry.name.endswith(".sql")]
        if (len(names) != last or sorted(name.split("_", 1)[0] for name in names)
                != [f"{number:04d}" for number in range(1, last + 1)]):
            raise SystemExit("Source initialization requires the reviewed current migration chain.")
    if (set(publication.paths) != set(expected)
            or not isinstance(publication.generation, str) or len(publication.generation) != 32
            or any(char not in "0123456789abcdef" for char in publication.generation)):
        raise SystemExit("Source initialization database selection is incomplete.")
    try:
        if len({path.resolve() for path in publication.paths.values()}) != 3:
            raise ValueError("selection")
        for name, version in expected.items():
            path = publication.paths[name]
            if not isinstance(path, Path) or not path.is_absolute() or not path.is_file():
                raise ValueError("selection")
            # No immutable=1: real existing WAL must remain visible.
            with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as database:
                database.execute("PRAGMA query_only=ON")
                if database.execute("PRAGMA user_version").fetchone()[0] != version:
                    raise ValueError("version")
                if name == "family_pwa":
                    tables = {row[0] for row in database.execute(
                        "SELECT name FROM sqlite_master WHERE type='table' AND name IN "
                        "('conversations','messages','pending_actions','task_action_ui')")}
                    if len(tables) != 4:
                        raise ValueError("schema")
                else:
                    table = "security_schema_versions" if name == "canonical_security" else "delivery_schema_versions"
                    rows = database.execute(f"SELECT version FROM {table} ORDER BY version LIMIT 10").fetchall()
                    if [row[0] for row in rows] != list(range(1, version + 1)):
                        raise ValueError("history")
                    if name == "email_delivery":
                        tables = database.execute(
                            "SELECT name FROM sqlite_master WHERE type='table' AND name IN "
                            "('delivery_schema_versions','email_deliveries','delivery_restore_sanitizations')").fetchall()
                        if len(tables) != 3:
                            raise ValueError("schema")
    except Exception:
        pass
    else:
        return factory
    raise SystemExit("Source initialization requires existing current schemas and complete history.")


def _source_read_init(publication) -> None:
    """Explicit stopped-window canonical seed, never migration or readiness."""
    factory = _source_read_preflight(publication, require_google=True)
    # Canonical descriptor/resolver checks precede Store. A later failure may
    # leave matching policy seeded/sessions revoked: remain stopped, no Ready.
    from home_mcp_server.runtime import load_family_runtime

    load_family_runtime(factory, str(publication.paths["canonical_security"]))
    print("source_runtime_initialized_NOT_ready")


def _source_read_check(publication) -> None:
    _source_read_preflight(publication, require_google=False)
    queries = {
        "canonical_security": ("SELECT 1 FROM mutation_proposals WHERE state IN ('claimed','executing') LIMIT 1",),
        "family_pwa": ("SELECT 1 FROM pending_actions WHERE status='submitted' LIMIT 1",
                       "SELECT 1 FROM task_action_ui WHERE local_state='submitted' LIMIT 1"),
        "email_delivery": ("SELECT 1 FROM email_deliveries WHERE state IN ('claimed','executing') LIMIT 1",),
    }
    try:
        for name, statements in queries.items():
            with closing(sqlite3.connect(publication.paths[name].as_uri() + "?mode=ro", uri=True)) as database:
                database.execute("PRAGMA query_only=ON")
                if any(database.execute(statement).fetchone() is not None for statement in statements):
                    raise ValueError("active work")
    except Exception:
        pass
    else:
        print("source_stores_checked_NOT_ready")
        return
    raise SystemExit("Source check is unavailable while work is in flight or metadata cannot be read.")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Verify and select one complete database generation before startup."
    )
    parser.add_argument(
        "operation",
        choices=("app", "email-worker", "delivery-reconciler", "backup", "verify", "source-read-init", "source-read-check"),
    )
    parser.add_argument(
        "role",
        nargs="?",
        choices=("app", "email-worker", "delivery-reconciler", "backup"),
    )
    parser.add_argument("--once", action="store_true")
    arguments = parser.parse_args()
    if arguments.once and arguments.operation not in {"email-worker", "delivery-reconciler"}:
        parser.error("--once is limited to email-worker and delivery-reconciler")
    if arguments.operation == "verify":
        if arguments.role is None:
            parser.error("verify requires a role")
        apply_active_publication(arguments.role, health=True)
        if arguments.role == "email-worker":
            recipients = os.getenv(
                "HOME_MCP_SECURITY_DELIVERY_RECIPIENTS_FILE", ""
            ).strip()
            if not recipients or not Path(recipients).is_file():
                raise SystemExit("Email worker recipient directory is unavailable.")
        os.kill(1, 0)
        return
    if arguments.role is not None:
        parser.error("role is accepted only with verify")

    publication = apply_active_publication("app" if arguments.operation in {"source-read-init", "source-read-check"} else arguments.operation)
    if arguments.operation == "source-read-check":
        _source_read_check(publication)
        return
    if arguments.operation == "source-read-init":
        _source_read_init(publication)
        return
    sys.argv = [sys.argv[0]] + (["--once"] if arguments.once else [])
    if arguments.operation == "app":
        import uvicorn

        uvicorn.run(
            "family_pwa.main:create_app",
            factory=True,
            host="0.0.0.0",
            port=8080,
            proxy_headers=False,
        )
    elif arguments.operation == "email-worker":
        from home_mcp_server.security.email_worker import main as worker_main

        worker_main()
    elif arguments.operation == "delivery-reconciler":
        from home_mcp_server.security.delivery_reconciler import main as reconciler_main

        reconciler_main()
    else:
        from .backup import main as backup_main

        backup_main()


if __name__ == "__main__":
    main()
