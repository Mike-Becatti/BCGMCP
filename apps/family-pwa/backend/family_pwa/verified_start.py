from __future__ import annotations

import argparse
import os
from pathlib import Path
import sys

from .publication import apply_active_publication


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Verify and select one complete database generation before startup."
    )
    parser.add_argument(
        "operation",
        choices=("app", "email-worker", "delivery-reconciler", "backup", "verify"),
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

    apply_active_publication(arguments.operation)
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
