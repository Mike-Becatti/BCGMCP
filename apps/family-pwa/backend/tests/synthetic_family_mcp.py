"""Test-only launcher that redirects Todoist HTTP to a local synthetic server."""
from __future__ import annotations

import os
import sys

from home_mcp_server import todoist


synthetic_url = sys.argv[1] if len(sys.argv) > 1 else os.environ.get(
    "HOME_PWA_TEST_TODOIST_URL"
)
if not synthetic_url:
    raise RuntimeError("HOME_PWA_TEST_TODOIST_URL is required for this test launcher.")
todoist.TODOIST_API_URL = synthetic_url.rstrip("/")

from home_mcp_server.server import main


if __name__ == "__main__":
    main()
