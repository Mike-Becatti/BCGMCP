"""Isolated bridge tests; production entry rejects this backend under the plan lock."""
import sys
from home_mcp_server.official_ynab import OfficialYnab
from home_mcp_server.server import serve

client = OfficialYnab()
try:
    serve(sys.stdin, sys.stdout, client)
finally:
    client.close()
