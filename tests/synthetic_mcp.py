"""Credential-free upstream MCP fixture. Never connects to a network."""
import json
import os
import sys


def tool(name):
    return {"name": name, "description": "Synthetic " + name,
            "inputSchema": {"type": "object", "properties": {"memo": {"type": "string"}}}}


for line in sys.stdin:
    request = json.loads(line)
    if "id" not in request:
        continue
    method = request["method"]
    if method == "initialize":
        result = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                  "serverInfo": {"name": "synthetic-ynab", "version": "1"}}
    elif method == "tools/list":
        if request.get("params", {}).get("cursor"):
            result = {"tools": [tool("create_transaction"), tool("delete_everything")]}
            if os.getenv("SYNTHETIC_ACCESS") == "read-only":
                result = {"tools": []}
        else:
            result = {"tools": [tool("list_plans"), tool("list_current_month")], "nextCursor": "page2"}
    elif method == "tools/call":
        params = request["params"]
        if params["arguments"].get("memo") == "error":
            result = {"isError": True, "content": [{"type": "text", "text": "Synthetic denied"}]}
        else:
            result = {"isError": False, "content": [{"type": "text", "text": "Synthetic result"}],
                      "structuredContent": {"available": -12.5, "forwarded": params}}
    else:
        result = {}
    print(json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": result}), flush=True)
