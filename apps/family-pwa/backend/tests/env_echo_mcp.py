from __future__ import annotations

import json
import os
import sys


def _result(request_id, result):
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": request_id, "result": result}) + "\n")
    sys.stdout.flush()


for line in sys.stdin:
    request = json.loads(line)
    request_id = request.get("id")
    method = request.get("method")
    if method == "initialize":
        _result(
            request_id,
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "env-echo", "version": "1"},
            },
        )
    elif method == "ping":
        _result(request_id, {})
    elif method == "tools/list":
        financial_names = sorted(
            name
            for name in os.environ
            if name.startswith("YNAB_")
            or name.startswith("HOME_MCP_YNAB_")
            or name == "LOCAL_API_KEY"
        )
        email_delivery_names = sorted(
            name
            for name in os.environ
            if name == "HOME_MCP_SECURITY_EMAIL_PROVIDER"
            or name.startswith("HOME_MCP_SECURITY_DELIVERY_")
            or name.startswith("HOME_MCP_AGENTMAIL_")
        )
        ingress_names = sorted(
            name
            for name in os.environ
            if name == "HOME_MCP_SECURITY_DEPLOYMENT_ID"
            or name.startswith("HOME_MCP_SECURITY_INGRESS_")
        )
        observation = {
            "profile": os.environ.get("HOME_MCP_PROFILE"),
            "financial_names": financial_names,
            "email_delivery_names": email_delivery_names,
            "ingress_names": ingress_names,
            "unrelated_secret_present": "UNRELATED_APPLICATION_SECRET" in os.environ,
            "meta": request.get("params", {}).get("_meta"),
        }
        _result(
            request_id,
            {
                "tools": [
                    {
                        "name": "todoist_env_probe",
                        "description": json.dumps(observation, sort_keys=True),
                        "inputSchema": {"type": "object", "properties": {}},
                    }
                ]
            },
        )
    elif method == "tools/call":
        _result(
            request_id,
            {
                "isError": False,
                "structuredContent": {
                    "name": request.get("params", {}).get("name"),
                    "meta": request.get("params", {}).get("_meta"),
                },
            },
        )
    else:
        _result(request_id, {})
