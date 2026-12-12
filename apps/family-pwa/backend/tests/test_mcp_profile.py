from pathlib import Path
import sys

import pytest

from family_pwa.mcp import StdioMcpClient
from family_pwa.mcp import McpError, PROPOSAL_META_KEY, REQUEST_CONTEXT_META_KEY


@pytest.mark.asyncio
async def test_actual_child_environment_strips_financial_credentials_and_attaches_context(monkeypatch):
    helper = Path(__file__).with_name("env_echo_mcp.py")
    monkeypatch.setenv("HOME_MCP_PROFILE", "owner")
    monkeypatch.setenv("YNAB_PAT", "secret")
    monkeypatch.setenv("YNAB_TIMEOUT_SECONDS", "99")
    monkeypatch.setenv("HOME_MCP_YNAB_BACKEND", "local")
    monkeypatch.setenv("HOME_MCP_YNAB_SCOPE_FILE", "secret.json")
    monkeypatch.setenv("HOME_MCP_YNAB_TEST_MODE", "1")
    monkeypatch.setenv("LOCAL_API_KEY", "secret")
    monkeypatch.setenv(
        "HOME_MCP_SECURITY_EMAIL_PROVIDER",
        "home_mcp_server.security.agentmail_delivery:create_agentmail_email_provider",
    )
    monkeypatch.setenv("HOME_MCP_AGENTMAIL_INBOX_ID", "synthetic@example.test")
    monkeypatch.setenv("HOME_MCP_AGENTMAIL_API_KEY_FILE", "forbidden-secret-path")
    monkeypatch.setenv("HOME_MCP_AGENTMAIL_TIMEOUT_SECONDS", "10")
    monkeypatch.setenv("HOME_MCP_SECURITY_DELIVERY_DATABASE", "forbidden-delivery.sqlite3")
    monkeypatch.setenv("HOME_MCP_SECURITY_DELIVERY_KEY_FILE", "forbidden-delivery-key")
    monkeypatch.setenv(
        "HOME_MCP_SECURITY_DELIVERY_RECIPIENTS_FILE",
        "forbidden-delivery-recipients.json",
    )
    monkeypatch.setenv(
        "HOME_MCP_SECURITY_INGRESS_KEYRING_FILE", "forbidden-ingress-keyring.json"
    )
    monkeypatch.setenv("HOME_MCP_SECURITY_DEPLOYMENT_ID", "forbidden-deployment")
    monkeypatch.setenv("HOME_MCP_SECURITY_INGRESS_ISSUER", "forbidden-issuer")
    monkeypatch.setenv("HOME_MCP_SECURITY_INGRESS_ORIGIN", "forbidden-origin")
    monkeypatch.setenv("UNRELATED_APPLICATION_SECRET", "secret")
    envelope = "opaque-canonical-envelope"
    proposal = "opaque-canonical-proposal"
    client = StdioMcpClient((sys.executable, str(helper)))
    try:
        tools = await client.list_tools(envelope)
        called = await client.call_tool("todoist_env_probe", {}, envelope, proposal)
    finally:
        await client.close()
    observed = __import__("json").loads(tools[0]["description"])
    assert observed["profile"] == "family"
    assert observed["financial_names"] == []
    assert observed["email_delivery_names"] == []
    assert observed["ingress_names"] == []
    assert observed["unrelated_secret_present"] is False
    assert observed["meta"] == {REQUEST_CONTEXT_META_KEY: envelope}
    assert called["structuredContent"]["meta"] == {
        REQUEST_CONTEXT_META_KEY: envelope,
        PROPOSAL_META_KEY: proposal,
    }
    assert all(
        isinstance(value, str) and value
        for value in called["structuredContent"]["meta"].values()
    )


@pytest.mark.asyncio
async def test_missing_canonical_context_is_rejected_before_child_start():
    client = StdioMcpClient((sys.executable, "does-not-exist.py"))
    with pytest.raises(McpError, match="non-empty opaque string"):
        await client.list_tools(None)
    with pytest.raises(McpError, match="non-empty opaque string"):
        await client.call_tool("todoist_list_daily_routines", {}, None)
    with pytest.raises(McpError, match="non-empty opaque string"):
        await client.list_tools({"forged": "claims"})
    with pytest.raises(McpError, match="proposal evidence"):
        await client.call_tool("todoist_create_daily_routine", {}, "opaque-context", "")


@pytest.mark.asyncio
async def test_forged_ynab_call_is_rejected_before_child_start():
    client = StdioMcpClient((sys.executable, "does-not-exist.py"))
    with pytest.raises(McpError, match="YNAB is not available"):
        await client.call_tool("ynab_list_plans", {}, "opaque-context")
