"""Optional, request-scoped MCP client for a dedicated trusted finance service."""
from contextlib import asynccontextmanager
from urllib.parse import urlsplit

from .contract import INPUTS


class FinancePeer:
    """Private process hop only. Never accept a URL or an identity from tool arguments."""

    def __init__(self, url: str, *, transport=None):
        parsed = urlsplit(url)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
                or parsed.query or parsed.fragment):
            raise ValueError("invalid_finance_endpoint")
        self._url = url
        self._transport = transport

    @asynccontextmanager
    async def _session(self, envelope):
        import httpx
        from mcp import ClientSession
        from mcp.client.streamable_http import streamable_http_client

        if not isinstance(envelope, str) or not envelope:
            raise PermissionError("access_denied")
        async with httpx.AsyncClient(transport=self._transport, trust_env=False, follow_redirects=False,
                                     timeout=10, headers={"Authorization": "Bearer " + envelope}) as http:
            async with streamable_http_client(self._url, http_client=http) as (rx, tx, _):
                async with ClientSession(rx, tx) as session:
                    await session.initialize()
                    yield session

    async def list_tools(self, context_envelope):
        async with self._session(context_envelope) as session:
            return [{"name": tool.name} for tool in (await session.list_tools()).tools if tool.name in INPUTS]

    async def call_tool(self, name, arguments, context_envelope):
        if name not in INPUTS:
            raise PermissionError("access_denied")
        async with self._session(context_envelope) as session:
            result = await session.call_tool(name, arguments)
            return result.model_dump(by_alias=True, exclude_none=True)
