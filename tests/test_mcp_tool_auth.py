# INF601 - Advanced Programming in Python
# Chase Coble
# Final Project

"""
Auth gating for the six MCP tools, over the real stdio transport.

The MCP server has no DB access of its own now -- it runs on a different
machine from the deployed Django app and talks to it over HTTP with the
token as a Bearer header (see mcp_server/server.py and threatintel's
/api/ views). These tests spin up a real Django test server (live_server)
and point the MCP server subprocess at it via THREATINTEL_API_BASE_URL,
so "bad token" here really means "Django's API rejected this token with
401", not a local check.
"""

import os
import sys
from pathlib import Path

import pytest
from asgiref.sync import sync_to_async
from django.contrib.auth.models import User
from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

SERVER_PATH = str(Path(__file__).resolve().parent.parent / "mcp_server" / "server.py")
TOOL_NAMES = [
    "search_cves",
    "get_cve_detail",
    "list_watchlist",
    "add_to_watchlist",
    "get_dashboard_summary",
    "check_asset_exposure",
]


def _server_params(api_base_url):
    env = {**os.environ, "THREATINTEL_API_BASE_URL": api_base_url}
    env.pop("DJANGO_SETTINGS_MODULE", None)  # force HTTP-only: no Django bootstrap possible
    return StdioServerParameters(
        command=sys.executable,
        args=[SERVER_PATH],
        env=env,
    )

async def _call(api_base_url, tool_name, token):
    async with stdio_client(_server_params(api_base_url)) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            return await session.call_tool(tool_name, {"token": token})


@pytest.mark.anyio
@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("tool_name", TOOL_NAMES)
async def test_every_tool_rejects_a_bad_token(live_server, tool_name):
    await sync_to_async(User.objects.create_user)(username="alice", password="x")  # a real token exists, just not this one

    result = await _call(live_server.url, tool_name, "not-a-real-token")

    assert result.isError is True
    [content] = result.content
    assert content.text.endswith("invalid token")


@pytest.mark.anyio
@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("tool_name", TOOL_NAMES)
async def test_every_tool_gets_past_auth_with_a_real_token(live_server, tool_name):
    alice = await sync_to_async(User.objects.create_user)(username="alice", password="x")
    token = alice.agent_token_plaintext

    result = await _call(live_server.url, tool_name, token)

    # This only pins the auth gate, not tool behavior (test_mcp_tools.py's job).
    if result.isError:
        [content] = result.content
        assert content.text != "invalid token"
