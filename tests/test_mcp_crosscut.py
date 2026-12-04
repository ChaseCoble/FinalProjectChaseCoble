# INF601 - Advanced Programming in Python
# Chase Coble
# Final Project

"""
Crosscut security properties that apply to all six tools at once, not
any one tool's specific behavior (that's test_mcp_tools.py) or the
resolution function itself (that's test_mcp_auth.py).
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


def _server_params():
    return StdioServerParameters(
        command=sys.executable,
        args=[SERVER_PATH],
        env={**os.environ, "DJANGO_SETTINGS_MODULE": "tests.settings_test"},
    )


async def _list_tools():
    async with stdio_client(_server_params()) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            return await session.list_tools()


async def _call(tool_name, token):
    async with stdio_client(_server_params()) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            return await session.call_tool(tool_name, {"token": token})


# ---------- no tool exposes a way to name a user except through the token ----------

@pytest.mark.anyio
async def test_token_is_required_on_every_tool():
    result = await _list_tools()

    for tool in result.tools:
        required = set((tool.inputSchema or {}).get("required", []))
        assert "token" in required, f"{tool.name} doesn't require token"


@pytest.mark.anyio
async def test_no_tool_accepts_a_direct_user_identifier():
    # A client should only ever be able to say "act as whoever this token
    # belongs to" -- never "act as user X". If any tool grows a user_id /
    # username / user parameter, that's a privilege-check bypass waiting
    # to happen, not a convenience.
    result = await _list_tools()

    forbidden = {"user_id", "user", "username"}
    for tool in result.tools:
        properties = set((tool.inputSchema or {}).get("properties", {}).keys())
        leaked = properties & forbidden
        assert not leaked, f"{tool.name} exposes {leaked}"


# ---------- empty token is rejected the same as a garbage one, everywhere ----------

@pytest.mark.anyio
@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("tool_name", TOOL_NAMES)
async def test_every_tool_rejects_an_empty_token(tool_name):
    result = await _call(tool_name, "")

    assert result.isError is True
    [content] = result.content
    assert content.text == "invalid token"
