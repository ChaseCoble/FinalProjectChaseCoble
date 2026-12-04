# INF601 - Advanced Programming in Python
# Chase Coble
# Final Project

"""
Auth gating for the six MCP tools, over the real stdio transport.

Every tool currently raises NotImplementedError unconditionally (ticket
2.6) -- the token argument isn't checked against anything yet (ticket
2.8, not built as of the last report). These tests pin the contract for
2.8: a bad token must be rejected with a specific, recognizable error
("invalid token"), not just fall through into whatever NotImplementedError
happens to produce. Right now a bad token and a real token are
indistinguishable, so these are red for the right reason.

Why transaction=True: see the module docstring reasoning in the PR --
the server is a real subprocess with its own DB connection, so a user
created in a rolled-back transaction is invisible to it. transaction=True
commits for real (pytest-django flushes tables after).

Why sync_to_async: Django's ORM is sync and guarded against being called
directly from async code; these tests are async to drive the MCP client.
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


async def _call(tool_name, token):
    async with stdio_client(_server_params()) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            return await session.call_tool(tool_name, {"token": token})


@pytest.mark.anyio
@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("tool_name", TOOL_NAMES)
async def test_every_tool_rejects_a_bad_token(tool_name):
    await sync_to_async(User.objects.create_user)(username="alice", password="x")  # a real token exists, just not this one

    result = await _call(tool_name, "not-a-real-token")

    assert result.isError is True
    [content] = result.content
    assert content.text.endswith("invalid token")


@pytest.mark.anyio
@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("tool_name", TOOL_NAMES)
async def test_every_tool_gets_past_auth_with_a_real_token(tool_name):
    alice = await sync_to_async(User.objects.create_user)(username="alice", password="x")
    token = alice.agent_token_plaintext

    result = await _call(tool_name, token)

    # This only pins the auth gate, not tool behavior (that's
    # test_mcp_tools.py's job). A still-stubbed tool errors with
    # NotImplementedError; a built one succeeds. Either is fine here --
    # the only thing that must never happen is an auth rejection.
    if result.isError:
        [content] = result.content
        assert content.text != "invalid token"
