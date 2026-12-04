# INF601 - Advanced Programming in Python
# Chase Coble
# Final Project

import os
import sys
from pathlib import Path

import pytest
from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

SERVER_PATH = str(Path(__file__).resolve().parent.parent / "mcp_server" / "server.py")
EXPECTED_TOOL_NAMES = {
    "search_cves",
    "get_cve_detail",
    "list_watchlist",
    "add_to_watchlist",
    "get_dashboard_summary",
    "check_asset_exposure",
}


@pytest.fixture
def anyio_backend():
    return "asyncio"


def _server_params():
    return StdioServerParameters(
        command=sys.executable,
        args=[SERVER_PATH],
        env={**os.environ, "DJANGO_SETTINGS_MODULE": "tests.settings_test"},
    )


@pytest.mark.anyio
async def test_server_boots_as_a_real_subprocess_and_lists_its_six_tools():
    async with stdio_client(_server_params()) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            result = await session.list_tools()
    tool_names = {tool.name for tool in result.tools}
    assert tool_names == EXPECTED_TOOL_NAMES
