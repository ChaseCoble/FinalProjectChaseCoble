# INF601 - Advanced Programming in Python
# Chase Coble
# Final Project

import os
import sys
from pathlib import Path

import django
from mcp.server.fastmcp import FastMCP

# Run as a script, Python only puts mcp_server/ on sys.path; the repo root is
# needed to import the settings module and the threatintel app
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
django.setup()

mcp = FastMCP("threatintel")

# Registration only. Each tool's behavior, and resolving `token` with
# services.resolve_agent_token, comes with the tests that pin it.
PENDING = "pending: no test pins this tool's behavior yet"


@mcp.tool()
def search_cves(token: str) -> str:
    raise NotImplementedError(PENDING)


@mcp.tool()
def get_cve_detail(token: str) -> str:
    raise NotImplementedError(PENDING)


@mcp.tool()
def list_watchlist(token: str) -> str:
    raise NotImplementedError(PENDING)


@mcp.tool()
def add_to_watchlist(token: str) -> str:
    raise NotImplementedError(PENDING)


@mcp.tool()
def get_dashboard_summary(token: str) -> str:
    raise NotImplementedError(PENDING)


@mcp.tool()
def check_asset_exposure(token: str) -> str:
    raise NotImplementedError(PENDING)


# Importing this module must not start the stdio server
if __name__ == "__main__":
    mcp.run()
