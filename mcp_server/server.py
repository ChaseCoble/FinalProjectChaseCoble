# INF601 - Advanced Programming in Python
# Chase Coble
# Final Project

import functools
import inspect
import json
import os
import sys
from pathlib import Path

import django
from asgiref.sync import sync_to_async
from mcp.server.fastmcp import FastMCP
from mcp.types import CallToolResult, TextContent

# Run as a script, Python only puts mcp_server/ on sys.path; the repo root is
# needed to import the settings module and the threatintel app
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
django.setup()

from threatintel import services  # noqa: E402 (needs django.setup() first)
from threatintel.models import Watch  # noqa: E402

mcp = FastMCP("threatintel")


def require_token(fn):
    # The tool body receives the resolved user, never the raw token
    @functools.wraps(fn)
    async def wrapper(token: str, *args, **kwargs):
        # FastMCP runs tools inside its event loop, where Django refuses ORM
        # calls, so the lookup and the body run in a worker thread
        user = await sync_to_async(services.resolve_agent_token)(token)
        if user is None:
            # Returned, not raised: FastMCP prefixes a raised error's text
            # with "Error executing tool <name>: "
            return CallToolResult(content=[TextContent(type="text", text="invalid token")], isError=True)
        payload = await sync_to_async(fn)(user, *args, **kwargs)
        # Tool bodies return a plain dict: sent as structuredContent, plus the
        # same JSON as text for clients that only read content
        return CallToolResult(content=[TextContent(type="text", text=json.dumps(payload))], structuredContent=payload)

    # FastMCP builds the tool schema from the signature, and functools.wraps
    # would make that the body's (user, ...) -> dict. Clients must send token
    # instead, and a CallToolResult return type stops FastMCP validating the
    # result against an output schema the "invalid token" result can't match
    signature = inspect.signature(fn)
    token_param = inspect.Parameter("token", inspect.Parameter.POSITIONAL_OR_KEYWORD, annotation=str)
    wrapper.__signature__ = signature.replace(
        parameters=[token_param, *list(signature.parameters.values())[1:]],
        return_annotation=CallToolResult,
    )
    return wrapper


# Auth only. Each tool's behavior comes with the tests that pin it.
PENDING = "pending: no test pins this tool's behavior yet"


@mcp.tool()
@require_token
def search_cves(user) -> dict:
    raise NotImplementedError(PENDING)


@mcp.tool()
@require_token
def get_cve_detail(user) -> dict:
    raise NotImplementedError(PENDING)


@mcp.tool()
@require_token
def list_watchlist(user) -> dict:
    # Scoped to the token's user only
    watches = Watch.objects.filter(user=user).select_related("vulnerability").order_by("-created")
    return {"watchlist": [{"cve_id": w.vulnerability.cve_id, "note": w.note} for w in watches]}


@mcp.tool()
@require_token
def add_to_watchlist(user) -> dict:
    raise NotImplementedError(PENDING)


@mcp.tool()
@require_token
def get_dashboard_summary(user) -> dict:
    raise NotImplementedError(PENDING)


@mcp.tool()
@require_token
def check_asset_exposure(user) -> dict:
    raise NotImplementedError(PENDING)


# Importing this module must not start the stdio server
if __name__ == "__main__":
    mcp.run()
