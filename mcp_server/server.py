# INF601 - Advanced Programming in Python
# Chase Coble
# Final Project

import asyncio
import base64
import functools
import inspect
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

from mcp.server.fastmcp import FastMCP
from mcp.types import CallToolResult, TextContent

# The MCP server has no database access of its own: every tool calls the
# deployed Django app's /api/ endpoints over HTTP, with the caller's token
# in an X-Agent-Token header. The Django app resolves the token and scopes the data.
API_BASE_URL = os.environ.get("THREATINTEL_API_BASE_URL", "").rstrip("/")
# The token is a bearer secret sent on every call, so it only ever goes over
# https://. Plain http:// is allowed for localhost only (the test suite's
# live_server). This also refuses file:// and other schemes urllib would open.
LOCAL_HOSTS = ("localhost", "127.0.0.1")
_base = urllib.parse.urlsplit(API_BASE_URL)
if not (_base.scheme == "https" or (_base.scheme == "http" and _base.hostname in LOCAL_HOSTS)):
    sys.exit("THREATINTEL_API_BASE_URL must be an https:// URL (http:// only for localhost or 127.0.0.1)")

HTTP_TIMEOUT_SECONDS = 10

# Optional Basic Auth for a proxy in front of the Django app: sent only when
# both are set, otherwise requests go without it. Never logged.
PROXY_USER = os.environ.get("THREATINTEL_PROXY_USER")
PROXY_PASS = os.environ.get("THREATINTEL_PROXY_PASS")

mcp = FastMCP("threatintel")


class InvalidToken(Exception):
    pass


class NoRedirects(urllib.request.HTTPRedirectHandler):
    # urllib copies the Authorization header onto a redirect, even to another
    # host, so redirects are never followed; a 3xx surfaces as an HTTPError
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


OPENER = urllib.request.build_opener(NoRedirects)


def api_request(token, method, path, body=None):
    # Blocking; tools run it in a worker thread so the event loop stays free.
    # The token only ever goes into the X-Agent-Token header, never a URL,
    # an error message or a log line.
    headers = {
        "X-Agent-Token": token, 
        "User-Agent": "threatintel-mcp/1.0",
        "Accept": "application/json"}
    if PROXY_USER and PROXY_PASS:
        credentials = base64.b64encode(f"{PROXY_USER}:{PROXY_PASS}".encode()).decode()
        headers["Authorization"] = f"Basic {credentials}"
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(API_BASE_URL + path, data=data, headers=headers, method=method)
    try:
        with OPENER.open(request, timeout=HTTP_TIMEOUT_SECONDS) as response:
            return json.loads(response.read())
    except urllib.error.HTTPError as exc:
        if exc.code == 401:
            raise InvalidToken from None
        # Pass the API's own {"error": ...} message through; anything else
        # (an HTML error page, a redirect) is reported by status code only
        try:
            message = json.loads(exc.read())["error"]
        except (ValueError, KeyError, TypeError):
            message = f"api error {exc.code}"
        raise ValueError(message) from None
    except (urllib.error.URLError, TimeoutError):
        raise ValueError("api unavailable") from None


def cve_path_segment(cve_id):
    # The API validates CVE IDs (after checking the token), so nothing is
    # validated here. A missing ID is sent as a value the API will reject as
    # malformed, so a bad token is still reported as "invalid token"
    return urllib.parse.quote(cve_id or "missing", safe="")


def invalid_token_result():
    # Returned, not raised: FastMCP prefixes a raised error's text with
    # "Error executing tool <name>: "
    return CallToolResult(content=[TextContent(type="text", text="invalid token")], isError=True)


def require_token(fn):
    # The tool body receives the token and returns a plain dict; the wrapper
    # turns a rejected token into the exact "invalid token" result
    @functools.wraps(fn)
    async def wrapper(token: str, *args, **kwargs):
        # Rejected locally without a request: empty, or anything that could
        # not be a token and would break or inject into the HTTP header
        if not token or not token.isprintable() or any(c.isspace() for c in token):
            return invalid_token_result()
        try:
            payload = await asyncio.to_thread(fn, token, *args, **kwargs)
        except InvalidToken:
            return invalid_token_result()
        # Sent as structuredContent, plus the same JSON as text for clients
        # that only read content
        return CallToolResult(content=[TextContent(type="text", text=json.dumps(payload))], structuredContent=payload)

    # FastMCP builds the tool schema from the signature. Keep the body's
    # parameters, with token typed as str, and a CallToolResult return type so
    # FastMCP doesn't validate the "invalid token" result against an output schema
    signature = inspect.signature(fn)
    token_param = inspect.Parameter("token", inspect.Parameter.POSITIONAL_OR_KEYWORD, annotation=str)
    wrapper.__signature__ = signature.replace(
        parameters=[token_param, *list(signature.parameters.values())[1:]],
        return_annotation=CallToolResult,
    )
    return wrapper


# Every argument except token is optional in the tool schema, because FastMCP
# validates arguments before require_token runs: a required argument would let
# a caller with a bad token see "Field required" instead of "invalid token".
# Raised errors reach the client as "Error executing tool <name>: <message>".


@mcp.tool()
@require_token
def search_cves(token, query: str | None = None) -> dict:
    # The API's first page only; no query lists everything, newest first
    path = "/api/cves/"
    if query:
        path += "?" + urllib.parse.urlencode({"q": query})
    return api_request(token, "GET", path)


@mcp.tool()
@require_token
def get_cve_detail(token, cve_id: str | None = None) -> dict:
    return api_request(token, "GET", f"/api/cves/{cve_path_segment(cve_id)}/")


@mcp.tool()
@require_token
def list_watchlist(token) -> dict:
    body = api_request(token, "GET", "/api/watchlist/")
    return {"watchlist": body["results"]}


@mcp.tool()
@require_token
def add_to_watchlist(token, cve_id: str | None = None, note: str = "") -> dict:
    return api_request(token, "POST", f"/api/watchlist/{cve_path_segment(cve_id)}/", body={"note": note})


@mcp.tool()
@require_token
def get_dashboard_summary(token) -> dict:
    return api_request(token, "GET", "/api/dashboard-summary/")


@mcp.tool()
@require_token
def check_asset_exposure(token) -> dict:
    return api_request(token, "GET", "/api/exposures/")


# Importing this module must not start the stdio server
if __name__ == "__main__":
    mcp.run()
