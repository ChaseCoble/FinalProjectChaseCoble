# INF601 - Advanced Programming in Python
# Chase Coble
# Final Project

"""
Real behavior for the six MCP tools, over the real stdio transport. Auth
gating is already covered in tests/test_mcp_tool_auth.py -- every test
here uses a real, valid token and focuses on what each tool returns.

Tools return a plain JSON-serializable dict (structuredContent), not a
bare string. Built one tool at a time -- list_watchlist first, to nail
the return-shape pattern once before repeating it five more times.
"""

import os
import sys
from datetime import date
from pathlib import Path

import pytest
from asgiref.sync import sync_to_async
from django.contrib.auth.models import User
from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

from threatintel.models import Vulnerability, Watch

SERVER_PATH = str(Path(__file__).resolve().parent.parent / "mcp_server" / "server.py")


def _server_params():
    return StdioServerParameters(
        command=sys.executable,
        args=[SERVER_PATH],
        env={**os.environ, "DJANGO_SETTINGS_MODULE": "tests.settings_test"},
    )


async def _call(tool_name, **arguments):
    async with stdio_client(_server_params()) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            return await session.call_tool(tool_name, arguments)


def make_vuln(cve_id, vendor="Acme", product="Widget", **kwargs):
    defaults = {
        "name": f"{cve_id} vulnerability",
        "short_description": "A vulnerability.",
        "date_added": date(2026, 1, 1),
        "due_date": date(2026, 2, 1),
    }
    defaults.update(kwargs)
    return Vulnerability.objects.create(cve_id=cve_id, vendor=vendor, product=product, **defaults)


# ---------- list_watchlist ----------

@pytest.mark.anyio
@pytest.mark.django_db(transaction=True)
async def test_list_watchlist_returns_your_own_watched_cves():
    alice = await sync_to_async(User.objects.create_user)(username="alice", password="x")
    vuln = await sync_to_async(make_vuln)("CVE-2026-0001")
    await sync_to_async(Watch.objects.create)(user=alice, vulnerability=vuln, note="keep an eye")

    result = await _call("list_watchlist", token=alice.agent_token_plaintext)

    assert not result.isError
    entries = result.structuredContent["watchlist"]
    assert len(entries) == 1
    assert entries[0]["cve_id"] == "CVE-2026-0001"
    assert entries[0]["note"] == "keep an eye"


@pytest.mark.anyio
@pytest.mark.django_db(transaction=True)
async def test_list_watchlist_never_shows_someone_elses_watches():
    alice = await sync_to_async(User.objects.create_user)(username="alice", password="x")
    bob = await sync_to_async(User.objects.create_user)(username="bob", password="x")
    vuln = await sync_to_async(make_vuln)("CVE-2026-0002")
    await sync_to_async(Watch.objects.create)(user=bob, vulnerability=vuln, note="bob's")

    result = await _call("list_watchlist", token=alice.agent_token_plaintext)

    assert result.structuredContent["watchlist"] == []


@pytest.mark.anyio
@pytest.mark.django_db(transaction=True)
async def test_list_watchlist_is_empty_for_a_user_with_no_watches():
    alice = await sync_to_async(User.objects.create_user)(username="alice", password="x")

    result = await _call("list_watchlist", token=alice.agent_token_plaintext)

    assert result.structuredContent["watchlist"] == []
# ---------- get_cve_detail ----------

@pytest.mark.anyio
@pytest.mark.django_db(transaction=True)
async def test_get_cve_detail_returns_the_matching_cve():
    alice = await sync_to_async(User.objects.create_user)(username="alice", password="x")
    await sync_to_async(make_vuln)("CVE-2026-0003", vendor="Acme", product="Router")

    result = await _call("get_cve_detail", token=alice.agent_token_plaintext, cve_id="CVE-2026-0003")

    assert not result.isError
    detail = result.structuredContent
    assert detail["cve_id"] == "CVE-2026-0003"
    assert detail["vendor"] == "Acme"
    assert detail["product"] == "Router"


@pytest.mark.anyio
@pytest.mark.django_db(transaction=True)
async def test_get_cve_detail_rejects_a_malformed_cve_id():
    alice = await sync_to_async(User.objects.create_user)(username="alice", password="x")

    result = await _call("get_cve_detail", token=alice.agent_token_plaintext, cve_id="not-a-cve")

    assert result.isError
    [content] = result.content
    assert content.text.endswith("malformed cve id")


@pytest.mark.anyio
@pytest.mark.django_db(transaction=True)
async def test_get_cve_detail_rejects_an_unknown_but_valid_cve_id():
    alice = await sync_to_async(User.objects.create_user)(username="alice", password="x")

    result = await _call("get_cve_detail", token=alice.agent_token_plaintext, cve_id="CVE-2026-9999")

    assert result.isError
    [content] = result.content
    assert content.text.endswith("unknown cve")


# ---------- add_to_watchlist ----------

@pytest.mark.anyio
@pytest.mark.django_db(transaction=True)
async def test_add_to_watchlist_creates_a_watch():
    alice = await sync_to_async(User.objects.create_user)(username="alice", password="x")
    await sync_to_async(make_vuln)("CVE-2026-0004")

    result = await _call(
        "add_to_watchlist", token=alice.agent_token_plaintext, cve_id="CVE-2026-0004", note="watching"
    )

    assert not result.isError
    exists = await sync_to_async(
        Watch.objects.filter(user=alice, vulnerability__cve_id="CVE-2026-0004", note="watching").exists
    )()
    assert exists


@pytest.mark.anyio
@pytest.mark.django_db(transaction=True)
async def test_add_to_watchlist_rejects_an_unknown_cve_id():
    alice = await sync_to_async(User.objects.create_user)(username="alice", password="x")

    result = await _call("add_to_watchlist", token=alice.agent_token_plaintext, cve_id="CVE-2026-9999")

    assert result.isError
    [content] = result.content
    assert content.text.endswith("unknown cve")


@pytest.mark.anyio
@pytest.mark.django_db(transaction=True)
async def test_add_to_watchlist_rejects_a_duplicate():
    alice = await sync_to_async(User.objects.create_user)(username="alice", password="x")
    vuln = await sync_to_async(make_vuln)("CVE-2026-0005")
    await sync_to_async(Watch.objects.create)(user=alice, vulnerability=vuln, note="first")

    result = await _call("add_to_watchlist", token=alice.agent_token_plaintext, cve_id="CVE-2026-0005")

    assert result.isError
    [content] = result.content
    assert content.text.endswith("already watching")


# ---------- get_dashboard_summary ----------

@pytest.mark.anyio
@pytest.mark.django_db(transaction=True)
async def test_get_dashboard_summary_lists_the_newest_cves_first():
    alice = await sync_to_async(User.objects.create_user)(username="alice", password="x")
    await sync_to_async(make_vuln)("CVE-2026-0010", date_added=date(2026, 1, 1))
    await sync_to_async(make_vuln)("CVE-2026-0011", date_added=date(2026, 3, 1))

    result = await _call("get_dashboard_summary", token=alice.agent_token_plaintext)

    assert not result.isError
    recent = result.structuredContent["recent_cves"]
    assert [entry["cve_id"] for entry in recent[:2]] == ["CVE-2026-0011", "CVE-2026-0010"]


@pytest.mark.anyio
@pytest.mark.django_db(transaction=True)
async def test_get_dashboard_summary_includes_a_total_count():
    alice = await sync_to_async(User.objects.create_user)(username="alice", password="x")
    await sync_to_async(make_vuln)("CVE-2026-0012")
    await sync_to_async(make_vuln)("CVE-2026-0013")

    result = await _call("get_dashboard_summary", token=alice.agent_token_plaintext)

    assert result.structuredContent["total_count"] == 2


# ---------- check_asset_exposure ----------

@pytest.mark.anyio
@pytest.mark.django_db(transaction=True)
async def test_check_asset_exposure_flags_a_matching_vulnerability():
    alice = await sync_to_async(User.objects.create_user)(username="alice", password="x")
    await sync_to_async(Asset.objects.create)(user=alice, vendor_project="Acme", product="Router")
    await sync_to_async(make_vuln)("CVE-2026-0020", vendor="Acme", product="Router")

    result = await _call("check_asset_exposure", token=alice.agent_token_plaintext)

    assert not result.isError
    exposed = result.structuredContent["exposed"]
    assert any(entry["cve_id"] == "CVE-2026-0020" for entry in exposed)


@pytest.mark.anyio
@pytest.mark.django_db(transaction=True)
async def test_check_asset_exposure_is_empty_with_no_matching_assets():
    alice = await sync_to_async(User.objects.create_user)(username="alice", password="x")
    await sync_to_async(Asset.objects.create)(user=alice, vendor_project="Acme", product="Router")
    await sync_to_async(make_vuln)("CVE-2026-0021", vendor="Globex", product="Gadget")

    result = await _call("check_asset_exposure", token=alice.agent_token_plaintext)

    assert result.structuredContent["exposed"] == []


@pytest.mark.anyio
@pytest.mark.django_db(transaction=True)
async def test_check_asset_exposure_never_uses_someone_elses_assets():
    alice = await sync_to_async(User.objects.create_user)(username="alice", password="x")
    bob = await sync_to_async(User.objects.create_user)(username="bob", password="x")
    await sync_to_async(Asset.objects.create)(user=bob, vendor_project="Acme", product="Router")
    await sync_to_async(make_vuln)("CVE-2026-0022", vendor="Acme", product="Router")

    result = await _call("check_asset_exposure", token=alice.agent_token_plaintext)

    assert result.structuredContent["exposed"] == []


# ---------- search_cves ----------

@pytest.mark.anyio
@pytest.mark.django_db(transaction=True)
async def test_search_cves_matches_on_vendor_product_or_cve_id():
    alice = await sync_to_async(User.objects.create_user)(username="alice", password="x")
    await sync_to_async(make_vuln)("CVE-2026-0030", vendor="Acme", product="Router")
    await sync_to_async(make_vuln)("CVE-2026-0031", vendor="Globex", product="Gadget")

    result = await _call("search_cves", token=alice.agent_token_plaintext, query="acme")

    assert not result.isError
    matches = result.structuredContent["results"]
    assert [m["cve_id"] for m in matches] == ["CVE-2026-0030"]


@pytest.mark.anyio
@pytest.mark.django_db(transaction=True)
async def test_search_cves_returns_nothing_for_no_match():
    alice = await sync_to_async(User.objects.create_user)(username="alice", password="x")
    await sync_to_async(make_vuln)("CVE-2026-0032", vendor="Acme", product="Router")

    result = await _call("search_cves", token=alice.agent_token_plaintext, query="nonexistent")

    assert result.structuredContent["results"] == []
