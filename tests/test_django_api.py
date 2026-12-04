# INF601 - Advanced Programming in Python
# Chase Coble
# Final Project
#
# Tests for the new HTTP API the MCP server calls now that it runs on a
# different machine from the deployed Django app and has no DB access of
# its own. Bearer-token auth, same token scheme as everywhere else.

import pytest
from django.contrib.auth.models import User
from django.test import Client, override_settings
from threatintel.models import Vulnerability, Watch, Asset
from threatintel import services

pytestmark = pytest.mark.django_db

ID1, ID2, ID3 = "CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003"


def make_user(username="alice"):
    user = User.objects.create_user(username=username, password="x")
    token = services.mint_agent_token(user)  # capture the plaintext directly, don't rely on signal timing
    return user, token


def auth(token):
    return {"HTTP_AUTHORIZATION": f"Bearer {token}"}


@pytest.fixture
def three(seed, kev_entry):
    seed([kev_entry(cveID=i, vendorProject="Acme", product="Widget") for i in (ID1, ID2, ID3)])


# ---------- auth ----------

def test_missing_token_is_401(client, three):
    assert client.get("/api/cves/").status_code == 401


def test_malformed_auth_header_is_401(client, three):
    response = client.get("/api/cves/", HTTP_AUTHORIZATION="not-bearer-format")
    assert response.status_code == 401


def test_bad_token_is_401(client, three):
    response = client.get("/api/cves/", HTTP_AUTHORIZATION="Bearer not-a-real-token")
    assert response.status_code == 401


def test_good_token_is_accepted(client, three):
    _, token = make_user()
    assert client.get("/api/cves/", **auth(token)).status_code == 200


@pytest.mark.parametrize("path, method", [
    ("/api/cves/", "get"),
    (f"/api/cves/{ID1}/", "get"),
    ("/api/watchlist/", "get"),
    (f"/api/watchlist/{ID1}/", "post"),
    ("/api/dashboard-summary/", "get"),
    ("/api/exposures/", "get"),
])
def test_every_endpoint_requires_a_token(client, three, path, method):
    response = getattr(client, method)(path)
    assert response.status_code == 401


# ---------- search_cves: GET /api/cves/ ----------

def test_search_cves_lists_everything_by_default(client, three):
    _, token = make_user()
    body = client.get("/api/cves/", **auth(token)).json()
    assert {r["cve_id"] for r in body["results"]} == {ID1, ID2, ID3}
    assert body["count"] == 3


def test_search_cves_matches_vendor_product_and_cve_id_ignoring_case(client, seed, kev_entry):
    seed([kev_entry(cveID=ID1, vendorProject="Acme", product="Widget"),
          kev_entry(cveID=ID2, vendorProject="Globex", product="Gadget")])
    _, token = make_user()

    def found(q):
        return {r["cve_id"] for r in client.get("/api/cves/", {"q": q}, **auth(token)).json()["results"]}

    assert found("acme") == {ID1}
    assert found("GADGET") == {ID2}
    assert found("cve-2099-0002") == {ID2}
    assert found("zzz-no-match") == set()


@pytest.mark.parametrize("q", ["' OR 1=1 --", "'; DROP TABLE threatintel_vulnerability; --"])
def test_search_cves_survives_sql_metacharacters(client, three, q):
    _, token = make_user()
    response = client.get("/api/cves/", {"q": q}, **auth(token))
    assert response.status_code == 200
    assert response.json()["results"] == []
    assert Vulnerability.objects.count() == 3


def test_search_cves_paginates(client, seed, kev_entry):
    seed([kev_entry(cveID=f"CVE-2099-{i:04d}") for i in range(1, 25)])
    _, token = make_user()
    page1 = client.get("/api/cves/", {"page": 1}, **auth(token)).json()
    page2 = client.get("/api/cves/", {"page": 2}, **auth(token)).json()
    assert len(page1["results"]) == 20 and page1["count"] == 24
    ids1 = {r["cve_id"] for r in page1["results"]}
    ids2 = {r["cve_id"] for r in page2["results"]}
    assert not (ids1 & ids2)


# ---------- get_cve_detail: GET /api/cves/<id>/ ----------

def test_get_cve_detail_returns_kev_fields(client, three):
    _, token = make_user()
    body = client.get(f"/api/cves/{ID1}/", **auth(token)).json()
    assert body["cve_id"] == ID1 and body["vendor"] == "Acme"


def test_get_cve_detail_unknown_cve_is_404(client, three):
    _, token = make_user()
    response = client.get("/api/cves/CVE-2099-9999/", **auth(token))
    assert response.status_code == 404 and response.json()["error"] == "unknown cve"


@pytest.mark.parametrize("bad", ["CVE-2021-1", "cve-2099-0001", "CVE-2099-0001;x"])
def test_get_cve_detail_malformed_id_is_404(client, three, bad):
    _, token = make_user()
    response = client.get(f"/api/cves/{bad}/", **auth(token))
    assert response.status_code == 404 and response.json()["error"] == "malformed cve id"
def test_get_cve_detail_includes_cached_nvd_data_when_available(client, seed, kev_entry):
    seed([kev_entry(cveID=ID1, vendorProject="Acme", product="Widget")])
    Vulnerability.objects.filter(cve_id=ID1).update(cvss_score=9.3)
    _, token = make_user()
    body = client.get(f"/api/cves/{ID1}/", **auth(token)).json()
    assert body["cvss_score"] == 9.3


def test_get_cve_detail_cvss_score_is_null_when_not_yet_cached(client, three):
    _, token = make_user()
    body = client.get(f"/api/cves/{ID1}/", **auth(token)).json()
    assert body["cvss_score"] is None


# ---------- add_to_watchlist: POST /api/watchlist/<id>/ ----------

def test_add_to_watchlist_creates_a_row_for_the_tokens_own_user(client, three):
    alice, token = make_user("alice")
    response = client.post(f"/api/watchlist/{ID1}/", **auth(token))
    assert response.status_code == 201
    assert Watch.objects.filter(user=alice, vulnerability__cve_id=ID1).exists()


def test_add_to_watchlist_with_a_note(client, three):
    alice, token = make_user("alice")
    response = client.post(
        f"/api/watchlist/{ID1}/",
        data='{"note": "triage first"}',
        content_type="application/json",
        **auth(token),
    )
    assert response.status_code == 201
    assert Watch.objects.get(user=alice, vulnerability__cve_id=ID1).note == "triage first"


def test_add_to_watchlist_duplicate_is_rejected(client, three):
    _, token = make_user()
    client.post(f"/api/watchlist/{ID1}/", **auth(token))
    response = client.post(f"/api/watchlist/{ID1}/", **auth(token))
    assert response.status_code == 409 and response.json()["error"] == "already watching"
    assert Watch.objects.count() == 1


def test_add_to_watchlist_unknown_cve_is_404(client, three):
    _, token = make_user()
    response = client.post("/api/watchlist/CVE-2099-9999/", **auth(token))
    assert response.status_code == 404 and response.json()["error"] == "unknown cve"


def test_add_to_watchlist_rejects_get(client, three):
    _, token = make_user()
    assert client.get(f"/api/watchlist/{ID1}/", **auth(token)).status_code == 405

def test_auth_is_checked_before_the_http_method(client, three):
    # GET against the POST-only add-watchlist endpoint, with no token.
    # Must fail on auth (401), not leak "wrong method" (405) to someone
    # who hasn't authenticated at all.
    response = client.get(f"/api/watchlist/{ID1}/")
    assert response.status_code == 401

def test_add_to_watchlist_does_not_require_a_csrf_token(three):
    # Bearer-token auth, not session auth -- there's no CSRF cookie to
    # protect here, so this view must stay exempt. A strict client proves
    # it, since the default test Client has CSRF checks off already.
    strict_client = Client(enforce_csrf_checks=True)
    _, token = make_user()
    response = strict_client.post(f"/api/watchlist/{ID1}/", **auth(token))
    assert response.status_code == 201

def test_add_to_watchlist_rejects_a_non_json_body(client, three):
    _, token = make_user()
    response = client.post(f"/api/watchlist/{ID1}/", data={"note": "triage first"}, **auth(token))
    assert response.status_code == 400

# ---------- list_watchlist: GET /api/watchlist/ ----------

def test_list_watchlist_shows_only_your_own(client, three):
    alice, alice_token = make_user("alice")
    bob, _ = make_user("bob")
    Watch.objects.create(user=alice, vulnerability=Vulnerability.objects.get(cve_id=ID1), note="mine")
    Watch.objects.create(user=bob, vulnerability=Vulnerability.objects.get(cve_id=ID2), note="theirs")

    body = client.get("/api/watchlist/", **auth(alice_token)).json()

    assert {r["cve_id"] for r in body["results"]} == {ID1}


def test_list_watchlist_is_empty_for_a_user_with_no_watches(client):
    _, token = make_user()
    assert client.get("/api/watchlist/", **auth(token)).json()["results"] == []


# ---------- get_dashboard_summary: GET /api/dashboard-summary/ ----------

def test_dashboard_summary_counts(client, three):
    alice, token = make_user("alice")
    Watch.objects.create(user=alice, vulnerability=Vulnerability.objects.get(cve_id=ID1))

    body = client.get("/api/dashboard-summary/", **auth(token)).json()

    assert body["total_count"] == 3
    assert body["watchlist_count"] == 1

def test_dashboard_summary_recent_cves_caps_at_ten(client, seed, kev_entry):
    seed([kev_entry(cveID=f"CVE-2099-{i:04d}", dateAdded="2026-01-01") for i in range(1, 16)])
    _, token = make_user()
    body = client.get("/api/dashboard-summary/", **auth(token)).json()
    assert len(body["recent_cves"]) == 10
# ---------- check_asset_exposure: GET /api/exposures/ ----------

def test_check_asset_exposure_matches_your_assets(client, seed, kev_entry):
    seed([kev_entry(cveID=ID1, vendorProject="Acme", product="Widget")])
    alice, token = make_user("alice")
    Asset.objects.create(user=alice, vendor_project="Acme", product="Widget")

    body = client.get("/api/exposures/", **auth(token)).json()

    assert {r["cve_id"] for r in body["exposed"]} == {ID1}


def test_check_asset_exposure_is_empty_with_no_matching_assets(client):
    _, token = make_user()
    assert client.get("/api/exposures/", **auth(token)).json()["exposed"] == []


def test_check_asset_exposure_is_scoped_to_your_own_assets(client, seed, kev_entry):
    seed([kev_entry(cveID=ID1, vendorProject="Acme", product="Widget")])
    alice, _ = make_user("alice")
    _, bob_token = make_user("bob")
    Asset.objects.create(user=alice, vendor_project="Acme", product="Widget")

    body = client.get("/api/exposures/", **auth(bob_token)).json()

    assert body["exposed"] == []

def test_dashboard_summary_includes_recent_cves_newest_first(client, seed, kev_entry):
    seed([
        kev_entry(cveID="CVE-2099-0010", dateAdded="2026-01-01"),
        kev_entry(cveID="CVE-2099-0011", dateAdded="2026-03-01"),
    ])
    _, token = make_user()

    body = client.get("/api/dashboard-summary/", **auth(token)).json()

    assert [r["cve_id"] for r in body["recent_cves"][:2]] == ["CVE-2099-0011", "CVE-2099-0010"]

@override_settings(DEBUG=True)
def test_a_server_error_never_leaks_the_bearer_token_in_the_debug_page(client, three, monkeypatch):
    _, token = make_user()

    def boom(_token):
        raise RuntimeError("simulated failure")

    monkeypatch.setattr(services, "resolve_agent_token", boom)

    strict_client = Client(raise_request_exception=False)
    response = strict_client.get("/api/cves/", **auth(token))

    assert response.status_code == 500
    assert token.encode() not in response.content
