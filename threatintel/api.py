# INF601 - Advanced Programming in Python
# Chase Coble
# Final Project

import functools
import json

from django.core.paginator import Paginator
from django.db import IntegrityError, transaction
from django.db.models import Q
from django.http import JsonResponse
from django.views.decorators.cache import never_cache
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_POST

from threatintel import services
from threatintel.models import Vulnerability, Watch
from threatintel.sources import validate_cve_id

API_PAGE_SIZE = 20
RECENT_LIMIT = 10
MAX_QUERY = 200
NEWEST_FIRST = ("-date_added", "cve_id")


def error(message, status):
    return JsonResponse({"error": message}, status=status)


class RedactedToken(str):
    # The same string for hashing and lookup, but repr() is masked. Django's
    # DEBUG error page shows each traceback frame's local variables via repr(),
    # and @sensitive_variables is switched off when DEBUG is True, so this is
    # what keeps the plaintext off that page, in our frames and in callees'.
    def __repr__(self):
        return "'********************'"


def api_token_required(view):
    # Applied outside the method check, so an unauthenticated caller gets 401
    # and learns nothing about which methods an endpoint takes.
    # Identity comes only from an "Authorization: Bearer <token>" header,
    # never from the session cookie. That is what makes csrf_exempt safe on
    # these views: a browser attaches cookies to a cross-site request, but
    # never this header. The token is never logged.
    @functools.wraps(view)
    def wrapper(request, *args, **kwargs):
        scheme, _, token = request.META.get("HTTP_AUTHORIZATION", "").partition(" ")
        token = RedactedToken(token)
        user = services.resolve_agent_token(token) if scheme == "Bearer" else None
        if user is None:
            response = error("invalid token", 401)
            response["WWW-Authenticate"] = "Bearer"
            return response
        return view(request, user, *args, **kwargs)
    return wrapper


def find_vulnerability(cve_id):
    # Validate before any lookup; returns (vulnerability, None) or (None, error response)
    if not validate_cve_id(cve_id):
        return None, error("malformed cve id", 404)
    vuln = Vulnerability.objects.filter(cve_id=cve_id).first()
    if vuln is None:
        return None, error("unknown cve", 404)
    return vuln, None


@csrf_exempt
@never_cache
@api_token_required
@require_GET
def search_cves(request, user):
    q = request.GET.get("q", "").strip()
    # Bounded before it reaches the database (SQLite rejects huge LIKE patterns)
    if len(q) > MAX_QUERY:
        return error(f"query is limited to {MAX_QUERY} characters", 400)
    rows = Vulnerability.objects.order_by(*NEWEST_FIRST)
    if q:
        # icontains escapes % and _, so they match literally
        rows = rows.filter(Q(cve_id__icontains=q) | Q(vendor__icontains=q) | Q(product__icontains=q))
    # get_page never raises: bad values give page 1, out-of-range the last page
    page = Paginator(rows, API_PAGE_SIZE).get_page(request.GET.get("page"))
    return JsonResponse({
        "count": page.paginator.count,
        "results": [{"cve_id": v.cve_id} for v in page],
    })


@csrf_exempt
@never_cache
@api_token_required
@require_GET
def cve_detail(request, user, cve_id):
    # Cached data only; the API never fetches from NVD
    vuln, failure = find_vulnerability(cve_id)
    if failure:
        return failure
    return JsonResponse({
        "cve_id": vuln.cve_id,
        "vendor": vuln.vendor,
        "product": vuln.product,
        "name": vuln.name,
        "short_description": vuln.short_description,
        "date_added": vuln.date_added.isoformat(),
        "due_date": vuln.due_date.isoformat(),
        "ransomware_use": vuln.ransomware_use,
        # Cached NVD data, null until the web detail page has fetched it
        "cvss_score": vuln.cvss_score,
        "cvss_version": vuln.cvss_version,
        "cvss_severity": vuln.cvss_severity,
    })


@csrf_exempt
@never_cache
@api_token_required
@require_GET
def watchlist(request, user):
    # Scoped to the token's user only
    watches = Watch.objects.filter(user=user).select_related("vulnerability").order_by("-created")
    return JsonResponse({"results": [{"cve_id": w.vulnerability.cve_id, "note": w.note} for w in watches]})


@csrf_exempt
@never_cache
@api_token_required
@require_POST
def watchlist_add(request, user, cve_id):
    vuln, failure = find_vulnerability(cve_id)
    if failure:
        return failure
    # A note is optional and only ever read from a JSON object body. A POST
    # with no body adds the watch with an empty note; any other body is a 400
    note = ""
    if request.content_type in ("multipart/form-data", "application/x-www-form-urlencoded"):
        # An empty form (what a bodyless POST often arrives as) is allowed
        if request.POST or request.FILES:
            return error("body must be json", 400)
    elif request.content_type != "application/json":
        if request.body:
            return error("body must be json", 400)
    else:
        try:
            data = json.loads(request.body)
        except ValueError:
            return error("invalid json", 400)
        if not isinstance(data, dict):
            return error("invalid json", 400)
        note = data.get("note", "")
        if not isinstance(note, str):
            return error("note must be a string", 400)
    # create() skips the model's max_length check, so enforce it here as the web form does
    if len(note) > Watch._meta.get_field("note").max_length:
        return error("note too long", 400)
    # The (user, vulnerability) unique constraint decides what counts as a duplicate
    try:
        with transaction.atomic():
            Watch.objects.create(user=user, vulnerability=vuln, note=note)
    except IntegrityError:
        return error("already watching", 409)
    return JsonResponse({"cve_id": vuln.cve_id, "note": note}, status=201)


@csrf_exempt
@never_cache
@api_token_required
@require_GET
def dashboard_summary(request, user):
    recent = Vulnerability.objects.order_by(*NEWEST_FIRST)[:RECENT_LIMIT]
    return JsonResponse({
        "total_count": Vulnerability.objects.count(),
        "watchlist_count": Watch.objects.filter(user=user).count(),
        "recent_cves": [{"cve_id": v.cve_id} for v in recent],
    })


@csrf_exempt
@never_cache
@api_token_required
@require_GET
def exposures(request, user):
    # Only the token's user's own assets are matched
    exposed = services.exposure_for_user(user).order_by(*NEWEST_FIRST)
    return JsonResponse({"exposed": [{"cve_id": v.cve_id} for v in exposed]})
