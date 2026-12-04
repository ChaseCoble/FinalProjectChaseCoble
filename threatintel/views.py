# INF601 - Advanced Programming in Python
# Chase Coble
# Final Project

from datetime import timedelta

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import views as auth_views
from django.contrib.auth.decorators import login_required
from django.contrib.auth.forms import UserCreationForm
from django.core.paginator import Paginator
from django.db import IntegrityError, transaction
from django.db.models import Q
from django.http import Http404, HttpResponseBadRequest
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_http_methods, require_POST

from threatintel import services, throttle
from threatintel.fetch import FetchError
from threatintel.forms import AssetForm, WatchNoteForm
from threatintel.models import Asset, Vulnerability, Watch
from threatintel.nvd_cache import nvd_is_stale
from threatintel.sources import parse_kev, parse_nvd

LOGIN_LIMIT, LOGIN_WINDOW = 5, timedelta(minutes=15)
REGISTER_LIMIT, REGISTER_WINDOW = 5, timedelta(hours=1)
NVD_LIMIT, NVD_WINDOW = 5, timedelta(seconds=30)
REFRESH_LIMIT, REFRESH_WINDOW = 1, timedelta(hours=1)
PAGE_SIZE = 100
MAX_QUERY = 200
# App-wide throttles share one key
GLOBAL = ""


def too_many(request):
    return render(request, "too_many.html", status=429)


def login_throttle_key(request):
    # Normalized so "Alice " and "alice" share one bucket; unknown usernames count too
    return request.POST.get("username", "").strip().lower()


class ThrottledLoginView(auth_views.LoginView):
    # Django's LoginView, with failures counted per username and per source
    # address (distinct usernames only, so spraying is caught but one
    # mistyped account doesn't lock out everyone behind the same address)
    def post(self, request, *args, **kwargs):
        key = login_throttle_key(request)
        # REMOTE_ADDR only; X-Forwarded-For is client-controlled
        address = request.META.get("REMOTE_ADDR", "")
        now = services.now()
        if (throttle.is_limited("login", key, LOGIN_LIMIT, LOGIN_WINDOW, now)
                or throttle.is_limited("login-ip", address, LOGIN_LIMIT, LOGIN_WINDOW, now)):
            # Blocked attempts are not recorded, so the window can't be extended
            return too_many(request)
        return super().post(request, *args, **kwargs)

    def form_invalid(self, form):
        key = login_throttle_key(self.request)
        address = self.request.META.get("REMOTE_ADDR", "")
        now = services.now()
        # The address is charged once per username in the window, so
        # login-ip counts distinct usernames rather than attempts
        pair = f"{address}\n{key}"
        if throttle.count("login-pair", pair, LOGIN_WINDOW, now) == 0:
            throttle.record("login-ip", address, now)
        throttle.record("login-pair", pair, now)
        throttle.record("login", key, now)
        return super().form_invalid(form)


@require_http_methods(["GET", "POST"])
def register(request):
    if request.method == "POST":
        # REMOTE_ADDR only; X-Forwarded-For is client-controlled
        address = request.META.get("REMOTE_ADDR", "")
        if throttle.is_limited("register", address, REGISTER_LIMIT, REGISTER_WINDOW, services.now()):
            return too_many(request)
        throttle.record("register", address, services.now())
        form = UserCreationForm(request.POST)
        if form.is_valid():
            user = form.save()  # not logged in: the user signs in on the next page
            # The post_save signal minted a token; this is the only time it is shown
            plaintext = user.agent_token_plaintext
            messages.success(request, f"Your agent token (copy it now, you won't see it again): {plaintext}")
            return redirect(settings.LOGIN_URL)
    else:
        form = UserCreationForm()
    return render(request, "registration/register.html", {"form": form})


# Never cached: when signed in it carries that user's own watches and exposures
@never_cache
def dashboard(request):
    q = request.GET.get("q", "").strip()
    # Bounded before it reaches the database (SQLite rejects huge LIKE patterns)
    if len(q) > MAX_QUERY:
        return HttpResponseBadRequest(f"Search is limited to {MAX_QUERY} characters.")
    # cve_id breaks date ties so rows never shift between pages
    rows = Vulnerability.objects.order_by("-date_added", "cve_id")
    if q:
        # icontains escapes % and _, so they match literally
        rows = rows.filter(Q(cve_id__icontains=q) | Q(vendor__icontains=q) | Q(product__icontains=q))
    # get_page never raises: bad values give page 1, out-of-range the last page
    page = Paginator(rows, PAGE_SIZE).get_page(request.GET.get("page"))
    context = {"page": page, "q": q}
    if request.user.is_authenticated:
        # Both scoped to request.user only
        context["watches"] = (
            Watch.objects.filter(user=request.user).select_related("vulnerability").order_by("-created")
        )
        context["exposures"] = services.exposure_for_user(request.user).order_by("-date_added", "cve_id")
    return render(request, "dashboard.html", context)


def about(request):
    return render(request, "about.html")


def fetch_nvd_for(vuln):
    # True if fresh NVD data was saved; False means "unavailable", nothing saved
    if throttle.is_limited("nvd", GLOBAL, NVD_LIMIT, NVD_WINDOW, services.now()):
        return False
    # Every attempt counts, so a failing NVD isn't hammered either
    throttle.record("nvd", GLOBAL, services.now())
    try:
        result = parse_nvd(services.fetch_nvd(vuln.cve_id))
    except (FetchError, ValueError):
        return False
    if result is None:
        return False
    services.save_nvd(result, services.now())
    return True


def detail(request, cve_id):
    # Validated before any lookup or fetch; malformed and unknown are both a plain 404
    try:
        vuln = services.get_vulnerability(cve_id)
    except (services.MalformedCveId, services.UnknownCve):
        raise Http404 from None
    nvd_unavailable = False
    # Anonymous visitors only ever see what is already cached
    if request.user.is_authenticated and nvd_is_stale(vuln.nvd_status, vuln.nvd_fetched_at, services.now()):
        if fetch_nvd_for(vuln):
            vuln.refresh_from_db()
        else:
            nvd_unavailable = True
    return render(request, "detail.html", {"vuln": vuln, "nvd_unavailable": nvd_unavailable})


@never_cache
def watchlist(request):
    # The watchlist now lives on the dashboard; the old URL just points there
    return redirect("dashboard")


@login_required
@require_POST
def watch_add(request, cve_id):
    try:
        vuln = services.get_vulnerability(cve_id)
    except (services.MalformedCveId, services.UnknownCve):
        raise Http404 from None
    try:
        services.add_watch(request.user, vuln)
    except services.AlreadyWatching:
        messages.info(request, f"You are already watching {vuln.cve_id}.")
    return redirect("dashboard")


@never_cache
@login_required
@require_http_methods(["GET", "POST"])
def watch_edit(request, cve_id):
    # Scoped to request.user: someone else's watch is a plain 404
    watch = get_object_or_404(Watch, user=request.user, vulnerability__cve_id=cve_id)
    if request.method == "POST":
        form = WatchNoteForm(request.POST, instance=watch)
        if form.is_valid():
            form.save()
            return redirect("dashboard")
    else:
        form = WatchNoteForm(instance=watch)
    return render(request, "watch_edit.html", {"form": form, "watch": watch})


@login_required
@require_POST
def watch_delete(request, cve_id):
    # Deletes the watch only, never the vulnerability
    get_object_or_404(Watch, user=request.user, vulnerability__cve_id=cve_id).delete()
    return redirect("dashboard")


def render_assets(request, form):
    assets = Asset.objects.filter(user=request.user).order_by("vendor_project", "product")
    return render(request, "assets.html", {"assets": assets, "form": form})


@never_cache
@login_required
def asset_list(request):
    return render_assets(request, AssetForm())


@never_cache
@login_required
@require_POST
def asset_add(request):
    form = AssetForm(request.POST)
    if not form.is_valid():
        return render_assets(request, form)
    # Owner comes from the session, never from posted data. The case-insensitive
    # unique constraint decides what counts as a duplicate, so there is no
    # separate check that a concurrent request could slip past.
    try:
        with transaction.atomic():
            Asset.objects.create(user=request.user, **form.cleaned_data)
    except IntegrityError:
        messages.info(request, "You are already tracking that vendor and product.")
    return redirect("asset_list")


@login_required
@require_POST
def asset_delete(request, pk):
    # Scoped to request.user: someone else's asset is a plain 404
    get_object_or_404(Asset, user=request.user, pk=pk).delete()
    return redirect("asset_list")


@never_cache
@login_required
@require_http_methods(["GET"])
def account(request):
    # Only a hash is stored, so there is no token to show here, just the regenerate button
    return render(request, "account.html")


@login_required
@require_POST
def regenerate_token(request):
    # Scoped to request.user; the old token stops working immediately
    plaintext = services.mint_agent_token(request.user)
    messages.success(request, f"Your agent token (copy it now, you won't see it again): {plaintext}")
    return redirect("account")


@login_required
@require_POST
def refresh(request):
    if throttle.is_limited("refresh", GLOBAL, REFRESH_LIMIT, REFRESH_WINDOW, services.now()):
        return too_many(request)
    try:
        rows = parse_kev(services.fetch_kev())
    except (FetchError, ValueError):
        messages.error(request, "The KEV feed is unavailable right now. Nothing was changed.")
        return redirect("dashboard")
    services.upsert_kev(rows)
    # Recorded only after a successful load, so a failure doesn't start the window
    throttle.record("refresh", GLOBAL, services.now())
    messages.success(request, f"Loaded {len(rows)} KEV entries.")
    return redirect("dashboard")
