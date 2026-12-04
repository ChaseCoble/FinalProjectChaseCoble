# INF601 - Advanced Programming in Python
# Chase Coble
# Mini Project 6

from django.contrib.auth import views as auth_views
from django.urls import path

from threatintel import api, views

urlpatterns = [
    # Bearer-token JSON API (threatintel/api.py); no session auth, so CSRF-exempt
    path("api/cves/", api.search_cves, name="api_search_cves"),
    path("api/cves/<str:cve_id>/", api.cve_detail, name="api_cve_detail"),
    path("api/watchlist/", api.watchlist, name="api_watchlist"),
    path("api/watchlist/<str:cve_id>/", api.watchlist_add, name="api_watchlist_add"),
    path("api/dashboard-summary/", api.dashboard_summary, name="api_dashboard_summary"),
    path("api/exposures/", api.exposures, name="api_exposures"),
    path("", views.dashboard, name="dashboard"),
    path("about/", views.about, name="about"),
    path("cve/<str:cve_id>/", views.detail, name="detail"),
    path("watchlist/", views.watchlist, name="watchlist"),
    path("watch/<str:cve_id>/add/", views.watch_add, name="watch_add"),
    path("watch/<str:cve_id>/edit/", views.watch_edit, name="watch_edit"),
    path("watch/<str:cve_id>/delete/", views.watch_delete, name="watch_delete"),
    path("assets/", views.asset_list, name="asset_list"),
    path("assets/add/", views.asset_add, name="asset_add"),
    path("assets/<int:pk>/delete/", views.asset_delete, name="asset_delete"),
    path("account/", views.account, name="account"),
    path("account/regenerate-token/", views.regenerate_token, name="regenerate_token"),
    path("refresh/", views.refresh, name="refresh"),
    path("accounts/register/", views.register, name="register"),
    path("accounts/login/", views.ThrottledLoginView.as_view(), name="login"),
    path("accounts/logout/", auth_views.LogoutView.as_view(), name="logout"),
]
