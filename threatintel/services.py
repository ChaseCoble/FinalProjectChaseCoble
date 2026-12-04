# INF601 - Advanced Programming in Python
# Chase Coble
# Final Project

import hashlib
import logging
import secrets
from datetime import date, datetime, timezone

from django.conf import settings
from django.db import IntegrityError, transaction
from django.db.models.signals import post_save
from django.dispatch import receiver
from django.db.models import Q

from threatintel.fetch import fetch_kev, fetch_nvd  # noqa: F401 (callers use services.fetch_*)
from threatintel.models import AgentToken, Asset, Vulnerability, Watch
from threatintel.sources import validate_cve_id

logger = logging.getLogger(__name__)

KEV_FIELDS = ("vendor", "product", "name", "short_description", "ransomware_use", "cwes")
NVD_FIELDS = (
    "nvd_status", "nvd_published", "nvd_last_modified", "cvss_score", "cvss_version",
    "cvss_severity", "cvss_vector", "cvss_source", "cvss_type",
)


def now():
    return datetime.now(timezone.utc)


def upsert_kev(rows):
    # One transaction, so a database error anywhere rolls back the whole batch
    with transaction.atomic():
        for row in rows:
            try:
                date_added = date.fromisoformat(row["date_added"])
                due_date = date.fromisoformat(row["due_date"])
            except ValueError:
                # %r escapes control characters so the CVE ID can't forge log lines
                logger.warning("skipping KEV row %r: unparseable date", row["cve_id"])
                continue
            defaults = {field: row[field] for field in KEV_FIELDS}
            defaults.update(date_added=date_added, due_date=due_date, kev_urls="\n".join(row["urls"]))
            # Only the defaults are written, so the row id and NVD fields survive
            Vulnerability.objects.update_or_create(cve_id=row["cve_id"], defaults=defaults)


def save_nvd(result, now):
    if now.utcoffset() is None:
        raise ValueError("now must be timezone-aware")
    fields = {field: result[field] for field in NVD_FIELDS}
    # filter().update() writes nothing for an unknown CVE
    Vulnerability.objects.filter(cve_id=result["cve_id"]).update(nvd_fetched_at=now, **fields)


def exposure_for_user(user):
    # One case-insensitive vendor+product condition per asset, ORed; only this user's assets
    match = Q()
    for asset in Asset.objects.filter(user=user):
        match |= Q(vendor__iexact=asset.vendor_project, product__iexact=asset.product)
    if not match:
        return Vulnerability.objects.none()
    return Vulnerability.objects.filter(match)


def hash_agent_token(plaintext):
    return hashlib.sha256(plaintext.encode()).hexdigest()


def mint_agent_token(user):
    # Replaces any existing token, so the old plaintext stops resolving.
    # The plaintext is only returned and kept on the in-memory user object,
    # long enough for the calling view to show it once; it is never stored or logged.
    plaintext = secrets.token_urlsafe(32)
    AgentToken.objects.update_or_create(user=user, defaults={"token_hash": hash_agent_token(plaintext)})
    user.agent_token_plaintext = plaintext
    return plaintext


@receiver(post_save, sender=settings.AUTH_USER_MODEL)
def mint_agent_token_on_create(sender, instance, created, **kwargs):
    # Only on creation, so saving a user later never rotates their token
    if created:
        mint_agent_token(instance)


def resolve_agent_token(token):
    # Re-resolved on every MCP call; never logged, since it is a bearer secret
    if not token:
        return None
    agent_token = AgentToken.objects.select_related("user").filter(token_hash=hash_agent_token(token)).first()
    return agent_token.user if agent_token else None


# Shared CVE and watch rules for the HTML views and the /api/ views. Each
# error carries the wording the API returns; each caller picks the response.
class MalformedCveId(Exception):
    message = "malformed cve id"


class UnknownCve(Exception):
    message = "unknown cve"


class AlreadyWatching(Exception):
    message = "already watching"


class NoteTooLong(Exception):
    message = "note too long"


def get_vulnerability(cve_id):
    # Validate before any lookup
    if not validate_cve_id(cve_id):
        raise MalformedCveId
    vulnerability = Vulnerability.objects.filter(cve_id=cve_id).first()
    if vulnerability is None:
        raise UnknownCve
    return vulnerability


def add_watch(user, vulnerability, note=""):
    # create() skips the model's max_length check, so it is enforced here
    if len(note) > Watch._meta.get_field("note").max_length:
        raise NoteTooLong
    # The (user, vulnerability) unique constraint decides what counts as a
    # duplicate, so there is no separate check a concurrent request could slip past
    try:
        with transaction.atomic():
            return Watch.objects.create(user=user, vulnerability=vulnerability, note=note)
    except IntegrityError:
        raise AlreadyWatching from None
