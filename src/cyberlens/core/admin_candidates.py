"""Shared candidate admin/management endpoints.

Both bfla.py and jwt_auth.py's privilege-escalation-proof check need the same
"where might an admin-only function live" list — a short list of common
admin/management path conventions across popular frameworks, plus any
admin-sounding API endpoint `crawler.py` observed being called for real — so
it's defined once here instead of twice.
"""

from __future__ import annotations

import re
from urllib.parse import urljoin, urlparse

from cyberlens.scanners.base import ScanContext

CANDIDATE_PATHS = (
    "/wp-admin/",
    "/administrator/",
    "/api/admin",
    "/api/admin/users",
    "/api/v1/admin",
    "/manage",
    "/management",
    "/console",
    "/actuator",
    "/actuator/env",
    "/actuator/health",
    "/_admin",
    "/superadmin",
    "/api/internal",
    "/cpanel",
    "/phpmyadmin",
)
ADMIN_KEYWORD_RE = re.compile(
    r"admin|manage|internal|staff|moderator|superuser|privileged|backoffice", re.IGNORECASE
)
GATE_MARKERS = ("login", "sign in", "log in", "unauthorized", "access denied", "forbidden")


def looks_like_real_access(response) -> bool:
    """A lightweight, baseline-free version of the "no login gate, no denial" check
    bfla.py's own (baseline-aware) `_looks_functional` encodes — good enough for a
    one-off before/after comparison (e.g. anonymous vs. a specific forged
    credential) where no soft-404 baseline is being tracked."""
    if response.status_code != 200:
        return False
    body = response.text.lower()
    return not any(marker in body for marker in GATE_MARKERS)


def select_admin_candidates(ctx: ScanContext, max_candidates: int) -> list[str]:
    seen: set[str] = set()
    candidates: list[str] = []

    for path in CANDIDATE_PATHS:
        url = urljoin(ctx.target, path)
        if url not in seen:
            seen.add(url)
            candidates.append(url)

    for url in ctx.observed_get_requests:
        if url not in seen and ADMIN_KEYWORD_RE.search(urlparse(url).path):
            seen.add(url)
            candidates.append(url)

    return candidates[:max_candidates]
