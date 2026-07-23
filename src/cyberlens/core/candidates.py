"""Shared helpers for finding testable inputs, used by the xss and sqli scanners.

Both scanners need the same two things from a scan context: every GET-based
input worth injecting into (safe by default, per HTTP semantics), and the
POST forms eligible for active testing (only when explicitly opted in via
`ctx.active_forms`, since submitting a form can trigger real side effects).
"""

from __future__ import annotations

from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from cyberlens.core.models import DiscoveredForm
from cyberlens.scanners.base import ScanContext


def get_testable_params(ctx: ScanContext) -> list[tuple[str, str]]:
    """Return (param_name, base_url) for every GET-testable input discovered."""
    candidates: list[tuple[str, str]] = []

    for page_url in ctx.discovered_pages:
        params = dict(parse_qsl(urlsplit(page_url).query))
        for name in params:
            candidates.append((name, page_url))

    for form in ctx.discovered_forms:
        if form.method != "get":
            continue
        for field in form.fields:
            candidates.append((field.name, form.action))

    return candidates


def post_testable_forms(ctx: ScanContext) -> list[DiscoveredForm]:
    """Return POST forms eligible for active testing (empty unless opted in)."""
    if not ctx.active_forms:
        return []
    return [form for form in ctx.discovered_forms if form.method == "post" and form.fields]


def inject_param(url: str, name: str, value: str) -> str:
    """Return `url` with query parameter `name` set to `value` (added or replaced)."""
    parts = urlsplit(url)
    params = dict(parse_qsl(parts.query))
    params[name] = value
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(params), parts.fragment))
