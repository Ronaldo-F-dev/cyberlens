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
    """Return (param_name, base_url) for every GET-testable input discovered.

    Deduplicated by (param_name, path): the same input is often discoverable
    two ways (a crawled page's own query string, and a GET form on some page
    that submits to that same path) — testing it twice would send twice the
    requests and report the same vulnerability under two separate findings.
    """
    seen: set[tuple[str, str]] = set()
    candidates: list[tuple[str, str]] = []

    def add(name: str, base_url: str) -> None:
        key = (name, urlsplit(base_url).path)
        if key in seen:
            return
        seen.add(key)
        candidates.append((name, base_url))

    for page_url in ctx.discovered_pages:
        params = dict(parse_qsl(urlsplit(page_url).query))
        for name in params:
            add(name, page_url)

    for form in ctx.discovered_forms:
        if form.method != "get":
            continue
        for field in form.fields:
            add(field.name, form.action)

    return candidates


def post_testable_forms(ctx: ScanContext) -> list[DiscoveredForm]:
    """Return POST forms eligible for active testing (empty unless opted in).

    Excludes `inferred` forms (reconstructed from loose <input> elements with no
    <form> wrapper — see crawler.py): their `action` is just the page's own URL,
    not a real submission endpoint, so POSTing to it would hit the wrong target
    (most likely the page itself) rather than whatever fetch/XHR call the page's
    JS actually makes on submit.
    """
    if not ctx.active_forms:
        return []
    return [
        form
        for form in ctx.discovered_forms
        if form.method == "post" and form.fields and not form.inferred
    ]


def inject_param(url: str, name: str, value: str) -> str:
    """Return `url` with query parameter `name` set to `value` (added or replaced)."""
    parts = urlsplit(url)
    params = dict(parse_qsl(parts.query))
    params[name] = value
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(params), parts.fragment))
