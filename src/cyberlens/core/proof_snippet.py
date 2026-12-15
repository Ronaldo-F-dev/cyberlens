"""Extracts a short, concrete piece of content from a response as proof of
*what* was actually retrieved — used wherever "the response differs" isn't
proof enough on its own. A byte-count or hash difference tells you two
responses aren't identical; it doesn't tell you *that* one of them is really
someone else's personal data (idor.py) or an admin page's own content
(bfla.py) — a human (or a report reader) needs something they can read.
"""

from __future__ import annotations

import json
import re

import httpx

_PII_KEYS = (
    "email", "username", "full_name", "fullname", "name", "phone", "address", "ssn", "user_id",
)
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_HEADING_RE = re.compile(r"<h1[^>]*>(.*?)</h1>", re.IGNORECASE | re.DOTALL)
_TAG_RE = re.compile(r"<[^>]+>")
_MAX_SNIPPET_LENGTH = 120


def extract_data_snippet(response: httpx.Response) -> str | None:
    """Pulls a PII-like key/value pair out of a JSON API response (email,
    username, name, ...), or falls back to an HTML page's `<title>`/`<h1>`."""
    body = response.text
    if _looks_like_json(response.headers.get("content-type", ""), body):
        snippet = extract_json_pii(body)
        if snippet:
            return snippet
    return extract_html_snippet(body)


def _looks_like_json(content_type: str, body: str) -> bool:
    if "json" in content_type.lower():
        return True
    stripped = body.lstrip()
    return stripped.startswith("{") or stripped.startswith("[")


def extract_json_pii(body: str) -> str | None:
    try:
        data = json.loads(body)
    except (json.JSONDecodeError, ValueError):
        return None

    item = data[0] if isinstance(data, list) and data else data
    if not isinstance(item, dict):
        return None

    lowered = {k.lower(): (k, v) for k, v in item.items()}
    for key in _PII_KEYS:
        if key in lowered:
            actual_key, value = lowered[key]
            if isinstance(value, (str, int)) and value not in ("", None):
                return f"{actual_key}: {value}"
    return None


def extract_html_snippet(body: str) -> str | None:
    match = _TITLE_RE.search(body) or _HEADING_RE.search(body)
    if not match:
        return None
    text = _TAG_RE.sub("", match.group(1)).strip()
    if not text:
        return None
    return text[:_MAX_SNIPPET_LENGTH]
