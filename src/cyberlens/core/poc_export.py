"""Generates a standalone, dependency-free Python reproduction script for a
handful of Confirmed findings whose entire proof is a read-only HTTP
exchange — letting anyone re-verify the finding by running one file,
without installing CyberLens. Inspired by the "PoC standard" in
Exploit-Garbage/Plumb's knowledge base: a single-file, stdlib-only script
whose only required input is the target.

Deliberately narrow: only generated for finding types whose whole proof is
an anonymous GET/POST this script can replay byte-for-byte (denied without
credentials, granted with them, or granted with none at all). Findings
that need a real login, a multipart upload, or a browser session to
reproduce (sqli_auth_bypass, mass_assignment, file_upload, idor) aren't
covered here — a stdlib-only script can't drive a browser or hold a live
session the way those checks do; their human-readable `evidence` field
remains the reproduction path for those.

Every value taken from the scan (URLs, headers, a GraphQL query) is
embedded via `repr()`, never raw string interpolation — it originates
from the target, so it's untrusted, and `repr()` is what keeps it a
harmless string literal in the generated script rather than executable
code.
"""

from __future__ import annotations

from cyberlens.core.models import Finding

_HEADER = '''#!/usr/bin/env python3
"""Standalone reproduction script for a CyberLens finding.

Finding: {title}
Finding id: {finding_id}

No dependencies beyond the Python standard library.
Usage: python3 {script_name}.py
"""

import urllib.error
import urllib.request

'''


def generate_poc(finding: Finding) -> str | None:
    context = finding.poc_context or finding.verify_context
    if not context:
        return None

    if finding.id.startswith("jwt-privilege-escalation-proven-"):
        return _anon_vs_headers_poc(finding, context["url"], context["forged_headers"])
    if finding.id.startswith("bfla-confirmed-"):
        return _anon_only_poc(finding, context["url"])
    if finding.id.startswith("graphql-field-authz-bypass-"):
        return _graphql_poc(finding, context["url"], context["query"])
    if finding.id == "api-version-bola-confirmed":
        return _version_downgrade_poc(finding, context["original_url"], context["alt_url"])
    return None


def _script_header(finding: Finding) -> str:
    return _HEADER.format(
        title=finding.title,
        finding_id=finding.id,
        script_name=f"poc_{finding.id}",
    )


def _fetch_snippet() -> str:
    return '''
def fetch(label, url, headers=None, data=None):
    request = urllib.request.Request(url, headers=headers or {}, data=data)
    try:
        response = urllib.request.urlopen(request, timeout=10)
        body = response.read(1000).decode(errors="replace")
        print(f"[{label}] HTTP {response.status}")
        print(body[:500])
        return response.status, body
    except urllib.error.HTTPError as exc:
        print(f"[{label}] HTTP {exc.code}")
        return exc.code, ""
'''


def _anon_vs_headers_poc(finding: Finding, url: str, forged_headers: dict) -> str:
    return (
        _script_header(finding)
        + _fetch_snippet()
        + f"""
URL = {url!r}
FORGED_HEADERS = {forged_headers!r}


def main():
    fetch("anonymous, no auth", URL)
    fetch("forged credentials", URL, headers=FORGED_HEADERS)


if __name__ == "__main__":
    main()
"""
    )


def _anon_only_poc(finding: Finding, url: str) -> str:
    return (
        _script_header(finding)
        + _fetch_snippet()
        + f"""
URL = {url!r}


def main():
    fetch("anonymous, no auth", URL)


if __name__ == "__main__":
    main()
"""
    )


def _graphql_poc(finding: Finding, url: str, query: str) -> str:
    return (
        _script_header(finding)
        + _fetch_snippet()
        + f"""
import json

URL = {url!r}
QUERY = {query!r}


def main():
    fetch(
        "anonymous GraphQL query",
        URL,
        headers={{"Content-Type": "application/json"}},
        data=json.dumps({{"query": QUERY}}).encode(),
    )


if __name__ == "__main__":
    main()
"""
    )


def _version_downgrade_poc(finding: Finding, original_url: str, alt_url: str) -> str:
    return (
        _script_header(finding)
        + _fetch_snippet()
        + f"""
ORIGINAL_URL = {original_url!r}
ALT_URL = {alt_url!r}


def main():
    fetch("current version (anonymous, expected denied)", ORIGINAL_URL)
    fetch("alternate version (anonymous, expected granted)", ALT_URL)


if __name__ == "__main__":
    main()
"""
    )
