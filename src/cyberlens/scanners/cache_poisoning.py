"""Web cache poisoning testing — passive/heuristic, like `csrf.py`'s default mode.

Actually proving web cache poisoning means demonstrating that a *second*,
unrelated request later receives the poisoned response back from a shared
cache — which requires poisoning a real cache another visitor's traffic
also goes through. Doing that against a live target's shared
infrastructure is the actual attack, not a safe way to test for it (any
other visitor hitting the same cached URL in the meantime would receive
the injected content). So unlike `ssrf.py`/`lfi.py`/`open_redirect.py`,
this scanner deliberately does not attempt to prove poisoning end-to-end.

Instead it flags the same two structural preconditions every real cache
poisoning report is built on, from a single request: (1) an unkeyed input
— here, the `X-Forwarded-Host` header, the single most common unkeyed
cache key gap — is reflected into the response, and (2) the response
looks cacheable (a shared-cache indicator header is present, or
Cache-Control allows caching without varying on the header). Both present
is a strong, well-established signal, but — like `bfla.py`'s
authenticated-account heuristic — still needs a human to confirm an
actual shared cache sits in front of the response before treating it as
exploitable, so it's reported as MEDIUM rather than the near-certain
severities `ssrf`/`lfi` use for a directly confirmed exploit.

A single extra GET request against the target's own homepage — same
safety profile as `headers.py`/`host_header_injection.py`.
"""

from __future__ import annotations

import re

import httpx

from cyberlens.core.cvss import score_from_vector, severity_from_score
from cyberlens.core.models import Finding, PassedControl
from cyberlens.scanners.base import BaseScanner, ScanContext, ScannerOutput

_CANARY_HOST = "cyberlens-cache-poison-canary.invalid"
_CACHE_INDICATOR_HEADERS = ("x-cache", "cf-cache-status", "age", "x-varnish", "x-cache-hits")
_MAX_AGE_RE = re.compile(r"max-age=(\d+)")
_VECTOR = "AV:N/AC:H/PR:N/UI:R/S:C/C:N/I:H/A:N"


class CachePoisoningScanner(BaseScanner):
    name = "cache_poisoning"

    async def run(self, ctx: ScanContext) -> ScannerOutput:
        output = ScannerOutput()

        try:
            response = await ctx.client.get(ctx.target, headers={"X-Forwarded-Host": _CANARY_HOST})
        except httpx.HTTPError:
            return output

        reflected = _CANARY_HOST in response.text or _CANARY_HOST in response.headers.get("location", "")
        cacheable = _looks_cacheable(response.headers)

        if not reflected:
            output.passed_controls.append(
                PassedControl(
                    label="X-Forwarded-Host not reflected",
                    detail="An arbitrary X-Forwarded-Host header value was not reflected in "
                    "the response body or a redirect Location header.",
                    scanner=self.name,
                )
            )
            return output

        if not cacheable:
            output.passed_controls.append(
                PassedControl(
                    label="Reflected header on a non-cacheable response",
                    detail="X-Forwarded-Host is reflected, but the response does not look "
                    "cacheable (no shared-cache indicator header, and Cache-Control does not "
                    "permit caching) — a prerequisite for actual cache poisoning impact.",
                    scanner=self.name,
                )
            )
            return output

        score = score_from_vector(_VECTOR)
        output.findings.append(
            Finding(
                id="cache-poisoning-unkeyed-x-forwarded-host",
                title="Potential Web Cache Poisoning via Unkeyed X-Forwarded-Host",
                severity=severity_from_score(score),
                cvss_vector=_VECTOR,
                cvss_score=score,
                cwe="CWE-444",
                description="The `X-Forwarded-Host` header is reflected into the response, and "
                "the response looks cacheable — the two preconditions for web cache poisoning. "
                "This is a heuristic finding: confirming real impact requires manually verifying "
                "a shared cache sits in front of this response and does not vary its cache key "
                "on this header.",
                evidence=f"GET {ctx.target} with X-Forwarded-Host: {_CANARY_HOST} -> value "
                f"reflected; Cache-Control: {response.headers.get('cache-control', '(absent)')}, "
                f"cache indicator headers present: "
                f"{[h for h in _CACHE_INDICATOR_HEADERS if h in response.headers] or 'none'}.",
                impact="If a shared cache in front of this application does not vary its cache "
                "key on X-Forwarded-Host, an attacker can poison the cached response for a "
                "shared URL — every subsequent visitor served from that cache entry (until it "
                "expires) receives the attacker's injected content instead of the real page.",
                remediation="Either strip/ignore X-Forwarded-Host entirely unless explicitly "
                "needed, or ensure the cache's key includes it (Vary: X-Forwarded-Host) so a "
                "poisoned value can't be served to a different, unrelated request.",
                affected_endpoint=ctx.target,
            )
        )
        return output


def _looks_cacheable(headers: httpx.Headers) -> bool:
    cache_control = headers.get("cache-control", "").lower()
    if "no-store" in cache_control or "private" in cache_control or "no-cache" in cache_control:
        return False
    if any(h in headers for h in _CACHE_INDICATOR_HEADERS):
        return True
    if "public" in cache_control:
        return True
    match = _MAX_AGE_RE.search(cache_control)
    return bool(match and int(match.group(1)) > 0)
