"""Broken access control via API version downgrade: looks at paths already
discovered or observed during the crawl for a versioned API segment
(`/v2/`, `/api/v1.1/`, ...), then checks whether an older or unversioned
sibling of the SAME resource is reachable anonymously with real content,
even though the current version properly denies anonymous access. An
access-control fix shipped to the current version often leaves an older
(or legacy unversioned) route still mounted and still vulnerable — the
same resource, same data, no fix applied there.

Uses a fresh, unauthenticated client for every probe — never `ctx.client`,
which may already carry an authenticated session from a concurrent stage
(see bfla.py's own `_fetch_baseline` for the same reasoning). The
comparison is specifically anonymous-vs-anonymous across versions.

Never guesses at a versioned path that was never actually seen: if
nothing discovered/observed during the crawl contains a version segment,
this scanner does nothing — the same restraint idor.py shows skipping
UUID-keyed resources it has no real signal about.
"""

from __future__ import annotations

import re
from urllib.parse import urljoin

import httpx

from cyberlens.core.admin_candidates import looks_like_real_access
from cyberlens.core.cvss import severity_from_score
from cyberlens.core.models import Finding, PassedControl
from cyberlens.core.proof_snippet import extract_data_snippet
from cyberlens.scanners.base import BaseScanner, ScanContext, ScannerOutput

_TIMEOUT_SECONDS = 10.0
_MAX_CANDIDATES_TESTED = 5
_VERSION_RE = re.compile(r"(/v(\d+)(?:\.\d+)?/)", re.IGNORECASE)


class ApiVersionBolaScanner(BaseScanner):
    name = "api_version_bola"

    async def run(self, ctx: ScanContext) -> ScannerOutput:
        output = ScannerOutput()

        candidates = _select_versioned_paths(ctx)
        if not candidates:
            output.passed_controls.append(
                PassedControl(
                    label="No versioned API paths discovered",
                    detail="No discovered/observed path contained an API version segment "
                    "(e.g. /v1/, /api/v2/) to test for a version-downgrade bypass.",
                    scanner=self.name,
                )
            )
            return output

        async with httpx.AsyncClient(timeout=_TIMEOUT_SECONDS, follow_redirects=True) as client:
            for original_url, alternates in candidates[:_MAX_CANDIDATES_TESTED]:
                finding = await self._test_candidate(client, original_url, alternates)
                if finding:
                    output.findings.append(finding)
                    return output

        output.passed_controls.append(
            PassedControl(
                label="No API version-downgrade bypass confirmed",
                detail=f"Tested {min(len(candidates), _MAX_CANDIDATES_TESTED)} versioned "
                "path(s) for an alternate-version bypass; none succeeded where the current "
                "version was properly protected.",
                scanner=self.name,
            )
        )
        return output

    async def _test_candidate(
        self, client: httpx.AsyncClient, original_url: str, alternates: list[str]
    ) -> Finding | None:
        try:
            original_response = await client.get(original_url)
        except httpx.HTTPError:
            return None
        if looks_like_real_access(original_response):
            return None  # not actually gated anonymously - no downgrade story here

        for alt_url in alternates:
            try:
                alt_response = await client.get(alt_url)
            except httpx.HTTPError:
                continue
            if looks_like_real_access(alt_response):
                return self._finding(original_url, alt_url, alt_response)
        return None

    def _finding(self, original_url: str, alt_url: str, alt_response: httpx.Response) -> Finding:
        score = 8.2
        snippet = extract_data_snippet(alt_response)
        evidence = (
            f"GET {original_url} (anonymous) -> denied/gated. GET {alt_url} (anonymous, "
            f"same resource, different API version) -> HTTP {alt_response.status_code}, "
            "real content returned."
        )
        if snippet:
            evidence += f" Retrieved: {snippet}"
        return Finding(
            id="api-version-bola-confirmed",
            title="Broken Access Control via API Version Downgrade (Confirmed)",
            severity=severity_from_score(score),
            cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            cvss_score=score,
            cwe="CWE-863",
            description=f"The same resource is protected under its current API version at "
            f"{original_url}, but reachable anonymously under a different version at "
            f"{alt_url} — an access-control fix was applied to one version and not the other.",
            evidence=evidence,
            impact="An attacker blocked by the current API version's authorization check "
            "can simply switch to an older or unversioned sibling route and reach the same "
            "data or action unauthenticated.",
            remediation="Enforce authorization centrally (shared middleware or a gateway "
            "applied to every version), not per-version; retire and actually remove old API "
            "versions rather than leaving them mounted indefinitely.",
            affected_endpoint=alt_url,
            poc_context={"original_url": original_url, "alt_url": alt_url},
        )


def _select_versioned_paths(ctx: ScanContext) -> list[tuple[str, list[str]]]:
    seen_urls: set[str] = set()
    candidates: list[tuple[str, list[str]]] = []

    urls = list(ctx.observed_get_requests) + [
        urljoin(ctx.target, path) for path in ctx.discovered_endpoints
    ]
    for url in urls:
        if url in seen_urls:
            continue
        match = _VERSION_RE.search(url)
        if not match:
            continue
        seen_urls.add(url)
        alternates = _alternate_version_urls(url, match)
        if alternates:
            candidates.append((url, alternates))

    return candidates


def _alternate_version_urls(url: str, match: re.Match) -> list[str]:
    version_number = int(match.group(2))
    alternates: list[str] = []

    seen = {version_number}
    for alt_version in (version_number - 1, 1):
        if alt_version < 1 or alt_version in seen:
            continue
        seen.add(alt_version)
        alt_segment = f"/v{alt_version}/"
        alternates.append(url[: match.start(1)] + alt_segment + url[match.end(1) :])

    unversioned = url[: match.start(1)] + "/" + url[match.end(1) :]
    if unversioned != url:
        alternates.append(unversioned)

    return alternates
