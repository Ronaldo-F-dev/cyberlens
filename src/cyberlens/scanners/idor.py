"""Broken access control / IDOR testing.

For each API endpoint observed with a purely numeric resource-ID path
segment during the authenticated crawl (see `ctx.observed_get_requests`,
populated by `crawler.py`'s browser-based fetch), this checks two distinct
things using the *same* authenticated session used to reach the target
in the first place:

1. Does substituting a neighboring ID (classic sequential-ID enumeration)
   return a distinct, seemingly valid response? If so, the session may be
   able to read another user's resource simply by changing a number in the
   URL — CWE-639, Insecure Direct Object Reference.
2. Does the *original* URL return the same content with no session/cookies
   at all? If so, whatever access control the app has isn't actually being
   enforced server-side — CWE-306, Missing Authentication.

Candidates come from real backend API calls the crawler observed (XHR/
fetch), not the page URLs themselves: for a JS-driven SPA, a plain GET to
the page's own URL (e.g. `/orders/42`) usually just returns the same
static shell HTML regardless of the ID in the path — the actual data (and
whatever access control decision matters) lives behind the API call the
page's own JavaScript makes (e.g. `https://api.example.com/orders/42`),
often on a different subdomain entirely.

Deliberately GET-only, so no `--active-forms` gate is needed — like the
GET-input testing in xss/sqli/ssti, a GET request is conventionally
side-effect-free. Deliberately skips UUID-keyed resources: a UUID isn't
guessable/adjacent the way a sequential integer is, so there's no
meaningful "neighboring ID" to test without already knowing a second
real user's identifier — a different vulnerability class (leaked
reference) this heuristic can't test for.

Requires an authenticated session (`--auth-username`): an authorization
bypass is only meaningful when there's a "what's mine vs. not mine"
boundary to test in the first place.
"""

from __future__ import annotations

import hashlib
import re
from urllib.parse import urlparse

import httpx

from cyberlens.core.cvss import severity_from_score
from cyberlens.core.models import Finding, PassedControl
from cyberlens.core.proof_snippet import extract_data_snippet
from cyberlens.scanners.base import BaseScanner, ScanContext, ScannerOutput

_ID_SEGMENT = re.compile(r"/(\d{1,10})(?=/|$|\?)")
_MAX_CANDIDATES = 12
_MIN_BODY_BYTES = 40
_REQUEST_TIMEOUT = httpx.Timeout(10.0)


class IdorScanner(BaseScanner):
    name = "idor"

    async def run(self, ctx: ScanContext) -> ScannerOutput:
        output = ScannerOutput()

        if not ctx.authenticated:
            output.passed_controls.append(
                PassedControl(
                    label="IDOR / broken access control testing not performed",
                    detail="Requires an authenticated session (--auth-username) to establish "
                    "what counts as 'someone else's data' in the first place.",
                    scanner=self.name,
                )
            )
            return output

        candidates = _select_candidates(ctx.observed_get_requests)
        if not candidates:
            output.passed_controls.append(
                PassedControl(
                    label="No ID-bearing API endpoint observed to test for IDOR",
                    detail="No GET request with a numeric resource-ID path segment was "
                    "observed during the authenticated crawl.",
                    scanner=self.name,
                )
            )
            return output

        tested = 0
        async with httpx.AsyncClient(timeout=_REQUEST_TIMEOUT, follow_redirects=True) as anon_client:
            for url, id_start, id_end, original_id in candidates:
                try:
                    own_response = await ctx.client.get(url)
                except httpx.HTTPError:
                    continue
                if own_response.status_code != 200 or len(own_response.content) < _MIN_BODY_BYTES:
                    continue
                tested += 1

                neighbor_id = _neighboring_id(original_id)
                neighbor_url = url[:id_start] + neighbor_id + url[id_end:]

                idor_finding, idor_control = await self._test_sequential_id(
                    ctx, url, neighbor_url, original_id, neighbor_id, own_response
                )
                if idor_finding:
                    output.findings.append(idor_finding)
                else:
                    output.passed_controls.append(idor_control)

                auth_finding = await self._test_missing_auth(anon_client, url, own_response)
                if auth_finding:
                    output.findings.append(auth_finding)

        if tested == 0:
            output.passed_controls.append(
                PassedControl(
                    label="No ID-bearing API endpoint reachable to test for IDOR",
                    detail=f"{len(candidates)} candidate endpoint(s) were observed, but none "
                    "responded successfully to the authenticated session.",
                    scanner=self.name,
                )
            )

        return output

    async def _test_sequential_id(
        self,
        ctx: ScanContext,
        url: str,
        neighbor_url: str,
        original_id: str,
        neighbor_id: str,
        own_response: httpx.Response,
    ) -> tuple[Finding | None, PassedControl | None]:
        try:
            neighbor_response = await ctx.client.get(neighbor_url)
        except httpx.HTTPError:
            return None, PassedControl(
                label=f"IDOR test inconclusive on {urlparse(url).path}",
                detail=f"The neighboring-ID request ({neighbor_url}) failed to complete.",
                scanner=self.name,
            )

        if (
            neighbor_response.status_code == 200
            and len(neighbor_response.content) >= _MIN_BODY_BYTES
            and neighbor_response.content != own_response.content
        ):
            own_snippet = extract_data_snippet(own_response)
            neighbor_snippet = extract_data_snippet(neighbor_response)
            has_concrete_proof = bool(
                own_snippet and neighbor_snippet and own_snippet != neighbor_snippet
            )
            score = 8.6 if has_concrete_proof else 7.1
            title = (
                "Insecure Direct Object Reference (IDOR, Confirmed)"
                if has_concrete_proof
                else "Possible Insecure Direct Object Reference (IDOR)"
            )
            evidence = (
                f"GET {url} -> {own_response.status_code} "
                f"({len(own_response.content)} bytes); GET {neighbor_url} -> "
                f"{neighbor_response.status_code} ({len(neighbor_response.content)} bytes, "
                "different content)"
            )
            description = (
                f"Using the same authenticated session that successfully fetched "
                f"{url}, substituting its resource ID ({original_id} -> {neighbor_id}) also "
                "returned a distinct, seemingly valid response."
            )
            impact = (
                "An authenticated user may be able to read (and, if the endpoint also "
                "accepts writes, modify) other users' resources simply by changing an ID in "
                "the request — a broken access control failure."
            )
            if has_concrete_proof:
                evidence += (
                    f". Own session's record: {own_snippet}. Neighboring-ID record: "
                    f"{neighbor_snippet} — concrete proof these are two different users' "
                    "records, not just two different byte counts."
                )
                description += (
                    f" This session's own record has {own_snippet}, while the neighboring "
                    f"ID's record has {neighbor_snippet} — two visibly different identities."
                )
            else:
                impact += (
                    " This is heuristic: manually confirm the response actually belongs to "
                    "a different user/record before prioritizing remediation."
                )
            return (
                Finding(
                    id=f"idor-sequential-id-{hashlib.sha1(f'{url}:{neighbor_url}'.encode()).hexdigest()[:10]}",
                    title=title,
                    severity=severity_from_score(score),
                    cvss_vector="AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
                    cvss_score=score,
                    cwe="CWE-639",
                    description=description,
                    evidence=evidence,
                    impact=impact,
                    remediation="Verify server-side, on every request, that the authenticated "
                    "user actually owns or is authorized to access the specific resource ID "
                    "requested — never rely on an ID being hard to guess as an access control.",
                    affected_endpoint=url,
                    # No poc_context here, deliberately: reproducing this one needs the real
                    # authenticated session's own cookies/token, which would mean embedding a
                    # live credential into a shareable report (see core/poc_export.py) — a
                    # separate risk from "needs a browser", not one worth taking for a PoC
                    # script. The missing-auth finding below needs no session at all, so it's
                    # exempt from this concern and does get a poc_context.
                ),
                None,
            )

        return None, PassedControl(
            label=f"No IDOR confirmed on {urlparse(url).path}",
            detail=f"Substituting the resource ID ({original_id} -> {neighbor_id}) did not "
            "return a distinct, valid-looking response using the authenticated session.",
            scanner=self.name,
        )

    async def _test_missing_auth(
        self, anon_client: httpx.AsyncClient, url: str, own_response: httpx.Response
    ) -> Finding | None:
        try:
            anon_response = await anon_client.get(url)
        except httpx.HTTPError:
            return None

        if (
            anon_response.status_code == 200
            and len(anon_response.content) >= _MIN_BODY_BYTES
            and anon_response.content == own_response.content
        ):
            score = 8.2
            return Finding(
                id=f"broken-access-control-missing-auth-{hashlib.sha1(url.encode()).hexdigest()[:10]}",
                title="Authenticated Endpoint Reachable Without Authentication",
                severity=severity_from_score(score),
                cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                cvss_score=score,
                cwe="CWE-306",
                description=f"{url} returned identical content with no session/cookies at all "
                "as it did for the authenticated session observed calling it.",
                evidence=f"Authenticated GET {url} -> {own_response.status_code} "
                f"({len(own_response.content)} bytes); anonymous GET -> "
                f"{anon_response.status_code} (identical content)",
                impact="Data intended to require a logged-in session is reachable by anyone, "
                "with no authentication at all.",
                remediation="Require and verify a valid authenticated session on this endpoint "
                "before returning any data.",
                affected_endpoint=url,
                poc_context={"url": url},
            )
        return None


def _neighboring_id(original_id: str) -> str:
    value = int(original_id)
    return str(value - 1) if value > 1 else str(value + 1)


def _select_candidates(observed: list[str]) -> list[tuple[str, int, int, str]]:
    """Return (url, id_start, id_end, id_value) for up to `_MAX_CANDIDATES`
    observed GET requests whose path contains a purely numeric segment.

    Deduplicated by URL "shape" (path with the ID masked out), so
    `/api/orders/1` and `/api/orders/2` count as one candidate to test, not
    two — testing every instance of the same pattern would multiply request
    volume for no additional signal.
    """
    seen_shapes: set[str] = set()
    candidates: list[tuple[str, int, int, str]] = []

    for url in observed:
        match = None
        for candidate_match in _ID_SEGMENT.finditer(url):
            match = candidate_match  # last match: usually the actual resource id
        if match is None:
            continue

        shape = url[: match.start(1)] + "{id}" + url[match.end(1) :]
        if shape in seen_shapes:
            continue
        seen_shapes.add(shape)
        candidates.append((url, match.start(1), match.end(1), match.group(1)))
        if len(candidates) >= _MAX_CANDIDATES:
            break

    return candidates
