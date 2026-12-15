"""Broken Function Level Authorization (BFLA) testing.

Checks whether privileged/admin-sounding functions are reachable by
someone who shouldn't have access to them: an anonymous visitor first
(the strong, unambiguous signal — `discovery.py` already flags bare
`/admin` reachability, but this specifically targets a wider set of
administrative *functions* across common framework conventions, and
judges the response as functional content rather than just "some page
exists there"), and — only if `--auth-username` was used — the same
authenticated non-admin session (a weaker, heuristic signal, since this
tool has no way to know whether that account is legitimately an
administrator).

Candidates come from a shared list of common admin/management path
conventions across popular frameworks (Django admin, Spring Boot Actuator,
generic REST admin namespaces, ...), plus any admin-sounding API endpoint
`crawler.py` observed being called for real (`ctx.observed_get_requests`)
— see `core/admin_candidates.py`, shared with `jwt_auth.py`'s
privilege-escalation-proof check. Uses the same soft-404-baseline
technique as `discovery.py` so a JS-SPA that serves the same 200 shell
for every path doesn't get flagged as "every admin path is reachable".

A confirmed finding's evidence includes a concrete snippet of what was
actually retrieved (the page's own `<title>` or first heading, when one
is present) rather than just "content differs from baseline" — proof of
*what* was accessed, not only that *something* was.

GET-only, so no `--active-forms` gate needed.
"""

from __future__ import annotations

import hashlib
import uuid
from urllib.parse import urljoin, urlparse

import httpx

from cyberlens.core.admin_candidates import GATE_MARKERS, select_admin_candidates
from cyberlens.core.cvss import severity_from_score
from cyberlens.core.models import Finding, PassedControl
from cyberlens.core.proof_snippet import extract_html_snippet
from cyberlens.scanners.base import BaseScanner, ScanContext, ScannerOutput

_MAX_CANDIDATES = 21  # the 16 curated paths below, plus room for a few observed-endpoint matches
_LENGTH_TOLERANCE_BYTES = 32
_TIMEOUT_SECONDS = 10.0


class BFLAScanner(BaseScanner):
    name = "bfla"

    async def run(self, ctx: ScanContext) -> ScannerOutput:
        output = ScannerOutput()
        candidates = select_admin_candidates(ctx, _MAX_CANDIDATES)

        if not candidates:
            output.passed_controls.append(
                PassedControl(
                    label="No admin-like function endpoints to test",
                    detail="None of the common admin/management paths responded, and none of "
                    "the endpoints observed during the crawl looked admin-related.",
                    scanner=self.name,
                )
            )
            return output

        async with httpx.AsyncClient(timeout=_TIMEOUT_SECONDS, follow_redirects=True) as anon_client:
            baseline = await self._fetch_baseline(anon_client, ctx.target)
            for url in candidates:
                finding, control = await self._test_candidate(ctx, anon_client, url, baseline)
                if finding:
                    output.findings.append(finding)
                else:
                    output.passed_controls.append(control)

        return output

    async def _fetch_baseline(self, anon_client: httpx.AsyncClient, target: str) -> dict | None:
        probe_path = f"/cyberlens-nonexistent-{uuid.uuid4().hex[:12]}"
        try:
            response = await anon_client.get(urljoin(target, probe_path))
        except httpx.HTTPError:
            return None
        return {
            "status_code": response.status_code,
            "length": len(response.content),
            "hash": hashlib.sha256(response.content).hexdigest(),
        }

    async def _test_candidate(
        self, ctx: ScanContext, anon_client: httpx.AsyncClient, url: str, baseline: dict | None
    ) -> tuple[Finding | None, PassedControl]:
        try:
            anon_response = await anon_client.get(url)
        except httpx.HTTPError:
            return None, PassedControl(
                label=f"No BFLA confirmed on {urlparse(url).path}",
                detail="The anonymous request failed to complete.",
                scanner=self.name,
            )

        if _looks_functional(anon_response, baseline):
            return self._finding(url, "an anonymous visitor", heuristic=False, response=anon_response), None

        if ctx.authenticated:
            try:
                auth_response = await ctx.client.get(url)
            except httpx.HTTPError:
                auth_response = None
            if auth_response is not None and _looks_functional(auth_response, baseline):
                return (
                    self._finding(
                        url,
                        "the authenticated test account — verify it isn't legitimately an administrator",
                        heuristic=True,
                        response=auth_response,
                    ),
                    None,
                )

        detail = "Not reachable anonymously" + (
            ", nor with the authenticated session." if ctx.authenticated else "."
        )
        return None, PassedControl(
            label=f"No BFLA confirmed on {urlparse(url).path}", detail=detail, scanner=self.name
        )

    async def verify(self, ctx: ScanContext, finding: Finding) -> None:
        """Re-probes an anonymous-access ('confirmed') finding on a fresh request with a
        fresh baseline. The authenticated ('heuristic') variant is deliberately left
        unverified — see the module docstring: whether that account is legitimately an
        administrator is a judgment call no re-probe can resolve."""
        info = finding.verify_context
        if not info or "url" not in info:
            return

        async with httpx.AsyncClient(timeout=_TIMEOUT_SECONDS, follow_redirects=True) as anon_client:
            try:
                baseline = await self._fetch_baseline(anon_client, ctx.target)
                anon_response = await anon_client.get(info["url"])
            except httpx.HTTPError as exc:
                finding.verification_status = "error"
                finding.verification_note = f"Re-probe request failed: {exc!r}"
                return

        if _looks_functional(anon_response, baseline):
            finding.verification_status = "reproduced"
            finding.verification_note = (
                "The anonymous request still returns functional content on an independent re-probe."
            )
        else:
            finding.verification_status = "not_reproduced"
            finding.verification_note = (
                "The anonymous request no longer returns functional content on a second, "
                "independent probe — access control may have changed, or this was a "
                "transient result. Still shown below for manual review, not dropped "
                "automatically."
            )

    def _finding(
        self, url: str, who: str, heuristic: bool, response: httpx.Response
    ) -> Finding:
        score = 5.3 if heuristic else 8.1
        title = (
            "Possible Broken Function Level Authorization (Needs Manual Verification)"
            if heuristic
            else "Broken Function Level Authorization (BFLA)"
        )
        vector = (
            "AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N" if heuristic else "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N"
        )
        digest = hashlib.sha1(url.encode()).hexdigest()[:10]
        snippet = extract_html_snippet(response.text)
        evidence = f"GET {url} -> content distinct from the site's not-found baseline, with no login-gate marker in the response."
        if snippet:
            evidence += f" Retrieved content: \"{snippet}\" — proof of what was actually accessed, not just that something was."
        return Finding(
            id=f"bfla-{'heuristic' if heuristic else 'confirmed'}-{digest}",
            verify_context=None if heuristic else {"url": url},
            title=title,
            severity=severity_from_score(score),
            cvss_vector=vector,
            cvss_score=score,
            cwe="CWE-862",
            description=f"An admin/management-looking function at {url} responded with what "
            f"looks like real functional content to {who}, instead of a login gate or "
            "permission error.",
            evidence=evidence,
            impact="A privileged administrative function reachable by users who shouldn't have "
            "access to it can lead to full application compromise, depending on what the "
            "function actually does.",
            remediation="Enforce function-level authorization checks server-side on every "
            "privileged endpoint, independent of whether the UI hides the corresponding "
            "link/button for non-admin users.",
            affected_endpoint=url,
        )




def _looks_functional(response: httpx.Response, baseline: dict | None) -> bool:
    if response.status_code != 200:
        return False

    if baseline is not None and baseline["status_code"] == 200:
        body_hash = hashlib.sha256(response.content).hexdigest()
        if body_hash == baseline["hash"]:
            return False
        if abs(len(response.content) - baseline["length"]) < _LENGTH_TOLERANCE_BYTES:
            return False

    body = response.text.lower()
    return not any(marker in body for marker in GATE_MARKERS)
