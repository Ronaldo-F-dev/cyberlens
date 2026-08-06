"""Host header injection testing.

Sends the target's homepage request again with the `Host` header replaced
by a fixed canary value, and checks whether that canary value comes back
unescaped in the response body or in a `Location`/absolute-URL response
header. A server that builds password-reset links, canonicalization
redirects, or cache keys directly from the incoming `Host` header instead
of a configured base URL is vulnerable to host header poisoning: an
attacker-supplied `Host` ends up embedded in output another user or a
shared cache later trusts (classic case: a password-reset email whose
link is built from `Host` and sent to the real victim, but pointing at
the attacker's domain).

A single extra GET request against the target's own homepage — no state
change, no traversal of discovered pages/forms needed, same safety profile
as `headers.py`'s own base-URL checks. Confirmation requires the exact
canary value to reappear (not a generic string-length/behavior diff),
keeping the same "near-zero false positive" bar the rest of the injection
scanners hold themselves to.
"""

from __future__ import annotations

import httpx

from cyberlens.core.cvss import severity_from_score
from cyberlens.core.models import Finding, PassedControl
from cyberlens.scanners.base import BaseScanner, ScanContext, ScannerOutput

_CANARY_HOST = "cyberlens-host-header-canary.invalid"


class HostHeaderInjectionScanner(BaseScanner):
    name = "host_header_injection"

    async def run(self, ctx: ScanContext) -> ScannerOutput:
        output = ScannerOutput()

        try:
            response = await ctx.client.get(ctx.target, headers={"Host": _CANARY_HOST})
        except httpx.HTTPError:
            return output

        reflected_in_body = _CANARY_HOST in response.text
        reflected_in_location = _CANARY_HOST in response.headers.get("location", "")

        if not (reflected_in_body or reflected_in_location):
            output.passed_controls.append(
                PassedControl(
                    label="Host header not trusted",
                    detail="An arbitrary Host header value was not reflected in the response "
                    "body or a redirect Location header.",
                    scanner=self.name,
                )
            )
            return output

        where = "Location header" if reflected_in_location else "response body"
        score = 6.5
        output.findings.append(
            Finding(
                id="host-header-injection",
                title="Host Header Injection",
                severity=severity_from_score(score),
                cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",
                cvss_score=score,
                cwe="CWE-644",
                description=f"An arbitrary `Host` header value is trusted and reflected in the {where} "
                "instead of being validated against the server's configured hostname(s).",
                evidence=f"GET {ctx.target} with Host: {_CANARY_HOST} -> value reflected in {where}.",
                impact="Content built from the Host header (password-reset links, canonical "
                "URLs, cache keys) can be poisoned with an attacker-chosen domain — commonly "
                "exploited to redirect password-reset emails to an attacker-controlled site, "
                "or, where a shared cache keys on the response without the Host header, to "
                "serve the poisoned response to other users entirely.",
                remediation="Validate the Host header against an explicit allow-list of "
                "expected hostnames at the application or reverse-proxy layer, and build "
                "absolute URLs (password resets, canonical links) from a fixed, configured "
                "base URL rather than the incoming request's Host header.",
                affected_endpoint=ctx.target,
            )
        )
        return output
