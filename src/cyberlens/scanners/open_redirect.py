"""Open Redirect testing.

Injects an absolute URL pointing at a fixed, attacker-controlled-looking
canary host into every discovered GET parameter whose name looks like it
drives a redirect, or whose current value already is a URL/path (the same
selection strategy `ssrf.py` uses for URL-like parameters). A finding is
only raised when the server actually answers with a 3xx redirect whose
`Location` header points at that exact canary host — never merely because
the payload is reflected somewhere in the response body, which would be a
much noisier, lower-confidence signal (the same "near-zero false positive"
bar `ssrf.py`/`xxe.py` hold themselves to).

Also tries a protocol-relative variant (`//host` instead of `https://host`)
since some naive open-redirect filters block on a literal `http`/`https`
scheme prefix but forward a bare `//host` unchanged — the browser still
resolves it as absolute.

GET-only, so no `--active-forms` gate needed: following HTTP semantics,
GET requests are always safe to test, same as `ssrf`/`lfi`/`xss`.
"""

from __future__ import annotations

import hashlib
import re
from urllib.parse import parse_qsl, urlsplit

import httpx

from cyberlens.core.candidates import get_testable_params, inject_param
from cyberlens.core.cvss import severity_from_score
from cyberlens.core.models import Finding, PassedControl
from cyberlens.scanners.base import BaseScanner, ScanContext, ScannerOutput

_MAX_CANDIDATES = 15
_CANARY_HOST = "cyberlens-redirect-canary.invalid"
_PAYLOADS = (f"https://{_CANARY_HOST}/", f"//{_CANARY_HOST}/")

_REDIRECT_PARAM_NAME_RE = re.compile(
    r"url|uri|link|redirect|redir|return|returnurl|return_url|next|continue|"
    r"dest|destination|target|goto|out|forward|callback|checkout_url|success_url",
    re.IGNORECASE,
)


class OpenRedirectScanner(BaseScanner):
    name = "open_redirect"

    async def run(self, ctx: ScanContext) -> ScannerOutput:
        output = ScannerOutput()
        candidates = _select_redirect_params(ctx)[:_MAX_CANDIDATES]

        for param_name, base_url in candidates:
            finding = await self._test_param(ctx, param_name, base_url)
            if finding:
                output.findings.append(finding)

        if not candidates:
            output.passed_controls.append(
                PassedControl(
                    label="No redirect-driving parameters found",
                    detail="No discovered GET parameter looked like it drives a server-side "
                    "redirect, by name or by its current value.",
                    scanner=self.name,
                )
            )
        elif not output.findings:
            output.passed_controls.append(
                PassedControl(
                    label="No open redirect detected",
                    detail=f"Tested {len(candidates)} redirect-driving parameter(s) with an "
                    "external canary URL; none of the responses redirected there.",
                    scanner=self.name,
                )
            )

        return output

    async def _test_param(self, ctx: ScanContext, param_name: str, base_url: str) -> Finding | None:
        for payload in _PAYLOADS:
            url = inject_param(base_url, param_name, payload)
            try:
                response = await ctx.client.get(url)
            except httpx.HTTPError:
                continue

            if response.status_code not in (301, 302, 303, 307, 308):
                continue

            location = response.headers.get("location", "")
            if _redirects_to_canary(location):
                return self._finding(param_name, base_url, url, location)

        return None

    def _finding(self, param_name: str, location: str, url: str, redirect_target: str) -> Finding:
        score = 6.1
        digest = hashlib.sha1(f"{location}:{param_name}".encode()).hexdigest()[:10]
        return Finding(
            id=f"open-redirect-{digest}",
            title=f"Open Redirect via '{param_name}'",
            severity=severity_from_score(score),
            cvss_vector="AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
            cvss_score=score,
            cwe="CWE-601",
            description=f"Setting '{param_name}' to an external URL causes the server to "
            "issue a redirect there instead of validating the destination stays on-site.",
            evidence=f"GET {url} -> Location: {redirect_target}",
            impact="An attacker can craft a link that appears to point at this trusted domain "
            "but actually forwards the victim to an attacker-controlled site — commonly used "
            "for phishing, OAuth token theft via a manipulated redirect_uri, or to lend "
            "credibility to a malicious download.",
            remediation="Validate redirect destinations against an allow-list of known-safe, "
            "same-origin paths instead of forwarding to any URL supplied in a parameter. If "
            "external redirects are required, use an indirection token mapped server-side to "
            "the real destination rather than accepting a raw URL.",
            affected_endpoint=location,
        )


def _redirects_to_canary(location: str) -> bool:
    if not location:
        return False
    if location.startswith("//"):
        location = f"https:{location}"
    host = urlsplit(location).hostname or ""
    return host.lower() == _CANARY_HOST


def _select_redirect_params(ctx: ScanContext) -> list[tuple[str, str]]:
    selected: list[tuple[str, str]] = []
    for param_name, base_url in get_testable_params(ctx):
        if _REDIRECT_PARAM_NAME_RE.search(param_name):
            selected.append((param_name, base_url))
            continue
        current_value = dict(parse_qsl(urlsplit(base_url).query)).get(param_name, "")
        if current_value.startswith(("http://", "https://", "/")):
            selected.append((param_name, base_url))
    return selected
