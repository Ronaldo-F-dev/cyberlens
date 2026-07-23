"""XML External Entity (XXE) injection testing.

Sends an XXE payload as a raw XML request body to the target and any
discovered POST-capable endpoints, checking whether the response
reflects the contents of a local file — the classic XXE file-disclosure
signature.

Requires `--active-forms`: unlike GET-based parameter injection (safe
by HTTP semantics), this scanner has no side-effect-free way to test —
it must POST a raw XML body to endpoints that may not expect XML at
all, which is exactly the kind of unsolicited POST request
`--active-forms` exists to gate. Endpoints that don't parse XML will
simply ignore or reject the payload; this is inherently a best-effort
check since we can't know in advance which endpoints (if any) parse XML.
"""

from __future__ import annotations

import hashlib

import httpx

from cyberlens.core.cvss import severity_from_score
from cyberlens.core.models import Finding, PassedControl
from cyberlens.scanners.base import BaseScanner, ScanContext, ScannerOutput

_XXE_PAYLOAD = (
    '<?xml version="1.0"?>\n'
    "<!DOCTYPE root [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]>\n"
    "<root>&xxe;</root>"
)
_DISCLOSURE_MARKER = "root:x:0:0:"
_MAX_ENDPOINTS = 10


class XXEScanner(BaseScanner):
    name = "xxe"

    async def run(self, ctx: ScanContext) -> ScannerOutput:
        output = ScannerOutput()

        if not ctx.active_forms:
            output.passed_controls.append(
                PassedControl(
                    label="XXE not tested",
                    detail="Requires --active-forms: testing needs a raw XML POST body sent "
                    "to endpoints that may not expect XML.",
                    scanner=self.name,
                )
            )
            return output

        endpoints = {ctx.target}
        for form in ctx.discovered_forms:
            if form.method == "post":
                endpoints.add(form.action)
        endpoints = list(endpoints)[:_MAX_ENDPOINTS]

        for url in endpoints:
            finding = await self._test_endpoint(url)
            if finding:
                output.findings.append(finding)

        if not output.findings:
            output.passed_controls.append(
                PassedControl(
                    label="No XXE detected",
                    detail=f"Posted an XXE payload to {len(endpoints)} endpoint(s); none "
                    "reflected local file contents.",
                    scanner=self.name,
                )
            )

        return output

    async def _test_endpoint(self, url: str) -> Finding | None:
        try:
            response = await self._post_xml(url)
        except httpx.HTTPError:
            return None

        if _DISCLOSURE_MARKER not in response.text:
            return None

        score = 9.1
        digest = hashlib.sha1(url.encode()).hexdigest()[:10]
        return Finding(
            id=f"xxe-confirmed-{digest}",
            title="XML External Entity (XXE) Injection",
            severity=severity_from_score(score),
            cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            cvss_score=score,
            cwe="CWE-611",
            description=f"POSTing an XML body with an external entity to {url} causes the "
            "server to read and return the contents of a local file (/etc/passwd).",
            evidence=f"POST {url} with an XXE payload -> response contains "
            f"{_DISCLOSURE_MARKER!r}.",
            impact="XXE can be used to read arbitrary local files, and in some "
            "configurations to perform server-side request forgery (SSRF) or achieve "
            "remote code execution via exposed XML parsers.",
            remediation="Disable external entity resolution (DTD processing) in the XML "
            "parser — every major XML library has a documented way to do this. Prefer a "
            "safe/hardened parser configuration by default.",
            affected_endpoint=url,
        )

    async def _post_xml(self, url: str) -> httpx.Response:
        # Uses a fresh short-lived client rather than ctx.client so the
        # Content-Type override never leaks into other scanners' requests.
        async with httpx.AsyncClient(timeout=10.0, verify=False) as client:
            return await client.post(
                url, content=_XXE_PAYLOAD, headers={"Content-Type": "application/xml"}
            )
