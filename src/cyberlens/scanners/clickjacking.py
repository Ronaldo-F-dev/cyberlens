"""Active clickjacking confirmation: actually embed the target in an iframe
served from a different (null/opaque) origin and check whether it renders.

Complements the passive header check in `headers.py` (which only checks
whether X-Frame-Options/CSP frame-ancestors are *present*) with a real
browser-enforced confirmation of whether framing is *actually* possible.
"""

from __future__ import annotations

from playwright.async_api import async_playwright

from cyberlens.core.cvss import severity_from_score
from cyberlens.core.models import Finding, PassedControl
from cyberlens.scanners.base import BaseScanner, ScanContext, ScannerOutput

_NAV_TIMEOUT_MS = 15_000
_FRAME_SETTLE_MS = 1500


class ClickjackingScanner(BaseScanner):
    name = "clickjacking"

    async def run(self, ctx: ScanContext) -> ScannerOutput:
        output = ScannerOutput()

        wrapper_html = (
            "<html><body>"
            f"<iframe id='cyberlens-target' src='{ctx.target}' "
            "style='width:800px;height:600px'></iframe>"
            "</body></html>"
        )

        async with async_playwright() as pw:
            browser = await pw.chromium.launch(headless=True)
            try:
                context = await browser.new_context(ignore_https_errors=True)
                page = await context.new_page()
                await page.set_content(wrapper_html, timeout=_NAV_TIMEOUT_MS)
                await page.wait_for_timeout(_FRAME_SETTLE_MS)
                framed = await self._iframe_rendered(page)
            finally:
                await browser.close()

        if framed:
            score = 6.5
            output.findings.append(
                Finding(
                    id="clickjacking-frame-confirmed",
                    title="Page Can Be Embedded in a Third-Party Iframe (Clickjacking Confirmed)",
                    severity=severity_from_score(score),
                    cvss_vector="AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
                    cvss_score=score,
                    cwe="CWE-1021",
                    description="A live browser test confirms the page renders inside an "
                    "iframe from a different origin, not just that protective headers are "
                    "absent.",
                    evidence=f"Loaded {ctx.target} inside an <iframe> on an unrelated page; "
                    "the framed content rendered successfully.",
                    impact="Confirms clickjacking is practically exploitable: an attacker can "
                    "overlay deceptive UI over the framed page to trick users into clicking "
                    "hidden elements (UI redress).",
                    remediation="Add Content-Security-Policy: frame-ancestors 'self' (preferred) "
                    "or X-Frame-Options: DENY/SAMEORIGIN.",
                    affected_endpoint=ctx.target,
                )
            )
        else:
            output.passed_controls.append(
                PassedControl(
                    label="Clickjacking (active test)",
                    detail="A live iframe-embedding attempt was blocked by the browser.",
                    scanner=self.name,
                )
            )

        return output

    async def _iframe_rendered(self, page) -> bool:
        try:
            handle = await page.query_selector("#cyberlens-target")
            if handle is None:
                return False
            frame = await handle.content_frame()
            if frame is None:
                return False
            return bool(await frame.evaluate("() => document.body && document.body.innerHTML.length > 0"))
        except Exception:
            return False
