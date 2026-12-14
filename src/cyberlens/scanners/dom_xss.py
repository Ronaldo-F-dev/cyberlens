"""DOM-based XSS testing via the URL fragment (`location.hash`), confirmed by actual
script execution in a real browser — the client-side counterpart to xss.py's
server-reflected check.

The fragment identifier is never sent to the server (RFC 3986 §3.5): a page that
reads `location.hash` and writes it into the DOM through an unsafe sink
(`innerHTML`/`outerHTML`/`document.write`/a hash-based router, ...) is vulnerable
regardless of anything the server does or doesn't reflect — exactly the case xss.py's
check cannot see, since the payload never appears anywhere in the HTTP request or
response to even look for.

Tests every crawled page (not query parameters — nothing about this technique is
parameter-specific; the fragment is appended to the bare page URL) by navigating
directly to `{page_url}#{payload}`, using the same universal HTML-execution payload
as xss.py. This only catches a sink that reads the hash on initial page load — a
sink driven only by a `hashchange` event listener (common in hash-based routers that
only react to in-page navigation, not the page's own initial load) is a known gap,
left for a future pass rather than silently claimed as covered.
"""

from __future__ import annotations

import base64
import hashlib
import uuid
from urllib.parse import quote

from cyberlens.core.browsers import apply_session, merge_engine_outputs, run_across_engines
from cyberlens.core.cvss import severity_from_score
from cyberlens.core.models import Finding, PassedControl
from cyberlens.scanners.base import BaseScanner, ScanContext, ScannerOutput

_MAX_PAGES = 15
_NAV_TIMEOUT_MS = 20_000
_PAYLOAD_TEMPLATE = '<img src=x onerror="window.{marker}=1">'


class DomXSSScanner(BaseScanner):
    name = "dom_xss"

    async def run(self, ctx: ScanContext) -> ScannerOutput:
        pages = sorted(ctx.discovered_pages)[:_MAX_PAGES]

        if not pages:
            output = ScannerOutput()
            output.passed_controls.append(
                PassedControl(
                    label="No pages discovered to test for DOM-based XSS",
                    detail="No crawled pages were available (run the `crawler` module first).",
                    scanner=self.name,
                )
            )
            return output

        async def check(engine_name: str, browser) -> ScannerOutput:
            return await self._check_one_engine(ctx, browser, pages)

        per_engine = await run_across_engines(check)
        merged = merge_engine_outputs(per_engine)

        if not merged.findings:
            merged.passed_controls.append(
                PassedControl(
                    label="No DOM-based XSS confirmed",
                    detail=f"Tested {len(pages)} crawled page(s) with a browser-executed "
                    "payload in the URL fragment, across every installed engine; none "
                    "executed on initial page load.",
                    scanner=self.name,
                )
            )

        return merged

    async def _check_one_engine(
        self, ctx: ScanContext, browser, pages: list[str]
    ) -> ScannerOutput:
        output = ScannerOutput()
        for page_url in pages:
            finding = await self._test_page(ctx, browser, page_url)
            if finding:
                output.findings.append(finding)
        return output

    async def _test_page(self, ctx: ScanContext, browser, page_url: str) -> Finding | None:
        marker = f"__cyberlens_domxss_{uuid.uuid4().hex[:12]}__"
        payload = _PAYLOAD_TEMPLATE.format(marker=marker)
        test_url = f"{page_url}#{quote(payload, safe='')}"

        context = await browser.new_context(ignore_https_errors=True)
        await apply_session(context, ctx)
        try:
            page = await context.new_page()
            page.on("dialog", lambda dialog: dialog.dismiss())
            try:
                await page.goto(test_url, timeout=_NAV_TIMEOUT_MS, wait_until="load")
                executed = await page.evaluate(f"() => window.{marker} === 1")
            except Exception:
                return None

            if not executed:
                return None
            screenshot_base64 = base64.b64encode(await page.screenshot()).decode()
        finally:
            await context.close()

        score = 8.8
        # Hashed from page_url alone (not test_url, which embeds a random per-call
        # marker) so the same underlying page gets the same id across engines/runs —
        # same reasoning as xss.py's own finding id.
        digest = hashlib.sha1(page_url.encode()).hexdigest()[:10]
        return Finding(
            id=f"dom-xss-confirmed-{digest}",
            title="DOM-Based XSS via URL Fragment",
            severity=severity_from_score(score),
            cvss_vector="AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
            cvss_score=score,
            cwe="CWE-79",
            description=f"Appending a script payload to the URL fragment of {page_url} "
            "causes it to execute in the browser on page load — this page reads "
            "`location.hash` and writes it into the DOM through an unsafe sink "
            "(innerHTML/document.write/a client-side router) without the payload ever "
            "being sent to the server.",
            evidence=f"GET {test_url} -> injected handler executed (window.{marker} was set) "
            "on initial page load.",
            impact="An attacker can craft a link that runs arbitrary JavaScript in a victim's "
            "browser on this origin purely client-side — server-side input filtering or a "
            "WAF has no visibility into this at all, since the payload is never sent in the "
            "HTTP request.",
            remediation="Never write `location.hash`/`location.search`/`document.referrer` "
            "into the DOM via innerHTML/outerHTML/document.write/eval; use textContent, or "
            "sanitize with a library like DOMPurify first. Adopt a strict "
            "Content-Security-Policy as defense in depth.",
            affected_endpoint=page_url,
            screenshot_base64=screenshot_base64,
        )
