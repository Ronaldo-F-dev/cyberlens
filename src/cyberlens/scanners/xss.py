"""Reflected XSS testing, confirmed by actual script execution in a real browser.

Only tests GET-based inputs (URL query parameters on crawled pages, and
GET forms) — GET requests are conventionally side-effect-free per HTTP
semantics. POST forms are deliberately never auto-submitted: doing so could
trigger real actions (account changes, payments, deletions) on a live
target, which no automated scanner should risk without explicit human
review of what each form actually does.

Confirming execution (rather than just checking whether the payload string
is reflected in the response body) avoids the false positives naive
string-matching produces when a reflected value is actually HTML-escaped.
"""

from __future__ import annotations

import hashlib
import uuid
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from playwright.async_api import async_playwright

from cyberlens.core.cvss import severity_from_score
from cyberlens.core.models import Finding, PassedControl
from cyberlens.scanners.base import BaseScanner, ScanContext, ScannerOutput

_MAX_CANDIDATES = 15
_NAV_TIMEOUT_MS = 10_000
_PAYLOAD_TEMPLATE = '"><img src=x onerror="window.{marker}=1">'


class XSSScanner(BaseScanner):
    name = "xss"

    async def run(self, ctx: ScanContext) -> ScannerOutput:
        output = ScannerOutput()
        candidates = _build_candidates(ctx)[:_MAX_CANDIDATES]

        if not candidates:
            output.passed_controls.append(
                PassedControl(
                    label="No injectable GET parameters found",
                    detail="No URL query parameters or GET forms were discovered to test "
                    "(run the `crawler` module first to discover pages/forms).",
                    scanner=self.name,
                )
            )
            return output

        async with async_playwright() as pw:
            browser = await pw.chromium.launch(headless=True)
            try:
                findings = []
                for param_name, base_url in candidates:
                    finding = await self._test_param(browser, param_name, base_url)
                    if finding:
                        findings.append(finding)
                output.findings.extend(findings)
                if not findings:
                    output.passed_controls.append(
                        PassedControl(
                            label="No reflected XSS confirmed",
                            detail=f"Tested {len(candidates)} GET parameter(s)/form field(s) with "
                            "a browser-executed payload; none executed.",
                            scanner=self.name,
                        )
                    )
            finally:
                await browser.close()

        return output

    async def _test_param(self, browser, param_name: str, base_url: str) -> Finding | None:
        marker = f"__cyberlens_xss_{uuid.uuid4().hex[:12]}__"
        payload = _PAYLOAD_TEMPLATE.format(marker=marker)
        test_url = _inject_param(base_url, param_name, payload)

        context = await browser.new_context(ignore_https_errors=True)
        try:
            page = await context.new_page()
            page.on("dialog", lambda dialog: dialog.dismiss())
            try:
                await page.goto(test_url, timeout=_NAV_TIMEOUT_MS, wait_until="load")
                executed = await page.evaluate(f"() => window.{marker} === 1")
            except Exception:
                return None
        finally:
            await context.close()

        if not executed:
            return None

        score = 8.8
        return Finding(
            id=f"xss-reflected-{hashlib.sha1(test_url.encode()).hexdigest()[:10]}",
            title=f"Reflected XSS in Parameter '{param_name}'",
            severity=severity_from_score(score),
            cvss_vector="AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
            cvss_score=score,
            cwe="CWE-79",
            description=f"Injecting a script payload into the '{param_name}' parameter causes "
            "it to execute in the browser — confirmed by actual execution, not just string "
            "reflection.",
            evidence=f"GET {test_url} -> injected handler executed (window.{marker} was set).",
            impact="An attacker can craft a link that runs arbitrary JavaScript in a victim's "
            "browser session on this origin: session/cookie theft, credential harvesting, or "
            "page defacement.",
            remediation="HTML-encode all user-supplied input before reflecting it into "
            "responses; adopt a strict Content-Security-Policy as defense in depth.",
            affected_endpoint=test_url,
        )


def _build_candidates(ctx: ScanContext) -> list[tuple[str, str]]:
    """Return (param_name, base_url) pairs for every GET-testable input found."""
    candidates: list[tuple[str, str]] = []

    for page_url in ctx.discovered_pages:
        params = dict(parse_qsl(urlsplit(page_url).query))
        for name in params:
            candidates.append((name, page_url))

    for form in ctx.discovered_forms:
        if form.method != "get":
            continue
        for field in form.fields:
            candidates.append((field.name, form.action))

    return candidates


def _inject_param(url: str, name: str, value: str) -> str:
    parts = urlsplit(url)
    params = dict(parse_qsl(parts.query))
    params[name] = value
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(params), parts.fragment))
