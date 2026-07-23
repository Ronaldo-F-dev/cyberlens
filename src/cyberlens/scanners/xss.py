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

Runs across every installed browser engine (Chromium/Firefox/WebKit): a
payload that executes in one engine but is neutralized by another (e.g.
differing HTML parser quirks) is worth surfacing on its own.
"""

from __future__ import annotations

import base64
import hashlib
import uuid

from cyberlens.core.browsers import apply_session, merge_engine_outputs, run_across_engines
from cyberlens.core.candidates import get_testable_params, inject_param
from cyberlens.core.cvss import severity_from_score
from cyberlens.core.models import Finding, PassedControl
from cyberlens.scanners.base import BaseScanner, ScanContext, ScannerOutput

_MAX_CANDIDATES = 15
_NAV_TIMEOUT_MS = 20_000
_PAYLOAD_TEMPLATE = '"><img src=x onerror="window.{marker}=1">'


class XSSScanner(BaseScanner):
    name = "xss"

    async def run(self, ctx: ScanContext) -> ScannerOutput:
        candidates = get_testable_params(ctx)[:_MAX_CANDIDATES]

        if not candidates:
            output = ScannerOutput()
            output.passed_controls.append(
                PassedControl(
                    label="No injectable GET parameters found",
                    detail="No URL query parameters or GET forms were discovered to test "
                    "(run the `crawler` module first to discover pages/forms).",
                    scanner=self.name,
                )
            )
            return output

        async def check(engine_name: str, browser) -> ScannerOutput:
            return await self._check_one_engine(ctx, browser, candidates)

        per_engine = await run_across_engines(check)
        merged = merge_engine_outputs(per_engine)

        if not merged.findings:
            merged.passed_controls.append(
                PassedControl(
                    label="No reflected XSS confirmed",
                    detail=f"Tested {len(candidates)} GET parameter(s)/form field(s) with a "
                    "browser-executed payload across every installed engine; none executed.",
                    scanner=self.name,
                )
            )

        return merged

    async def _check_one_engine(
        self, ctx: ScanContext, browser, candidates: list[tuple[str, str]]
    ) -> ScannerOutput:
        output = ScannerOutput()
        for param_name, base_url in candidates:
            finding = await self._test_param(ctx, browser, param_name, base_url)
            if finding:
                output.findings.append(finding)
        return output

    async def _test_param(
        self, ctx: ScanContext, browser, param_name: str, base_url: str
    ) -> Finding | None:
        marker = f"__cyberlens_xss_{uuid.uuid4().hex[:12]}__"
        payload = _PAYLOAD_TEMPLATE.format(marker=marker)
        test_url = inject_param(base_url, param_name, payload)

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
        # Hashed from (param_name, base_url) rather than test_url: test_url embeds a
        # random per-call marker, which would otherwise give the same underlying
        # vulnerability a different id on every engine/run and defeat cross-engine
        # merging (and the candidate-level dedup upstream in candidates.py).
        digest = hashlib.sha1(f"{param_name}:{base_url}".encode()).hexdigest()[:10]
        return Finding(
            id=f"xss-reflected-{digest}",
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
            screenshot_base64=screenshot_base64,
        )
