"""Browser-driven checks: localStorage/sessionStorage, JS-readable cookies, and
mixed content — things only observable by actually rendering the page.

Runs across every installed Playwright browser engine (Chromium/Firefox/
WebKit) via core.browsers; if none are installed, `run` raises and the
engine records it as a non-fatal scan error rather than aborting the whole
scan.
"""

from __future__ import annotations

from cyberlens.core.browsers import apply_session, merge_engine_outputs, run_across_engines
from cyberlens.core.cvss import severity_from_score
from cyberlens.core.models import Finding, PassedControl
from cyberlens.core.patterns import SECRET_PATTERNS, SENSITIVE_STORAGE_KEY_MARKERS, mask
from cyberlens.scanners.base import BaseScanner, ScanContext, ScannerOutput

_NAV_TIMEOUT_MS = 15_000


class StorageScanner(BaseScanner):
    name = "storage"

    async def run(self, ctx: ScanContext) -> ScannerOutput:
        async def check(engine_name: str, browser) -> ScannerOutput:
            return await self._check_one_engine(ctx, browser)

        per_engine = await run_across_engines(check)
        return merge_engine_outputs(per_engine)

    async def _check_one_engine(self, ctx: ScanContext, browser) -> ScannerOutput:
        output = ScannerOutput()

        page_context = await browser.new_context(ignore_https_errors=True)
        await apply_session(page_context, ctx)
        try:
            page = await page_context.new_page()
            mixed_content_urls: list[str] = []
            if ctx.target.startswith("https://"):
                page.on(
                    "request",
                    lambda req: mixed_content_urls.append(req.url)
                    if req.url.startswith("http://")
                    else None,
                )

            await page.goto(ctx.target, timeout=_NAV_TIMEOUT_MS, wait_until="load")

            local_storage = await page.evaluate(
                "() => Object.fromEntries(Object.entries(window.localStorage))"
            )
            session_storage = await page.evaluate(
                "() => Object.fromEntries(Object.entries(window.sessionStorage))"
            )
            js_visible_cookie = await page.evaluate("() => document.cookie")
            browser_cookies = await page_context.cookies()

            self._check_storage(ctx, "localStorage", local_storage, output)
            self._check_storage(ctx, "sessionStorage", session_storage, output)
            self._check_js_readable_auth_cookies(ctx, js_visible_cookie, browser_cookies, output)

            if mixed_content_urls:
                output.findings.append(
                    Finding(
                        id="storage-mixed-content",
                        title="Mixed Content: Insecure Subresources on an HTTPS Page",
                        severity=severity_from_score(6.1),
                        cvss_vector="AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
                        cvss_score=6.1,
                        cwe="CWE-319",
                        description="The page loads one or more subresources over plain "
                        "HTTP while served over HTTPS.",
                        evidence="; ".join(mixed_content_urls[:5]),
                        impact="Insecure subresources can be intercepted or modified by a "
                        "network attacker (e.g. to inject malicious JavaScript), undermining "
                        "the page's HTTPS guarantees.",
                        remediation="Serve all subresources over HTTPS, or remove them.",
                        affected_endpoint=ctx.target,
                    )
                )
            else:
                output.passed_controls.append(
                    PassedControl(
                        label="No mixed content",
                        detail="All observed subresource requests used HTTPS.",
                        scanner=self.name,
                    )
                )
        finally:
            await page_context.close()

        return output

    def _check_storage(
        self, ctx: ScanContext, storage_name: str, entries: dict, output: ScannerOutput
    ) -> None:
        if not entries:
            return

        flagged: list[str] = []

        for key, value in entries.items():
            key_lower = key.lower()
            if any(marker in key_lower for marker in SENSITIVE_STORAGE_KEY_MARKERS):
                flagged.append(f"{key} (sensitive key name)")
                continue
            for label, pattern, _cwe, _score in SECRET_PATTERNS:
                if pattern.search(str(value)):
                    flagged.append(f"{key} (matches {label} pattern: {mask(str(value))})")
                    break

        if not flagged:
            return

        output.findings.append(
            Finding(
                id=f"storage-sensitive-{storage_name.lower()}",
                title=f"Sensitive Data Stored in Browser {storage_name}",
                severity=severity_from_score(6.5),
                cvss_vector="AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
                cvss_score=6.5,
                cwe="CWE-922",
                description=f"{storage_name} contains entries that look like authentication "
                "tokens, credentials, or API keys.",
                evidence="; ".join(flagged),
                impact=f"Unlike HttpOnly cookies, {storage_name} is readable by any JavaScript "
                "running on the page, so a single XSS vulnerability is enough to exfiltrate "
                "these values.",
                remediation="Store session/auth tokens in HttpOnly, Secure cookies instead of "
                f"{storage_name}, or short-lived in-memory variables if a cookie isn't feasible.",
                affected_endpoint=ctx.target,
            )
        )

    def _check_js_readable_auth_cookies(
        self, ctx: ScanContext, js_cookie_string: str, browser_cookies: list[dict], output: ScannerOutput
    ) -> None:
        if not js_cookie_string:
            return

        js_visible_names = {part.split("=", 1)[0].strip() for part in js_cookie_string.split(";") if part}
        auth_like_names = {
            c["name"]
            for c in browser_cookies
            if any(marker in c["name"].lower() for marker in ("session", "token", "auth", "jwt"))
        }
        exposed = js_visible_names & auth_like_names

        if exposed:
            output.findings.append(
                Finding(
                    id="storage-cookie-readable-via-js",
                    title="Session/Auth Cookie Readable via JavaScript",
                    severity=severity_from_score(6.5),
                    cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
                    cwe="CWE-1004",
                    cvss_score=6.5,
                    description="A cookie whose name suggests it holds session/auth state is "
                    "readable via document.cookie, meaning it is missing the HttpOnly flag.",
                    evidence=f"document.cookie exposes: {', '.join(sorted(exposed))}",
                    impact="An XSS vulnerability anywhere on the page can exfiltrate this "
                    "cookie and hijack the user's session.",
                    remediation="Set the HttpOnly flag on all session/authentication cookies.",
                    affected_endpoint=ctx.target,
                )
            )
