"""HTTP security header, cookie-flag, and CORS misconfiguration checks."""

from __future__ import annotations

import httpx

from cyberlens.core.cvss import score_from_vector, severity_from_score
from cyberlens.core.models import Finding, PassedControl
from cyberlens.scanners.base import BaseScanner, ScanContext, ScannerOutput

_CORS_PROBE_ORIGIN = "https://cyberlens-cors-probe.invalid"

# (header name, cvss vector, cwe, description, impact, remediation)
_MISSING_HEADER_CHECKS: list[tuple[str, str, str, str, str, str]] = [
    (
        "content-security-policy",
        "AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
        "CWE-693",
        "No Content-Security-Policy header is set.",
        "Increases the exploitability of any XSS vulnerability, since the browser has no "
        "policy restricting which scripts/styles/resources may execute or load.",
        "Add a restrictive Content-Security-Policy, e.g. "
        "Content-Security-Policy: default-src 'self'; script-src 'self'.",
    ),
    (
        "permissions-policy",
        "AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "CWE-693",
        "No Permissions-Policy header is set.",
        "Browser APIs (camera, microphone, geolocation, etc.) remain usable by embedded "
        "iframes or third-party scripts without restriction.",
        "Add Permissions-Policy: geolocation=(), camera=(), microphone=().",
    ),
    (
        "cross-origin-opener-policy",
        "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "CWE-693",
        "No Cross-Origin-Opener-Policy (COOP) header is set.",
        "Leaves the page's browsing context group open to cross-origin document access, "
        "which increases exposure to Spectre-class side-channel attacks.",
        "Add Cross-Origin-Opener-Policy: same-origin.",
    ),
    (
        "cross-origin-embedder-policy",
        "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "CWE-693",
        "No Cross-Origin-Embedder-Policy (COEP) header is set.",
        "Without COEP, cross-origin isolation cannot be enforced, which is a prerequisite "
        "for mitigating Spectre-class attacks.",
        "Add Cross-Origin-Embedder-Policy: require-corp (after verifying it does not break "
        "legitimate cross-origin resource loading).",
    ),
    (
        "cross-origin-resource-policy",
        "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "CWE-693",
        "No Cross-Origin-Resource-Policy (CORP) header is set.",
        "Resources can be loaded cross-origin without restriction, which can expose "
        "responses to cross-origin leak attacks.",
        "Add Cross-Origin-Resource-Policy: same-origin or same-site as appropriate.",
    ),
]

_PRESENT_HEADER_LABELS = {
    "strict-transport-security": "HSTS",
    "referrer-policy": "Referrer-Policy",
}

_VALID_XFO_VALUES = ("DENY", "SAMEORIGIN")


class HeadersScanner(BaseScanner):
    name = "headers"

    async def run(self, ctx: ScanContext) -> ScannerOutput:
        output = ScannerOutput()

        try:
            response = await ctx.client.get(ctx.target)
        except httpx.HTTPError:
            return output

        headers = response.headers

        for label, present_name in _PRESENT_HEADER_LABELS.items():
            if label in headers:
                output.passed_controls.append(
                    PassedControl(
                        label=present_name,
                        detail=f"{present_name} is present: {headers[label]}",
                        scanner=self.name,
                    )
                )

        for header_name, vector, cwe, desc, impact, remediation in _MISSING_HEADER_CHECKS:
            if header_name not in headers:
                score = score_from_vector(vector)
                output.findings.append(
                    Finding(
                        id=f"headers-missing-{header_name}",
                        title=f"Missing {header_name} Header",
                        severity=_severity_for(score),
                        cvss_vector=vector,
                        cvss_score=score,
                        cwe=cwe,
                        description=desc,
                        evidence=f"GET {ctx.target} — response has no '{header_name}' header.",
                        impact=impact,
                        remediation=remediation,
                        affected_endpoint=ctx.target,
                    )
                )

        self._check_x_powered_by(ctx, headers, output)
        self._check_deprecated_xss_protection(ctx, headers, output)
        self._check_clickjacking_protection(ctx, headers, output)
        self._check_content_type_options(ctx, headers, output)
        self._check_cache_control(ctx, response, output)
        self._check_cookies(ctx, response, output)
        await self._check_cors(ctx, output)

        return output

    def _check_content_type_options(
        self, ctx: ScanContext, headers: httpx.Headers, output: ScannerOutput
    ) -> None:
        value = headers.get("x-content-type-options", "").strip().lower()

        if value == "nosniff":
            output.passed_controls.append(
                PassedControl(
                    label="X-Content-Type-Options",
                    detail=f"X-Content-Type-Options is present: {value}",
                    scanner=self.name,
                )
            )
            return

        score = 5.3
        output.findings.append(
            Finding(
                id="headers-missing-content-type-options",
                title="Missing X-Content-Type-Options Header",
                severity=_severity_for(score),
                cvss_vector="AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
                cvss_score=score,
                cwe="CWE-693",
                description="X-Content-Type-Options: nosniff is not set.",
                evidence=f"GET {ctx.target} — X-Content-Type-Options: {value or '(absent)'}.",
                impact="Browsers may MIME-sniff the response into an executable content type "
                "(e.g. treating a user-uploaded file as HTML/JS) regardless of the declared "
                "Content-Type, which can enable XSS via file upload or other content-injection "
                "vectors.",
                remediation="Add X-Content-Type-Options: nosniff to all responses.",
                affected_endpoint=ctx.target,
            )
        )

    def _check_cache_control(
        self, ctx: ScanContext, response: httpx.Response, output: ScannerOutput
    ) -> None:
        if not response.headers.get_list("set-cookie"):
            return  # no session/auth state on this response — caching guidance doesn't clearly apply

        cache_control = response.headers.get("cache-control", "").lower()
        if "no-store" in cache_control:
            output.passed_controls.append(
                PassedControl(
                    label="Cache-Control on session-bearing response",
                    detail=f"Cache-Control: {cache_control}",
                    scanner=self.name,
                )
            )
            return

        score = 4.3
        output.findings.append(
            Finding(
                id="headers-missing-cache-control-no-store",
                title="Session-Bearing Response Missing Cache-Control: no-store",
                severity=_severity_for(score),
                cvss_vector="AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
                cvss_score=score,
                cwe="CWE-525",
                description="A response that sets a cookie does not send "
                "Cache-Control: no-store.",
                evidence=f"GET {ctx.target} — Cache-Control: {cache_control or '(absent)'}, "
                "response also sets a cookie.",
                impact="Shared caches, proxies, or the browser's disk cache may store a "
                "response containing session-bound content, potentially exposing it to other "
                "users of the same cache or to later inspection of browser history/disk cache.",
                remediation="Add Cache-Control: no-store (or at minimum private, no-cache) to "
                "any response that sets or depends on session/authentication cookies.",
                affected_endpoint=ctx.target,
            )
        )

    def _check_clickjacking_protection(
        self, ctx: ScanContext, headers: httpx.Headers, output: ScannerOutput
    ) -> None:
        xfo = headers.get("x-frame-options", "").strip().upper()
        csp = headers.get("content-security-policy", "")
        has_frame_ancestors = "frame-ancestors" in csp.lower()
        has_valid_xfo = xfo in _VALID_XFO_VALUES

        if has_valid_xfo or has_frame_ancestors:
            via = f"X-Frame-Options: {xfo}" if has_valid_xfo else "CSP frame-ancestors"
            output.passed_controls.append(
                PassedControl(
                    label="Clickjacking protection",
                    detail=f"Framing is restricted via {via}.",
                    scanner=self.name,
                )
            )
            return

        score = 4.3
        output.findings.append(
            Finding(
                id="headers-missing-clickjacking-protection",
                title="Missing Clickjacking Protection",
                severity=_severity_for(score),
                cvss_vector="AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
                cvss_score=score,
                cwe="CWE-1021",
                description="Neither a valid X-Frame-Options header (DENY/SAMEORIGIN) nor a "
                "Content-Security-Policy frame-ancestors directive is present.",
                evidence=f"GET {ctx.target} — X-Frame-Options: {xfo or '(absent)'}, "
                f"CSP frame-ancestors present: {has_frame_ancestors}.",
                impact="The page can be embedded in an attacker-controlled iframe, enabling "
                "clickjacking (UI redress) attacks that trick users into performing unintended "
                "actions.",
                remediation="Add Content-Security-Policy: frame-ancestors 'self' (preferred), "
                "or X-Frame-Options: DENY / SAMEORIGIN.",
                affected_endpoint=ctx.target,
            )
        )

    def _check_x_powered_by(self, ctx: ScanContext, headers: httpx.Headers, output: ScannerOutput) -> None:
        powered_by = headers.get("x-powered-by")
        if not powered_by:
            return
        ctx.tech_fingerprint["x_powered_by"] = powered_by
        output.findings.append(
            Finding(
                id="headers-x-powered-by",
                title="Technology Stack Disclosed via X-Powered-By",
                severity=_severity_for(5.3),
                cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                cvss_score=5.3,
                cwe="CWE-200",
                description="The X-Powered-By response header discloses backend technology details.",
                evidence=f"X-Powered-By: {powered_by}",
                impact="Knowing the exact framework/hosting stack lets an attacker search for "
                "and target known CVEs affecting that version.",
                remediation="Remove or rewrite the X-Powered-By header at the proxy/framework level.",
                affected_endpoint=ctx.target,
            )
        )

    def _check_deprecated_xss_protection(
        self, ctx: ScanContext, headers: httpx.Headers, output: ScannerOutput
    ) -> None:
        value = headers.get("x-xss-protection")
        if value and value.strip() != "0":
            output.findings.append(
                Finding(
                    id="headers-deprecated-xss-protection",
                    title="Deprecated X-XSS-Protection Header",
                    severity=_severity_for(2.0),
                    cvss_vector="AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
                    cvss_score=2.0,
                    cwe="CWE-693",
                    description=f"X-XSS-Protection is set to '{value}' but this header is "
                    "deprecated since 2019 and removed/ignored by modern browsers, and can "
                    "itself introduce XSS in older ones.",
                    evidence=f"X-XSS-Protection: {value}",
                    impact="Gives a false impression of XSS protection with no real effect on "
                    "modern browsers.",
                    remediation="Set X-XSS-Protection: 0 and rely on Content-Security-Policy instead.",
                    affected_endpoint=ctx.target,
                )
            )

    def _check_cookies(self, ctx: ScanContext, response: httpx.Response, output: ScannerOutput) -> None:
        set_cookie_headers = response.headers.get_list("set-cookie")
        if not set_cookie_headers:
            return

        insecure_cookies = []
        for raw in set_cookie_headers:
            lowered = raw.lower()
            missing = [
                flag
                for flag, marker in (("HttpOnly", "httponly"), ("Secure", "secure"))
                if marker not in lowered
            ]
            if missing:
                cookie_name = raw.split("=", 1)[0]
                insecure_cookies.append((cookie_name, missing))

        if insecure_cookies:
            details = "; ".join(f"{name} missing {', '.join(flags)}" for name, flags in insecure_cookies)
            output.findings.append(
                Finding(
                    id="headers-insecure-cookies",
                    title="Cookies Missing Security Flags",
                    severity=_severity_for(6.5),
                    cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
                    cvss_score=6.5,
                    cwe="CWE-1004",
                    description="One or more cookies are missing the HttpOnly and/or Secure flags.",
                    evidence=details,
                    impact="Cookies without HttpOnly are readable by client-side scripts (XSS "
                    "exfiltration); without Secure they may be sent over plaintext HTTP.",
                    remediation="Set HttpOnly, Secure, and an appropriate SameSite value on all "
                    "session/auth cookies.",
                    affected_endpoint=ctx.target,
                )
            )
        else:
            output.passed_controls.append(
                PassedControl(
                    label="Secure cookies",
                    detail="All Set-Cookie headers include HttpOnly and Secure flags.",
                    scanner=self.name,
                )
            )

        self._check_samesite(ctx, set_cookie_headers, output)

    def _check_samesite(
        self, ctx: ScanContext, set_cookie_headers: list[str], output: ScannerOutput
    ) -> None:
        weak_cookies = []
        for raw in set_cookie_headers:
            cookie_name = raw.split("=", 1)[0]
            samesite = None
            for part in raw.split(";"):
                part = part.strip()
                if part.lower().startswith("samesite="):
                    samesite = part.split("=", 1)[1].strip().lower()
                    break

            if samesite is None:
                weak_cookies.append(f"{cookie_name} (no SameSite attribute)")
            elif samesite == "none" and "secure" not in raw.lower():
                weak_cookies.append(f"{cookie_name} (SameSite=None without Secure)")

        if weak_cookies:
            score = 4.3
            output.findings.append(
                Finding(
                    id="headers-cookie-weak-samesite",
                    title="Cookies With Missing or Weak SameSite Attribute",
                    severity=_severity_for(score),
                    cvss_vector="AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
                    cvss_score=score,
                    cwe="CWE-352",
                    description="One or more cookies have no explicit SameSite attribute, or "
                    "use SameSite=None without the Secure flag (a specification violation most "
                    "browsers reject).",
                    evidence="; ".join(weak_cookies),
                    impact="Without an explicit, strict SameSite value, a cookie is more likely "
                    "to be sent on cross-site requests, weakening CSRF defenses in depth.",
                    remediation="Set SameSite=Lax or SameSite=Strict on session/auth cookies "
                    "unless cross-site delivery is specifically required, in which case "
                    "SameSite=None must be paired with Secure.",
                    affected_endpoint=ctx.target,
                )
            )
        else:
            output.passed_controls.append(
                PassedControl(
                    label="Cookie SameSite",
                    detail="All Set-Cookie headers set an explicit, valid SameSite attribute.",
                    scanner=self.name,
                )
            )

    async def _check_cors(self, ctx: ScanContext, output: ScannerOutput) -> None:
        try:
            response = await ctx.client.get(ctx.target, headers={"Origin": _CORS_PROBE_ORIGIN})
        except httpx.HTTPError:
            return

        allow_origin = response.headers.get("access-control-allow-origin")
        allow_credentials = response.headers.get("access-control-allow-credentials", "").lower()

        if allow_origin == "*" and allow_credentials == "true":
            severity_score = 8.1
        elif allow_origin == "*":
            severity_score = 5.3
        elif allow_origin == _CORS_PROBE_ORIGIN:
            severity_score = 8.1
        else:
            output.passed_controls.append(
                PassedControl(
                    label="CORS policy",
                    detail="Origin is not reflected/wildcarded for an arbitrary probe origin.",
                    scanner=self.name,
                )
            )
            return

        output.findings.append(
            Finding(
                id="headers-cors-misconfiguration",
                title="Permissive CORS Configuration",
                severity=_severity_for(severity_score),
                cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
                cvss_score=severity_score,
                cwe="CWE-942",
                description="The server reflects or wildcards Access-Control-Allow-Origin for "
                "an arbitrary, untrusted origin.",
                evidence=f"Origin: {_CORS_PROBE_ORIGIN} => "
                f"Access-Control-Allow-Origin: {allow_origin}, "
                f"Access-Control-Allow-Credentials: {allow_credentials or 'unset'}",
                impact="A malicious page can make cross-origin requests to this API using a "
                "victim's browser session and read the response, especially dangerous when "
                "combined with credentialed requests.",
                remediation="Restrict Access-Control-Allow-Origin to an explicit allow-list of "
                "trusted origins; never combine a wildcard/reflected origin with "
                "Access-Control-Allow-Credentials: true.",
                affected_endpoint=ctx.target,
            )
        )


def _severity_for(score: float):
    return severity_from_score(score)
