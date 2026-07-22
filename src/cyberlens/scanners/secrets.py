"""Generic secret leakage and verbose-error information disclosure checks."""

from __future__ import annotations

import re
from urllib.parse import urljoin

import httpx

from cyberlens.core.cvss import severity_from_score
from cyberlens.core.models import Finding, PassedControl
from cyberlens.scanners.base import BaseScanner, ScanContext, ScannerOutput

# (label, regex, cwe, score)
_SECRET_PATTERNS: list[tuple[str, re.Pattern, str, float]] = [
    ("Stripe secret key", re.compile(r"sk_(live|test)_[A-Za-z0-9]{4,}"), "CWE-209", 7.5),
    ("AWS access key", re.compile(r"AKIA[0-9A-Z]{16}"), "CWE-209", 8.6),
    ("Generic private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "CWE-209", 9.1),
    ("Google API key", re.compile(r"AIza[0-9A-Za-z\-_]{35}"), "CWE-209", 7.5),
]

_STACK_TRACE_MARKERS = ("Traceback (most recent call last)", "at Object.<anonymous>", "\\.js:\\d+:\\d+", "Fatal error:")
_UNSUPPORTED_METHOD_PROBE_PATH = "/api/v1/admin/dashboard"


class SecretsScanner(BaseScanner):
    name = "secrets"

    async def run(self, ctx: ScanContext) -> ScannerOutput:
        output = ScannerOutput()

        try:
            response = await ctx.client.get(ctx.target)
        except httpx.HTTPError:
            return output

        found_secret = self._scan_body_for_secrets(ctx, response.text, ctx.target, output)
        found_stack_trace = self._scan_for_stack_trace(ctx, response.text, ctx.target, output)
        found_route_leak = await self._check_route_leak_in_errors(ctx, output)

        if not (found_secret or found_stack_trace or found_route_leak):
            output.passed_controls.append(
                PassedControl(
                    label="No obvious secret/stack-trace leakage",
                    detail="No known secret patterns or stack traces observed in sampled responses.",
                    scanner=self.name,
                )
            )

        return output

    def _scan_body_for_secrets(
        self, ctx: ScanContext, body: str, url: str, output: ScannerOutput
    ) -> bool:
        found_any = False
        for label, pattern, cwe, score in _SECRET_PATTERNS:
            match = pattern.search(body)
            if not match:
                continue
            found_any = True
            masked = _mask(match.group(0))
            output.findings.append(
                Finding(
                    id=f"secrets-leak-{label.lower().replace(' ', '-')}",
                    title=f"{label} Exposed in Response",
                    severity=severity_from_score(score),
                    cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                    cvss_score=score,
                    cwe=cwe,
                    description=f"A {label.lower()} pattern was found in a public response body.",
                    evidence=f"GET {url} — matched pattern, value masked: {masked}",
                    impact="Exposed credentials/keys can be used directly to impersonate the "
                    "service against the third-party provider or access sensitive data.",
                    remediation="Rotate the exposed credential immediately, move secrets to "
                    "environment variables outside of any client-visible response, and add a "
                    "generic error handler for third-party API failures.",
                    affected_endpoint=url,
                )
            )
        return found_any

    def _scan_for_stack_trace(
        self, ctx: ScanContext, body: str, url: str, output: ScannerOutput
    ) -> bool:
        for marker in _STACK_TRACE_MARKERS:
            if re.search(marker, body):
                output.findings.append(
                    Finding(
                        id="secrets-stack-trace-disclosure",
                        title="Stack Trace Disclosed in Response",
                        severity=severity_from_score(5.3),
                        cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                        cvss_score=5.3,
                        cwe="CWE-209",
                        description="A raw stack trace was returned in an HTTP response body.",
                        evidence=f"GET {url} — response body contains a stack-trace marker.",
                        impact="Reveals internal file paths, framework internals, and code "
                        "structure useful for crafting further attacks.",
                        remediation="Disable debug/verbose error output in production and return "
                        "generic error messages to clients.",
                        affected_endpoint=url,
                    )
                )
                return True
        return False

    async def _check_route_leak_in_errors(self, ctx: ScanContext, output: ScannerOutput) -> bool:
        path = next(iter(ctx.discovered_endpoints), _UNSUPPORTED_METHOD_PROBE_PATH)
        url = urljoin(ctx.target, path)
        try:
            response = await ctx.client.post(url)
        except httpx.HTTPError:
            return False

        if response.status_code in (404, 405) and path.strip("/") in response.text:
            output.findings.append(
                Finding(
                    id="secrets-route-leak-in-error",
                    title="Internal Route Disclosed via Error Message",
                    severity=severity_from_score(3.7),
                    cvss_vector="AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
                    cvss_score=3.7,
                    cwe="CWE-209",
                    description="An unsupported-method response echoes the exact internal route.",
                    evidence=f"POST {url} -> HTTP {response.status_code}, body: {response.text[:200]!r}",
                    impact="Confirms the existence and exact structure of internal routes, "
                    "easing reconnaissance.",
                    remediation="Return a generic 404/405 message that does not echo the "
                    "requested path.",
                    affected_endpoint=url,
                )
            )
            return True
        return False


def _mask(value: str) -> str:
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:6]}{'*' * (len(value) - 10)}{value[-4:]}"
