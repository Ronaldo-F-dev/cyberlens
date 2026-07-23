"""Web Application Firewall (WAF) detection: passive header/cookie signature
fingerprinting plus an active behavioral probe (does a request carrying an
obviously malicious-looking payload get blocked differently than a benign
one?).

This is informational, not a vulnerability finding on its own: knowing a
WAF is present (or absent) is context for interpreting every other finding
in this report — e.g. a WAF should never be treated as a substitute for
fixing a confirmed vulnerability elsewhere, since WAF rules are frequently
bypassable.
"""

from __future__ import annotations

import httpx

from cyberlens.core.models import Finding, PassedControl, Severity
from cyberlens.scanners.base import BaseScanner, ScanContext, ScannerOutput

# (vendor, header name, required substring in value; None means presence alone is enough)
_HEADER_SIGNATURES: list[tuple[str, str, str | None]] = [
    ("Cloudflare", "cf-ray", None),
    ("Cloudflare", "server", "cloudflare"),
    ("Akamai", "server", "akamaighost"),
    ("Akamai", "x-akamai-transformed", None),
    ("Sucuri", "x-sucuri-id", None),
    ("Sucuri", "x-sucuri-cache", None),
    ("Imperva/Incapsula", "x-iinfo", None),
    ("AWS CloudFront/WAF", "x-amz-cf-id", None),
    ("Fastly", "x-served-by", "fastly"),
    ("F5 BIG-IP ASM", "server", "big-ip"),
]

_COOKIE_SIGNATURES: list[tuple[str, str]] = [
    ("Cloudflare", "__cfduid"),
    ("Cloudflare", "cf_clearance"),
    ("Imperva/Incapsula", "incap_ses_"),
    ("Imperva/Incapsula", "visid_incap_"),
    ("Barracuda", "barra_counter_session"),
]

_BLOCKED_STATUS_CODES = (403, 406, 429, 501)
_PROBE_PAYLOAD = "<script>alert(1)</script>' OR '1'='1' UNION SELECT NULL-- -../../../etc/passwd"


class WAFScanner(BaseScanner):
    name = "waf"

    async def run(self, ctx: ScanContext) -> ScannerOutput:
        output = ScannerOutput()

        try:
            baseline = await ctx.client.get(ctx.target)
        except httpx.HTTPError:
            return output

        vendor = _fingerprint(baseline)

        try:
            probe = await ctx.client.get(ctx.target, params={"cyberlens_waf_probe": _PROBE_PAYLOAD})
        except httpx.HTTPError:
            probe = None

        active_block = probe is not None and _looks_blocked(baseline, probe)

        if not vendor and not active_block:
            output.passed_controls.append(
                PassedControl(
                    label="No WAF detected",
                    detail="No known WAF/CDN signature matched, and a malicious-looking "
                    "request was not blocked differently than a benign one.",
                    scanner=self.name,
                )
            )
            return output

        ctx.tech_fingerprint["waf"] = vendor or "unidentified (behavioral block detected)"

        evidence_parts = []
        signals = []
        if vendor:
            evidence_parts.append(f"Signature match: {vendor}")
            signals.append("response signatures")
        if active_block:
            evidence_parts.append(
                f"A malicious-looking query parameter triggered HTTP {probe.status_code} "
                f"vs. a baseline of HTTP {baseline.status_code}"
            )
            signals.append("active request blocking")

        output.findings.append(
            Finding(
                id="waf-detected",
                title=f"Web Application Firewall Detected{f': {vendor}' if vendor else ''}",
                severity=Severity.INFO,
                description="A WAF/CDN security layer appears to be in front of the target, "
                f"based on {' and '.join(signals)}.",
                evidence="; ".join(evidence_parts),
                impact="Informational: a WAF may absorb or alter some real-world exploit "
                "attempts, but should never be relied on as the only mitigation for findings "
                "elsewhere in this report — WAF rules are frequently bypassable, and this "
                "scan's own findings were not blocked by it.",
                remediation="No action required; use this as context for prioritizing the "
                "other findings in this report, not as a substitute for fixing them.",
                affected_endpoint=ctx.target,
            )
        )

        return output


def _fingerprint(response: httpx.Response) -> str | None:
    for vendor, header_name, value_substring in _HEADER_SIGNATURES:
        value = response.headers.get(header_name)
        if value is None:
            continue
        if value_substring is None or value_substring in value.lower():
            return vendor

    cookie_blob = " ".join(response.headers.get_list("set-cookie")).lower()
    for vendor, marker in _COOKIE_SIGNATURES:
        if marker in cookie_blob:
            return vendor

    return None


def _looks_blocked(baseline: httpx.Response, probe: httpx.Response) -> bool:
    if probe.status_code == baseline.status_code:
        return False
    if probe.status_code in _BLOCKED_STATUS_CODES:
        return True
    return baseline.status_code == 200 and probe.status_code >= 400
