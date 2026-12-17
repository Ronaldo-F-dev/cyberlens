"""Content-Security-Policy *content* weaknesses — not just "is CSP set at all"
(the `headers` scanner's own, shallower check), but whether the policy that
IS set actually restricts anything. A CSP with `script-src 'unsafe-inline'`
or `script-src *` provides essentially no protection against script
injection, yet still makes "CSP present" checks pass elsewhere.

Also checks for a static/reused nonce: a CSP nonce is only a real
protection if it's cryptographically random and unique per response. If the
exact same nonce value is observed across two independent requests to the
same page, an attacker who can inject markup can simply hardcode that known
nonce into their own injected `<script>` tag — the nonce stops meaning
anything.

Read-only (two plain GETs), no `--active-forms` gate.
"""

from __future__ import annotations

import re

import httpx

from cyberlens.core.cvss import severity_from_score
from cyberlens.core.models import Finding, PassedControl
from cyberlens.scanners.base import BaseScanner, ScanContext, ScannerOutput

_WILDCARD_SOURCES = {"*", "http:", "https:", "data:"}
_NONCE_RE = re.compile(r"'nonce-([A-Za-z0-9+/=_-]+)'")


class CSPPolicyScanner(BaseScanner):
    name = "csp_policy"

    async def run(self, ctx: ScanContext) -> ScannerOutput:
        output = ScannerOutput()
        try:
            response = await ctx.client.get(ctx.target)
        except httpx.HTTPError:
            return output

        csp = response.headers.get("content-security-policy", "")
        if not csp:
            output.passed_controls.append(
                PassedControl(
                    label="CSP policy weaknesses not evaluated",
                    detail="No Content-Security-Policy header is set (see the `headers` "
                    "scanner's own finding for that).",
                    scanner=self.name,
                )
            )
            return output

        directives = _parse_csp(csp)
        sources = [s.lower() for s in _effective_script_sources(directives)]

        found_any = False
        if "'unsafe-inline'" in sources:
            output.findings.append(
                self._weak_source_finding(
                    ctx,
                    csp,
                    id_="csp-unsafe-inline-script",
                    title="CSP Allows 'unsafe-inline' Scripts",
                    description="'unsafe-inline' is present in the effective script-src "
                    "directive, allowing any inline <script> to execute.",
                    impact="Defeats CSP's primary purpose — mitigating script injection "
                    "(XSS). Any inline script an attacker manages to inject runs "
                    "completely unrestricted.",
                    remediation="Remove 'unsafe-inline' from script-src; use a fresh, "
                    "per-response nonce or a content hash for each legitimate inline "
                    "script instead.",
                    score=7.5,
                )
            )
            found_any = True
        if "'unsafe-eval'" in sources:
            output.findings.append(
                self._weak_source_finding(
                    ctx,
                    csp,
                    id_="csp-unsafe-eval-script",
                    title="CSP Allows 'unsafe-eval'",
                    description="'unsafe-eval' is present in the effective script-src "
                    "directive, allowing eval()/new Function()/setTimeout(string) to "
                    "execute arbitrary strings as code.",
                    impact="Any code path where attacker-influenced data reaches an "
                    "eval()-family API can run arbitrary JavaScript, even with every "
                    "other CSP restriction in place.",
                    remediation="Remove 'unsafe-eval' from script-src; refactor code that "
                    "relies on eval()/new Function() to avoid it.",
                    score=6.5,
                )
            )
            found_any = True

        wildcard_hit = next((s for s in sources if s in _WILDCARD_SOURCES), None)
        if wildcard_hit:
            output.findings.append(
                self._weak_source_finding(
                    ctx,
                    csp,
                    id_="csp-wildcard-script-source",
                    title="CSP script-src Allows an Overly Broad Source",
                    description=f"The effective script-src directive includes "
                    f"{wildcard_hit!r}, allowing scripts to be loaded from any origin "
                    "matching that wildcard.",
                    impact="An attacker able to host, or get a reference injected to, a "
                    "script on any matching origin (or, for `data:`, embed one directly "
                    "in a URL) can get it to execute on this page.",
                    remediation="Replace wildcard sources with an explicit allow-list of "
                    "trusted origins (or 'self'), and drop `data:`/`http:`/`https:` from "
                    "script-src entirely.",
                    score=7.5,
                )
            )
            found_any = True

        if not found_any:
            output.passed_controls.append(
                PassedControl(
                    label="CSP script-src policy",
                    detail="The effective script-src directive uses neither "
                    "'unsafe-inline', 'unsafe-eval', nor an overly broad wildcard source.",
                    scanner=self.name,
                )
            )

        await self._check_nonce_reuse(ctx, directives, output)
        return output

    async def _check_nonce_reuse(
        self, ctx: ScanContext, directives: dict[str, list[str]], output: ScannerOutput
    ) -> None:
        nonce = _extract_nonce(directives)
        if nonce is None:
            return

        try:
            second_response = await ctx.client.get(ctx.target)
        except httpx.HTTPError:
            return
        second_csp = second_response.headers.get("content-security-policy", "")
        second_nonce = _extract_nonce(_parse_csp(second_csp))

        if second_nonce is not None and second_nonce == nonce:
            output.findings.append(
                Finding(
                    id="csp-static-nonce-reused",
                    title="CSP Nonce Is Static/Reused Across Requests",
                    severity=severity_from_score(8.6),
                    cvss_vector="AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:H/A:N",
                    cvss_score=8.6,
                    cwe="CWE-693",
                    description="The same CSP nonce value was observed on two independent "
                    "requests to the same page.",
                    evidence=f"Nonce on request 1: {nonce!r}; nonce on request 2: "
                    f"{second_nonce!r} — identical.",
                    impact="A CSP nonce is only a protection if it's cryptographically "
                    "random and unique per response. A static/predictable nonce lets an "
                    "attacker who injects markup simply hardcode the known nonce value "
                    "into their own injected <script> tag — the browser executes it, and "
                    "CSP provides no actual protection against script injection here.",
                    remediation="Generate a new, cryptographically random nonce for every "
                    "single response, and never cache or reuse a rendered page that "
                    "contains one.",
                    affected_endpoint=ctx.target,
                )
            )
        else:
            output.passed_controls.append(
                PassedControl(
                    label="CSP nonce freshness",
                    detail="The CSP nonce value changed between two independent requests "
                    "to the same page.",
                    scanner=self.name,
                )
            )

    def _weak_source_finding(
        self,
        ctx: ScanContext,
        csp: str,
        *,
        id_: str,
        title: str,
        description: str,
        impact: str,
        remediation: str,
        score: float,
    ) -> Finding:
        return Finding(
            id=id_,
            title=title,
            severity=severity_from_score(score),
            cvss_vector="AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:H/A:N",
            cvss_score=score,
            cwe="CWE-79",
            description=description,
            evidence=f"Content-Security-Policy: {csp}",
            impact=impact,
            remediation=remediation,
            affected_endpoint=ctx.target,
        )


def _parse_csp(header_value: str) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for part in header_value.split(";"):
        tokens = part.strip().split()
        if not tokens:
            continue
        directives[tokens[0].lower()] = tokens[1:]
    return directives


def _effective_script_sources(directives: dict[str, list[str]]) -> list[str]:
    """script-src governs scripts if present; otherwise default-src applies — the same
    fallback rule a browser itself follows for directives it was not given explicitly."""
    return directives.get("script-src") or directives.get("default-src") or []


def _extract_nonce(directives: dict[str, list[str]]) -> str | None:
    for values in directives.values():
        for value in values:
            match = _NONCE_RE.fullmatch(value)
            if match:
                return match.group(1)
    return None
