"""Insecure deserialization: looks for known serialized-object *signatures*
in session cookies and crawled page responses — PHP's `O:`/`a:`/`C:`
serialization format and Java's binary-serialization magic bytes
(base64-encoded, starting `rO0AB...`) are both distinctive enough to match
as plain-text patterns, with essentially no false-positive risk (nothing
else produces that exact shape by accident).

This is deliberately NOT an exploitation attempt: building a working gadget
chain requires knowing the exact classes/libraries on the target's
classpath, which a black-box scan has no safe way to discover, and a wrong
guess risks an actual, unintended side effect on a system we don't control.
Finding a point where the server emits or accepts data in this format at
all is itself the finding — it means serialized data crosses a trust
boundary somewhere in the stack, the prerequisite for exploitation, even
without proving a working chain exists.

Stops at the first match: one occurrence already establishes the finding,
consistent with how xss.py/sqli.py stop at the first confirmed payload
rather than exhaustively enumerating every instance.
"""

from __future__ import annotations

import re

import httpx

from cyberlens.core.cvss import severity_from_score
from cyberlens.core.models import Finding, PassedControl
from cyberlens.scanners.base import BaseScanner, ScanContext, ScannerOutput

_MAX_PAGES_CHECKED = 15
_SNIPPET_RADIUS = 40

_PHP_SERIALIZED_RE = re.compile(r'\b[OaC]:\d+:(?:"[^"]*"|\{)')
_JAVA_SERIALIZED_B64_RE = re.compile(r"\brO0[A-Za-z0-9+/]{10,}={0,2}")

_SIGNATURES = (
    ("PHP serialized object", _PHP_SERIALIZED_RE),
    ("Java serialized object (base64)", _JAVA_SERIALIZED_B64_RE),
)


class DeserializationScanner(BaseScanner):
    name = "deserialization"

    async def run(self, ctx: ScanContext) -> ScannerOutput:
        output = ScannerOutput()

        cookie_finding = self._check_cookies(ctx)
        if cookie_finding:
            output.findings.append(cookie_finding)
            return output

        pages = list(ctx.discovered_pages)[:_MAX_PAGES_CHECKED]
        for url in pages:
            try:
                response = await ctx.client.get(url)
            except httpx.HTTPError:
                continue
            finding = self._check_body(url, response.text)
            if finding:
                output.findings.append(finding)
                return output

        output.passed_controls.append(
            PassedControl(
                label="No serialized-object signatures detected",
                detail=f"Checked session cookies and {len(pages)} crawled page(s) for "
                "PHP/Java serialized-object signatures; none were found.",
                scanner=self.name,
            )
        )
        return output

    def _check_cookies(self, ctx: ScanContext) -> Finding | None:
        for name, value in ctx.client.cookies.items():
            for label, pattern in _SIGNATURES:
                match = pattern.search(value)
                if match:
                    return self._finding(
                        location=f"cookie `{name}`",
                        label=label,
                        snippet=_snippet(value, match),
                    )
        return None

    def _check_body(self, url: str, body: str) -> Finding | None:
        for label, pattern in _SIGNATURES:
            match = pattern.search(body)
            if match:
                return self._finding(
                    location=f"response body at {url}",
                    label=label,
                    snippet=_snippet(body, match),
                )
        return None

    def _finding(self, location: str, label: str, snippet: str) -> Finding:
        score = 6.5
        return Finding(
            id="deserialization-signature-detected",
            title="Serialized Object Data Detected (Possible Insecure Deserialization)",
            severity=severity_from_score(score),
            cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
            cvss_score=score,
            cwe="CWE-502",
            description=f"A {label} signature was found in the {location}, meaning the "
            "application serializes/deserializes data in this format somewhere in its stack.",
            evidence=f"Found in {location}: `{snippet}`",
            impact="If this serialized data is ever deserialized from untrusted input "
            "without validation, it can lead to remote code execution via a gadget chain "
            "specific to the libraries on the classpath. This tool does not attempt to "
            "build or run such a chain — this finding only establishes that the surface "
            "exists.",
            remediation="Avoid deserializing untrusted data in this format; prefer a data "
            "format with no executable semantics (JSON), or use a strict allow-list "
            "deserializer that rejects arbitrary classes.",
            affected_endpoint=location,
        )


def _snippet(body: str, match: re.Match) -> str:
    start = max(0, match.start() - _SNIPPET_RADIUS)
    end = min(len(body), match.end() + _SNIPPET_RADIUS)
    return body[start:end]
