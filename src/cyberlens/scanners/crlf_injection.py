"""CRLF injection / HTTP response splitting testing.

Injects a percent-encoded `\\r\\n` sequence followed by a marker header
name/value into every discovered GET parameter, and confirms exploitation
only if that marker actually comes back as a **distinct HTTP response
header** — i.e. the server decoded the encoded CRLF from the URL and
spliced it into the raw response headers, letting an attacker set
arbitrary headers (or, with a second CRLF pair, an arbitrary response
body) that weren't otherwise there. This is the same confirmation
discipline `ssrf.py`/`xxe.py`/`lfi.py` use: a fixed, structural signal
(here, an unmistakable extra header appearing) rather than a generic
timing/content-length heuristic.

Deliberately does not attempt a full HTTP response splitting PoC (a
second CRLF pair to inject a whole forged response body) — confirming the
header injection alone is already unambiguous evidence of the same root
cause (CWE-113) without needing to demonstrate the more elaborate,
noisier attack built on top of it.

GET-only, so no `--active-forms` gate needed, consistent with the rest of
the injection scanners.
"""

from __future__ import annotations

import hashlib
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import httpx

from cyberlens.core.candidates import get_testable_params
from cyberlens.core.cvss import severity_from_score
from cyberlens.core.models import Finding, PassedControl
from cyberlens.scanners.base import BaseScanner, ScanContext, ScannerOutput

_MAX_CANDIDATES = 15
_MARKER_HEADER = "x-cyberlens-crlf-marker"
_MARKER_VALUE = "injected"
_PAYLOAD = f"cyberlens%0d%0a{_MARKER_HEADER}:%20{_MARKER_VALUE}"


class CRLFInjectionScanner(BaseScanner):
    name = "crlf_injection"

    async def run(self, ctx: ScanContext) -> ScannerOutput:
        output = ScannerOutput()
        candidates = get_testable_params(ctx)[:_MAX_CANDIDATES]

        for param_name, base_url in candidates:
            finding = await self._test_param(ctx, param_name, base_url)
            if finding:
                output.findings.append(finding)

        if not candidates:
            output.passed_controls.append(
                PassedControl(
                    label="No injectable parameters found",
                    detail="No GET parameters/forms were discovered to test for CRLF injection.",
                    scanner=self.name,
                )
            )
        elif not output.findings:
            output.passed_controls.append(
                PassedControl(
                    label="No CRLF injection detected",
                    detail=f"Tested {len(candidates)} GET parameter(s) with an encoded CRLF + "
                    "marker-header payload; none caused the marker to appear as a distinct "
                    "response header.",
                    scanner=self.name,
                )
            )

        return output

    async def _test_param(self, ctx: ScanContext, param_name: str, base_url: str) -> Finding | None:
        url = _inject_raw_param(base_url, param_name, _PAYLOAD)
        try:
            response = await ctx.client.get(url)
        except httpx.HTTPError:
            return None

        value = response.headers.get(_MARKER_HEADER)
        if value is None or _MARKER_VALUE not in value:
            return None

        return self._finding(param_name, base_url, url)

    def _finding(self, param_name: str, location: str, url: str) -> Finding:
        score = 6.5
        digest = hashlib.sha1(f"{location}:{param_name}".encode()).hexdigest()[:10]
        return Finding(
            id=f"crlf-injection-{digest}",
            title=f"CRLF Injection via '{param_name}'",
            severity=severity_from_score(score),
            cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
            cvss_score=score,
            cwe="CWE-113",
            description=f"Injecting an encoded CRLF sequence into '{param_name}' causes the "
            "server to decode it and splice an attacker-chosen header into the raw HTTP "
            "response, instead of treating the whole value as inert query-string data.",
            evidence=f"GET {url} -> response includes header "
            f"'{_MARKER_HEADER}: {_MARKER_VALUE}', not present on an unmodified request.",
            impact="An attacker who controls part of the raw HTTP response can set arbitrary "
            "response headers (e.g. forge Set-Cookie, cache-control, or CORS headers) and, "
            "chained with a second CRLF pair, split the response into two — enabling HTTP "
            "response splitting and cache poisoning against any shared cache/proxy in front "
            "of the application.",
            remediation="Strip or reject CR (%0D) and LF (%0A) characters from any user input "
            "used to construct a response header or redirect target. Most modern web "
            "frameworks do this by default — if this fired, a custom header-construction path "
            "is likely bypassing that protection.",
            affected_endpoint=location,
        )


def _inject_raw_param(url: str, name: str, raw_payload: str) -> str:
    """Like `candidates.inject_param`, but inserts `raw_payload` verbatim instead of
    percent-re-encoding it — the CRLF payload is already percent-encoded exactly as
    intended, and `urlencode` would double-encode its literal `%` characters."""
    parts = urlsplit(url)
    params = dict(parse_qsl(parts.query))
    params.pop(name, None)
    other_query = urlencode(params)
    injected = f"{name}={raw_payload}"
    new_query = f"{other_query}&{injected}" if other_query else injected
    return urlunsplit((parts.scheme, parts.netloc, parts.path, new_query, parts.fragment))
