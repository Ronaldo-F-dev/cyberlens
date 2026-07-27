"""Server-Side Request Forgery (SSRF) testing.

Injects a URL pointing at the cloud metadata service address
(169.254.169.254 — the shared link-local address AWS/GCP/Azure instances
use) into every discovered GET parameter whose name looks like it accepts
a URL, or whose current value already is one. Confirms exploitation only
via a small set of extremely distinctive response signatures (real cloud
instance metadata content, e.g. "ami-id"/"iam/security-credentials")
rather than a generic status/timing difference — the same "near-zero
plausible false positive" bar as xxe.py's /etc/passwd marker. A blind/
timing-based SSRF check would be exactly the kind of noisy heuristic this
project already avoids for time-based blind injection (see sqli.py's
module docstring).

GET-only, so no `--active-forms` gate needed. Deliberately does not
attempt internal-port-scanning-style probes (connecting to arbitrary
internal IPs/ports) — that's a distinct, much noisier technique with far
more environment-dependent false positives than a fixed, known-shape
metadata response.
"""

from __future__ import annotations

import hashlib
import re
from urllib.parse import parse_qsl, urlsplit

import httpx

from cyberlens.core.candidates import get_testable_params, inject_param
from cyberlens.core.cvss import severity_from_score
from cyberlens.core.models import Finding, PassedControl
from cyberlens.scanners.base import BaseScanner, ScanContext, ScannerOutput

_MAX_CANDIDATES = 10
_METADATA_PAYLOAD = "http://169.254.169.254/latest/meta-data/"
_DISCLOSURE_MARKERS = ("ami-id", "instance-id", "iam/security-credentials", "instance-life-cycle")

_URL_LIKE_PARAM_NAME_RE = re.compile(
    r"url|uri|link|callback|webhook|redirect|src|image|avatar|file|target|endpoint|"
    r"site|domain|host|feed|proxy|fetch",
    re.IGNORECASE,
)


class SSRFScanner(BaseScanner):
    name = "ssrf"

    async def run(self, ctx: ScanContext) -> ScannerOutput:
        output = ScannerOutput()
        candidates = _select_url_like_params(ctx)[:_MAX_CANDIDATES]

        for param_name, base_url in candidates:
            finding = await self._test_param(ctx, param_name, base_url)
            if finding:
                output.findings.append(finding)

        if not candidates:
            output.passed_controls.append(
                PassedControl(
                    label="No URL-accepting parameters found",
                    detail="No discovered GET parameter looked like it accepts a URL, by name "
                    "or by its current value.",
                    scanner=self.name,
                )
            )
        elif not output.findings:
            output.passed_controls.append(
                PassedControl(
                    label="No server-side request forgery detected",
                    detail=f"Tested {len(candidates)} URL-accepting parameter(s) with a cloud "
                    "metadata endpoint payload; none of the responses disclosed metadata content.",
                    scanner=self.name,
                )
            )

        return output

    async def _test_param(self, ctx: ScanContext, param_name: str, base_url: str) -> Finding | None:
        url = inject_param(base_url, param_name, _METADATA_PAYLOAD)
        try:
            response = await ctx.client.get(url)
        except httpx.HTTPError:
            return None

        body = response.text.lower()
        if not any(marker in body for marker in _DISCLOSURE_MARKERS):
            return None

        return self._finding(param_name, base_url, url)

    def _finding(self, param_name: str, location: str, url: str) -> Finding:
        score = 8.6
        digest = hashlib.sha1(f"{location}:{param_name}".encode()).hexdigest()[:10]
        return Finding(
            id=f"ssrf-cloud-metadata-{digest}",
            title=f"Server-Side Request Forgery (SSRF) via '{param_name}'",
            severity=severity_from_score(score),
            cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            cvss_score=score,
            cwe="CWE-918",
            description=f"Setting '{param_name}' to the cloud metadata service address "
            f"({_METADATA_PAYLOAD}) causes the server to fetch it and return its contents.",
            evidence=f"GET {url} -> response body contains cloud instance metadata content.",
            impact="On a cloud-hosted target, SSRF against the metadata endpoint routinely "
            "exposes the instance's IAM credentials, enabling full takeover of the cloud "
            "account's resources — one of the highest-impact web vulnerability classes in "
            "cloud environments.",
            remediation="Validate and allow-list destination hosts for any server-side "
            "outbound request derived from user input. Block requests to link-local/internal "
            "address ranges (169.254.0.0/16, 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, "
            "192.168.0.0/16) at the network layer as defense in depth.",
            affected_endpoint=location,
        )


def _select_url_like_params(ctx: ScanContext) -> list[tuple[str, str]]:
    selected: list[tuple[str, str]] = []
    for param_name, base_url in get_testable_params(ctx):
        if _URL_LIKE_PARAM_NAME_RE.search(param_name):
            selected.append((param_name, base_url))
            continue
        current_value = dict(parse_qsl(urlsplit(base_url).query)).get(param_name, "")
        if current_value.startswith(("http://", "https://")):
            selected.append((param_name, base_url))
    return selected
