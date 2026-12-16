"""Hidden virtual host discovery: probes the target's own IP address with a
short list of common internal/dev/staging hostnames, sent via the Host
header and — for HTTPS — the TLS SNI value too (see core/vhost_probe.py).
A server or load balancer that routes by Host/SNI often serves an
entirely different site (an internal admin panel, a staging deploy, ...)
for a hostname that was never linked anywhere crawlable, but that still
resolves to the exact same IP as the public site.

Compares each candidate's response against a baseline of what this
specific server returns for a definitely-nonexistent hostname — a server
that serves the same default/catch-all vhost for every unrecognized Host
header must not be flagged as a vhost found for every candidate, the same
discipline discovery.py's own soft-404 baseline enforces.

GET-only, read-only, so no `--active-forms` gate. A single, combined
probe matched to the target's own scheme: raw-socket Host-header + SNI
together for https, a plain Host-header-only request for http — not a
full reproduction of testing Host-header and SNI as two fully independent
dimensions, a reasonable simplification for a bounded recon check.
"""

from __future__ import annotations

import socket
import uuid
from urllib.parse import urlparse

from cyberlens.core.cvss import severity_from_score
from cyberlens.core.models import Finding, PassedControl
from cyberlens.core.proof_snippet import extract_html_snippet
from cyberlens.core.vhost_probe import fetch_with_host_override
from cyberlens.scanners.base import BaseScanner, ScanContext, ScannerOutput

_CANDIDATE_WORDS = (
    "dev", "staging", "stage", "test", "uat", "preprod", "beta",
    "internal", "admin", "intranet", "backup", "old", "demo", "sandbox", "qa",
)
_GATE_MARKERS = (
    "login", "sign in", "log in", "unauthorized", "access denied", "forbidden", "not found",
)
_MIN_BODY_BYTES = 40


class VhostDiscoveryScanner(BaseScanner):
    name = "vhost_discovery"

    async def run(self, ctx: ScanContext) -> ScannerOutput:
        output = ScannerOutput()

        parsed = urlparse(ctx.target)
        hostname = parsed.hostname
        if not hostname:
            return output

        try:
            ip = socket.gethostbyname(hostname)
        except OSError:
            output.passed_controls.append(
                PassedControl(
                    label="Hidden virtual host discovery not performed",
                    detail=f"Could not resolve {hostname} to an IP address.",
                    scanner=self.name,
                )
            )
            return output

        scheme = parsed.scheme or "https"
        port = parsed.port or (443 if scheme == "https" else 80)

        bogus_host = f"cyberlens-{uuid.uuid4().hex[:8]}.{hostname}"
        bogus_status, bogus_body = await fetch_with_host_override(ip, port, scheme, bogus_host)
        if bogus_status is None:
            output.passed_controls.append(
                PassedControl(
                    label="Hidden virtual host discovery not performed",
                    detail=f"Could not establish a raw connection to {ip}:{port}.",
                    scanner=self.name,
                )
            )
            return output

        found = 0
        for word in _CANDIDATE_WORDS:
            candidate_host = f"{word}.{hostname}"
            status, body = await fetch_with_host_override(ip, port, scheme, candidate_host)
            if not _looks_like_distinct_vhost(status, body, bogus_body):
                continue
            found += 1
            output.findings.append(self._finding(ip, port, scheme, candidate_host, status, body))

        if not found:
            output.passed_controls.append(
                PassedControl(
                    label="No hidden virtual host discovered",
                    detail=f"Probed {ip} with {len(_CANDIDATE_WORDS)} common internal/dev "
                    "hostname(s) via the Host header (and TLS SNI, for https); none returned "
                    "distinct, real-looking content.",
                    scanner=self.name,
                )
            )
        return output

    def _finding(
        self, ip: str, port: int, scheme: str, candidate_host: str, status: int, body: str
    ) -> Finding:
        score = 5.3
        snippet = extract_html_snippet(body)
        evidence = (
            f"Requested {ip} with Host (and SNI, for https) = {candidate_host!r} -> "
            f"HTTP {status}, distinct from an unmatched-hostname baseline on the same IP."
        )
        if snippet:
            evidence += f" Page title/heading: {snippet!r}"
        return Finding(
            id=f"vhost-discovery-{candidate_host.replace('.', '-')}",
            title=f"Hidden Virtual Host Discovered ({candidate_host})",
            severity=severity_from_score(score),
            cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
            cvss_score=score,
            cwe="CWE-200",
            description=f"The server at {ip} serves distinct, real-looking content for the "
            f"hostname {candidate_host!r}, sent via the Host header and TLS SNI — a virtual "
            "host not linked anywhere discoverable through normal crawling, but reachable on "
            "the exact same IP as the public site.",
            evidence=evidence,
            impact="A hidden vhost (a dev/staging/internal deployment sharing the production "
            "IP) may run older, less-hardened code, expose internal tooling, or lack the "
            "access controls the public site has — and it was never meant to be publicly "
            "reachable.",
            remediation="Ensure internal/non-production vhosts are not reachable from the "
            "public internet at all (bind them to an internal network/VPN only), rather than "
            "relying on the hostname being unpublished as the only protection.",
            affected_endpoint=f"{ip} (Host: {candidate_host})",
            poc_context={"ip": ip, "port": port, "scheme": scheme, "candidate_host": candidate_host},
        )


def _looks_like_distinct_vhost(status: int | None, body: str, bogus_body: str) -> bool:
    if status != 200:
        return False
    if len(body) < _MIN_BODY_BYTES:
        return False
    if body == bogus_body:
        return False
    lowered = body.lower()
    return not any(marker in lowered for marker in _GATE_MARKERS)
