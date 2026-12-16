"""Origin-IP discovery / WAF-CDN bypass: when a CDN/WAF is detected in
front of the target (`ctx.tech_fingerprint["waf"]`, set by waf.py in an
earlier stage), checks whether the real origin server behind it is
directly reachable — which would mean every WAF rule protecting the
public hostname can simply be bypassed by hitting the origin's own IP
directly, with the target's own hostname as the Host header.

Looks for the origin's IP among a short list of common non-CDN-proxied
infrastructure subdomains of the same domain (mail, ftp, cpanel,
autodiscover, direct, origin, ...) and the target's own apex/www
counterpart — these are frequently left pointing directly at the origin
even when the main site sits behind a CDN, since protocols like mail/FTP/
DNS can't be proxied by an HTTP(S) CDN anyway.

Confirms a candidate IP is really the origin (not just some unrelated
service on the same domain) by requesting it directly with the target's
own hostname as the Host header/SNI (see core/vhost_probe.py), and
comparing the response against the CDN-fronted site's own real content —
the same content served from a different, non-CDN IP is strong evidence
of a reachable, unprotected origin.

No paid external services (Shodan, Censys, historical-DNS lookups) — only
DNS resolution CyberLens can already do for free.
"""

from __future__ import annotations

import socket
from urllib.parse import urlparse

import httpx

from cyberlens.core.cvss import severity_from_score
from cyberlens.core.models import Finding, PassedControl
from cyberlens.core.proof_snippet import extract_html_snippet
from cyberlens.core.vhost_probe import fetch_with_host_override
from cyberlens.scanners.base import BaseScanner, ScanContext, ScannerOutput

_CANDIDATE_SUBDOMAINS = (
    "mail", "ftp", "cpanel", "webmail", "autodiscover", "ns1", "ns2",
    "direct", "direct-connect", "origin", "origin-www", "api-internal",
)
_MIN_BODY_BYTES = 40


class OriginIPDiscoveryScanner(BaseScanner):
    name = "origin_ip_discovery"

    async def run(self, ctx: ScanContext) -> ScannerOutput:
        output = ScannerOutput()

        if "waf" not in ctx.tech_fingerprint:
            output.passed_controls.append(
                PassedControl(
                    label="Origin-IP discovery not performed",
                    detail="No WAF/CDN was detected in front of this target, so there is "
                    "nothing to bypass.",
                    scanner=self.name,
                )
            )
            return output

        parsed = urlparse(ctx.target)
        hostname = parsed.hostname
        if not hostname:
            return output
        scheme = parsed.scheme or "https"
        port = parsed.port or (443 if scheme == "https" else 80)

        try:
            fronted_ip = socket.gethostbyname(hostname)
        except OSError:
            fronted_ip = None

        try:
            real_response = await ctx.client.get(ctx.target)
            real_body = real_response.text
        except httpx.HTTPError:
            output.passed_controls.append(
                PassedControl(
                    label="Origin-IP discovery not performed",
                    detail=f"Could not fetch {ctx.target} to establish a baseline to compare "
                    "candidate origin IPs against.",
                    scanner=self.name,
                )
            )
            return output

        candidates = _build_candidate_hostnames(hostname)
        tested = 0
        for candidate_host in candidates:
            try:
                candidate_ip = socket.gethostbyname(candidate_host)
            except OSError:
                continue
            if candidate_ip == fronted_ip:
                continue  # still behind the same (CDN) IP, not a bypass
            tested += 1

            status, body = await fetch_with_host_override(candidate_ip, port, scheme, hostname)
            if status == 200 and len(body) >= _MIN_BODY_BYTES and _looks_same_site(body, real_body):
                output.findings.append(
                    self._finding(hostname, candidate_ip, candidate_host, port, scheme)
                )

        if not output.findings:
            output.passed_controls.append(
                PassedControl(
                    label="No directly reachable origin server found",
                    detail=f"Checked {tested} infrastructure subdomain(s) resolving to a "
                    f"different IP than the CDN-fronted {hostname}; none served the same site "
                    "directly.",
                    scanner=self.name,
                )
            )
        return output

    def _finding(
        self, hostname: str, candidate_ip: str, candidate_host: str, port: int, scheme: str
    ) -> Finding:
        score = 8.1
        return Finding(
            id=f"origin-ip-exposed-{candidate_ip.replace('.', '-')}",
            title="Origin Server Directly Reachable, Bypassing the WAF/CDN",
            severity=severity_from_score(score),
            cvss_vector="AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:N/A:N",
            cvss_score=score,
            cwe="CWE-668",
            description=f"{hostname} sits behind a WAF/CDN, but requesting {candidate_ip} "
            f"directly (discovered via the infrastructure subdomain {candidate_host}) with "
            f"{hostname}'s own Host header/SNI returned the same site, unprotected by "
            "whatever the CDN/WAF enforces.",
            evidence=f"GET {candidate_ip} with Host/SNI = {hostname} -> real-looking content "
            f"matching the CDN-fronted site, from an IP resolved via {candidate_host} rather "
            f"than {hostname} itself.",
            impact="Every WAF rule, rate limit, or bot-mitigation protecting the public "
            "hostname can be bypassed entirely by sending requests directly to the origin IP "
            "with the right Host header.",
            remediation="Configure the origin server's firewall to accept connections only "
            "from the CDN/WAF's own published IP ranges, and avoid leaving infrastructure "
            "subdomains pointing directly at the origin.",
            affected_endpoint=f"{candidate_ip} (Host: {hostname})",
            poc_context={
                "candidate_ip": candidate_ip,
                "hostname": hostname,
                "port": port,
                "scheme": scheme,
            },
        )


def _build_candidate_hostnames(hostname: str) -> list[str]:
    candidates = [f"{word}.{hostname}" for word in _CANDIDATE_SUBDOMAINS]
    if hostname.startswith("www."):
        candidates.append(hostname[len("www."):])
    else:
        candidates.append(f"www.{hostname}")
    return candidates


def _looks_same_site(candidate_body: str, real_body: str) -> bool:
    if candidate_body == real_body:
        return True
    # Loose fallback: compare a normalized <title>/<h1>, since dynamic content
    # (CSRF tokens, timestamps) can make a byte-for-byte match too strict.
    candidate_snippet = extract_html_snippet(candidate_body)
    real_snippet = extract_html_snippet(real_body)
    return bool(candidate_snippet) and candidate_snippet == real_snippet
