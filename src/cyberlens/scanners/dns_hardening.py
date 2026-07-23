"""DNS hardening checks: DNSSEC presence, zone transfer (AXFR) exposure, and
common-subdomain enumeration.

Mirrors `recon.py`'s convention of making synchronous `dnspython` calls
directly from an async `run()` — DNS lookups are quick relative to the HTTP
timeouts used elsewhere in a scan, and `recon.py` already established this
pattern in the same engine stage.
"""

from __future__ import annotations

from urllib.parse import urlparse

import dns.exception
import dns.name
import dns.query
import dns.resolver
import dns.zone

from cyberlens.core.cvss import score_from_vector, severity_from_score
from cyberlens.core.models import Finding, PassedControl, Severity
from cyberlens.scanners.base import BaseScanner, ScanContext, ScannerOutput

_SUBDOMAIN_WORDLIST = (
    "www", "mail", "ftp", "admin", "api", "dev", "staging", "test",
    "vpn", "webmail", "ns1", "ns2", "smtp", "blog", "cdn",
)

_ZONE_TRANSFER_VECTOR = "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
_DNSSEC_VECTOR = "AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N"


class DNSHardeningScanner(BaseScanner):
    name = "dns_hardening"

    async def run(self, ctx: ScanContext) -> ScannerOutput:
        output = ScannerOutput()
        hostname = urlparse(ctx.target).hostname
        if not hostname:
            return output

        self._check_dnssec(hostname, output)
        self._check_zone_transfer(hostname, output)
        self._enumerate_subdomains(hostname, output)

        return output

    def _check_dnssec(self, hostname: str, output: ScannerOutput) -> None:
        if _check_dnssec(hostname):
            output.passed_controls.append(
                PassedControl(
                    label="DNSSEC",
                    detail=f"{hostname} publishes a DNSKEY record set.",
                    scanner=self.name,
                )
            )
            return

        score = score_from_vector(_DNSSEC_VECTOR)
        output.findings.append(
            Finding(
                id="dns-dnssec-not-enabled",
                title="DNSSEC Not Enabled",
                severity=severity_from_score(score),
                cvss_vector=_DNSSEC_VECTOR,
                cvss_score=score,
                cwe="CWE-345",
                description=f"No DNSKEY record set was found for {hostname}, indicating "
                "DNSSEC is not enabled.",
                evidence=f"DNSKEY query for {hostname} returned no records.",
                impact="Without DNSSEC, DNS responses for this domain cannot be "
                "cryptographically validated by resolvers, leaving clients open to "
                "cache-poisoning/spoofing attacks that redirect them to attacker-controlled "
                "infrastructure.",
                remediation="Enable DNSSEC signing with your DNS provider/registrar and "
                "publish a DS record at the parent zone.",
                affected_endpoint=hostname,
            )
        )

    def _check_zone_transfer(self, hostname: str, output: ScannerOutput) -> None:
        leaked = _attempt_zone_transfer(hostname)
        if leaked is None:
            output.passed_controls.append(
                PassedControl(
                    label="DNS zone transfer",
                    detail="Nameservers refused AXFR zone transfer requests.",
                    scanner=self.name,
                )
            )
            return

        score = score_from_vector(_ZONE_TRANSFER_VECTOR)
        output.findings.append(
            Finding(
                id="dns-zone-transfer-allowed",
                title="DNS Zone Transfer (AXFR) Allowed",
                severity=severity_from_score(score),
                cvss_vector=_ZONE_TRANSFER_VECTOR,
                cvss_score=score,
                cwe="CWE-200",
                description=f"A nameserver for {hostname} answered an unauthenticated AXFR "
                f"zone transfer request, disclosing {len(leaked)} DNS record(s).",
                evidence=f"AXFR {hostname} -> {', '.join(leaked[:15])}"
                + (" ..." if len(leaked) > 15 else ""),
                impact="A full zone transfer discloses every hostname in the zone (internal "
                "systems, staging environments, infrastructure hints) in one request, "
                "significantly expanding an attacker's reconnaissance of the organization.",
                remediation="Restrict AXFR to authorized secondary nameservers only (ACLs/TSIG) "
                "and refuse zone transfer requests from arbitrary clients.",
                affected_endpoint=hostname,
            )
        )

    def _enumerate_subdomains(self, hostname: str, output: ScannerOutput) -> None:
        found = _enumerate_subdomains(hostname)
        if not found:
            return

        output.findings.append(
            Finding(
                id="dns-subdomains-discovered",
                title="Additional Subdomains Discovered",
                severity=Severity.INFO,
                description=f"{len(found)} common subdomain(s) of {hostname} resolve, "
                "expanding the organization's known attack surface beyond the scanned target.",
                evidence=f"Resolved: {', '.join(f'{s}.{hostname}' for s in found)}",
                impact="Informational — each resolved subdomain is a separate asset that may "
                "warrant its own authorized assessment.",
                affected_endpoint=hostname,
            )
        )


def _check_dnssec(hostname: str) -> bool:
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 5
    try:
        answer = resolver.resolve(hostname, "DNSKEY")
    except (dns.exception.DNSException, Exception):
        return False
    return len(answer) > 0


def _attempt_zone_transfer(hostname: str) -> list[str] | None:
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 5
    try:
        ns_answer = resolver.resolve(hostname, "NS")
    except (dns.exception.DNSException, Exception):
        return None

    for ns_record in ns_answer:
        ns_hostname = str(ns_record).rstrip(".")
        try:
            ns_ip = resolver.resolve(ns_hostname, "A")[0].to_text()
            zone = dns.zone.from_xfr(dns.query.xfr(ns_ip, hostname, timeout=5, lifetime=10))
        except (dns.exception.DNSException, OSError, EOFError, ConnectionError, Exception):
            continue

        records = [
            f"{name}.{hostname}" if str(name) != "@" else hostname
            for name in zone.nodes.keys()
        ]
        if records:
            return records

    return None


def _enumerate_subdomains(hostname: str) -> list[str]:
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 3
    found: list[str] = []
    for sub in _SUBDOMAIN_WORDLIST:
        try:
            resolver.resolve(f"{sub}.{hostname}", "A")
        except (dns.exception.DNSException, Exception):
            continue
        found.append(sub)
    return found
