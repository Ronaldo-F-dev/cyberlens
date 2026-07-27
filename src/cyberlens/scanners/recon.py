"""Passive reconnaissance: DNS records, resolved IP, WHOIS registrar/owner,
and banner fingerprinting.

This scanner never sends exploit-style payloads — it only reads what the
target already publishes (DNS, WHOIS, response headers) — but it primes
`ctx.tech_fingerprint`, which later scanners (headers, secrets) reuse to
avoid re-deriving the same facts.
"""

from __future__ import annotations

import socket
from urllib.parse import urlparse

import dns.exception
import dns.resolver

from cyberlens.core.models import PassedControl
from cyberlens.core.whois_lookup import lookup_domain
from cyberlens.scanners.base import BaseScanner, ScanContext, ScannerOutput

_RECORD_TYPES = ("A", "AAAA", "MX", "TXT", "NS")


class ReconScanner(BaseScanner):
    name = "recon"

    async def run(self, ctx: ScanContext) -> ScannerOutput:
        output = ScannerOutput()
        hostname = urlparse(ctx.target).hostname
        if not hostname:
            return output

        records = _resolve_dns(hostname)
        if records:
            ctx.tech_fingerprint["dns_records"] = "; ".join(
                f"{rtype}: {', '.join(values)}" for rtype, values in records.items()
            )
            output.passed_controls.append(
                PassedControl(
                    label="DNS resolution",
                    detail=f"{hostname} resolves via {', '.join(records.keys())} records.",
                    scanner=self.name,
                )
            )

        ip = _resolve_ip(hostname)
        if ip:
            ctx.tech_fingerprint["ip"] = ip

        await self._whois(ctx, hostname, output)

        try:
            response = await ctx.client.get(ctx.target)
        except Exception:
            return output

        server = response.headers.get("server")
        if server:
            ctx.tech_fingerprint["server_banner"] = server

        return output

    async def _whois(self, ctx: ScanContext, hostname: str, output: ScannerOutput) -> None:
        # Same non-intrusive public-directory lookup as the standalone
        # `cyberlens whois` command (see core/whois_lookup.py) - folded into
        # every scan automatically since it's passive and free of side
        # effects, same as the DNS lookup above. Never lets a WHOIS server
        # being slow/unreachable/unsupported-TLD abort the rest of recon.
        try:
            summary = await lookup_domain(hostname)
        except Exception:
            return

        if summary.registrar:
            ctx.tech_fingerprint["whois_registrar"] = summary.registrar
        if summary.owner:
            ctx.tech_fingerprint["whois_owner"] = summary.owner

        if summary.registrar or summary.owner:
            detail_parts = []
            if summary.registrar:
                detail_parts.append(f"registrar: {summary.registrar}")
            if summary.owner:
                detail_parts.append(f"owner: {summary.owner}")
            output.passed_controls.append(
                PassedControl(
                    label="WHOIS lookup",
                    detail=f"{hostname} — {', '.join(detail_parts)}.",
                    scanner=self.name,
                )
            )


def _resolve_dns(hostname: str) -> dict[str, list[str]]:
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 5
    records: dict[str, list[str]] = {}
    for rtype in _RECORD_TYPES:
        try:
            answer = resolver.resolve(hostname, rtype)
        except (dns.exception.DNSException, Exception):
            continue
        values = [str(r).strip('"') for r in answer]
        if values:
            records[rtype] = values
    return records


def _resolve_ip(hostname: str) -> str | None:
    try:
        return socket.gethostbyname(hostname)
    except OSError:
        return None
