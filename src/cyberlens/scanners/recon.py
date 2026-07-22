"""Passive reconnaissance: DNS records, resolved IP, and banner fingerprinting.

This scanner never sends exploit-style payloads — it only reads what the
target already publishes (DNS, response headers) — but it primes
`ctx.tech_fingerprint`, which later scanners (headers, secrets) reuse to
avoid re-deriving the same facts.
"""

from __future__ import annotations

import socket
from urllib.parse import urlparse

import dns.exception
import dns.resolver

from cyberlens.core.models import PassedControl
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

        try:
            response = await ctx.client.get(ctx.target)
        except Exception:
            return output

        server = response.headers.get("server")
        if server:
            ctx.tech_fingerprint["server_banner"] = server

        return output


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
