"""Subdomain takeover detection.

Reuses `dns_hardening.py`'s common-subdomain wordlist approach, but looks
specifically for a `CNAME` record pointing at a well-known third-party
hosting service (GitHub Pages, Heroku, AWS S3, Shopify, Fastly, Azure
Web Apps, ...). When one is found, confirms an actual dangling/unclaimed
resource — not merely that the CNAME exists — by requesting the subdomain
over HTTP and matching the exact "nothing is registered here" error page
each provider serves for an unclaimed resource (the same curated
fingerprint approach the "Can I take over XYZ?" project popularized).
Only a confirmed unclaimed-resource signature raises a Finding; a CNAME
pointing at a live, claimed resource on the same provider is a false
positive this specifically avoids.

A dangling CNAME left after a service was decommissioned (an old
`blog.example.com CNAME blog.herokuapp.com` where the Heroku app was
deleted) lets anyone claim that provider-side resource and serve content
from `blog.example.com` — full control of a trusted subdomain, including
document.domain/cookie scope implications for the parent domain.

Read-only: DNS lookups plus a single GET per candidate subdomain, no
different in kind from `dns_hardening.py`'s own subdomain enumeration.
"""

from __future__ import annotations

from urllib.parse import urlparse

import dns.exception
import dns.resolver
import httpx

from cyberlens.core.cvss import score_from_vector, severity_from_score
from cyberlens.core.models import Finding, PassedControl
from cyberlens.scanners.base import BaseScanner, ScanContext, ScannerOutput

_SUBDOMAIN_WORDLIST = (
    "www", "mail", "ftp", "admin", "api", "dev", "staging", "test",
    "blog", "shop", "cdn", "static", "app", "portal", "help", "support", "docs",
)

# (provider, CNAME target substring, unclaimed-resource error signature)
_TAKEOVER_FINGERPRINTS: tuple[tuple[str, str, str], ...] = (
    ("GitHub Pages", "github.io", "There isn't a GitHub Pages site here"),
    ("Heroku", "herokuapp.com", "No such app"),
    ("Heroku", "herokudns.com", "No such app"),
    ("AWS S3", "s3.amazonaws.com", "NoSuchBucket"),
    ("AWS S3", "s3-website", "NoSuchBucket"),
    ("Shopify", "myshopify.com", "Sorry, this shop is currently unavailable"),
    ("Fastly", "fastly.net", "Fastly error: unknown domain"),
    ("Microsoft Azure", "azurewebsites.net", "404 Web Site not found"),
)

_VECTOR = "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N"


class SubdomainTakeoverScanner(BaseScanner):
    name = "subdomain_takeover"

    async def run(self, ctx: ScanContext) -> ScannerOutput:
        output = ScannerOutput()
        hostname = urlparse(ctx.target).hostname
        if not hostname:
            return output

        dangling_looking: list[str] = []
        for sub in _SUBDOMAIN_WORDLIST:
            fqdn = f"{sub}.{hostname}"
            cname = _resolve_cname(fqdn)
            if cname is None:
                continue

            match = next((f for f in _TAKEOVER_FINGERPRINTS if f[1] in cname), None)
            if match is None:
                continue
            dangling_looking.append(fqdn)

            provider, _, signature = match
            finding = await self._confirm(ctx, fqdn, cname, provider, signature)
            if finding:
                output.findings.append(finding)

        if not dangling_looking:
            output.passed_controls.append(
                PassedControl(
                    label="No dangling third-party subdomains found",
                    detail="None of the common subdomains checked have a CNAME pointing at a "
                    "known third-party hosting service.",
                    scanner=self.name,
                )
            )
        elif not output.findings:
            output.passed_controls.append(
                PassedControl(
                    label="No subdomain takeover confirmed",
                    detail=f"{len(dangling_looking)} subdomain(s) point at a third-party "
                    "service via CNAME, but none served that provider's unclaimed-resource "
                    "error page — they appear to be actively claimed.",
                    scanner=self.name,
                )
            )

        return output

    async def _confirm(
        self, ctx: ScanContext, fqdn: str, cname: str, provider: str, signature: str
    ) -> Finding | None:
        body = None
        for scheme in ("https", "http"):
            try:
                response = await ctx.client.get(f"{scheme}://{fqdn}/")
            except httpx.HTTPError:
                continue
            body = response.text
            break

        if body is None or signature not in body:
            return None

        score = score_from_vector(_VECTOR)
        return Finding(
            id=f"subdomain-takeover-{fqdn}",
            title=f"Subdomain Takeover via '{fqdn}' ({provider})",
            severity=severity_from_score(score),
            cvss_vector=_VECTOR,
            cvss_score=score,
            cwe="CWE-350",
            description=f"'{fqdn}' has a CNAME record pointing at {cname} ({provider}), and "
            f"requesting it returns {provider}'s unclaimed-resource error page — the "
            "corresponding resource has been deleted or was never claimed, but the DNS "
            "record still points at it.",
            evidence=f"GET https://{fqdn}/ -> response contains {provider}'s signature "
            f"{signature!r}.",
            impact=f"Anyone can register the same resource on {provider} and immediately "
            f"serve arbitrary content from '{fqdn}' — a subdomain of a domain your "
            "organization is trusted for, usable for phishing, session/cookie theft "
            "against any cookie scoped to the parent domain, or bypassing origin checks "
            "that trust the whole domain.",
            remediation=f"Remove the dangling CNAME record for '{fqdn}' if the {provider} "
            "resource is no longer in use, or re-claim/re-provision it if it's still needed.",
            affected_endpoint=fqdn,
        )


def _resolve_cname(fqdn: str) -> str | None:
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 3
    try:
        answer = resolver.resolve(fqdn, "CNAME")
    except (dns.exception.DNSException, Exception):
        return None
    if not answer:
        return None
    return str(answer[0].target).rstrip(".").lower()
