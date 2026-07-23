"""Subresource Integrity (SRI) check: flags cross-origin <script>/<link> tags
that load executable/style content without an `integrity` attribute.

Runs after `crawler` so it can reuse `ctx.discovered_pages` instead of
re-crawling the site itself; only ever issues GET requests.
"""

from __future__ import annotations

from urllib.parse import urljoin, urlparse

import httpx
from bs4 import BeautifulSoup

from cyberlens.core.cvss import score_from_vector, severity_from_score
from cyberlens.core.models import Finding, PassedControl
from cyberlens.scanners.base import BaseScanner, ScanContext, ScannerOutput

MAX_PAGES = 10
_VECTOR = "AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N"


class SRIScanner(BaseScanner):
    name = "sri"

    async def run(self, ctx: ScanContext) -> ScannerOutput:
        output = ScannerOutput()
        base_host = urlparse(ctx.target).netloc

        pages = sorted({ctx.target, *ctx.discovered_pages})[:MAX_PAGES]
        missing: list[tuple[str, str, str]] = []
        external_seen = False

        for page_url in pages:
            try:
                response = await ctx.client.get(page_url)
            except httpx.HTTPError:
                continue
            if response.status_code != 200:
                continue
            if "html" not in response.headers.get("content-type", ""):
                continue

            soup = BeautifulSoup(response.text, "lxml")
            tags = [("script", tag, tag.get("src")) for tag in soup.find_all("script", src=True)]
            tags += [
                ("stylesheet", tag, tag.get("href"))
                for tag in soup.find_all("link", href=True)
                if "stylesheet" in (tag.get("rel") or [])
            ]

            for kind, tag, resource in tags:
                absolute = urljoin(page_url, resource)
                parsed = urlparse(absolute)
                if parsed.scheme not in ("http", "https") or parsed.netloc == base_host:
                    continue
                external_seen = True
                if not tag.get("integrity"):
                    missing.append((page_url, kind, absolute))

        if missing:
            score = score_from_vector(_VECTOR)
            evidence_lines = [f"{page} -> <{kind}> {resource}" for page, kind, resource in missing[:10]]
            output.findings.append(
                Finding(
                    id="sri-missing-subresource-integrity",
                    title="Missing Subresource Integrity (SRI) on External Resources",
                    severity=severity_from_score(score),
                    cvss_vector=_VECTOR,
                    cvss_score=score,
                    cwe="CWE-353",
                    description=f"{len(missing)} externally-hosted script/stylesheet tag(s) "
                    "load without an `integrity` attribute.",
                    evidence="; ".join(evidence_lines)
                    + (" ..." if len(missing) > 10 else ""),
                    impact="If the third-party host or CDN serving the resource is compromised "
                    "or the resource is served over an insecure/uncontrolled path, the browser "
                    "will execute or apply the tampered content with no integrity check.",
                    remediation="Add an `integrity` attribute (SRI hash) and `crossorigin` "
                    "attribute to every externally-hosted <script>/<link rel=stylesheet> tag, "
                    "or self-host the resource.",
                    affected_endpoint=ctx.target,
                )
            )
        elif external_seen:
            output.passed_controls.append(
                PassedControl(
                    label="Subresource Integrity",
                    detail="All externally-hosted script/stylesheet tags found use an "
                    "`integrity` attribute.",
                    scanner=self.name,
                )
            )
        else:
            output.passed_controls.append(
                PassedControl(
                    label="Subresource Integrity",
                    detail="No externally-hosted script/stylesheet tags found requiring SRI.",
                    scanner=self.name,
                )
            )

        return output
