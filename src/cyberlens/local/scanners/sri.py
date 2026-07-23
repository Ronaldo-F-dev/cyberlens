"""Local counterpart of the web `sri` scanner: flags externally-hosted
<script>/<link rel=stylesheet> tags in local HTML files missing an
`integrity` attribute. Never sends any network traffic — it only parses
files already on disk."""

from __future__ import annotations

from urllib.parse import urlparse

from bs4 import BeautifulSoup

from cyberlens.core.cvss import score_from_vector, severity_from_score
from cyberlens.core.models import Finding, PassedControl
from cyberlens.local.base import LocalBaseScanner, LocalScanContext, LocalScannerOutput, iter_text_files

_VECTOR = "AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N"


class LocalSRIScanner(LocalBaseScanner):
    name = "local_sri"

    async def run(self, ctx: LocalScanContext) -> LocalScannerOutput:
        output = LocalScannerOutput()
        missing: list[tuple[str, str, str]] = []
        external_seen = False

        for path, text in iter_text_files(ctx, suffixes=(".html", ".htm")):
            soup = BeautifulSoup(text, "lxml")
            tags = [("script", tag, tag.get("src")) for tag in soup.find_all("script", src=True)]
            tags += [
                ("stylesheet", tag, tag.get("href"))
                for tag in soup.find_all("link", href=True)
                if "stylesheet" in (tag.get("rel") or [])
            ]

            relative = _relative(ctx, path)
            for kind, tag, resource in tags:
                parsed = urlparse(resource)
                if parsed.scheme not in ("http", "https"):
                    continue
                external_seen = True
                if not tag.get("integrity"):
                    missing.append((relative, kind, resource))

        if missing:
            score = score_from_vector(_VECTOR)
            evidence_lines = [f"{page} -> <{kind}> {resource}" for page, kind, resource in missing[:10]]
            output.findings.append(
                Finding(
                    id="local-sri-missing-subresource-integrity",
                    title="Missing Subresource Integrity (SRI) on External Resources",
                    severity=severity_from_score(score),
                    cvss_vector=_VECTOR,
                    cvss_score=score,
                    cwe="CWE-353",
                    description=f"{len(missing)} externally-hosted script/stylesheet tag(s) "
                    "load without an `integrity` attribute.",
                    evidence="; ".join(evidence_lines) + (" ..." if len(missing) > 10 else ""),
                    impact="If the third-party host or CDN serving the resource is compromised, "
                    "the browser will execute or apply the tampered content with no integrity "
                    "check.",
                    remediation="Add an `integrity` attribute (SRI hash) and `crossorigin` "
                    "attribute to every externally-hosted <script>/<link rel=stylesheet> tag, "
                    "or self-host the resource.",
                    affected_endpoint=missing[0][0],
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


def _relative(ctx: LocalScanContext, path) -> str:
    try:
        return str(path.relative_to(ctx.root))
    except ValueError:
        return str(path)
