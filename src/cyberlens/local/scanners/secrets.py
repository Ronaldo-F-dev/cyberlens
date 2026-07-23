"""Scans project source files for hardcoded secrets, reusing the same
pattern list the web `secrets`/`storage` scanners match against live
responses."""

from __future__ import annotations

from cyberlens.core.cvss import severity_from_score
from cyberlens.core.models import Finding, PassedControl
from cyberlens.core.patterns import SECRET_PATTERNS, mask
from cyberlens.local.base import LocalBaseScanner, LocalScanContext, LocalScannerOutput, iter_text_files

# Extensionless/binary files that are never worth pattern-matching for
# secrets (or would just produce noise): images, fonts, lockfile binaries.
_SKIP_SUFFIXES = frozenset(
    {".png", ".jpg", ".jpeg", ".gif", ".ico", ".woff", ".woff2", ".ttf", ".eot", ".pdf", ".zip"}
)


class LocalSecretsScanner(LocalBaseScanner):
    name = "local_secrets"

    async def run(self, ctx: LocalScanContext) -> LocalScannerOutput:
        output = LocalScannerOutput()
        pattern_info = {label: (cwe, score) for label, _, cwe, score in SECRET_PATTERNS}
        hits: dict[str, list[tuple[str, str]]] = {}

        for path, text in iter_text_files(ctx):
            if path.suffix.lower() in _SKIP_SUFFIXES:
                continue
            for label, pattern, _cwe, _score in SECRET_PATTERNS:
                match = pattern.search(text)
                if not match:
                    continue
                relative = _relative(ctx, path)
                hits.setdefault(label, []).append((relative, mask(match.group(0))))

        if not hits:
            output.passed_controls.append(
                PassedControl(
                    label="No hardcoded secrets found",
                    detail="No known secret patterns matched in scanned source files.",
                    scanner=self.name,
                )
            )
            return output

        for label, locations in hits.items():
            cwe, score = pattern_info[label]
            output.findings.append(
                Finding(
                    id=f"local-secrets-{label.lower().replace(' ', '-')}",
                    title=f"{label} Hardcoded in Source",
                    severity=severity_from_score(score),
                    cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                    cvss_score=score,
                    cwe=cwe,
                    description=f"A {label.lower()} pattern was found hardcoded in "
                    f"{len(locations)} source file(s).",
                    evidence="; ".join(f"{path}: {masked}" for path, masked in locations[:10])
                    + (" ..." if len(locations) > 10 else ""),
                    impact="Anyone with read access to the source (including through version "
                    "control history) can extract and reuse this credential.",
                    remediation="Rotate the exposed credential, remove it from source (and from "
                    "version control history if committed), and load it from an environment "
                    "variable or secret manager instead.",
                    affected_endpoint=locations[0][0],
                )
            )

        return output


def _relative(ctx: LocalScanContext, path) -> str:
    try:
        return str(path.relative_to(ctx.root))
    except ValueError:
        return str(path)
