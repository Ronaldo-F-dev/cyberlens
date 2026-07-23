"""Flags a `.env` file that exists but isn't excluded by `.gitignore`.

This is a heuristic, not proof the file was ever actually committed: it
only checks whether a `.gitignore` pattern would exclude `.env` going
forward, since asking git itself (`git check-ignore`) would require the
directory to be a git repository with git installed, which we can't
assume for every scanned project.
"""

from __future__ import annotations

import fnmatch

from cyberlens.core.models import Finding, PassedControl, Severity
from cyberlens.local.base import LocalBaseScanner, LocalScanContext, LocalScannerOutput

_ENV_FILENAMES = (".env", ".env.local", ".env.production", ".env.development")


class EnvExposureScanner(LocalBaseScanner):
    name = "env_exposure"

    async def run(self, ctx: LocalScanContext) -> LocalScannerOutput:
        output = LocalScannerOutput()

        env_files = [p for p in ctx.files if p.parent == ctx.root and p.name in _ENV_FILENAMES]
        if not env_files:
            output.passed_controls.append(
                PassedControl(
                    label="No .env file present",
                    detail="No .env-style file found at the project root.",
                    scanner=self.name,
                )
            )
            return output

        gitignore_patterns = _read_gitignore(ctx)
        unprotected = [p for p in env_files if not _is_ignored(p.name, gitignore_patterns)]

        if unprotected:
            names = ", ".join(sorted(p.name for p in unprotected))
            output.findings.append(
                Finding(
                    id="local-env-file-not-gitignored",
                    title="Environment File Not Excluded by .gitignore",
                    severity=Severity.HIGH,
                    cvss_vector="AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                    cvss_score=6.2,
                    cwe="CWE-540",
                    description=f"{names} exists at the project root but no .gitignore pattern "
                    "excludes it, risking accidental commit of secrets.",
                    evidence=f".gitignore patterns found: {', '.join(gitignore_patterns) or '(none)'}",
                    impact="If committed, every secret in the file becomes permanently part of "
                    "the repository's history, retrievable even after later deletion.",
                    remediation=f"Add {'/'.join(sorted(p.name for p in unprotected))} to "
                    ".gitignore, and if any were already committed, rotate every secret they "
                    "contain and purge them from git history.",
                    affected_endpoint=str(ctx.root),
                )
            )
        else:
            output.passed_controls.append(
                PassedControl(
                    label=".env excluded from version control",
                    detail="Every .env-style file at the project root is covered by a "
                    ".gitignore pattern.",
                    scanner=self.name,
                )
            )

        return output


def _read_gitignore(ctx: LocalScanContext) -> list[str]:
    gitignore = ctx.root / ".gitignore"
    if not gitignore.is_file():
        return []
    try:
        lines = gitignore.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return []
    return [line.strip() for line in lines if line.strip() and not line.strip().startswith("#")]


def _is_ignored(filename: str, patterns: list[str]) -> bool:
    for pattern in patterns:
        candidate = pattern.lstrip("/")
        if fnmatch.fnmatch(filename, candidate):
            return True
    return False
