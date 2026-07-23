"""Looks up project dependencies against the public OSV.dev vulnerability
database (https://osv.dev), the only network traffic any local scanner
sends — a query about known-public package versions, not a probe of the
scanned project itself.

Parses package-lock.json (npm), requirements.txt (pip), Pipfile.lock
(pipenv), and composer.lock (PHP/Composer). Skips yarn.lock/pnpm-lock.yaml:
both use bespoke non-JSON formats that would need a dedicated parser, left
as a future addition.
"""

from __future__ import annotations

import json
import re

import httpx

from cyberlens.core.models import Finding, PassedControl, Severity
from cyberlens.local.base import LocalBaseScanner, LocalScanContext, LocalScannerOutput

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
MAX_PACKAGES = 300

_REQUIREMENTS_LINE = re.compile(r"^([A-Za-z0-9._-]+)\s*==\s*([A-Za-z0-9._+-]+)")


class DependencyScanner(LocalBaseScanner):
    name = "dependencies"

    async def run(self, ctx: LocalScanContext) -> LocalScannerOutput:
        output = LocalScannerOutput()
        packages = _collect_packages(ctx)

        if not packages:
            output.passed_controls.append(
                PassedControl(
                    label="No recognized dependency manifest found",
                    detail="No package-lock.json, requirements.txt, Pipfile.lock, or "
                    "composer.lock found to check against OSV.dev.",
                    scanner=self.name,
                )
            )
            return output

        truncated = len(packages) > MAX_PACKAGES
        checked = packages[:MAX_PACKAGES]

        try:
            results = await _query_osv(ctx.client, checked)
        except httpx.HTTPError as exc:
            output.passed_controls.append(
                PassedControl(
                    label="OSV.dev lookup skipped",
                    detail=f"Could not reach OSV.dev to check dependencies: {exc!r}",
                    scanner=self.name,
                )
            )
            return output

        vulnerable = [
            (pkg, vuln_ids)
            for pkg, vuln_ids in zip(checked, results)
            if vuln_ids
        ]

        if not vulnerable:
            output.passed_controls.append(
                PassedControl(
                    label="No known-vulnerable dependencies",
                    detail=f"{len(checked)} dependency version(s) checked against OSV.dev; "
                    "none matched a known advisory."
                    + (" (list truncated — see description)" if truncated else ""),
                    scanner=self.name,
                )
            )
        else:
            for (name, version, ecosystem, manifest), vuln_ids in vulnerable:
                score = 5.0
                output.findings.append(
                    Finding(
                        id=f"local-dependency-vuln-{ecosystem.lower()}-{name.lower()}",
                        title=f"Known-Vulnerable Dependency: {name}@{version}",
                        severity=Severity.MEDIUM,
                        cvss_vector=None,
                        cvss_score=score,
                        cwe="CWE-1104",
                        description=f"{name}@{version} ({ecosystem}, from {manifest}) matches "
                        f"{len(vuln_ids)} known OSV.dev advisory/advisories. Severity is not "
                        "assigned per-CVE here — check each advisory for its actual impact.",
                        evidence=f"OSV.dev advisories: {', '.join(vuln_ids[:10])}"
                        + (" ..." if len(vuln_ids) > 10 else ""),
                        impact="The installed version has one or more publicly known "
                        "vulnerabilities that an attacker can look up and exploit directly.",
                        remediation=f"Upgrade {name} past the affected version range (see the "
                        "linked advisories on osv.dev for the fixed version).",
                        affected_endpoint=manifest,
                    )
                )

        if truncated:
            output.passed_controls.append(
                PassedControl(
                    label="Dependency scan truncated",
                    detail=f"{len(packages)} dependencies found; only the first {MAX_PACKAGES} "
                    "were checked against OSV.dev.",
                    scanner=self.name,
                )
            )

        return output


def _collect_packages(ctx: LocalScanContext) -> list[tuple[str, str, str, str]]:
    """Returns a list of (name, version, osv_ecosystem, source_manifest)."""
    packages: list[tuple[str, str, str, str]] = []
    for path in ctx.files:
        if path.name == "package-lock.json":
            packages.extend(_parse_package_lock(path))
        elif path.name == "requirements.txt":
            packages.extend(_parse_requirements_txt(path))
        elif path.name == "Pipfile.lock":
            packages.extend(_parse_pipfile_lock(path))
        elif path.name == "composer.lock":
            packages.extend(_parse_composer_lock(path))
    return packages


def _parse_package_lock(path) -> list[tuple[str, str, str, str]]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return []

    manifest = str(path)
    packages: list[tuple[str, str, str, str]] = []

    if "packages" in data:
        for pkg_path, info in data["packages"].items():
            if not pkg_path or "version" not in info:
                continue
            name = pkg_path.rsplit("node_modules/", 1)[-1]
            packages.append((name, info["version"], "npm", manifest))
    elif "dependencies" in data:
        for name, info in data["dependencies"].items():
            if "version" in info:
                packages.append((name, info["version"], "npm", manifest))

    return packages


def _parse_requirements_txt(path) -> list[tuple[str, str, str, str]]:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return []

    manifest = str(path)
    packages = []
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("-"):
            continue
        match = _REQUIREMENTS_LINE.match(stripped)
        if match:
            packages.append((match.group(1), match.group(2), "PyPI", manifest))
    return packages


def _parse_pipfile_lock(path) -> list[tuple[str, str, str, str]]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return []

    manifest = str(path)
    packages = []
    for section in ("default", "develop"):
        for name, info in data.get(section, {}).items():
            version = info.get("version", "").lstrip("=")
            if version:
                packages.append((name, version, "PyPI", manifest))
    return packages


def _parse_composer_lock(path) -> list[tuple[str, str, str, str]]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return []

    manifest = str(path)
    packages = []
    for pkg in data.get("packages", []) + data.get("packages-dev", []):
        name = pkg.get("name")
        version = str(pkg.get("version", "")).lstrip("v")
        if name and version:
            packages.append((name, version, "Packagist", manifest))
    return packages


async def _query_osv(
    client: httpx.AsyncClient, packages: list[tuple[str, str, str, str]]
) -> list[list[str]]:
    """Returns, per package (in order), the list of matching OSV advisory IDs."""
    queries = [
        {"package": {"name": name, "ecosystem": ecosystem}, "version": version}
        for name, version, ecosystem, _manifest in packages
    ]
    response = await client.post(OSV_BATCH_URL, json={"queries": queries})
    response.raise_for_status()
    data = response.json()
    results = data.get("results", [])
    return [[v.get("id", "") for v in r.get("vulns", []) if v.get("id")] for r in results]
