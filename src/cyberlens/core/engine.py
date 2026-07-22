"""Scan engine: runs the selected scanner modules and assembles a ScanResult."""

from __future__ import annotations

import asyncio
import datetime

from cyberlens.core.http_client import build_client
from cyberlens.core.models import ScanResult
from cyberlens.scanners.base import BaseScanner, ScanContext
from cyberlens.scanners.discovery import DiscoveryScanner
from cyberlens.scanners.headers import HeadersScanner
from cyberlens.scanners.jwt_auth import JWTAuthScanner
from cyberlens.scanners.recon import ReconScanner
from cyberlens.scanners.secrets import SecretsScanner
from cyberlens.scanners.storage import StorageScanner
from cyberlens.scanners.tls import TLSScanner
from cyberlens.scanners.websocket import WebSocketScanner

ALL_SCANNERS: dict[str, type[BaseScanner]] = {
    "recon": ReconScanner,
    "headers": HeadersScanner,
    "tls": TLSScanner,
    "discovery": DiscoveryScanner,
    "jwt": JWTAuthScanner,
    "secrets": SecretsScanner,
    "websocket": WebSocketScanner,
    "storage": StorageScanner,
}

# Each stage runs its modules concurrently; stages run in order so that
# `discovery` has a chance to populate `ctx.discovered_endpoints` before
# jwt/secrets/websocket (which target discovered paths) run.
_STAGES: tuple[tuple[str, ...], ...] = (
    ("recon", "headers", "tls", "storage"),
    ("discovery",),
    ("jwt", "secrets", "websocket"),
)


async def run_scan(
    target: str,
    modules: list[str] | None = None,
    timeout: float = 10.0,
) -> ScanResult:
    """Run the selected scanner modules against `target` and return a ScanResult.

    `modules` defaults to all registered scanners. Unknown module names raise
    ValueError so CLI typos surface immediately instead of silently no-op'ing.
    """
    selected = modules or list(ALL_SCANNERS.keys())
    unknown = set(selected) - set(ALL_SCANNERS.keys())
    if unknown:
        raise ValueError(f"Unknown scanner module(s): {', '.join(sorted(unknown))}")

    async with build_client(timeout=timeout) as client:
        ctx = ScanContext(target=target, client=client)
        result = ScanResult(target=target, scan_date=datetime.date.today().isoformat())

        for stage in _STAGES:
            stage_modules = [name for name in stage if name in selected]
            if not stage_modules:
                continue
            outputs = await asyncio.gather(
                *[_run_one(name, ctx) for name in stage_modules],
                return_exceptions=True,
            )
            for name, output in zip(stage_modules, outputs):
                if isinstance(output, Exception):
                    result.errors.append(f"{name}: {output!r}")
                    continue
                for finding in output.findings:
                    finding.scanner = name
                for control in output.passed_controls:
                    control.scanner = name
                result.findings.extend(output.findings)
                result.passed_controls.extend(output.passed_controls)

        result.ip = ctx.tech_fingerprint.get("ip")
        result.tech_fingerprint = dict(ctx.tech_fingerprint)
        return result


async def _run_one(name: str, ctx: ScanContext):
    scanner = ALL_SCANNERS[name]()
    return await scanner.run(ctx)
