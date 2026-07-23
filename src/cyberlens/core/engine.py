"""Scan engine: runs the selected scanner modules and assembles a ScanResult."""

from __future__ import annotations

import asyncio
import datetime
import ssl

import httpx

from cyberlens.core.cvss import severity_from_score
from cyberlens.core.http_client import build_client
from cyberlens.core.models import Finding, ScanResult
from cyberlens.scanners.account_creation import AccountCreationScanner
from cyberlens.scanners.base import BaseScanner, ScanContext
from cyberlens.scanners.clickjacking import ClickjackingScanner
from cyberlens.scanners.command_injection import CommandInjectionScanner
from cyberlens.scanners.crawler import CrawlerScanner
from cyberlens.scanners.csrf import CSRFScanner
from cyberlens.scanners.discovery import DiscoveryScanner
from cyberlens.scanners.dns_hardening import DNSHardeningScanner
from cyberlens.scanners.email_security import EmailSecurityScanner
from cyberlens.scanners.headers import HeadersScanner
from cyberlens.scanners.infra_exposure import InfraExposureScanner
from cyberlens.scanners.jwt_auth import JWTAuthScanner
from cyberlens.scanners.ldap_injection import LDAPInjectionScanner
from cyberlens.scanners.nosql_injection import NoSQLInjectionScanner
from cyberlens.scanners.param_fuzzing import ParamFuzzingScanner
from cyberlens.scanners.recon import ReconScanner
from cyberlens.scanners.secrets import SecretsScanner
from cyberlens.scanners.sqli import SQLiScanner
from cyberlens.scanners.sri import SRIScanner
from cyberlens.scanners.ssti import SSTIScanner
from cyberlens.scanners.storage import StorageScanner
from cyberlens.scanners.tls import TLSScanner
from cyberlens.scanners.waf import WAFScanner
from cyberlens.scanners.websocket import WebSocketScanner
from cyberlens.scanners.xss import XSSScanner
from cyberlens.scanners.xxe import XXEScanner

ALL_SCANNERS: dict[str, type[BaseScanner]] = {
    "recon": ReconScanner,
    "headers": HeadersScanner,
    "tls": TLSScanner,
    "discovery": DiscoveryScanner,
    "crawler": CrawlerScanner,
    "jwt": JWTAuthScanner,
    "secrets": SecretsScanner,
    "websocket": WebSocketScanner,
    "storage": StorageScanner,
    "clickjacking": ClickjackingScanner,
    "xss": XSSScanner,
    "sqli": SQLiScanner,
    "sri": SRIScanner,
    "csrf": CSRFScanner,
    "email_security": EmailSecurityScanner,
    "waf": WAFScanner,
    "infra_exposure": InfraExposureScanner,
    "ssti": SSTIScanner,
    "command_injection": CommandInjectionScanner,
    "nosql_injection": NoSQLInjectionScanner,
    "ldap_injection": LDAPInjectionScanner,
    "xxe": XXEScanner,
    "dns_hardening": DNSHardeningScanner,
    "param_fuzzing": ParamFuzzingScanner,
    "account_creation": AccountCreationScanner,
}

# Each stage runs its modules concurrently; stages run in order so that
# `discovery`/`crawler` have a chance to populate `ctx.discovered_endpoints`,
# `ctx.discovered_pages`, and `ctx.discovered_forms` before the scanners that
# target those (jwt/secrets/websocket/xss) run.
_STAGES: tuple[tuple[str, ...], ...] = (
    (
        "recon",
        "headers",
        "tls",
        "storage",
        "clickjacking",
        "email_security",
        "waf",
        "infra_exposure",
        "dns_hardening",
    ),
    ("discovery", "crawler"),
    (
        "jwt",
        "secrets",
        "websocket",
        "xss",
        "sqli",
        "sri",
        "csrf",
        "ssti",
        "command_injection",
        "nosql_injection",
        "ldap_injection",
        "xxe",
        "param_fuzzing",
        "account_creation",
    ),
)


async def run_scan(
    target: str,
    modules: list[str] | None = None,
    timeout: float = 10.0,
    active_forms: bool = False,
) -> ScanResult:
    """Run the selected scanner modules against `target` and return a ScanResult.

    `modules` defaults to all registered scanners. Unknown module names raise
    ValueError so CLI typos surface immediately instead of silently no-op'ing.
    `active_forms` opts into actively submitting discovered POST forms (used
    by `sqli`) — real HTTP POST requests are sent, which can trigger real
    side effects on the target, so it defaults to off.
    """
    selected = modules or list(ALL_SCANNERS.keys())
    unknown = set(selected) - set(ALL_SCANNERS.keys())
    if unknown:
        raise ValueError(f"Unknown scanner module(s): {', '.join(sorted(unknown))}")

    client = build_client(timeout=timeout)
    try:
        ctx = ScanContext(target=target, client=client, active_forms=active_forms)
        result = ScanResult(target=target, scan_date=datetime.date.today().isoformat())

        replacement_client = await _preflight(ctx, result, timeout)
        if replacement_client is not None:
            await client.aclose()
            client = replacement_client
            ctx.client = client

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
        result.discovered_endpoints = sorted(ctx.discovered_endpoints)
        result.discovered_pages = sorted(ctx.discovered_pages)
        result.discovered_forms = list(ctx.discovered_forms)
        return result
    finally:
        await client.aclose()


async def _run_one(name: str, ctx: ScanContext):
    scanner = ALL_SCANNERS[name]()
    return await scanner.run(ctx)


async def _preflight(
    ctx: ScanContext, result: ScanResult, timeout: float
) -> httpx.AsyncClient | None:
    """Probe reachability of `ctx.target` before running any scanner.

    Every scanner used to swallow connection/TLS failures on its own initial
    request, so a target with e.g. a mismatched TLS certificate produced an
    empty, all-clear-looking report instead of surfacing the problem. This
    makes the failure visible up front: TLS certificate verification errors
    become a real Finding (the mismatch/expiry/self-signed cert itself is a
    security issue), and — since httpx would otherwise fail identically on
    every subsequent request — an unverified client is returned so the rest
    of the scan can still gather real data instead of silently reporting
    nothing.
    """
    try:
        await ctx.client.get(ctx.target)
        return None
    except httpx.ConnectError as exc:
        verification_error = _find_ssl_verification_error(exc)
        if verification_error is None:
            result.errors.append(f"connectivity: could not connect to {ctx.target}: {exc}")
            return None

        score = 7.4
        result.findings.append(
            Finding(
                id="tls-certificate-verification-failed",
                title="TLS Certificate Verification Failed",
                severity=severity_from_score(score),
                cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
                cvss_score=score,
                cwe="CWE-297",
                description="The TLS certificate presented by the target does not verify: "
                f"{verification_error}.",
                evidence=f"GET {ctx.target}: {verification_error}",
                impact="A client cannot confirm it is actually talking to the intended server, "
                "making the connection vulnerable to interception (MITM) — and any HTTP-layer "
                "findings gathered afterward apply to a connection that couldn't be trusted in "
                "the first place.",
                remediation="Install a valid certificate that matches the hostname (and full "
                "chain) served, e.g. via Let's Encrypt/ACME automation.",
                affected_endpoint=ctx.target,
                scanner="tls",
            )
        )
        result.errors.append(
            f"connectivity: TLS verification failed for {ctx.target} ({verification_error}); "
            "continuing the scan over an unverified connection so other checks can still run."
        )
        return build_client(timeout=timeout, verify_tls=False)
    except httpx.HTTPError as exc:
        result.errors.append(f"connectivity: could not connect to {ctx.target}: {exc}")
        return None
    except Exception as exc:  # defensive: never let an unexpected transport error abort the scan
        result.errors.append(f"connectivity: unexpected error reaching {ctx.target}: {exc!r}")
        return None


def _find_ssl_verification_error(exc: BaseException) -> ssl.SSLCertVerificationError | None:
    """Walk an exception's cause chain for a wrapped SSLCertVerificationError.

    httpx/httpcore re-wrap the underlying ssl error through several nested
    ConnectError instances instead of raising it directly, and don't always
    use `__cause__` for that — the inner error is sometimes just `args[0]`.
    """
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if isinstance(current, ssl.SSLCertVerificationError):
            return current
        if current.__cause__ is not None:
            current = current.__cause__
        elif current.args and isinstance(current.args[0], BaseException):
            current = current.args[0]
        else:
            current = None
    return None
