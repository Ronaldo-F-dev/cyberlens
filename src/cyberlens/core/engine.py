"""Scan engine: runs the selected scanner modules and assembles a ScanResult."""

from __future__ import annotations

import asyncio
import datetime
import ssl
from pathlib import Path
from typing import Callable

import httpx

from cyberlens.core.attack_paths import correlate_findings
from cyberlens.core.auth import attempt_login
from cyberlens.core.cvss import severity_from_score
from cyberlens.core.exploitation import exploit_findings
from cyberlens.core.http_client import build_client
from cyberlens.core.models import Finding, PassedControl, ScanResult
from cyberlens.core.poc_export import generate_poc
from cyberlens.core.session_import import load_session
from cyberlens.core.verification import verify_findings
from cyberlens.scanners.account_creation import AccountCreationScanner
from cyberlens.scanners.api_version_bola import ApiVersionBolaScanner
from cyberlens.scanners.base import BaseScanner, ScanContext
from cyberlens.scanners.bfla import BFLAScanner
from cyberlens.scanners.cache_poisoning import CachePoisoningScanner
from cyberlens.scanners.clickjacking import ClickjackingScanner
from cyberlens.scanners.command_injection import CommandInjectionScanner
from cyberlens.scanners.crawler import CrawlerScanner
from cyberlens.scanners.crlf_injection import CRLFInjectionScanner
from cyberlens.scanners.csp_policy import CSPPolicyScanner
from cyberlens.scanners.csrf import CSRFScanner
from cyberlens.scanners.deserialization import DeserializationScanner
from cyberlens.scanners.discovery import DiscoveryScanner
from cyberlens.scanners.dom_xss import DomXSSScanner
from cyberlens.scanners.dns_hardening import DNSHardeningScanner
from cyberlens.scanners.email_security import EmailSecurityScanner
from cyberlens.scanners.file_upload import FileUploadScanner
from cyberlens.scanners.graphql_authz import GraphQLAuthzScanner
from cyberlens.scanners.graphql_batching import GraphQLBatchingScanner
from cyberlens.scanners.headers import HeadersScanner
from cyberlens.scanners.host_header_injection import HostHeaderInjectionScanner
from cyberlens.scanners.idor import IdorScanner
from cyberlens.scanners.infra_exposure import InfraExposureScanner
from cyberlens.scanners.jwt_auth import JWTAuthScanner
from cyberlens.scanners.ldap_injection import LDAPInjectionScanner
from cyberlens.scanners.lfi import LFIScanner
from cyberlens.scanners.mass_assignment import MassAssignmentScanner
from cyberlens.scanners.nosql_injection import NoSQLInjectionScanner
from cyberlens.scanners.open_redirect import OpenRedirectScanner
from cyberlens.scanners.origin_ip_discovery import OriginIPDiscoveryScanner
from cyberlens.scanners.param_fuzzing import ParamFuzzingScanner
from cyberlens.scanners.phone_pii_exposure import PhonePIIExposureScanner
from cyberlens.scanners.recon import ReconScanner
from cyberlens.scanners.secrets import SecretsScanner
from cyberlens.scanners.sqli import SQLiScanner
from cyberlens.scanners.sqli_auth_bypass import SQLiAuthBypassScanner
from cyberlens.scanners.sri import SRIScanner
from cyberlens.scanners.ssrf import SSRFScanner
from cyberlens.scanners.ssti import SSTIScanner
from cyberlens.scanners.storage import StorageScanner
from cyberlens.scanners.subdomain_takeover import SubdomainTakeoverScanner
from cyberlens.scanners.tls import TLSScanner
from cyberlens.scanners.vhost_discovery import VhostDiscoveryScanner
from cyberlens.scanners.waf import WAFScanner
from cyberlens.scanners.websocket import WebSocketScanner
from cyberlens.scanners.xss import XSSScanner
from cyberlens.scanners.xxe import XXEScanner

ALL_SCANNERS: dict[str, type[BaseScanner]] = {
    "recon": ReconScanner,
    "headers": HeadersScanner,
    "csp_policy": CSPPolicyScanner,
    "tls": TLSScanner,
    "discovery": DiscoveryScanner,
    "crawler": CrawlerScanner,
    "jwt": JWTAuthScanner,
    "secrets": SecretsScanner,
    "phone_pii_exposure": PhonePIIExposureScanner,
    "websocket": WebSocketScanner,
    "storage": StorageScanner,
    "clickjacking": ClickjackingScanner,
    "xss": XSSScanner,
    "dom_xss": DomXSSScanner,
    "sqli": SQLiScanner,
    "sqli_auth_bypass": SQLiAuthBypassScanner,
    "sri": SRIScanner,
    "csrf": CSRFScanner,
    "deserialization": DeserializationScanner,
    "email_security": EmailSecurityScanner,
    "waf": WAFScanner,
    "vhost_discovery": VhostDiscoveryScanner,
    "infra_exposure": InfraExposureScanner,
    "ssti": SSTIScanner,
    "command_injection": CommandInjectionScanner,
    "nosql_injection": NoSQLInjectionScanner,
    "ldap_injection": LDAPInjectionScanner,
    "xxe": XXEScanner,
    "dns_hardening": DNSHardeningScanner,
    "param_fuzzing": ParamFuzzingScanner,
    "account_creation": AccountCreationScanner,
    "mass_assignment": MassAssignmentScanner,
    "file_upload": FileUploadScanner,
    "idor": IdorScanner,
    "api_version_bola": ApiVersionBolaScanner,
    "bfla": BFLAScanner,
    "graphql_authz": GraphQLAuthzScanner,
    "graphql_batching": GraphQLBatchingScanner,
    "ssrf": SSRFScanner,
    "lfi": LFIScanner,
    "open_redirect": OpenRedirectScanner,
    "origin_ip_discovery": OriginIPDiscoveryScanner,
    "host_header_injection": HostHeaderInjectionScanner,
    "crlf_injection": CRLFInjectionScanner,
    "subdomain_takeover": SubdomainTakeoverScanner,
    "cache_poisoning": CachePoisoningScanner,
}

# Each stage runs its modules concurrently; stages run in order so that
# `discovery`/`crawler` have a chance to populate `ctx.discovered_endpoints`,
# `ctx.discovered_pages`, and `ctx.discovered_forms` before the scanners that
# target those (jwt/secrets/websocket/xss) run.
_STAGES: tuple[tuple[str, ...], ...] = (
    (
        "recon",
        "headers",
        "csp_policy",
        "tls",
        "storage",
        "clickjacking",
        "email_security",
        "waf",
        "vhost_discovery",
        "infra_exposure",
        "dns_hardening",
        "host_header_injection",
        "cache_poisoning",
        "subdomain_takeover",
    ),
    ("discovery", "crawler", "origin_ip_discovery"),
    (
        "jwt",
        "secrets",
        "phone_pii_exposure",
        "websocket",
        "xss",
        "dom_xss",
        "sqli",
        "sqli_auth_bypass",
        "sri",
        "csrf",
        "deserialization",
        "ssti",
        "command_injection",
        "nosql_injection",
        "ldap_injection",
        "xxe",
        "param_fuzzing",
        "account_creation",
        "mass_assignment",
        "file_upload",
        "idor",
        "bfla",
        "api_version_bola",
        "graphql_authz",
        "graphql_batching",
        "ssrf",
        "lfi",
        "open_redirect",
        "crlf_injection",
    ),
)


ProgressCallback = Callable[[str, str], None]


async def run_scan(
    target: str,
    modules: list[str] | None = None,
    timeout: float = 10.0,
    active_forms: bool = False,
    auth_username: str | None = None,
    auth_password: str | None = None,
    session_file: Path | None = None,
    on_progress: ProgressCallback | None = None,
    max_concurrency: int | None = None,
    delay: float = 0.0,
    verify: bool = True,
    offensive: bool = False,
) -> ScanResult:
    """Run the selected scanner modules against `target` and return a ScanResult.

    `modules` defaults to all registered scanners. Unknown module names raise
    ValueError so CLI typos surface immediately instead of silently no-op'ing.
    `active_forms` opts into actively submitting discovered POST forms (used
    by `sqli`) — real HTTP POST requests are sent, which can trigger real
    side effects on the target, so it defaults to off.

    `auth_username`/`auth_password` opt into logging in once (see
    `core/auth.py`) right after the discovery/crawler stage, using a
    real account the caller controls — every scanner in later stages then
    sees the target as that logged-in user instead of an anonymous visitor.
    Requires `crawler` to be among `modules` (or all modules, the default),
    since the login form itself is only found via `ctx.discovered_forms`.

    `session_file`, as an alternative to `auth_username`/`auth_password`, imports an
    already-authenticated session from a Playwright `storage_state` JSON file (see
    `core/session_import.py`) — for logins a scripted form-fill can't get through
    (SSO, MFA, a CAPTCHA). Applied before the first scan stage even starts (unlike the
    username/password path, no re-crawl is needed: every stage, including discovery/
    crawler itself, already sees the authenticated view). A failure to load it (bad
    path, malformed file, nothing usable for this target) is recorded in
    `result.errors`, same as a failed username/password login — the scan continues as
    an anonymous visitor rather than aborting.

    `on_progress`, if given, is called as `on_progress(event, name)` — event
    is "start"/"done"/"error", name is a scanner's registered name (or
    "preflight"/"auth" for those two non-scanner steps) — so a caller (the
    CLI) can render live progress instead of a single opaque spinner for the
    whole scan. Called synchronously from within the scan's own event loop;
    must not block (a Rich Progress/Live update is fine, network I/O is not).

    `max_concurrency`/`delay` throttle every httpx-based scanner's requests
    through the shared client (see `core/http_client.py::build_client`) —
    both default to unlimited/off, so a scan behaves exactly as before
    unless the caller opts in.

    `verify`, when true (the default), runs a final re-probe pass (see
    `core/verification.py`) over every finding whose scanner implements
    `BaseScanner.verify()` — a handful of extra, already-sent-before requests, not a new
    attack surface. Set false to skip it (e.g. for speed on a very large scan).

    `offensive`, when true (default false), runs the bounded offensive exploitation pass
    (see `core/exploitation.py`) over every already-CONFIRMED finding a handler covers —
    e.g. extracting the database's own version banner through a confirmed UNION-based SQL
    injection. Off by default: this sends extra requests beyond a vanilla scan, even
    though every handler is deliberately scoped to never touch real application/customer
    data.
    """
    selected = modules or list(ALL_SCANNERS.keys())
    unknown = set(selected) - set(ALL_SCANNERS.keys())
    if unknown:
        raise ValueError(f"Unknown scanner module(s): {', '.join(sorted(unknown))}")

    client = build_client(timeout=timeout, max_concurrency=max_concurrency, delay=delay)
    try:
        ctx = ScanContext(target=target, client=client, active_forms=active_forms)
        result = ScanResult(target=target, scan_date=datetime.date.today().isoformat())

        _notify(on_progress, "start", "preflight")
        replacement_client = await _preflight(ctx, result, timeout, max_concurrency, delay)
        _notify(on_progress, "done", "preflight")
        if replacement_client is not None:
            await client.aclose()
            client = replacement_client
            ctx.client = client

        if session_file is not None:
            _notify(on_progress, "start", "session_import")
            success, detail = load_session(ctx, session_file, target)
            if success:
                ctx.tech_fingerprint["authenticated"] = "true"
                result.passed_controls.append(
                    PassedControl(label="Authenticated session established", detail=detail, scanner="auth")
                )
            else:
                result.errors.append(f"session_import: {detail}")
            _notify(on_progress, "done", "session_import")

        for stage in _STAGES:
            stage_modules = [name for name in stage if name in selected]
            if not stage_modules:
                continue
            outputs = await asyncio.gather(
                *[_run_one(name, ctx, on_progress) for name in stage_modules],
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

            if "crawler" in stage_modules and auth_username and auth_password and not ctx.authenticated:
                _notify(on_progress, "start", "auth")
                await _authenticate(ctx, result, auth_username, auth_password)
                _notify(on_progress, "done", "auth")

        result.ip = ctx.tech_fingerprint.get("ip")
        result.tech_fingerprint = dict(ctx.tech_fingerprint)
        result.discovered_endpoints = sorted(ctx.discovered_endpoints)
        result.discovered_pages = sorted(ctx.discovered_pages)
        result.discovered_forms = list(ctx.discovered_forms)

        if verify and result.findings:
            _notify(on_progress, "start", "verify")
            await verify_findings(result.findings, ctx, ALL_SCANNERS)
            _notify(on_progress, "done", "verify")

        if offensive and result.findings:
            _notify(on_progress, "start", "exploit")
            await exploit_findings(result.findings, ctx)
            _notify(on_progress, "done", "exploit")

        result.attack_paths = correlate_findings(result.findings)

        for finding in result.findings:
            finding.poc_script = generate_poc(finding)

        return result
    finally:
        await client.aclose()


def _notify(on_progress: ProgressCallback | None, event: str, name: str) -> None:
    if on_progress is not None:
        try:
            on_progress(event, name)
        except Exception:
            pass  # a broken progress renderer must never abort the scan itself


async def _run_one(name: str, ctx: ScanContext, on_progress: ProgressCallback | None = None):
    _notify(on_progress, "start", name)
    scanner = ALL_SCANNERS[name]()
    try:
        result = await scanner.run(ctx)
    except Exception:
        _notify(on_progress, "error", name)
        raise
    _notify(on_progress, "done", name)
    return result


async def _authenticate(ctx: ScanContext, result: ScanResult, username: str, password: str) -> None:
    """Log in once (see core/auth.py) and, on success, re-crawl so
    `ctx.discovered_pages`/`discovered_forms` reflect what an authenticated
    user sees — e.g. a page that shows a login gate to anonymous visitors
    and its real content (often its own form) to a logged-in one.
    """
    pages_before = set(ctx.discovered_pages)
    forms_before_by_page: dict[str, list] = {}
    for form in ctx.discovered_forms:
        forms_before_by_page.setdefault(form.page_url, []).append(form)

    success, detail = await attempt_login(ctx, username, password)
    if not success:
        result.errors.append(f"auth: {detail}")
        return

    # Re-crawl from a clean slate, then merge per-page — this has been
    # through two overcorrections already:
    #   1. Blindly appending left stale unauthenticated-pass forms in place
    #      (e.g. a login gate's fields wrongly attributed to a page that
    #      shows different content once logged in).
    #   2. Blindly replacing everything for any page the authenticated pass
    #      revisited — even when it found *nothing* there — silently
    #      dropped real forms. A page can be "revisited but empty" for
    #      reasons that say nothing about whether the form still exists for
    #      an anonymous visitor: no longer linked from the authenticated
    #      nav so the crawler reaches it by a different path than before,
    #      redirected away because an already-registered/logged-in user
    #      doesn't see a signup form, etc. /register is the canonical case:
    #      once logged in, visiting it again shows nothing worth reporting,
    #      but the registration form is still real and directly reachable
    #      by any anonymous attacker.
    # The correct rule is per-page and content-based, not revisit-based: for
    # any page URL where the authenticated pass actually found a form,
    # trust that version (it's the more complete/current one, e.g. bug 1's
    # login-gate case). For a page URL where the authenticated pass found
    # no form at all — whether it was revisited or not — keep whatever the
    # unauthenticated pass found there, since that's still real.
    # discovered_endpoints is deliberately left alone throughout:
    # discovery.py (sensitive paths, robots.txt) also contributes to it in
    # the same stage as crawler.
    ctx.discovered_pages.clear()
    ctx.discovered_forms.clear()
    result.findings = [f for f in result.findings if f.id != "crawler-site-map"]

    try:
        crawl_output = await CrawlerScanner().run(ctx)
        for finding in crawl_output.findings:
            finding.scanner = "crawler"
        result.findings.extend(crawl_output.findings)
    except Exception as exc:
        result.errors.append(f"auth: re-crawl after login raised {exc!r}")

    forms_after_by_page: dict[str, list] = {}
    for form in ctx.discovered_forms:
        forms_after_by_page.setdefault(form.page_url, []).append(form)

    merged_forms = []
    carried_over_forms = 0
    for page_url in dict.fromkeys([*forms_before_by_page, *forms_after_by_page]):
        after = forms_after_by_page.get(page_url)
        if after:
            merged_forms.extend(after)
        else:
            before = forms_before_by_page.get(page_url, [])
            merged_forms.extend(before)
            carried_over_forms += len(before)

    ctx.discovered_forms = merged_forms
    ctx.discovered_pages |= pages_before

    ctx.tech_fingerprint["authenticated"] = "true"
    result.passed_controls.append(
        PassedControl(
            label="Authenticated session established",
            detail=f"{detail}. Re-crawled authenticated: {len(ctx.discovered_pages)} page(s), "
            f"{len(ctx.discovered_forms)} form(s) found in total ({carried_over_forms} "
            "of them only reachable before logging in).",
            scanner="auth",
        )
    )


async def _preflight(
    ctx: ScanContext,
    result: ScanResult,
    timeout: float,
    max_concurrency: int | None = None,
    delay: float = 0.0,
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
        return build_client(
            timeout=timeout, verify_tls=False, max_concurrency=max_concurrency, delay=delay
        )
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
