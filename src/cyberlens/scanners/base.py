"""Base scanner interface shared by all CyberLens scanner modules."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field

import httpx

from cyberlens.core.models import DiscoveredForm, Finding, PassedControl


@dataclass
class ScanContext:
    """Mutable state shared across scanners during a single scan run.

    `discovered_endpoints` lets later scanners (jwt_auth, secrets, websocket)
    build on paths that the discovery scanner already found, instead of every
    scanner probing the target independently. `discovered_pages`/
    `discovered_forms` are populated by the `crawler` scanner and consumed by
    `xss`/`sqli`. `active_forms` gates whether POST forms may actually be
    submitted (only `sqli` does this today — see its module docstring for
    why `xss`/`csrf` don't submit POST forms even when this is enabled).

    `authenticated`/`auth_cookies`/`auth_local_storage` are set by
    `core/auth.py` after a successful login (only when
    `--auth-username`/credentials were provided). `auth_cookies` holds the
    session in Playwright's cookie format; `auth_local_storage` holds a
    snapshot of every localStorage entry present right after login — many
    SPAs authenticate via a bearer token kept in localStorage rather than a
    cookie at all, and a plain `context.add_cookies(...)` does nothing for
    that (localStorage is per-browser-context and starts empty in a
    freshly-created one). Any scanner that opens its own browser context
    (crawler, storage, clickjacking, xss, account_creation) should call
    `core.browsers.apply_session(context, ctx)` right after creating it, to
    inherit the logged-in session (both cookies and localStorage) instead of
    starting each context logged out. httpx-based scanners need no such
    wiring — the same cookies/bearer header are set directly on the shared
    `client`, so every request through it is already authenticated.

    `observed_get_requests` is populated by `crawler`'s browser-based fetch,
    which listens for XHR/fetch GET requests made by each rendered page —
    the real backend API calls a JS-driven SPA makes, as opposed to the
    page URLs themselves (often meaningless to test directly for a SPA,
    since the server returns the same static shell for any client-side
    route). Consumed by `idor` to find ID-bearing API endpoints to test.
    """

    target: str
    client: httpx.AsyncClient
    discovered_endpoints: set[str] = field(default_factory=set)
    tech_fingerprint: dict[str, str] = field(default_factory=dict)
    discovered_pages: set[str] = field(default_factory=set)
    discovered_forms: list[DiscoveredForm] = field(default_factory=list)
    active_forms: bool = False
    authenticated: bool = False
    auth_cookies: list[dict] = field(default_factory=list)
    auth_local_storage: dict[str, str] = field(default_factory=dict)
    observed_get_requests: list[str] = field(default_factory=list)


@dataclass
class ScannerOutput:
    findings: list[Finding] = field(default_factory=list)
    passed_controls: list[PassedControl] = field(default_factory=list)


class BaseScanner(ABC):
    """A single security check module.

    Subclasses implement `run` and must not raise on expected network
    failures (timeouts, connection errors) — those are caught by the engine
    and recorded as non-fatal errors so one unreachable check doesn't abort
    the whole scan.
    """

    name: str = "base"

    @abstractmethod
    async def run(self, ctx: ScanContext) -> ScannerOutput: ...

    async def verify(self, ctx: ScanContext, finding: Finding) -> None:
        """Re-probe a finding this scanner itself produced, to confirm it still reproduces
        on a fresh, independent request before the report is written — the automated
        counterpart to a human pentester double-checking their own tool's output before
        writing it up.

        Mutates `finding.verification_status`/`verification_note` in place; must not raise
        (an unreachable target during verification should set 'error', never abort the scan
        — see core/verification.py, which already catches anything this overlooks).

        The default implementation does nothing (leaves both None): most findings are a
        deterministic signature match that doesn't benefit from a second opinion. Override
        only for findings whose own detection logic is explicitly heuristic (see e.g.
        sqli.py's boolean-blind check), where reproducing on an independent probe is itself
        evidence against a false positive from a naturally dynamic page.
        """
        return None
