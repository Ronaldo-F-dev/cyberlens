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
    """

    target: str
    client: httpx.AsyncClient
    discovered_endpoints: set[str] = field(default_factory=set)
    tech_fingerprint: dict[str, str] = field(default_factory=dict)
    discovered_pages: set[str] = field(default_factory=set)
    discovered_forms: list[DiscoveredForm] = field(default_factory=list)
    active_forms: bool = False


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
