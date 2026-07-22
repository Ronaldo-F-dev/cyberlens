"""Shared HTTP client configuration used by every scanner.

Centralizing this ensures every scanner applies the same timeout, redirect,
and TLS-verification behavior, and gives the engine a single client to
instantiate and close per scan.
"""

from __future__ import annotations

import httpx

DEFAULT_TIMEOUT = 10.0
DEFAULT_USER_AGENT = "CyberLens/0.1 (+https://github.com/cyberlens)"


def build_client(timeout: float = DEFAULT_TIMEOUT, verify_tls: bool = True) -> httpx.AsyncClient:
    """Build the shared async HTTP client used across a scan.

    Redirects are not followed automatically: scanners that care about
    redirect behavior (e.g. discovery) inspect it explicitly, and scanners
    that don't shouldn't silently leave the intended target.
    """
    return httpx.AsyncClient(
        timeout=httpx.Timeout(timeout),
        follow_redirects=False,
        verify=verify_tls,
        headers={"User-Agent": DEFAULT_USER_AGENT},
    )
