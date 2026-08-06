"""Shared HTTP client configuration used by every scanner.

Centralizing this ensures every scanner applies the same timeout, redirect,
and TLS-verification behavior, and gives the engine a single client to
instantiate and close per scan.
"""

from __future__ import annotations

import asyncio

import httpx

DEFAULT_TIMEOUT = 10.0
DEFAULT_USER_AGENT = "CyberLens/0.1 (+https://github.com/cyberlens)"


class _ThrottledTransport(httpx.AsyncBaseTransport):
    """Wraps another transport with an optional concurrency cap and a fixed
    delay before each request, so `--max-concurrency`/`--delay` apply
    uniformly to every httpx-based scanner sharing this client, without each
    scanner needing to know about rate limiting itself. Only wraps
    `httpx.AsyncHTTPTransport`, so any test suite mocking at that class
    (e.g. respx) still intercepts requests exactly as if unwrapped.
    """

    def __init__(
        self,
        wrapped: httpx.AsyncBaseTransport,
        semaphore: asyncio.Semaphore | None,
        delay: float,
    ) -> None:
        self._wrapped = wrapped
        self._semaphore = semaphore
        self._delay = delay

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if self._semaphore is None:
            return await self._send(request)
        async with self._semaphore:
            return await self._send(request)

    async def _send(self, request: httpx.Request) -> httpx.Response:
        if self._delay:
            await asyncio.sleep(self._delay)
        return await self._wrapped.handle_async_request(request)

    async def aclose(self) -> None:
        await self._wrapped.aclose()


def build_client(
    timeout: float = DEFAULT_TIMEOUT,
    verify_tls: bool = True,
    max_concurrency: int | None = None,
    delay: float = 0.0,
) -> httpx.AsyncClient:
    """Build the shared async HTTP client used across a scan.

    Redirects are not followed automatically: scanners that care about
    redirect behavior (e.g. discovery) inspect it explicitly, and scanners
    that don't shouldn't silently leave the intended target.

    `max_concurrency` caps how many requests through this client may be in
    flight at once; `delay` (seconds) adds a fixed pause before each one.
    Both default to off, leaving scan behavior unchanged unless the CLI's
    `--max-concurrency`/`--delay` flags are set — useful for staying under a
    target's own rate limiting instead of tripping the WAF/IPS the scan's
    own `waf` module might otherwise report as merely informational. Applies
    to httpx-based scanners only; scanners that drive their own Playwright
    browser (storage, clickjacking, xss, crawler, account_creation) are
    unaffected — their request volume is already bounded by the crawler's
    fixed page/depth limits.
    """
    transport: httpx.AsyncBaseTransport | None = None
    if max_concurrency is not None or delay:
        semaphore = asyncio.Semaphore(max_concurrency) if max_concurrency is not None else None
        transport = _ThrottledTransport(httpx.AsyncHTTPTransport(verify=verify_tls), semaphore, delay)

    return httpx.AsyncClient(
        timeout=httpx.Timeout(timeout),
        follow_redirects=False,
        verify=verify_tls,
        headers={"User-Agent": DEFAULT_USER_AGENT},
        transport=transport,
    )
