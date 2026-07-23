"""Regression tests for the engine's connectivity preflight.

A real scan against a site with a mismatched TLS certificate used to come
back with zero findings and zero explanation: every scanner's initial
`ctx.client.get()` failed with `httpx.ConnectError` and was silently
swallowed. These tests pin the fix: a TLS verification failure must surface
as both a Finding and an explicit error, and the scan must still gather
data afterward instead of going dark.

These use `unittest.mock.patch` on `httpx.AsyncClient.get` rather than respx:
respx re-raises side_effect exceptions via `raise ... from <SideEffectError>`,
which clobbers any `__cause__` we attach beforehand — losing exactly the
cause chain `_find_ssl_verification_error` needs to walk. Patching `.get`
directly keeps our crafted exception's cause chain intact, matching what
real httpx/httpcore actually produce (verified against a live mismatched-cert
host during development).
"""

import ssl
from unittest.mock import AsyncMock, patch

import httpx
import respx

from cyberlens.core.engine import _find_ssl_verification_error, run_scan


def _tls_verification_error(message: str) -> httpx.ConnectError:
    cause = ssl.SSLCertVerificationError(1, message)
    inner = httpx.ConnectError(message)
    inner.args = (cause,)
    outer = httpx.ConnectError(message)
    outer.__cause__ = inner
    return outer


def test_find_ssl_verification_error_walks_the_real_httpx_cause_chain():
    exc = _tls_verification_error("certificate verify failed: Hostname mismatch")
    found = _find_ssl_verification_error(exc)
    assert found is not None
    assert "Hostname mismatch" in str(found)


async def test_tls_verification_failure_becomes_a_finding_not_silence():
    exc = _tls_verification_error(
        "certificate verify failed: Hostname mismatch, certificate is not valid for 'target.test'."
    )

    with patch("httpx.AsyncClient.get", new=AsyncMock(side_effect=exc)):
        result = await run_scan("https://target.test/", modules=["headers"], timeout=5)

    assert any(f.id == "tls-certificate-verification-failed" for f in result.findings)
    assert any("TLS verification failed" in e for e in result.errors)


async def test_scan_continues_after_tls_verification_failure():
    exc = _tls_verification_error("certificate verify failed: self-signed certificate")
    call_count = {"n": 0}

    async def fake_get(self, url, *args, **kwargs):
        call_count["n"] += 1
        if call_count["n"] == 1:
            raise exc
        return httpx.Response(200, headers={}, request=httpx.Request("GET", str(url)))

    with patch("httpx.AsyncClient.get", new=fake_get):
        result = await run_scan("https://target.test/", modules=["headers"], timeout=5)

    # Call #1 (preflight) fails; headers.py's own requests (call #2+, over
    # the rebuilt unverified client) still succeed and produce real findings
    # instead of the scan going dark after the first failure.
    assert any(f.id == "headers-missing-content-security-policy" for f in result.findings)


@respx.mock
async def test_generic_connection_error_recorded_without_crashing():
    respx.get("https://target.test/").mock(side_effect=httpx.ConnectError("Connection refused"))

    result = await run_scan("https://target.test/", modules=["headers"], timeout=5)

    assert result.target == "https://target.test/"
    assert any("could not connect" in e for e in result.errors)
    assert not any(f.id == "tls-certificate-verification-failed" for f in result.findings)
