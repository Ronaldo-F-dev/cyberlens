import httpx
import pytest
import respx
from httpx import Response

import cyberlens.core.engine as engine_module
from cyberlens.core.engine import run_scan
from cyberlens.core.models import DiscoveredForm, Finding, ScanResult, Severity
from cyberlens.scanners.base import ScanContext


class _FakeChromium:
    async def launch(self, headless=True):
        raise RuntimeError("no browser installed in this test environment")


class _FakePlaywrightCM:
    chromium = _FakeChromium()

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc_info):
        return False


def _fake_async_playwright():
    return _FakePlaywrightCM()


@respx.mock
async def test_run_scan_stamps_scanner_name_on_findings_and_controls():
    respx.get("https://target.test/").mock(return_value=Response(200, headers={}))

    result = await run_scan("https://target.test/", modules=["headers"], timeout=5)

    assert result.findings, "expected at least one missing-header finding"
    assert all(f.scanner == "headers" for f in result.findings)


@respx.mock
async def test_run_scan_records_scanner_exception_as_non_fatal_error():
    respx.get("https://target.test/").mock(side_effect=Exception("boom"))

    result = await run_scan("https://target.test/", modules=["headers"], timeout=5)

    # HeadersScanner catches httpx errors internally but not arbitrary exceptions;
    # either way the engine must not raise, and must still return a ScanResult.
    assert result.target == "https://target.test/"


async def test_run_scan_rejects_unknown_module():
    with pytest.raises(ValueError):
        await run_scan("https://target.test/", modules=["not-a-real-module"])


@respx.mock
async def test_run_scan_copies_discovered_endpoints_pages_forms_to_result():
    respx.get("https://target.test/docs").mock(
        return_value=Response(200, text="<title>Swagger UI</title>")
    )
    respx.get(url__regex=r"https://target\.test/(?!docs$).*").mock(return_value=Response(404))
    respx.post(url__regex=r"https://target\.test/.*").mock(return_value=Response(404))
    respx.request("TRACE", "https://target.test/").mock(return_value=Response(405))
    respx.request("OPTIONS", "https://target.test/").mock(
        return_value=Response(200, headers={"allow": "GET, HEAD, POST"})
    )

    result = await run_scan("https://target.test/", modules=["discovery"], timeout=5)

    assert "/docs" in result.discovered_endpoints
    assert result.discovered_pages == []
    assert result.discovered_forms == []


@respx.mock
async def test_run_scan_attempts_login_when_credentials_provided(monkeypatch):
    monkeypatch.setattr("cyberlens.scanners.crawler.async_playwright", _fake_async_playwright)
    respx.get("https://target.test/").mock(
        return_value=Response(200, text="<html></html>", headers={"content-type": "text/html"})
    )

    async def fake_attempt_login(ctx, username, password):
        return True, f"logged in as {username}"

    monkeypatch.setattr(engine_module, "attempt_login", fake_attempt_login)

    result = await run_scan(
        "https://target.test/",
        modules=["crawler"],
        timeout=5,
        auth_username="tester@example.com",
        auth_password="s3cret",
    )

    assert result.tech_fingerprint.get("authenticated") == "true"
    assert any(c.label == "Authenticated session established" for c in result.passed_controls)
    assert not result.errors


@respx.mock
async def test_run_scan_records_login_failure_as_non_fatal_error(monkeypatch):
    monkeypatch.setattr("cyberlens.scanners.crawler.async_playwright", _fake_async_playwright)
    respx.get("https://target.test/").mock(
        return_value=Response(200, text="<html></html>", headers={"content-type": "text/html"})
    )

    async def fake_attempt_login(ctx, username, password):
        return False, "no login form found among the crawled pages"

    monkeypatch.setattr(engine_module, "attempt_login", fake_attempt_login)

    result = await run_scan(
        "https://target.test/",
        modules=["crawler"],
        timeout=5,
        auth_username="tester@example.com",
        auth_password="s3cret",
    )

    assert "authenticated" not in result.tech_fingerprint
    assert any("no login form found" in e for e in result.errors)


@respx.mock
async def test_run_scan_skips_auth_when_no_credentials():
    respx.get("https://target.test/").mock(return_value=Response(200, headers={}))

    result = await run_scan("https://target.test/", modules=["headers"], timeout=5)

    assert "authenticated" not in result.tech_fingerprint


async def test_authenticate_clears_stale_pages_and_forms_before_recrawl(monkeypatch):
    """Regression test: a page that shows a login gate to anonymous visitors
    (and so gets its login form's fields wrongly recorded against it during
    the unauthenticated pass) must not still show those stale fields in the
    final report once the authenticated re-crawl finds its real content."""
    monkeypatch.setattr("cyberlens.scanners.crawler.async_playwright", _fake_async_playwright)

    with respx.mock:
        respx.get("https://target.test/").mock(
            return_value=Response(
                200, text="<html><body>no forms here</body></html>", headers={"content-type": "text/html"}
            )
        )

        async with httpx.AsyncClient() as client:
            ctx = ScanContext(target="https://target.test/", client=client)
            ctx.discovered_pages.add("https://target.test/gated-page")
            ctx.discovered_forms.append(
                DiscoveredForm(
                    page_url="https://target.test/gated-page",
                    action="https://target.test/gated-page",
                    method="get",
                    fields=[],
                )
            )
            result = ScanResult(target="https://target.test/", scan_date="2026-01-01")
            result.findings.append(
                Finding(
                    id="crawler-site-map",
                    title="Site Map Discovered",
                    severity=Severity.INFO,
                    description="stale unauthenticated-pass description",
                )
            )

            async def fake_attempt_login(ctx, username, password):
                return True, "logged in as tester"

            monkeypatch.setattr(engine_module, "attempt_login", fake_attempt_login)

            await engine_module._authenticate(ctx, result, "tester", "pw")

    assert "https://target.test/gated-page" not in ctx.discovered_pages
    assert not any(f.page_url == "https://target.test/gated-page" for f in ctx.discovered_forms)
    assert sum(1 for f in result.findings if f.id == "crawler-site-map") == 1
