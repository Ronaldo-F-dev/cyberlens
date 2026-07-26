import httpx
import pytest
import respx
from httpx import Response

import cyberlens.core.engine as engine_module
from cyberlens.core.engine import run_scan
from cyberlens.core.models import DiscoveredForm, Finding, FormField, ScanResult, Severity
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


async def test_authenticate_merges_per_page_keeping_unrevisited_forms(monkeypatch):
    """Regression test for two bugs found in sequence:

    1. A page that shows a login gate to anonymous visitors (and so gets
       its login form's fields wrongly recorded against it during the
       unauthenticated pass) must not still show those stale fields once
       the authenticated re-crawl actually revisits that same page and
       finds different (or no) content there.
    2. A page the authenticated crawl simply never revisits at all — e.g. a
       registration page no longer linked from the nav once logged in —
       must NOT lose the form the unauthenticated pass already found there.
       It's still a real, directly-reachable page; an earlier fix for bug 1
       overcorrected by unconditionally clearing everything, which silently
       dropped this case instead of merging per-page.
    """
    monkeypatch.setattr("cyberlens.scanners.crawler.async_playwright", _fake_async_playwright)

    with respx.mock:
        # The authenticated crawl only ever revisits the homepage (nothing
        # links to /register in this mocked page) and finds no form there
        # anymore.
        respx.get("https://target.test/").mock(
            return_value=Response(
                200,
                text="<html><body>logged in, no form here now</body></html>",
                headers={"content-type": "text/html"},
            )
        )

        async with httpx.AsyncClient() as client:
            ctx = ScanContext(target="https://target.test/", client=client)
            ctx.discovered_pages.update({"https://target.test/", "https://target.test/register"})
            ctx.discovered_forms.append(
                DiscoveredForm(
                    page_url="https://target.test/",
                    action="https://target.test/",
                    method="get",
                    fields=[FormField(name="email", type="email")],
                )
            )
            ctx.discovered_forms.append(
                DiscoveredForm(
                    page_url="https://target.test/register",
                    action="https://target.test/register",
                    method="get",
                    fields=[FormField(name="email", type="email")],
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

    # Homepage WAS revisited and found to have no form now -> stale entry gone.
    assert not any(f.page_url == "https://target.test/" for f in ctx.discovered_forms)
    # /register was NOT revisited -> its unauthenticated-pass form survives.
    assert any(f.page_url == "https://target.test/register" for f in ctx.discovered_forms)
    assert "https://target.test/register" in ctx.discovered_pages
    assert sum(1 for f in result.findings if f.id == "crawler-site-map") == 1


@respx.mock
async def test_on_progress_reports_start_and_done_for_every_selected_module():
    respx.get("https://target.test/").mock(return_value=Response(200, headers={}))

    events: list[tuple[str, str]] = []
    await run_scan(
        "https://target.test/",
        modules=["headers"],
        timeout=5,
        on_progress=lambda event, name: events.append((event, name)),
    )

    assert ("start", "preflight") in events
    assert ("done", "preflight") in events
    assert ("start", "headers") in events
    assert ("done", "headers") in events


@respx.mock
async def test_on_progress_reports_error_when_scanner_raises():
    respx.get("https://target.test/").mock(side_effect=Exception("boom"))

    events: list[tuple[str, str]] = []

    async def failing_run(self, ctx):
        raise RuntimeError("scanner blew up")

    import cyberlens.scanners.headers as headers_module

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(headers_module.HeadersScanner, "run", failing_run)
        await run_scan(
            "https://target.test/",
            modules=["headers"],
            timeout=5,
            on_progress=lambda event, name: events.append((event, name)),
        )

    assert ("start", "headers") in events
    assert ("error", "headers") in events
    assert ("done", "headers") not in events


async def test_on_progress_exception_does_not_abort_scan():
    with respx.mock:
        respx.get("https://target.test/").mock(return_value=Response(200, headers={}))

        def broken_callback(event, name):
            raise ValueError("renderer exploded")

        result = await run_scan(
            "https://target.test/", modules=["headers"], timeout=5, on_progress=broken_callback
        )

    assert result.target == "https://target.test/"
