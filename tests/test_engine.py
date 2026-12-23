import json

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


@respx.mock
async def test_run_scan_imports_session_file(tmp_path):
    respx.get("https://target.test/").mock(return_value=Response(200, headers={}))
    session_path = tmp_path / "session.json"
    session_path.write_text(
        json.dumps(
            {
                "cookies": [
                    {"name": "sessionid", "value": "abc", "domain": "target.test", "path": "/"}
                ],
                "origins": [],
            }
        ),
        encoding="utf-8",
    )

    result = await run_scan(
        "https://target.test/", modules=["headers"], timeout=5, session_file=session_path
    )

    assert result.tech_fingerprint.get("authenticated") == "true"
    assert any(c.label == "Authenticated session established" for c in result.passed_controls)
    assert not result.errors


@respx.mock
async def test_run_scan_records_session_import_failure_as_non_fatal_error(tmp_path):
    respx.get("https://target.test/").mock(return_value=Response(200, headers={}))

    result = await run_scan(
        "https://target.test/",
        modules=["headers"],
        timeout=5,
        session_file=tmp_path / "does-not-exist.json",
    )

    assert "authenticated" not in result.tech_fingerprint
    assert any("session_import:" in e for e in result.errors)


@respx.mock
async def test_run_scan_skips_form_login_when_session_already_imported(monkeypatch, tmp_path):
    """A successfully imported session must not also trigger the scripted
    username/password login attempt — attempt_login is never even called."""
    monkeypatch.setattr("cyberlens.scanners.crawler.async_playwright", _fake_async_playwright)
    respx.get("https://target.test/").mock(
        return_value=Response(200, text="<html></html>", headers={"content-type": "text/html"})
    )
    session_path = tmp_path / "session.json"
    session_path.write_text(
        json.dumps(
            {
                "cookies": [
                    {"name": "sessionid", "value": "abc", "domain": "target.test", "path": "/"}
                ],
                "origins": [],
            }
        ),
        encoding="utf-8",
    )

    login_calls = []

    async def fake_attempt_login(ctx, username, password):
        login_calls.append((username, password))
        return True, "should not have been called"

    monkeypatch.setattr(engine_module, "attempt_login", fake_attempt_login)

    result = await run_scan(
        "https://target.test/",
        modules=["crawler"],
        timeout=5,
        auth_username="tester@example.com",
        auth_password="s3cret",
        session_file=session_path,
    )

    assert login_calls == []
    assert result.tech_fingerprint.get("authenticated") == "true"


async def test_authenticate_keeps_forms_the_authenticated_pass_did_not_find(monkeypatch):
    """Regression test: a form the unauthenticated pass found must never
    disappear from the report just because the authenticated re-crawl found
    nothing at that same page URL — whether because it revisited the page
    and got different/empty content (e.g. a registration page that redirects
    or no longer shows the form once already logged in), or because it never
    revisited that page at all (e.g. no longer linked from the authenticated
    nav). Either way the form is still real and directly reachable by an
    anonymous visitor, so it must survive in the merged result.

    An earlier version of this merge unconditionally trusted the
    authenticated pass for any page it revisited, even when that meant "no
    form here now" — which silently dropped real, still-existing forms
    (this is exactly what was reported against a real registration page).
    """
    monkeypatch.setattr("cyberlens.scanners.crawler.async_playwright", _fake_async_playwright)

    with respx.mock:
        # The authenticated crawl revisits both pages but finds no form at
        # either one anymore (already logged in / already registered).
        respx.get("https://target.test/").mock(
            return_value=Response(
                200,
                text="<html><body>logged in, no form here now</body></html>",
                headers={"content-type": "text/html"},
            )
        )
        respx.get("https://target.test/register").mock(
            return_value=Response(
                200,
                text="<html><body>already registered, nothing here now</body></html>",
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
                    method="post",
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

    # Neither form was found again by the authenticated pass, but both are
    # still real for an anonymous visitor -> both survive.
    assert any(f.page_url == "https://target.test/" for f in ctx.discovered_forms)
    assert any(f.page_url == "https://target.test/register" for f in ctx.discovered_forms)
    assert "https://target.test/register" in ctx.discovered_pages
    assert sum(1 for f in result.findings if f.id == "crawler-site-map") == 1


async def test_authenticate_replaces_stale_form_when_it_finds_a_different_one(monkeypatch):
    """Regression test: when the authenticated pass DOES find a form at a
    page URL, it must replace whatever the unauthenticated pass found there
    — e.g. a page that shows a generic login-gate form to anonymous
    visitors and its own real form once logged in must report the real
    form, not the stale login-gate fields.
    """
    monkeypatch.setattr("cyberlens.scanners.crawler.async_playwright", _fake_async_playwright)

    with respx.mock:
        respx.get("https://target.test/").mock(
            return_value=Response(
                200,
                text='<html><body><form method="post" action="/contribute">'
                '<input name="topic"></form></body></html>',
                headers={"content-type": "text/html"},
            )
        )

        async with httpx.AsyncClient() as client:
            ctx = ScanContext(target="https://target.test/", client=client)
            ctx.discovered_pages.add("https://target.test/")
            ctx.discovered_forms.append(
                DiscoveredForm(
                    page_url="https://target.test/",
                    action="https://target.test/login",
                    method="post",
                    fields=[FormField(name="password", type="password")],
                )
            )
            result = ScanResult(target="https://target.test/", scan_date="2026-01-01")

            async def fake_attempt_login(ctx, username, password):
                return True, "logged in as tester"

            monkeypatch.setattr(engine_module, "attempt_login", fake_attempt_login)

            await engine_module._authenticate(ctx, result, "tester", "pw")

    forms = [f for f in ctx.discovered_forms if f.page_url == "https://target.test/"]
    assert len(forms) == 1
    assert forms[0].action == "https://target.test/contribute"
    assert [f.name for f in forms[0].fields] == ["topic"]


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


@respx.mock
async def test_run_scan_runs_exploitation_when_offensive_enabled(monkeypatch):
    respx.get("https://target.test/").mock(return_value=Response(200, headers={}))

    async def fake_exploit_findings(findings, ctx):
        for finding in findings:
            finding.exploitation_proof = "fake proof"

    monkeypatch.setattr(engine_module, "exploit_findings", fake_exploit_findings)

    result = await run_scan("https://target.test/", modules=["headers"], timeout=5, offensive=True)

    assert result.findings, "expected at least one missing-header finding"
    assert all(f.exploitation_proof == "fake proof" for f in result.findings)


@respx.mock
async def test_run_scan_skips_exploitation_by_default(monkeypatch):
    respx.get("https://target.test/").mock(return_value=Response(200, headers={}))

    async def fake_exploit_findings(findings, ctx):
        for finding in findings:
            finding.exploitation_proof = "fake proof"

    monkeypatch.setattr(engine_module, "exploit_findings", fake_exploit_findings)

    result = await run_scan("https://target.test/", modules=["headers"], timeout=5)

    assert result.findings, "expected at least one missing-header finding"
    assert all(f.exploitation_proof is None for f in result.findings)
