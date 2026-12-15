"""Tests for SQLiAuthBypassScanner's gating/short-circuit paths, which don't require
a real browser — same reasoning as test_xss.py/test_dom_xss.py: the actual
form-submission path (`_attempt`, which launches a real browser) needs a real
Playwright install and is exercised manually end-to-end instead.
"""

from cyberlens.core.models import DiscoveredForm, Finding, FormField, Severity
from cyberlens.scanners.sqli_auth_bypass import SQLiAuthBypassScanner
from tests.conftest import make_ctx


async def test_requires_active_forms(http_client):
    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_forms.append(
        DiscoveredForm(
            page_url="https://target.test/login",
            action="https://target.test/login",
            method="post",
            fields=[FormField(name="email", type="email"), FormField(name="password", type="password")],
        )
    )

    output = await SQLiAuthBypassScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "SQLi authentication bypass not tested" for c in output.passed_controls)


async def test_no_login_form_yields_passed_control(http_client):
    ctx = make_ctx("https://target.test/", http_client)
    ctx.active_forms = True

    output = await SQLiAuthBypassScanner().run(ctx)

    assert not output.findings
    assert any(
        c.label == "No login form found to test for SQLi authentication bypass"
        for c in output.passed_controls
    )


async def test_verify_errors_when_form_no_longer_discovered(http_client):
    ctx = make_ctx("https://target.test/", http_client)
    finding = Finding(
        id="sqli-auth-bypass-confirmed-abc123",
        title="SQL Injection Authentication Bypass (Confirmed)",
        severity=Severity.CRITICAL,
        description="...",
        verify_context={"page_url": "https://target.test/login", "payload": "' OR '1'='1"},
    )

    await SQLiAuthBypassScanner().verify(ctx, finding)

    assert finding.verification_status == "error"


async def test_verify_noop_without_verify_context(http_client):
    ctx = make_ctx("https://target.test/", http_client)
    finding = Finding(
        id="sqli-auth-bypass-confirmed-abc123",
        title="SQL Injection Authentication Bypass (Confirmed)",
        severity=Severity.CRITICAL,
        description="...",
    )

    await SQLiAuthBypassScanner().verify(ctx, finding)

    assert finding.verification_status is None
