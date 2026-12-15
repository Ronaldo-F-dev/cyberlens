"""Tests for MassAssignmentScanner's gating/short-circuit paths and its pure
body-injection helper, which don't require a real browser — same reasoning as
test_account_creation.py: the actual registration/login/escalation path needs a
real Playwright install and is exercised manually end-to-end instead.
"""

import json

from cyberlens.core.models import DiscoveredForm, Finding, FormField, Severity
from cyberlens.scanners.mass_assignment import MassAssignmentScanner, _inject_elevation_fields
from tests.conftest import make_ctx


async def test_no_registration_form_yields_passed_control(http_client):
    ctx = make_ctx("https://target.test/", http_client)

    output = await MassAssignmentScanner().run(ctx)

    assert not output.findings
    assert any(
        c.label == "No registration form discovered to test for mass assignment"
        for c in output.passed_controls
    )


async def test_requires_active_forms(http_client):
    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_forms.append(
        DiscoveredForm(
            page_url="https://target.test/register",
            action="https://target.test/register",
            method="post",
            fields=[
                FormField(name="email", type="email"),
                FormField(name="password", type="password"),
                FormField(name="confirm_password", type="password"),
            ],
        )
    )

    output = await MassAssignmentScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "Registration form found; mass assignment not tested" for c in output.passed_controls)


def test_inject_elevation_fields_into_json_body():
    body = json.dumps({"email": "cyberlens-test-abc@example.com"})
    new_body = _inject_elevation_fields(body, "application/json")

    data = json.loads(new_body)
    assert data["email"] == "cyberlens-test-abc@example.com"
    assert data["role"] == "admin"
    assert data["isAdmin"] is True


def test_inject_elevation_fields_into_form_encoded_body():
    body = "email=cyberlens-test-abc%40example.com&password=x"
    new_body = _inject_elevation_fields(body, "application/x-www-form-urlencoded")

    assert "role=admin" in new_body
    assert "isAdmin=true" in new_body
    assert "email=cyberlens-test-abc" in new_body


def test_inject_elevation_fields_none_on_invalid_json():
    assert _inject_elevation_fields("not json", "application/json") is None


async def test_verify_noop_without_verify_context(http_client):
    ctx = make_ctx("https://target.test/", http_client)
    finding = Finding(
        id="mass-assignment-field-accepted",
        title="Registration Accepts Privilege-Looking Fields (Needs Manual Verification)",
        severity=Severity.MEDIUM,
        description="...",
    )

    await MassAssignmentScanner().verify(ctx, finding)

    assert finding.verification_status is None


async def test_verify_errors_when_no_login_form_available(http_client):
    ctx = make_ctx("https://target.test/", http_client)
    finding = Finding(
        id="mass-assignment-privilege-escalation-confirmed",
        title="Mass Assignment Grants Real Admin Access at Registration (Confirmed)",
        severity=Severity.CRITICAL,
        description="...",
        verify_context={
            "email": "cyberlens-test-abc@example.com",
            "password": "CyberLens-Test-9f3a!",
            "escalation_url": "https://target.test/console",
        },
    )

    await MassAssignmentScanner().verify(ctx, finding)

    assert finding.verification_status == "error"
