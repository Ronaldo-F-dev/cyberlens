"""Tests for AccountCreationScanner.

Only the two early-return paths (no candidate form / --active-forms not
enabled) exercise `run()` directly — everything past that point drives a
real Playwright browser, which may not be available in every environment
(CI, minimal sandboxes). Following the same convention as test_storage.py,
the browser-interaction decision logic itself (registration-form heuristic,
CAPTCHA detection, synthetic value generation, submit-button text matching,
success detection) is unit-tested directly via the pure helper functions
instead.
"""

from cyberlens.core.models import DiscoveredForm, FormField
from cyberlens.scanners import account_creation as account_creation_module
from cyberlens.scanners.account_creation import AccountCreationScanner
from tests.conftest import make_ctx

_REGISTRATION_FORM = DiscoveredForm(
    page_url="https://target.test/register",
    action="https://target.test/register",
    method="post",
    fields=[
        FormField(name="email", type="email"),
        FormField(name="password", type="password"),
        FormField(name="confirm_password", type="password"),
    ],
)

_INFERRED_REGISTRATION_FORM = DiscoveredForm(
    page_url="https://target.test/register",
    action="https://target.test/register",
    method="post",
    fields=[FormField(name="email", type="email"), FormField(name="password", type="password")],
    inferred=True,
)


async def test_no_registration_form_yields_passed_control(http_client):
    ctx = make_ctx("https://target.test/", http_client)

    output = await AccountCreationScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "No registration form discovered" for c in output.passed_controls)


async def test_registration_form_without_active_forms_not_attempted(http_client):
    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_forms.append(_REGISTRATION_FORM)

    output = await AccountCreationScanner().run(ctx)

    assert not output.findings
    assert any(
        c.label == "Registration form found; account creation not tested"
        for c in output.passed_controls
    )


async def test_inferred_form_still_recognized_as_candidate(http_client):
    """An inferred form (no <form> tag — see crawler.py) must still count
    as a candidate here; only its `action` is unreliable, not its existence."""
    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_forms.append(_INFERRED_REGISTRATION_FORM)

    output = await AccountCreationScanner().run(ctx)

    assert any(
        c.label == "Registration form found; account creation not tested"
        for c in output.passed_controls
    )


async def test_form_with_no_explicit_method_still_recognized_as_candidate(http_client):
    """A JS-driven registration form very often has no `method` attribute at
    all (the framework's submit handler decides the real HTTP method, not
    the <form> tag) — the registration heuristic must not depend on it."""
    form = DiscoveredForm(
        page_url="https://target.test/register",
        action="https://target.test/register",
        method="get",  # BeautifulSoup's default when the attribute is absent
        fields=[FormField(name="email", type="email"), FormField(name="password", type="password")],
    )
    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_forms.append(form)

    output = await AccountCreationScanner().run(ctx)

    assert any(
        c.label == "Registration form found; account creation not tested"
        for c in output.passed_controls
    )


async def test_plain_login_form_ignored_regardless_of_method(http_client):
    login_form = DiscoveredForm(
        page_url="https://target.test/login",
        action="https://target.test/login",
        method="get",
        fields=[FormField(name="email", type="email"), FormField(name="password", type="password")],
    )
    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_forms.append(login_form)

    output = await AccountCreationScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "No registration form discovered" for c in output.passed_controls)


# --- Pure decision-logic helpers: no browser needed ---


def test_looks_like_registration_form_by_url_keyword():
    form = DiscoveredForm(page_url="https://target.test/signup", action="https://target.test/signup")
    assert account_creation_module._looks_like_registration_form(form) is True


def test_looks_like_registration_form_by_password_confirm_fields():
    form = DiscoveredForm(
        page_url="https://target.test/join-us",
        action="https://target.test/join-us",
        fields=[FormField(name="password", type="password"), FormField(name="confirm_password", type="password")],
    )
    assert account_creation_module._looks_like_registration_form(form) is True


def test_plain_login_form_not_treated_as_registration():
    form = DiscoveredForm(
        page_url="https://target.test/login",
        action="https://target.test/login",
        fields=[FormField(name="username", type="text"), FormField(name="password", type="password")],
    )
    assert account_creation_module._looks_like_registration_form(form) is False


def test_has_captcha_markers_detects_recaptcha():
    assert account_creation_module._has_captcha_markers('<div class="g-recaptcha"></div>') is True


def test_has_captcha_markers_absent():
    assert account_creation_module._has_captcha_markers("<form>plain form</form>") is False


def test_synthetic_value_email_field():
    value = account_creation_module._synthetic_value("email", "email", "abc123")
    assert value.endswith("@example.com")
    assert "abc123" in value


def test_synthetic_value_password_field():
    assert account_creation_module._synthetic_value("password", "password", "abc123") == "CyberLens-Test-9f3a!"


def test_matches_submit_keyword_french_and_english():
    assert account_creation_module._matches_submit_keyword("S'inscrire") is True
    assert account_creation_module._matches_submit_keyword("Create Account") is True
    assert account_creation_module._matches_submit_keyword("Cancel") is False


def test_looks_successful_via_url_change():
    assert account_creation_module._looks_successful(
        "<html>welcome</html>", "https://target.test/dashboard", "https://target.test/register"
    ) is True


def test_looks_successful_via_success_marker_same_url():
    assert account_creation_module._looks_successful(
        "<html>Check your inbox to verify your email</html>",
        "https://target.test/register",
        "https://target.test/register",
    ) is True


def test_not_successful_when_error_marker_present_even_with_url_change():
    assert account_creation_module._looks_successful(
        "<html>Error: email already exists</html>",
        "https://target.test/register?error=1",
        "https://target.test/register",
    ) is False


def test_not_successful_same_url_no_markers():
    assert account_creation_module._looks_successful(
        "<html>plain page</html>", "https://target.test/register", "https://target.test/register"
    ) is False
