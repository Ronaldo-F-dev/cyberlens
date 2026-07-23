import respx
from httpx import Response

from cyberlens.core.models import DiscoveredForm, FormField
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


@respx.mock
async def test_no_registration_form_yields_passed_control(http_client):
    ctx = make_ctx("https://target.test/", http_client)

    output = await AccountCreationScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "No registration form discovered" for c in output.passed_controls)


@respx.mock
async def test_registration_form_without_active_forms_not_attempted(http_client):
    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_forms.append(_REGISTRATION_FORM)

    output = await AccountCreationScanner().run(ctx)

    assert not output.findings
    assert any(
        c.label == "Registration form found; account creation not tested"
        for c in output.passed_controls
    )


@respx.mock
async def test_captcha_protected_form_not_submitted(http_client):
    respx.get("https://target.test/register").mock(
        return_value=Response(200, text='<form><div class="g-recaptcha"></div></form>')
    )
    post_route = respx.post("https://target.test/register").mock(return_value=Response(200))

    ctx = make_ctx("https://target.test/", http_client)
    ctx.active_forms = True
    ctx.discovered_forms.append(_REGISTRATION_FORM)

    output = await AccountCreationScanner().run(ctx)

    assert not output.findings
    assert not post_route.called
    assert any(
        c.label == "CAPTCHA protection present on registration form" for c in output.passed_controls
    )


@respx.mock
async def test_successful_account_creation_flagged(http_client):
    respx.get("https://target.test/register").mock(
        return_value=Response(200, text="<form>plain registration form</form>")
    )
    respx.post("https://target.test/register").mock(
        return_value=Response(302, headers={"location": "/welcome"})
    )

    ctx = make_ctx("https://target.test/", http_client)
    ctx.active_forms = True
    ctx.discovered_forms.append(_REGISTRATION_FORM)

    output = await AccountCreationScanner().run(ctx)

    finding = next(f for f in output.findings if f.id == "account-creation-no-bot-protection")
    assert "example.com" in finding.evidence
    assert "CyberLens-Test-9f3a!" not in finding.evidence  # password must be masked


@respx.mock
async def test_failed_account_creation_not_flagged(http_client):
    respx.get("https://target.test/register").mock(
        return_value=Response(200, text="<form>plain registration form</form>")
    )
    respx.post("https://target.test/register").mock(
        return_value=Response(200, text="Error: email already exists")
    )

    ctx = make_ctx("https://target.test/", http_client)
    ctx.active_forms = True
    ctx.discovered_forms.append(_REGISTRATION_FORM)

    output = await AccountCreationScanner().run(ctx)

    assert not output.findings
    assert any(
        c.label == "Account creation attempt did not appear to succeed"
        for c in output.passed_controls
    )


@respx.mock
async def test_get_only_form_ignored(http_client):
    get_form = DiscoveredForm(
        page_url="https://target.test/register",
        action="https://target.test/register",
        method="get",
        fields=[FormField(name="email", type="email"), FormField(name="password", type="password")],
    )
    ctx = make_ctx("https://target.test/", http_client)
    ctx.active_forms = True
    ctx.discovered_forms.append(get_form)

    output = await AccountCreationScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "No registration form discovered" for c in output.passed_controls)
