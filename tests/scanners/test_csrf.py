import respx
from httpx import Response

from cyberlens.core.models import DiscoveredForm, FormField
from cyberlens.scanners.csrf import CSRFScanner
from tests.conftest import make_ctx


async def test_post_form_without_token_flagged(http_client):
    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_forms.append(
        DiscoveredForm(
            page_url="https://target.test/account",
            action="https://target.test/account/update",
            method="post",
            fields=[FormField(name="email"), FormField(name="name")],
        )
    )

    output = await CSRFScanner().run(ctx)

    assert any(f.id.startswith("csrf-missing-token-") for f in output.findings)


async def test_post_form_with_csrf_token_passes(http_client):
    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_forms.append(
        DiscoveredForm(
            page_url="https://target.test/account",
            action="https://target.test/account/update",
            method="post",
            fields=[FormField(name="email"), FormField(name="csrf_token", type="hidden")],
        )
    )

    output = await CSRFScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "CSRF tokens present" for c in output.passed_controls)


async def test_get_forms_ignored(http_client):
    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_forms.append(
        DiscoveredForm(
            page_url="https://target.test/",
            action="https://target.test/search",
            method="get",
            fields=[FormField(name="q")],
        )
    )

    output = await CSRFScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "No POST forms found" for c in output.passed_controls)


async def test_no_forms_yields_passed_control(http_client):
    ctx = make_ctx("https://target.test/", http_client)

    output = await CSRFScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "No POST forms found" for c in output.passed_controls)


@respx.mock
async def test_active_csrf_confirmed_when_forged_origin_accepted(http_client):
    respx.post("https://target.test/account/update").mock(return_value=Response(200, text="ok"))

    ctx = make_ctx("https://target.test/", http_client)
    ctx.active_forms = True
    ctx.authenticated = True
    ctx.discovered_forms.append(
        DiscoveredForm(
            page_url="https://target.test/account",
            action="https://target.test/account/update",
            method="post",
            fields=[FormField(name="email"), FormField(name="name")],
        )
    )

    output = await CSRFScanner().run(ctx)

    assert any(f.id.startswith("csrf-confirmed-") for f in output.findings)
    assert not any(f.id.startswith("csrf-missing-token-") for f in output.findings)


@respx.mock
async def test_active_csrf_protected_when_forged_origin_rejected(http_client):
    def side_effect(request):
        if request.headers.get("origin"):
            return Response(403, text="Forbidden: bad origin")
        return Response(200, text="ok")

    respx.post("https://target.test/account/update").mock(side_effect=side_effect)

    ctx = make_ctx("https://target.test/", http_client)
    ctx.active_forms = True
    ctx.authenticated = True
    ctx.discovered_forms.append(
        DiscoveredForm(
            page_url="https://target.test/account",
            action="https://target.test/account/update",
            method="post",
            fields=[FormField(name="email"), FormField(name="name")],
        )
    )

    output = await CSRFScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "CSRF not exploitable on https://target.test/account/update" for c in output.passed_controls)


@respx.mock
async def test_active_csrf_inconclusive_baseline_falls_back_to_passive(http_client):
    respx.post("https://target.test/account/update").mock(return_value=Response(500, text="error"))

    ctx = make_ctx("https://target.test/", http_client)
    ctx.active_forms = True
    ctx.authenticated = True
    ctx.discovered_forms.append(
        DiscoveredForm(
            page_url="https://target.test/account",
            action="https://target.test/account/update",
            method="post",
            fields=[FormField(name="email"), FormField(name="name")],
        )
    )

    output = await CSRFScanner().run(ctx)

    assert any(f.id.startswith("csrf-missing-token-") for f in output.findings)


async def test_active_csrf_not_attempted_without_authentication(http_client):
    ctx = make_ctx("https://target.test/", http_client)
    ctx.active_forms = True
    ctx.authenticated = False
    ctx.discovered_forms.append(
        DiscoveredForm(
            page_url="https://target.test/account",
            action="https://target.test/account/update",
            method="post",
            fields=[FormField(name="email"), FormField(name="name")],
        )
    )

    output = await CSRFScanner().run(ctx)

    assert any(f.id.startswith("csrf-missing-token-") for f in output.findings)


@respx.mock
async def test_active_csrf_skips_inferred_forms(http_client):
    # No route registered for this action at all - if the scanner incorrectly
    # attempted a real request for an inferred form, respx would raise
    # loudly here rather than the request silently succeeding.
    ctx = make_ctx("https://target.test/", http_client)
    ctx.active_forms = True
    ctx.authenticated = True
    ctx.discovered_forms.append(
        DiscoveredForm(
            page_url="https://target.test/contact",
            action="https://target.test/contact",
            method="post",
            fields=[FormField(name="message")],
            inferred=True,
        )
    )

    output = await CSRFScanner().run(ctx)

    assert any(f.id.startswith("csrf-missing-token-") for f in output.findings)
