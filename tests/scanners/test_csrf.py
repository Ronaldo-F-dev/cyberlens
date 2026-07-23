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
