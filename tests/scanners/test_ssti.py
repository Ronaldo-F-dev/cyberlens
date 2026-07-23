import respx
from httpx import Response

from cyberlens.scanners.ssti import SSTIScanner
from tests.conftest import make_ctx


@respx.mock
async def test_ssti_confirmed_when_canary_evaluated(http_client):
    def side_effect(request):
        value = request.url.params.get("q")
        if value and "7*77" in value:
            return Response(200, text="Result: 539")
        return Response(200, text="Results for: normal")

    respx.get(url__regex=r"https://target\.test/search.*").mock(side_effect=side_effect)

    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_pages.add("https://target.test/search?q=widgets")

    output = await SSTIScanner().run(ctx)

    assert any(f.id.startswith("ssti-confirmed-") for f in output.findings)


@respx.mock
async def test_no_ssti_yields_passed_control(http_client):
    respx.get(url__regex=r"https://target\.test/search.*").mock(
        return_value=Response(200, text="Results for: normal")
    )

    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_pages.add("https://target.test/search?q=widgets")

    output = await SSTIScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "No SSTI detected" for c in output.passed_controls)


@respx.mock
async def test_canary_appearing_in_baseline_too_not_flagged(http_client):
    """If '539' already appears on the page regardless of the payload, that's
    a coincidence, not evaluation — must not be flagged."""
    respx.get(url__regex=r"https://target\.test/search.*").mock(
        return_value=Response(200, text="Product code: 539")
    )

    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_pages.add("https://target.test/search?q=widgets")

    output = await SSTIScanner().run(ctx)

    assert not any(f.id.startswith("ssti-confirmed-") for f in output.findings)
