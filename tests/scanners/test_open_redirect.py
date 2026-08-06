import respx
from httpx import Response

from cyberlens.scanners.open_redirect import OpenRedirectScanner
from tests.conftest import make_ctx


@respx.mock
async def test_redirect_to_canary_detected_by_param_name(http_client):
    def side_effect(request):
        value = request.url.params.get("next") or ""
        if "cyberlens-redirect-canary.invalid" in value:
            return Response(302, headers={"Location": "https://cyberlens-redirect-canary.invalid/"})
        return Response(200, text="ok")

    respx.get(url__regex=r"https://target\.test/login.*").mock(side_effect=side_effect)

    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_pages.add("https://target.test/login?next=/dashboard")

    output = await OpenRedirectScanner().run(ctx)

    assert any(f.id.startswith("open-redirect-") for f in output.findings)
    assert output.findings[0].cwe == "CWE-601"


@respx.mock
async def test_protocol_relative_payload_also_detected(http_client):
    def side_effect(request):
        value = request.url.params.get("next") or ""
        if value == "//cyberlens-redirect-canary.invalid/":
            return Response(302, headers={"Location": "//cyberlens-redirect-canary.invalid/"})
        return Response(200, text="ok")

    respx.get(url__regex=r"https://target\.test/login.*").mock(side_effect=side_effect)

    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_pages.add("https://target.test/login?next=/dashboard")

    output = await OpenRedirectScanner().run(ctx)

    assert any(f.id.startswith("open-redirect-") for f in output.findings)


@respx.mock
async def test_redirect_to_same_origin_not_flagged(http_client):
    respx.get(url__regex=r"https://target\.test/login.*").mock(
        return_value=Response(302, headers={"Location": "https://target.test/dashboard"})
    )

    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_pages.add("https://target.test/login?next=/dashboard")

    output = await OpenRedirectScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "No open redirect detected" for c in output.passed_controls)


@respx.mock
async def test_no_redirect_params_yields_passed_control(http_client):
    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_pages.add("https://target.test/search?q=shoes")

    output = await OpenRedirectScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "No redirect-driving parameters found" for c in output.passed_controls)
