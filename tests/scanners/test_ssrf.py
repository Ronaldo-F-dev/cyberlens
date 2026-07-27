import respx
from httpx import Response

from cyberlens.scanners.ssrf import SSRFScanner
from tests.conftest import make_ctx


@respx.mock
async def test_cloud_metadata_disclosure_detected_by_param_name(http_client):
    def side_effect(request):
        value = request.url.params.get("callback_url") or ""
        if "169.254.169.254" in value:
            return Response(200, text="ami-id: ami-0abcdef1234567890\ninstance-id: i-0123456789abcdef0")
        return Response(200, text="ok")

    respx.get(url__regex=r"https://target\.test/notify.*").mock(side_effect=side_effect)

    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_pages.add("https://target.test/notify?callback_url=https://example.com/hook")

    output = await SSRFScanner().run(ctx)

    assert any(f.id.startswith("ssrf-cloud-metadata-") for f in output.findings)
    assert output.findings[0].cwe == "CWE-918"


@respx.mock
async def test_url_shaped_value_also_selected_even_with_generic_param_name(http_client):
    def side_effect(request):
        value = request.url.params.get("q") or ""
        if "169.254.169.254" in value:
            return Response(200, text="iam/security-credentials/my-role")
        return Response(200, text="ok")

    respx.get(url__regex=r"https://target\.test/preview.*").mock(side_effect=side_effect)

    ctx = make_ctx("https://target.test/", http_client)
    # "q" doesn't match any url-like keyword, but its current value is a URL.
    ctx.discovered_pages.add("https://target.test/preview?q=https://example.com/page")

    output = await SSRFScanner().run(ctx)

    assert any(f.id.startswith("ssrf-cloud-metadata-") for f in output.findings)


@respx.mock
async def test_generic_param_with_non_url_value_not_selected(http_client):
    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_pages.add("https://target.test/search?q=shoes")

    output = await SSRFScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "No URL-accepting parameters found" for c in output.passed_controls)


@respx.mock
async def test_no_disclosure_yields_passed_control(http_client):
    respx.get(url__regex=r"https://target\.test/notify.*").mock(return_value=Response(200, text="ok"))

    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_pages.add("https://target.test/notify?callback_url=https://example.com/hook")

    output = await SSRFScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "No server-side request forgery detected" for c in output.passed_controls)
