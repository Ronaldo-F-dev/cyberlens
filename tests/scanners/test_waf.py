import respx
from httpx import Response

from cyberlens.scanners.waf import WAFScanner
from tests.conftest import make_ctx


@respx.mock
async def test_cloudflare_header_signature_detected(http_client):
    respx.get("https://target.test/").mock(
        return_value=Response(200, headers={"cf-ray": "abcd1234-SJC"})
    )

    ctx = make_ctx("https://target.test/", http_client)
    output = await WAFScanner().run(ctx)

    assert any(f.id == "waf-detected" for f in output.findings)
    assert "Cloudflare" in output.findings[0].title
    assert ctx.tech_fingerprint["waf"] == "Cloudflare"


@respx.mock
async def test_incapsula_cookie_signature_detected(http_client):
    respx.get("https://target.test/").mock(
        return_value=Response(200, headers=[("set-cookie", "incap_ses_123_456=abcdef; Path=/")])
    )

    ctx = make_ctx("https://target.test/", http_client)
    output = await WAFScanner().run(ctx)

    assert any(f.id == "waf-detected" for f in output.findings)
    assert "Imperva/Incapsula" in output.findings[0].title


@respx.mock
async def test_active_block_detected_without_header_signature(http_client):
    def side_effect(request):
        if "cyberlens_waf_probe" in str(request.url):
            return Response(403, text="Request blocked")
        return Response(200, text="ok")

    respx.get("https://target.test/").mock(side_effect=side_effect)

    ctx = make_ctx("https://target.test/", http_client)
    output = await WAFScanner().run(ctx)

    assert any(f.id == "waf-detected" for f in output.findings)
    assert "unidentified" in ctx.tech_fingerprint["waf"]


@respx.mock
async def test_no_waf_signals_yields_passed_control(http_client):
    respx.get("https://target.test/").mock(return_value=Response(200, text="ok"))

    ctx = make_ctx("https://target.test/", http_client)
    output = await WAFScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "No WAF detected" for c in output.passed_controls)
