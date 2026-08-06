import respx
from httpx import Response

from cyberlens.scanners.cache_poisoning import CachePoisoningScanner
from tests.conftest import make_ctx


@respx.mock
async def test_reflected_and_cacheable_flagged(http_client):
    def side_effect(request):
        host = request.headers.get("x-forwarded-host", "")
        if "cyberlens-cache-poison-canary.invalid" in host:
            return Response(
                200,
                headers={"Cache-Control": "public, max-age=3600"},
                text=f"<script src='https://{host}/asset.js'>",
            )
        return Response(200, headers={"Cache-Control": "public, max-age=3600"}, text="ok")

    respx.get("https://target.test/").mock(side_effect=side_effect)

    ctx = make_ctx("https://target.test/", http_client)
    output = await CachePoisoningScanner().run(ctx)

    assert any(f.id == "cache-poisoning-unkeyed-x-forwarded-host" for f in output.findings)
    assert output.findings[0].cwe == "CWE-444"


@respx.mock
async def test_reflected_but_not_cacheable_not_flagged(http_client):
    def side_effect(request):
        host = request.headers.get("x-forwarded-host", "")
        if "cyberlens-cache-poison-canary.invalid" in host:
            return Response(200, headers={"Cache-Control": "no-store"}, text=f"host={host}")
        return Response(200, headers={"Cache-Control": "no-store"}, text="ok")

    respx.get("https://target.test/").mock(side_effect=side_effect)

    ctx = make_ctx("https://target.test/", http_client)
    output = await CachePoisoningScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "Reflected header on a non-cacheable response" for c in output.passed_controls)


@respx.mock
async def test_not_reflected_yields_passed_control(http_client):
    respx.get("https://target.test/").mock(
        return_value=Response(200, headers={"Cache-Control": "public, max-age=3600"}, text="ok")
    )

    ctx = make_ctx("https://target.test/", http_client)
    output = await CachePoisoningScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "X-Forwarded-Host not reflected" for c in output.passed_controls)
