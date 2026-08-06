import respx
from httpx import Response

from cyberlens.scanners.crlf_injection import CRLFInjectionScanner
from tests.conftest import make_ctx


@respx.mock
async def test_marker_header_injected_flagged(http_client):
    def side_effect(request):
        if "crlf-marker" in str(request.url).lower():
            return Response(200, headers={"X-Cyberlens-Crlf-Marker": "injected"}, text="ok")
        return Response(200, text="ok")

    respx.get(url__regex=r"https://target\.test/redirect.*").mock(side_effect=side_effect)

    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_pages.add("https://target.test/redirect?to=/home")

    output = await CRLFInjectionScanner().run(ctx)

    assert any(f.id.startswith("crlf-injection-") for f in output.findings)
    assert output.findings[0].cwe == "CWE-113"


@respx.mock
async def test_no_marker_header_yields_passed_control(http_client):
    respx.get(url__regex=r"https://target\.test/redirect.*").mock(return_value=Response(200, text="ok"))

    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_pages.add("https://target.test/redirect?to=/home")

    output = await CRLFInjectionScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "No CRLF injection detected" for c in output.passed_controls)


@respx.mock
async def test_no_candidates_yields_passed_control(http_client):
    ctx = make_ctx("https://target.test/", http_client)

    output = await CRLFInjectionScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "No injectable parameters found" for c in output.passed_controls)
