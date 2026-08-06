import respx
from httpx import Response

from cyberlens.scanners.host_header_injection import HostHeaderInjectionScanner
from tests.conftest import make_ctx


@respx.mock
async def test_host_reflected_in_body_flagged(http_client):
    def side_effect(request):
        host = request.headers.get("host", "")
        if "cyberlens-host-header-canary.invalid" in host:
            return Response(200, text=f"<link rel='canonical' href='https://{host}/'>")
        return Response(200, text="<html>ok</html>")

    respx.get("https://target.test/").mock(side_effect=side_effect)

    ctx = make_ctx("https://target.test/", http_client)
    output = await HostHeaderInjectionScanner().run(ctx)

    assert any(f.id == "host-header-injection" for f in output.findings)
    assert output.findings[0].cwe == "CWE-644"


@respx.mock
async def test_host_reflected_in_location_flagged(http_client):
    def side_effect(request):
        host = request.headers.get("host", "")
        if "cyberlens-host-header-canary.invalid" in host:
            return Response(302, headers={"Location": f"https://{host}/reset"}, text="")
        return Response(200, text="ok")

    respx.get("https://target.test/").mock(side_effect=side_effect)

    ctx = make_ctx("https://target.test/", http_client)
    output = await HostHeaderInjectionScanner().run(ctx)

    finding = next(f for f in output.findings if f.id == "host-header-injection")
    assert "Location header" in finding.description


@respx.mock
async def test_host_not_reflected_yields_passed_control(http_client):
    respx.get("https://target.test/").mock(return_value=Response(200, text="<html>ok</html>"))

    ctx = make_ctx("https://target.test/", http_client)
    output = await HostHeaderInjectionScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "Host header not trusted" for c in output.passed_controls)
