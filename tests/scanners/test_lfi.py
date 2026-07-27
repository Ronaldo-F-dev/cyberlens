import respx
from httpx import Response

from cyberlens.scanners.lfi import LFIScanner
from tests.conftest import make_ctx


@respx.mock
async def test_path_traversal_disclosure_detected(http_client):
    def side_effect(request):
        value = request.url.params.get("file") or ""
        if "etc/passwd" in value:
            return Response(200, text="root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/:/usr/sbin/nologin")
        return Response(200, text="<html>Product page</html>")

    respx.get(url__regex=r"https://target\.test/product.*").mock(side_effect=side_effect)

    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_pages.add("https://target.test/product?file=catalog.html")

    output = await LFIScanner().run(ctx)

    assert any(f.id.startswith("lfi-confirmed-") for f in output.findings)
    assert output.findings[0].cwe == "CWE-22"


@respx.mock
async def test_no_disclosure_yields_passed_control(http_client):
    respx.get(url__regex=r"https://target\.test/product.*").mock(
        return_value=Response(200, text="<html>Product page</html>")
    )

    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_pages.add("https://target.test/product?file=catalog.html")

    output = await LFIScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "No local file inclusion detected" for c in output.passed_controls)


async def test_no_candidates_yields_passed_control(http_client):
    ctx = make_ctx("https://target.test/", http_client)

    output = await LFIScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "No injectable parameters found" for c in output.passed_controls)
