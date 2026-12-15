import respx
from httpx import Response

from cyberlens.scanners.deserialization import DeserializationScanner
from tests.conftest import make_ctx


@respx.mock
async def test_php_serialized_object_detected_in_page_body(http_client):
    respx.get("https://target.test/profile").mock(
        return_value=Response(200, text='<input type="hidden" name="s" value=\'O:8:"UserPrefs":1:{s:4:"name";s:5:"admin";}\'>')
    )

    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_pages.add("https://target.test/profile")

    output = await DeserializationScanner().run(ctx)

    assert len(output.findings) == 1
    assert output.findings[0].cwe == "CWE-502"
    assert "PHP serialized object" in output.findings[0].description


@respx.mock
async def test_java_serialized_cookie_detected(http_client):
    http_client.cookies.set("SESSION", "rO0ABXNyABVqYXZhLmxhbmcuSW50ZWdlcg")

    ctx = make_ctx("https://target.test/", http_client)

    output = await DeserializationScanner().run(ctx)

    assert len(output.findings) == 1
    assert "Java serialized object" in output.findings[0].description
    assert "cookie `SESSION`" in output.findings[0].evidence


@respx.mock
async def test_no_signatures_yields_passed_control(http_client):
    respx.get("https://target.test/profile").mock(return_value=Response(200, text="<html>hi</html>"))

    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_pages.add("https://target.test/profile")

    output = await DeserializationScanner().run(ctx)

    assert not output.findings
    assert any("No serialized-object signatures" in c.label for c in output.passed_controls)
