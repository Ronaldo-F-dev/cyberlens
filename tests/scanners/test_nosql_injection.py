import respx
from httpx import Response

from cyberlens.scanners.nosql_injection import NoSQLInjectionScanner
from tests.conftest import make_ctx


@respx.mock
async def test_error_based_nosql_injection_detected(http_client):
    def side_effect(request):
        value = request.url.params.get("id", "")
        if "||" in value:
            return Response(200, text="MongoError: unknown operator")
        return Response(200, text="normal page")

    respx.get(url__regex=r"https://target\.test/product.*").mock(side_effect=side_effect)

    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_pages.add("https://target.test/product?id=1")

    output = await NoSQLInjectionScanner().run(ctx)

    assert any(f.id.startswith("nosql-error-based-") for f in output.findings)


@respx.mock
async def test_boolean_based_blind_nosql_injection_detected(http_client):
    def side_effect(request):
        value = request.url.params.get("id", "")
        if value == "' || '1'=='1" or value == "1":
            return Response(200, text="<html>" + "result " * 200 + "</html>")
        if value == "' || '1'=='2":
            return Response(200, text="<html>no results</html>")
        return Response(200, text="<html>" + "result " * 200 + "</html>")

    respx.get(url__regex=r"https://target\.test/product.*").mock(side_effect=side_effect)

    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_pages.add("https://target.test/product?id=1")

    output = await NoSQLInjectionScanner().run(ctx)

    assert any(f.id.startswith("nosql-boolean-blind-") for f in output.findings)


@respx.mock
async def test_no_nosql_injection_yields_passed_control(http_client):
    respx.get(url__regex=r"https://target\.test/product.*").mock(
        return_value=Response(200, text="<html>Product page</html>")
    )

    ctx = make_ctx("https://target.test/", http_client)
    ctx.discovered_pages.add("https://target.test/product?id=1")

    output = await NoSQLInjectionScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "No NoSQL injection detected" for c in output.passed_controls)
