import respx
from httpx import Response

from cyberlens.scanners.discovery import DiscoveryScanner
from tests.conftest import make_ctx


@respx.mock
async def test_exposed_swagger_path_flagged(http_client):
    respx.get("https://target.test/docs").mock(
        return_value=Response(200, text="<title>Swagger UI</title>")
    )
    respx.get(url__regex=r"https://target\.test/(?!docs$).*").mock(return_value=Response(404))
    respx.post(url__regex=r"https://target\.test/.*").mock(return_value=Response(404))
    respx.request("TRACE", "https://target.test/").mock(return_value=Response(405))

    ctx = make_ctx("https://target.test/", http_client)
    output = await DiscoveryScanner().run(ctx)

    assert any(f.id == "discovery-exposed-docs" for f in output.findings)
    assert "/docs" in ctx.discovered_endpoints


@respx.mock
async def test_spa_soft_404_does_not_false_positive(http_client):
    """Regression test: SPAs that return HTTP 200 with the same shell page for
    every unknown route (a "soft 404") must not be flagged as every sensitive
    path being exposed."""
    spa_shell = Response(200, text="<html><body id='root'></body></html>")
    respx.get(url__regex=r"https://target\.test/.*").mock(return_value=spa_shell)
    respx.post(url__regex=r"https://target\.test/.*").mock(return_value=Response(404))
    respx.request("TRACE", "https://target.test/").mock(return_value=Response(405))

    ctx = make_ctx("https://target.test/", http_client)
    output = await DiscoveryScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "No sensitive paths exposed" for c in output.passed_controls)


@respx.mock
async def test_spa_distinct_admin_page_still_flagged(http_client):
    """Even against a soft-404 SPA, a path whose content genuinely differs
    from the shell (a real admin panel, say) should still be flagged."""
    spa_shell = Response(200, text="<html><body id='root'></body></html>")
    respx.get("https://target.test/admin").mock(
        return_value=Response(200, text="<html><body><h1>Admin Dashboard</h1><table>...</table></body></html>")
    )
    respx.get(url__regex=r"https://target\.test/(?!admin$).*").mock(return_value=spa_shell)
    respx.post(url__regex=r"https://target\.test/.*").mock(return_value=Response(404))
    respx.request("TRACE", "https://target.test/").mock(return_value=Response(405))

    ctx = make_ctx("https://target.test/", http_client)
    output = await DiscoveryScanner().run(ctx)

    assert any(f.id == "discovery-exposed-admin" for f in output.findings)


@respx.mock
async def test_openapi_spec_parsed_and_endpoints_extracted(http_client):
    respx.get("https://target.test/openapi.json").mock(
        return_value=Response(
            200,
            json={"openapi": "3.0.0", "paths": {"/api/v1/users": {}, "/api/v1/admin": {}}},
        )
    )
    respx.get(url__regex=r"https://target\.test/.*").mock(return_value=Response(404))
    respx.post(url__regex=r"https://target\.test/.*").mock(return_value=Response(404))
    respx.request("TRACE", "https://target.test/").mock(return_value=Response(405))

    ctx = make_ctx("https://target.test/", http_client)
    output = await DiscoveryScanner().run(ctx)

    assert any(f.id == "discovery-openapi-full-schema" for f in output.findings)
    assert "/api/v1/users" in ctx.discovered_endpoints
    assert "/api/v1/admin" in ctx.discovered_endpoints


@respx.mock
async def test_no_sensitive_paths_yields_passed_control(http_client):
    respx.get(url__regex=r"https://target\.test/.*").mock(return_value=Response(404))
    respx.post(url__regex=r"https://target\.test/.*").mock(return_value=Response(404))
    respx.request("TRACE", "https://target.test/").mock(return_value=Response(405))

    ctx = make_ctx("https://target.test/", http_client)
    output = await DiscoveryScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "No sensitive paths exposed" for c in output.passed_controls)


@respx.mock
async def test_graphql_introspection_flagged(http_client):
    respx.post("https://target.test/graphql").mock(
        return_value=Response(
            200, json={"data": {"__schema": {"types": [{"name": "Query"}, {"name": "User"}]}}}
        )
    )
    respx.get(url__regex=r"https://target\.test/.*").mock(return_value=Response(404))
    respx.post(url__regex=r"https://target\.test/.*").mock(return_value=Response(404))
    respx.request("TRACE", "https://target.test/").mock(return_value=Response(405))

    ctx = make_ctx("https://target.test/", http_client)
    output = await DiscoveryScanner().run(ctx)

    assert any(f.id == "discovery-graphql-introspection" for f in output.findings)


@respx.mock
async def test_trace_method_enabled_flagged(http_client):
    respx.get(url__regex=r"https://target\.test/.*").mock(return_value=Response(404))
    respx.post(url__regex=r"https://target\.test/.*").mock(return_value=Response(404))
    respx.request("TRACE", "https://target.test/").mock(
        return_value=Response(200, text="TRACE / HTTP/1.1\r\nHost: target.test\r\n")
    )

    ctx = make_ctx("https://target.test/", http_client)
    output = await DiscoveryScanner().run(ctx)

    assert any(f.id == "discovery-trace-method-enabled" for f in output.findings)
